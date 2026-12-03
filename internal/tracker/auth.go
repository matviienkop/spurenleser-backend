package tracker

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"golang.org/x/crypto/bcrypt"
)

type credentials struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}
type account struct {
	ID          string `bson:"_id"`
	Email       string `bson:"email"`
	Password    []byte `bson:"password_hash,omitempty"`
	GoogleSub   string `bson:"google_sub,omitempty"`
	AuthVersion int64  `bson:"auth_version"`
}

type session struct {
	UserID      string    `bson:"user_id"`
	AuthVersion int64     `bson:"auth_version"`
	Method      string    `bson:"method"`
	CreatedAt   time.Time `bson:"created_at"`
}

func passwordHash(password string) []byte {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		panic(err)
	}
	return hash
}

func (a *API) allowAuth(w http.ResponseWriter, r *http.Request) bool {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	return a.allow(w, r, "ip:"+ip, 30)
}

func (a *API) allow(w http.ResponseWriter, r *http.Request, key string, limit int) bool {
	now := time.Now()
	window := now.Unix() / 300
	var result struct {
		Count int `bson:"count"`
	}
	err := a.store.DB.Collection("auth_limits").FindOneAndUpdate(r.Context(),
		bson.M{"_id": digest(key + ":" + strconv.FormatInt(window, 10))},
		bson.M{"$inc": bson.M{"count": 1}, "$setOnInsert": bson.M{"expires_at": time.Unix((window+2)*300, 0)}},
		options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After)).Decode(&result)
	if err != nil {
		failed(w, "rate_limit", err)
		return false
	}
	if result.Count > limit {
		w.Header().Set("Retry-After", strconv.FormatInt(300-now.Unix()%300, 10))
		problem(w, 429, "rate_limited")
		return false
	}
	return true
}

func (a *API) readCredentials(w http.ResponseWriter, r *http.Request) (credentials, bool) {
	var c credentials
	if !a.allowAuth(w, r) || !body(w, r, &c, 4096) {
		return c, false
	}
	c.Email = strings.ToLower(strings.TrimSpace(c.Email))
	parsed, err := mail.ParseAddress(c.Email)
	if err != nil || parsed.Address != c.Email || len(c.Email) > 254 || len(c.Password) < 12 || len(c.Password) > 72 {
		problem(w, 400, "invalid_credentials_format")
		return c, false
	}
	if !a.allow(w, r, "email:"+c.Email, 10) {
		return c, false
	}
	select {
	case a.kdfSlots <- struct{}{}:
		return c, true
	default:
		problem(w, 503, "authentication_busy")
		return c, false
	}
}

func (a *API) register(w http.ResponseWriter, r *http.Request) {
	c, ok := a.readCredentials(w, r)
	if !ok {
		return
	}
	defer func() { <-a.kdfSlots }()
	u := account{ID: secret("user_"), Email: c.Email, Password: passwordHash(c.Password)}
	_, err := a.store.DB.Collection("users").InsertOne(r.Context(), u)
	if mongo.IsDuplicateKeyError(err) {
		problem(w, 409, "account_exists")
		return
	}
	if err != nil {
		failed(w, "register", err)
		return
	}
	reply(w, 201, map[string]string{"user_id": u.ID})
}

func (a *API) login(w http.ResponseWriter, r *http.Request) {
	c, ok := a.readCredentials(w, r)
	if !ok {
		return
	}
	defer func() { <-a.kdfSlots }()
	var u account
	err := a.store.DB.Collection("users").FindOne(r.Context(), bson.M{"email": c.Email}).Decode(&u)
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		failed(w, "login", err)
		return
	}
	hash := u.Password
	if err != nil || len(hash) == 0 {
		hash = a.dummyPassword
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(c.Password)) != nil || err != nil {
		problem(w, 401, "invalid_credentials")
		return
	}
	a.issueSession(w, r, u, "password")
}

func (a *API) issueSession(w http.ResponseWriter, r *http.Request, u account, method string) {
	token := secret("usr_")
	expiry := time.Now().UTC().Add(24 * time.Hour)
	_, err := a.store.DB.Collection("sessions").InsertOne(r.Context(), bson.M{
		"_id": digest(token), "user_id": u.ID, "expires_at": expiry,
		"auth_version": u.AuthVersion, "method": method, "created_at": time.Now().UTC(),
	})
	if err != nil {
		failed(w, "create_session", err)
		return
	}
	reply(w, 200, map[string]any{"access_token": token, "token_type": "Bearer", "expires_at": expiry, "user_id": u.ID})
}

func (a *API) changePassword(w http.ResponseWriter, r *http.Request) {
	u, s := a.authenticate(w, r)
	if u == nil {
		return
	}
	if !a.allow(w, r, "password:"+u.ID, 10) {
		return
	}
	var input struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if !body(w, r, &input, 4096) {
		return
	}
	if len(input.New) < 12 || len(input.New) > 72 || len(input.Current) > 72 {
		problem(w, 400, "invalid_password_format")
		return
	}
	select {
	case a.kdfSlots <- struct{}{}:
		defer func() { <-a.kdfSlots }()
	default:
		problem(w, 503, "authentication_busy")
		return
	}
	freshGoogle := s.Method == "google" && !s.CreatedAt.Before(time.Now().Add(-10*time.Minute))
	if !freshGoogle && (len(u.Password) == 0 || bcrypt.CompareHashAndPassword(u.Password, []byte(input.Current)) != nil) {
		problem(w, 401, "password_or_recent_google_login_required")
		return
	}
	filter := bson.M{"_id": u.ID, "auth_version": u.AuthVersion}
	if u.AuthVersion == 0 {
		delete(filter, "auth_version")
		filter["$or"] = bson.A{bson.M{"auth_version": 0}, bson.M{"auth_version": bson.M{"$exists": false}}}
	}
	result, err := a.store.DB.Collection("users").UpdateOne(r.Context(), filter,
		bson.M{"$set": bson.M{"password_hash": passwordHash(input.New)}, "$inc": bson.M{"auth_version": 1}})
	if err != nil {
		failed(w, "change_password", err)
		return
	}
	if result.MatchedCount != 1 {
		problem(w, 409, "account_changed_sign_in_again")
		return
	}
	u.AuthVersion++
	a.issueSession(w, r, *u, "password")
}

func (a *API) logout(w http.ResponseWriter, r *http.Request) {
	if a.user(w, r) == "" {
		return
	}
	_, err := a.store.DB.Collection("sessions").DeleteOne(r.Context(), bson.M{"_id": digest(bearer(r, "usr_"))})
	if err != nil {
		failed(w, "logout", err)
		return
	}
	w.WriteHeader(204)
}

func (a *API) claim(w http.ResponseWriter, r *http.Request) {
	user := a.user(w, r)
	if user == "" {
		return
	}
	if !a.allow(w, r, "claim:"+user, 20) {
		return
	}
	var c struct {
		DeviceID  string `json:"device_id"`
		ClaimCode string `json:"claim_code"`
		Name      string `json:"name"`
	}
	if !body(w, r, &c, 4096) {
		return
	}
	c.Name = strings.TrimSpace(c.Name)
	if !devicePattern.MatchString(c.DeviceID) || len(c.ClaimCode) > 128 || c.ClaimCode == "" || c.Name == "" || len(c.Name) > 100 {
		problem(w, 400, "invalid_claim")
		return
	}
	var d Device
	err := a.store.DB.Collection("devices").FindOneAndUpdate(r.Context(),
		bson.M{"_id": c.DeviceID, "owner_id": "", "claim_hash": digest(c.ClaimCode)},
		bson.M{"$set": bson.M{"owner_id": user, "name": c.Name}, "$unset": bson.M{"claim_hash": ""}},
		options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		problem(w, 409, "claim_unavailable")
		return
	}
	if err != nil {
		failed(w, "claim_device", err)
		return
	}
	reply(w, 200, d)
}

func (a *API) devices(w http.ResponseWriter, r *http.Request) {
	user := a.user(w, r)
	if user == "" {
		return
	}
	filter := bson.M{"owner_id": user}
	if after := r.URL.Query().Get("after"); after != "" {
		if !devicePattern.MatchString(after) {
			problem(w, 400, "invalid_cursor")
			return
		}
		filter["_id"] = bson.M{"$gt": after}
	}
	cur, err := a.store.DB.Collection("devices").Find(r.Context(), filter, options.Find().SetSort(bson.D{{Key: "_id", Value: 1}}).SetLimit(101))
	if err != nil {
		failed(w, "list_devices", err)
		return
	}
	defer cur.Close(r.Context())
	items := []Device{}
	if err = cur.All(r.Context(), &items); err != nil {
		failed(w, "list_devices", err)
		return
	}
	next := ""
	if len(items) > 100 {
		items = items[:100]
		next = items[99].ID
	}
	reply(w, 200, map[string]any{"devices": items, "next_cursor": next})
}

type deviceChallenge struct {
	ID      string    `bson:"_id"`
	User    string    `bson:"user"`
	Device  string    `bson:"device"`
	Expires time.Time `bson:"expires_at"`
}

func (a *API) deviceChallenge(w http.ResponseWriter, r *http.Request) {
	user := a.user(w, r)
	if user == "" {
		return
	}
	if !a.allow(w, r, "ble-claim:"+user, 30) {
		return
	}
	var input struct {
		Device string `json:"device_id"`
	}
	if !body(w, r, &input, 1024) {
		return
	}
	if !devicePattern.MatchString(input.Device) {
		problem(w, 400, "invalid_device")
		return
	}
	var device Device
	err := a.store.DB.Collection("devices").FindOne(r.Context(), bson.M{"_id": input.Device}).Decode(&device)
	if errors.Is(err, mongo.ErrNoDocuments) || (err == nil && device.OwnerID != "" && device.OwnerID != user) {
		problem(w, 409, "claim_unavailable")
		return
	}
	if err != nil {
		failed(w, "device_challenge", err)
		return
	}
	random := make([]byte, 32)
	if _, err = rand.Read(random); err != nil {
		problem(w, 503, "temporarily_unavailable")
		return
	}
	challenge := deviceChallenge{hex.EncodeToString(random), user, device.ID, time.Now().UTC().Add(5 * time.Minute)}
	session, err := a.store.Client.StartSession()
	if err != nil {
		failed(w, "challenge_session", err)
		return
	}
	defer session.EndSession(r.Context())
	_, err = session.WithTransaction(r.Context(), func(ctx context.Context) (any, error) {
		result, err := a.store.DB.Collection("devices").UpdateOne(ctx, bson.M{"_id": device.ID, "deleting": bson.M{"$ne": true}, "owner_id": device.OwnerID}, bson.M{"$inc": bson.M{"write_revision": 1}})
		if err != nil {
			return nil, err
		}
		if result.MatchedCount == 0 {
			return nil, mongo.ErrNoDocuments
		}
		_, err = a.store.DB.Collection("device_challenges").InsertOne(ctx, challenge)
		return nil, err
	})
	if err != nil {
		failed(w, "device_challenge", err)
		return
	}
	reply(w, 200, map[string]string{"challenge": challenge.ID})
}

func deviceProof(tokenHash, challenge string) string {
	key, _ := hex.DecodeString(tokenHash)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("spurtrak-claim\n" + challenge))
	return hex.EncodeToString(mac.Sum(nil))
}

func (a *API) claimBluetooth(w http.ResponseWriter, r *http.Request) {
	user := a.user(w, r)
	if user == "" {
		return
	}
	if !a.allow(w, r, "ble-proof:"+user, 30) {
		return
	}
	var input struct {
		Device    string `json:"device_id"`
		Challenge string `json:"challenge"`
		Proof     string `json:"proof"`
		Name      string `json:"name"`
		SIMPhone  string `json:"sim_phone"`
	}
	if !body(w, r, &input, 4096) {
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	if !devicePattern.MatchString(input.Device) || len(input.Challenge) != 64 || len(input.Proof) != 64 || input.Name == "" || len(input.Name) > 100 || (input.SIMPhone != "" && !simPhonePattern.MatchString(input.SIMPhone)) {
		problem(w, 400, "invalid_claim")
		return
	}
	var challenge deviceChallenge
	err := a.store.DB.Collection("device_challenges").FindOne(r.Context(), bson.M{"_id": input.Challenge, "user": user, "device": input.Device, "expires_at": bson.M{"$gt": time.Now().UTC()}}).Decode(&challenge)
	if errors.Is(err, mongo.ErrNoDocuments) {
		problem(w, 409, "challenge_expired")
		return
	}
	if err != nil {
		failed(w, "claim_challenge", err)
		return
	}
	var device Device
	err = a.store.DB.Collection("devices").FindOne(r.Context(), bson.M{"_id": input.Device}).Decode(&device)
	if errors.Is(err, mongo.ErrNoDocuments) {
		problem(w, 409, "claim_unavailable")
		return
	}
	if err != nil {
		failed(w, "claim_device", err)
		return
	}
	if !hmac.Equal([]byte(deviceProof(device.TokenHash, input.Challenge)), []byte(input.Proof)) {
		problem(w, 403, "invalid_device_proof")
		return
	}
	if device.OwnerID == user {
		reply(w, 200, device)
		return
	}
	err = a.store.DB.Collection("devices").FindOneAndUpdate(r.Context(), bson.M{"_id": input.Device, "owner_id": ""}, bson.M{"$set": bson.M{"owner_id": user, "name": input.Name, "sim_phone": input.SIMPhone}, "$unset": bson.M{"claim_hash": ""}}, options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&device)
	if errors.Is(err, mongo.ErrNoDocuments) {
		problem(w, 409, "claim_unavailable")
		return
	}
	if err != nil {
		failed(w, "claim_device", err)
		return
	}
	reply(w, 200, device)
}

var simPhonePattern = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)

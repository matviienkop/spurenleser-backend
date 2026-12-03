package tracker

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"google.golang.org/api/idtoken"
)

type GoogleAuth struct {
	clientID  string
	validator *idtoken.Validator
}

func NewGoogleAuth(ctx context.Context, clientID string) (*GoogleAuth, error) {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return nil, nil
	}
	if len(clientID) > 255 || strings.ContainsAny(clientID, " \t\r\n") || !strings.HasSuffix(clientID, ".apps.googleusercontent.com") {
		return nil, errors.New("GOOGLE_CLIENT_ID must be a Google OAuth client ID")
	}
	validator, err := idtoken.NewValidator(ctx, idtoken.WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))
	if err != nil {
		return nil, errors.New("cannot initialize Google token verification")
	}
	return &GoogleAuth{clientID, validator}, nil
}

type googleIdentity struct {
	subject       string
	email         string
	authoritative bool
}

func (g *GoogleAuth) verify(ctx context.Context, token, nonce string) (googleIdentity, error) {
	invalid := errors.New("invalid Google ID token")
	p, err := g.validator.Validate(ctx, token, g.clientID)
	if err != nil {
		return googleIdentity{}, invalid
	}
	if (p.Issuer != "accounts.google.com" && p.Issuer != "https://accounts.google.com") ||
		p.Subject == "" || len(p.Subject) > 255 || p.Expires <= time.Now().Unix() || p.IssuedAt > time.Now().Add(time.Minute).Unix() {
		return googleIdentity{}, invalid
	}
	claimedNonce, ok := p.Claims["nonce"].(string)
	if !ok || claimedNonce != nonce {
		return googleIdentity{}, invalid
	}
	verified, ok := p.Claims["email_verified"].(bool)
	if !ok || !verified {
		return googleIdentity{}, invalid
	}
	email, ok := p.Claims["email"].(string)
	if !ok {
		return googleIdentity{}, invalid
	}
	email = strings.ToLower(strings.TrimSpace(email))
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email || len(email) > 254 {
		return googleIdentity{}, invalid
	}
	hd, _ := p.Claims["hd"].(string)
	return googleIdentity{p.Subject, email, strings.HasSuffix(email, "@gmail.com") || hd != ""}, nil
}

func (a *API) googleChallenge(w http.ResponseWriter, r *http.Request) {
	if a.google == nil {
		problem(w, 503, "google_login_not_configured")
		return
	}
	if !a.allowAuth(w, r) {
		return
	}
	nonce := secret("google_")
	expires := time.Now().UTC().Add(5 * time.Minute)
	_, err := a.store.DB.Collection("google_challenges").InsertOne(r.Context(), bson.M{"_id": digest(nonce), "expires_at": expires})
	if err != nil {
		failed(w, "google_challenge", err)
		return
	}
	reply(w, 200, map[string]any{"nonce": nonce, "expires_at": expires, "client_id": a.google.clientID})
}

func (a *API) googleLogin(w http.ResponseWriter, r *http.Request) {
	if a.google == nil {
		problem(w, 503, "google_login_not_configured")
		return
	}
	if !a.allowAuth(w, r) {
		return
	}
	var input struct {
		IDToken string `json:"id_token"`
		Nonce   string `json:"nonce"`
	}
	if !body(w, r, &input, 20*1024) {
		return
	}
	if input.IDToken == "" || len(input.IDToken) > 16*1024 || !strings.HasPrefix(input.Nonce, "google_") || len(input.Nonce) > 128 {
		problem(w, 400, "invalid_google_request")
		return
	}
	identity, err := a.google.verify(r.Context(), input.IDToken, input.Nonce)
	if err != nil {
		problem(w, 401, "invalid_google_token")
		return
	}
	err = a.store.DB.Collection("google_challenges").FindOneAndDelete(r.Context(), bson.M{"_id": digest(input.Nonce), "expires_at": bson.M{"$gt": time.Now()}}).Err()
	if errors.Is(err, mongo.ErrNoDocuments) {
		problem(w, 401, "google_challenge_expired_or_used")
		return
	}
	if err != nil {
		failed(w, "consume_google_challenge", err)
		return
	}
	u, err := a.googleAccount(r.Context(), identity)
	if errors.Is(err, errGoogleEmailUntrusted) {
		problem(w, 409, "email_ownership_verification_required")
		return
	}
	if errors.Is(err, errGoogleIdentityConflict) {
		problem(w, 409, "google_identity_conflict")
		return
	}
	if err != nil {
		failed(w, "google_account", err)
		return
	}
	a.issueSession(w, r, u, "google")
}

var errGoogleEmailUntrusted = errors.New("Google is not authoritative for an existing account email")
var errGoogleIdentityConflict = errors.New("email belongs to a different Google identity")

func (a *API) googleAccount(ctx context.Context, identity googleIdentity) (account, error) {
	users := a.store.DB.Collection("users")
	var u account
	err := users.FindOne(ctx, bson.M{"google_sub": identity.subject}).Decode(&u)
	if err == nil {
		return u, nil
	}
	if !errors.Is(err, mongo.ErrNoDocuments) {
		return u, err
	}
	if identity.authoritative {
		// A first merge revokes older sessions, while retaining the password as requested.
		err = users.FindOneAndUpdate(ctx, bson.M{"email": identity.email, "google_sub": bson.M{"$exists": false}},
			bson.M{"$set": bson.M{"google_sub": identity.subject}, "$setOnInsert": bson.M{"_id": secret("user_")}, "$inc": bson.M{"auth_version": 1}},
			options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After)).Decode(&u)
	} else {
		u = account{ID: secret("user_"), Email: identity.email, GoogleSub: identity.subject}
		_, err = users.InsertOne(ctx, u)
	}
	if !mongo.IsDuplicateKeyError(err) {
		return u, err
	}
	// Another login may have created or linked the same subject concurrently.
	err = users.FindOne(ctx, bson.M{"google_sub": identity.subject}).Decode(&u)
	if err == nil {
		return u, nil
	}
	if !errors.Is(err, mongo.ErrNoDocuments) {
		return u, err
	}
	if !identity.authoritative {
		return u, errGoogleEmailUntrusted
	}
	return u, errGoogleIdentityConflict
}

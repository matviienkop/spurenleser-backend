package tracker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
)

type API struct {
	store         *Store
	kdfSlots      chan struct{}
	dummyPassword []byte
	google        *GoogleAuth
}

func NewAPI(store *Store, google *GoogleAuth) http.Handler {
	a := &API{store: store, kdfSlots: make(chan struct{}, 4), dummyPassword: passwordHash("unusable-" + secret("")), google: google}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := store.Client.Ping(r.Context(), readpref.Primary()); err != nil {
			problem(w, 503, "database_unavailable")
			return
		}
		reply(w, 200, map[string]string{"status": "ready"})
	})
	mux.HandleFunc("POST /v1/auth/register", a.register)
	mux.HandleFunc("POST /v1/auth/login", a.login)
	mux.HandleFunc("POST /v1/auth/logout", a.logout)
	mux.HandleFunc("POST /v1/auth/password", a.changePassword)
	mux.HandleFunc("POST /v1/auth/google/challenge", a.googleChallenge)
	mux.HandleFunc("POST /v1/auth/google", a.googleLogin)
	mux.HandleFunc("GET /v1/devices", a.devices)
	mux.HandleFunc("POST /v1/devices/claim", a.claim)
	mux.HandleFunc("POST /v1/devices/challenge", a.deviceChallenge)
	mux.HandleFunc("POST /v1/devices/claim-bluetooth", a.claimBluetooth)
	mux.HandleFunc("GET /v1/devices/{device}/position", a.position)
	mux.HandleFunc("GET /v1/devices/{device}/history", a.history)
	mux.HandleFunc("DELETE /v1/devices/{device}", a.deleteDevice)
	mux.HandleFunc("GET /v1/devices/{device}/sms", a.listSMS)
	mux.HandleFunc("POST /v1/telemetry", a.ingest)
	mux.HandleFunc("POST /v1/devices/{device}/commands", a.enqueueCommand)
	mux.HandleFunc("GET /v1/devices/{device}/commands", a.listCommands)
	mux.HandleFunc("GET /v1/device/commands/next", a.pollCommand)
	mux.HandleFunc("POST /v1/device/commands/{command}/result", a.acknowledgeCommand)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
}

func reply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func problem(w http.ResponseWriter, status int, code string) {
	reply(w, status, map[string]string{"error": code})
}

func failed(w http.ResponseWriter, operation string, err error) {
	// Driver errors may contain duplicate-key values or user data.
	slog.Error("database operation failed", "operation", operation, "timeout", errors.Is(err, context.DeadlineExceeded))
	problem(w, 503, "temporarily_unavailable")
}

func body(w http.ResponseWriter, r *http.Request, dest any, limit int64) bool {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		problem(w, 415, "json_required")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(dest); err != nil {
		problem(w, 400, "invalid_json")
		return false
	}
	if err := d.Decode(new(any)); err != io.EOF {
		problem(w, 400, "invalid_json")
		return false
	}
	return true
}

func bearer(r *http.Request, prefix string) string {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || !strings.HasPrefix(parts[1], prefix) || len(parts[1]) > 128 {
		return ""
	}
	return parts[1]
}

func (a *API) user(w http.ResponseWriter, r *http.Request) string {
	u, _ := a.authenticate(w, r)
	if u == nil {
		return ""
	}
	return u.ID
}

func (a *API) authenticate(w http.ResponseWriter, r *http.Request) (*account, *session) {
	token := bearer(r, "usr_")
	if token == "" {
		problem(w, 401, "authentication_required")
		return nil, nil
	}
	var s session
	err := a.store.DB.Collection("sessions").FindOne(r.Context(), bson.M{"_id": digest(token), "expires_at": bson.M{"$gt": time.Now()}}).Decode(&s)
	if errors.Is(err, mongo.ErrNoDocuments) {
		problem(w, 401, "authentication_required")
		return nil, nil
	}
	if err != nil {
		failed(w, "authenticate_user", err)
		return nil, nil
	}
	var u account
	err = a.store.DB.Collection("users").FindOne(r.Context(), bson.M{"_id": s.UserID}).Decode(&u)
	if errors.Is(err, mongo.ErrNoDocuments) || (err == nil && u.AuthVersion != s.AuthVersion) {
		problem(w, 401, "authentication_required")
		return nil, nil
	}
	if err != nil {
		failed(w, "authenticate_user", err)
		return nil, nil
	}
	return &u, &s
}

func (a *API) owned(w http.ResponseWriter, r *http.Request) bool {
	user := a.user(w, r)
	if user == "" {
		return false
	}
	err := a.store.DB.Collection("devices").FindOne(r.Context(), bson.M{"_id": r.PathValue("device"), "owner_id": user, "deleting": bson.M{"$ne": true}}).Err()
	if errors.Is(err, mongo.ErrNoDocuments) {
		problem(w, 404, "device_not_found")
		return false
	}
	if err != nil {
		failed(w, "authorize_device", err)
		return false
	}
	return true
}

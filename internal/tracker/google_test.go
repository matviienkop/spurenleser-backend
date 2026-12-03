package tracker

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"google.golang.org/api/idtoken"
)

type keyTransport func(*http.Request) (*http.Response, error)

func (f keyTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func testGoogle(t *testing.T) (*GoogleAuth, func(map[string]any) string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	jwks, _ := json.Marshal(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "alg": "RS256", "kid": "test", "n": enc(key.N.Bytes()), "e": "AQAB"}}})
	validator, err := idtoken.NewValidator(context.Background(), idtoken.WithHTTPClient(&http.Client{Transport: keyTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://www.googleapis.com/oauth2/v3/certs" {
			t.Errorf("unexpected key URL: %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Cache-Control": []string{"max-age=3600"}}, Body: io.NopCloser(strings.NewReader(string(jwks)))}, nil
	})}))
	if err != nil {
		t.Fatal(err)
	}
	g := &GoogleAuth{"test.apps.googleusercontent.com", validator}
	sign := func(overrides map[string]any) string {
		claims := map[string]any{"iss": "https://accounts.google.com", "aud": g.clientID, "sub": "google-sub-1", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "email": "Owner@gmail.com", "email_verified": true, "nonce": "google_test"}
		for k, v := range overrides {
			claims[k] = v
		}
		payload, _ := json.Marshal(claims)
		unsigned := enc([]byte(`{"alg":"RS256","kid":"test","typ":"JWT"}`)) + "." + enc(payload)
		hash := sha256.Sum256([]byte(unsigned))
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
		if err != nil {
			t.Fatal(err)
		}
		return unsigned + "." + enc(signature)
	}
	return g, sign
}
func TestGoogleVerification(t *testing.T) {
	g, sign := testGoogle(t)
	identity, err := g.verify(context.Background(), sign(nil), "google_test")
	if err != nil || identity.email != "owner@gmail.com" || !identity.authoritative {
		t.Fatalf("valid identity: %+v %v", identity, err)
	}
	for _, claims := range []map[string]any{{"aud": "other"}, {"iss": "https://attacker.test"}, {"exp": 1}, {"iat": time.Now().Add(time.Hour).Unix()}, {"nonce": "other"}, {"email_verified": false}, {"sub": ""}, {"email": "invalid"}} {
		if _, err := g.verify(context.Background(), sign(claims), "google_test"); err == nil {
			t.Errorf("accepted bad claims: %v", claims)
		}
	}
	token := sign(nil)
	parts := strings.Split(token, ".")
	parts[2] = "AAAA"
	if _, err := g.verify(context.Background(), strings.Join(parts, "."), "google_test"); err == nil {
		t.Fatal("accepted invalid signature")
	}
	identity, err = g.verify(context.Background(), sign(map[string]any{"email": "owner@example.test"}), "google_test")
	if err != nil || identity.authoritative {
		t.Fatal("third-party email authoritative")
	}
}
func TestGoogleMongoIntegration(t *testing.T) {
	uri := os.Getenv("TRACKER_TEST_MONGO_URI")
	if uri == "" {
		t.Skip("requires test Mongo")
	}
	ctx := context.Background()
	s, err := Open(ctx, uri, "tracker_test_"+strings.ToLower(secret("")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DB.Drop(ctx); _ = s.Client.Disconnect(ctx) })
	g, sign := testGoogle(t)
	c := testClient{t, NewAPI(s, g)}
	old := map[string]string{"email": "owner@gmail.com", "password": "old-password-12345"}
	userID := c.call(201, "POST", "/v1/auth/register", "", old)["user_id"]
	oldToken := c.call(200, "POST", "/v1/auth/login", "", old)["access_token"].(string)
	challenge := c.call(200, "POST", "/v1/auth/google/challenge", "", nil)["nonce"].(string)
	input := map[string]string{"nonce": challenge, "id_token": sign(map[string]any{"nonce": challenge})}
	merged := c.call(200, "POST", "/v1/auth/google", "", input)
	if merged["user_id"] != userID {
		t.Fatal("merge changed user ID")
	}
	googleToken := merged["access_token"].(string)
	c.call(401, "POST", "/v1/auth/google", "", input)
	c.call(401, "GET", "/v1/devices", oldToken, nil)
	retained := c.call(200, "POST", "/v1/auth/login", "", old)["access_token"].(string)
	fresh := c.call(200, "POST", "/v1/auth/password", googleToken, map[string]string{"new_password": "new-password-12345"})["access_token"].(string)
	c.call(401, "GET", "/v1/devices", retained, nil)
	c.call(401, "GET", "/v1/devices", googleToken, nil)
	c.call(200, "GET", "/v1/devices", fresh, nil)
	c.call(401, "POST", "/v1/auth/login", "", old)
	c.call(200, "POST", "/v1/auth/login", "", map[string]string{"email": "owner@gmail.com", "password": "new-password-12345"})
	c.call(401, "POST", "/v1/auth/password", fresh, map[string]string{"new_password": "another-password-12345"})
	a := &API{store: s}
	u, err := a.googleAccount(ctx, googleIdentity{"new-sub", "new@gmail.com", true})
	if err != nil || len(u.Password) != 0 {
		t.Fatalf("Google-only signup: %v", err)
	}
	same, err := a.googleAccount(ctx, googleIdentity{"new-sub", "changed@gmail.com", true})
	if err != nil || same.ID != u.ID {
		t.Fatal("subject lost identity")
	}
	_, err = a.googleAccount(ctx, googleIdentity{"different-sub", "owner@gmail.com", true})
	if err != errGoogleIdentityConflict {
		t.Fatalf("identity conflict: %v", err)
	}
	_, err = s.DB.Collection("users").InsertOne(ctx, account{ID: "thirdparty", Email: "owner@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.googleAccount(ctx, googleIdentity{"external", "owner@example.test", false})
	if err != errGoogleEmailUntrusted {
		t.Fatalf("untrusted merge: %v", err)
	}
	count, _ := s.DB.Collection("users").CountDocuments(ctx, bson.M{"email": "owner@gmail.com"})
	if count != 1 {
		t.Fatal("duplicate account")
	}
}

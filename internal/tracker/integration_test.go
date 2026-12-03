package tracker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

type testClient struct {
	t       *testing.T
	handler http.Handler
}

func (c testClient) request(method, path, token string, value any) *httptest.ResponseRecorder {
	c.t.Helper()
	var b bytes.Buffer
	if value != nil {
		if err := json.NewEncoder(&b).Encode(value); err != nil {
			c.t.Fatal(err)
		}
	}
	r := httptest.NewRequest(method, path, &b)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	c.handler.ServeHTTP(w, r)
	return w
}

func (c testClient) call(status int, method, path, token string, value any) map[string]any {
	c.t.Helper()
	w := c.request(method, path, token, value)
	if w.Code != status {
		c.t.Fatalf("%s %s: expected %d got %d: %s", method, path, status, w.Code, w.Body.String())
	}
	var result map[string]any
	if w.Code != 204 {
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			c.t.Fatal(err)
		}
	}
	return result
}

func TestMongoIntegration(t *testing.T) {
	uri := os.Getenv("TRACKER_TEST_MONGO_URI")
	if uri == "" {
		t.Skip("set TRACKER_TEST_MONGO_URI for isolated MongoDB integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s, err := Open(ctx, uri, "tracker_test_"+strings.ToLower(secret("")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.DB.Drop(ctx)
		_ = s.Client.Disconnect(ctx)
	})
	c := testClient{t, NewAPI(s, nil)}
	c.call(200, "GET", "/readyz", "", nil)
	password := "test-only-password-12345"
	register := func(email string) string {
		data := map[string]string{"email": email, "password": password}
		c.call(201, "POST", "/v1/auth/register", "", data)
		return c.call(200, "POST", "/v1/auth/login", "", data)["access_token"].(string)
	}
	u1 := register("one@example.test")
	u2 := register("two@example.test")
	c.call(409, "POST", "/v1/auth/register", "", map[string]string{"email": "ONE@example.test", "password": password})
	c.call(401, "POST", "/v1/auth/login", "", map[string]string{"email": "one@example.test", "password": "wrong-password-12345"})
	c.call(401, "GET", "/v1/devices", "", nil)
	p1, err := s.Provision(ctx, "000000000001")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := s.Provision(ctx, "000000000002")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Provision(ctx, p1.DeviceID); err == nil {
		t.Fatal("duplicate provisioning replaced a key")
	}

	bleDevice, err := s.Provision(ctx, "000000000003")
	if err != nil {
		t.Fatal(err)
	}
	c.call(401, "POST", "/v1/devices/challenge", "", map[string]string{"device_id": bleDevice.DeviceID})
	ch := c.call(200, "POST", "/v1/devices/challenge", u1, map[string]string{"device_id": bleDevice.DeviceID})["challenge"].(string)
	proof := map[string]string{"device_id": bleDevice.DeviceID, "challenge": ch, "proof": deviceProof(digest(bleDevice.DeviceToken), ch), "name": "BLE tracker", "sim_phone": "+12025550123"}
	c.call(409, "POST", "/v1/devices/claim-bluetooth", u2, proof)
	valid := proof["proof"]
	proof["proof"] = strings.Repeat("0", 64)
	c.call(403, "POST", "/v1/devices/claim-bluetooth", u1, proof)
	proof["proof"] = valid
	ch2 := c.call(200, "POST", "/v1/devices/challenge", u2, map[string]string{"device_id": bleDevice.DeviceID})["challenge"].(string)
	claimResult := c.call(200, "POST", "/v1/devices/claim-bluetooth", u1, proof)
	if claimResult["sim_phone"] != "+12025550123" {
		t.Fatal("SIM phone not saved")
	}
	c.call(200, "POST", "/v1/devices/claim-bluetooth", u1, proof)
	c.call(409, "POST", "/v1/devices/claim-bluetooth", u2, map[string]string{"device_id": bleDevice.DeviceID, "challenge": ch2, "proof": deviceProof(digest(bleDevice.DeviceToken), ch2), "name": "Other owner"})
	_, err = s.DB.Collection("device_challenges").UpdateOne(ctx, bson.M{"_id": ch}, bson.M{"$set": bson.M{"expires_at": time.Now().Add(-time.Minute)}})
	if err != nil {
		t.Fatal(err)
	}
	c.call(409, "POST", "/v1/devices/claim-bluetooth", u1, proof)
	_, err = s.DB.Collection("devices").DeleteOne(ctx, bson.M{"_id": bleDevice.DeviceID})
	if err != nil {
		t.Fatal(err)
	}
	e := sampleEvent(1, time.Now().UTC().Add(-time.Hour).Format(time.RFC3339))
	batch := func(e ...EventInput) any { return map[string]any{"events": e} }
	c.call(403, "POST", "/v1/telemetry", p1.DeviceToken, batch(e))
	claim := func(p Provisioned) any {
		return map[string]string{"device_id": p.DeviceID, "claim_code": p.ClaimCode, "name": "Test tracker"}
	}
	c.call(409, "POST", "/v1/devices/claim", u1, map[string]string{"device_id": p1.DeviceID, "claim_code": "wrong", "name": "Test"})
	c.call(200, "POST", "/v1/devices/claim", u1, claim(p1))
	c.call(409, "POST", "/v1/devices/claim", u2, claim(p1))
	c.call(200, "POST", "/v1/devices/claim", u2, claim(p2))
	commandPath := "/v1/devices/" + p1.DeviceID + "/commands"
	c.call(401, "GET", "/v1/device/commands/next", u1, nil)
	c.call(204, "GET", "/v1/device/commands/next", p1.DeviceToken, nil)
	c.call(400, "POST", commandPath, u1, map[string]string{"text": "GET BLEKEY"})
	c.call(409, "POST", commandPath, u2, map[string]string{"text": "STATUS"})
	cmd := c.call(201, "POST", commandPath, u1, map[string]string{"text": "STATUS"})
	cmdID := cmd["id"].(string)
	for i := 0; i < 2; i++ {
		if c.call(200, "GET", "/v1/device/commands/next", p1.DeviceToken, nil)["id"] != cmdID {
			t.Fatal("pending command changed on retry")
		}
	}
	c.call(204, "GET", "/v1/device/commands/next", p2.DeviceToken, nil)
	ackPath := "/v1/device/commands/" + cmdID + "/result"
	c.call(409, "POST", ackPath, p2.DeviceToken, map[string]string{"result": "OK"})
	for i := 0; i < 2; i++ {
		c.call(204, "POST", ackPath, p1.DeviceToken, map[string]string{"result": "OK"})
	}
	c.call(409, "POST", ackPath, p1.DeviceToken, map[string]string{"result": "ERR DIFFERENT"})
	c.call(204, "GET", "/v1/device/commands/next", p1.DeviceToken, nil)
	c.call(404, "GET", commandPath, u2, nil)
	commands := c.call(200, "GET", commandPath, u1, nil)["commands"].([]any)
	if commands[0].(map[string]any)["state"] != "completed" {
		t.Fatal("command result was not saved")
	}

	for token, id := range map[string]string{u1: p1.DeviceID, u2: p2.DeviceID} {
		result := c.call(200, "GET", "/v1/devices", token, nil)
		devices := result["devices"].([]any)
		if len(devices) != 1 || devices[0].(map[string]any)["id"] != id {
			t.Fatal("ownership isolation failed")
		}
		for _, key := range []string{"token_hash", "claim_hash", "owner_id"} {
			if _, ok := devices[0].(map[string]any)[key]; ok {
				t.Fatal("private device field exposed")
			}
		}
	}
	t.Run("remote settings snapshot and secrets", func(t *testing.T) {
		first := c.call(201, "POST", commandPath, u1, map[string]string{"text": "GET SETTINGS"})
		second := c.call(201, "POST", commandPath, u1, map[string]string{"text": "GET SETTINGS"})
		if first["id"] != second["id"] {
			t.Fatal("refresh created duplicate queued requests")
		}
		result := "OK settings=1 rev=3 record=30 send=120 bt=1 roaming=0 owner_set=1 pin_set=1 apn=MyAPN server=https://example.test user=CaseUser pass_set=1 owner=+12025550123 p2= p3= p4= p5="
		path := "/v1/device/commands/" + first["id"].(string) + "/result"
		c.call(204, "POST", path, p1.DeviceToken, map[string]string{"result": result})
		snapshot := c.call(200, "GET", commandPath, u1, nil)["settings"].(map[string]any)
		if snapshot["result"] != result || snapshot["command_id"] != first["id"] {
			t.Fatal("confirmed snapshot missing")
		}
		text := "SET APN MyAPN APN_USER CaseUser APN_PASS SecretCase PIN 87654321"
		queued := c.call(201, "POST", commandPath, u1, map[string]string{"text": text})
		if strings.Contains(queued["text"].(string), "SecretCase") || strings.Contains(queued["text"].(string), "87654321") {
			t.Fatal("secret exposed to command history")
		}
		delivered := c.call(200, "GET", "/v1/device/commands/next", p1.DeviceToken, nil)
		if delivered["text"] != text {
			t.Fatal("device did not receive exact settings")
		}
		id := queued["id"].(string)
		c.call(204, "POST", "/v1/device/commands/"+id+"/result", p1.DeviceToken, map[string]string{"result": result})
		c.call(204, "POST", path, p1.DeviceToken, map[string]string{"result": result})
		snapshot = c.call(200, "GET", commandPath, u1, nil)["settings"].(map[string]any)
		if snapshot["command_id"] != id {
			t.Fatal("old acknowledgement replaced newer snapshot")
		}
		var device struct {
			Commands []DeviceCommand `bson:"commands"`
		}
		if err := s.DB.Collection("devices").FindOne(ctx, bson.M{"_id": p1.DeviceID}).Decode(&device); err != nil {
			t.Fatal(err)
		}
		for _, cmd := range device.Commands {
			if strings.Contains(cmd.Text, "SecretCase") || strings.Contains(cmd.Text, "87654321") {
				t.Fatal("completed secret retained")
			}
		}
	})

	t.Run("SMS fragments are owner scoped and decoded", func(t *testing.T) {
		raw := "00000B912120550521F30008621220210000000C041F04400438043204350442"
		message := digest(raw)
		smsEvent := e
		smsEvent.Type = "sms_part"
		smsEvent.Source = "modem"
		smsEvent.UTC = nil
		sequence := int64(800)
		smsEvent.Seq = &sequence
		smsEvent.Data = map[string]any{"message_id": message, "part": 0, "total": 2, "pdu": raw[:30]}
		c.call(200, "POST", "/v1/telemetry", p1.DeviceToken, batch(smsEvent))
		path := "/v1/devices/" + p1.DeviceID + "/sms"
		c.call(404, "GET", path, u2, nil)
		messages := c.call(200, "GET", path, u1, nil)["messages"].([]any)
		if len(messages) != 1 || messages[0].(map[string]any)["complete"] != false {
			t.Fatal("partial SMS state incorrect")
		}
		sequence = 801
		smsEvent.Data = map[string]any{"message_id": message, "part": 1, "total": 2, "pdu": raw[30:]}
		c.call(200, "POST", "/v1/telemetry", p1.DeviceToken, batch(smsEvent))
		c.call(200, "POST", "/v1/telemetry", p1.DeviceToken, batch(smsEvent))
		messages = c.call(200, "GET", path, u1, nil)["messages"].([]any)
		if len(messages) != 1 || messages[0].(map[string]any)["text"] != "Привет" {
			t.Fatal("Unicode SMS reconstruction failed")
		}
	})

	t.Run("delete revokes and purges concurrent writes", func(t *testing.T) {
		p, err := s.Provision(ctx, "000000000003")
		if err != nil {
			t.Fatal(err)
		}
		c.call(200, "POST", "/v1/devices/claim", u1, claim(p))
		c.call(201, "POST", "/v1/devices/"+p.DeviceID+"/commands", u1, map[string]string{"text": "STATUS"})
		c.call(404, "DELETE", "/v1/devices/"+p.DeviceID, u2, nil)
		event := e
		event.Device = p.DeviceID
		c.call(200, "POST", "/v1/telemetry", p.DeviceToken, batch(event))
		var writers sync.WaitGroup
		for i := 0; i < 8; i++ {
			writers.Add(1)
			go func() {
				defer writers.Done()
				w := c.request("POST", "/v1/telemetry", p.DeviceToken, batch(event))
				if w.Code != 200 && w.Code != 401 {
					t.Errorf("concurrent ingest status %d", w.Code)
				}
			}()
		}
		c.call(204, "DELETE", "/v1/devices/"+p.DeviceID, u1, nil)
		writers.Wait()
		c.call(401, "POST", "/v1/telemetry", p.DeviceToken, batch(event))
		c.call(401, "GET", "/v1/device/commands/next", p.DeviceToken, nil)
		for _, name := range []string{"events", "device_challenges"} {
			count, err := s.DB.Collection(name).CountDocuments(ctx, bson.M{"device": p.DeviceID})
			if err != nil || count != 0 {
				t.Fatalf("data remains in %s", name)
			}
		}
		count, err := s.DB.Collection("devices").CountDocuments(ctx, bson.M{"_id": p.DeviceID})
		if err != nil || count != 0 {
			t.Fatal("device remains")
		}
	})

	c.call(401, "GET", "/v1/devices", p1.DeviceToken, nil)
	c.call(401, "POST", "/v1/telemetry", u1, batch(e))
	c.call(404, "GET", "/v1/devices/000000000001/position", u2, nil)
	c.call(404, "GET", "/v1/devices/000000000001/history", u2, nil)
	c.call(404, "GET", "/v1/devices/000000000001/position", u1, nil)
	c.call(400, "POST", "/v1/telemetry", p2.DeviceToken, batch(e))
	c.call(200, "POST", "/v1/telemetry", p1.DeviceToken, batch(e))
	c.call(200, "POST", "/v1/telemetry", p1.DeviceToken, batch(e, e))
	changed := sampleEvent(1, *e.UTC)
	changed.Data["latitude"] = 51.0
	c.call(409, "POST", "/v1/telemetry", p1.DeviceToken, batch(changed))
	count, err := s.DB.Collection("events").CountDocuments(ctx, bson.M{"device": p1.DeviceID, "type": "position"})
	if err != nil || count != 1 {
		t.Fatalf("dedup: %d %v", count, err)
	}
	old := sampleEvent(2, time.Now().UTC().Add(-72*time.Hour).Format(time.RFC3339))
	c.call(200, "POST", "/v1/telemetry", p1.DeviceToken, batch(old))
	pos := c.call(200, "GET", "/v1/devices/000000000001/position", u1, nil)
	if pos["seq"] != float64(1) {
		t.Fatal("late upload replaced latest position")
	}
	sameTime := sampleEvent(3, *e.UTC)
	c.call(200, "POST", "/v1/telemetry", p1.DeviceToken, batch(sameTime))
	q := url.Values{"from": {time.Now().UTC().Add(-96 * time.Hour).Format(time.RFC3339)}, "to": {time.Now().UTC().Format(time.RFC3339)}, "limit": {"1"}}
	var seqs []float64
	for i := 0; i < 4; i++ {
		result := c.call(200, "GET", "/v1/devices/000000000001/history?"+q.Encode(), u1, nil)
		for _, event := range result["events"].([]any) {
			seqs = append(seqs, event.(map[string]any)["seq"].(float64))
		}
		next := result["next_cursor"].(string)
		if next == "" {
			break
		}
		q.Set("cursor", next)
	}
	if fmt.Sprint(seqs) != "[2 1 3]" {
		t.Fatalf("pagination lost or repeated rows: %v", seqs)
	}
	c.call(400, "GET", "/v1/devices/000000000001/history?from=bad", u1, nil)
	invalid := sampleEvent(5, *e.UTC)
	invalid.Data["latitude"] = 100.0
	c.call(400, "POST", "/v1/telemetry", p1.DeviceToken, batch(sampleEvent(6, *e.UTC), invalid))
	count, err = s.DB.Collection("events").CountDocuments(ctx, bson.M{"seq": 6})
	if err != nil || count != 0 {
		t.Fatal("invalid batch was partially written")
	}
	nested := sampleEvent(7, *e.UTC)
	nested.Data["diagnostic"] = map[string]any{"voltage": 12.5}
	c.call(200, "POST", "/v1/telemetry", p1.DeviceToken, batch(nested))
	position := c.call(200, "GET", "/v1/devices/000000000001/position", u1, nil)
	if _, ok := position["data"].(map[string]any)["diagnostic"].(map[string]any); !ok {
		t.Fatal("nested JSON object changed shape")
	}
	concurrent := sampleEvent(4, *e.UTC)
	var wg sync.WaitGroup
	statuses := make(chan int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses <- c.request("POST", "/v1/telemetry", p1.DeviceToken, batch(concurrent)).Code
		}()
	}
	wg.Wait()
	close(statuses)
	for status := range statuses {
		if status != 200 {
			t.Fatalf("concurrent retry returned %d", status)
		}
	}
	count, err = s.DB.Collection("events").CountDocuments(ctx, bson.M{"_id": fmt.Sprintf("%s:%s:4", e.Device, e.Boot)})
	if err != nil || count != 1 {
		t.Fatalf("concurrent duplicate: %d %v", count, err)
	}
	// Recreate the API to verify sessions and ownership are persisted, not process-local.
	p3, err := s.Provision(ctx, "000000000003")
	if err != nil {
		t.Fatal(err)
	}
	c.call(200, "POST", "/v1/devices/claim", u1, claim(p3))
	if len(c.call(200, "GET", "/v1/devices", u1, nil)["devices"].([]any)) != 2 {
		t.Fatal("user cannot own multiple devices")
	}
	p4, err := s.Provision(ctx, "000000000004")
	if err != nil {
		t.Fatal(err)
	}
	claimStatuses := make(chan int, 2)
	for _, token := range []string{u1, u2} {
		wg.Add(1)
		go func(token string) {
			defer wg.Done()
			claimStatuses <- c.request("POST", "/v1/devices/claim", token, claim(p4)).Code
		}(token)
	}
	wg.Wait()
	close(claimStatuses)
	winners, losers := 0, 0
	for status := range claimStatuses {
		if status == 200 {
			winners++
		}
		if status == 409 {
			losers++
		}
	}
	if winners != 1 || losers != 1 {
		t.Fatalf("claim race: %d winners %d losers", winners, losers)
	}
	c.handler = NewAPI(s, nil)
	c.call(200, "GET", "/v1/devices", u1, nil)
	c.call(204, "POST", "/v1/auth/logout", u1, nil)
	c.call(401, "GET", "/v1/devices", u1, nil)
	_, err = s.DB.Collection("sessions").UpdateOne(ctx, bson.M{"_id": digest(u2)}, bson.M{"$set": bson.M{"expires_at": time.Now().Add(-time.Hour)}})
	if err != nil {
		t.Fatal(err)
	}
	c.call(401, "GET", "/v1/devices", u2, nil)
	for i := 0; i < 30; i++ {
		r := httptest.NewRequest("POST", "/v1/auth/login", strings.NewReader("{}"))
		r.RemoteAddr = "192.0.2.1:12345"
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		c.handler.ServeHTTP(w, r)
		if w.Code != 400 {
			t.Fatalf("invalid credential request: %d", w.Code)
		}
	}
	r := httptest.NewRequest("POST", "/v1/auth/login", strings.NewReader("{}"))
	r.RemoteAddr = "192.0.2.1:12345"
	r.Header.Set("X-Forwarded-For", "192.0.2.2")
	w := httptest.NewRecorder()
	c.handler.ServeHTTP(w, r)
	if w.Code != 429 {
		t.Fatalf("auth rate limit bypassed: %d", w.Code)
	}
}

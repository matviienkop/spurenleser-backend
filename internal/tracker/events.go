package tracker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

var devicePattern = regexp.MustCompile(`^[0-9a-f]{12}$`)
var bootPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var labelPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

type EventInput struct {
	Version  int            `json:"v"`
	Device   string         `json:"device"`
	Boot     string         `json:"boot"`
	Seq      *int64         `json:"seq"`
	UptimeMS *int64         `json:"uptime_ms"`
	UTC      *string        `json:"utc"`
	Source   string         `json:"source"`
	Type     string         `json:"type"`
	Data     map[string]any `json:"data"`
}

type Event struct {
	ID         string         `bson:"_id" json:"event_id"`
	Hash       string         `bson:"hash" json:"-"`
	Version    int            `bson:"v" json:"v"`
	Device     string         `bson:"device" json:"device"`
	Boot       string         `bson:"boot" json:"boot"`
	Seq        int64          `bson:"seq" json:"seq"`
	UptimeMS   int64          `bson:"uptime_ms" json:"uptime_ms"`
	RecordedAt *time.Time     `bson:"recorded_at" json:"recorded_at"`
	ReceivedAt time.Time      `bson:"received_at" json:"received_at"`
	Source     string         `bson:"source" json:"source"`
	Type       string         `bson:"type" json:"type"`
	Data       map[string]any `bson:"data" json:"data"`
}

func eventTime(value string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "20060102150405.999999999"} {
		if t, err := time.Parse(layout, value); err == nil {
			return t.UTC().Truncate(time.Millisecond), nil
		}
	}
	return time.Time{}, errors.New("invalid event time")
}

func normalize(in EventInput, device string, now time.Time) (Event, error) {
	bad := errors.New("invalid event")
	if in.Version != 1 || in.Device != device || !bootPattern.MatchString(in.Boot) ||
		in.Seq == nil || *in.Seq < 0 || in.UptimeMS == nil || *in.UptimeMS < 0 ||
		!labelPattern.MatchString(in.Source) || !labelPattern.MatchString(in.Type) || in.Data == nil {
		return Event{}, bad
	}
	data, err := json.Marshal(in.Data)
	if err != nil || len(data) > 8192 {
		return Event{}, bad
	}
	var recorded *time.Time
	if in.UTC != nil {
		t, err := eventTime(*in.UTC)
		if err != nil || t.Before(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)) || t.After(now.Add(5*time.Minute)) {
			return Event{}, bad
		}
		recorded = &t
	}
	if in.Type == "sms_part" {
		id, ok := in.Data["message_id"].(string)
		if !ok || len(id) != 64 || strings.Trim(id, "0123456789abcdef") != "" {
			return Event{}, bad
		}
		part, e1 := numberField(in.Data["part"])
		total, e2 := numberField(in.Data["total"])
		pdu, ok := in.Data["pdu"].(string)
		if e1 != nil || e2 != nil || total < 1 || total > 5 || part < 0 || part >= total || !ok || len(pdu) == 0 || len(pdu) > 120 || len(pdu)%2 != 0 || strings.Trim(pdu, "0123456789ABCDEF") != "" {
			return Event{}, bad
		}
	}
	if in.Type == "position" {
		lat, ok1 := in.Data["latitude"].(float64)
		lon, ok2 := in.Data["longitude"].(float64)
		valid, ok3 := in.Data["valid"].(bool)
		if recorded == nil || !ok1 || !ok2 || !ok3 || !valid || math.Abs(lat) > 90 || math.Abs(lon) > 180 {
			return Event{}, bad
		}
	}
	// Canonical JSON makes retransmission independent of object key order and spacing.
	canonical, err := json.Marshal(in)
	if err != nil {
		return Event{}, bad
	}
	return Event{
		ID: fmt.Sprintf("%s:%s:%d", device, in.Boot, *in.Seq), Hash: digest(string(canonical)),
		Version: in.Version, Device: device, Boot: in.Boot, Seq: *in.Seq, UptimeMS: *in.UptimeMS,
		RecordedAt: recorded, ReceivedAt: now, Source: in.Source, Type: in.Type, Data: in.Data,
	}, nil
}

func (a *API) ingest(w http.ResponseWriter, r *http.Request) {
	token := bearer(r, "dev_")
	if token == "" {
		problem(w, 401, "device_authentication_required")
		return
	}
	var d Device
	err := a.store.DB.Collection("devices").FindOne(r.Context(), bson.M{"token_hash": digest(token), "deleting": bson.M{"$ne": true}}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		problem(w, 401, "device_authentication_required")
		return
	}
	if err != nil {
		failed(w, "authenticate_device", err)
		return
	}
	if d.OwnerID == "" {
		problem(w, 403, "device_not_claimed")
		return
	}
	var batch struct {
		Events []EventInput `json:"events"`
	}
	if !body(w, r, &batch, 256*1024) {
		return
	}
	if len(batch.Events) == 0 || len(batch.Events) > 100 {
		problem(w, 400, "batch_size_1_to_100")
		return
	}
	events := make([]Event, 0, len(batch.Events))
	seen := map[string]string{}
	now := time.Now().UTC()
	for _, in := range batch.Events {
		event, err := normalize(in, d.ID, now)
		if err != nil {
			problem(w, 400, "invalid_event")
			return
		}
		if hash, ok := seen[event.ID]; ok {
			if hash != event.Hash {
				problem(w, 409, "event_identity_conflict")
				return
			}
			continue
		}
		seen[event.ID] = event.Hash
		events = append(events, event)
	}
	models := make([]mongo.WriteModel, 0, len(events))
	ids := make([]string, 0, len(events))
	for _, e := range events {
		models = append(models, mongo.NewUpdateOneModel().SetFilter(bson.M{"_id": e.ID, "hash": e.Hash}).SetUpdate(bson.M{"$setOnInsert": e}).SetUpsert(true))
		ids = append(ids, e.ID)
	}
	session, err := a.store.Client.StartSession()
	if err != nil {
		failed(w, "ingest_session", err)
		return
	}
	defer session.EndSession(r.Context())
	_, err = session.WithTransaction(r.Context(), func(ctx context.Context) (any, error) {
		result, err := a.store.DB.Collection("devices").UpdateOne(ctx, bson.M{"_id": d.ID, "token_hash": d.TokenHash, "deleting": bson.M{"$ne": true}}, bson.M{"$inc": bson.M{"write_revision": 1}})
		if err != nil {
			return nil, err
		}
		if result.MatchedCount == 0 {
			return nil, mongo.ErrNoDocuments
		}
		_, err = a.store.DB.Collection("events").BulkWrite(ctx, models, options.BulkWrite().SetOrdered(true))
		return nil, err
	})
	if errors.Is(err, mongo.ErrNoDocuments) {
		problem(w, 401, "device_authentication_required")
		return
	}
	if mongo.IsDuplicateKeyError(err) {
		problem(w, 409, "event_identity_conflict")
		return
	}
	if err != nil {
		failed(w, "ingest", err)
		return
	}
	reply(w, 200, map[string]any{"accepted": ids})
}

func (a *API) position(w http.ResponseWriter, r *http.Request) {
	if !a.owned(w, r) {
		return
	}
	var event Event
	err := a.store.DB.Collection("events").FindOne(r.Context(), bson.M{"device": r.PathValue("device"), "type": "position"},
		options.FindOne().SetSort(bson.D{{Key: "recorded_at", Value: -1}, {Key: "boot", Value: -1}, {Key: "seq", Value: -1}})).Decode(&event)
	if errors.Is(err, mongo.ErrNoDocuments) {
		problem(w, 404, "position_not_found")
		return
	}
	if err != nil {
		failed(w, "get_position", err)
		return
	}
	reply(w, 200, event)
}

type historyCursor struct {
	Device string    `json:"device"`
	At     time.Time `json:"at"`
	Boot   string    `json:"boot"`
	Seq    int64     `json:"seq"`
}

func (a *API) history(w http.ResponseWriter, r *http.Request) {
	if !a.owned(w, r) {
		return
	}
	q := r.URL.Query()
	from, err1 := time.Parse(time.RFC3339Nano, q.Get("from"))
	to, err2 := time.Parse(time.RFC3339Nano, q.Get("to"))
	if err1 != nil || err2 != nil || !to.After(from) || to.Sub(from) > 31*24*time.Hour {
		problem(w, 400, "invalid_range_max_31_days")
		return
	}
	limit := 500
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			problem(w, 400, "invalid_limit")
			return
		}
		limit = n
	}
	filter := bson.M{"device": r.PathValue("device"), "type": "position", "recorded_at": bson.M{"$gte": from, "$lt": to}}
	if encoded := q.Get("cursor"); encoded != "" {
		var c historyCursor
		bytes, err := base64.RawURLEncoding.DecodeString(encoded)
		if len(encoded) > 1024 || err != nil || json.Unmarshal(bytes, &c) != nil || c.Device != r.PathValue("device") || !bootPattern.MatchString(c.Boot) || c.Seq < 0 || c.At.IsZero() {
			problem(w, 400, "invalid_cursor")
			return
		}
		filter["$or"] = bson.A{
			bson.M{"recorded_at": bson.M{"$gt": c.At}},
			bson.M{"recorded_at": c.At, "boot": bson.M{"$gt": c.Boot}},
			bson.M{"recorded_at": c.At, "boot": c.Boot, "seq": bson.M{"$gt": c.Seq}},
		}
	}
	cur, err := a.store.DB.Collection("events").Find(r.Context(), filter,
		options.Find().SetSort(bson.D{{Key: "recorded_at", Value: 1}, {Key: "boot", Value: 1}, {Key: "seq", Value: 1}}).SetLimit(int64(limit+1)))
	if err != nil {
		failed(w, "history", err)
		return
	}
	defer cur.Close(r.Context())
	items := []Event{}
	if err = cur.All(r.Context(), &items); err != nil {
		failed(w, "history", err)
		return
	}
	next := ""
	if len(items) > limit {
		items = items[:limit]
		last := items[limit-1]
		bytes, _ := json.Marshal(historyCursor{Device: last.Device, At: *last.RecordedAt, Boot: last.Boot, Seq: last.Seq})
		next = base64.RawURLEncoding.EncodeToString(bytes)
	}
	reply(w, 200, map[string]any{"events": items, "next_cursor": next})
}

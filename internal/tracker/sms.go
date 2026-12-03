package tracker

import (
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/warthog618/sms"
	"github.com/warthog618/sms/encoding/tpdu"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

type SMSMessage struct {
	ID         string     `json:"id"`
	Sender     string     `json:"sender"`
	Text       string     `json:"text"`
	ReceivedAt time.Time  `json:"received_at"`
	SentAt     *time.Time `json:"sent_at,omitempty"`
	Part       int        `json:"part"`
	Total      int        `json:"total"`
	Complete   bool       `json:"complete"`
}

func decodeSMS(id string, parts []Event) SMSMessage {
	message := SMSMessage{ID: id, Text: "Сообщение ещё загружается", Part: 1, Total: 1}
	chunks := map[int]string{}
	total := 0
	for _, e := range parts {
		if message.ReceivedAt.IsZero() || e.ReceivedAt.Before(message.ReceivedAt) {
			message.ReceivedAt = e.ReceivedAt
		}
		// BSON numeric types vary between database and JSON input.
		part, err := numberField(e.Data["part"])
		if err != nil {
			continue
		}
		count, err := numberField(e.Data["total"])
		if err != nil || count < 1 || count > 5 || part < 0 || part >= count {
			continue
		}
		value, ok := e.Data["pdu"].(string)
		if !ok || len(value) > 120 {
			continue
		}
		if total != 0 && total != count {
			return message
		}
		total = count
		chunks[part] = value
	}
	if total == 0 || len(chunks) != total {
		return message
	}
	var encoded strings.Builder
	for i := 0; i < total; i++ {
		encoded.WriteString(chunks[i])
	}
	if digest(encoded.String()) != id {
		return message
	}
	raw, err := hex.DecodeString(encoded.String())
	message.Complete = true
	message.Text = "Неподдерживаемый формат SMS"
	if err != nil || len(raw) < 2 || int(raw[0])+1 >= len(raw) {
		return message
	}
	pdu, err := sms.Unmarshal(raw[1+int(raw[0]):])
	if err != nil {
		return message
	}
	message.Sender = pdu.OA.Number()
	sent := pdu.SCTS.Time
	message.SentAt = &sent
	text, err := sms.Decode([]*tpdu.TPDU{pdu})
	if err == nil {
		message.Text = string(text)
	}
	if total, part, _, ok := pdu.ConcatInfo(); ok {
		message.Total = total
		message.Part = part
	}
	return message
}
func numberField(value any) (int, error) {
	switch n := value.(type) {
	case int32:
		return int(n), nil
	case int64:
		return int(n), nil
	case float64:
		if n == float64(int(n)) {
			return int(n), nil
		}
	case int:
		return n, nil
	}
	return 0, fmt.Errorf("invalid integer")
}
func (a *API) listSMS(w http.ResponseWriter, r *http.Request) {
	if !a.owned(w, r) {
		return
	}
	device := r.PathValue("device")
	filter := bson.M{"device": device, "type": "sms_part"}
	pipeline := mongo.Pipeline{
		bson.D{{Key: "$match", Value: filter}},
		bson.D{{Key: "$group", Value: bson.M{"_id": "$data.message_id", "received_at": bson.M{"$min": "$received_at"}}}},
	}
	cursor := r.URL.Query().Get("before")
	if cursor != "" {
		at, err := time.Parse(time.RFC3339Nano, cursor)
		id := r.URL.Query().Get("id")
		if err != nil || len(id) != 64 {
			problem(w, 400, "invalid_cursor")
			return
		}
		pipeline = append(pipeline, bson.D{{Key: "$match", Value: bson.M{"$or": bson.A{bson.M{"received_at": bson.M{"$lt": at}}, bson.M{"received_at": at, "_id": bson.M{"$lt": id}}}}}})
	}
	pipeline = append(pipeline, bson.D{{Key: "$sort", Value: bson.D{{Key: "received_at", Value: -1}, {Key: "_id", Value: -1}}}}, bson.D{{Key: "$limit", Value: 21}})
	cur, err := a.store.DB.Collection("events").Aggregate(r.Context(), pipeline)
	if err != nil {
		failed(w, "list_sms", err)
		return
	}
	defer cur.Close(r.Context())
	var groups []struct {
		ID string    `bson:"_id"`
		At time.Time `bson:"received_at"`
	}
	if err = cur.All(r.Context(), &groups); err != nil {
		failed(w, "list_sms", err)
		return
	}
	more := len(groups) > 20
	if more {
		groups = groups[:20]
	}
	messages := []SMSMessage{}
	for _, group := range groups {
		rows, err := a.store.DB.Collection("events").Aggregate(r.Context(), mongo.Pipeline{
			bson.D{{Key: "$match", Value: bson.M{"device": device, "type": "sms_part", "data.message_id": group.ID}}},
			bson.D{{Key: "$group", Value: bson.M{"_id": "$data.part", "event": bson.M{"$first": "$$ROOT"}}}},
			bson.D{{Key: "$replaceRoot", Value: bson.M{"newRoot": "$event"}}},
			bson.D{{Key: "$limit", Value: 5}},
		})
		if err != nil {
			failed(w, "read_sms", err)
			return
		}
		var parts []Event
		err = rows.All(r.Context(), &parts)
		rows.Close(r.Context())
		if err != nil {
			failed(w, "read_sms", err)
			return
		}
		message := decodeSMS(group.ID, parts)
		message.ReceivedAt = group.At
		messages = append(messages, message)
	}
	sort.SliceStable(messages, func(i, j int) bool { return messages[i].ReceivedAt.After(messages[j].ReceivedAt) })
	next, id := "", ""
	if more {
		last := groups[len(groups)-1]
		next = last.At.Format(time.RFC3339Nano)
		id = last.ID
	}
	reply(w, 200, map[string]any{"messages": messages, "next_before": next, "next_id": id})
}

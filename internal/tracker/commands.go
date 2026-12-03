package tracker

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type DeviceCommand struct {
	ID         string     `bson:"id" json:"id"`
	Text       string     `bson:"text" json:"text"`
	State      string     `bson:"state" json:"state"`
	Result     string     `bson:"result,omitempty" json:"result,omitempty"`
	CreatedAt  time.Time  `bson:"created_at" json:"created_at"`
	FinishedAt *time.Time `bson:"finished_at,omitempty" json:"finished_at,omitempty"`
}

var remotePhone = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)
var remotePIN = regexp.MustCompile(`^[0-9]{6,8}$`)

func normalizeCommand(text string) string {
	parts := strings.Fields(text)
	if len(parts) == 0 {
		return ""
	}
	parts[0] = strings.ToUpper(parts[0])
	if parts[0] == "GET" && len(parts) == 2 {
		parts[1] = strings.ToUpper(parts[1])
	}
	if parts[0] == "SET" {
		for i := 1; i < len(parts); i += 2 {
			parts[i] = strings.ToUpper(parts[i])
			if i+1 < len(parts) && (parts[i] == "BT" || parts[i] == "ROAMING") {
				parts[i+1] = strings.ToUpper(parts[i+1])
			}
		}
	}
	return strings.Join(parts, " ")
}
func validRemoteCommand(text string) bool {
	switch text {
	case "STATUS", "LOC", "GET CONFIG", "GET NETWORK", "GET PHONES", "GET SETTINGS":
		return true
	}
	if len(text) >= 256 {
		return false
	}
	parts := strings.Fields(text)
	if len(parts) < 3 || len(parts)%2 != 1 || parts[0] != "SET" {
		return false
	}
	seen := map[string]bool{}
	for i := 1; i < len(parts); i += 2 {
		name, value := parts[i], parts[i+1]
		if seen[name] {
			return false
		}
		seen[name] = true
		for _, c := range value {
			if c < 33 || c > 126 {
				return false
			}
		}
		switch name {
		case "RECORD_INTERVAL", "SEND_INTERVAL":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 || n > 86400 {
				return false
			}
		case "OWNER":
			if !remotePhone.MatchString(value) {
				return false
			}
		case "PHONE2", "PHONE3", "PHONE4", "PHONE5":
			if value != "-" && !remotePhone.MatchString(value) {
				return false
			}
		case "PIN":
			if !remotePIN.MatchString(value) {
				return false
			}
		case "BT", "ROAMING":
			if value != "ON" && value != "OFF" {
				return false
			}
		case "APN":
			if len(value) > 63 || strings.ContainsAny(value, "\"\\") {
				return false
			}
		case "APN_USER", "APN_PASS":
			if len(value) > 31 {
				return false
			}
		case "SERVER":
			u, err := url.Parse(value)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(value) > 127 {
				return false
			}
		default:
			return false
		}
	}
	return true
}
func publicCommand(text string) string {
	parts := strings.Fields(text)
	if len(parts) > 0 && parts[0] == "SET" {
		for i := 1; i+1 < len(parts); i += 2 {
			if parts[i] == "PIN" || parts[i] == "APN_PASS" {
				parts[i+1] = "<hidden>"
			}
		}
	}
	return strings.Join(parts, " ")
}

type SettingsSnapshot struct {
	Result     string    `bson:"result" json:"result"`
	ReceivedAt time.Time `bson:"received_at" json:"received_at"`
	CommandID  string    `bson:"command_id" json:"command_id"`
}

func (a *API) commandDevice(w http.ResponseWriter, r *http.Request) *Device {
	token := bearer(r, "dev_")
	if token == "" {
		problem(w, 401, "device_authentication_required")
		return nil
	}
	var d Device
	err := a.store.DB.Collection("devices").FindOne(r.Context(), bson.M{"token_hash": digest(token), "deleting": bson.M{"$ne": true}}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		problem(w, 401, "device_authentication_required")
		return nil
	}
	if err != nil {
		failed(w, "authenticate_device", err)
		return nil
	}
	if d.OwnerID == "" {
		problem(w, 403, "device_not_claimed")
		return nil
	}
	return &d
}
func (a *API) enqueueCommand(w http.ResponseWriter, r *http.Request) {
	user := a.user(w, r)
	if user == "" {
		return
	}
	var input struct {
		Text string `json:"text"`
	}
	if !body(w, r, &input, 1024) {
		return
	}
	input.Text = normalizeCommand(input.Text)
	if !validRemoteCommand(input.Text) {
		problem(w, 400, "unsupported_command")
		return
	}
	_, err := a.store.DB.Collection("devices").UpdateOne(r.Context(), bson.M{"_id": r.PathValue("device"), "owner_id": user, "commands.31": bson.M{"$exists": true}}, bson.M{"$pull": bson.M{"commands": bson.M{"state": bson.M{"$ne": "queued"}}}})
	if err != nil {
		failed(w, "prune_command_history", err)
		return
	}
	command := DeviceCommand{ID: bson.NewObjectID().Hex(), Text: input.Text, State: "queued", CreatedAt: time.Now().UTC()}
	filter := bson.M{"_id": r.PathValue("device"), "owner_id": user, "deleting": bson.M{"$ne": true}, "commands.31": bson.M{"$exists": false}}
	if input.Text == "GET SETTINGS" {
		filter["commands"] = bson.M{"$not": bson.M{"$elemMatch": bson.M{"text": "GET SETTINGS", "state": "queued"}}}
	}
	result, err := a.store.DB.Collection("devices").UpdateOne(r.Context(), filter, bson.M{"$push": bson.M{"commands": command}})
	if err != nil {
		failed(w, "enqueue_command", err)
		return
	}
	if result.MatchedCount == 0 {
		if input.Text == "GET SETTINGS" {
			var existing struct {
				Commands []DeviceCommand `bson:"commands"`
			}
			err := a.store.DB.Collection("devices").FindOne(r.Context(), bson.M{"_id": r.PathValue("device"), "owner_id": user, "deleting": bson.M{"$ne": true}}).Decode(&existing)
			if err == nil {
				for _, item := range existing.Commands {
					if item.Text == "GET SETTINGS" && item.State == "queued" {
						reply(w, 201, item)
						return
					}
				}
			}
		}
		problem(w, 409, "device_unavailable_or_command_history_full")
		return
	}
	command.Text = publicCommand(command.Text)
	reply(w, 201, command)
}
func (a *API) listCommands(w http.ResponseWriter, r *http.Request) {
	user := a.user(w, r)
	if user == "" {
		return
	}
	var d struct {
		Commands []DeviceCommand   `bson:"commands"`
		Settings *SettingsSnapshot `bson:"settings"`
	}
	err := a.store.DB.Collection("devices").FindOne(r.Context(), bson.M{"_id": r.PathValue("device"), "owner_id": user}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		problem(w, 404, "device_not_found")
		return
	}
	if err != nil {
		failed(w, "list_commands", err)
		return
	}
	if d.Commands == nil {
		d.Commands = []DeviceCommand{}
	}
	for i := range d.Commands {
		d.Commands[i].Text = publicCommand(d.Commands[i].Text)
	}
	reply(w, 200, map[string]any{"commands": d.Commands, "settings": d.Settings})
}
func (a *API) pollCommand(w http.ResponseWriter, r *http.Request) {
	d := a.commandDevice(w, r)
	if d == nil {
		return
	}
	var record struct {
		Commands []DeviceCommand `bson:"commands"`
	}
	err := a.store.DB.Collection("devices").FindOne(r.Context(), bson.M{"_id": d.ID, "token_hash": d.TokenHash, "deleting": bson.M{"$ne": true}}, options.FindOne().SetProjection(bson.M{"commands": 1})).Decode(&record)
	if err != nil {
		problem(w, 401, "device_authentication_required")
		return
	}
	for _, command := range record.Commands {
		if command.State == "queued" {
			reply(w, 200, command)
			return
		}
	}
	w.WriteHeader(204)
}
func (a *API) acknowledgeCommand(w http.ResponseWriter, r *http.Request) {
	d := a.commandDevice(w, r)
	if d == nil {
		return
	}
	var input struct {
		Result string `json:"result"`
	}
	if !body(w, r, &input, 2048) {
		return
	}
	if len(input.Result) == 0 || len(input.Result) > 1024 {
		problem(w, 400, "invalid_result")
		return
	}
	state := "failed"
	if strings.HasPrefix(input.Result, "OK") {
		state = "completed"
	}
	filter := bson.M{"_id": d.ID, "token_hash": d.TokenHash, "deleting": bson.M{"$ne": true}, "commands": bson.M{"$elemMatch": bson.M{"id": r.PathValue("command"), "state": "queued"}}}
	var pending struct {
		Commands []DeviceCommand `bson:"commands"`
	}
	if err := a.store.DB.Collection("devices").FindOne(r.Context(), filter).Decode(&pending); err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		failed(w, "read_command", err)
		return
	}
	values := bson.M{"commands.$.state": state, "commands.$.result": input.Result, "commands.$.finished_at": time.Now().UTC()}
	for _, command := range pending.Commands {
		if command.ID == r.PathValue("command") {
			values["commands.$.text"] = publicCommand(command.Text)
		}
	}
	if state == "completed" && strings.HasPrefix(input.Result, "OK settings=1 ") {
		values["settings"] = SettingsSnapshot{input.Result, time.Now().UTC(), r.PathValue("command")}
	}
	result, err := a.store.DB.Collection("devices").UpdateOne(r.Context(), filter, bson.M{"$set": values})
	if err != nil {
		failed(w, "acknowledge_command", err)
		return
	}
	if result.MatchedCount == 0 {
		err = a.store.DB.Collection("devices").FindOne(r.Context(), bson.M{"_id": d.ID, "token_hash": d.TokenHash, "deleting": bson.M{"$ne": true}, "commands": bson.M{"$elemMatch": bson.M{"id": r.PathValue("command"), "result": input.Result}}}).Err()
		if err != nil {
			problem(w, 409, "command_not_pending")
			return
		}
	}
	w.WriteHeader(204)
}

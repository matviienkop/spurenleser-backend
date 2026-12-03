package tracker

import (
	"encoding/json"
	"testing"
	"time"
)

func sampleEvent(seq int64, at string) EventInput {
	uptime := seq * 10000
	return EventInput{Version: 1, Device: "000000000001", Boot: "0123456789abcdef0123456789abcdef", Seq: &seq, UptimeMS: &uptime, UTC: &at,
		Source: "gnss", Type: "position", Data: map[string]any{"latitude": float64(50), "longitude": float64(20), "valid": true}}
}

func TestFirmwareEventTimes(t *testing.T) {
	for _, v := range []string{"20261203123456.123", "2026-12-03T12:34:56.123Z", "2026-12-03T13:34:56.123+01:00"} {
		got, err := eventTime(v)
		if err != nil || got.Format(time.RFC3339Nano) != "2026-12-03T12:34:56.123Z" {
			t.Fatalf("parse %s: %v %v", v, got, err)
		}
	}
}

func TestEventValidation(t *testing.T) {
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	cases := map[string]func(*EventInput){
		"foreign device":   func(e *EventInput) { e.Device = "000000000002" },
		"missing sequence": func(e *EventInput) { e.Seq = nil },
		"missing uptime":   func(e *EventInput) { e.UptimeMS = nil },
		"invalid boot":     func(e *EventInput) { e.Boot = "bad" },
		"unknown version":  func(e *EventInput) { e.Version = 2 },
		"no position time": func(e *EventInput) { e.UTC = nil },
		"invalid latitude": func(e *EventInput) { e.Data["latitude"] = 91.0 },
		"invalid fix":      func(e *EventInput) { e.Data["valid"] = false },
		"future time":      func(e *EventInput) { s := "2027-01-01T00:00:00Z"; e.UTC = &s },
	}
	for name, modify := range cases {
		t.Run(name, func(t *testing.T) {
			e := sampleEvent(1, "20261203123456.123")
			modify(&e)
			if _, err := normalize(e, "000000000001", now); err == nil {
				t.Fatal("accepted invalid event")
			}
		})
	}
	e := sampleEvent(0, "20261203123456.123")
	e.Type = "boot"
	e.Source = "device"
	e.UTC = nil
	e.Data = map[string]any{"firmware": "0.2.5"}
	if _, err := normalize(e, e.Device, now); err != nil {
		t.Fatal(err)
	}
}

func TestCanonicalEventHash(t *testing.T) {
	e := sampleEvent(1, "20261203123456.123")
	raw, _ := json.Marshal(e)
	var copy EventInput
	if err := json.Unmarshal(raw, &copy); err != nil {
		t.Fatal(err)
	}
	a, err := normalize(e, e.Device, time.Now().Add(365*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	b, err := normalize(copy, e.Device, time.Now().Add(366*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if a.Hash != b.Hash || a.ID != b.ID {
		t.Fatal("retry changed event identity")
	}
}

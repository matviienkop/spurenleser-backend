package tracker

import (
	"strings"
	"testing"
	"time"
)

func TestSMSDecodingAndInterruptedDelivery(t *testing.T) {
	pdu := "00000B912120550521F30008621220210000000C041F04400438043204350442"
	id := digest(pdu)
	parts := []Event{{ReceivedAt: time.Now(), Data: map[string]any{"part": int32(0), "total": int32(2), "pdu": pdu[:30]}}}
	if decodeSMS(id, parts).Complete {
		t.Fatal("partial upload presented as complete")
	}
	parts = append(parts, Event{Data: map[string]any{"part": int32(1), "total": int32(2), "pdu": pdu[30:]}})
	message := decodeSMS(id, parts)
	if !message.Complete || message.Sender != "+12025550123" || message.Text != "Привет" {
		t.Fatalf("incorrect decoded SMS: %+v", message)
	}
	parts = append(parts, parts[0])
	if decodeSMS(id, parts).Text != "Привет" {
		t.Fatal("retry changed message")
	}
	if decodeSMS(strings.Repeat("0", 64), parts).Complete {
		t.Fatal("corrupt data accepted")
	}
}

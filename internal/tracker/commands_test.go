package tracker

import (
	"strings"
	"testing"
)

func TestRemoteSettingsValidation(t *testing.T) {
	command := normalizeCommand("set apn MyAPN apn_user CaseUser apn_pass SecretCase bt on")
	if command != "SET APN MyAPN APN_USER CaseUser APN_PASS SecretCase BT ON" || !validRemoteCommand(command) {
		t.Fatal("setting values lost their case")
	}
	for _, text := range []string{"GET SETTINGS", "GET PHONES", "SET RECORD_INTERVAL 30 SEND_INTERVAL 120", "SET OWNER +12025550123 PIN 87654321 PHONE2 -", "SET SERVER https://example.test/Api ROAMING OFF"} {
		if !validRemoteCommand(text) {
			t.Errorf("valid command rejected: %s", text)
		}
	}
	for _, text := range []string{"GET BLEKEY", "SET BLE_KEY 001122", "SET SEND_INTERVAL 0", "SET BT MAYBE", "SET PIN abcdef", "SET APN a APN b", "SET SERVER http://example.test", "SET SERVER https://user:pass@example.test", "SET UNKNOWN value"} {
		if validRemoteCommand(text) {
			t.Errorf("invalid command accepted: %s", text)
		}
	}
	redacted := publicCommand("SET PIN 87654321 APN_PASS SecretCase APN MyAPN")
	if strings.Contains(redacted, "87654321") || strings.Contains(redacted, "SecretCase") || !strings.Contains(redacted, "MyAPN") {
		t.Fatal("incorrect secret redaction")
	}
}

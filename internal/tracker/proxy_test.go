package tracker

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestProxyClientIP(t *testing.T) {
	for _, tc := range []struct{ peer, header, want string }{
		{"192.168.1.16:123", "203.0.113.1", "203.0.113.1:0"},
		{"192.168.1.17:123", "203.0.113.1", "192.168.1.17:123"},
		{"192.168.1.16:123", "bad, 203.0.113.1", "192.168.1.16:123"},
		{"192.168.1.16:123", "2001:db8::1", "[2001:db8::1]:0"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.peer
		r.Header.Set("X-Tracker-Client-IP", tc.header)
		ProxyClientIP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.RemoteAddr != tc.want {
				t.Errorf("got %s, want %s", r.RemoteAddr, tc.want)
			}
		}), netip.MustParseAddr("192.168.1.16")).ServeHTTP(httptest.NewRecorder(), r)
	}
}

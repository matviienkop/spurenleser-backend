package tracker

import (
	"net"
	"net/http"
	"net/netip"
)

// Caddy overwrites this header; only its configured network peer may supply it.
func ProxyClientIP(next http.Handler, proxy netip.Addr) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, _, err := net.SplitHostPort(r.RemoteAddr)
		addr, parseErr := netip.ParseAddr(peer)
		if err == nil && parseErr == nil && addr.Unmap() == proxy.Unmap() {
			if client, err := netip.ParseAddr(r.Header.Get("X-Tracker-Client-IP")); err == nil {
				r = r.Clone(r.Context())
				r.RemoteAddr = net.JoinHostPort(client.String(), "0")
			}
		}
		next.ServeHTTP(w, r)
	})
}

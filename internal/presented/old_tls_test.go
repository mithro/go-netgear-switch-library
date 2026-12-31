package presented

import (
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
)

// What Go leaves out by default works on the one client that allows it, except RC4.
func TestAllowOldTLS(t *testing.T) {
	for _, tt := range []struct {
		suite    uint16
		old, new bool // reached with and without AllowOldTLS
	}{
		{tls.TLS_RSA_WITH_AES_128_CBC_SHA, true, false},
		{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, true, false},
		{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, true, false},
		{tls.TLS_RSA_WITH_RC4_128_SHA, false, false},
	} {
		server := httptest.NewUnstartedServer(http.NotFoundHandler())
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10, CipherSuites: []uint16{tt.suite}}
		server.StartTLS()
		for allow, want := range map[bool]bool{true: tt.old, false: tt.new} {
			config := &tls.Config{InsecureSkipVerify: true}
			if allow {
				AllowOldTLS(config)
			}
			conn, err := tls.Dial("tcp", server.Listener.Addr().String(), config)
			if (err == nil) != want {
				t.Errorf("%s, allowed %v: %v", tls.CipherSuiteName(tt.suite), allow, err)
			}
			if err == nil {
				_ = conn.Close()
			}
		}
		server.Close()
	}
}

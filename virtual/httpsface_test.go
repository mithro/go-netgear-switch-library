package virtual

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"
)

// HTTPS serves the same web UI as HTTP, and hangs up while it is off.
func TestHTTPSFaceServesTheWebPages(t *testing.T) {
	given, err := selfSigned("given.example")
	if err != nil {
		t.Fatal(err)
	}
	vsw, err := NewVirtualSwitch("m4300-24x", WithHTTPSCertificate(*given))
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // the fake's own
	}}
	get := func(scheme string, port int) (string, *tls.ConnectionState, error) {
		resp, err := client.Get(fmt.Sprintf("%s://%s:%d/", scheme, vsw.Host, port))
		if err != nil {
			return "", nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		return string(body), resp.TLS, err
	}
	plain, _, err := get("http", vsw.HTTPPort)
	if err != nil {
		t.Fatal(err)
	}
	secure, state, err := get("https", vsw.HTTPSPort)
	if err != nil || secure != plain || plain == "" {
		t.Fatalf("https: %d bytes, %v; http: %d bytes", len(secure), err, len(plain))
	}
	if string(state.PeerCertificates[0].Raw) != string(given.Certificate[0]) {
		t.Error("another certificate than the given one")
	}
	set := func(on bool) {
		vsw.State.LockState()
		https := vsw.State.Services["https"]
		https.Enabled = on
		vsw.State.Services["https"] = https
		vsw.State.UnlockState()
	}
	set(false)
	if _, _, err := get("https", vsw.HTTPSPort); err == nil {
		t.Error("answered while HTTPS is off")
	}
	set(true)
	if _, _, err := get("https", vsw.HTTPSPort); err != nil {
		t.Errorf("after HTTPS was turned on again: %v", err)
	}
	if err := vsw.Stop(); err != nil {
		t.Errorf("Stop: %v", err)
	}
	if vsw.HTTPSPort != 0 {
		t.Errorf("HTTPSPort = %d after Stop", vsw.HTTPSPort)
	}
}

// The web page of the M4300-24X shows "TLS Version 1.2" and offers no other.
func TestM4300SpeaksNothingOlderThanTLS12(t *testing.T) {
	vsw, err := NewVirtualSwitch("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vsw.Stop() }()
	for version, want := range map[uint16]bool{tls.VersionTLS10: false, tls.VersionTLS11: false, tls.VersionTLS12: true} {
		conn, err := tls.Dial("tcp", fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPSPort), &tls.Config{
			InsecureSkipVerify: true, MinVersion: version, MaxVersion: version, //nolint:gosec // on purpose
		})
		if (err == nil) != want {
			t.Errorf("%s: %v, want an answer: %v", tls.VersionName(version), err, want)
		}
		if err == nil {
			_ = conn.Close()
		}
	}
}

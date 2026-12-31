package virtual

import (
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/webui"
)

// answers reports whether a new client on port gets more than a hang-up. Telnet and SSH
// speak first; the web server is asked for a page.
func answers(t *testing.T, sw *VirtualSwitch, port int) bool {
	t.Helper()
	conn, err := net.Dial("tcp", net.JoinHostPort(sw.Host, strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck // only read
	if port == sw.HTTPPort {
		_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, _ := conn.Read(make([]byte, 1))
	return n > 0
}

func TestAServiceThatIsTurnedOffStopsAnswering(t *testing.T) {
	for _, off := range []bool{false, true} { // whether it is off when the fake starts
		sw, err := NewVirtualSwitch("m4300-24x")
		if err != nil {
			t.Fatal(err)
		}
		set := func(service string, on bool) {
			sw.State.LockState()
			defer sw.State.UnlockState()
			sim := sw.State.Services[service]
			sim.Enabled = on
			sw.State.Services[service] = sim
		}
		for _, service := range []string{"http", "ssh", "telnet"} {
			set(service, !off)
		}
		if err := sw.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sw.Stop() })
		for service, port := range map[string]int{"http": sw.HTTPPort, "ssh": sw.SSHPort, "telnet": sw.TelnetPort} {
			if !answers(t, sw, port) {
				t.Errorf("%s does not answer, off at the start: %t", service, off)
			}
			set(service, true)
			if !answers(t, sw, port) {
				t.Errorf("%s is on and does not answer", service)
			}
			set(service, false)
			if answers(t, sw, port) {
				t.Errorf("%s is off and answers", service)
			}
			set(service, true)
			if !answers(t, sw, port) {
				t.Errorf("%s is on again and does not answer", service)
			}
		}
	}
}

// Turned on and off again with no client in between, it is off like any other.
func TestAServiceThatWasOffAtTheStartIsOffAfterItWasOn(t *testing.T) {
	sw := startVirtualSwitch(t, "gsm7252ps")
	turn := func(on bool) {
		sw.State.LockState()
		defer sw.State.UnlockState()
		telnet := sw.State.Services["telnet"]
		telnet.Enabled = on
		sw.State.Services["telnet"] = telnet
	}
	turn(false)
	if !answers(t, sw, sw.TelnetPort) {
		t.Error("telnet, off since the start, does not answer")
	}
	turn(true)
	turn(false)
	if answers(t, sw, sw.TelnetPort) {
		t.Error("telnet was turned off and answers")
	}
}

// The models whose fake refuses pages without a login are not counted.
func TestWebRequestsWithoutALoginAreCounted(t *testing.T) {
	for _, key := range []string{"gsm7252ps", "gsm7228ps", "m4300-24x", "m4300-16x", "gs305ep", "gs105pe", "gs110emx"} {
		sw := startVirtualSwitch(t, key)
		spec := *webui.HTTPSpecs[key]
		spec.Secure = false // HTTPPort is plain HTTP
		address := net.JoinHostPort(sw.Host, strconv.Itoa(sw.HTTPPort))
		send := func(method, path, contentType, cookie string) {
			t.Helper()
			req, _ := http.NewRequest(method, "http://"+address+path, http.NoBody)
			req.Header.Set("Referer", "http://"+address+"/")
			req.Header.Set("Origin", "http://"+address)
			req.Header.Set("Content-Type", contentType)
			if cookie != "" {
				req.AddCookie(&http.Cookie{Name: spec.CookieName, Value: cookie})
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("%s: %v", key, err)
			}
			_ = resp.Body.Close()
		}
		want := 0
		counted := func(what string, n int) {
			t.Helper()
			if spec.CookieName != "" {
				want += n
			}
			if got := sw.Received().WithoutLogin; got != want {
				t.Errorf("%s: %d counted after %s, want %d", key, got, what, want)
			}
		}
		const form = "application/x-www-form-urlencoded"
		send(http.MethodGet, spec.LoginPath, "", "")
		counted("the login page", 0)
		send(http.MethodGet, spec.DashboardPath, "", "")
		counted("a page", 1)
		send(http.MethodPost, spec.DashboardPath, form, "")
		counted("a form", 1)
		if spec.CertUploadPath != "" {
			send(http.MethodPost, spec.CertUploadPath, "multipart/form-data; boundary=x", "")
			counted("a certificate", 1)
		}
		if spec.CookieName != "" {
			send(http.MethodGet, spec.DashboardPath, "", "of-another-session")
			counted("a page with a dead session", 1)
		}
		client := webui.NewHTTPClient(address, "password", &spec)
		if _, err := client.GetPage(t.Context(), spec.DashboardPath); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		counted("a page after a login", 0)
	}
}

func TestEachWebLoginGetsItsOwnCookie(t *testing.T) {
	face := NewHTTPFace(SeedGSM7252PS(), webui.HTTPSpecs["gsm7252ps"], "password", "127.0.0.1")
	if a, b := face.newCookie(), face.newCookie(); a == b {
		t.Errorf("both are %q", a)
	}
}

func TestAModelThatNobodyRecordedRefusesToAnswer(t *testing.T) {
	for _, key := range []string{"m7300", "xs748t"} {
		state := BuildState(key)
		if !state.nothingKnown() {
			t.Errorf("%s has data", key)
		}
		state.Ports[1] = NewPortSim("1/0/1", true, true, 1000)
		if state.nothingKnown() {
			t.Errorf("%s refuses although a test filled it", key)
		}
	}
	if BuildState("gs728tpp").turnedOff("https") {
		t.Error("a service of which the model shows nothing counts as off")
	}
	if NewState("gsm7252ps").nothingKnown() {
		t.Error("a blank gsm7252ps refuses, though its seed is known")
	}
}

func TestAWebLoginToAnS3300SavesTheConfiguration(t *testing.T) {
	for key, saves := range map[string]bool{"gsm7228ps": true, "gsm7252ps": false} {
		for _, password := range []string{"password", "wrong"} {
			sw, err := NewVirtualSwitch(key)
			if err != nil {
				t.Fatal(err)
			}
			sw.State.Ports[1].Admin = !sw.State.Ports[1].Admin
			if err := sw.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = sw.Stop() })
			client := webui.NewHTTPClient(net.JoinHostPort(sw.Host, strconv.Itoa(sw.HTTPPort)), password, webui.HTTPSpecs[key])
			if err := client.Login(t.Context()); (err == nil) != (password == "password") {
				t.Fatalf("%s with %q: %v", key, password, err)
			}
			sw.State.LockState()
			unsaved := sw.State.Unsaved()
			sw.State.UnlockState()
			if want := !saves || password == "wrong"; unsaved != want {
				t.Errorf("%s after a login with %q: unsaved %t, want %t", key, password, unsaved, want)
			}
		}
	}
}

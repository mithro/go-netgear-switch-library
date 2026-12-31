package virtual

import (
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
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

// The models whose fake refuses pages without a login are not counted.
func TestWebRequestsWithoutALoginAreCounted(t *testing.T) {
	for _, key := range []string{"gsm7252ps", "gsm7228ps", "m4300-24x", "gs305ep", "gs105pe", "gs110emx"} {
		sw, err := NewVirtualSwitch(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := sw.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sw.Stop() })
		base := "http://" + net.JoinHostPort(sw.Host, strconv.Itoa(sw.HTTPPort))
		jar, _ := cookiejar.New(nil)
		client := &http.Client{Jar: jar}
		get := func(path string) {
			req, _ := http.NewRequest(http.MethodGet, base+path, http.NoBody)
			req.Header.Set("Referer", base+"/")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
		}
		get(sw.httpFace.spec.LoginPath)
		if n := sw.Received().WithoutLogin; n != 0 {
			t.Errorf("%s: the login page counted as %d", key, n)
		}
		want := 0
		if cookie := sw.httpFace.spec.CookieName; cookie != "" {
			want = 1
		}
		get(sw.httpFace.spec.DashboardPath)
		if n := sw.Received().WithoutLogin; n != want {
			t.Errorf("%s: %d counted without a login, want %d", key, n, want)
		}
		u, _ := url.Parse(base)
		jar.SetCookies(u, []*http.Cookie{{Name: sw.httpFace.spec.CookieName, Value: "virtualsid"}})
		get(sw.httpFace.spec.DashboardPath)
		if n := sw.Received().WithoutLogin; n != want {
			t.Errorf("%s: %d counted after a login, want still %d", key, n, want)
		}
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
	if BuildState("gs728tpp").serviceOff("https") {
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

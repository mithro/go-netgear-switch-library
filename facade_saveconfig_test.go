package netgearswitch_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func saveRequests(vsw *virtual.VirtualSwitch) int {
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	return vsw.State.SaveConfig.Requests
}

func TestFacadeSaveConfig(t *testing.T) {
	for _, key := range []string{"gsm7252ps", "gsm7228ps"} {
		t.Run(key, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), facadeTestTimeout)
			defer cancel()
			vsw := startVirtualSwitch(t, key)
			vsw.State.LockState()
			vsw.State.SaveConfig.InProcess = 2 * time.Second // long enough to be seen on a busy machine
			vsw.State.UnlockState()

			got, err := writableFacadeFor(t, vsw, key).SaveConfig(ctx, netgearswitch.Write{})
			if err != nil {
				t.Fatal(err)
			}
			if !got.Confirmed || got.ModelKey != key || got.WriteVerified {
				t.Errorf("result %+v, want confirmed and not verified on hardware", got)
			}
			if n := saveRequests(vsw); n != 1 {
				t.Errorf("%d save requests reached the switch, want 1", n)
			}
		})
	}
}

func TestFacadeSaveConfigTimeoutsOption(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	vsw.State.LockState()
	vsw.State.SaveConfig.StatusOnSave = netgearswitch.SaveInProcess
	vsw.State.UnlockState()
	timeouts := netgearswitch.DefaultSaveConfigTimeouts()
	timeouts.Timeout = 100 * time.Millisecond

	got, err := writableFacadeFor(t, vsw, "gsm7252ps").SaveConfig(context.Background(), netgearswitch.Write{},
		netgearswitch.WithSaveConfigTimeouts(timeouts))
	var verr *netgearswitch.WriteVerificationError
	if !errors.As(err, &verr) || !strings.Contains(err.Error(), "within 0.1s") {
		t.Errorf("result %+v, error %v; want a timeout after 0.1s", got, err)
	}
}

// A backend without a save refuses; it is never sent over SNMP.
func TestFacadeSaveConfigRefusesOtherBackends(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	backend := netgearswitch.BackendHTTP
	_, err := writableFacadeFor(t, vsw, "gsm7252ps").SaveConfig(context.Background(), netgearswitch.Write{Backend: &backend})
	if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), "SNMP (GSM7252PS and S3300) and the command line only") {
		t.Errorf("web: error = %v, want a refusal that says what can save", err)
	}
	if n := saveRequests(vsw); n != 0 {
		t.Errorf("%d save requests reached the switch, want none", n)
	}

	plus := startVirtualSwitch(t, "gs110emx")
	_, err = nsdpFacadeFor(t, plus, "gs110emx", withNSDPPassword("unused")).SaveConfig(context.Background(), netgearswitch.Write{})
	if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || strings.Contains(err.Error(), "request another") {
		t.Errorf("gs110emx: error = %v, want a refusal that names no other backend", err)
	}
}

// saveByCLI starts a fake with an unsaved change, and returns a Switch for its command line.
func saveByCLI(t *testing.T, key string, prepare func(*virtual.SaveConfigSim)) (*virtual.VirtualSwitch, *netgearswitch.Switch) {
	t.Helper()
	vsw := startVirtualSwitch(t, key)
	vsw.State.LockState()
	vsw.State.Hostname = "changed"
	if prepare != nil {
		prepare(&vsw.State.SaveConfig)
	}
	vsw.State.UnlockState()
	m, err := netgearswitch.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	sw, err := netgearswitch.New(m, vsw.Host, netgearswitch.WithCLIPassword("password"),
		netgearswitch.WithSSHPort(max(vsw.SSHPort, 1)), netgearswitch.WithTelnetPort(vsw.TelnetPort))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Close() })
	return vsw, sw
}

func unsaved(vsw *virtual.VirtualSwitch) bool {
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	return vsw.State.Unsaved()
}

func TestFacadeSaveConfigOverTheCommandLine(t *testing.T) {
	for _, key := range []string{"gsm7252ps", "gsm7228ps", "m4300-24x", "m4300-16x"} {
		for _, backend := range []netgearswitch.Backend{netgearswitch.BackendSSH, netgearswitch.BackendTelnet} {
			if key == "gsm7228ps" && backend == netgearswitch.BackendSSH {
				continue
			}
			t.Run(key+" "+string(backend), func(t *testing.T) {
				t.Parallel()
				vsw, sw := saveByCLI(t, key, nil)
				got, err := sw.SaveConfig(t.Context(), netgearswitch.Write{Backend: &backend})
				if err != nil || got.Said != "Configuration Saved!" || got.Confirmed != (key == "gsm7228ps") || got.WriteVerified || (got.Unconfirmed == "") != got.Confirmed {
					t.Errorf("%+v, %v", got, err)
				}
				if unsaved(vsw) || saveRequests(vsw) != 0 {
					t.Errorf("unsaved %v, %d requests over SNMP", unsaved(vsw), saveRequests(vsw))
				}
			})
		}
	}
}

// The M4300s have no save over their default backend, and the error says what has.
func TestFacadeSaveConfigNamesTheBackendsOfAnM4300(t *testing.T) {
	for _, key := range []string{"m4300-24x", "m4300-16x"} {
		vsw, sw := saveByCLI(t, key, nil)
		_, err := sw.SaveConfig(t.Context(), netgearswitch.Write{})
		if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.HasSuffix(err.Error(), "; request another backend (ssh, telnet)") || !unsaved(vsw) {
			t.Errorf("%s: %v", key, err)
		}
	}
}

func TestFacadeSaveConfigFailuresOverTheCommandLine(t *testing.T) {
	ssh := netgearswitch.BackendSSH
	for _, key := range []string{"gsm7252ps", "m4300-24x"} {
		var verify *netgearswitch.WriteVerificationError
		vsw, sw := saveByCLI(t, key, func(c *virtual.SaveConfigSim) { c.Refuse = true })
		_, err := sw.SaveConfig(t.Context(), netgearswitch.Write{Backend: &ssh})
		if !errors.As(err, &verify) || !strings.Contains(err.Error(), "was NOT saved") || !unsaved(vsw) {
			t.Errorf("%s: %v", key, err)
		}
		_, sw = saveByCLI(t, key, func(c *virtual.SaveConfigSim) { c.Answer = "Something else" })
		if _, err = sw.SaveConfig(t.Context(), netgearswitch.Write{Backend: &ssh}); !errors.As(err, &verify) || !strings.Contains(err.Error(), "NOT KNOWN") {
			t.Errorf("%s: %v", key, err)
		}
	}
}

// The fake says more after "Configuration Saved!", and its log has the line all the same.
func TestFacadeSaveConfigWithMoreAfterSaved(t *testing.T) {
	telnet := netgearswitch.BackendTelnet
	for _, key := range []string{"gsm7252ps", "gsm7228ps", "m4300-24x", "m4300-16x"} {
		_, sw := saveByCLI(t, key, func(c *virtual.SaveConfigSim) {
			c.Answer, c.Logs = "Configuration Saved!\n\nFlash write failed on unit 2", true
		})
		got, err := sw.SaveConfig(t.Context(), netgearswitch.Write{Backend: &telnet})
		if err != nil || got.Confirmed || !strings.Contains(got.Unconfirmed, "Flash write failed on unit 2") || got.AlsoSaid != "Flash write failed on unit 2" {
			t.Errorf("%s: %+v, %v", key, got, err)
		}
	}
}

// A question about something else gets no answer, and the next call uses a new session.
func TestFacadeSaveConfigLeavesAnotherQuestionOpen(t *testing.T) {
	telnet := netgearswitch.BackendTelnet
	vsw, sw := saveByCLI(t, "m4300-24x", func(c *virtual.SaveConfigSim) { c.Question = "Erase the backup configuration? (y/n) " })
	_, err := sw.SaveConfig(t.Context(), netgearswitch.Write{Backend: &telnet})
	if err == nil || !strings.Contains(err.Error(), "NOT KNOWN") || !strings.Contains(err.Error(), "Erase the backup configuration? (y/n)") || !unsaved(vsw) {
		t.Errorf("%v, unsaved %v", err, unsaved(vsw))
	}
	vsw.State.LockState()
	vsw.State.SaveConfig.Question = ""
	vsw.State.UnlockState()
	if _, err := sw.SaveConfig(t.Context(), netgearswitch.Write{Backend: &telnet}); err != nil || unsaved(vsw) {
		t.Errorf("afterwards: %v", err)
	}
}

// Others choose what is in the log. A copy of the prompt in it must not block every save,
// nor confirm one.
func TestFacadeSaveConfigWithThePromptInTheLog(t *testing.T) {
	const line = "<14> Aug  3 02:21:02 sw UNITMGR[emWeb]: unitmgr.c(6932) 5 %% Configuration propagation successful for config type 0"
	for _, key := range []string{"gsm7252ps", "gsm7228ps", "m4300-24x"} {
		telnet := netgearswitch.BackendTelnet
		vsw, sw := saveByCLI(t, key, nil)
		ports, err := sw.GetPorts(t.Context(), netgearswitch.WithReadBackend(telnet))
		if err != nil || len(ports) == 0 {
			t.Fatal(err)
		}
		vsw.State.LockState()
		prompt := "(" + key + ") #"
		vsw.State.SaveConfig.Log = "a login by\n" + prompt + "\n" + line
		vsw.State.UnlockState()
		got, err := sw.SaveConfig(t.Context(), netgearswitch.Write{Backend: &telnet})
		if err != nil || got.Confirmed || got.Unconfirmed == "" || strings.Contains(got.Unconfirmed, "no new line") || unsaved(vsw) {
			t.Errorf("%s: %+v, %v", key, got, err)
		}
		if _, err := sw.GetPorts(t.Context(), netgearswitch.WithReadBackend(telnet)); err != nil {
			t.Errorf("%s: a read afterwards: %v", key, err)
		}
	}
}

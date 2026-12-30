//go:build crosslang

package crosslang

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// Neither facade can reboot a switch, so these tests use the writers behind them.
// The serial console is left out: each library tests it on a pseudo-terminal of
// its own.

// What a reboot over the command line came to.
const (
	rebooted    = "rebooted"
	notRebooted = "not rebooted"
	unknown     = "may be rebooting"
)

type rebootCase struct {
	name    string
	sim     virtual.ReloadSim // Python's fake has only the zero one
	unsaved bool
	want    string
	reboots int
	timeout time.Duration
}

var rebootCases = []rebootCase{
	{"saved", virtual.ReloadSim{}, false, rebooted, 1, 20 * time.Second},
	{"unsaved", virtual.ReloadSim{}, true, rebooted, 1, 20 * time.Second},
	{"slow", virtual.ReloadSim{Pause: time.Millisecond}, true, rebooted, 1, 20 * time.Second},
	{"other known question", virtual.ReloadSim{Question: "Are you sure you would like to reset the system? (y/n) "}, false, rebooted, 1, 20 * time.Second},
	{"refused", virtual.ReloadSim{Refusal: "% Invalid input"}, false, notRebooted, 0, 20 * time.Second},
	{"unknown question", virtual.ReloadSim{Question: "Reset to factory settings? (y/n) "}, true, notRebooted, 0, 20 * time.Second},
	{"open question", virtual.ReloadSim{Question: "Reset to factory settings?"}, false, notRebooted, 0, 3 * time.Second},
	{"stays up", virtual.ReloadSim{AfterYes: virtual.ReloadPrompts}, false, notRebooted, 0, 20 * time.Second},
	{"no hang-up", virtual.ReloadSim{AfterYes: virtual.ReloadSilent}, false, unknown, 1, 3 * time.Second},
}

func TestRebootsOverTheCommandLine(t *testing.T) {
	eachModelBackend(t, func(t *testing.T, m *model.SwitchModel, b model.Backend) {
		if b != model.BackendSSH && b != model.BackendTelnet {
			return
		}
		for _, lib := range []string{"Go", "Python"} {
			for _, c := range rebootCases {
				t.Run(lib+" library, Go fake/"+c.name, func(t *testing.T) {
					t.Parallel()
					w := workers.borrow(t)
					f := startGoFake(t, m, b)
					defer f.close()
					face := virtual.NewCliFace(f.goState, mustCLISpec(t, m))
					if _, err := face.RunWriteMemory(context.Background(), "write memory", false); err != nil {
						t.Fatal(err)
					}
					f.goState.LockState()
					f.goState.ScpCertDeploy = nil // where a "write memory" shows
					f.goState.Reload = c.sim
					if c.unsaved {
						f.goState.Hostname = "unsaved"
					}
					f.goState.UnlockState()

					got, text := reboot(t, w, f, lib, c.timeout)
					f.goState.LockState()
					defer f.goState.UnlockState()
					if got != c.want || f.goState.Reboots != c.reboots || f.goState.ScpCertDeploy != nil || f.goState.Unsaved() != c.unsaved {
						t.Errorf("%s (%s) with %d reboots, unsaved %v; want %s with %d, unsaved %v",
							got, text, f.goState.Reboots, f.goState.Unsaved(), c.want, c.reboots, c.unsaved)
					}
				})
				if c.sim != (virtual.ReloadSim{}) {
					continue
				}
				t.Run(lib+" library, Python fake/"+c.name, func(t *testing.T) {
					t.Parallel()
					w := workers.borrow(t)
					f := startPythonShell(t, w, m, b, c.unsaved)
					defer f.close()
					got, text := reboot(t, w, f, lib, c.timeout)
					var state struct {
						Reboots int `json:"reboots"`
						Deploy  any `json:"scp_cert_deploy"`
					}
					w.must(t, "state", map[string]any{"fake": f.id}, &state)
					if got != c.want || state.Reboots != c.reboots || state.Deploy != nil {
						t.Errorf("%s (%s) with %d reboots, saved: %v; want %s with %d and nothing saved",
							got, text, state.Reboots, state.Deploy, c.want, c.reboots)
					}
				})
			}
		}
	})
}

func mustCLISpec(t *testing.T, m *model.SwitchModel) *fastpath.CliModelSpec {
	t.Helper()
	spec, err := fastpath.CLISpec(m)
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// startPythonShell serves Python's fake command line on the port of a switch.
func startPythonShell(t *testing.T, w *worker, m *model.SwitchModel, b model.Backend, unsaved bool) *fake {
	t.Helper()
	host, id := nextHost()
	port := 22
	if b == model.BackendTelnet {
		port = mustCLISpec(t, m).TelnetPort
	}
	w.must(t, "start", map[string]any{
		"model": m.Key, "backend": b, "fake": id, "host": host, "port": port, "password": fakePassword,
		"listen": true, "unsaved": unsaved,
	}, nil)
	f := &fake{lang: "Python", host: host, model: m, backend: b, worker: w, id: id}
	f.closers = append(f.closers, func() { _ = w.request("stop", map[string]any{"fake": id}, nil) })
	return f
}

// reboot reboots the fake over its socket with one of the libraries.
func reboot(t *testing.T, w *worker, f *fake, lib string, timeout time.Duration) (result, text string) {
	t.Helper()
	if lib == "Go" {
		return rebootWithGo(t, f, timeout)
	}
	got := rebootWithPython(t, w, f, timeout)
	switch got.class {
	case "":
		return rebooted, ""
	case "CliCommandError", "CliUnansweredError":
		return notRebooted, got.text
	case "CliTransportError", "CliTimeoutError":
		return unknown, got.text
	}
	return got.class, got.text
}

func rebootWithPython(t *testing.T, w *worker, f *fake, timeout time.Duration) outcome {
	t.Helper()
	var reply struct {
		Class string `json:"class"`
		Text  string `json:"text"`
	}
	w.must(t, "lib", map[string]any{
		"model": f.model.Key, "host": f.host, "backend": f.backend, "community": fakeCommunity,
		"password": fakePassword, "op": "reboot", "cli_timeout": timeout.Seconds(),
	}, &reply)
	w.must(t, "hangup", map[string]any{"host": f.host}, nil)
	return outcome{class: reply.Class, text: reply.Text}
}

func rebootWithGo(t *testing.T, f *fake, timeout time.Duration) (result, text string) {
	t.Helper()
	var tr fastpath.Transport
	var err error
	if f.backend == model.BackendSSH {
		tr, err = fastpath.NewSSHTransport(fastpath.SSHConfig{Host: f.host, Username: cliUsername, Password: fakePassword, Timeout: timeout})
	} else {
		tr, err = fastpath.NewTelnetTransport(fastpath.TelnetConfig{
			Host: f.host, Port: mustCLISpec(t, f.model).TelnetPort, Username: cliUsername, Password: fakePassword, Timeout: timeout,
		})
	}
	if err != nil {
		t.Fatal(err)
	}
	d := fastpath.NewShellDriver(tr, fastpath.ShellDriverConfig{})
	defer func() { _ = d.Close() }()
	if err := d.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	writer, err := fastpath.NewWriter(d, f.model)
	if err != nil {
		t.Fatal(err)
	}
	switch err := writer.Reboot(context.Background(), true); {
	case err == nil:
		return rebooted, ""
	case errors.Is(err, fastpath.ErrCliCommandRejected):
		return notRebooted, err.Error()
	case errors.Is(err, fastpath.ErrCliTransport) && !errors.Is(err, fastpath.ErrNotSent):
		return unknown, err.Error()
	default:
		return "neither", err.Error()
	}
}

// TestRebootsOverTheWeb: whether the Plus models took the request is never known,
// and the others have no such page. The Go fake counts what it was sent; its
// reply is made up, and Python's has none for a GS105PE.
func TestRebootsOverTheWeb(t *testing.T) {
	eachModelBackend(t, func(t *testing.T, m *model.SwitchModel, b model.Backend) {
		if b != model.BackendHTTP {
			return
		}
		want := map[string]string{"Go": "UnsupportedCapabilityError", "Python": "UnsupportedCapabilityError"}
		reboots := 0
		switch m.Key {
		case "gs305ep", "gs105pe":
			want = map[string]string{"Go": "HttpUnexpectedPageError", "Python": "HttpUnexpectedPageError"}
			reboots = 1
		case "gs110emx": // Python looks for a hash that the page does not have
			want["Python"] = "HttpUnexpectedPageError"
		}
		w := workers.borrow(t)
		for lib, class := range want {
			f := startGoFake(t, m, b)
			t.Cleanup(f.close)
			var got outcome
			if lib == "Python" {
				got = rebootWithPython(t, w, f, 20*time.Second)
			} else {
				spec := webui.HTTPSpecs[m.Key]
				writer, err := webui.NewWriter(webui.NewHTTPClient(f.host, fakePassword, spec), m)
				if err != nil {
					t.Fatal(err)
				}
				err = writer.Reboot(context.Background(), true)
				if err == nil {
					t.Fatal("Go reported a web reboot as done")
				}
				got = goError(err)
			}
			f.goState.LockState()
			n := f.goState.Reboots
			f.goState.UnlockState()
			if got.class != class || n != reboots {
				t.Errorf("%s: %s with %d reboots, want %s with %d", lib, got, n, class, reboots)
			}
		}
	})
}

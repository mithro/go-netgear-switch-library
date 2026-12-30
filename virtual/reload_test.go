package virtual

import (
	"bufio"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
)

// cliModels are the models with a command line.
var cliModels = []string{"gsm7252ps", "gsm7228ps", "m4300-24x", "m4300-16x"}

// openShell starts a face over st and logs in with the library's client. It waits
// for the switch for timeout at most.
type openShell func(t *testing.T, st *State, m *model.SwitchModel, timeout time.Duration) *fastpath.ShellDriver

func shellOver(t *testing.T, tr fastpath.Transport, err error) *fastpath.ShellDriver {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	d := fastpath.NewShellDriver(tr, fastpath.ShellDriverConfig{})
	t.Cleanup(func() { _ = d.Close() })
	if err := d.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	return d
}

func startShellFace(t *testing.T, start func() (int, error), stop func() error) int {
	t.Helper()
	port, err := start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stop() })
	return port
}

var socketShells = map[string]openShell{
	"ssh": func(t *testing.T, st *State, m *model.SwitchModel, timeout time.Duration) *fastpath.ShellDriver {
		t.Helper()
		face := NewSSHFace(st, fastpath.CLISpecs[m.Key], "admin", "s3cret", "127.0.0.1")
		port := startShellFace(t, face.Start, face.Stop)
		tr, err := fastpath.NewSSHTransport(fastpath.SSHConfig{Host: "127.0.0.1", Port: port, Username: "admin", Password: "s3cret", Timeout: timeout})
		return shellOver(t, tr, err)
	},
	"telnet": func(t *testing.T, st *State, m *model.SwitchModel, timeout time.Duration) *fastpath.ShellDriver {
		t.Helper()
		face := NewTelnetFace(st, fastpath.CLISpecs[m.Key], "admin", "s3cret", "127.0.0.1")
		port := startShellFace(t, face.Start, face.Stop)
		tr, err := fastpath.NewTelnetTransport(fastpath.TelnetConfig{Host: "127.0.0.1", Port: port, Username: "admin", Password: "s3cret", Timeout: timeout})
		return shellOver(t, tr, err)
	},
}

// reloadCase is one way for a switch to answer "reload".
type reloadCase struct {
	sim     ReloadSim
	unsaved bool
	kind    error // nil is a reboot
	says    string
	reboots int
	silent  bool // the client waits its whole timeout
}

var reloadCases = map[string]reloadCase{
	"reboots":         {reboots: 1},
	"unsaved changes": {unsaved: true, reboots: 1},
	"slow":            {sim: ReloadSim{Pause: time.Millisecond}, unsaved: true, reboots: 1},
	"refused":         {sim: ReloadSim{Refusal: "% Invalid input"}, kind: fastpath.ErrCliCommandRejected, says: "% Invalid input"},
	"unknown question": {
		sim: ReloadSim{Question: "Reset to factory settings? (y/n) "}, kind: fastpath.ErrCliCommandRejected, says: "Reset to factory settings? (y/n)",
	},
	// Boot text may look like a prompt, so after the "y" a prompt proves nothing.
	"stays up": {sim: ReloadSim{AfterYes: ReloadPrompts}, kind: fastpath.ErrCliTransport, says: "outcome unknown, so the switch may be rebooting"},
	"boot text like a prompt": {
		sim: ReloadSim{Notice: "(Unit 1 - Waiting to select management unit)>", AfterYes: ReloadSilent}, kind: fastpath.ErrCliTransport, says: "Waiting to select", reboots: 1,
	},
	"another question after it": {
		sim: ReloadSim{Notice: "Erase the logs? (y/n) ", AfterYes: ReloadSilent}, kind: fastpath.ErrCliTransport, says: "Erase the logs? (y/n)", reboots: 1,
	},
	"no hang-up": {
		sim: ReloadSim{AfterYes: ReloadSilent}, kind: fastpath.ErrCliTransport, says: "outcome unknown, so the switch may be rebooting", reboots: 1, silent: true,
	},
}

// checkReboot reboots the switch over open as c says, and checks that the
// configuration was not saved.
func checkReboot(t *testing.T, key string, open openShell, c reloadCase) {
	t.Helper()
	sw, err := NewVirtualSwitch(key)
	if err != nil {
		t.Fatal(err)
	}
	st := sw.State
	if c.unsaved {
		st.Hostname = "unsaved"
	}
	st.Reload = c.sim
	m, err := model.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	timeout := 20 * time.Second
	if c.silent {
		timeout = 2 * time.Second
	}
	w, err := fastpath.NewWriter(open(t, st, m, timeout), m)
	if err != nil {
		t.Fatal(err)
	}
	err = w.Reboot(context.Background(), true)
	if !errors.Is(err, c.kind) || err != nil && !strings.Contains(err.Error(), c.says) {
		t.Errorf("Reboot = %v, want %v and %q", err, c.kind, c.says)
	}
	if errors.Is(c.kind, fastpath.ErrCliCommandRejected) && !strings.Contains(err.Error(), "the switch was not rebooted") {
		t.Errorf("Reboot = %v, want it to say that the switch was not rebooted", err)
	}
	st.LockState()
	defer st.UnlockState()
	if st.Reboots != c.reboots || st.Unsaved() != c.unsaved || st.ScpCertDeploy != nil {
		t.Errorf("%d reboots, unsaved %v, saved over the command line %v; want %d, %v and nothing saved",
			st.Reboots, st.Unsaved(), st.ScpCertDeploy != nil, c.reboots, c.unsaved)
	}
}

func TestRebootOverSSHAndTelnet(t *testing.T) {
	for kind, open := range socketShells {
		for name, c := range reloadCases {
			for _, key := range cliModels {
				t.Run(kind+"/"+name+"/"+key, func(t *testing.T) {
					t.Parallel()
					checkReboot(t, key, open, c)
				})
			}
		}
	}
}

// The in-process face holds the same dialogue.
func TestCliFaceReloadDialogue(t *testing.T) {
	for name, c := range reloadCases {
		st := SeedGSM7252PS()
		st.saveNow()
		if c.unsaved {
			st.Hostname = "unsaved"
		}
		st.Reload = c.sim
		face, _ := newTestCliFace(t, "gsm7252ps", st)
		err := face.RunReload(context.Background(), "reload")
		if !errors.Is(err, c.kind) || st.Reboots != c.reboots || st.Unsaved() != c.unsaved {
			t.Errorf("%s: RunReload = %v with %d reboots, unsaved %v", name, err, st.Reboots, st.Unsaved())
		}
	}
	st := SeedGSM7252PS()
	face, _ := newTestCliFace(t, "gsm7252ps", st)
	if _, err := face.Run(context.Background(), "configure terminal"); err != nil {
		t.Fatal(err)
	}
	if err := face.RunReload(context.Background(), "reload"); !errors.Is(err, fastpath.ErrCliCommandRejected) || st.Reboots != 0 {
		t.Errorf("in configuration mode: RunReload = %v with %d reboots, want a refusal", err, st.Reboots)
	}
}

// What the client must not do has to be possible, or its tests show nothing.
func TestTheFakeSavesIfToldToBeforeAReload(t *testing.T) {
	sw, err := NewVirtualSwitch("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	sw.State.Hostname = "unsaved"
	face := NewCliFace(sw.State, fastpath.CLISpecs["gsm7252ps"])
	var said strings.Builder
	cliListenerLoop(context.Background(), &said, bufio.NewReader(strings.NewReader("reload\ryn")), face, "gsm7252ps")
	if sw.State.Unsaved() || !sw.State.ScpCertDeploy.Saved || sw.State.Reboots != 0 {
		t.Errorf("unsaved %v, %d reboots; want it saved and no reboot; it said %q", sw.State.Unsaved(), sw.State.Reboots, said.String())
	}
	if out := said.String(); !strings.HasSuffix(out, "(gsm7252ps) >") || !strings.Contains(out, "unsaved changes") {
		t.Errorf("the switch wrote %q", out)
	}
}

func TestReloadSimSurvivesASnapshot(t *testing.T) {
	st := SeedGSM7252PS()
	st.Reload.Refusal = "no"
	snap := st.Snapshot()
	st.Reload = ReloadSim{}
	st.Restore(snap)
	if st.Reload.Refusal != "no" {
		t.Errorf("Reload = %+v after Restore", st.Reload)
	}
}

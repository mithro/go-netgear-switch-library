package virtual

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
)

// The library and the fake each say what the commands are; here they meet.
func TestServicesOnAndOff(t *testing.T) {
	ctx := context.Background()
	for _, key := range []string{"gsm7252ps", "m4300-24x", "m4300-16x"} {
		sw, err := NewVirtualSwitch(key)
		if err != nil {
			t.Fatal(err)
		}
		m, err := model.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		w, err := fastpath.NewWriter(NewCliFace(sw.State, fastpath.CLISpecs[key]), m)
		if err != nil {
			t.Fatal(err)
		}
		for _, service := range model.SwitchableServices {
			for _, on := range []bool{true, false, true} {
				if _, err := w.SetService(ctx, service, on, true); err != nil {
					t.Errorf("%s: %s %v: %v", key, service, on, err)
				}
				if got := sw.State.Services[string(service)].Enabled; got != on {
					t.Errorf("%s: %s is %v, want %v", key, service, got, on)
				}
			}
		}
		if _, err := w.SetService(ctx, model.ServiceHTTP, false, false); err != nil || !sw.State.Unsaved() {
			t.Errorf("%s: %v, unsaved = %v; want a change that is not saved", key, err, sw.State.Unsaved())
		}

		telnet := sw.State.Services["telnet"]
		telnet.NewSessions = "No"
		sw.State.Services = map[string]ServiceSim{"telnet": telnet, "https": {Enabled: true}}
		if _, err := w.SetService(ctx, model.ServiceHTTPS, false, false); !errors.Is(err, model.ErrLockOut) {
			t.Errorf("%s: https off with telnet closed to new logins = %v, want ErrLockOut", key, err)
		}
	}
}

func TestServiceCommandsBelongInPrivilegedMode(t *testing.T) {
	sw, err := NewVirtualSwitch("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	face := NewCliFace(sw.State, fastpath.CLISpecs["m4300-24x"])
	for _, command := range []string{"configure", "no ip http server"} {
		out, err := face.Run(context.Background(), command)
		if err != nil || (out == "") != (command == "configure") {
			t.Errorf("%s: %q, %v", command, out, err)
		}
	}
	if !sw.State.Services["http"].Enabled {
		t.Error("a command in configuration mode turned HTTP off")
	}
	sw, err = NewVirtualSwitch("gsm7228ps")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := NewCliFace(sw.State, fastpath.CLISpecs["gsm7228ps"]).Run(context.Background(), "ip http server"); err != nil || out == "" {
		t.Errorf("the S3300 took a command that nobody knows it has: %q, %v", out, err)
	}
}

// Turning telnet off ends the telnet sessions, but not those over SSH.
func TestTelnetOffEndsTelnetSessions(t *testing.T) {
	ctx := context.Background()
	const key, off = "m4300-24x", "no ip telnet server enable"
	m, err := model.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	sw, err := NewVirtualSwitch(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := sw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Stop() })
	telnet := func() *fastpath.ShellDriver {
		return dialTelnetDriver(t, sw.TelnetPort, sw.cliUsername, sw.cliPassword)
	}
	ssh := dialSSHDriver(t, sw.SSHPort, sw.cliUsername, sw.cliPassword)
	idle, own := telnet(), telnet()
	w, err := fastpath.NewWriter(own, m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.SetService(ctx, model.ServiceTelnet, false, false); !errors.Is(err, model.ErrLockOut) {
		t.Fatalf("telnet off over telnet = %v, want ErrLockOut", err)
	}
	if _, err := w.SetService(ctx, model.ServiceTelnet, false, true); !errors.Is(err, fastpath.ErrCliTransport) || !strings.Contains(err.Error(), "NOT KNOWN") {
		t.Errorf("telnet off over telnet with force = %v, want an unknown outcome", err)
	}
	if _, err := idle.Run(ctx, "show version"); !errors.Is(err, fastpath.ErrCliTransport) {
		t.Errorf("another telnet session = %v, want it ended", err)
	}

	// Over SSH the state can be read back, also when SSH itself goes off.
	w, err = fastpath.NewWriter(ssh, m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.SetService(ctx, model.ServiceTelnet, true, false); err != nil {
		t.Errorf("telnet on over SSH = %v", err)
	}
	if _, err := w.SetService(ctx, model.ServiceTelnet, false, false); err != nil {
		t.Errorf("telnet off over SSH = %v", err)
	}
	if _, err := w.SetService(ctx, model.ServiceSSH, false, false); !errors.Is(err, model.ErrLockOut) {
		t.Errorf("SSH off over SSH = %v, want ErrLockOut", err)
	}
	if got, err := w.SetService(ctx, model.ServiceSSH, false, true); err != nil || got.After.Enabled {
		t.Errorf("SSH off over SSH with force = %+v, %v", got, err)
	}
	if out, err := ssh.Run(ctx, off); err != nil || out != "" {
		t.Errorf("repeated: %q, %v", out, err)
	}
}

// The lines that say that nobody gets in, from the fake to the guard.
func TestServicesThatLetNobodyIn(t *testing.T) {
	none := model.Ptr(0)
	for name, left := range map[string]map[string]ServiceSim{
		"no SSH sessions":    {"ssh": {Enabled: true, MaxSessions: none}},
		"no host keys":       {"ssh": {Enabled: true, Present: "None"}},
		"no HTTP sessions":   {"http": {Enabled: true, MaxSessions: none}},
		"no telnet sessions": {"telnet": {Enabled: true, MaxSessions: none}},
		"no telnet logins":   {"telnet": {Enabled: true, NewSessions: "No"}},
	} {
		sw, err := NewVirtualSwitch("m4300-24x")
		if err != nil {
			t.Fatal(err)
		}
		m, err := model.GetModel("m4300-24x")
		if err != nil {
			t.Fatal(err)
		}
		left["https"] = ServiceSim{Enabled: true, MaxSessions: model.Ptr(16), Present: "True"}
		sw.State.Services = left
		w, err := fastpath.NewWriter(NewCliFace(sw.State, fastpath.CLISpecs["m4300-24x"]), m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.SetService(context.Background(), model.ServiceHTTPS, false, false); !errors.Is(err, model.ErrLockOut) || !strings.Contains(err.Error(), "lets nobody in") {
			t.Errorf("%s: %v, want ErrLockOut", name, err)
		}
	}
}

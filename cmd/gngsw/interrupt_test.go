//go:build unix

package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

const interruptEnv = "NGSW_TEST_INTERRUPT"

// TestInterruptedWriteProcess is not a test by itself: it is the gngsw process
// that TestInterruptedWrite interrupts.
func TestInterruptedWriteProcess(t *testing.T) {
	mode := os.Getenv(interruptEnv)
	if mode == "" {
		t.Skip("run by TestInterruptedWrite")
	}
	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	sw, err := netgearswitch.New(m, "192.0.2.1", netgearswitch.WithSNMPClient(interruptedSNMP{mode}), netgearswitch.WithBackend(netgearswitch.BackendSNMP))
	if err != nil {
		t.Fatal(err)
	}
	cc := &cmdContext{app: &App{Stdout: os.Stdout, Stderr: os.Stderr, Stdin: os.Stdin}, flags: &globalFlags{}}
	_ = cc.runWriteWithSwitch(sw, &writeFlags{yes: true}, "cycle", "", func(ctx context.Context, sw *netgearswitch.Switch) error {
		_, err := sw.GetPorts(ctx) // for a write that asks the switch once
		if mode == "done" && err != nil && err.Error() == "done" {
			return nil
		}
		return err
	})
	os.Exit(cc.code)
}

// interruptedSNMP answers only after the interrupt.
type interruptedSNMP struct{ mode string }

func (c interruptedSNMP) Get(ctx context.Context, _ []string) ([]snmp.Row, error) {
	return c.Walk(ctx, "")
}

func (c interruptedSNMP) Walk(ctx context.Context, _ string) ([]snmp.Row, error) {
	_, _ = os.Stderr.WriteString("writing\n")
	<-ctx.Done()
	switch c.mode {
	case "stuck":
		time.Sleep(time.Minute)
	case "done":
		return nil, errors.New("done")
	}
	return nil, errors.New("the switch hung up")
}

func TestInterruptedWrite(t *testing.T) {
	for _, tt := range []struct {
		mode string
		sig  syscall.Signal
		want string
	}{
		{"fail", syscall.SIGTERM, "read the setting back: the switch hung up"},
		{"done", syscall.SIGINT, "already been made"},
		{"stuck", syscall.SIGINT, ""},
	} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestInterruptedWriteProcess$")
		cmd.Env = append(os.Environ(), interruptEnv+"="+tt.mode)
		stderr, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var said strings.Builder
		for lines := bufio.NewScanner(stderr); lines.Scan(); {
			said.WriteString(lines.Text() + "\n")
			if lines.Text() == "writing" || tt.mode == "stuck" && strings.HasPrefix(lines.Text(), "interrupted:") {
				if err := cmd.Process.Signal(tt.sig); err != nil {
					t.Fatal(err)
				}
			}
		}
		_ = cmd.Wait()
		status := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if tt.mode == "stuck" {
			if !status.Signaled() || status.Signal() != tt.sig {
				t.Errorf("stuck: %v, want the second signal to kill it", cmd.ProcessState)
			}
			continue
		}
		if cmd.ProcessState.ExitCode() != safety.ExitError || !strings.Contains(said.String(), "interrupted: finishing") ||
			!strings.Contains(said.String(), tt.want) {
			t.Errorf("%s, %v: %v, stderr %q; want exit 1 and %q", tt.mode, tt.sig, cmd.ProcessState, said.String(), tt.want)
		}
	}
}

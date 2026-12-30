//go:build unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
)

const (
	cycleHostEnv    = "NGSW_TEST_CYCLE_HOST"
	cycleCommandEnv = "NGSW_TEST_CYCLE_COMMAND"
)

// TestInterruptedCycleProcess is the gngsw process that TestInterruptedPoECycle
// interrupts.
func TestInterruptedCycleProcess(t *testing.T) {
	host := os.Getenv(cycleHostEnv)
	if host == "" {
		t.Skip("run by TestInterruptedPoECycle")
	}
	os.Exit(Run(append([]string{"--host", host, "--model", "gsm7228ps", "--community", "public", "--write-community", "public",
		"--backend", "snmp"}, strings.Fields(os.Getenv(cycleCommandEnv))...), &App{Stdout: os.Stdout, Stderr: os.Stderr, Stdin: os.Stdin}))
}

// holdAfterSet relays SNMP to a virtual switch. Once it has relayed the first
// SET and its answer, it holds everything until open is closed. set is closed
// when the first request to be held arrives.
func holdAfterSet(t *testing.T, target string) (addr string, set <-chan struct{}, open chan struct{}) {
	t.Helper()
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.Dial("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	t.Cleanup(func() { close(stopped); _ = front.Close(); _ = back.Close() })
	done := make(chan struct{})
	var once sync.Once
	open = make(chan struct{})
	go func() {
		buf := make([]byte, 65536)
		for held := false; ; {
			n, client, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			if held {
				once.Do(func() { close(done) })
				select {
				case <-open:
				case <-stopped:
					return
				}
			}
			isSet := bytes.Contains(buf[:n], []byte("public\xa3")) // 0xa3 is the SetRequest PDU
			if _, err := back.Write(buf[:n]); err != nil {
				return
			}
			if n, err = back.Read(buf); err != nil {
				return
			}
			_, _ = front.WriteTo(buf[:n], client)
			if isSet && !held {
				held = true
			}
		}
	}()
	return front.LocalAddr().String(), done, open
}

// A real PoE cycle over SNMP is interrupted while the port is off. "gone" also
// closes the reading end of gngsw's output first, as Ctrl-C does in
// "gngsw ... 2>&1 | tee log".
func TestInterruptedPoECycle(t *testing.T) {
	for _, gone := range []bool{false, true} {
		vsw := startVirtualSwitch(t, "gsm7228ps")
		direct := snmpSwitch(t, vsw, "gsm7228ps")
		isOn := func() bool {
			t.Helper()
			ports, err := direct.GetPoE(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range ports {
				if p.Port == 1 {
					return p.AdminEnabled
				}
			}
			t.Fatal("no PoE port 1")
			return false
		}
		host, off, open := holdAfterSet(t, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)))
		cmd := exec.Command(os.Args[0], "-test.run=^TestInterruptedCycleProcess$")
		cmd.Env = append(os.Environ(), cycleHostEnv+"="+host, cycleCommandEnv+"=cycle-poe 1 --yes")
		stderr, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-off:
		case <-time.After(20 * time.Second):
			t.Fatal("the cycle did not start")
		}
		if isOn() {
			t.Fatal("PoE is still on, so this would test nothing")
		}
		if gone {
			_ = stderr.Close()
		}
		if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
			t.Fatal(err)
		}
		var said strings.Builder
		if gone {
			time.Sleep(200 * time.Millisecond) // for the message that must not kill it
			close(open)
		}
		for lines := bufio.NewScanner(stderr); lines.Scan(); {
			said.WriteString(lines.Text() + "\n")
			if strings.HasPrefix(lines.Text(), "interrupted:") {
				close(open)
			}
		}
		_ = cmd.Wait()
		if !isOn() {
			t.Errorf("gone %v: the port was left without power (%v)", gone, cmd.ProcessState)
		}
		if cmd.ProcessState.ExitCode() != safety.ExitError {
			t.Errorf("gone %v: %v, want exit 1", gone, cmd.ProcessState)
		}
		for _, want := range []string{"PoE on port 1 is on, as before this call", "read the setting back"} {
			if !gone && !strings.Contains(said.String(), want) {
				t.Errorf("stderr %q does not say %q", said.String(), want)
			}
		}
	}
}

// A save is interrupted while gngsw waits for the first status after its
// request. That status either ends the save, or leaves its outcome unknown.
func TestInterruptedSaveConfig(t *testing.T) {
	for _, tt := range []struct {
		ends           bool
		stdout, stderr string
	}{
		{true, "CONFIRMED", "interrupted once the save had ended"},
		{false, "", "the save request WAS sent"},
	} {
		vsw := startVirtualSwitch(t, "gsm7228ps")
		vsw.State.LockState()
		vsw.State.SaveConfig.InProcess = time.Hour
		if tt.ends {
			vsw.State.SaveConfig.InProcess = 0
			vsw.State.SaveConfig.Status = netgearswitch.SaveNotInitiated
		}
		vsw.State.UnlockState()
		host, requested, open := holdAfterSet(t, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)))
		cmd := exec.Command(os.Args[0], "-test.run=^TestInterruptedCycleProcess$")
		cmd.Env = append(os.Environ(), cycleHostEnv+"="+host, cycleCommandEnv+"=save-config --yes")
		var stdout bytes.Buffer
		cmd.Stdout = &stdout
		stderr, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-requested:
		case <-time.After(20 * time.Second):
			t.Fatal("the save was not requested")
		}
		if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
			t.Fatal(err)
		}
		var said strings.Builder
		for lines := bufio.NewScanner(stderr); lines.Scan(); {
			said.WriteString(lines.Text() + "\n")
			if strings.HasPrefix(lines.Text(), "interrupted:") {
				close(open)
			}
		}
		_ = cmd.Wait()
		if code := cmd.ProcessState.ExitCode(); code != safety.ExitError || !strings.Contains(said.String(), tt.stderr) ||
			strings.Contains(said.String(), "setting back") || strings.Contains(stdout.String(), "NOT CONFIRMED") || !strings.Contains(stdout.String(), tt.stdout) {
			t.Errorf("ends %v: exit code %d, stdout %q, stderr %q", tt.ends, code, stdout.String(), said.String())
		}
	}
}

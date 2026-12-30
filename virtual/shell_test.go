package virtual

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
)

// delivery is how much of what the switch sent one Read returns.
type delivery int

const (
	byBytes delivery = iota
	byLines
	allAtOnce
)

var deliveries = map[string]delivery{"byte by byte": byBytes, "line by line": byLines, "all at once": allAtOnce}

// slicedTransport cuts what a transport delivers in another way.
type slicedTransport struct {
	io.WriteCloser
	how  delivery
	came chan []byte
	rest []byte
}

func sliced(t fastpath.Transport, how delivery) *slicedTransport {
	s := &slicedTransport{WriteCloser: t, how: how, came: make(chan []byte, 10000)}
	go func() {
		defer close(s.came)
		for {
			buf := make([]byte, 4096)
			n, err := t.Read(buf)
			if n > 0 {
				s.came <- buf[:n]
			}
			if err != nil {
				return
			}
		}
	}()
	return s
}

func (s *slicedTransport) Read(p []byte) (int, error) {
	const quiet = 30 * time.Millisecond
	wait := 2 * time.Second // for the first byte
	if len(s.rest) > 0 {
		wait = quiet
	}
	for len(s.rest) == 0 || s.how == allAtOnce || s.how == byLines && !bytes.Contains(s.rest, []byte("\n")) {
		select {
		case more, ok := <-s.came:
			if s.rest = append(s.rest, more...); ok {
				wait = quiet
				continue
			}
		case <-time.After(wait):
		}
		break
	}
	if len(s.rest) == 0 {
		return 0, os.ErrDeadlineExceeded
	}
	n := len(s.rest)
	switch at := bytes.IndexByte(s.rest, '\n'); {
	case s.how == byBytes:
		n = 1
	case s.how == byLines && at >= 0:
		n = at + 1
	}
	n = copy(p, s.rest[:n])
	s.rest = s.rest[n:]
	return n, nil
}

// slicedShell logs in to a fake over telnet.
func slicedShell(t *testing.T, st *State, how delivery) *fastpath.ShellDriver {
	t.Helper()
	m, err := model.GetModel(st.ModelKey)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := fastpath.CLISpec(m)
	if err != nil {
		t.Fatal(err)
	}
	face := NewTelnetFace(st, spec, "admin", "password", "127.0.0.1")
	port, err := face.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = face.Stop() })
	transport, err := fastpath.NewTelnetTransport(fastpath.TelnetConfig{Host: "127.0.0.1", Port: port, Username: "admin", Password: "password", Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	driver := fastpath.NewShellDriver(sliced(transport, how), fastpath.ShellDriverConfig{})
	t.Cleanup(func() { _ = driver.Close() })
	if err := driver.Setup(context.Background()); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	return driver
}

// eachShell runs test for each way to deliver the text, with and without an echo.
func eachShell(t *testing.T, test func(t *testing.T, how delivery, shell ShellSim)) {
	for name, how := range deliveries {
		for _, silent := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, no echo %v", name, silent), func(t *testing.T) {
				t.Parallel()
				test(t, how, ShellSim{NoEcho: silent})
			})
		}
	}
}

// inStep fails the test unless each command gets its own answer, a refusal included.
func inStep(t *testing.T, driver *fastpath.ShellDriver, after string) {
	t.Helper()
	for range 2 {
		if out, err := driver.Run(context.Background(), "no such command"); err != nil || !strings.HasPrefix(out, "Command not found") {
			t.Errorf("after %q: a wrong command: %q, %v, want a refusal", after, out, err)
		}
		if out, err := driver.Run(context.Background(), "show version"); err != nil || !strings.Contains(out, "System Description") {
			t.Errorf("after %q: show version: %q, %v", after, out, err)
		}
	}
}

// twoNeighbours is a GSM7252PS on which the first or the last of two neighbours has name.
func twoNeighbours(shell ShellSim, last bool, name string) *State {
	st := SeedGSM7252PS()
	st.Shell = shell
	second := st.Lldp[0]
	second.LocalPort, second.RemIdx = second.LocalPort+1, second.RemIdx+1
	st.Lldp = append(st.Lldp[:1:1], second)
	if last {
		st.Lldp[1].SysName = name
	} else {
		st.Lldp[0].SysName = name
	}
	return st
}

// Any device on a port chooses the name that "show lldp" shows.
func TestNeighbourWithANameLikeAPrompt(t *testing.T) {
	eachShell(t, func(t *testing.T, how delivery, shell ShellSim) {
		for _, name := range []string{"x) #", "(x) #", "x) (Config)#", "(other) >", "(gsm7252ps) #"} {
			for _, last := range []bool{false, true} {
				st := twoNeighbours(shell, last, name)
				driver := slicedShell(t, st, how)
				m, err := model.GetModel("gsm7252ps")
				if err != nil {
					t.Fatal(err)
				}
				reader, err := fastpath.NewReader(driver, m)
				if err != nil {
					t.Fatal(err)
				}
				got, err := reader.GetLLDP(context.Background())
				if err != nil || len(got) != len(st.Lldp) {
					t.Errorf("%q, last %v: %d neighbours, %v, want %d", name, last, len(got), err, len(st.Lldp))
				}
				inStep(t, driver, name)
			}
		}
	})
}

// If a line break in a name reaches the screen, a copy of the whole prompt cannot be told
// from the real one, and the list may be cut short. But the next command must not take
// what is left for its own answer, and nothing may be changed.
func TestNeighbourWithACopyOfThePrompt(t *testing.T) {
	eachShell(t, func(t *testing.T, how delivery, shell ShellSim) {
		for _, last := range []bool{false, true} {
			st := twoNeighbours(shell, last, "x\n(gsm7252ps) #")
			driver := slicedShell(t, st, how)
			ctx := context.Background()
			_, readErr := driver.Run(ctx, "show lldp remote-device all")
			if readErr != nil && !errors.Is(readErr, fastpath.ErrCliWrongAnswer) {
				t.Errorf("last %v: the list: %v", last, readErr)
			}
			if how == allAtOnce && !last && readErr == nil {
				t.Error("the prompt stands in the middle of the list, and nobody says so")
			}
			m, err := model.GetModel("gsm7252ps")
			if err != nil {
				t.Fatal(err)
			}
			writer, err := fastpath.NewWriter(driver, m)
			if err != nil {
				t.Fatal(err)
			}
			err = writer.CreateVLAN(ctx, 3999, "hostile")
			_, created := st.Vlans[3999]
			if (err == nil) != created {
				t.Errorf("last %v: creating a VLAN says %v, and it exists: %v", last, err, created)
			}
			if !last && err == nil {
				t.Error("the session is out of step, and a write went through it")
			}
		}
	})
}

// Whoever set the banner may have copied a prompt into it.
func TestBannerLikeAPrompt(t *testing.T) {
	eachShell(t, func(t *testing.T, how delivery, shell ShellSim) {
		for _, banner := range []string{"Welcome to x) #\r\n", "(x) >\r\n", "(x) #\r\nuse (y) (Config)#\r\n", "(gsm7252ps) is the name\r\n"} {
			st := SeedGSM7252PS()
			st.Shell = shell
			st.Shell.Banner = banner
			inStep(t, slicedShell(t, st, how), banner)
		}
	})
}

func TestNamesInThePrompt(t *testing.T) {
	eachShell(t, func(t *testing.T, how delivery, shell ShellSim) {
		for _, name := range []string{"sw (old) 1", "two  words", "a) (b", "x) #y", "manage-sw-netgear-s3300-1"} {
			if shell.NoEcho && name == "x) #y" {
				continue // without an echo, "(x) #" looks like the whole prompt
			}
			st := SeedGSM7252PS()
			st.Shell = shell
			st.Shell.PromptName = name
			driver := slicedShell(t, st, how)
			inStep(t, driver, name)
			if out, err := driver.Run(context.Background(), "configure"); err != nil || out != "" {
				t.Errorf("%q: configure: %q, %v", name, out, err)
			}
			if out, err := driver.Run(context.Background(), "exit"); err != nil || out != "" {
				t.Errorf("%q: exit: %q, %v", name, out, err)
			}
			inStep(t, driver, name)
		}
	})
}

// "hostname" may change the prompt while the session goes on.
func TestHostnameInThePrompt(t *testing.T) {
	eachShell(t, func(t *testing.T, how delivery, shell ShellSim) {
		for _, length := range []int{0, 12} {
			st := SeedGSM7252PS()
			st.Shell = shell
			st.Shell.PromptIsHostname = true
			st.Shell.PromptNameLength = length
			driver := slicedShell(t, st, how)
			m, err := model.GetModel("gsm7252ps")
			if err != nil {
				t.Fatal(err)
			}
			writer, err := fastpath.NewWriter(driver, m)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"another-name-that-is-long", "b"} {
				if err := writer.SetHostname(context.Background(), name, false); err != nil {
					t.Errorf("%d: %v", length, err)
				}
				inStep(t, driver, name)
			}
		}
	})
}

// Some firmware is said to mark unsaved changes before the prompt.
func TestMarkBeforeThePrompt(t *testing.T) {
	eachShell(t, func(t *testing.T, how delivery, shell ShellSim) {
		for _, mark := range []string{"*", "!", "* "} {
			for _, when := range []string{"always", "at login, until saved", "after the first change"} {
				st := SeedGSM7252PS()
				st.Shell = shell
				st.Shell.PromptMark, st.Shell.MarkOnlyUnsaved = mark, when != "always"
				if when == "after the first change" {
					st.saveNow()
				}
				driver := slicedShell(t, st, how)
				m, err := model.GetModel("gsm7252ps")
				if err != nil {
					t.Fatal(err)
				}
				writer, err := fastpath.NewWriter(driver, m)
				if err != nil {
					t.Fatal(err)
				}
				for _, vlan := range []int{3998, 3999} {
					if err := writer.CreateVLAN(context.Background(), vlan, "new"); err != nil || st.Vlans[vlan] == nil {
						t.Errorf("%q %s: creating VLAN %d: %v", mark, when, vlan, err)
					}
				}
				inStep(t, driver, mark)
				if _, err := driver.RunWriteMemory(context.Background(), "write memory", true); err != nil {
					t.Errorf("%q %s: saving: %v", mark, when, err)
				}
				inStep(t, driver, mark+" saved")
			}
		}
	})
}

// On a console a log line can come at any time.
func TestLogLineAtLogin(t *testing.T) {
	eachShell(t, func(t *testing.T, how delivery, shell ShellSim) {
		for _, line := range []string{"\r\n<189> Link up: 1/0/7\r\n", "<189> Link up: 1/0/7\r\n"} {
			st := SeedGSM7252PS()
			st.Shell = shell
			st.Shell.LogAtLogin = line
			inStep(t, slicedShell(t, st, how), line)
		}
	})
}

// A banner can hold the exact prompt too.
func TestBannerWithTheExactPrompt(t *testing.T) {
	eachShell(t, func(t *testing.T, how delivery, shell ShellSim) {
		for _, banner := range []string{"(gsm7252ps) >\r\n", "(gsm7252ps) >\r\n(gsm7252ps) >\r\n"} {
			st := SeedGSM7252PS()
			st.Shell = shell
			st.Shell.Banner = banner
			inStep(t, slicedShell(t, st, how), banner)
		}
	})
}

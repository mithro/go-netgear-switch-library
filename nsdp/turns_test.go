package nsdp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The environment of a second process: what it does, and with which ports.
const (
	envProcess = "NSDP_TEST_PROCESS"
	envPorts   = "NSDP_TEST_PORTS"
)

// TestSecondProcess is not a test but what startProcess runs.
func TestSecondProcess(t *testing.T) {
	switch os.Getenv(envProcess) {
	case "":
		t.Skip("only for the other tests")
	case "sequence":
		fmt.Println("sequence", nextSequence())
	case "requests":
		// Three goroutines, so that somebody is always in line.
		client, server, _ := strings.Cut(os.Getenv(envPorts), " ")
		clientPort, _ := strconv.Atoi(client)
		serverPort, _ := strconv.Atoi(server)
		for range 3 {
			go func() {
				for {
					c, err := NewUDPClient("127.0.0.1", WithClientPort(clientPort), WithServerPort(serverPort), WithTimeout(time.Second))
					if err != nil {
						panic(err)
					}
					_, _ = c.Read(context.Background(), []Tag{TagModel})
				}
			}()
		}
		_, _ = os.Stdin.Read(make([]byte, 1)) // until the parent closes it or ends
	}
}

// startProcess runs this test binary again and returns its output.
func startProcess(t *testing.T, does, ports string) *bufio.Scanner {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSecondProcess$")
	cmd.Env = append(os.Environ(), envProcess+"="+does, envPorts+"="+ports)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Wait() })
	return bufio.NewScanner(stdout)
}

// Another program must get the port while this one sends request after request,
// be it to silent switches or to one that answers.
func TestASecondProgramGetsThePort(t *testing.T) {
	for name, answers := range map[string]func(Packet) [][]byte{
		"silent": silent,
		"answering": func(r Packet) [][]byte {
			time.Sleep(20 * time.Millisecond)
			return [][]byte{answerTo(t, r, "X", nil)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			port := freePort(t)
			busy := startFakeSwitch(t, answers)
			startProcess(t, "requests", fmt.Sprintf("%d %d", port, busy.port()))
			busy.waitFor(t, 1)

			c := startFakeSwitch(t, func(r Packet) [][]byte { return [][]byte{answerTo(t, r, "X", nil)} }).client(t, WithClientPort(port))
			for range 3 {
				start := time.Now()
				if _, err := c.Read(context.Background(), []Tag{TagModel}); err != nil {
					t.Fatal(err)
				}
				t.Logf("got the port and the answer in %v", time.Since(start))
			}
		})
	}
}

// The pause comes in a long series only.
func TestPauseForOtherPrograms(t *testing.T) {
	c, err := NewUDPClient("127.0.0.1", WithClientPort(freePort(t)))
	if err != nil {
		t.Fatal(err)
	}
	take := func(ctx context.Context) (*port, time.Duration, error) {
		start := time.Now()
		p, err := c.takePort(ctx, start, "a test")
		if err == nil {
			p.turn.end()
		}
		return p, time.Since(start), err
	}
	p, _, err := take(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	p.closed = time.Now()
	busy := p.busy
	if _, _, err := take(context.Background()); err != nil || p.busy != busy {
		t.Errorf("paused (error %v) after a short time of requests", err)
	}

	long := time.Now().Add(-portStretch)
	p.busy, p.closed = long, time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if _, _, err := take(ctx); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, model.ErrNSDP) {
		t.Errorf("error = %v, want context.DeadlineExceeded and model.ErrNSDP", err)
	}

	p.busy, p.closed = long, time.Now()
	closed := p.closed
	if _, _, err := take(context.Background()); err != nil || time.Since(closed) < portGap {
		t.Errorf("no pause of %v (error %v) after %v of requests", portGap, err, portStretch)
	}
	if !p.busy.After(closed) {
		t.Error("the pause did not start a new stretch, so the next request would pause again")
	}

	p.busy, p.closed = long, time.Now().Add(-portGap)
	if _, waited, err := take(context.Background()); err != nil || waited >= portGap {
		t.Errorf("waited %v (error %v) though the port was free long enough", waited, err)
	}
}

// All requests in line fail together if another program keeps the port.
func TestThoseInLineWaitForThePortTogether(t *testing.T) {
	other, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	f := startFakeSwitch(t, silent)
	start := time.Now()
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			c := f.client(t, WithClientPort(other.LocalAddr().(*net.UDPAddr).Port), WithAuthScheme("v2"))
			c.portWait = 500 * time.Millisecond
			_, err := c.Write(context.Background(), []TLVEntry{DhcpTLV(true)}, "pw")
			wantSubstr(t, err, "is in use by another program")
		})
	}
	wg.Wait()
	if took := time.Since(start); took < 500*time.Millisecond || took > 1500*time.Millisecond {
		t.Errorf("six requests failed after %v, want about 500ms", took)
	}
}

// The time spent behind this program's own requests is not held against one that
// then finds the port taken.
func TestWaitingInLineDoesNotUseUpTheWaitForThePort(t *testing.T) {
	const wait = 2 * time.Second
	c := startFakeSwitch(t, func(r Packet) [][]byte { return [][]byte{answerTo(t, r, "X", nil)} }).client(t, WithClientPort(freePort(t)))
	c.portWait = wait
	other, err := net.ListenUDP("udp4", &net.UDPAddr{Port: c.ClientPort})
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(100*time.Millisecond, func() { _ = other.Close() })
	now := time.Now()
	p := &port{joined: now.Add(-2 * wait), closed: now}
	conn, err := c.listen(context.Background(), p, "a test")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}

// If the salt cannot be read, the next write to the switch must get its turn.
func TestAFailedSaltReadGivesTheTurnAway(t *testing.T) {
	f := startFakeSwitch(t, silent)
	c := f.client(t, WithAuthScheme("v2"), WithTimeout(20*time.Millisecond))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for range 2 {
		_, err := c.Write(ctx, []TLVEntry{DhcpTLV(true)}, "pw")
		wantSubstr(t, err, "timed out")
	}
	if n := len(f.sent()); n != 2 {
		t.Errorf("%d salt reads were sent, want 2", n)
	}
}

// Or a late reply to one program would answer the next one's request.
func TestEachProcessStartsAtAnotherSequenceNumber(t *testing.T) {
	var outputs []*bufio.Scanner
	for range 4 {
		outputs = append(outputs, startProcess(t, "sequence", ""))
	}
	first := map[string]bool{}
	for _, out := range outputs {
		for out.Scan() {
			if n, ok := strings.CutPrefix(out.Text(), "sequence "); ok {
				first[n] = true
			}
		}
	}
	if len(first) < 2 {
		t.Errorf("four processes started at %v, want different numbers", first)
	}
}

func TestTheContextsDeadlineEndsTheWaitForAReply(t *testing.T) {
	c := startFakeSwitch(t, silent).client(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := c.Read(ctx, []Tag{TagModel})
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, model.ErrNSDP) {
		t.Errorf("err = %v, want context.DeadlineExceeded and model.ErrNSDP", err)
	}
	wantSubstr(t, err, "timed out; nothing came back at all")

	// The client's own timeout is not the context's.
	c.Timeout = 20 * time.Millisecond
	ctx, cancel = context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err = c.Read(ctx, []Tag{TagModel}); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want one that does not wrap context.DeadlineExceeded", err)
	}
}

// lateContext is past its deadline but does not say so yet.
type lateContext struct{ context.Context }

func (lateContext) Deadline() (time.Time, bool) { return time.Now().Add(-time.Second), true }

func TestTheDeadlineAlsoCoversSending(t *testing.T) {
	f := startFakeSwitch(t, silent)
	c := f.client(t)
	address, err := c.resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	req := BuildReadRequest(c.ClientMAC, zeroMAC, nextSequence(), []Tag{TagModel})
	_, err = c.ask(lateContext{context.Background()}, &port{joined: time.Now()}, req, address)
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, model.ErrNSDP) {
		t.Errorf("err = %v, want context.DeadlineExceeded and model.ErrNSDP", err)
	}
	wantSubstr(t, err, "nothing was sent for an NSDP READ_REQUEST")
	time.Sleep(20 * time.Millisecond)
	if n := len(f.sent()); n != 0 {
		t.Errorf("%d requests were sent", n)
	}
}

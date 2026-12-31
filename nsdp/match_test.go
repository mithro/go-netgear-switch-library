package nsdp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Counterparts of Python's tests/transport/test_nsdp_match_replies.py. The tests
// that use the virtual switch are in virtual/nsdp_replies_test.go.

// answerTo returns a reply to req that names a model, after change.
func answerTo(t *testing.T, req Packet, name string, change func(*Packet)) []byte {
	t.Helper()
	p := Packet{Op: OpReadResponse, ClientMAC: req.ClientMAC, ServerMAC: bytesRepeat(0xaa, 6), Sequence: req.Sequence}
	if req.Op == OpWriteRequest {
		p.Op = OpWriteResponse
	}
	p.AddTLV(TagModel, []byte(name))
	if change != nil {
		change(&p)
	}
	data, err := p.Encode()
	if err != nil {
		t.Errorf("Encode: %v", err)
	}
	return data
}

// freePort returns a UDP port that nothing uses, to stand in for 63321.
func freePort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

// waitFor waits until f has had n requests.
func (f *fakeSwitch) waitFor(t *testing.T, n int) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); len(f.sent()) < n; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d requests arrived, want %d", len(f.sent()), n)
		}
	}
}

func silent(Packet) [][]byte { return nil }

func TestWrongRepliesAreIgnored(t *testing.T) {
	tests := []struct {
		name  string
		wrong func(req Packet) []byte
		named string // in the error for a write
	}{
		{"late reply to the request before", func(r Packet) []byte {
			return answerTo(t, r, "WRONG", func(p *Packet) { p.Sequence-- })
		}, "one with sequence number"},
		{"no number", func(r Packet) []byte {
			return answerTo(t, r, "WRONG", func(p *Packet) { p.Sequence = 0 })
		}, "one with sequence number 0, not"},
		{"right number in the lower half only", func(r Packet) []byte {
			return answerTo(t, r, "WRONG", func(p *Packet) { p.Sequence |= 1 << 16 })
		}, "one with sequence number"},
		{"another operation", func(r Packet) []byte {
			return answerTo(t, r, "WRONG", func(p *Packet) { p.Op ^= OpReadResponse ^ OpWriteResponse })
		}, "a READ_RESPONSE, expected WRITE_RESPONSE"},
		{"malformed", func(Packet) []byte { return []byte("not NSDP") }, "a malformed one from 127.0.0.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := startFakeSwitch(t, func(r Packet) [][]byte { return [][]byte{tt.wrong(r), answerTo(t, r, "RIGHT", nil)} })
			got, err := f.client(t).Read(context.Background(), []Tag{TagModel})
			if err != nil {
				t.Fatal(err)
			}
			if name := string(got.TLVs[0].Value); name != "RIGHT" {
				t.Errorf("Read returned the %s reply", name)
			}

			f = startFakeSwitch(t, func(r Packet) [][]byte { return [][]byte{tt.wrong(r)} })
			c := f.client(t, WithAuthScheme("v1"), WithTimeout(200*time.Millisecond))
			_, err = c.Write(context.Background(), []TLVEntry{DhcpTLV(true)}, "pw")
			if !errors.Is(err, model.ErrNSDP) {
				t.Fatalf("Write error = %v, want one wrapping model.ErrNSDP", err)
			}
			wantSubstr(t, err, "timed out; the write was sent, so whether it took effect is unknown")
			wantSubstr(t, err, "1 datagram(s) arrived that do not answer it: "+tt.named)
		})
	}
}

func TestReplyMustComeFromTheSwitchsAddress(t *testing.T) {
	other, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		t.Skipf("no second loopback address: %v", err)
	}
	defer func() { _ = other.Close() }()
	samePort, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = samePort.Close() }()

	from := func(conn *net.UDPConn) *fakeSwitch {
		var f *fakeSwitch
		ready := make(chan struct{})
		f = startFakeSwitch(t, func(r Packet) [][]byte {
			<-ready
			f.mu.Lock()
			client := f.senders[len(f.senders)-1]
			f.mu.Unlock()
			_, _ = conn.WriteToUDPAddrPort(answerTo(t, r, "X", nil), client)
			return nil
		})
		close(ready)
		return f
	}
	c := from(other).client(t, WithTimeout(200*time.Millisecond))
	_, err = c.Read(context.Background(), []Tag{TagModel})
	wantSubstr(t, err, "one from 127.0.0.2, another address")

	// Another port of the switch is accepted: see match.go.
	if _, err := from(samePort).client(t).Read(context.Background(), []Tag{TagModel}); err != nil {
		t.Errorf("a reply from another port of the switch: %v", err)
	}
}

func TestWrongRepliesDoNotExtendTheTimeout(t *testing.T) {
	f := startFakeSwitch(t, func(r Packet) [][]byte { return [][]byte{answerTo(t, r, "WRONG", func(p *Packet) { p.Sequence++ })} })
	c := f.client(t, WithTimeout(300*time.Millisecond), WithSettingPlace("System > X"))
	stop := make(chan struct{})
	var flood sync.WaitGroup
	flood.Add(1)
	defer func() { close(stop); flood.Wait() }()
	go func() {
		defer flood.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			f.mu.Lock()
			if len(f.senders) > 0 {
				_, _ = f.conn.WriteToUDPAddrPort([]byte("not NSDP"), f.senders[0])
			}
			f.mu.Unlock()
		}
	}()
	start := time.Now()
	_, err := c.Read(context.Background(), []Tag{TagModel})
	if took := time.Since(start); took < 250*time.Millisecond || took > 2*time.Second {
		t.Errorf("Read took %v, want its timeout of 300ms", took)
	}
	wantSubstr(t, err, "do not answer it")
	if strings.Contains(err.Error(), "own network") || strings.Contains(err.Error(), "turned off") {
		t.Errorf("err = %v, want no hint when something came back", err)
	}
}

func TestNoAnswerSuggestsTheSwitchsOwnNetwork(t *testing.T) {
	c := startFakeSwitch(t, silent).client(t, WithTimeout(50*time.Millisecond))
	_, err := c.Read(context.Background(), []Tag{TagModel})
	wantSubstr(t, err, "nothing came back at all. NSDP usually works only from the switch's own network")
	if strings.Contains(err.Error(), "turned off") {
		t.Errorf("err = %v, but no place of the setting was given", err)
	}
	c = startFakeSwitch(t, silent).client(t, WithTimeout(50*time.Millisecond), WithSettingPlace("System > X"))
	_, err = c.Read(context.Background(), []Tag{TagModel})
	wantSubstr(t, err, "It may also be turned off on the switch: look in its web UI under System > X")
}

// A switch that has answered can be reached and has NSDP on, whatever is lost later.
func TestNoHintOnceTheSwitchHasAnswered(t *testing.T) {
	var asked atomic.Int32
	c := startFakeSwitch(t, func(r Packet) [][]byte {
		if asked.Add(1) > 1 {
			return nil
		}
		return [][]byte{answerTo(t, r, "X", nil)}
	}).client(t, WithTimeout(200*time.Millisecond), WithSettingPlace("System > X"))
	if _, err := c.Read(context.Background(), []Tag{TagModel}); err != nil {
		t.Fatal(err)
	}
	_, err := c.Read(context.Background(), []Tag{TagModel})
	wantSubstr(t, err, "nothing came back at all")
	if strings.Contains(err.Error(), "own network") || strings.Contains(err.Error(), "turned off") {
		t.Errorf("err = %v, want no hint after an answer", err)
	}
}

// Every model with NSDP has a place for its setting, and no other one.
func TestSettingPlaces(t *testing.T) {
	for _, m := range model.Models() {
		if (SettingPlace(m) != "") != m.HasBackend(model.BackendNSDP) {
			t.Errorf("%s: %q", m.Key, SettingPlace(m))
		}
	}
}

// Or a late reply to the old client would answer the new one.
func TestANewClientDoesNotRepeatASequenceNumber(t *testing.T) {
	f := startFakeSwitch(t, func(r Packet) [][]byte { return [][]byte{answerTo(t, r, "X", nil)} })
	seen := map[uint32]bool{}
	for range 5 {
		if _, err := f.client(t).Read(context.Background(), []Tag{TagModel}); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range f.sent() {
		if seen[r.Sequence] || r.Sequence == 0 || r.Sequence > 0xFFFF {
			t.Errorf("sequence number %d is repeated or out of range", r.Sequence)
		}
		seen[r.Sequence] = true
	}
}

func TestNextSequenceSkipsZero(t *testing.T) {
	lastSequence.Store(0xFFFE)
	if a, b := nextSequence(), nextSequence(); a != 0xFFFF || b != 1 {
		t.Errorf("after 0xFFFE come %#x and %#x, want 0xffff and 1", a, b)
	}
}

// Two clients on one port must not have requests under way at once, also when
// the first gets no answer.
func TestRequestsFromOnePortTakeTurns(t *testing.T) {
	// On a busy computer this passes before the request is sent if it is short.
	const firstWaits = 2 * time.Second
	port := freePort(t)
	arrived := make(chan struct{}, 1)
	first := startFakeSwitch(t, func(Packet) [][]byte { arrived <- struct{}{}; return nil })
	secondArrived := make(chan time.Time, 1)
	second := startFakeSwitch(t, func(r Packet) [][]byte {
		secondArrived <- time.Now()
		return [][]byte{answerTo(t, r, "X", nil)}
	})
	failed := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := first.client(t, WithClientPort(port), WithTimeout(firstWaits)).Read(context.Background(), []Tag{TagModel})
		failed <- err
	}()
	select {
	case <-arrived:
	case err := <-failed:
		t.Fatalf("the first request did not arrive: %v", err)
	}
	c := second.client(t, WithClientPort(port))
	c.portWait = time.Millisecond // only for other programs, not for the turn
	if _, err := c.Read(context.Background(), []Tag{TagModel}); err != nil {
		t.Fatal(err)
	}
	if after := (<-secondArrived).Sub(start); after < firstWaits {
		t.Errorf("the second request was sent after %v, want it to wait for the first, which takes %v", after, firstWaits)
	}
	wantSubstr(t, <-failed, "timed out")
}

// Cancelled while waiting for the turn, a request must not be sent, and whoever
// is behind it must still get a turn.
func TestCancellingGivesTheTurnAway(t *testing.T) {
	port := freePort(t)
	holderSwitch, waiterSwitch := startFakeSwitch(t, silent), startFakeSwitch(t, silent)
	answering := startFakeSwitch(t, func(r Packet) [][]byte { return [][]byte{answerTo(t, r, "X", nil)} })
	read := func(ctx context.Context, f *fakeSwitch) <-chan error {
		c := f.client(t, WithClientPort(port), WithTimeout(20*time.Second))
		done := make(chan error, 1)
		go func() { _, err := c.Read(ctx, []Tag{TagModel}); done <- err }()
		return done
	}
	holderCtx, cancelHolder := context.WithCancel(context.Background())
	defer cancelHolder()
	waiterCtx, cancelWaiter := context.WithCancel(context.Background())
	defer cancelWaiter()

	holder := read(holderCtx, holderSwitch)
	holderSwitch.waitFor(t, 1)
	waiter := read(waiterCtx, waiterSwitch)
	last := read(context.Background(), answering)
	time.Sleep(20 * time.Millisecond) // for both to be waiting

	cancelWaiter()
	err := <-waiter
	if !errors.Is(err, context.Canceled) || !errors.Is(err, model.ErrNSDP) {
		t.Errorf("waiter's error = %v, want context.Canceled and model.ErrNSDP", err)
	}
	wantSubstr(t, err, "nothing was sent for an NSDP READ_REQUEST to 127.0.0.1")

	cancelHolder()
	wantSubstr(t, <-holder, "cancelled before the switch answered")
	if err := <-last; err != nil {
		t.Errorf("the request behind them: %v", err)
	}
	if n := len(waiterSwitch.sent()); n != 0 {
		t.Errorf("the cancelled waiter sent %d requests", n)
	}
}

func TestAnEndedContextSendsNothing(t *testing.T) {
	f := startFakeSwitch(t, silent)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, port := range []int{0, freePort(t)} {
		c := f.client(t, WithClientPort(port), WithAuthScheme("v1"))
		if _, err := c.Write(ctx, []TLVEntry{DhcpTLV(true)}, "pw"); !errors.Is(err, context.Canceled) {
			t.Errorf("Write error = %v, want context.Canceled", err)
		}
	}
	time.Sleep(20 * time.Millisecond)
	if n := len(f.sent()); n != 0 {
		t.Errorf("%d requests were sent", n)
	}
}

func TestPortOfAnotherProgram(t *testing.T) {
	f := startFakeSwitch(t, func(r Packet) [][]byte { return [][]byte{answerTo(t, r, "X", nil)} })
	other, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	c := f.client(t, WithClientPort(other.LocalAddr().(*net.UDPAddr).Port))

	c.portWait = 50 * time.Millisecond
	_, err = c.Read(context.Background(), []Tag{TagModel})
	wantSubstr(t, err, "nothing was sent")
	wantSubstr(t, err, "is in use by another program")
	if !errors.Is(err, model.ErrNSDP) || !portInUse(err) {
		t.Errorf("err = %v, want it to wrap model.ErrNSDP and the bind's error", err)
	}

	c.portWait = 20 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err = c.Read(ctx, []Tag{TagModel}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded", err)
	}
	wantSubstr(t, err, "nothing was sent")
	if n := len(f.sent()); n != 0 {
		t.Errorf("%d requests were sent without the port", n)
	}

	// It is waited for.
	time.AfterFunc(100*time.Millisecond, func() { _ = other.Close() })
	if _, err := c.Read(context.Background(), []Tag{TagModel}); err != nil {
		t.Errorf("after the other program let go: %v", err)
	}
}

// What three real GS110EMX answered on 2026-12-30: see the notes in the file.
func TestMeasuredRepliesAreAccepted(t *testing.T) {
	data, err := os.ReadFile("testdata/gs110emx_reply_headers.json")
	if err != nil {
		t.Fatal(err)
	}
	var measured struct {
		Hosts     []string
		Sequences []uint32
		Reply     struct {
			Op        Op
			Result    uint16
			ClientMAC string `json:"client_mac"`
		}
	}
	if err := json.Unmarshal(data, &measured); err != nil {
		t.Fatal(err)
	}
	mac, err := hex.DecodeString(measured.Reply.ClientMAC)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range measured.Hosts {
		for _, sequence := range measured.Sequences {
			m := matcher{request: BuildReadRequest(mac, zeroMAC, sequence, []Tag{TagHostname}), address: netip.MustParseAddr(host)}
			reply := Packet{Op: measured.Reply.Op, Result: measured.Reply.Result, ClientMAC: mac, ServerMAC: bytesRepeat(0xaa, 6), Sequence: sequence}
			wire, err := reply.Encode()
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := m.match(wire, m.address); !ok {
				t.Errorf("%s, number %#x: not accepted: %s", host, sequence, m.unanswered())
			}
		}
	}
	if len(measured.Hosts)*len(measured.Sequences) != 6 {
		t.Errorf("read %d hosts and %d numbers from the file, want 3 and 2", len(measured.Hosts), len(measured.Sequences))
	}
}

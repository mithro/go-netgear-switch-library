package virtual

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
)

// These tests drive the real NSDP client against a face that answers badly.

// nsdpPort returns a UDP port that nothing uses, to stand in for 63321.
func nsdpPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func nsdpClient(t *testing.T, clientPort, serverPort int, timeout time.Duration) *nsdp.UDPClient {
	t.Helper()
	c, err := nsdp.NewUDPClient("127.0.0.1", nsdp.WithClientPort(clientPort), nsdp.WithServerPort(serverPort), nsdp.WithTimeout(timeout))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func pvidWrite(t *testing.T, port, vlan int) []nsdp.TLVEntry {
	t.Helper()
	tlv, err := nsdp.PvidTLV(port, vlan)
	if err != nil {
		t.Fatal(err)
	}
	return []nsdp.TLVEntry{tlv}
}

// proper is the good reply, sent at once.
func proper(reply nsdp.Packet) []NsdpReply { return []NsdpReply{{Packet: reply}} }

// Every fake of a model with NSDP echoes what a real GS110EMX did, and all 32
// bits of the number, as the firmware of a GS105PE does in a simulator.
func TestNsdpFaceEchoesTheRequest(t *testing.T) {
	for _, seed := range []func() *State{SeedGS110EMX, SeedGS105PE, SeedGS305EP} {
		st := seed()
		t.Run(st.ModelKey, func(t *testing.T) {
			port, _ := startNsdpFace(t, st)
			conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			mac := []byte{2, 0, 0, 0, 0, 1}
			write, err := nsdp.BuildWriteRequest(mac, nil, 0x9ABCDEF0, "wrong", nil)
			if err != nil {
				t.Fatal(err)
			}
			for want, req := range map[nsdp.Op]nsdp.Packet{
				nsdp.OpReadResponse:  nsdp.BuildReadRequest(mac, nil, 0x12345678, []nsdp.Tag{nsdp.TagHostname}),
				nsdp.OpWriteResponse: write,
			} {
				wire, err := req.Encode()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Write(wire); err != nil {
					t.Fatal(err)
				}
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 65535)
				n, err := conn.Read(buf)
				if err != nil {
					t.Fatal(err)
				}
				got, err := nsdp.DecodePacket(buf[:n])
				if err != nil {
					t.Fatal(err)
				}
				if got.Op != want || got.Sequence != req.Sequence || string(got.ClientMAC) != string(mac) || string(got.ServerMAC) != string(st.NsdpMac[:]) {
					t.Errorf("reply to %s = %+v, want its number, its client and the switch's own MAC", req.Op, got)
				}
			}
		})
	}
}

// A switch answers the first write only when the second arrives, and refuses to
// answer the second: the old reply must not confirm it.
func TestLateReplyToAWriteDoesNotConfirmTheNext(t *testing.T) {
	for _, seed := range []func() *State{SeedGS110EMX, SeedGS105PE} { // v2 and v1
		st := seed()
		t.Run(st.ModelKey, func(t *testing.T) {
			serverPort, face := startNsdpFace(t, st)
			var late *nsdp.Packet
			face.SetReplies(func(req, reply nsdp.Packet) []NsdpReply {
				if req.Op == nsdp.OpReadRequest {
					return proper(reply)
				}
				if late == nil {
					late = &reply
					return nil
				}
				return proper(*late)
			})
			client := nsdpClient(t, nsdpPort(t), serverPort, 200*time.Millisecond)
			for i, want := range []string{"nothing came back", "1 datagram(s) arrived that do not answer it: one with sequence number"} {
				_, err := client.Write(context.Background(), pvidWrite(t, 1, 5+i), "password")
				if !errors.Is(err, model.ErrNSDP) || !strings.Contains(err.Error(), want) ||
					!strings.Contains(err.Error(), "whether it took effect is unknown") {
					t.Errorf("write %d: error = %v, want one with %q", i+1, err, want)
				}
			}
		})
	}
}

// The reply to a read that timed out must not answer the next read, by a timer
// this time, and a reply sent twice must not answer it either.
func TestLateAndRepeatedRepliesDoNotAnswerTheNextRead(t *testing.T) {
	st := SeedGS105PE()
	serverPort, face := startNsdpFace(t, st)
	number := 0
	face.SetReplies(func(_, reply nsdp.Packet) []NsdpReply {
		number++
		switch number {
		case 1: // arrives while the second request waits
			return []NsdpReply{{Packet: reply, After: 150 * time.Millisecond}}
		case 2: // twice, the copy during the third
			return []NsdpReply{{Packet: reply, After: 200 * time.Millisecond}, {Packet: reply, After: 300 * time.Millisecond}}
		default:
			return []NsdpReply{{Packet: reply, After: 200 * time.Millisecond}}
		}
	})
	clientPort := nsdpPort(t)
	impatient := nsdpClient(t, clientPort, serverPort, 100*time.Millisecond)
	if _, err := impatient.Read(context.Background(), []nsdp.Tag{nsdp.TagModel}); err == nil {
		t.Fatal("the first read got an answer that was not sent yet")
	}
	client := nsdpClient(t, clientPort, serverPort, 5*time.Second)
	for _, tag := range []nsdp.Tag{nsdp.TagHostname, nsdp.TagMAC} {
		got, err := client.Read(context.Background(), []nsdp.Tag{tag})
		if err != nil {
			t.Fatal(err)
		}
		if len(got.TLVs) != 1 || got.TLVs[0].Tag != tag {
			t.Errorf("asked for %#x, got %+v", uint16(tag), got.TLVs)
		}
	}
}

// Two requests from different ports are answered in the opposite order, each
// with the other's reply first.
func TestSwappedRepliesReachTheirRequests(t *testing.T) {
	st := SeedGS105PE()
	serverPort, face := startNsdpFace(t, st)
	face.SetReplies(func(req, reply nsdp.Packet) []NsdpReply {
		other := reply
		other.Sequence += 1000
		other.TLVs = nil
		delay := 100 * time.Millisecond
		if req.TLVs[0].Tag == nsdp.TagModel {
			delay *= 3 // overtaken
		}
		return []NsdpReply{{Packet: other}, {Packet: reply, After: delay}}
	})
	var wg sync.WaitGroup
	for _, tag := range []nsdp.Tag{nsdp.TagModel, nsdp.TagHostname} {
		client := nsdpClient(t, 0, serverPort, 5*time.Second)
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := client.Read(context.Background(), []nsdp.Tag{tag})
			if err != nil {
				t.Error(err)
			} else if len(got.TLVs) != 1 || got.TLVs[0].Tag != tag {
				t.Errorf("asked for %#x, got %+v", uint16(tag), got.TLVs)
			}
		}()
	}
	wg.Wait()
}

// Stop must not wait for a reply that is still held back.
func TestNsdpFaceStopDropsHeldReplies(t *testing.T) {
	face := NewNsdpFace(SeedGS105PE(), "127.0.0.1")
	port, err := face.Start()
	if err != nil {
		t.Fatal(err)
	}
	face.SetReplies(func(_, reply nsdp.Packet) []NsdpReply { return []NsdpReply{{Packet: reply, After: time.Hour}} })
	if _, err := nsdpClient(t, 0, port, 50*time.Millisecond).Read(context.Background(), []nsdp.Tag{nsdp.TagModel}); err == nil {
		t.Error("got a reply that was held back")
	}
	if err := face.Stop(); err != nil {
		t.Error(err)
	}
}

// Many clients on one port: each must get its own switch's answer.
func TestClientsOfOnePortGetTheirOwnSwitch(t *testing.T) {
	clientPort := nsdpPort(t)
	ports := map[string]int{}
	for _, st := range []*State{SeedGS110EMX(), SeedGS105PE(), SeedGS305EP()} {
		port, _ := startNsdpFace(t, st)
		ports[st.ModelKey] = port
	}
	var wg sync.WaitGroup
	for range 4 {
		for key, port := range ports {
			client := nsdpClient(t, clientPort, port, 5*time.Second)
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 10 {
					got, err := client.Read(context.Background(), []nsdp.Tag{nsdp.TagModel})
					if err != nil {
						t.Error(err)
					} else if name := string(got.TLVs[0].Value); !strings.EqualFold(name, key) {
						t.Errorf("asked the %s, got the answer of a %s", key, name)
					}
				}
			}()
		}
	}
	wg.Wait()
}

// Overlapping v2 writes to one switch: each salt must last until its write, also
// when the clients have ports of their own.
func TestV2WritesToOneSwitchTakeTurns(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprintf("one port %t", shared), func(t *testing.T) {
			serverPort, face := startNsdpFace(t, SeedGS110EMX())
			// Slow enough for the writes to overlap.
			var before nsdp.Tag
			face.SetReplies(func(req, reply nsdp.Packet) []NsdpReply {
				if shared && req.Op == nsdp.OpWriteRequest && before != nsdp.TagAuthV2Salt {
					t.Errorf("a request for %#x came between a salt and its write", uint16(before))
				}
				before = req.TLVs[0].Tag
				return []NsdpReply{{Packet: reply, After: 5 * time.Millisecond}}
			})
			clientPort := 0
			if shared {
				clientPort = nsdpPort(t)
			}
			// Somebody reads all the time.
			ctx, stopReading := context.WithCancel(context.Background())
			reader := nsdpClient(t, clientPort, serverPort, 5*time.Second)
			stopped := make(chan struct{})
			go func() {
				defer close(stopped)
				for ctx.Err() == nil {
					if _, err := reader.Read(ctx, []nsdp.Tag{nsdp.TagModel}); err != nil && ctx.Err() == nil {
						t.Error(err)
					}
				}
			}()
			defer func() { stopReading(); <-stopped }()
			var wg sync.WaitGroup
			for port := 1; port <= 8; port++ {
				client := nsdpClient(t, clientPort, serverPort, 5*time.Second)
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, err := client.Write(context.Background(), pvidWrite(t, port, 5), "password"); err != nil {
						t.Errorf("port %d: %v", port, err)
					}
				}()
			}
			wg.Wait()
		})
	}
}

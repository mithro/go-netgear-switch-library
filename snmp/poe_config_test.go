package snmp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

func priorityTables(codes ...int64) map[string][]Row {
	rows := make([]Row, 0, len(codes))
	for i, code := range codes {
		rows = append(rows, Row{OID: fmt.Sprintf("%s.1.%d", PethPsePortPriority, i+1), Value: code})
	}
	return map[string][]Row{PethPsePortPriority: rows}
}

func TestSetPoEConfigPriority(t *testing.T) {
	for _, tc := range []struct {
		key, priority string
		code          int // 0: refused
	}{
		{"gsm7252ps", "critical", 1}, {"gsm7252ps", "High", 2}, {"gsm7252ps", "medium", 0}, {"gsm7252ps", "low", 4},
		{"gsm7228ps", "medium", 3}, {"m4300-16x", "medium", 3}, {"m4300-16x", "4", 0},
	} {
		client := newFakeWriteClient(priorityTables(4, 4, 4), true)
		w, err := NewWriter(client, mustModel(t, tc.key))
		if err != nil {
			t.Fatal(err)
		}
		err = w.SetPoEConfig(context.Background(), 2, model.PoEConfig{Priority: model.Ptr(model.PoEPriority(tc.priority))}, false)
		if tc.code == 0 {
			if !errors.Is(err, model.ErrUnsupportedCapability) || len(client.sets) != 0 {
				t.Errorf("%s, %s: %v after %d requests, want none", tc.key, tc.priority, err, len(client.sets))
			}
			continue
		}
		want, wantErr := NewSetVarbind(PethPsePortPriority+".1.2", tc.code, "i")
		if wantErr != nil {
			t.Fatal(wantErr)
		}
		if err != nil || len(client.sets) != 1 || client.sets[0] != want {
			t.Errorf("%s, %s: %v, sent %v, want %v", tc.key, tc.priority, err, client.sets, want)
		}
	}
}

func TestSetPoEConfigOverSNMPRefuses(t *testing.T) {
	high := model.PoEConfig{Priority: model.Ptr(model.PoEPriorityHigh)}
	for _, tc := range []struct {
		name, key string
		port      int
		config    model.PoEConfig
		kind      error
		want      string
	}{
		{"nothing", "gsm7252ps", 1, model.PoEConfig{}, model.ErrConfig, "names no setting"},
		{"limit", "gsm7252ps", 1, model.PoEConfig{PowerLimitMw: model.Ptr(5000)}, model.ErrUnsupportedCapability, "use the HTTP backend"},
		{"mixed", "gsm7252ps", 1, model.PoEConfig{Priority: high.Priority, LimitType: model.Ptr(model.PoELimitTypeUser)}, model.ErrUnsupportedCapability, "use the HTTP backend"},
		{"GS728TPP", "gs728tpp", 1, high, model.ErrUnsupportedCapability, "use the HTTP backend"},
		{"no PoE", "m4300-24x", 1, high, model.ErrUnsupportedCapability, "no PoE"},
		{"port 0", "gsm7252ps", 0, high, model.ErrSNMP, "port 0"},
		{"protected", "gsm7252ps", 2, high, model.ErrProtectedPort, "force"},
		{"no PoE port", "gsm7252ps", 50, high, model.ErrSNMP, "no PoE port"},
	} {
		client := newFakeWriteClient(priorityTables(4, 4), true)
		w, err := NewWriter(client, mustModel(t, tc.key), WithProtectedPorts(2))
		if err != nil {
			t.Fatal(err)
		}
		err = w.SetPoEConfig(context.Background(), tc.port, tc.config, false)
		if !errors.Is(err, tc.kind) || !strings.Contains(err.Error(), tc.want) || len(client.sets) != 0 {
			t.Errorf("%s: %v after %d requests, want %q and none", tc.name, err, len(client.sets), tc.want)
		}
	}
	client := newFakeWriteClient(priorityTables(4, 4), false) // which takes a change and forgets it
	w, err := NewWriter(client, mustModel(t, "gsm7252ps"), WithProtectedPorts(2))
	if err != nil {
		t.Fatal(err)
	}
	var failed *model.WriteVerificationError
	if err := w.SetPoEConfig(context.Background(), 2, high, true); !errors.As(err, &failed) || len(client.sets) != 1 {
		t.Errorf("not applied: %v after %d requests", err, len(client.sets))
	}
}

// The client sends a request without an answer once more. What the switch did is then
// not known.
func TestSetPoEConfigWithoutAnAnswer(t *testing.T) {
	client := &unansweredSet{fakeWriteClient: newFakeWriteClient(priorityTables(4, 4), true)}
	client.silent, client.requests = silentAgent(t)
	w, err := NewWriter(client, mustModel(t, "gsm7252ps"))
	if err != nil {
		t.Fatal(err)
	}
	err = w.SetPoEConfig(context.Background(), 1, model.PoEConfig{Priority: model.Ptr(model.PoEPriorityHigh)}, false)
	if !errors.Is(err, model.ErrSNMP) || !strings.Contains(err.Error(), "port 1") || !strings.Contains(err.Error(), "it is not known whether the switch applied it") {
		t.Errorf("err = %v", err)
	}
	if n := client.requests(); n != 2 {
		t.Errorf("the switch got %d requests, want 2", n)
	}
}

// unansweredSet reads from tables and writes to an agent that does not answer.
type unansweredSet struct {
	*fakeWriteClient
	silent   *GoSNMPClient
	requests func() int
}

func (c *unansweredSet) Set(ctx context.Context, vb SetVarbind) error { return c.silent.Set(ctx, vb) }

func silentAgent(t *testing.T) (*GoSNMPClient, func() int) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return NewGoSNMPClient(conn.LocalAddr().String(), "public", WithTimeout(50*time.Millisecond)), func() int {
		n, buf := 0, make([]byte, 1500)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if _, _, err := conn.ReadFrom(buf); err != nil {
				return n
			}
			n++
		}
	}
}

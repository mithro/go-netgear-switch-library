package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

const secretName = "test-do-not-show"

// The name must not show in any way of printing a community, also inside other values.
func TestSNMPCommunityNameIsHidden(t *testing.T) {
	name := NewSNMPCommunityName(secretName)
	c := SNMPCommunity{Position: 3, Access: SNMPReadOnly, AllowFrom: AnySNMPAddress, NameLength: name.Len(), Name: name}
	inside := struct {
		c    SNMPCommunity
		p    *SNMPCommunity
		name SNMPCommunityName
		any  any
	}{c, &c, name, c}
	verify := &WriteVerificationError{Msg: "x", Before: c, After: &c}
	for _, v := range []any{
		name, &name, c, &c, []SNMPCommunity{c}, inside, &inside, SNMPCommunityRef{Name: name}, verify,
		SNMPAccess{Communities: []SNMPCommunity{c}}, SNMPCommunityResult{Before: &c, After: &c}, map[string]any{"c": c},
	} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			text := fmt.Sprintf(format, v)
			if strings.Contains(text, secretName) || strings.Contains(text, fmt.Sprintf("%x", secretName)) {
				t.Errorf("%T with %s: %s", v, format, text)
			}
		}
		var log bytes.Buffer
		slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "v", v)
		slog.New(slog.NewTextHandler(&log, nil)).Info("x", "v", v)
		text, _ := json.Marshal(v)
		if all := string(text) + log.String(); strings.Contains(all, secretName) {
			t.Errorf("%T as JSON or in a log: %s", v, all)
		}
	}
	if name.Reveal() != secretName || !name.Is(NewSNMPCommunityName(secretName)) || name.Is(NewSNMPCommunityName("Test-do-not-show")) {
		t.Error("Reveal or Is does not work")
	}
	if none := (SNMPCommunityName{}); none.String() != "" || none.Reveal() != "" {
		t.Error("no name does not read as none")
	}
}

func TestSNMPCommunityNameCheck(t *testing.T) {
	for name, ok := range map[string]bool{
		"t": true, "test ro": true, strings.Repeat("t", 16): true,
		"": false, strings.Repeat("t", 17): false, "tëst": false, "test\n": false, "test\x7f": false,
	} {
		err := NewSNMPCommunityName(name).Check()
		if ok != (err == nil) || err != nil && !errors.Is(err, ErrConfig) {
			t.Errorf("%q: %v", name, err)
		}
		if err != nil && len(name) > 1 && strings.Contains(err.Error(), name) {
			t.Errorf("the error shows the name: %v", err)
		}
	}
}

func TestParseSNMPAllowFrom(t *testing.T) {
	for _, tc := range []struct{ from, address, mask, back string }{
		{"any", "0.0.0.0", "0.0.0.0", "any"},
		{"0.0.0.0/0", "0.0.0.0", "0.0.0.0", "any"},
		{"192.0.2.7", "192.0.2.7", "255.255.255.255", "192.0.2.7"},
		{"192.0.2.7/32", "192.0.2.7", "255.255.255.255", "192.0.2.7"},
		{"192.0.2.0/24", "192.0.2.0", "255.255.255.0", "192.0.2.0/24"},
		{"128.0.0.0/1", "128.0.0.0", "128.0.0.0", "128.0.0.0/1"},
	} {
		address, mask, err := ParseSNMPAllowFrom(tc.from)
		if err != nil || address != tc.address || mask != tc.mask {
			t.Errorf("%s = %s %s, %v", tc.from, address, mask, err)
		}
		if back, err := SNMPAllowFrom(address, mask); err != nil || back != tc.back {
			t.Errorf("%s comes back as %s, %v", tc.from, back, err)
		}
	}
	for _, from := range []string{"", "ANY", "all", "192.0.2.7/24", "0.0.0.0", "0.0.0.0/8", "192.0.2.0/33", "192.0.2.0/255.255.255.0", "2001:db8::1", "::/0", "192.0.2", "::ffff:192.0.2.1"} {
		if _, _, err := ParseSNMPAllowFrom(from); !errors.Is(err, ErrConfig) {
			t.Errorf("%q: %v, want an error", from, err)
		}
	}
	// A name in the wrong place is not repeated.
	_, _, err := ParseSNMPAllowFrom(secretName)
	for _, err := range []error{err, SNMPAccessMode(secretName).Check()} {
		if !errors.Is(err, ErrConfig) || strings.Contains(err.Error(), secretName) {
			t.Errorf("%v, want an error without the name", err)
		}
	}
	// What a switch can hold but this library does not write.
	for _, tc := range [][3]string{
		{"192.0.2.7", "0.0.0.0", "192.0.2.7 mask 0.0.0.0"},
		{"192.0.2.7", "255.255.255.0", "nobody"},
		{"192.0.2.1", "255.255.0.255", "nobody"},
		{"192.0.0.1", "255.255.0.255", "192.0.0.1 mask 255.255.0.255"},
	} {
		if got, err := SNMPAllowFrom(tc[0], tc[1]); err != nil || got != tc[2] {
			t.Errorf("%v = %q, %v", tc, got, err)
		}
	}
	if _, err := SNMPAllowFrom("", "0.0.0.0"); !errors.Is(err, ErrConfig) {
		t.Errorf("no address: %v", err)
	}
}

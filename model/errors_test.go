package model_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// TestSentinelErrors verifies sentinel errors can be matched with errors.Is.
func TestSentinelErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want error
	}{
		{
			name: "ErrProtectedPort direct",
			err:  model.ErrProtectedPort,
			want: model.ErrProtectedPort,
		},
		{
			name: "ErrProtectedPort wrapped",
			err:  fmt.Errorf("x: %w", model.ErrProtectedPort),
			want: model.ErrProtectedPort,
		},
		{
			name: "ErrUnsupportedCapability",
			err:  model.ErrUnsupportedCapability,
			want: model.ErrUnsupportedCapability,
		},
		{
			name: "ErrKnownUnimplemented",
			err:  model.ErrKnownUnimplemented,
			want: model.ErrKnownUnimplemented,
		},
		{
			name: "ErrCredential",
			err:  model.ErrCredential,
			want: model.ErrCredential,
		},
		{
			name: "ErrConfig",
			err:  model.ErrConfig,
			want: model.ErrConfig,
		},
		{
			name: "ErrUnknownModel",
			err:  model.ErrUnknownModel,
			want: model.ErrUnknownModel,
		},
		{
			name: "ErrSNMP",
			err:  model.ErrSNMP,
			want: model.ErrSNMP,
		},
		{
			name: "ErrNSDP",
			err:  model.ErrNSDP,
			want: model.ErrNSDP,
		},
		{
			name: "ErrHTTP",
			err:  model.ErrHTTP,
			want: model.ErrHTTP,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !errors.Is(tt.err, tt.want) {
				t.Errorf("errors.Is(%v, %v) = false, want true", tt.err, tt.want)
			}
		})
	}
}

// TestHTTPErrorHierarchy verifies ErrHTTPAuth and ErrHTTPUnexpectedPage
// are specialisations of ErrHTTP.
func TestHTTPErrorHierarchy(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{
			name: "ErrHTTPAuth matches ErrHTTP",
			err:  model.ErrHTTPAuth,
		},
		{
			name: "ErrHTTPUnexpectedPage matches ErrHTTP",
			err:  model.ErrHTTPUnexpectedPage,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !errors.Is(tt.err, model.ErrHTTP) {
				t.Errorf("errors.Is(%v, model.ErrHTTP) = false, want true", tt.err)
			}
		})
	}
}

// TestWriteVerificationError verifies the error message formatting.
func TestWriteVerificationError(t *testing.T) {
	err := &model.WriteVerificationError{
		Msg:    "pvid mismatch",
		Before: 1,
		After:  5,
	}

	got := err.Error()
	want := "pvid mismatch (before=1 after=5)"

	if got != want {
		t.Errorf("WriteVerificationError.Error() = %q, want %q", got, want)
	}
}

// TestWriteVerificationErrorWrapped verifies errors.As can extract
// WriteVerificationError through wrapping.
func TestWriteVerificationErrorWrapped(t *testing.T) {
	original := &model.WriteVerificationError{
		Msg:    "config mismatch",
		Before: "old",
		After:  "new",
	}
	wrapped := fmt.Errorf("failed to verify write: %w", original)

	var wve *model.WriteVerificationError
	if !errors.As(wrapped, &wve) {
		t.Errorf("errors.As() = false, want true")
	}

	if wve != original {
		t.Errorf("errors.As() extracted %v, want %v", wve, original)
	}
}

// The states can be pointers, which must not print as addresses.
func TestWriteVerificationErrorShowsPointers(t *testing.T) {
	var none *bool
	for _, tc := range []struct {
		before, after any
		want          string
	}{
		{model.Ptr(true), model.Ptr(false), "(before=true after=false)"},
		{model.Ptr("a b"), none, `(before="a b" after=<nil>)`},
		{model.Ptr(model.AutoPortSpeed()), nil, "(before=auto after=<nil>)"},
		{struct{ A, B *int }{model.Ptr(3), nil}, struct{ A, B *int }{}, "(before={A:3 B:<nil>} after={<nil> <nil>})"},
		{[]*string{model.Ptr("x"), nil}, map[int]*bool{10: model.Ptr(true), 9: none}, `(before=["x" <nil>] after=map[9:<nil> 10:true])`},
		{model.IPv6Config{Enabled: model.Ptr(true), Addresses: []model.IPv6Address{{Address: "fe80::1", PrefixLen: 64}}}, struct{ X any }{model.Ptr(1)},
			"(before={Enabled:true Interface:<nil> Addresses:[{Address:fe80::1 PrefixLen:64 Scope: Origin:<nil> OriginText:<nil>}] Gateways:[] DHCP:<nil> Autoconfig:<nil>} after={X:1})"},
		{struct{ Name *model.SNMPCommunityName }{model.Ptr(model.NewSNMPCommunityName("made-up"))}, 1, "(before={(hidden)} after=1)"},
	} {
		err := &model.WriteVerificationError{Msg: "x", Before: tc.before, After: tc.after}
		if got := err.Error(); got != "x "+tc.want {
			t.Errorf("got %q, want %q", got, "x "+tc.want)
		}
	}
}

// What only the read failed with does not make an accepted change look like one that was
// not made.
func TestNotReadBack(t *testing.T) {
	err := model.NotReadBack("the PVID of port 3", fmt.Errorf("%w: %w: %w: %w: %w: %w", model.ErrSNMP, model.ErrNothingChanged, model.ErrLockOut, model.ErrUnsupportedCapability, model.ErrConfig, &model.WriteVerificationError{Msg: "x"}))
	if !errors.Is(err, model.ErrNotReadBack) || !errors.Is(err, model.ErrSNMP) || !errors.As(err, new(*model.WriteVerificationError)) {
		t.Errorf("%v does not match what it should", err)
	}
	for _, not := range []error{model.ErrNothingChanged, model.ErrLockOut, model.ErrProtectedPort, model.ErrUnsupportedCapability, model.ErrConfig, model.ErrHTTP} {
		if errors.Is(err, not) {
			t.Errorf("matches %v", not)
		}
	}
	if want := "the PVID of port 3: the switch accepted the change, but it could not be read back: snmp error: "; !strings.HasPrefix(err.Error(), want) {
		t.Errorf("%q, want it to begin with %q", err, want)
	}
}

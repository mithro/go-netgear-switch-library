package nsdp

import (
	"bytes"
	"errors"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestVLANDestroyTLV(t *testing.T) {
	tlv, err := VLANDestroyTLV(0x0139) // vlan 313
	if err != nil {
		t.Fatalf("VLANDestroyTLV: %v", err)
	}
	if tlv.Tag != TagVLANDestroy {
		t.Fatalf("tag = %#x, want TagVLANDestroy (%#x)", tlv.Tag, TagVLANDestroy)
	}
	if !bytes.Equal(tlv.Value, []byte{0x01, 0x39}) {
		t.Fatalf("value = % x, want 01 39 (big-endian vlan)", tlv.Value)
	}
}

func TestPortNameTLV(t *testing.T) {
	tlv, err := PortNameTLV(5, "uplink")
	if err != nil {
		t.Fatalf("PortNameTLV: %v", err)
	}
	if tlv.Tag != TagPortName {
		t.Fatalf("tag = %#x, want TagPortName (%#x)", tlv.Tag, TagPortName)
	}
	want := append([]byte{0x05}, []byte("uplink")...)
	if !bytes.Equal(tlv.Value, want) {
		t.Fatalf("value = % x, want % x (port byte + utf-8 name)", tlv.Value, want)
	}
}

func TestHostnameTLV(t *testing.T) {
	tlv, err := HostnameTLV("plus-sw")
	if err != nil {
		t.Fatalf("HostnameTLV(\"plus-sw\") error = %v, want nil", err)
	}
	if tlv.Tag != TagHostname {
		t.Fatalf("tag = %#x, want TagHostname (%#x)", tlv.Tag, TagHostname)
	}
	if !bytes.Equal(tlv.Value, []byte("plus-sw")) {
		t.Fatalf("value = % x, want the bare ASCII name", tlv.Value)
	}
}

// TestHostnameTLVRejectsNonASCII mirrors pin write.py's hostname_tlv
// (write.py:160-168, pin b26eb1f), which does `name.encode("ascii")` and
// raises UnicodeEncodeError on any non-ASCII rune BEFORE the switch is
// ever touched. HostnameTLV must refuse the same way, before any I/O.
func TestHostnameTLVRejectsNonASCII(t *testing.T) {
	_, err := HostnameTLV("café-switch")
	if err == nil {
		t.Fatal("HostnameTLV(\"café-switch\") = nil error, want a non-ASCII rejection")
	}
	if !errors.Is(err, model.ErrNSDP) {
		t.Errorf("HostnameTLV(\"café-switch\") error = %v, want wrapping model.ErrNSDP", err)
	}
}

func TestResultAndErrorConstants(t *testing.T) {
	// The whole-value Result forms are (error byte << 8), matching the pin.
	cases := []struct {
		result, errByte int
	}{
		{ResultBadPasswordV2, ErrorAuthRejected},
		{ResultLockedV2, ErrorLocked},
		{ResultReadOnly, ErrorReadOnly},
		{ResultWriteOnly, ErrorWriteOnly},
		{ResultBadPassword, ErrorDenied},
	}
	for _, c := range cases {
		if c.result>>8 != c.errByte {
			t.Errorf("result %#04x >> 8 = %#x, want error byte %#x", c.result, c.result>>8, c.errByte)
		}
	}
}

func TestPacketErrorAttrRoundTrip(t *testing.T) {
	// A WRITE_RESPONSE blaming TagPassword (0x000A) with a v2-auth-rejected
	// result: error_attr (header bytes 4-5) must survive encode->decode, and
	// ErrorCode must extract the high byte.
	p := Packet{Op: OpWriteResponse, Result: ResultBadPasswordV2, ErrorAttr: uint16(TagPassword), Sequence: 7}
	wire, err := p.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got, err := DecodePacket(wire)
	if err != nil {
		t.Fatalf("DecodePacket: %v", err)
	}
	if got.ErrorAttr != uint16(TagPassword) {
		t.Fatalf("ErrorAttr = %#x, want TagPassword (%#x)", got.ErrorAttr, uint16(TagPassword))
	}
	if got.Result != ResultBadPasswordV2 {
		t.Fatalf("Result = %#04x, want %#04x", got.Result, ResultBadPasswordV2)
	}
	if got.ErrorCode() != ErrorAuthRejected {
		t.Fatalf("ErrorCode() = %#x, want ErrorAuthRejected (%#x)", got.ErrorCode(), ErrorAuthRejected)
	}
	// A request-style packet (ErrorAttr 0) still round-trips with 0.
	req := Packet{Op: OpWriteRequest, Sequence: 1}
	rw, _ := req.Encode()
	rgot, _ := DecodePacket(rw)
	if rgot.ErrorAttr != 0 {
		t.Fatalf("request ErrorAttr = %#x, want 0", rgot.ErrorAttr)
	}
}

func TestBuildWriteRequestV2_TokenFirst(t *testing.T) {
	token := []byte{0xc4, 0xaf, 0x7c, 0x00, 0xa6, 0xc4, 0x1a, 0x7d}
	pvid, _ := PvidTLV(1, 90)
	pkt := BuildWriteRequestV2([]byte{1, 2, 3, 4, 5, 6}, zeroMAC, 3, token, []TLVEntry{pvid})
	if pkt.Op != OpWriteRequest {
		t.Fatalf("op = %v, want WriteRequest", pkt.Op)
	}
	if len(pkt.TLVs) != 2 {
		t.Fatalf("TLV count = %d, want 2 (token + pvid)", len(pkt.TLVs))
	}
	// The AUTH_V2_PASSWORD token MUST be first (load-bearing ordering).
	if pkt.TLVs[0].Tag != TagAuthV2Password {
		t.Fatalf("TLVs[0].Tag = %#x, want TagAuthV2Password FIRST", pkt.TLVs[0].Tag)
	}
	if !bytes.Equal(pkt.TLVs[0].Value, token) {
		t.Fatalf("token = % x, want % x", pkt.TLVs[0].Value, token)
	}
	if pkt.TLVs[1].Tag != TagPortPVID {
		t.Fatalf("TLVs[1].Tag = %#x, want the config TLV (PVID) after the token", pkt.TLVs[1].Tag)
	}
}

// TestTLVsRefuseValuesTooWideForTheWire: a number cut to its field's width
// would name a different VLAN or port.
func TestTLVsRefuseValuesTooWideForTheWire(t *testing.T) {
	for _, vlan := range []int{-1, 65536 + 90} {
		if tlv, err := VLANDestroyTLV(vlan); !errors.Is(err, model.ErrNSDP) {
			t.Errorf("VLANDestroyTLV(%d) = % x, %v, want model.ErrNSDP", vlan, tlv.Value, err)
		}
	}
	for _, port := range []int{-1, 257} {
		if tlv, err := PortNameTLV(port, "x"); !errors.Is(err, model.ErrNSDP) {
			t.Errorf("PortNameTLV(%d) = % x, %v, want model.ErrNSDP", port, tlv.Value, err)
		}
	}
	pkt := Packet{Op: OpWriteRequest, TLVs: []TLVEntry{{Tag: TagHostname, Value: make([]byte, 0x10000)}}}
	if _, err := pkt.Encode(); !errors.Is(err, model.ErrNSDP) {
		t.Errorf("Encode with a 65536-byte value error = %v, want model.ErrNSDP", err)
	}
}

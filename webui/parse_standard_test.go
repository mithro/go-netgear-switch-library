package webui_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// readFixture reads a captured/synthetic HTTP fixture from testdata/http,
// mirroring the Python reference tests' `_FIX = Path(...) / "fixtures" /
// "http"` helper.
func readFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/http/" + name)
	if err != nil {
		t.Fatalf("readFixture(%q): %v", name, err)
	}
	return string(data)
}

func TestParseLoginRandAndHash(t *testing.T) {
	if got, ok := webui.ParseLoginRand(readFixture(t, "ntgrrc/gs305ep_login.html")); !ok || got != "1761741982" {
		t.Errorf("ParseLoginRand() = (%q, %v), want (\"1761741982\", true)", got, ok)
	}
	if got, ok := webui.ParseCSRFHash(readFixture(t, "py-netgear-plus/gs308ep_dashboard.html")); !ok || got != strings.Repeat("0", 32) {
		t.Errorf("ParseCSRFHash() = (%q, %v), want 32 zeros", got, ok)
	}
	if _, ok := webui.ParseLoginRand("<html>no rand here</html>"); ok {
		t.Errorf("ParseLoginRand(no rand) ok = true, want false")
	}
}

// TestParseMembershipWireCodes pins webui.ParseMembership/ParseSelectedVlan
// against a page made up for it: hiddenMem "21133" -> ports 1..5:
// 2=T,1=U,1=U,3=X,3=X (test_parse.py::test_parse_membership_wire_codes).
func TestParseMembershipWireCodes(t *testing.T) {
	const html = `<option selected value="90">90</option><input name="hiddenMem" id="hiddenMem" value="21133" type="hidden">`
	mem, err := webui.ParseMembership(html, 5)
	if err != nil {
		t.Fatalf("ParseMembership() error = %v", err)
	}
	want := map[int]model.VlanMode{
		1: model.VlanTagged,
		2: model.VlanUntagged,
		3: model.VlanUntagged,
		4: model.VlanExcluded,
		5: model.VlanExcluded,
	}
	for port, mode := range want {
		if mem[port] != mode {
			t.Errorf("mem[%d] = %v, want %v", port, mem[port], mode)
		}
	}
	if got, ok := webui.ParseSelectedVlan(html); !ok || got != 90 {
		t.Errorf("ParseSelectedVlan() = (%d, %v), want (90, true)", got, ok)
	}
}

// --- malformed/unexpected page -> error wrapping model.ErrHTTPUnexpectedPage
// (never silent/empty), mirroring test_parse.py's matching malformed-page
// tests.

const malformedPage = "<html><body>Not Found</body></html>"

func wantErrUnexpectedPage(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want one wrapping model.ErrHTTPUnexpectedPage")
	}
	if !errors.Is(err, model.ErrHTTPUnexpectedPage) {
		t.Errorf("error = %v, want wrapping model.ErrHTTPUnexpectedPage", err)
	}
	if !errors.Is(err, model.ErrHTTP) {
		t.Errorf("error = %v, want also wrapping model.ErrHTTP (specializes it)", err)
	}
}

func TestParseVLANIDsRejectsMalformedPage(t *testing.T) {
	_, err := webui.ParseVLANIDs(malformedPage)
	wantErrUnexpectedPage(t, err)
}

func TestParseMembershipRejectsMissingHiddenMem(t *testing.T) {
	_, err := webui.ParseMembership(malformedPage, 5)
	wantErrUnexpectedPage(t, err)
}

func TestParseMembershipRejectsUnknownWireCode(t *testing.T) {
	html := `<input name="hiddenMem" id="hiddenMem" value="99999" type="hidden">`
	_, err := webui.ParseMembership(html, 5)
	wantErrUnexpectedPage(t, err)
}

// TestParseSelectedVlanAbsent confirms ok=false (never a fabricated value)
// when the page carries no selected <option>.
func TestParseSelectedVlanAbsent(t *testing.T) {
	if got, ok := webui.ParseSelectedVlan(malformedPage); ok {
		t.Errorf("ParseSelectedVlan(malformed) = (%d, true), want ok=false", got)
	}
}

// TestParseSelectedVlanSelectedAfterValue exercises the second (fallback)
// attribute-order branch: `value=` before `selected`.
func TestParseSelectedVlanSelectedAfterValue(t *testing.T) {
	html := `<option value="41" selected>VLAN 41</option>`
	got, ok := webui.ParseSelectedVlan(html)
	if !ok || got != 41 {
		t.Errorf("ParseSelectedVlan() = (%d, %v), want (41, true)", got, ok)
	}
}

// TestParseCSRFHashAbsent confirms ok=false when no hash input is present.
func TestParseCSRFHashAbsent(t *testing.T) {
	if got, ok := webui.ParseCSRFHash(malformedPage); ok {
		t.Errorf("ParseCSRFHash(malformed) = (%q, true), want ok=false", got)
	}
}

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
// against gs305ep_membership.html: hiddenMem "21133" -> ports 1..5:
// 2=T,1=U,1=U,3=X,3=X (test_parse.py::test_parse_membership_wire_codes).
func TestParseMembershipWireCodes(t *testing.T) {
	html := readFixture(t, "gs305ep_membership.html")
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

// TestParsePVIDsAndVlanIDs pins webui.ParsePVIDs/ParseVLANIDs against
// gs305ep_pvid.html/gs305ep_vlancfg.html (test_parse.py::
// test_parse_pvids_and_vlan_ids).
func TestParsePVIDsAndVlanIDs(t *testing.T) {
	pvids, err := webui.ParsePVIDs(readFixture(t, "gs305ep_pvid.html"))
	if err != nil {
		t.Fatalf("ParsePVIDs() error = %v", err)
	}
	want := []model.Pvid{{Port: 1, Vlan: 90}, {Port: 2, Vlan: 1}}
	if len(pvids) != len(want) {
		t.Fatalf("ParsePVIDs() = %+v, want %+v", pvids, want)
	}
	for i := range want {
		if pvids[i] != want[i] {
			t.Errorf("ParsePVIDs()[%d] = %+v, want %+v", i, pvids[i], want[i])
		}
	}
	ids, err := webui.ParseVLANIDs(readFixture(t, "gs305ep_vlancfg.html"))
	if err != nil {
		t.Fatalf("ParseVLANIDs() error = %v", err)
	}
	wantIDs := []int{1, 90}
	if len(ids) != len(wantIDs) || ids[0] != wantIDs[0] || ids[1] != wantIDs[1] {
		t.Errorf("ParseVLANIDs() = %v, want %v", ids, wantIDs)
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

func TestParsePVIDsRejectsMalformedPage(t *testing.T) {
	_, err := webui.ParsePVIDs(malformedPage)
	wantErrUnexpectedPage(t, err)
}

// TestParsePVIDsRejectsRowsWithoutSelCells mirrors test_parse.py::
// test_parse_pvids_rejects_rows_without_sel_cells: portID rows present but
// missing sel="text"/sel="input" cells (wrong shape).
func TestParsePVIDsRejectsRowsWithoutSelCells(t *testing.T) {
	html := `<html><table>` +
		`<tr class="portID"><td>1</td><td>90</td></tr>` +
		`<tr class="portID"><td>2</td><td>1</td></tr>` +
		`</table></html>`
	_, err := webui.ParsePVIDs(html)
	wantErrUnexpectedPage(t, err)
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

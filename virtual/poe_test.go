package virtual

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/snmp"
)

func TestSnapshotHasItsOwnPoE(t *testing.T) {
	st := SeedGSM7252PS()
	snap := st.Snapshot()
	if !reflect.DeepEqual(snap.PoeConfig, st.PoeConfig) || !reflect.DeepEqual(snap.PoeBudget, st.PoeBudget) {
		t.Fatal("the snapshot differs from the state")
	}
	st.PoeBudget.ConsumedMw = 1
	c := st.PoeConfig[1]
	c.Priority = "High"
	st.PoeConfig[1] = c
	if snap.PoeBudget.ConsumedMw != 37700 || snap.PoeConfig[1].Priority != "Low" {
		t.Errorf("a change reached the snapshot: %+v, %+v", *snap.PoeBudget, snap.PoeConfig[1])
	}
}

// "show poe" of the fake is the capture, line for line, except for the number of
// dots.
func TestShowPoEIsTheCapture(t *testing.T) {
	for key, st := range map[string]*State{"gsm7252ps": SeedGSM7252PS(), "gsm7228ps": SeedGSM7228PS()} {
		capture, err := os.ReadFile("../fastpath/testdata/cli/" + key + "_show_poe.txt")
		if err != nil {
			t.Fatal(err)
		}
		dots := regexp.MustCompile(`\.{4,}`)
		got := dots.ReplaceAllString((&CliFace{state: st}).renderPoEBudget(), "...")
		if want := dots.ReplaceAllString(strings.TrimSpace(string(capture)), "..."); got != want {
			t.Errorf("%s:\n%s\nwant\n%s", key, got, want)
		}
	}
}

// Every row of pethMainPseTable that a switch has, and no other.
func TestMainPseTableHasTheRowsOfTheCapture(t *testing.T) {
	for file, st := range map[string]*State{"gsm7252ps": SeedGSM7252PS(), "gsm7228ps": SeedGSM7228PS(),
		"m4300_16x": SeedM4300_16X(), "gs728tpp": SeedGS728TPP()} {
		capture, err := os.ReadFile("../snmp/testdata/" + file + "_poe.txt")
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{}
		for _, line := range strings.Split(string(capture), "\n") {
			oid, value, _ := strings.Cut(strings.TrimPrefix(line, "."), " = ")
			if strings.HasPrefix(oid, snmp.PethMainPseTable+".") {
				kind, text, _ := strings.Cut(value, ": ")
				if kind != "STRING" {
					text = "" // the seed's numbers are those of the command line
				}
				want[oid] = strings.Trim(text, `"`)
			}
		}
		got := map[string]string{}
		for oid, e := range st.OIDMap() {
			if strings.HasPrefix(oid, snmp.PethMainPseTable+".") {
				got[oid] = ""
				if e.SnmpType == "OCTETSTR" {
					got[oid] = e.Value
				}
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: rows %v, want %v", file, got, want)
		}
	}
}

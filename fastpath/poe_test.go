package fastpath

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/mithro/go-netgear-switch-library/internal/poe"
	"github.com/mithro/go-netgear-switch-library/model"
)

// poePort is one port as "show poe port info all" can report it.
func poePort(port int, detect model.PoEDetect, power, maxPower int, class model.PoEClass) model.PoEStatus {
	return model.PoEStatus{Port: port, AdminEnabled: true, Detect: detect, PowerMw: &power, MaxPowerMw: &maxPower, PdClass: &class}
}

const (
	delivering = model.PoEDetectDelivering
	searching  = model.PoEDetectSearching
	noClass    = model.PoEClassUnknown
)

func TestParsePoE(t *testing.T) {
	gsm7252ps := []model.PoEStatus{ // the capture was cut to 15 of the 48 ports
		poePort(1, delivering, 3600, 32000, "4"), poePort(2, delivering, 3000, 32000, "3"),
		poePort(3, delivering, 3400, 32000, "4"), poePort(4, delivering, 8300, 32000, "0"),
		poePort(5, delivering, 6000, 32000, "4"), poePort(6, searching, 0, 32000, noClass),
		poePort(7, delivering, 4100, 32000, "0"), poePort(8, delivering, 1500, 32000, "4"),
		poePort(9, delivering, 3800, 18000, "0"), poePort(10, searching, 0, 18000, noClass),
		poePort(11, delivering, 4400, 18000, "4"), poePort(45, searching, 0, 18000, noClass),
		poePort(46, delivering, 4300, 18000, "4"), poePort(47, delivering, 1900, 18000, "4"),
		poePort(48, searching, 0, 18000, noClass),
	}
	var m4300, gsm7228ps []model.PoEStatus
	for port := 1; port <= 16; port++ {
		m4300 = append(m4300, poePort(port, searching, 0, 30000, noClass))
	}
	m4300[11] = poePort(12, delivering, 4600, 30000, "4")
	for port := 1; port <= 48; port++ {
		gsm7228ps = append(gsm7228ps, poePort(port, searching, 0, 30000, noClass))
	}
	gsm7228ps[43] = poePort(44, delivering, 400, 30000, "4")
	gsm7228ps[45] = poePort(46, delivering, 0, 30000, "0")
	gsm7228ps[47] = poePort(48, delivering, 700, 30000, "0")

	for file, want := range map[string][]model.PoEStatus{
		"gsm7252ps_show_poe_port_info_all.txt": gsm7252ps,
		"m4300_16x_show_poe_port_info_all.txt": m4300, // no Temperature column
		"gsm7228ps_poe.txt":                    gsm7228ps,
	} {
		got, err := parsePoETable(readCLIFixture(t, file))
		if err != nil {
			t.Errorf("%s: %v", file, err)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", file, diff)
		}
	}
}

func TestParsePoERefusesWhatItCannotRead(t *testing.T) {
	good := readCLIFixture(t, "gsm7228ps_poe.txt")
	header, _, _ := strings.Cut(good, "1/g1 ")
	for want, text := range map[string]string{
		`no column "Class"`: strings.Replace(good, "Class", "Klass", 1),
		"has no port":       header,
		`"n/a"`:             strings.Replace(good, "  400  ", "  n/a  ", 1),
		`"30 W"`:            strings.Replace(good, "30000", "30 W ", 1),
	} {
		got, err := parsePoETable(text)
		if !errors.Is(err, ErrCliCommandRejected) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %+v, %v", want, got, err)
		}
	}
	// An empty cell is not a zero.
	got, err := parsePoETable(strings.Replace(good, "  400  ", "       ", 1))
	if err != nil || got[43].PowerMw != nil {
		t.Errorf("empty power: %+v, %v", got, err)
	}
}

func TestReaderGetPoE(t *testing.T) {
	session := oneShotSession(readCLIFixture(t, "gsm7228ps_poe.txt"))
	r := mustNewReader(t, session, mustGetModel(t, "gsm7228ps"))
	got, err := r.GetPoE(context.Background())
	if err != nil || len(got) != 48 {
		t.Fatalf("GetPoE() = %d ports, %v", len(got), err)
	}
	if diff := cmp.Diff([]string{"show poe port info all"}, session.commandsSnapshot()); diff != "" {
		t.Errorf("commands (-want +got):\n%s", diff)
	}
}

func TestReaderGetPoERefusesAShortTable(t *testing.T) {
	session := oneShotSession(readCLIFixture(t, "gsm7252ps_show_poe_port_info_all.txt"))
	r := mustNewReader(t, session, mustGetModel(t, "gsm7252ps"))
	if _, err := r.GetPoE(context.Background()); !errors.Is(err, ErrCliCommandRejected) || !strings.Contains(err.Error(), "did not list [12 ") {
		t.Errorf("GetPoE() error = %v, want the missing ports", err)
	}
}

// answeringSession answers each command from a map.
func answeringSession(answers map[string]string) *fakeCliSession {
	return &fakeCliSession{respond: func(command string) (string, error) { return answers[command], nil }}
}

func TestReaderGetPoEBudget(t *testing.T) {
	on := model.PoESupplyOn
	for _, tc := range []struct {
		key, ports                   string
		nominal, consumed, threshold int
	}{
		{"gsm7252ps", "gsm7252ps_show_poe_port_info_all.txt", 384000, 37700, 90},
		{"gsm7228ps", "gsm7228ps_poe.txt", 390000, 128200, 95},
	} {
		session := answeringSession(map[string]string{
			"show poe":               readCLIFixture(t, tc.key+"_show_poe.txt"),
			"show poe port info all": readCLIFixture(t, tc.ports),
		})
		got, err := mustNewReader(t, session, mustGetModel(t, tc.key)).GetPoEBudget(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", tc.key, err)
		}
		want := []model.PoEBudget{{Group: 1, NominalMw: &tc.nominal, ConsumedMw: &tc.consumed, OperStatus: &on,
			ThresholdPercent: &tc.threshold, PowerUnitConfirmed: true}}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", tc.key, diff)
		}
	}
}

func TestReaderGetPoEBudgetRefusesAStackShownInPart(t *testing.T) {
	ports := readCLIFixture(t, "gsm7252ps_show_poe_port_info_all.txt")
	session := answeringSession(map[string]string{
		"show poe":               readCLIFixture(t, "gsm7252ps_show_poe.txt"),
		"show poe port info all": strings.Replace(ports, "1/0/48", "2/0/48", 1),
	})
	_, err := mustNewReader(t, session, mustGetModel(t, "gsm7252ps")).GetPoEBudget(context.Background())
	if !errors.Is(err, ErrCliCommandRejected) || !strings.Contains(err.Error(), "no budget for unit 2") {
		t.Errorf("error = %v, want unit 2", err)
	}
}

func TestReaderGetPoEBudgetRefusesBeforeAnyCommand(t *testing.T) {
	for key, want := range map[string]string{"m4300-24x": "has no PoE", "m4300-16x": `needed: the output of "show poe"`} {
		session := answeringSession(nil)
		_, err := mustNewReader(t, session, mustGetModel(t, key)).GetPoEBudget(context.Background())
		if !errors.Is(err, model.ErrUnsupportedCapability) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", key, err, want)
		}
		if cmds := session.commandsSnapshot(); len(cmds) != 0 {
			t.Errorf("%s: sent %q", key, cmds)
		}
	}
}

func TestParsePoEBudgetOfTwoUnits(t *testing.T) {
	one := readCLIFixture(t, "gsm7252ps_show_poe.txt")
	got, err := parsePoEBudget(one + "\n" + strings.Replace(one, " 1\n", " 2\n", 1))
	if err != nil || len(got) != 2 || got[0].Group != 1 || got[1].Group != 2 {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestParsePoEBudgetRefusesWhatItCannotMean(t *testing.T) {
	good := readCLIFixture(t, "gsm7252ps_show_poe.txt")
	for name, text := range map[string]string{
		"no unit":            strings.Replace(good, "Unit", "Slot", 1),
		"unit not a number":  strings.Replace(good, " 1\n", " A\n", 1),
		"unit twice":         good + "\n" + good,
		"label twice":        good + "\nUsage Threshold................................ 80",
		"other source":       strings.Replace(good, ". Main AC", ". RPS", 1),
		"no consumption":     strings.Replace(good, "Total Power Consumed", "Total Power Used....", 1),
		"power without unit": strings.Replace(good, "37700 mW", "37700", 1),
		"power in BTU":       strings.Replace(good, "384 W", "384 BTU", 1),
		"negative power":     strings.Replace(good, "37700 mW", "-1 mW", 1),
		"status":             strings.Replace(good, "ON", "DEGRADED", 1),
		"threshold":          strings.Replace(good, ". 90", ". 0", 1),
		"threshold text":     strings.Replace(good, ". 90", ". high", 1),
		"nothing":            "",
	} {
		if got, err := parsePoEBudget(text); !errors.Is(err, ErrCliCommandRejected) {
			t.Errorf("%s: %+v, %v; want ErrCliCommandRejected", name, got, err)
		}
	}
}

func parsePoETable(text string) ([]model.PoEStatus, error) {
	rows, err := poeRows(text)
	if err != nil {
		return nil, err
	}
	return poe.Statuses(rows)
}

// offPort is the table of a GSM7228PS on which port 44 is off and shows no
// number. No capture has such a port.
func offPort(t *testing.T) string {
	t.Helper()
	lines := strings.Split(readCLIFixture(t, "gsm7228ps_poe.txt"), "\n")
	for i, line := range lines {
		if strings.Contains(line, "1/g44 ") {
			line = strings.Replace(line, " 400 ", " N/A ", 1)
			line = strings.Replace(line, "30000", "N/A  ", 1)
			lines[i] = strings.Replace(line, "Delivering Power", "Disabled        ", 1)
		}
	}
	return strings.Join(lines, "\n")
}

func TestAPoEPowerMayBeUnreadableOnAPortThatIsOff(t *testing.T) {
	got, err := parsePoETable(offPort(t))
	if err != nil {
		t.Fatal(err)
	}
	if p := got[43]; p.AdminEnabled || p.PowerMw != nil || p.MaxPowerMw != nil {
		t.Errorf("port 44 = %+v", p)
	}
}

// A write needs the state of its own port only.
func TestAPoEWriteIgnoresWhatItDoesNotNeed(t *testing.T) {
	m := mustGetModel(t, "gsm7228ps")
	on := readCLIFixture(t, "gsm7228ps_poe.txt")
	before, line, _ := strings.Cut(on, "1/g44 ")
	on = before + "1/g44 " + strings.Replace(line, "30000", "lots ", 1)
	on = strings.Replace(on, " 400 ", " N/A ", 1)
	on = strings.Replace(on, " 700 ", " ??? ", 1) // port 48
	on = strings.Replace(on, "Class", "Klass", 1)
	w := mustNewWriter(t, newQueuedSession(ok(on), ok(""), ok(""), ok(""), ok(""), ok(""), ok(offPort(t))), m,
		WithClock(time.Now, noSleep))
	if err := w.SetPoE(context.Background(), 44, false, false); err != nil {
		t.Errorf("SetPoE: %v", err)
	}
	if _, err := parsePoETable(on); err == nil {
		t.Error("GetPoE accepts the same table")
	}
}

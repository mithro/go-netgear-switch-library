package snmp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/mithro/go-netgear-switch-library/model"
)

// everyPort is a PoE column that holds value on ports 1 to n.
func everyPort(column string, n int, value int64) []Row {
	rows := make([]Row, 0, n)
	for port := 1; port <= n; port++ {
		rows = append(rows, NewIntRow(fmt.Sprintf("%s.1.%d", column, port), value))
	}
	return rows
}

// readWalk reads the numbers of a capture in testdata. Texts are left out.
func readWalk(t *testing.T, name string) []Row {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var rows []Row
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		oid, value, _ := strings.Cut(line, " = ")
		kind, text, _ := strings.Cut(value, ": ")
		if kind == "STRING" {
			continue
		}
		n, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			t.Fatalf("%s: %q: %v", name, line, err)
		}
		rows = append(rows, NewIntRow(strings.TrimPrefix(oid, "."), n))
	}
	return rows
}

// under returns the rows below base.
func under(rows []Row, base string) []Row {
	var out []Row
	for _, r := range rows {
		if strings.HasPrefix(r.OID, base+".") {
			out = append(out, r)
		}
	}
	return out
}

// captureTables is what a switch answers to GetPoE: the priority and class of a
// capture, and a state that fits them. On the FASTPATH switches the ports with a
// class were the ones delivering power.
func captureTables(t *testing.T, m *model.SwitchModel, name string) map[string][]Row {
	t.Helper()
	rows := readWalk(t, name)
	tables := map[string][]Row{
		PethPsePortAdmin:    everyPort(PethPsePortAdmin, m.PoEPortCount, 1),
		PethPsePortDetect:   everyPort(PethPsePortDetect, m.PoEPortCount, 2),
		PethPsePortPriority: under(rows, PethPsePortPriority),
		PethPsePortClass:    under(rows, PethPsePortClass),
	}
	if HasVendorOids(m) {
		vendor, err := GetVendorOids(m)
		if err != nil {
			t.Fatal(err)
		}
		tables[vendor.PoEPowerMw] = everyPort(vendor.PoEPowerMw, m.PoEPortCount, 0)
		for _, r := range tables[PethPsePortClass] {
			port, err := strconv.Atoi(r.OID[strings.LastIndex(r.OID, ".")+1:])
			if err != nil {
				t.Fatal(err)
			}
			tables[PethPsePortDetect][port-1].Value = int64(3)
		}
	}
	return tables
}

func poeReader(t *testing.T, key string, tables map[string][]Row) (*Reader, *fakeReaderClient) {
	t.Helper()
	c := newFakeReaderClient(tables)
	r, err := NewReader(c, mustModel(t, key))
	if err != nil {
		t.Fatal(err)
	}
	return r, c
}

func TestGetPoEReadsPriorityAndClassOfEveryCapture(t *testing.T) {
	for _, tc := range []struct {
		key, file string
		classes   map[model.PoEClass]int
	}{
		{"gsm7252ps", "gsm7252ps_poe.txt", map[model.PoEClass]int{"0": 5, "3": 2, "4": 23, "unknown": 18}},
		{"gsm7228ps", "gsm7228ps_poe.txt", map[model.PoEClass]int{"0": 12, "3": 7, "4": 13, "unknown": 16}},
		{"m4300-16x", "m4300_16x_poe.txt", map[model.PoEClass]int{"3": 1, "4": 2, "unknown": 13}},
		{"gs728tpp", "gs728tpp_poe.txt", map[model.PoEClass]int{"0": 24}},
	} {
		t.Run(tc.key, func(t *testing.T) {
			r, c := poeReader(t, tc.key, captureTables(t, mustModel(t, tc.key), tc.file))
			poe, err := r.GetPoE(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			classes := map[model.PoEClass]int{}
			for _, p := range poe {
				classes[*p.PdClass]++
				if *p.Priority != model.PoEPriorityLow {
					t.Errorf("port %d has priority %q, want low", p.Port, *p.Priority)
				}
				if (p.PowerMw == nil) != (tc.key == "gs728tpp") {
					t.Errorf("port %d has power %v", p.Port, p.PowerMw)
				}
				if p.PowerMode != nil || p.LimitType != nil || p.PowerLimitMw != nil || p.MaxPowerMw != nil || p.DetectionType != nil {
					t.Errorf("port %d has a value that SNMP does not carry: %+v", p.Port, p)
				}
			}
			if diff := cmp.Diff(tc.classes, classes); diff != "" {
				t.Errorf("classes (-want +got):\n%s", diff)
			}
			if len(poe) != r.model.PoEPortCount {
				t.Errorf("%d ports, want %d", len(poe), r.model.PoEPortCount)
			}
			for _, oid := range c.walked {
				if oid == PethPsePortTable {
					t.Error("walked the whole table, which is very slow on a real switch")
				}
			}
		})
	}
}

func TestGetPoEKeepsAnUnknownPriority(t *testing.T) {
	m := mustModel(t, "gsm7252ps")
	tables := captureTables(t, m, "gsm7252ps_poe.txt")
	tables[PethPsePortPriority][0].Value = int64(5)
	r, _ := poeReader(t, m.Key, tables)
	poe, err := r.GetPoE(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if *poe[0].Priority != "5" {
		t.Errorf("priority = %q, want the switch's own number", *poe[0].Priority)
	}
}

func TestGetPoERefusesAnIncompleteAnswer(t *testing.T) {
	last := func(rows []Row) []Row { return rows[:len(rows)-1] }
	for _, tc := range []struct {
		name, key string
		change    func(map[string][]Row)
		want      string
	}{
		{"port missing", "gsm7252ps", func(tb map[string][]Row) {
			tb[PethPsePortAdmin], tb[PethPsePortDetect] = last(tb[PethPsePortAdmin]), last(tb[PethPsePortDetect])
		}, "did not list [48]"},
		{"port twice", "gsm7252ps", func(tb map[string][]Row) {
			tb[PethPsePortAdmin] = append(tb[PethPsePortAdmin], NewIntRow(PethPsePortAdmin+".2.5", 1))
			tb[PethPsePortDetect] = append(tb[PethPsePortDetect], NewIntRow(PethPsePortDetect+".2.5", 2))
		}, "port 5 occurs more than once"},
		{"port too many", "gsm7252ps", func(tb map[string][]Row) {
			tb[PethPsePortAdmin] = append(tb[PethPsePortAdmin], NewIntRow(PethPsePortAdmin+".1.49", 1))
			tb[PethPsePortDetect] = append(tb[PethPsePortDetect], NewIntRow(PethPsePortDetect+".1.49", 2))
		}, "also listed port 49"},
		{"power missing", "gsm7252ps", func(tb map[string][]Row) {
			power := "1.3.6.1.4.1.4526.10.15.1.1.1.2"
			tb[power] = last(tb[power])
		}, "port 48 has no row in the vendor power column"},
		{"priority missing", "gsm7252ps", func(tb map[string][]Row) {
			tb[PethPsePortPriority] = last(tb[PethPsePortPriority])
		}, "port 48 missing priority"},
		{"priority twice", "gsm7252ps", func(tb map[string][]Row) {
			tb[PethPsePortPriority] = append(tb[PethPsePortPriority], NewIntRow(PethPsePortPriority+".2.5", 4))
		}, "a second row for PoE port 5"},
		{"class not a number", "gsm7252ps", func(tb map[string][]Row) {
			tb[PethPsePortClass][0].Value = "x"
		}, "non-integer PoE value"},
		{"class missing", "gs728tpp", func(tb map[string][]Row) {
			tb[PethPsePortClass] = last(tb[PethPsePortClass])
		}, "port 24 missing class"},
		{"class unknown", "gs728tpp", func(tb map[string][]Row) {
			tb[PethPsePortClass][0].Value = int64(6)
		}, "class code 6, outside 1-5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mustModel(t, tc.key)
			tables := captureTables(t, m, tc.key+"_poe.txt")
			tc.change(tables)
			r, _ := poeReader(t, tc.key, tables)
			got, err := r.GetPoE(context.Background())
			if got != nil {
				t.Errorf("%d ports with the error", len(got))
			}
			if !errors.Is(err, model.ErrSNMP) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want ErrSNMP with %q", err, tc.want)
			}
		})
	}
}

func TestOnlyAPortThatIsOffMayLackAPower(t *testing.T) {
	const power = "1.3.6.1.4.1.4526.10.15.1.1.1.2"
	for name, change := range map[string]func([]Row) []Row{
		"no row": func(rows []Row) []Row { return rows[:47] },
		"a text": func(rows []Row) []Row { rows[47].Value = "N/A"; return rows },
	} {
		tables := captureTables(t, mustModel(t, "gsm7252ps"), "gsm7252ps_poe.txt")
		tables[power] = change(tables[power])
		r, _ := poeReader(t, "gsm7252ps", tables)
		if poe, err := r.GetPoE(context.Background()); !errors.Is(err, model.ErrSNMP) || poe != nil {
			t.Errorf("%s, PoE on: %v, %v", name, poe, err)
		}
		tables[PethPsePortAdmin][47].Value = int64(2)
		poe, err := r.GetPoE(context.Background())
		if err != nil || poe[47].PowerMw != nil {
			t.Errorf("%s, PoE off: %v", name, err)
		}
	}
}

// The classes of RFC 3621. The priorities of a FASTPATH switch are those of
// Netgear's own MIB, and of the GS728TPP only one is known.
func TestPoECodes(t *testing.T) {
	for _, tc := range []struct {
		key, column string
		want        map[int64]string
	}{
		{"gsm7252ps", PethPsePortClass, map[int64]string{1: "0", 2: "1", 3: "2", 4: "3", 5: "4"}},
		{"gsm7252ps", PethPsePortPriority, map[int64]string{1: "critical", 2: "high", 3: "medium", 4: "low", 5: "5"}},
		{"gs728tpp", PethPsePortPriority, map[int64]string{1: "1", 2: "2", 3: "low"}},
	} {
		for code, want := range tc.want {
			tables := captureTables(t, mustModel(t, tc.key), tc.key+"_poe.txt")
			tables[tc.column][0].Value = code
			r, _ := poeReader(t, tc.key, tables)
			poe, err := r.GetPoE(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			got := string(*poe[0].Priority)
			if tc.column == PethPsePortClass {
				got = string(*poe[0].PdClass)
			}
			if got != want {
				t.Errorf("%s, %s code %d = %q, want %q", tc.key, tc.column, code, got, want)
			}
		}
	}
}

// bulkClient records how many rows each walk asks for at a time.
type bulkClient struct {
	*fakeReaderClient
	repetitions []uint32
}

func (c *bulkClient) WalkBulk(ctx context.Context, base string, n uint32) ([]Row, error) {
	c.repetitions = append(c.repetitions, n)
	return c.Walk(ctx, base)
}

// A GS728TPP takes about 0.35 s a row. An answer must come well within the
// client's 10 s.
func TestPoEWalksAskForFewRowsAtATime(t *testing.T) {
	m := mustModel(t, "gs728tpp")
	tables := captureTables(t, m, "gs728tpp_poe.txt")
	tables[PethMainPseTable] = under(readWalk(t, "gs728tpp_poe.txt"), PethMainPseTable)
	c := &bulkClient{fakeReaderClient: newFakeReaderClient(tables)}
	r, err := NewReader(c, m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.GetPoE(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.GetPoEBudget(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(c.repetitions) != 5 || len(c.walked) != 5 {
		t.Errorf("%d of %d walks chose a size, want 5 of 5", len(c.repetitions), len(c.walked))
	}
	for _, n := range c.repetitions {
		if float64(n)*0.35*2 > 10 {
			t.Errorf("a walk asks for %d rows at a time", n)
		}
	}
}

// Only the M4300-16X has a threshold for groups that do not exist.
func TestAGroupWithOnlyAThresholdIsALostRowElsewhere(t *testing.T) {
	for _, key := range []string{"gsm7252ps", "gsm7228ps", "gs728tpp"} {
		rows := append(under(readWalk(t, key+"_poe.txt"), PethMainPseTable), NewIntRow(PethMainPseThreshold+".2", 90))
		if got, err := ParsePoEBudget(rows, *mustModel(t, key).SNMPPoEBudget); !errors.Is(err, model.ErrSNMP) {
			t.Errorf("%s: %+v, %v", key, got, err)
		}
	}
}

// stoppingClient answers a port as delivering in the first reading only.
type stoppingClient struct {
	*fakeReaderClient
	stops bool
	reads int
}

func (c *stoppingClient) Walk(ctx context.Context, base string) ([]Row, error) {
	if base == PethPsePortDetect {
		c.reads++
		if c.reads > 1 && c.stops {
			c.tables[PethPsePortDetect][0].Value = int64(2)
		}
	}
	return c.fakeReaderClient.Walk(ctx, base)
}

func TestGetPoEReadsAgainWhenADeliveringPortHasNoClass(t *testing.T) {
	for _, stops := range []bool{true, false} {
		m := mustModel(t, "gsm7252ps")
		tables := captureTables(t, m, "gsm7252ps_poe.txt")
		tables[PethPsePortClass] = tables[PethPsePortClass][1:] // port 1
		c := &stoppingClient{fakeReaderClient: newFakeReaderClient(tables), stops: stops}
		r, err := NewReader(c, m)
		if err != nil {
			t.Fatal(err)
		}
		poe, err := r.GetPoE(context.Background())
		if c.reads != 2 {
			t.Errorf("stops=%v: %d readings, want 2", stops, c.reads)
		}
		if stops && (err != nil || *poe[0].PdClass != model.PoEClassUnknown) {
			t.Errorf("a port that stopped delivering: %v, %v", poe, err)
		}
		if !stops && !errors.Is(err, model.ErrSNMP) {
			t.Errorf("a class that stays missing: error = %v, want ErrSNMP", err)
		}
	}
}

type walkRecorder struct {
	*fakeWriteClient
	walked []string
}

func (c *walkRecorder) Walk(ctx context.Context, base string) ([]Row, error) {
	c.walked = append(c.walked, base)
	return c.fakeWriteClient.Walk(ctx, base)
}

// A write reads two columns, and in them only its own port. On a GS728TPP the
// priority and class take as long again.
func TestAWriteReadsOnlyTheStateOfItsPort(t *testing.T) {
	m := mustModel(t, "gsm7252ps")
	tables := captureTables(t, m, "gsm7252ps_poe.txt")
	bad := tables[PethPsePortDetect][1]
	bad.Value = "N/A"
	tables[PethPsePortDetect][1] = bad // port 2
	c := &walkRecorder{fakeWriteClient: newFakeWriteClient(tables, false)}
	w, err := NewWriter(c, m)
	if err != nil {
		t.Fatal(err)
	}
	status, err := w.poeStatus(context.Background(), 1)
	if err != nil || status == nil || status.Port != 1 || !status.Delivering() {
		t.Errorf("port 1 = %+v, %v", status, err)
	}
	if diff := cmp.Diff([]string{PethPsePortAdmin, PethPsePortDetect}, c.walked); diff != "" {
		t.Errorf("walks (-want +got):\n%s", diff)
	}
	if status, err := w.poeStatus(context.Background(), 2); err == nil {
		t.Errorf("port 2 = %+v, want an error", status)
	}
	// Port 5 is not there, while 15, 25, 35 and 45 are.
	for _, column := range []string{PethPsePortAdmin, PethPsePortDetect} {
		tables[column] = slices.DeleteFunc(tables[column], func(row Row) bool { return strings.HasSuffix(row.OID, ".5") })
	}
	for _, port := range []int{5, 99} {
		if status, err := w.poeStatus(context.Background(), port); status != nil || err != nil {
			t.Errorf("port %d, which is not there = %+v, %v", port, status, err)
		}
	}
}

func TestGetPoEBudgetOfEveryCapture(t *testing.T) {
	on := model.PoESupplyOn
	budget := func(nominal *int, consumed, threshold int, confirmed bool) []model.PoEBudget {
		return []model.PoEBudget{{Group: 1, NominalMw: nominal, ConsumedMw: &consumed, OperStatus: &on,
			ThresholdPercent: &threshold, PowerUnitConfirmed: confirmed}}
	}
	for _, tc := range []struct {
		key, file string
		want      []model.PoEBudget
	}{
		{"gsm7252ps", "gsm7252ps_poe.txt", budget(model.Ptr(384000), 150700, 90, true)},
		{"gsm7252ps", "gsm7252ps_s2_main_pse.txt", budget(model.Ptr(384000), 37600, 90, true)},
		{"gsm7228ps", "gsm7228ps_poe.txt", budget(nil, 128300, 95, true)},
		{"m4300-16x", "m4300_16x_poe.txt", budget(model.Ptr(199000), 14000, 90, true)},
		{"gs728tpp", "gs728tpp_poe.txt", budget(model.Ptr(384000), 10000, 95, false)},
	} {
		t.Run(tc.file, func(t *testing.T) {
			r, c := poeReader(t, tc.key, map[string][]Row{PethMainPseTable: under(readWalk(t, tc.file), PethMainPseTable)})
			got, err := r.GetPoEBudget(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
			if diff := cmp.Diff([]string{PethMainPseTable}, c.walked); diff != "" {
				t.Errorf("walks (-want +got):\n%s", diff)
			}
		})
	}
}

func TestParsePoEBudgetRefusesWhatItCannotMean(t *testing.T) {
	row := func(column string, group int, v int64) Row { return NewIntRow(fmt.Sprintf("%s.%d", column, group), v) }
	good := []Row{row(PethMainPsePower, 1, 384000), row(PethMainPseOperStatus, 1, 1),
		row(PethMainPseConsumption, 1, 100), row(PethMainPseThreshold, 1, 90)}
	with := func(i int, v int64) []Row {
		out := append([]Row(nil), good...)
		out[i].Value = v
		return out
	}
	for name, rows := range map[string][]Row{
		"nothing":                nil,
		"no consumption":         append(append([]Row(nil), good[:2]...), good[3]),
		"a group with threshold": append(append([]Row(nil), good...), row(PethMainPseThreshold, 2, 90)),
		"status 4":               with(1, 4),
		"negative nominal":       with(0, -1),
		"negative consumption":   with(2, -1),
		"threshold 0":            with(3, 0),
		"threshold 100":          with(3, 100),
		"a text":                 append(append([]Row(nil), good[1:]...), NewStrRow(PethMainPsePower+".1", "384 W")),
	} {
		if got, err := ParsePoEBudget(rows, model.SNMPPoEBudget{UnitMw: 1}); !errors.Is(err, model.ErrSNMP) {
			t.Errorf("%s: %+v, %v; want ErrSNMP", name, got, err)
		}
	}
	// 0 is 0 unless the model is known to mean something else by it.
	got, err := ParsePoEBudget(with(0, 0), model.SNMPPoEBudget{UnitMw: 1})
	if err != nil || got[0].NominalMw == nil || *got[0].NominalMw != 0 {
		t.Errorf("nominal 0: %+v, %v", got, err)
	}
}

func TestGetPoEBudgetRefusesBeforeAnyWalk(t *testing.T) {
	unmeasured := *mustModel(t, "gsm7252ps")
	unmeasured.SNMPPoEBudget = nil
	for want, m := range map[string]*model.SwitchModel{
		"has no PoE":      mustModel(t, "m4300-24x"),
		"is not measured": &unmeasured,
	} {
		c := newFakeReaderClient(nil)
		r, err := NewReader(c, m)
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.GetPoEBudget(context.Background())
		if !errors.Is(err, model.ErrUnsupportedCapability) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", m.Key, err, want)
		}
		if len(c.walked) != 0 {
			t.Errorf("%s: walked %v", m.Key, c.walked)
		}
	}
}

package webui_test

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// poeSettings is what most ports of one switch have in common.
type poeSettings struct {
	mode      model.PoEPowerMode
	limitType model.PoELimitType
	limit     int
	maxPower  int
}

// xePort is one port of the three models with the XE page. They were all on, with
// a low priority.
func xePort(port int, s poeSettings, detect model.PoEDetect, power int, class model.PoEClass) model.PoEStatus {
	return model.PoEStatus{
		Port: port, AdminEnabled: true, Detect: detect, PowerMw: &power, PowerMode: &s.mode,
		Priority: model.Ptr(model.PoEPriorityLow), LimitType: &s.limitType, PowerLimitMw: &s.limit,
		MaxPowerMw: &s.maxPower, DetectionType: model.Ptr(model.PoEDetectionTypeDot3AF4Point), PdClass: &class,
	}
}

func TestParseXEPoEOfEveryCapture(t *testing.T) {
	const (
		delivering, searching = model.PoEDetectDelivering, model.PoEDetectSearching
		none                  = model.PoEClassUnknown
	)
	high := poeSettings{"Disable", model.PoELimitTypeUser, 15400, 32000}
	low := poeSettings{"Disable", model.PoELimitTypeUser, 15400, 18000}
	s3300 := poeSettings{model.PoEPowerModeDot3AT, model.PoELimitTypeUser, 30000, 30000}
	m4300 := poeSettings{model.PoEPowerModeDot3AT, model.PoELimitTypeClass, 30000, 30000} // carries "Dot3AF"
	port47 := xePort(47, poeSettings{model.PoEPowerModeDot3AF, model.PoELimitTypeUser, 30000, 30000}, searching, 0, none)
	port47.DetectionType = model.Ptr(model.PoEDetectionTypeDot3AF4PointLegacy)

	for _, tc := range []struct {
		key, file string
		ports     int
		want      []model.PoEStatus
	}{
		{"gsm7252ps", "gsm7252ps", 48, []model.PoEStatus{
			xePort(1, high, delivering, 3500, "4"), xePort(2, high, delivering, 2700, "3"),
			xePort(6, high, model.PoEDetectFault, 0, none), // "Other Fault"
			xePort(9, low, delivering, 3900, "0"), xePort(48, low, searching, 0, none),
		}},
		{"gsm7228ps", "gsm7228ps", 48, []model.PoEStatus{
			xePort(1, s3300, searching, 0, none), xePort(42, s3300, delivering, 0, "0"),
			xePort(44, s3300, delivering, 400, "4"), port47,
		}},
		{"m4300-16x", "m4300_16x", 16, []model.PoEStatus{
			xePort(1, m4300, searching, 0, none), xePort(12, m4300, delivering, 4500, "4"),
		}},
	} {
		got, err := webui.ParseXEPoE(mustSpec(t, tc.key), readFixture(t, tc.file+"_poeInterfaceConfiguration.html"))
		if err != nil {
			t.Errorf("%s: %v", tc.key, err)
			continue
		}
		if len(got) != tc.ports {
			t.Errorf("%s: %d ports, want %d", tc.key, len(got), tc.ports)
		}
		for _, want := range tc.want {
			if diff := cmp.Diff(want, got[want.Port-1]); diff != "" {
				t.Errorf("%s port %d (-want +got):\n%s", tc.key, want.Port, diff)
			}
		}
	}
}

// The labels in the source are the ones in the script the page loads.
func TestXEPoELabelsAreTheOnesOfTheScript(t *testing.T) {
	label := regexp.MustCompile(`xeData\["xew_1_2_([67])_([^"]+)"\] = "([^"]*)"`)
	for _, key := range []string{"gsm7252ps", "gsm7228ps"} {
		page := readFixture(t, key+"_poeInterfaceConfiguration.html")
		found := label.FindAllStringSubmatch(readFixture(t, key+"_xe_poeInterfaceConfiguration.js"), -1)
		if len(found) == 0 {
			t.Fatalf("%s: the script has no label", key)
		}
		for _, m := range found {
			cell := regexp.MustCompile(`(NAME=1\.0\.48\.v_1_2_` + m[1] + ` VALUE=")[^"]*"`)
			got, err := webui.ParseXEPoE(mustSpec(t, key), cell.ReplaceAllString(page, "${1}"+m[2]+`"`))
			if err != nil {
				t.Fatal(err)
			}
			shown := string(*got[0].PowerMode)
			if m[1] == "7" {
				shown = string(*got[0].LimitType)
			}
			if !strings.EqualFold(shown, m[3]) {
				t.Errorf("%s: %q reads as %q, but the page shows %q", key, m[2], shown, m[3])
			}
		}
	}
}

func TestParseXEPoERefusesWhatItCannotRead(t *testing.T) {
	page := readFixture(t, "gsm7228ps_poeInterfaceConfiguration.html")
	rows, _, _ := strings.Cut(page, "NAME=1.0.48.v_1_2_1 ")
	for want, changed := range map[string]string{
		`headed "Output Power (W)"`: strings.Replace(page, "Output Power (mW)", "Output Power (W)", 1),
		`headed ""`:                 strings.Replace(page, "id=1_2_8>Power Limit (mW)", "id=1_2_99>Power Limit (mW)", 1),
		`no "Port Priority"`:        strings.Replace(page, "NAME=1.0.48.v_1_2_5 ", "NAME=1.0.48.v_1_2_55 ", 1),
		`"30 W" is not a power`:     strings.Replace(page, `NAME=1.0.48.v_1_2_8 VALUE="30000"`, `NAME=1.0.48.v_1_2_8 VALUE="30 W"`, 1),
		`"-1" is not a power`:       strings.Replace(page, `NAME=1.0.48.v_1_2_15 VALUE="0"`, `NAME=1.0.48.v_1_2_15 VALUE="-1"`, 1),
		"no PoE port row":           rows,
	} {
		_, err := webui.ParseXEPoE(mustSpec(t, "gsm7228ps"), changed)
		if !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %q", err, want)
		}
	}
	if _, err := webui.ParseXEPoE(&webui.HTTPModelSpec{ModelKey: "gsm7228ps"}, page); err != nil {
		t.Errorf("a spec made by the caller: %v", err)
	}
	if _, err := webui.ParseXEPoE(mustSpec(t, "gs305ep"), page); !errors.Is(err, model.ErrUnsupportedCapability) {
		t.Errorf("a model without this page: %v", err)
	}
}

func TestParseXEPoEKeepsAnEmptyValueAbsentAndAnUnknownWordAsItIs(t *testing.T) {
	page := readFixture(t, "gsm7228ps_poeInterfaceConfiguration.html")
	page = regexp.MustCompile(`(NAME=1\.0\.48\.v_1_2_(?:15|8|6|5|7|9|12) VALUE=")[^"]*"`).ReplaceAllString(page, `${1}"`)
	page = strings.Replace(page, `NAME=1.1.48.v_1_2_5 VALUE="Low"`, `NAME=1.1.48.v_1_2_5 VALUE="Urgent"`, 1)
	page = strings.Replace(page, `NAME=1.1.48.v_1_2_17 VALUE="Searching"`, `NAME=1.1.48.v_1_2_17 VALUE="Test"`, 1)
	got, err := webui.ParseXEPoE(mustSpec(t, "gsm7228ps"), page)
	if err != nil {
		t.Fatal(err)
	}
	want := model.PoEStatus{Port: 1, AdminEnabled: true, Detect: model.PoEDetectSearching, MaxPowerMw: model.Ptr(30000)}
	if diff := cmp.Diff(want, got[0]); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	if *got[1].Priority != "Urgent" || got[1].Detect != model.PoEDetectUnknown {
		t.Errorf("port 2 = %q, %q", *got[1].Priority, got[1].Detect)
	}
}

func TestParseGoAheadPoE(t *testing.T) {
	page := readFixture(t, "gs728tpp_poe.xml")
	got, err := webui.ParseGoAheadPoE(page)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 24 {
		t.Fatalf("%d ports, want 24", len(got))
	}
	want := model.PoEStatus{Port: 1, AdminEnabled: true, Detect: model.PoEDetectSearching, PowerMw: model.Ptr(0),
		Priority: model.Ptr(model.PoEPriorityLow), PowerLimitMw: model.Ptr(30000), PdClass: model.Ptr(model.PoEClass0)}
	if diff := cmp.Diff(want, got[0]); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}

	for _, change := range [][2]string{
		{"<powerPriority>3</powerPriority>", ""},
		{"<powerPriority>3</powerPriority>", "<powerPriority>4</powerPriority>"},
		{"<powerClassification>1</powerClassification>", ""},
		{"<powerClassification>1</powerClassification>", "<powerClassification>6</powerClassification>"},
		{"<powerLimit>30000</powerLimit>", ""},
		{"<powerLimit>30000</powerLimit>", "<powerLimit>max</powerLimit>"},
		{"<outputPower>0</outputPower>", ""},
		{"<outputPower>0</outputPower>", "<outputPower>-1</outputPower>"},
		{"<detectionStatus>2</detectionStatus>", ""},
	} {
		if !strings.Contains(page, change[0]) {
			t.Fatalf("the capture has no %s", change[0])
		}
		if _, err := webui.ParseGoAheadPoE(strings.Replace(page, change[0], change[1], 1)); !errors.Is(err, model.ErrHTTPUnexpectedPage) {
			t.Errorf("%s as %q: error = %v", change[0], change[1], err)
		}
	}
	empty := strings.NewReplacer("<powerPriority>3</powerPriority>", "<powerPriority></powerPriority>",
		"<powerLimit>30000</powerLimit>", "<powerLimit></powerLimit>").Replace(page)
	got, err = webui.ParseGoAheadPoE(empty)
	if err != nil || got[0].Priority != nil || got[0].PowerLimitMw != nil {
		t.Errorf("empty values: %+v, %v", got, err)
	}
}

func TestGetPoERefusesAMissingPort(t *testing.T) {
	spec := mustSpec(t, "gsm7252ps")
	page := strings.Replace(readFixture(t, "gsm7252ps_poeInterfaceConfiguration.html"), `NAME=1.6.48.v_1_2_1 VALUE="1/0/7"`, `NAME=1.6.48.v_1_2_1 VALUE="lag 7"`, 1)
	r := mustNewReader(t, newFakeSession(map[string]any{spec.PoEStatusPath: page}), "gsm7252ps")
	if _, err := r.GetPoE(context.Background()); !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), "did not list [7]") {
		t.Errorf("error = %v, want port 7", err)
	}
}

func TestGetPoEBudget(t *testing.T) {
	on := model.PoESupplyOn
	for _, tc := range []struct {
		key                          string
		nominal, consumed, threshold int
	}{
		{"gsm7252ps", 384000, 37700, 90},
		{"gsm7228ps", 390000, 126200, 95},
	} {
		pages := map[string]any{"/poeConfiguration.html": readFixture(t, tc.key+"_poeConfiguration.html")}
		got, err := mustNewReader(t, newFakeSession(pages), tc.key).GetPoEBudget(context.Background())
		if err != nil {
			t.Errorf("%s: %v", tc.key, err)
			continue
		}
		want := []model.PoEBudget{{Group: 1, NominalMw: &tc.nominal, ConsumedMw: &tc.consumed, OperStatus: &on,
			ThresholdPercent: &tc.threshold, PowerUnitConfirmed: true}}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", tc.key, diff)
		}
	}
}

func TestPoEBudgetPagesRefuseWhatTheyCannotMean(t *testing.T) {
	for _, tc := range []struct {
		key   string
		parse func(string) ([]model.PoEBudget, error)
		news  [][2]string
	}{
		{"gsm7252ps", webui.ParseXEPoEBudget, [][2]string{
			{`arghelp_2_6_4 = "mW"`, `arghelp_2_6_4 = "BTU"`},
			{`arghelp_2_6_4 = "mW"`, ``},
			{`>Firmware Version<`, `>Consumed Power<`}, // twice
			{`VALUE="37700"`, `VALUE=""`},
			{`VALUE="Main AC"`, `VALUE="RPS"`},
			{`e_v_1_1_1_values = [ "1" ]`, `e_v_1_1_1_values = [ "1","2" ]`},
			{`e_v_1_1_1_values`, `gone`},
		}},
		{"gsm7228ps", webui.ParseS3300PoEBudget, [][2]string{
			{`Consumed Power<br>Watts`, `Consumed Power<br>BTU`},
			{`Consumed Power<br>Watts`, `Consumed Power`},
			{`VALUE="126.2"`, `VALUE="126,2"`},
			{`VALUE="On"`, `VALUE="Degraded"`},
			{`e_v_1_1_1_values = [ "1" ]`, `e_v_1_1_1_values = [ "1","2" ]`},
		}},
	} {
		page := readFixture(t, tc.key+"_poeConfiguration.html")
		for _, change := range tc.news {
			if !strings.Contains(page, change[0]) {
				t.Fatalf("%s: the capture has no %s", tc.key, change[0])
			}
			if got, err := tc.parse(strings.ReplaceAll(page, change[0], change[1])); !errors.Is(err, model.ErrHTTPUnexpectedPage) {
				t.Errorf("%s: %s as %q: %+v, %v", tc.key, change[0], change[1], got, err)
			}
		}
	}
}

func TestGetPoEBudgetRefusesBeforeAnyRequest(t *testing.T) {
	for key, want := range map[string]string{
		"m4300-24x": "has no PoE", "gs110emx": "has no PoE",
		"m4300-16x": "needed: its PoE configuration page",
		"gs728tpp":  "needed: the page beside",
		"gs305ep":   "needed: any page or answer with the budget in it",
	} {
		_, err := mustNewReader(t, newFakeSession(nil), key).GetPoEBudget(context.Background())
		if !errors.Is(err, model.ErrUnsupportedCapability) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", key, err, want)
		}
	}
}

// The codes in the source are the ones that the page lists.
func TestGoAheadPoECodesAreTheOnesOfThePage(t *testing.T) {
	page := readFixture(t, "gs728tpp_poe.xml")
	detects := map[string]model.PoEDetect{"Disabled": model.PoEDetectDisabled, "Searching": model.PoEDetectSearching,
		"DeliveringPower": model.PoEDetectDelivering, "Fault": model.PoEDetectFault, "OtherFault": model.PoEDetectFault,
		"Test": model.PoEDetectUnknown}
	_, enums, _ := strings.Cut(page, "<ENUM>")
	node := regexp.MustCompile(`<NODE VALUE="(\d)">(\w+)</NODE>`)
	for tag, want := range map[string]int{"powerPriority": 3, "powerClassification": 5, "detectionStatus": 6} {
		_, list, _ := strings.Cut(enums, "<"+tag+">")
		list, _, _ = strings.Cut(list, "</"+tag+">")
		nodes := node.FindAllStringSubmatch(list, -1)
		if len(nodes) != want {
			t.Fatalf("%s: the page lists %d codes, want %d", tag, len(nodes), want)
		}
		value := regexp.MustCompile(`<` + tag + `>\d</` + tag + `>`)
		for _, n := range nodes {
			got, err := webui.ParseGoAheadPoE(value.ReplaceAllString(page, "<"+tag+">"+n[1]+"</"+tag+">"))
			if err != nil {
				t.Errorf("%s %s: %v", tag, n[1], err)
				continue
			}
			read, shown := string(got[0].Detect), string(detects[n[2]])
			switch tag {
			case "powerPriority":
				read, shown = string(*got[0].Priority), strings.ToLower(n[2])
			case "powerClassification":
				read, shown = string(*got[0].PdClass), n[2]
			}
			if read != shown {
				t.Errorf("%s %s reads as %q, but the page shows %q", tag, n[1], read, n[2])
			}
		}
	}
}

// No capture shows a port with PoE off, so nobody knows what it has for a power.
func TestAPoEPowerMayBeUnreadableOnAPortThatIsOff(t *testing.T) {
	xe := readFixture(t, "gsm7252ps_poeInterfaceConfiguration.html")
	xe = regexp.MustCompile(`(NAME=1\.0\.48\.v_1_2_(?:15|8|4) VALUE=")[^"]*"`).ReplaceAllString(xe, `${1}N/A"`)
	xeOff := strings.Replace(xe, `NAME=1.0.48.v_1_2_2 VALUE="Enable"`, `NAME=1.0.48.v_1_2_2 VALUE="Disable"`, 1)
	goahead := strings.Replace(readFixture(t, "gs728tpp_poe.xml"), "<outputPower>0<", "<outputPower>-<", 1)
	goaheadOff := strings.Replace(goahead, "<adminEnable>1<", "<adminEnable>2<", 1)
	parseXE := func(page string) ([]model.PoEStatus, error) { return webui.ParseXEPoE(mustSpec(t, "gsm7252ps"), page) }
	for _, tc := range []struct {
		name    string
		on, off string
		parse   func(string) ([]model.PoEStatus, error)
	}{{"FASTPATH", xe, xeOff, parseXE}, {"GS728TPP", goahead, goaheadOff, webui.ParseGoAheadPoE}} {
		if _, err := tc.parse(tc.on); !errors.Is(err, model.ErrHTTPUnexpectedPage) {
			t.Errorf("%s, PoE on: error = %v", tc.name, err)
		}
		got, err := tc.parse(tc.off)
		if err != nil || got[0].AdminEnabled || got[0].PowerMw != nil {
			t.Errorf("%s, PoE off: %v", tc.name, err)
		}
	}
}

package fastpath

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The samples of the two manuals, as pdftotext -layout gives them.
const (
	sampleConfig100 = `         Admin           Power    Power Limit    High Power         Detection
Intf     Mode  Priority Limit     Type           Mode               Type
                             (W)
------ ------- -------- ------ -------------- ------------- ---------------------
1/0/1 Enable      Low    15.400 User Defined     Disable          Auto
1/0/2 Enable      Low    15.400 User Defined     Disable          Auto
`
	sampleConfig120 = `             Admin          Power    Power Limit    High Power         Detection
   Intf      Mode Priority Limit     Type           Mode               Type
                                (W)
   ------ ------- -------- ------ -------------- ------------- ---------------------
     0/1 Enable      Low    15.400 User Defined     Disable            Auto
     0/2 Enable      Low    15.400 User Defined     Disable            Auto
`
	sampleBudget120 = `Unit........................................... 2
Host........................................... XCM8948
Firmware Version............................... 1.0.0.2
PSE Main Operational Status.................... ON
Total Power (Main AC).......................... 380
Total Power (RPS).............................. 300
Total Power (PD) .............................. 25
Power Source................................... Main AC
Threshold Power................................ 342
Total Power Consumed........................... 7
Usage Threshold................................ 90
Power Management Mode.......................... Dynamic
Configure port Auto Reset Mode................. Disable
Traps.......................................... Enable
`
)

func poeConfigText(s model.PoEStatus) string {
	limit := "-"
	if s.PowerLimitMw != nil {
		limit = fmt.Sprint(*s.PowerLimitMw)
	}
	return fmt.Sprintf("%t|%s|%s|%s|%s|%s", s.AdminEnabled, *s.Priority, *s.PowerMode, *s.LimitType, limit, *s.DetectionType)
}

func TestParsePoEConfigOfTheSamples(t *testing.T) {
	// No capture calls a port "0/1"; that sample is of a chassis with modules.
	sample120 := strings.NewReplacer("  0/1", "1/0/1", "  0/2", "1/0/2").Replace(sampleConfig120)
	for _, tc := range []struct{ key, text, want string }{
		{"gsm7252ps", sampleConfig100, "true|low|Disable|user|15400|802.3af 4point and legacy"},
		{"m4300-16x", sample120, "true|low|802.3af|user|15400|802.3af 4point and legacy"},
		{"gsm7252ps", strings.Replace(sampleConfig100, "(W)", "(mW)", 1), ""}, // 15.4 mW
		{"gsm7252ps", strings.ReplaceAll(strings.Replace(sampleConfig100, "(W)", "(mW)", 1), "15.400", "15400"), "true|low|Disable|user|15400|802.3af 4point and legacy"},
		// A column that is wide or narrow, and the values that only the commands have.
		{"m4300-16x", strings.Replace(sample120, "1/0/2 Enable      Low    15.400 User Defined     Disable            Auto",
			"1/0/2  Disable Crit  7.000 Class Based  Pre-dot3at  pre-ieee", 1), "false|critical|pre-802.3at|class|7000|legacy only"},
		{"m4300-16x", strings.Replace(sample120, "1/0/2 Enable      Low    15.400 User Defined     Disable            Auto",
			"1/0/2  Enable High  N/A None  Dot3at  IEEE", 1), "true|high|802.3at|none|-|802.3af 4point only"},
	} {
		got, err := parsePoEConfig(mustGetModel(t, tc.key), tc.text, 2)
		if err != nil {
			t.Errorf("%s: %v\n%s", tc.key, err, tc.text)
		} else if text := poeConfigText(got); tc.want != "" && text != tc.want || tc.want == "" && *got.PowerLimitMw != 15 {
			t.Errorf("%s: %s, want %s", tc.key, text, tc.want)
		}
	}
}

func TestParsePoEConfigRefusesWhatTheSampleDoesNotHave(t *testing.T) {
	m := mustGetModel(t, "gsm7252ps")
	const row = "1/0/2 Enable      Low    15.400 User Defined     Disable          Auto"
	with := func(cell, other string) string {
		return strings.Replace(sampleConfig100, row, strings.Replace(row, cell, other, 1), 1)
	}
	for name, tc := range map[string]struct{ text, want string }{
		"priority":        {with("Low", "Medium"), `the priority "Medium"`},
		"limit type":      {with("User Defined", "Dot3af"), `the limit type "Dot3af"`},
		"mode":            {with("Disable", "802.3at"), `the power mode "802.3at"`},
		"detection":       {with("Auto", "IEEE 802"), `the detection type "IEEE 802"`},
		"admin":           {with("Enable", "Timer"), `the admin mode is "Timer"`},
		"limit":           {with("15.400", "N/A"), "the power limit"},
		"empty cell":      {with("Disable", "       "), "seven cells"},
		"empty priority":  {with("Low", "   "), `the priority "15.400"`},
		"no such port":    {strings.Replace(sampleConfig100, "1/0/2", "1/0/3", 1), "port 2 is not in the table"},
		"port twice":      {strings.Replace(sampleConfig100, "1/0/1", "2/0/2", 1), "more than once"},
		"another unit":    {strings.Replace(sampleConfig100, "(W)", "(A)", 1), "columns"},
		"no unit":         {strings.Replace(sampleConfig100, "(W)", "", 1), "columns"},
		"another column":  {strings.Replace(sampleConfig100, "Detection", "Detection Timer", 1), "columns"},
		"columns swapped": {strings.Replace(sampleConfig100, "Power Limit    High Power ", "High Power    Power Limit ", 1), "columns"},
		"nothing":         {"", "columns"},
	} {
		if got, err := parsePoEConfig(m, tc.text, 2); !errors.Is(err, ErrCliCommandRejected) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %+v, %v; want %q", name, got, err, tc.want)
		}
	}
	// What the other ports have does not matter.
	if _, err := parsePoEConfig(m, with("Low", "Medium"), 1); err != nil {
		t.Errorf("port 1: %v", err)
	}
}

// poeSwitch is a switch with two PoE ports that takes the commands of the manual.
type poeSwitch struct {
	fakeCliSession
	config map[string]string // of port 2, by column
	// after is called for each command that changes something, and may answer instead.
	after func(command string) (answer string, err error, done bool)
}

// Run sends nothing once ctx has ended, as a real session does.
func (s *poeSwitch) Run(ctx context.Context, command string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%w: %w", ErrNotSent, err)
	}
	return s.fakeCliSession.Run(ctx, command)
}

func newPoESwitch() *poeSwitch {
	s := &poeSwitch{config: map[string]string{"priority": "Low", "limit": "15.400", "type": "User Defined", "mode": "Disable", "detection": "Auto"}}
	s.respond = func(command string) (string, error) {
		switch command {
		case "configure", "interface 1/0/2", "exit":
			return "", nil
		case "show poe port configuration all":
			c := s.config
			return strings.Replace(sampleConfig100, "1/0/2 Enable      Low    15.400 User Defined     Disable          Auto",
				fmt.Sprintf("1/0/2 Enable %s %s %s   %s   %s", c["priority"], c["limit"], c["type"], c["mode"], c["detection"]), 1), nil
		case "show poe port info all":
			return "Intf     Max Power (mW)  Class  Power (mW)  Status\n-------  --------------  -----  ----------  ---------\n" +
				"1/0/1    32000           2      3000        Searching\n1/0/2    18000           2      0           Searching\n", nil
		}
		set := func() {
			word := command[strings.LastIndex(command, " ")+1:]
			switch {
			case strings.HasPrefix(command, "poe priority "):
				s.config["priority"] = word
			case command == "no poe high-power":
				s.config["mode"] = "Disable"
			case strings.HasPrefix(command, "poe high-power "):
				s.config["mode"] = word
			case strings.HasPrefix(command, "poe detection "):
				s.config["detection"] = word
			case strings.HasPrefix(command, "poe power limit user-defined "):
				var mw int
				_, _ = fmt.Sscan(word, &mw)
				s.config["type"], s.config["limit"] = "User Defined", fmt.Sprintf("%d.%03d", mw/1000, mw%1000)
			case strings.HasPrefix(command, "poe power limit "):
				s.config["type"] = strings.ReplaceAll(word, "-", " ")
			default:
				panic(command)
			}
		}
		if s.after != nil {
			if answer, err, done := s.after(command); done {
				return answer, err
			}
		}
		set()
		return "", nil
	}
	return s
}

// changes are the commands that change something, without those that enter and leave.
func (s *poeSwitch) changes() []string {
	return slices.DeleteFunc(s.commandsSnapshot(), func(c string) bool { return !strings.HasPrefix(strings.TrimPrefix(c, "no "), "poe ") })
}

func poeChange(priority, mode, limitType string, limit int, detection string) model.PoEConfig {
	var c model.PoEConfig
	if priority != "" {
		c.Priority = model.Ptr(model.PoEPriority(priority))
	}
	if mode != "" {
		c.PowerMode = model.Ptr(model.PoEPowerMode(mode))
	}
	if limitType != "" {
		c.LimitType = model.Ptr(model.PoELimitType(limitType))
	}
	if limit != 0 {
		c.PowerLimitMw = &limit
	}
	if detection != "" {
		c.DetectionType = model.Ptr(model.PoEDetectionType(detection))
	}
	return c
}

func TestSetPoEConfigCommands(t *testing.T) {
	for _, tc := range []struct {
		key    string
		change model.PoEConfig
		want   []string
	}{
		{"gsm7252ps", poeChange("critical", "", "", 0, ""), []string{"poe priority Crit"}},
		{"gsm7252ps", poeChange("HIGH", "", "", 0, ""), []string{"poe priority High"}},
		{"gsm7252ps", poeChange("low", "", "", 0, ""), []string{"poe priority Low"}},
		{"gsm7252ps", poeChange("", "disable", "", 0, ""), []string{"no poe high-power"}},
		{"m4300-16x", poeChange("", "802.3af", "", 0, ""), []string{"no poe high-power"}},
		{"m4300-16x", poeChange("", "legacy", "", 0, ""), []string{"poe high-power legacy"}},
		{"m4300-16x", poeChange("", "pre-802.3at", "", 0, ""), []string{"poe high-power pre-dot3at"}},
		{"m4300-16x", poeChange("", "802.3at", "", 0, ""), []string{"poe high-power dot3at"}},
		{"m4300-16x", poeChange("", "", "none", 0, ""), []string{"poe power limit none"}},
		{"m4300-16x", poeChange("", "", "class", 0, ""), []string{"poe power limit class-based"}},
		{"m4300-16x", poeChange("", "", "user", 0, ""), []string{"poe power limit user-defined 15400"}},
		{"m4300-16x", poeChange("", "", "", 7001, ""), []string{"poe power limit user-defined 7001"}},
		{"m4300-16x", poeChange("", "", "", 0, "legacy only"), []string{"poe detection pre-ieee"}},
		{"m4300-16x", poeChange("", "", "", 0, "802.3af 4point only"), []string{"poe detection ieee"}},
		{"m4300-16x", poeChange("", "", "", 0, "802.3af 4point and legacy"), []string{"poe detection auto"}},
		{"m4300-16x", poeChange("high", "802.3at", "user", 18000, "802.3af 4point only"),
			[]string{"poe high-power dot3at", "poe power limit user-defined 18000", "poe detection ieee", "poe priority High"}},
	} {
		s := newPoESwitch()
		if err := mustNewWriter(t, s, mustGetModel(t, tc.key)).SetPoEConfig(context.Background(), 2, tc.change, false); err != nil {
			t.Errorf("%s %q: %v", tc.key, tc.want, err)
		}
		if diff := cmp.Diff(tc.want, s.changes()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", tc.key, diff)
		}
		all := s.commandsSnapshot()
		if all[0] != "show poe port configuration all" || all[len(all)-1] != all[0] || all[len(all)-2] != "exit" || all[len(all)-3] != "exit" {
			t.Errorf("%s: %q", tc.key, all)
		}
	}
}

func TestSetPoEConfigRefusesBeforeAnyChange(t *testing.T) {
	high := poeChange("high", "", "", 0, "")
	for name, tc := range map[string]struct {
		key    string
		port   int
		change model.PoEConfig
		prep   func(*poeSwitch)
		is     error
		want   string
	}{
		"no change":           {"gsm7252ps", 2, model.PoEConfig{}, nil, model.ErrConfig, "names no setting"},
		"S3300":               {"gsm7228ps", 2, high, nil, model.ErrUnsupportedCapability, "use the HTTP backend"},
		"no PoE":              {"m4300-24x", 2, high, nil, model.ErrUnsupportedCapability, "no PoE"},
		"medium":              {"m4300-16x", 2, poeChange("medium", "", "", 0, ""), nil, model.ErrUnsupportedCapability, "use the SNMP or HTTP backend"},
		"medium, 10.0":        {"gsm7252ps", 2, poeChange("medium", "", "", 0, ""), nil, model.ErrUnsupportedCapability, `only "low", "high", "critical": `},
		"mode":                {"m4300-16x", 2, poeChange("high", "upoe", "", 0, ""), nil, model.ErrUnsupportedCapability, `power mode "upoe"`},
		"mode's other name":   {"gsm7252ps", 2, poeChange("", "802.3af", "", 0, ""), nil, model.ErrUnsupportedCapability, `"Disable"`},
		"limit type":          {"m4300-16x", 2, poeChange("", "", "dot3af", 0, ""), nil, model.ErrUnsupportedCapability, "limit type"},
		"detection":           {"m4300-16x", 2, poeChange("", "", "", 0, "802.3af 2point only"), nil, model.ErrUnsupportedCapability, "detection type"},
		"port outside":        {"m4300-16x", 17, high, nil, ErrCliCommandRejected, "outside 1-16"},
		"protected":           {"m4300-16x", 1, high, nil, model.ErrProtectedPort, "protected"},
		"no PoE port":         {"m4300-16x", 9, high, nil, ErrNothingChanged, "port 9 is not in the table"},
		"over the maximum":    {"m4300-16x", 2, poeChange("", "", "", 18001, ""), nil, model.ErrConfig, "3000-18000"},
		"under the minimum":   {"m4300-16x", 2, poeChange("", "", "", 2999, ""), nil, model.ErrConfig, "3000-18000"},
		"limit without user":  {"m4300-16x", 2, poeChange("", "", "class", 7000, ""), nil, model.ErrConfig, "counts only"},
		"unknown word":        {"m4300-16x", 2, high, func(s *poeSwitch) { s.config["mode"] = "802.3at" }, ErrNothingChanged, `"802.3at"`},
		"no limit to go with": {"m4300-16x", 2, poeChange("", "", "user", 0, ""), func(s *poeSwitch) { s.config["type"], s.config["limit"] = "None", "N/A" }, model.ErrConfig, "name a limit too"},
	} {
		s := newPoESwitch()
		if tc.prep != nil {
			tc.prep(s)
		}
		err := mustNewWriter(t, s, mustGetModel(t, tc.key), WithProtectedPorts(1)).SetPoEConfig(context.Background(), tc.port, tc.change, false)
		if !errors.Is(err, tc.is) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %v with %q", name, err, tc.is, tc.want)
		}
		for _, command := range s.commandsSnapshot() {
			if !strings.HasPrefix(command, "show ") {
				t.Errorf("%s: sent %q", name, command)
			}
		}
	}
}

// What is set after a change that stopped half way is read back, and nothing is sent twice.
func TestSetPoEConfigStoppedInTheMiddle(t *testing.T) {
	change := poeChange("high", "802.3at", "", 7000, "")
	mode, limit, priority := "poe high-power dot3at", "poe power limit user-defined 7000", "poe priority High"
	lost := fmt.Errorf("%w: the connection broke off", ErrCliTransport)
	for name, tc := range map[string]struct {
		// after is what happens at the command.
		at    string
		after func(s *poeSwitch, cancel func()) (string, error, bool)
		sent  []string
		is    error
		want  []string
	}{
		"refused": {limit, func(*poeSwitch, func()) (string, error, bool) {
			return "% Invalid input detected at '^' marker.", nil, true
		},
			[]string{mode, limit}, ErrCliCommandRejected, []string{"after 2 of 3 commands", "now has: on: true, priority: low, mode: 802.3at", "limit in mW: 15400", "Invalid input"}},
		"set, then an odd answer": {priority, func(s *poeSwitch, _ func()) (string, error, bool) {
			s.config["priority"] = "High"
			return "Done.", nil, true
		}, []string{mode, limit, priority}, ErrCliWrongAnswer, []string{"after 3 of 3", "All that was asked for is set now", "Done."}},
		"answer lost": {limit, func(s *poeSwitch, _ func()) (string, error, bool) {
			s.config["limit"] = "7.000"
			return "", lost, true
		}, []string{mode, limit}, ErrCliTransport, []string{"limit in mW: 7000", "priority: low", "broke off"}},
		"session lost": {limit, func(s *poeSwitch, _ func()) (string, error, bool) {
			s.respond = func(string) (string, error) { return "", ErrNotSent }
			return "", lost, true
		}, []string{mode, limit}, ErrCliTransport, []string{"NOT KNOWN", "read it another way"}},
		"not sent": {limit, func(*poeSwitch, func()) (string, error, bool) { return "", fmt.Errorf("%w: closed", ErrNotSent), true },
			[]string{mode, limit}, ErrNotSent, []string{"after 1 of 3 commands", "mode: 802.3at"}},
		"cancelled": {limit, func(_ *poeSwitch, cancel func()) (string, error, bool) {
			cancel()
			return "", context.Canceled, true
		}, []string{mode, limit}, context.Canceled, []string{"after 2 of 3", "limit in mW: 15400"}},
		"first not sent": {mode, func(*poeSwitch, func()) (string, error, bool) { return "", ErrNotSent, true },
			[]string{mode}, ErrNothingChanged, nil},
	} {
		s := newPoESwitch()
		ctx, cancel := context.WithCancel(context.Background())
		s.after = func(command string) (string, error, bool) {
			if command == tc.at {
				return tc.after(s, cancel)
			}
			return "", nil, false
		}
		err := mustNewWriter(t, s, mustGetModel(t, "m4300-16x")).SetPoEConfig(ctx, 2, change, false)
		cancel()
		if !errors.Is(err, tc.is) {
			t.Errorf("%s: %v, want %v", name, err, tc.is)
			continue
		}
		if name == "session lost" && errors.Is(err, ErrNotSent) {
			t.Errorf("%s: %v says that nothing was sent", name, err)
		}
		for _, want := range tc.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v, want %q", name, err, want)
			}
		}
		if diff := cmp.Diff(tc.sent, s.changes()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", name, diff)
		}
	}
}

func TestSetPoEConfigReadsBack(t *testing.T) {
	var failed *model.WriteVerificationError
	ignored := newPoESwitch()
	ignored.after = func(string) (string, error, bool) { return "", nil, true }
	err := mustNewWriter(t, ignored, mustGetModel(t, "gsm7252ps")).SetPoEConfig(context.Background(), 2, poeChange("high", "", "", 0, ""), false)
	if !errors.As(err, &failed) || !strings.Contains(err.Error(), "the priority is low, not high") {
		t.Errorf("ignored: %v", err)
	}
	other := newPoESwitch()
	other.after = func(string) (string, error, bool) { other.config["type"] = "None"; return "", nil, false }
	err = mustNewWriter(t, other, mustGetModel(t, "gsm7252ps")).SetPoEConfig(context.Background(), 2, poeChange("", "802.3at", "", 0, ""), false)
	if !errors.As(err, &failed) || !strings.Contains(err.Error(), "the limit type changed too, from user to none") {
		t.Errorf("another setting: %v", err)
	}
	// The table's word for critical is not known: another than the manual's is quoted.
	odd := newPoESwitch()
	odd.after = func(string) (string, error, bool) { odd.config["priority"] = "Urgent"; return "", nil, true }
	err = mustNewWriter(t, odd, mustGetModel(t, "gsm7252ps")).SetPoEConfig(context.Background(), 2, poeChange("critical", "", "", 0, ""), false)
	if !errors.Is(err, ErrCliCommandRejected) || !strings.Contains(err.Error(), "was sent, but could not be read back") || !strings.Contains(err.Error(), `"Urgent"`) {
		t.Errorf("unknown word: %v", err)
	}
}

func TestPoEBudgetOfTheM4300sManual(t *testing.T) {
	on := model.PoESupplyOn
	ports := strings.ReplaceAll(readCLIFixture(t, "m4300_16x_show_poe_port_info_all.txt"), "1/0/", "2/0/")
	for _, tc := range []struct {
		name, text string
		want       model.PoEBudget
	}{
		{"as in the manual", sampleBudget120, model.PoEBudget{Group: 2, OperStatus: &on, ThresholdPercent: model.Ptr(90)}},
		{"one with a unit", strings.Replace(sampleBudget120, " 380\n", " 380 W\n", 1), model.PoEBudget{Group: 2, OperStatus: &on, ThresholdPercent: model.Ptr(90)}},
		{"both", strings.NewReplacer(" 380\n", " 380 W\n", " 7\n", " 7100 mW\n").Replace(sampleBudget120),
			model.PoEBudget{Group: 2, NominalMw: model.Ptr(380000), ConsumedMw: model.Ptr(7100), OperStatus: &on, ThresholdPercent: model.Ptr(90), PowerUnitConfirmed: true}},
	} {
		session := answeringSession(map[string]string{"show poe": tc.text, "show poe port info all": ports})
		got, err := mustNewReader(t, session, mustGetModel(t, "m4300-16x")).GetPoEBudget(context.Background())
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
		} else if diff := cmp.Diff([]model.PoEBudget{tc.want}, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", tc.name, diff)
		}
	}
	// The others were captured with units, so there it is an error.
	for _, key := range []string{"gsm7252ps", "gsm7228ps"} {
		session := answeringSession(map[string]string{"show poe": sampleBudget120, "show poe port info all": ports})
		if got, err := mustNewReader(t, session, mustGetModel(t, key)).GetPoEBudget(context.Background()); !errors.Is(err, ErrCliCommandRejected) || !strings.Contains(err.Error(), "380") {
			t.Errorf("%s: %+v, %v", key, got, err)
		}
	}
	for _, power := range []string{"N/A", "-7", "7 BTU"} {
		if got, err := parsePoEBudget(strings.Replace(sampleBudget120, " 7\n", " "+power+"\n", 1), true); err == nil {
			t.Errorf("%q: %+v", power, got)
		}
	}
}

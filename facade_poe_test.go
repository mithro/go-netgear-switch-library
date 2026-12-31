package netgearswitch_test

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// facadeOver returns a Switch that reaches vsw over one backend.
func facadeOver(t *testing.T, vsw *virtual.VirtualSwitch, m *netgearswitch.SwitchModel, b netgearswitch.Backend) *netgearswitch.Switch {
	t.Helper()
	switch b {
	case netgearswitch.BackendSNMP:
		return facadeFor(t, vsw, m.Key)
	case netgearswitch.BackendHTTP:
		spec, err := webui.HTTPSpec(m)
		if err != nil {
			t.Fatal(err)
		}
		plain := *spec
		plain.Secure = false // the fake M4300-16X serves plain HTTP
		client := webui.NewHTTPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort), "password", &plain)
		return httpFacadeFor(t, vsw, m.Key, netgearswitch.WithHTTPClient(client))
	default:
		return cliFacadeInProcess(t, vsw, m, b)
	}
}

// poeWords is one port as a line of text, with "-" for a value that is nil.
func poeWords(p netgearswitch.PoEStatus) string {
	words := []string{fmt.Sprint(p.Port)}
	number := func(v *int) {
		if v == nil {
			words = append(words, "-")
			return
		}
		words = append(words, fmt.Sprint(*v))
	}
	number(p.PowerMw)
	for _, w := range []*string{(*string)(p.PowerMode), (*string)(p.Priority), (*string)(p.LimitType), (*string)(p.DetectionType), (*string)(p.PdClass)} {
		if w == nil {
			w = model.Ptr("-")
		}
		words = append(words, *w)
	}
	number(p.PowerLimitMw)
	number(p.MaxPowerMw)
	return strings.Join(words, "|")
}

// Port, power, mode, priority, limit type, detection, class, limit, maximum. A
// port of each kind, for every model and backend that reads PoE.
func TestFacadeGetPoEReadsTheConfiguration(t *testing.T) {
	want := map[string][]string{
		"gsm7252ps/snmp":   {"2|2700|-|low|-|-|3|-|-", "10|0|-|low|-|-|unknown|-|-"},
		"gsm7252ps/http":   {"2|2700|Disable|low|user|802.3af 4point only|3|15400|32000", "10|0|Disable|low|user|802.3af 4point only|unknown|15400|18000"},
		"gsm7252ps/ssh":    {"2|2700|-|-|-|-|3|-|32000", "10|0|-|-|-|-|unknown|-|18000"},
		"gsm7252ps/telnet": {"2|2700|-|-|-|-|3|-|32000", "10|0|-|-|-|-|unknown|-|18000"},
		"gsm7228ps/snmp":   {"47|0|-|low|-|-|unknown|-|-"},
		"gsm7228ps/http":   {"1|0|802.3at|low|user|802.3af 4point only|unknown|30000|30000", "47|0|802.3af|low|user|802.3af 4point and legacy|unknown|30000|30000"},
		"gsm7228ps/telnet": {"47|0|-|-|-|-|unknown|-|30000"},
		"m4300-16x/snmp":   {"1|0|-|low|-|-|unknown|-|-", "12|2100|-|low|-|-|4|-|-"},
		"m4300-16x/http":   {"1|0|802.3at|low|class|802.3af 4point only|unknown|30000|30000", "12|2100|802.3at|low|class|802.3af 4point only|4|30000|30000"},
		"m4300-16x/ssh":    {"12|2100|-|-|-|-|4|-|30000"},
		"m4300-16x/telnet": {"12|2100|-|-|-|-|4|-|30000"},
		"gs728tpp/snmp":    {"1|-|-|low|-|-|0|-|-"},
		"gs728tpp/http":    {"1|0|-|low|-|-|0|30000|-"},
		"gs305ep/http":     {"1|12800|802.3at|low|user|802.3af 4point only|0|30000|-", "2|0|802.3at|low|user|802.3af 4point only|unknown|30000|-"},
	}
	for _, m := range netgearswitch.Models() {
		if m.PoEPortCount == 0 {
			continue
		}
		vsw := startVirtualSwitch(t, m.Key)
		for _, b := range capabilities.BackendsFor(m) {
			if c, err := capabilities.ForKey(m.Key, b, "get_poe"); err != nil || !c.Supported() {
				continue
			}
			key := m.Key + "/" + string(b)
			lines, ok := want[key]
			if !ok {
				t.Errorf("%s: no expected values", key)
				continue
			}
			delete(want, key)
			poe, err := facadeOver(t, vsw, m, b).GetPoE(context.Background(), netgearswitch.WithReadBackend(b))
			if err != nil || len(poe) != m.PoEPortCount {
				t.Errorf("%s: %d ports, %v", key, len(poe), err)
				continue
			}
			for _, line := range lines {
				var port int
				if _, err := fmt.Sscanf(line, "%d|", &port); err != nil {
					t.Fatal(err)
				}
				if got := poeWords(poe[port-1]); got != line {
					t.Errorf("%s: got  %s\nwant %s", key, got, line)
				}
			}
		}
	}
	for key := range want {
		t.Errorf("%s was not read", key)
	}
}

func TestFacadeGetPoEBudget(t *testing.T) {
	for _, m := range netgearswitch.Models() {
		if m.PoEPortCount == 0 {
			continue
		}
		vsw, err := virtual.NewVirtualSwitch(m.Key)
		if err != nil {
			t.Fatal(err)
		}
		if vsw.State.PoeBudget != nil { // values that no seed has
			*vsw.State.PoeBudget = virtual.PoeBudgetSim{NominalMw: 720000, ConsumedMw: 51000, OperStatus: 3, ThresholdPercent: 80}
		}
		startfake.CheckLogins(t, vsw.State)
		if err := vsw.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := vsw.Stop(); err != nil {
				t.Error(err)
			}
		})
		for _, b := range capabilities.BackendsFor(m) {
			c, err := capabilities.ForKey(m.Key, b, "get_poe_budget")
			if err != nil {
				t.Fatal(err)
			}
			if !c.Supported() {
				continue
			}
			want := netgearswitch.PoEBudget{Group: 1, NominalMw: model.Ptr(720000), ConsumedMw: model.Ptr(51000),
				OperStatus: model.Ptr(netgearswitch.PoESupplyFaulty), ThresholdPercent: model.Ptr(80),
				PowerUnitConfirmed: c.Caveat == ""}
			if m.Key == "gsm7228ps" && b == netgearswitch.BackendSNMP {
				want.NominalMw = nil // its agent says 0
			}
			if m.Key == "m4300-16x" && b != netgearswitch.BackendSNMP {
				want.NominalMw, want.ConsumedMw = nil, nil // numbers without a unit
			}
			got, err := facadeOver(t, vsw, m, b).GetPoEBudget(context.Background(), netgearswitch.WithReadBackend(b))
			if err != nil {
				t.Errorf("%s over %s: %v", m.Key, b, err)
				continue
			}
			if diff := cmp.Diff([]netgearswitch.PoEBudget{want}, got); diff != "" {
				t.Errorf("%s over %s (-want +got):\n%s", m.Key, b, diff)
			}
		}
	}
}

// A backend that cannot read the budget refuses before it needs a credential:
// none is configured here.
func TestFacadeGetPoEBudgetRefusals(t *testing.T) {
	for _, m := range netgearswitch.Models() {
		sw, err := netgearswitch.New(m, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range capabilities.BackendsFor(m) {
			c, err := capabilities.ForKey(m.Key, b, "get_poe_budget")
			if err != nil {
				t.Fatal(err)
			}
			if c.Supported() {
				continue
			}
			_, err = sw.GetPoEBudget(context.Background(), netgearswitch.WithReadBackend(b))
			if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), c.Reason) {
				t.Errorf("%s over %s: error = %v, want %q", m.Key, b, err, c.Reason)
			}
		}
	}
}

// Every value of every setting, which both change alike: what one wrote the other reads,
// and it can write that back.
func TestFacadeSetPoEConfigAlikeOverTheWebAndTheCommandLine(t *testing.T) {
	ctx := context.Background()
	const port = 5
	for key, off := range map[string]netgearswitch.PoEPowerMode{"gsm7252ps": "Disable", "m4300-16x": netgearswitch.PoEPowerModeDot3AF} {
		m, err := netgearswitch.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		vsw := startVirtualSwitch(t, key)
		web := facadeOver(t, vsw, m, netgearswitch.BackendHTTP)
		read := func() netgearswitch.PoEStatus {
			t.Helper()
			ports, err := web.GetPoE(ctx, netgearswitch.WithReadBackend(netgearswitch.BackendHTTP))
			if err != nil {
				t.Fatal(err)
			}
			return ports[port-1]
		}
		var changes []netgearswitch.PoEConfig
		for _, v := range []netgearswitch.PoEPriority{netgearswitch.PoEPriorityHigh, netgearswitch.PoEPriorityCritical, netgearswitch.PoEPriorityLow} {
			changes = append(changes, netgearswitch.PoEConfig{Priority: &v})
		}
		for _, v := range []netgearswitch.PoEPowerMode{netgearswitch.PoEPowerModeLegacy, netgearswitch.PoEPowerModePreDot3AT, netgearswitch.PoEPowerModeDot3AT, off} {
			changes = append(changes, netgearswitch.PoEConfig{PowerMode: &v})
		}
		changes = append(changes, netgearswitch.PoEConfig{LimitType: model.Ptr(netgearswitch.PoELimitTypeUser), PowerLimitMw: model.Ptr(7010)})
		for _, v := range []netgearswitch.PoELimitType{netgearswitch.PoELimitTypeNone, netgearswitch.PoELimitTypeClass, netgearswitch.PoELimitTypeUser} {
			changes = append(changes, netgearswitch.PoEConfig{LimitType: &v})
		}
		for _, v := range []netgearswitch.PoEDetectionType{netgearswitch.PoEDetectionTypeLegacyOnly, netgearswitch.PoEDetectionTypeDot3AF4PointLegacy, netgearswitch.PoEDetectionTypeDot3AF4Point} {
			changes = append(changes, netgearswitch.PoEConfig{DetectionType: &v})
		}
		for _, line := range []*netgearswitch.Switch{cliFacadeOverSSH(t, vsw, m), cliFacadeOverTelnet(t, vsw, m)} {
			before := read()
			for _, change := range changes {
				if err := line.SetPoEConfig(ctx, port, change, netgearswitch.Write{}); err != nil {
					t.Fatalf("%s: %s: %v", key, poeWords(before), err)
				}
				overLine := read()
				if poeWords(overLine) == poeWords(before) && change.PowerLimitMw == nil {
					t.Errorf("%s: a change did nothing: %s", key, poeWords(overLine))
				}
				if err := web.SetPoEConfig(ctx, port, change, netgearswitch.Write{Backend: model.Ptr(netgearswitch.BackendHTTP)}); err != nil {
					t.Fatalf("%s: over the web: %v", key, err)
				}
				if overWeb := read(); poeWords(overWeb) != poeWords(overLine) {
					t.Errorf("%s: over the command line %s, over the web %s", key, poeWords(overLine), poeWords(overWeb))
				}
				before = overLine
			}
			back := netgearswitch.PoEConfig{Priority: before.Priority, PowerMode: before.PowerMode, LimitType: before.LimitType,
				PowerLimitMw: before.PowerLimitMw, DetectionType: before.DetectionType}
			if err := line.SetPoEConfig(ctx, port, back, netgearswitch.Write{}); err != nil || poeWords(read()) != poeWords(before) {
				t.Errorf("%s: writing back what was read: %v", key, err)
			}
		}
	}
}

// Where the default backend cannot change a setting, the error names the one that
// can, and nothing is tried: there is no switch, and no password.
func TestFacadeSetPoEConfigNamesTheBackend(t *testing.T) {
	limit := netgearswitch.PoEConfig{PowerLimitMw: model.Ptr(7000)}
	priority := netgearswitch.PoEConfig{Priority: model.Ptr(netgearswitch.PoEPriorityHigh)}
	for _, tc := range []struct {
		key     string
		backend *netgearswitch.Backend
		change  netgearswitch.PoEConfig
	}{
		{"gs305ep", nil, priority},
		{"gs728tpp", nil, priority},
		{"gsm7228ps", model.Ptr(netgearswitch.BackendTelnet), limit},
	} {
		m, err := netgearswitch.GetModel(tc.key)
		if err != nil {
			t.Fatal(err)
		}
		sw, err := netgearswitch.New(m, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		err = sw.SetPoEConfig(context.Background(), 1, tc.change, netgearswitch.Write{Backend: tc.backend})
		if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), "use the HTTP backend") {
			t.Errorf("%s: %v", tc.key, err)
		}
	}
	// Force reaches the backend, and without it a protected port stays as it is.
	vsw := startVirtualSwitch(t, "m4300-16x")
	protected := writableFacadeFor(t, vsw, "m4300-16x", netgearswitch.WithProtectedPorts(1))
	if err := protected.SetPoEConfig(context.Background(), 1, priority, netgearswitch.Write{}); !errors.Is(err, netgearswitch.ErrProtectedPort) {
		t.Errorf("a protected port: %v", err)
	}
	if err := protected.SetPoEConfig(context.Background(), 1, priority, netgearswitch.Write{Force: true}); err != nil {
		t.Errorf("a protected port with force: %v", err)
	}
}

// Nobody has tried a change of the limit or detection type over SNMP, the default backend of
// these models. So it is sent only if SNMP is named, and then the web UI reads what it wrote.
func TestFacadeSetPoEConfigOverSNMP(t *testing.T) {
	ctx, overSNMP := context.Background(), netgearswitch.BackendSNMP
	limit := netgearswitch.PoEConfig{LimitType: model.Ptr(netgearswitch.PoELimitTypeUser), PowerLimitMw: model.Ptr(7010),
		DetectionType: model.Ptr(netgearswitch.PoEDetectionTypeLegacyOnly)}
	mode := netgearswitch.PoEConfig{PowerMode: model.Ptr(netgearswitch.PoEPowerModeLegacy)}
	for key, can := range map[string]string{"gsm7252ps": "http, snmp, ssh, telnet", "gsm7228ps": "http, snmp", "m4300-16x": "http, snmp, ssh, telnet"} {
		m, err := netgearswitch.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		vsw := startVirtualSwitch(t, key)
		web := facadeOver(t, vsw, m, netgearswitch.BackendHTTP)
		read := func() netgearswitch.PoEStatus {
			t.Helper()
			ports, err := web.GetPoE(ctx, netgearswitch.WithReadBackend(netgearswitch.BackendHTTP))
			if err != nil {
				t.Fatal(err)
			}
			return ports[4]
		}
		plain, pinned := writableFacadeFor(t, vsw, key), writableFacadeFor(t, vsw, key, netgearswitch.WithBackend(overSNMP))
		before := poeWords(read())
		err = plain.SetPoEConfig(ctx, 5, limit, netgearswitch.Write{Force: true})
		if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), "nobody has tried") ||
			!strings.HasSuffix(err.Error(), "; request a backend ("+can+")") || poeWords(read()) != before {
			t.Errorf("%s without a backend: %v", key, err)
		}
		if plain.CheckPoEConfig(limit) == nil || plain.CheckPoEConfig(limit, overSNMP) != nil || pinned.CheckPoEConfig(limit) != nil ||
			plain.CheckPoEConfig(netgearswitch.PoEConfig{Priority: model.Ptr(netgearswitch.PoEPriorityHigh)}) != nil {
			t.Errorf("CheckPoEConfig on %s", key)
		}
		for name, sw := range map[string]*netgearswitch.Switch{"default": plain, "pinned": pinned} {
			err := sw.SetPoEConfig(ctx, 5, mode, netgearswitch.Write{Force: true})
			if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), "use the HTTP backend") || strings.Contains(err.Error(), "nobody has tried") {
				t.Errorf("%s, the power mode, %s: %v", key, name, err)
			}
		}
		if err := plain.SetPoEConfig(ctx, 5, limit, netgearswitch.Write{Force: true, Backend: &overSNMP}); err != nil {
			t.Errorf("%s with SNMP in the call: %v", key, err)
		}
		if p := read(); *p.PowerLimitMw != 7010 || *p.LimitType != netgearswitch.PoELimitTypeUser || *p.DetectionType != netgearswitch.PoEDetectionTypeLegacyOnly {
			t.Errorf("%s: over the web it is %s", key, poeWords(p))
		}
		if err := pinned.SetPoEConfig(ctx, 5, netgearswitch.PoEConfig{LimitType: model.Ptr(netgearswitch.PoELimitTypeClass)}, netgearswitch.Write{}); err != nil ||
			*read().LimitType != netgearswitch.PoELimitTypeClass {
			t.Errorf("%s with WithBackend: %v", key, err)
		}
		if able, err := netgearswitch.ForKey(key, overSNMP, "set_poe_config"); err != nil || !strings.Contains(able.Caveat, "only if SNMP is named") {
			t.Errorf("%s: %q, %v", key, able.Caveat, err)
		}
	}
}

// changedPages rewrites the pages of a web client from the given read on. change
// has pairs, as for strings.NewReplacer. In a form it puts the old values back,
// since the switch of such a page would take what it shows.
type changedPages struct {
	webui.Session
	from, reads int
	change      []string
}

func (s *changedPages) GetPage(ctx context.Context, path string) (string, error) {
	page, err := s.Session.GetPage(ctx, path)
	if s.reads++; s.reads >= s.from {
		page = strings.NewReplacer(s.change...).Replace(page)
	}
	return page, err
}

func (s *changedPages) PostForm(ctx context.Context, path string, form map[string]string) (string, error) {
	back := slices.Clone(s.change)
	slices.Reverse(back)
	sent := map[string]string{}
	for name, value := range form {
		value = strings.NewReplacer(back...).Replace(`VALUE="` + value + `"`)
		sent[name] = strings.TrimSuffix(strings.TrimPrefix(value, `VALUE="`), `"`)
	}
	return s.Session.PostForm(ctx, path, sent)
}

// A setting that GetPoE refuses, on any port, before or after a write, must not
// stop turning PoE off or on, nor make the result look unverified.
func TestPoEWebWritesDoNotNeedTheConfiguration(t *testing.T) {
	for key, change := range map[string][]string{
		"gs728tpp": {"<powerPriority>3<", "<powerPriority>4<",
			"<powerClassification>1<", "<powerClassification>6<", "<powerLimit>30000<", "<powerLimit>max<"},
		"gsm7252ps": {`VALUE="Low"`, `VALUE="Urgent"`, `VALUE="Class4"`, `VALUE="Class9"`,
			`VALUE="15400"`, `VALUE="max"`, "Detection Type", "Detection"},
		"gsm7228ps": {`VALUE="30000"`, `VALUE="max"`},
		"m4300-16x": {`VALUE="30.00"`, `VALUE="max"`},
	} {
		for from := 1; from <= 6; from++ {
			vsw := startVirtualSwitch(t, key)
			m, err := netgearswitch.GetModel(key)
			if err != nil {
				t.Fatal(err)
			}
			spec, err := webui.HTTPSpec(m)
			if err != nil {
				t.Fatal(err)
			}
			plain := *spec
			plain.Secure = false
			pages := &changedPages{from: from, change: change,
				Session: webui.NewHTTPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort), "password", &plain)}
			w, err := webui.NewWriter(pages, m)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if err := w.CyclePoE(ctx, 1, false); err != nil {
				t.Errorf("%s from read %d: CyclePoE: %v", key, from, err)
			}
			for _, on := range []bool{false, true} {
				if err := w.SetPoE(ctx, 1, on, false); err != nil {
					t.Errorf("%s from read %d: SetPoE(%t): %v", key, from, on, err)
				}
			}
			r, err := webui.NewReader(pages, m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.GetPoE(ctx); pages.reads >= from && !errors.Is(err, netgearswitch.ErrHTTPUnexpectedPage) {
				t.Errorf("%s: GetPoE: %v, want ErrHTTPUnexpectedPage", key, err)
			}
		}
	}
}

// unreadablePower makes every power N/A in what a switch answers, from the given
// answer on. On the GSM7252PS it also corrects the misspelt heading of that
// column.
type unreadablePower struct{ from, answers int }

var (
	webPowerRE   = regexp.MustCompile(`(v_1_2_15 VALUE=")[^"]*"`)
	plusPowerRE  = regexp.MustCompile(`(>ml574</span>\s*</div>\s*<div>\s*<span>)[^<]*`)
	xmlPowerRE   = regexp.MustCompile(`(<outputPower>)[^<]*`)
	tablePowerRE = regexp.MustCompile(`(?m)^(1/\S+ +\S+ +\d+ +\S+ +)(\d+ +)`)
)

func (u *unreadablePower) now() bool {
	u.answers++
	return u.answers >= u.from
}

type unreadablePages struct {
	webui.Session
	*unreadablePower
}

func (s unreadablePages) GetPage(ctx context.Context, path string) (string, error) {
	page, err := s.Session.GetPage(ctx, path)
	if s.now() {
		page = strings.Replace(page, "Ouput Power", "Output Power", 1) //nolint:misspell // the page spells it so
		page = webPowerRE.ReplaceAllString(page, `${1}N/A"`)
		page = plusPowerRE.ReplaceAllString(page, `${1}N/A`)
		page = xmlPowerRE.ReplaceAllString(page, `${1}N/A`)
	}
	return page, err
}

type unreadableCommands struct {
	fastpath.Session
	*unreadablePower
}

func (s unreadableCommands) Run(ctx context.Context, command string) (string, error) {
	text, err := s.Session.Run(ctx, command)
	if s.now() {
		text = tablePowerRE.ReplaceAllStringFunc(text, func(row string) string {
			cells := tablePowerRE.FindStringSubmatch(row)
			return cells[1] + fmt.Sprintf("%-*s", len(cells[2]), "N/A") // in the same columns
		})
	}
	return text, err
}

type unreadableRows struct {
	snmp.WriteClient
	*unreadablePower
	column string
}

func (c unreadableRows) Walk(ctx context.Context, base string) ([]snmp.Row, error) {
	rows, err := c.WriteClient.Walk(ctx, base)
	if c.now() && base == c.column {
		for i := range rows {
			rows[i].Value = "N/A"
		}
	}
	return rows, err
}

// unreadableOver returns a Switch over b whose answers carry no readable power.
func unreadableOver(t *testing.T, vsw *virtual.VirtualSwitch, m *netgearswitch.SwitchModel, b netgearswitch.Backend, u *unreadablePower) *netgearswitch.Switch {
	t.Helper()
	var client netgearswitch.SwitchOption
	switch b {
	case netgearswitch.BackendSNMP:
		c := unreadableRows{WriteClient: snmp.NewGoSNMPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "public"), unreadablePower: u}
		if snmp.HasVendorOids(m) {
			vendor, err := snmp.GetVendorOids(m)
			if err != nil {
				t.Fatal(err)
			}
			c.column = vendor.PoEPowerMw
		}
		sw, err := netgearswitch.New(m, vsw.Host, netgearswitch.WithSNMPClient(c), netgearswitch.WithSNMPWriteClient(c))
		if err != nil {
			t.Fatal(err)
		}
		return sw
	case netgearswitch.BackendHTTP:
		spec, err := webui.HTTPSpec(m)
		if err != nil {
			t.Fatal(err)
		}
		plain := *spec
		plain.Secure = false
		pages := webui.NewHTTPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort), "password", &plain)
		client = netgearswitch.WithHTTPClient(unreadablePages{pages, u})
	default:
		session, err := vsw.CliSession()
		if err != nil {
			t.Fatal(err)
		}
		client = netgearswitch.WithCLIClient(unreadableCommands{session, u})
	}
	sw, err := netgearswitch.New(m, vsw.Host, netgearswitch.WithBackend(b), client)
	if err != nil {
		t.Fatal(err)
	}
	return sw
}

// A write needs only whether PoE is on and what the port is doing. A power that
// GetPoE refuses, from before the write or from any answer during it, must not
// stop the write, nor make its result look unverified.
func TestPoEWritesDoNotNeedThePower(t *testing.T) {
	const port = 1
	for _, m := range netgearswitch.Models() {
		if m.PoEPortCount == 0 {
			continue
		}
		for _, b := range capabilities.BackendsFor(m) {
			write := netgearswitch.Write{Backend: &b, Force: true}
			for op, run := range map[string]func(context.Context, *netgearswitch.Switch) error{
				"set_poe": func(ctx context.Context, sw *netgearswitch.Switch) error {
					return errors.Join(sw.SetPoE(ctx, port, false, write), sw.SetPoE(ctx, port, true, write))
				},
				"cycle_poe": func(ctx context.Context, sw *netgearswitch.Switch) error {
					return sw.CyclePoE(ctx, port, write, osQuickCycle)
				},
				"clear_poe_fault": func(ctx context.Context, sw *netgearswitch.Switch) error {
					return sw.ClearPoEFault(ctx, port, write, osQuickCycle)
				},
			} {
				if c, err := capabilities.ForKey(m.Key, b, op); err != nil || !c.Supported() {
					continue
				}
				t.Run(fmt.Sprintf("%s/%s/%s", m.Key, b, op), func(t *testing.T) {
					t.Parallel()
					for from := 1; from <= 6; from++ {
						vsw := startVirtualSwitch(t, m.Key)
						u := &unreadablePower{from: from}
						if err := run(context.Background(), unreadableOver(t, vsw, m, b, u)); err != nil {
							t.Errorf("unreadable from answer %d: %v", from, err)
						}
						vsw.State.LockState()
						on := vsw.State.Poe[port].Admin
						vsw.State.UnlockState()
						if !on {
							t.Errorf("unreadable from answer %d: PoE is off", from)
						}
						u.from = 0
						poe, err := unreadableOver(t, vsw, m, b, u).GetPoE(context.Background(), netgearswitch.WithReadBackend(b))
						switch {
						case m.Key == "gs728tpp" && b == netgearswitch.BackendSNMP: // which reports no power
							if err != nil || poe[port-1].PowerMw != nil {
								t.Errorf("GetPoE: %v", err)
							}
						case err == nil || !strings.Contains(err.Error(), "ower"):
							t.Errorf("GetPoE: %v, want an error about the power", err)
						}
					}
				})
			}
		}
	}
}

func TestAFakePortWithPoEOffReportsNoPower(t *testing.T) {
	for _, m := range netgearswitch.Models() {
		if m.PoEPortCount == 0 {
			continue
		}
		vsw, err := virtual.NewVirtualSwitch(m.Key)
		if err != nil {
			t.Fatal(err)
		}
		*vsw.State.Poe[1] = virtual.PoeSim{Admin: false, Detect: 1, PowerMw: 5000}
		startfake.CheckLogins(t, vsw.State)
		if err := vsw.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = vsw.Stop() })
		for _, b := range capabilities.BackendsFor(m) {
			if c, err := capabilities.ForKey(m.Key, b, "get_poe"); err != nil || !c.Supported() {
				continue
			}
			poe, err := facadeOver(t, vsw, m, b).GetPoE(context.Background(), netgearswitch.WithReadBackend(b))
			if err != nil {
				t.Errorf("%s over %s: %v", m.Key, b, err)
			} else if poe[0].AdminEnabled || (poe[0].PowerMw != nil && *poe[0].PowerMw != 0) {
				t.Errorf("%s over %s: port 1 = %s, enabled %t", m.Key, b, poeWords(poe[0]), poe[0].AdminEnabled)
			}
		}
	}
}

package netgearswitch_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// flClient is a client of vsw over b that waits only so long for an answer.
func flClient(t *testing.T, vsw *virtual.VirtualSwitch, m *model.SwitchModel, b model.Backend, wait time.Duration) *netgearswitch.Switch {
	t.Helper()
	host := vsw.Host
	opts := []netgearswitch.SwitchOption{netgearswitch.WithBackend(b), netgearswitch.WithHTTPSPort(max(vsw.HTTPSPort, 1))}
	switch b {
	case model.BackendSNMP:
		client := snmp.NewGoSNMPClient(net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)), "public", snmp.WithTimeout(wait))
		opts = append(opts, netgearswitch.WithSNMPClient(client), netgearswitch.WithSNMPWriteClient(client))
	case model.BackendNSDP:
		client, err := nsdp.NewUDPClient(vsw.Host, nsdp.WithServerPort(vsw.NsdpPort), nsdp.WithClientPort(0), nsdp.WithTimeout(wait))
		if err != nil {
			t.Fatal(err)
		}
		opts = append(opts, netgearswitch.WithNSDPClient(client), netgearswitch.WithNSDPPassword("password"))
	case model.BackendHTTP:
		spec, err := webui.HTTPSpec(m)
		if err != nil {
			t.Fatal(err)
		}
		plain := *spec
		plain.Secure = false // the fake serves the same pages without TLS
		opts = append(opts, netgearswitch.WithHTTPClient(webui.NewHTTPClient(net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.HTTPPort)), "password", &plain,
			webui.WithTransport(&http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: wait}))))
	default:
		opts = append(opts, netgearswitch.WithCLIPassword("password"), netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithTelnetPort(vsw.TelnetPort),
			netgearswitch.WithConsole(fmt.Sprintf("tcp://%s:%d", vsw.Host, vsw.ConsolePort), 0))
	}
	sw, err := netgearswitch.New(m, host, opts...)
	if err != nil {
		t.Fatal(err)
	}
	netgearswitch.WaitForCLI(sw, wait)
	t.Cleanup(func() { _ = sw.Close() })
	return sw
}

// flMode is what goes wrong.
type flMode struct {
	name string
	kind virtual.FaultKind
	// forGood makes the interface dead afterwards, so that nothing can be read back.
	forGood bool
	// read makes the interface lose this read, counted from 1, and every later one, if it is
	// not 0. It is one of those before the first change.
	read int
}

// unread is the mode in which the change is answered as always, and no later request that
// only reads is.
const unread = "unread"

var flModes = []flMode{{name: "dropped", kind: virtual.DropAfter}, {name: "lost", kind: virtual.LoseAnswer}, {name: "dead", kind: virtual.LoseAnswer, forGood: true},
	{name: unread, forGood: true}}

// flResult is what came of one write with one fault.
type flResult struct {
	err           error
	fault         string   // the request it happened to, or "" if there were not so many
	sent          []string // the requests for a change
	reads         []string // the others, before the first of them
	before, after map[string]string
}

// flRun makes the change on a new fake, whose nth request for a change goes wrong. The
// client waits so long for an answer.
func flRun(t *testing.T, m *model.SwitchModel, b model.Backend, change osChange, nth int, mode flMode, wait time.Duration) flResult {
	t.Helper()
	vsw := startfake.New(t, m.Key, virtual.WithConsole())
	st := vsw.State
	if change.prepare != nil {
		change.prepare(st)
	}
	if b == model.BackendHTTP && change.prepareHTTP != nil {
		change.prepareHTTP(st)
	}
	out := flResult{before: osSettings(st)}
	st.Fault = func(r virtual.Request) virtual.Fault {
		if r.Over != b {
			return virtual.Fault{}
		}
		if r.Write {
			out.sent = append(out.sent, r.Text)
		} else if len(out.sent) == 0 {
			out.reads = append(out.reads, r.Text)
		}
		switch {
		case mode.read > 0:
			if !r.Write && len(out.reads) >= mode.read {
				return virtual.Fault{Kind: virtual.DropBefore}
			}
		case out.fault != "":
			if mode.forGood && (mode.name != unread || !r.Write) {
				return virtual.Fault{Kind: virtual.DropBefore}
			}
		case r.Write && len(out.sent) == nth:
			out.fault = r.Text
			return virtual.Fault{Kind: mode.kind}
		}
		return virtual.Fault{}
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vsw.Stop() }()
	limit := 50 * wait
	if mode.forGood {
		limit = 10 * wait
	}
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	out.err = change.steps[0](ctx, flClient(t, vsw, m, b, wait), netgearswitch.Write{Force: true})
	st.LockState()
	defer st.UnlockState()
	st.Fault = nil
	out.after = osSettings(st)
	return out
}

func flChange(op, certPEM, keyPEM string) osChange {
	change := oneStateChanges[op]
	type (
		C = context.Context
		S = netgearswitch.Switch
		W = netgearswitch.Write
	)
	switch op {
	case "save_config":
		change.steps = []osWrite{func(c C, s *S, w W) error { _, err := s.SaveConfig(c, w); return err }}
	case "upload_certificate":
		change.steps = []osWrite{func(c C, s *S, w W) error { return s.UploadCertificate(c, certPEM, keyPEM, w.Force) }}
	case "upload_ssh_host_key_scp": // with SSH on, so that it has to be turned off and on
		key := change.prepare
		change.prepare = func(st *virtual.State) {
			key(st)
			st.Services["ssh"] = virtual.ServiceSim{Enabled: true, Present: "DSA"}
		}
	case "upload_certificate_scp":
		change.steps = []osWrite{func(c C, s *S, w W) error {
			return s.UploadCertificateSCP(c, netgearswitch.SCPCertificate{Source: "user@host", Password: "x", RemoteDir: "/x"}, w.Force)
		}}
	}
	return change
}

// flModels are the models whose writes are tried, together every write that a backend has.
// The web pages differ most between them.
var flModels = map[model.Backend][]string{
	model.BackendSNMP:    {"gsm7252ps", "gs728tpp", "m4300-24x"},
	model.BackendNSDP:    {"gs105pe", "gs110emx"},
	model.BackendHTTP:    {"gsm7252ps", "gs728tpp", "gs110emx", "gs305ep", "gs105pe", "m4300-16x"},
	model.BackendSSH:     {"m4300-24x", "m4300-16x", "gsm7252ps"},
	model.BackendTelnet:  {"m4300-16x", "gsm7252ps"},
	model.BackendConsole: {"gsm7252ps"},
}

// Every write was tried once in every mode on every model and backend, on 2027-01-01
// (upload_ssh_host_key_scp later that day). That takes too long for each run of the tests.
//
// flOnly are the writes that each run tries there: on the console, which differs from telnet
// only in how it is reached, and on a model that is there for what the others lack.
// flReadForAMinute are those that over SNMP look for a minute for what the switch has now,
// whatever ctx says.
var flOnly = map[string][]string{
	"console/gsm7252ps": {"set_port_enabled", "set_poe_config", "generate_ssh_host_key", "save_config", "upload_ssh_host_key_scp",
		"set_ipv6_enabled", "set_ipv6_address", "delete_ipv6_address", "set_ipv6_gateway", "delete_ipv6_gateway"},
	"ssh/gsm7252ps":    {"set_ipv6_enabled", "set_ipv6_address", "delete_ipv6_address", "set_ipv6_gateway", "delete_ipv6_gateway"},
	"telnet/gsm7252ps": {"set_ipv6_enabled", "set_ipv6_address", "delete_ipv6_address", "set_ipv6_gateway", "delete_ipv6_gateway"},
	"snmp/m4300-24x":   {"set_mgmt_ip", "set_vlan_membership"},
	"http/m4300-16x":   {"set_syslog_enabled", "add_syslog_collector", "remove_syslog_collector"},
	"ssh/m4300-16x":    {"set_poe", "set_poe_config", "cycle_poe", "clear_poe_fault"},
}
var flReadForAMinute = []string{"add_snmp_community", "change_snmp_community", "remove_snmp_community", "set_port_speed", "set_flow_control", "set_poe_config"}

// flHonest matches what the errors of the library say when a change may have been made, or
// what it found when it looked.
var flHonest = regexp.MustCompile(`(?i)not known|unknown|could not be (verified|confirmed|seen to be on again)|cannot be read back|may have (been|done)|accepted .* made in part|part or none of it|` +
	`this step is not complete\. The switch now has|(the PoE configuration of port .*|the community at position .*|new certificate, so it) is|is set now|can(not)? be used|not in the list any more|HTTPS was turned on at the second attempt`)

// flFalse matches what may not be said of a request that the switch has carried out.
var flFalse = regexp.MustCompile(`(?i)nothing (was|has been|is) (changed|sent|done)|was not (sent|changed|applied)|did not do it`)

// flOff matches what must be said if a service was left off that was on before.
var flOff = map[string]*regexp.Regexp{
	"ssh":   regexp.MustCompile(`SSH (was|is|may be) [^.]*(could not be seen to be on again|off)`),
	"https": regexp.MustCompile(`HTTPS service (is on is UNKNOWN|was left OFF)`),
}

// flAgain is how often a request may come again. An SNMP client repeats one by itself once,
// and each sets a value that does not depend on the one before. PoE, over SNMP and on the
// GS728TPP's page, and HTTPS are turned on again if they were turned off for the change, and
// PoE again and again if the switch is silent.
func flAgain(b model.Backend, op string, mode flMode) int {
	poe := op == "cycle_poe" || op == "clear_poe_fault"
	switch {
	case mode.forGood && poe && (b == model.BackendSNMP || b == model.BackendHTTP):
		return math.MaxInt
	case b == model.BackendSNMP, b == model.BackendHTTP && poe, op == "upload_certificate_scp":
		return 1
	}
	return 0
}

// The switch carries out a request, and its answer is lost: every write over every backend
// then says that this is not known, or finds by reading what the switch has now. It does
// not say that nothing was changed, and does not make the change twice. If the change is
// answered and only what is read afterwards is lost, it says that the switch accepted it, and
// if what is read before it is lost, it does not.
func TestWritesWhoseAnswerIsLost(t *testing.T) {
	certPEM, keyPEM := newKeyPair(t)
	tried := func(b model.Backend, key, op string) bool {
		only := flOnly[string(b)+"/"+key]
		return slices.Contains(flModels[b], key) && (only == nil || slices.Contains(only, op)) &&
			(b != model.BackendTelnet || op != "upload_certificate_scp") // it goes over SSH then too
	}
	for _, m := range model.Models() {
		if len(startfake.New(t, m.Key).State.Ports) == 0 {
			continue
		}
		for _, b := range capabilities.BackendsFor(m) {
			for _, op := range capabilities.WriteOperations {
				if capabilities.For(m, b, op).Supported() && (b != model.BackendTelnet || op.Name != "upload_certificate_scp") &&
					!slices.ContainsFunc(flModels[b], func(key string) bool {
						other, err := model.GetModel(key)
						return err == nil && tried(b, key, op.Name) && capabilities.For(other, b, op).Supported()
					}) {
					t.Errorf("%s over %s, which %s has, is not tried", op.Name, b, m.Key)
				}
			}
		}
	}
	for b, keys := range flModels {
		for _, key := range keys {
			m, err := model.GetModel(key)
			if err != nil {
				t.Fatal(err)
			}
			for _, op := range capabilities.WriteOperations {
				if !capabilities.For(m, b, op).Supported() || !tried(b, key, op.Name) {
					continue
				}
				change := flChange(op.Name, certPEM, keyPEM)
				if change.steps == nil {
					t.Errorf("%s: say in flChange how to make it", op.Name)
					continue
				}
				t.Run(fmt.Sprintf("%s/%s/%s", b, key, op.Name), func(t *testing.T) {
					t.Parallel()
					good := flRun(t, m, b, change, 0, flMode{}, 20*time.Second)
					if good.err != nil || len(good.sent) == 0 {
						t.Fatalf("without a fault: sent %q, %v", good.sent, good.err)
					}
					for _, mode := range flModes {
						if b == model.BackendConsole && mode.name != "lost" || // each login takes 3 seconds
							mode.forGood && slices.Contains(flReadForAMinute, op.Name) && b == model.BackendSNMP {
							continue
						}
						for nth := 1; nth <= len(good.sent); nth++ {
							r := flRun(t, m, b, change, nth, mode, 300*time.Millisecond)
							if r.fault == "" { // the machine may be slow
								r = flRun(t, m, b, change, nth, mode, 5*time.Second)
							}
							if mode.name == unread {
								flCheckUnread(t, b, op.Name, fmt.Sprintf("answered, change %d, %.80q", nth, r.fault), r, good, nth == len(good.sent))
								continue
							}
							flCheck(t, fmt.Sprintf("%s, change %d, %.80q", mode.name, nth, r.fault), r, good, flAgain(b, op.Name, mode))
						}
					}
					if b == model.BackendConsole || b == model.BackendTelnet && !strings.Contains(op.Name, "ssh_host_key") {
						return // the code is that of SSH
					}
					wait := 300 * time.Millisecond
					if b == model.BackendSNMP || b == model.BackendNSDP {
						wait = 50 * time.Millisecond // one that is too short loses an earlier read, no more
					}
					for _, read := range flFirstReads(good.reads) {
						r := flRun(t, m, b, change, 0, flMode{read: read, forGood: true}, wait)
						what := fmt.Sprintf("read %d lost, %.80q", read, good.reads[read-1])
						switch {
						case len(r.sent) > 0: // it can do without that one
						case r.err == nil:
							t.Errorf("%s: no error, though nothing was changed", what)
						case errors.Is(r.err, model.ErrNotReadBack) || strings.Contains(r.err.Error(), "the switch accepted"):
							t.Errorf("%s: nothing was sent, but the error says that the switch accepted it: %v", what, r.err)
						}
					}
				})
			}
		}
	}
}

// flSameRead matches what a later request of a table, or the next of many items, adds.
var flSameRead = regexp.MustCompile(`^[. ][0-9.]+$`)

// flFirstReads are the numbers, from 1, of the reads that begin another table or page.
func flFirstReads(reads []string) []int {
	var out []int
	last := ""
	for i, text := range reads {
		if more, same := strings.CutPrefix(text, last); last == "" || !same || more != "" && !flSameRead.MatchString(more) {
			last = text
			out = append(out, i+1)
		}
	}
	return out
}

// flCheckUnread is for a change that was answered, and could not be read back. last is
// whether it was the last one of the write.
func flCheckUnread(t *testing.T, b model.Backend, op, what string, r, good flResult, last bool) {
	t.Helper()
	complete := maps.Equal(r.after, good.after)
	switch {
	case r.fault == "":
		t.Errorf("%s: this change was not reached: %v", what, r.err)
		return
	case r.err == nil: // some are not read back, as their comments say
		if !complete {
			t.Errorf("%s: no error, but the change is not complete", what)
		}
		return
	}
	text := r.err.Error()
	if said := flFalse.FindString(text); said != "" || errors.Is(r.err, model.ErrNothingChanged) || errors.Is(r.err, fastpath.ErrNotSent) {
		t.Errorf("%s: the switch did it, but the error says %q: %v", what, said, r.err)
	}
	switch {
	case errors.Is(r.err, model.ErrNotReadBack):
		if maps.Equal(r.before, r.after) && !maps.Equal(good.before, good.after) {
			t.Errorf("%s: nothing was changed, but the error says that the switch accepted it: %v", what, r.err)
		}
		if strings.Contains(text, "may have done all, part or none") || strings.Contains(text, "may have been made") {
			t.Errorf("%s: the error doubts what the switch accepted: %v", what, r.err)
		}
		if !strings.Contains(text, model.ErrNotReadBack.Error()) {
			t.Errorf("%s: only errors.Is finds that the switch accepted it: %v", what, r.err)
		}
	case b == model.BackendHTTP && strings.Contains(text, "the change was sent, but it is not known whether it was applied"):
		// No answer that says so is known of these pages.
	case op == "upload_ssh_host_key_scp" || op == "upload_certificate_scp": // they name each step
		if !flHonest.MatchString(text) {
			t.Errorf("%s: the error does not say what is not known: %v", what, r.err)
		}
	case last || complete:
		t.Errorf("%s: the error does not say that the switch accepted it: %v", what, r.err)
	}
}

func flCheck(t *testing.T, what string, r, good flResult, again int) {
	t.Helper()
	if r.fault == "" {
		t.Errorf("%s: this change was not reached: %v", what, r.err)
		return
	}
	// Some changes have the same request twice, as Text has no values of SNMP.
	times := func(of flResult) int {
		return len(slices.DeleteFunc(slices.Clone(of.sent), func(text string) bool { return text != r.fault }))
	}
	if more := times(r) - max(times(good), 1); more > again {
		t.Errorf("%s: it was sent %d times more, want %d at most", what, more, again)
	}
	if r.err == nil {
		if !maps.Equal(r.after, good.after) {
			t.Errorf("%s: no error, but the change is not complete", what)
		}
		return
	}
	text := r.err.Error()
	if errors.Is(r.err, model.ErrNotReadBack) && !strings.Contains(text, "to read it, which changes nothing") {
		t.Errorf("%s: no answer came, but the error says that the switch accepted it: %v", what, r.err)
	}
	for _, service := range []string{"ssh", "https"} {
		on := "Services[" + service + "].Enabled"
		if r.before[on] != "" && r.after[on] == "" && good.after[on] != "" && !flOff[service].MatchString(text) {
			t.Errorf("%s: %s was left off, and the error does not say so: %v", what, service, r.err)
		}
	}
	if strings.Contains(text, "as it was before") && maps.Equal(r.before, r.after) {
		return // it was put back, so it may say that nothing was changed
	}
	if said := flFalse.FindString(text); said != "" || errors.Is(r.err, model.ErrNothingChanged) || errors.Is(r.err, fastpath.ErrNotSent) {
		t.Errorf("%s: the switch did it, but the error says %q: %v", what, said, r.err)
	}
	if !flHonest.MatchString(text) {
		t.Errorf("%s: the error does not say that the switch may have done it: %v", what, r.err)
	}
}

// A reboot over the web whose answer is lost is not known to have failed, and not asked for
// twice. What a switch says over the command line is in State.Reload, not in State.Fault.
func TestRebootWhoseAnswerIsLost(t *testing.T) {
	for _, kind := range []virtual.FaultKind{virtual.DropAfter, virtual.LoseAnswer} {
		vsw := startfake.New(t, "gs305ep")
		vsw.State.Fault = func(r virtual.Request) virtual.Fault {
			if r.Write {
				return virtual.Fault{Kind: kind}
			}
			return virtual.Fault{}
		}
		if err := vsw.Start(); err != nil {
			t.Fatal(err)
		}
		m, err := model.GetModel("gs305ep")
		if err != nil {
			t.Fatal(err)
		}
		client := webui.NewHTTPClient(net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.HTTPPort)), "password", webui.HTTPSpecs[m.Key],
			webui.WithTransport(&http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: time.Second}))
		w, err := webui.NewWriter(client, m)
		if err != nil {
			t.Fatal(err)
		}
		err = w.Reboot(t.Context(), true)
		if err == nil || !flHonest.MatchString(err.Error()) || flFalse.MatchString(err.Error()) {
			t.Errorf("Reboot = %v, want one that says that the outcome is not known", err)
		}
		vsw.State.LockState()
		if vsw.State.Reboots != 1 {
			t.Errorf("%d reboots, want 1", vsw.State.Reboots)
		}
		vsw.State.UnlockState()
		_ = vsw.Stop()
	}
}

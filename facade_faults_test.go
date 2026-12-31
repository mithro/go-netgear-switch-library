package netgearswitch_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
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
}

var flModes = []flMode{{"dropped", virtual.DropAfter, false}, {"lost", virtual.LoseAnswer, false}, {"dead", virtual.LoseAnswer, true}}

// flResult is what came of one write with one fault.
type flResult struct {
	err           error
	fault         string // the request it happened to, or "" if there were not so many
	repeats       int    // how often that request came again
	changes       int    // how many requests for a change there were
	before, after map[string]string
}

// flRun makes the change on a new fake, whose nth request for a change goes wrong.
func flRun(t *testing.T, m *model.SwitchModel, b model.Backend, change osChange, nth int, mode flMode) flResult {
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
			out.changes++
		}
		switch {
		case out.fault != "":
			if r.Text == out.fault {
				out.repeats++
			}
			if mode.forGood {
				return virtual.Fault{Kind: virtual.DropBefore}
			}
		case r.Write && out.changes == nth:
			out.fault = r.Text
			return virtual.Fault{Kind: mode.kind}
		}
		return virtual.Fault{}
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vsw.Stop() }()
	// A machine that is slower than this makes a run stop early, which is a lost answer too.
	wait, limit := 300*time.Millisecond, 15*time.Second
	if mode.forGood {
		limit = 3 * time.Second
	}
	if nth == 0 { // nothing is lost
		wait, limit = 20*time.Second, time.Minute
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

// flModels are the models whose writes are tried. The web pages differ most between them.
var flModels = map[model.Backend][]string{
	model.BackendSNMP:    {"gsm7252ps", "gs728tpp"},
	model.BackendNSDP:    {"gs105pe", "gs110emx"},
	model.BackendHTTP:    {"gsm7252ps", "gs728tpp", "gs110emx", "gs305ep", "gs105pe"},
	model.BackendSSH:     {"m4300-24x"},
	model.BackendTelnet:  {"m4300-24x"},
	model.BackendConsole: {"gsm7252ps"},
}

// Every write was tried once in every mode on every model and backend, on 2027-01-01
// (upload_ssh_host_key_scp later that day). That takes too long for each run of the tests.
//
// flOnConsole are the writes that each run tries there. The console differs from telnet only
// in how it is reached. flReadForAMinute are those that over SNMP look for a minute for what
// the switch has now, whatever ctx says.
var flOnConsole = []string{"set_port_enabled", "set_poe_config", "add_snmp_community", "generate_ssh_host_key", "save_config", "upload_certificate_scp", "upload_ssh_host_key_scp"}
var flReadForAMinute = []string{"add_snmp_community", "change_snmp_community", "remove_snmp_community", "set_port_speed", "set_flow_control", "set_poe_config"}

// flHonest matches what the errors of the library say when a change may have been made, or
// what it found when it looked.
var flHonest = regexp.MustCompile(`(?i)not known|unknown|could not be (verified|confirmed|seen to be on again)|cannot be read back|may have (been|done)|part or none of it|` +
	`this step is not complete\. The switch now has|(the PoE configuration of port .*|the community at position .*|new certificate, so it) is|is set now|can(not)? be used|not in the list any more|HTTPS was turned on at the second attempt`)

// flFalse matches what may not be said of a request that the switch has carried out.
var flFalse = regexp.MustCompile(`(?i)nothing (was|has been|is) (changed|sent|done)|was not (sent|changed|applied)|did not do it`)

// flOff matches what must be said if a service was left off that was on before.
var flOff = map[string]*regexp.Regexp{
	"ssh":   regexp.MustCompile(`SSH (was|is|may be) [^.]*(could not be seen to be on again|off)`),
	"https": regexp.MustCompile(`HTTPS service (is on is UNKNOWN|was left OFF)`),
}

// flAgain are the changes that may come twice: SNMP requests, since each sets a value that
// does not depend on the one before, and turning on again what was turned off for the change: PoE on the GS728TPP's page, or HTTPS.
func flAgain(b model.Backend, op string) bool {
	return b == model.BackendSNMP || b == model.BackendHTTP && (op == "cycle_poe" || op == "clear_poe_fault") || op == "upload_certificate_scp"
}

// The switch carries out a request, and its answer is lost: every write over every backend
// then says that this is not known, or finds by reading what the switch has now. It does
// not say that nothing was changed, and does not make the change twice.
func TestWritesWhoseAnswerIsLost(t *testing.T) {
	certPEM, keyPEM := newKeyPair(t)
	for b, keys := range flModels {
		for _, key := range keys {
			m, err := model.GetModel(key)
			if err != nil {
				t.Fatal(err)
			}
			for _, op := range capabilities.WriteOperations {
				if !capabilities.For(m, b, op).Supported() || b == model.BackendConsole && !slices.Contains(flOnConsole, op.Name) ||
					b == model.BackendTelnet && op.Name == "upload_certificate_scp" { // it goes over SSH then too
					continue
				}
				change := flChange(op.Name, certPEM, keyPEM)
				if change.steps == nil {
					t.Errorf("%s: say in flChange how to make it", op.Name)
					continue
				}
				t.Run(fmt.Sprintf("%s/%s/%s", b, key, op.Name), func(t *testing.T) {
					t.Parallel()
					good := flRun(t, m, b, change, 0, flMode{})
					if good.err != nil || good.changes == 0 {
						t.Fatalf("without a fault: %d changes, %v", good.changes, good.err)
					}
					for _, mode := range flModes {
						if b == model.BackendConsole && mode.name != "lost" || // each login takes 3 seconds
							mode.forGood && slices.Contains(flReadForAMinute, op.Name) && b == model.BackendSNMP && key == "gsm7252ps" {
							continue
						}
						for nth := 1; nth <= good.changes; nth++ {
							r := flRun(t, m, b, change, nth, mode)
							flCheck(t, fmt.Sprintf("%s, change %d, %.80q", mode.name, nth, r.fault), r, good, flAgain(b, op.Name))
						}
					}
				})
			}
		}
	}
}

func flCheck(t *testing.T, what string, r, good flResult, again bool) {
	t.Helper()
	if r.fault == "" {
		t.Logf("%s: this change was not reached: %v", what, r.err)
		return
	}
	if r.repeats > 0 && !again {
		t.Errorf("%s: it was sent %d times more", what, r.repeats)
	}
	if r.err == nil {
		if !maps.Equal(r.after, good.after) {
			t.Errorf("%s: no error, but the change is not complete", what)
		}
		return
	}
	text := r.err.Error()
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

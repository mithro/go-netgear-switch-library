//go:build crosslang

package crosslang

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// outcome is what one library made of one operation: the kind of error, or ""
// and the value it returned.
type outcome struct {
	class string
	text  string // the error's text, shown but never compared
	value string // canonical form
}

func (o outcome) String() string {
	if o.class == "" {
		return "ok"
	}
	return fmt.Sprintf("%s (%s)", o.class, o.text)
}

// arguments are an operation's, named as the Python library names them.
type arguments map[string]any

// library runs a facade operation against a fake.
type library struct {
	name string
	run  func(t *testing.T, w *worker, f *fake, op string, args arguments, protected []int) outcome
}

var (
	goLibrary     = library{"Go", runGo}
	pythonLibrary = library{"Python", runPython}
	libraries     = []library{goLibrary, pythonLibrary}
)

// Short enough to run hundreds of cycles, long enough for a loaded machine: a
// fake changes at once, so nothing should ever wait this long.
var cycleTimeouts = snmp.PoeCycleTimeouts{Off: time.Second, On: time.Second, Poll: 20 * time.Millisecond}

func runPython(t *testing.T, w *worker, f *fake, op string, args arguments, protected []int) outcome {
	t.Helper()
	req := map[string]any{
		"model": f.model.Key, "host": f.host, "backend": f.backend, "community": fakeCommunity,
		"password": f.password(), "op": op, "args": args, "protected": protected,
		"timeouts": map[string]float64{
			"off_timeout":   cycleTimeouts.Off.Seconds(),
			"on_timeout":    cycleTimeouts.On.Seconds(),
			"poll_interval": cycleTimeouts.Poll.Seconds(),
		},
	}
	if f.lang == "Python" {
		req["fake"] = f.id
	}
	var reply struct {
		Class string          `json:"class"`
		Text  string          `json:"text"`
		Value json.RawMessage `json:"value"`
	}
	w.must(t, "lib", req, &reply)
	if reply.Class != "" {
		return outcome{class: reply.Class, text: reply.Text}
	}
	value, err := canonicalJSON(reply.Value)
	if err != nil {
		t.Fatal(err)
	}
	return outcome{value: value}
}

func runGo(t *testing.T, w *worker, f *fake, op string, args arguments, protected []int) outcome {
	t.Helper()
	opts := []netgearswitch.SwitchOption{
		netgearswitch.WithBackend(f.backend),
		netgearswitch.WithProtectedPorts(protected...),
		netgearswitch.WithSNMPCommunity(fakeCommunity),
		netgearswitch.WithSNMPWriteCommunityResolver(func() (*string, error) { c := fakeCommunity; return &c, nil }),
		netgearswitch.WithHTTPPassword(f.password()),
		netgearswitch.WithNSDPPassword(f.password()),
		netgearswitch.WithCLIPassword(f.password()),
	}
	switch {
	case f.backend == model.BackendNSDP:
		// Port 0: the default client port can serve only one switch at a time.
		client, err := nsdp.NewUDPClient(f.host, nsdp.WithClientPort(0))
		if err != nil {
			t.Fatal(err)
		}
		opts = append(opts, netgearswitch.WithNSDPClient(client))
	case f.lang == "Python" && (f.backend == model.BackendSSH || f.backend == model.BackendTelnet):
		session := pythonSession{w, f.id}
		if _, err := session.call("open", nil); err != nil {
			t.Fatal(err)
		}
		opts = append(opts, netgearswitch.WithCLIClient(session))
	}
	sw, err := netgearswitch.New(f.model, f.host, opts...)
	if err != nil {
		return goError(err)
	}
	defer func() { _ = sw.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), suiteTimeout)
	defer cancel()
	value, err := callGo(ctx, sw, op, args)
	if err != nil {
		return goError(err)
	}
	return outcome{value: canonicalGo(value)}
}

// pythonSession is a CLI session on a Python fake, which has no socket to dial.
type pythonSession struct {
	w    *worker
	fake int
}

func (s pythonSession) call(method string, kwargs map[string]any, args ...any) (string, error) {
	var out string
	err := s.w.request("session", map[string]any{"fake": s.fake, "method": method, "args": args, "kwargs": kwargs}, &out)
	return out, err
}

func (s pythonSession) Run(_ context.Context, command string) (string, error) {
	return s.call("run", map[string]any{}, command)
}

func (s pythonSession) RunSCPCopy(_ context.Context, command, scpPassword string) (string, error) {
	return s.call("run_scp_copy", map[string]any{}, command, scpPassword)
}

func (s pythonSession) RunWriteMemory(_ context.Context, command string, prestuff bool) (string, error) {
	return s.call("run_write_memory", map[string]any{"prestuff": prestuff}, command)
}

func (s pythonSession) RunReload(_ context.Context, command string) error {
	_, err := s.call("run_reload", map[string]any{}, command)
	return err
}

func (pythonSession) Close() error { return nil }

// goError names a Go error as the Python library names the same one.
func goError(err error) outcome {
	// No fake is slow, so running out of time is a fault wherever it happens,
	// whatever kind of error it is wrapped in.
	class := "unclassified"
	var verify *netgearswitch.WriteVerificationError
	var network net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		class = "timeout"
	case errors.Is(err, context.Canceled):
		class = "cancelled"
	case errors.As(err, &network) && network.Timeout():
		class = "timeout"
	case errors.As(err, &verify):
		class = "WriteVerificationError"
	case errors.Is(err, model.ErrUnsupportedCapability):
		class = "UnsupportedCapabilityError"
	case errors.Is(err, model.ErrKnownUnimplemented):
		class = "NotImplementedError"
	case errors.Is(err, model.ErrProtectedPort):
		class = "ProtectedPortError"
	case errors.Is(err, model.ErrCredential):
		class = "CredentialError"
	case errors.Is(err, model.ErrConfig):
		class = "ConfigError"
	case errors.Is(err, model.ErrHTTPAuth):
		class = "HttpAuthError"
	case errors.Is(err, model.ErrHTTPUnexpectedPage):
		class = "HttpUnexpectedPageError"
	case errors.Is(err, model.ErrHTTP):
		class = "HttpError"
	case errors.Is(err, model.ErrNSDP):
		class = "NsdpError"
	case errors.Is(err, model.ErrSNMP):
		class = "SnmpError"
	case errors.Is(err, fastpath.ErrCliCommandRejected):
		class = "CliCommandError"
	case errors.Is(err, fastpath.ErrCliTransport):
		class = "CliTransportError"
	case slices.ContainsFunc(plainErrors, func(text string) bool { return strings.Contains(err.Error(), text) }):
		class = "ValueError"
	}
	return outcome{class: class, text: err.Error()}
}

// callGo calls the facade method for op. An operation missing here fails every
// test that reaches it.
func callGo(ctx context.Context, sw *netgearswitch.Switch, op string, args arguments) (any, error) {
	str := func(k string) string { s, _ := args[k].(string); return s }
	num := func(k string) int { n, _ := args[k].(int); return n }
	yes := func(k string) bool { b, _ := args[k].(bool); return b }
	w := netgearswitch.Write{Force: yes("force")}
	switch op {
	case "get_ports":
		return sw.GetPorts(ctx)
	case "get_stats":
		return sw.GetStats(ctx)
	case "get_vlans":
		return sw.GetVLANs(ctx)
	case "get_pvids":
		return sw.GetPVIDs(ctx)
	case "get_lldp":
		return sw.GetLLDP(ctx)
	case "get_macs":
		return sw.GetMACs(ctx)
	case "get_poe":
		return sw.GetPoE(ctx)
	case "get_poe_budget":
		return sw.GetPoEBudget(ctx)
	case "get_sensors":
		return sw.GetSensors(ctx)
	case "get_mgmt_ip":
		return sw.GetMgmtIP(ctx)
	case "get_hostname":
		return sw.GetHostname(ctx)
	case "get_users":
		return sw.GetUsers(ctx)
	case "get_services":
		return sw.GetServices(ctx)
	case "get_syslog":
		return sw.GetSyslog(ctx)
	case "get_event_log":
		return sw.GetEventLog(ctx)
	case "nsdp_device":
		return sw.NSDPDevice(ctx)
	case "set_port_enabled":
		return nil, sw.SetPortEnabled(ctx, num("port"), yes("enabled"), w)
	case "set_poe":
		return nil, sw.SetPoE(ctx, num("port"), yes("on"), w)
	case "cycle_poe":
		return nil, sw.CyclePoE(ctx, num("port"), w, netgearswitch.WithCycleTimeouts(cycleTimeouts))
	case "clear_poe_fault":
		return nil, sw.ClearPoEFault(ctx, num("port"), w, netgearswitch.WithCycleTimeouts(cycleTimeouts))
	case "set_port_description":
		return nil, sw.SetPortDescription(ctx, num("port"), str("description"), w)
	case "set_port_speed":
		speed := netgearswitch.AutoPortSpeed()
		if num("mbps") != 0 {
			speed = netgearswitch.ForcedPortSpeed(num("mbps"), yes("full_duplex"))
		}
		return nil, sw.SetPortSpeed(ctx, num("port"), speed, w)
	case "set_flow_control":
		return nil, sw.SetFlowControl(ctx, num("port"), yes("enabled"), w)
	case "set_pvid":
		return nil, sw.SetPVID(ctx, num("port"), num("vlan"), w)
	case "set_vlan_membership":
		return nil, sw.SetVlanMembership(ctx, num("vlan"), num("port"), netgearswitch.VlanMode(str("mode")), w)
	case "create_vlan":
		return nil, sw.CreateVlan(ctx, num("vlan"), str("name"), w)
	case "delete_vlan":
		return nil, sw.DeleteVlan(ctx, num("vlan"), w)
	case "set_mgmt_ip":
		return nil, sw.SetMgmtIP(ctx, str("address"), str("netmask"), str("gateway"), w)
	case "set_hostname":
		return nil, sw.SetHostname(ctx, str("name"), w)
	case "set_syslog_enabled":
		return nil, sw.SetSyslogEnabled(ctx, yes("enabled"), w)
	case "add_syslog_collector":
		return nil, sw.AddSyslogCollector(ctx, str("host"), num("port"), num("severity"), w)
	case "remove_syslog_collector":
		return nil, sw.RemoveSyslogCollector(ctx, str("host"), w)
	case "upload_certificate":
		return nil, sw.UploadCertificate(ctx, str("cert_pem"), str("key_pem"), w.Force)
	case "upload_certificate_scp":
		return nil, sw.UploadCertificateSCP(ctx, str("scp_source"), str("scp_password"), str("remote_dir"), yes("chain"))
	}
	return nil, fmt.Errorf("callGo has no case for operation %q", op)
}

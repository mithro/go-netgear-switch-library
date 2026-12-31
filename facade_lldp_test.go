package netgearswitch_test

import (
	"encoding/json"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// lldpJSON is a neighbour without the fields that are nil or false.
func lldpJSON(t *testing.T, n netgearswitch.LLDPNeighbor) string {
	t.Helper()
	text, err := json.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(text, &fields); err != nil {
		t.Fatal(err)
	}
	for name, value := range fields {
		if value == nil || value == false {
			delete(fields, name)
		} else {
			fields[strings.TrimPrefix(name, "remote_")] = value
			if strings.HasPrefix(name, "remote_") {
				delete(fields, name)
			}
		}
	}
	text, err = json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// TestLLDPOfEveryBackend reads one neighbour that announces everything. Its chassis ID
// is a MAC address of six letters, and its port ID is not one but as long.
func TestLLDPOfEveryBackend(t *testing.T) {
	const (
		snmp = `{"capabilities":["bridge","router"],"capabilities_enabled":["bridge"],"chassis_id":"61:62:63:64:65:66","chassis_id_kind":"mac-address",` +
			`"local_port":1,"mgmt_addresses":["192.0.2.7"],"port_desc":"up","port_id":"1/xg51","port_id_kind":"interface-name","sys_desc":"Linux","sys_name":"a-long-name-of-a-switch"}`
		goAhead = `{"capabilities":["bridge","router"],"capabilities_enabled":["bridge"],"chassis_id":"61:62:63:64:65:66","chassis_id_kind":"mac-address",` +
			`"local_port":1,"port_desc":"up","port_id":"1/xg51","port_id_kind":"interface-name","sys_desc":"Linux","sys_name":"a-long-name-of-a-switch"}`
		page = `{"chassis_id":"61:62:63:64:65:66","chassis_id_kind":"mac-address","local_port":1,"mgmt_addresses":["192.0.2.7"],"port_id":"1/xg51","sys_name":"a-long-name-of-a-switch"}`
		cli  = `{"chassis_id":"61:62:63:64:65:66","local_port":1,"port_id":"1/xg51","sys_name":"a-long-name-of ...","sys_name_cut":true}`
	)
	eachLLDPBackend(t, []virtual.LldpSim{{
		TimeMark: 1, LocalPort: 1, RemIdx: 1, Chassis: "abcdef", ChassisSubtype: 4, PortID: "1/xg51", PortDesc: "up", SysName: "a-long-name-of-a-switch",
		SysDesc: "Linux", Capabilities: "0010100000000000", CapabilitiesEnabled: "0010000000000000", MgmtAddress: "192.0.2.7",
	}}, func(t *testing.T, m *model.SwitchModel, b model.Backend, got []netgearswitch.LLDPNeighbor) {
		want := map[model.Backend]string{model.BackendSNMP: snmp, model.BackendHTTP: page}[b]
		switch {
		case b == model.BackendHTTP && m.Key == "gs728tpp":
			want = goAhead
		case want == "":
			want = cli
		}
		if len(got) != 1 {
			t.Fatalf("%d neighbours, want 1", len(got))
		}
		if text := lldpJSON(t, got[0]); text != want {
			t.Errorf("\n got %s\nwant %s", text, want)
		}
	})
}

func eachLLDPBackend(t *testing.T, neighbours []virtual.LldpSim, check func(*testing.T, *model.SwitchModel, model.Backend, []netgearswitch.LLDPNeighbor)) {
	t.Helper()
	for _, m := range model.Models() {
		vsw, err := virtual.NewVirtualSwitch(m.Key)
		if err != nil {
			t.Fatal(err)
		}
		if len(vsw.State.Ports) == 0 { // the M7300 and the XS748T were never captured
			vsw.State.Ports = map[int]*virtual.PortSim{osPort: {Name: "1/0/1", IfType: 6}}
		}
		vsw.State.Lldp = neighbours
		startfake.CheckLogins(t, vsw.State)
		if err := vsw.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = vsw.Stop() })
		for b, sw := range newOSClients(t, vsw, m) {
			if m.HasBackend(model.BackendNSDP) { // the Plus switches do not say
				continue
			}
			t.Run(m.Key+"/"+string(b), func(t *testing.T) {
				got, err := sw.GetLLDP(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				check(t, m, b, got)
			})
		}
	}
}

// TestHostileLLDPNeighbour has a neighbour with line breaks, quotes, markup, and codes
// for the terminal in its texts. The other neighbours must still be there. That a
// switch passes such a text on unchanged is assumed.
func TestHostileLLDPNeighbour(t *testing.T) {
	const name = "a\"<b>&\r\n\r\n--\x1b[2J\u202e"
	eachLLDPBackend(t, []virtual.LldpSim{
		{TimeMark: 1, LocalPort: 1, RemIdx: 1, Chassis: "\x02\x00\x00\x00\x00\x01", PortID: "1", SysName: "first"},
		{TimeMark: 1, LocalPort: 2, RemIdx: 2, Chassis: "\x02\x00\x00\x00\x00\x02", PortID: "2", SysName: name},
		{TimeMark: 1, LocalPort: 3, RemIdx: 3, Chassis: "\x02\x00\x00\x00\x00\x03", PortID: "3", SysName: "last"},
	}, func(t *testing.T, m *model.SwitchModel, b model.Backend, got []netgearswitch.LLDPNeighbor) {
		if len(got) != 3 || *got[0].RemoteSysName != "first" || *got[2].RemoteSysName != "last" || got[2].LocalPort != 3 || got[1].LocalPort != 2 {
			t.Fatalf("got %+v, want ports 1, 2 and 3", got)
		}
		want := name
		switch {
		case b == model.BackendHTTP && m.Key == "gs728tpp":
			want = strings.ReplaceAll(name, "\x1b", "\ufffd") // XML has no way to write it
		case b == model.BackendHTTP && m.Key != "gsm7252ps", b == model.BackendSNMP:
		default:
			return // the texts are not escaped, or cut
		}
		if *got[1].RemoteSysName != want {
			t.Errorf("port 2 has the name %q, want %q", *got[1].RemoteSysName, want)
		}
	})
}

// A neighbour can make up another one on the command line. Nothing tells the two apart,
// which the documentation of LLDPNeighbor says.
func TestForgedLLDPNeighbour(t *testing.T) {
	eachLLDPBackend(t, []virtual.LldpSim{{
		TimeMark: 1, LocalPort: 1, RemIdx: 1, Chassis: "\x02\x00\x00\x00\x00\x01", PortID: "\r\n1/0/3      9", PortIDSubtype: 7, SysName: "      forged",
	}}, func(t *testing.T, _ *model.SwitchModel, b model.Backend, got []netgearswitch.LLDPNeighbor) {
		want := 1
		if b == model.BackendSSH || b == model.BackendTelnet {
			want = 2 // change the documentation too
		}
		if len(got) != want || got[0].LocalPort != 1 || got[want-1].LocalPort != 2*want-1 {
			t.Errorf("got %+v, want %d neighbours", got, want)
		}
	})
}

package netgearswitch_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// A switch has one state behind all its protocols. These tests change every
// setting through every protocol that can write it, and also directly in State,
// and read it back through every protocol that can read it. Which protocols
// those are comes from the capability table, for every registered model. An
// operation that is new in that table fails the test until it has an entry in
// oneStateChanges or oneStateReadOnly.

// osPort is a physical port of every seeded model, osVlan a VLAN that no seed
// has. Port 1 is general-mode on the M4300-16X, which its web page needs.
const (
	osPort = 1
	osVlan = 3777
)

// osField is one value of a setting. Its text is the same for all protocols.
type osField struct {
	name string
	// state is the value in the fake itself.
	state func(st *virtual.State) string
	// reads holds, per read operation, how the library reads the value. nil
	// means that the answer has no such value.
	reads map[string]osRead
}

type osRead func(ctx context.Context, sw *netgearswitch.Switch) (*string, error)

// osChange is what one write operation does.
type osChange struct {
	// prepare sets the values that the change needs to be visible.
	prepare func(st *virtual.State)
	// prepareHTTP is what the web page needs in addition.
	prepareHTTP func(st *virtual.State)
	// steps are the writes, and direct the same changes made in State. After
	// each, every protocol must show what State has.
	steps  []func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error
	direct []func(st *virtual.State)
	fields []osField
	// unreadable says why no protocol can read the result back.
	unreadable string
}

type osWrite = func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error

func osText[T any](v *T) *string {
	if v == nil {
		return nil
	}
	return model.Ptr(fmt.Sprint(*v))
}

// osOf finds the row for which match holds, and gives its value. No such row is
// an error: the setting's port or VLAN is always there.
func osOf[T any](rows []T, err error, match func(T) bool, value func(T) *string) (*string, error) {
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if match(r) {
			return value(r), nil
		}
	}
	return nil, errors.New("the answer has no row for it")
}

func osPortField(name string, state func(*virtual.PortSim) string, value func(netgearswitch.PortStatus) *string) osField {
	return osField{name: name,
		state: func(st *virtual.State) string { return state(st.Ports[osPort]) },
		reads: map[string]osRead{"get_ports": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
			rows, err := sw.GetPorts(ctx)
			return osOf(rows, err, func(p netgearswitch.PortStatus) bool { return p.Port == osPort }, value)
		}}}
}

func osPoEField(name string, state func(*virtual.PoeSim) string, value func(netgearswitch.PoEStatus) *string) osField {
	return osField{name: name,
		state: func(st *virtual.State) string { return state(st.Poe[osPort]) },
		reads: map[string]osRead{"get_poe": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
			rows, err := sw.GetPoE(ctx)
			return osOf(rows, err, func(p netgearswitch.PoEStatus) bool { return p.Port == osPort }, value)
		}}}
}

// osNSDPDevice reads a value from the full NSDP record.
func osNSDPDevice(value func(netgearswitch.NsdpDevice) *string) osRead {
	return func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
		d, err := sw.NSDPDevice(ctx)
		return value(d), err
	}
}

var (
	osAdmin = osPortField("on or off",
		func(p *virtual.PortSim) string { return fmt.Sprint(p.Admin) },
		func(p netgearswitch.PortStatus) *string { return osText(&p.AdminEnabled) })
	osLink = osPortField("link",
		func(p *virtual.PortSim) string { return fmt.Sprint(p.Link) },
		func(p netgearswitch.PortStatus) *string { return osText(&p.LinkUp) })
	osDescription = osPortField("description",
		func(p *virtual.PortSim) string {
			if p.Description == nil {
				return ""
			}
			return *p.Description
		},
		func(p netgearswitch.PortStatus) *string { return p.Description })
	osFlowControl = osPortField("flow control",
		func(p *virtual.PortSim) string { return fmt.Sprint(p.FlowControl) },
		func(p netgearswitch.PortStatus) *string { return osText(p.FlowControl) })
	osSpeed = osPortField("speed setting",
		func(p *virtual.PortSim) string {
			if p.PhysicalMode == "100 Full" || p.AutonegAdmin == "2" && p.SpeedAdmin == "100" && p.DuplexAdminMode == "3" {
				return "100M full-duplex"
			}
			return "auto"
		},
		func(p netgearswitch.PortStatus) *string { return osText(p.SpeedConfig) })

	osPoE = osPoEField("PoE on or off",
		func(p *virtual.PoeSim) string { return fmt.Sprint(p.Admin) },
		func(p netgearswitch.PoEStatus) *string { return osText(&p.AdminEnabled) })
	osPoEFault = osPoEField("PoE fault",
		func(p *virtual.PoeSim) string { return fmt.Sprint(p.Detect > 3) },
		func(p netgearswitch.PoEStatus) *string {
			return osText(model.Ptr(p.Detect == netgearswitch.PoEDetectFault))
		})

	osPoEOtherFault = osPoEField("PoE otherFault",
		func(p *virtual.PoeSim) string { return fmt.Sprint(p.Detect == 6) },
		func(p netgearswitch.PoEStatus) *string {
			return osText(model.Ptr(p.Detect == netgearswitch.PoEDetectFault))
		})

	osPVID = osField{name: "PVID",
		state: func(st *virtual.State) string { return strconv.Itoa(st.Pvids[osPort]) },
		reads: map[string]osRead{
			"get_pvids": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				rows, err := sw.GetPVIDs(ctx)
				return osOf(rows, err, func(p netgearswitch.Pvid) bool { return p.Port == osPort },
					func(p netgearswitch.Pvid) *string { return osText(&p.Vlan) })
			},
			"nsdp_device": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				d, err := sw.NSDPDevice(ctx)
				return osOf(d.PortPvids, err, func(p netgearswitch.NsdpPortPvid) bool { return p.PortID == osPort },
					func(p netgearswitch.NsdpPortPvid) *string { return osText(&p.VlanID) })
			},
		}}

	osMembership = osField{name: "VLAN membership",
		state: func(st *virtual.State) string {
			v := st.Vlans[osVlan]
			return osMode(v.Member[osPort], v.Untagged[osPort])
		},
		reads: map[string]osRead{
			"get_vlans": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				rows, err := sw.GetVLANs(ctx)
				return osOf(rows, err, func(v netgearswitch.VLANInfo) bool { return v.VlanID == osVlan },
					func(v netgearswitch.VLANInfo) *string {
						return model.Ptr(osMode(slices.Contains(v.MemberPorts, osPort), slices.Contains(v.UntaggedPorts, osPort)))
					})
			},
			"nsdp_device": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				d, err := sw.NSDPDevice(ctx)
				return osOf(d.VlanMembers, err, func(v netgearswitch.NsdpVlanMembership) bool { return v.VlanID == osVlan },
					func(v netgearswitch.NsdpVlanMembership) *string {
						return model.Ptr(osMode(slices.Contains(v.MemberPorts, osPort), !slices.Contains(v.TaggedPorts, osPort)))
					})
			},
		}}

	osVlanList = osField{name: "VLAN numbers",
		state: func(st *virtual.State) string { return fmt.Sprint(slices.Sorted(maps.Keys(st.Vlans))) },
		reads: map[string]osRead{
			"get_vlans": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				rows, err := sw.GetVLANs(ctx)
				var ids []int
				for _, v := range rows {
					ids = append(ids, v.VlanID)
				}
				slices.Sort(ids)
				return osText(&ids), err
			},
			"nsdp_device": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				d, err := sw.NSDPDevice(ctx)
				var ids []int
				for _, v := range d.VlanMembers {
					ids = append(ids, v.VlanID)
				}
				slices.Sort(ids)
				return osText(&ids), err
			},
		}}

	osVlanName = osField{name: "VLAN name",
		state: func(st *virtual.State) string { return st.Vlans[osVlan].Name },
		reads: map[string]osRead{"get_vlans": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
			rows, err := sw.GetVLANs(ctx)
			return osOf(rows, err, func(v netgearswitch.VLANInfo) bool { return v.VlanID == osVlan },
				func(v netgearswitch.VLANInfo) *string { return v.Name })
		}}}

	osHostname = osField{name: "host name",
		state: func(st *virtual.State) string { return st.Hostname },
		reads: map[string]osRead{
			"get_hostname": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				name, err := sw.GetHostname(ctx)
				return &name, err
			},
			"nsdp_device": osNSDPDevice(func(d netgearswitch.NsdpDevice) *string { return d.Hostname }),
		}}

	osMgmtAddress = osMgmtField("management address",
		func(m virtual.MgmtSim) string { return m.Address },
		func(m netgearswitch.MgmtIPConfig) *string { return m.Address },
		func(d netgearswitch.NsdpDevice) *string { return d.IP })
	osMgmtNetmask = osMgmtField("management netmask",
		func(m virtual.MgmtSim) string { return m.Netmask },
		func(m netgearswitch.MgmtIPConfig) *string { return m.Netmask },
		func(d netgearswitch.NsdpDevice) *string { return d.Netmask })
	osMgmtGateway = osMgmtField("management gateway",
		func(m virtual.MgmtSim) string { return m.Gateway },
		func(m netgearswitch.MgmtIPConfig) *string { return m.Gateway },
		func(d netgearswitch.NsdpDevice) *string { return d.Gateway })
	osMgmtMode = osMgmtField("static or DHCP",
		func(m virtual.MgmtSim) string { return m.Mode },
		func(m netgearswitch.MgmtIPConfig) *string {
			if m.Mode == netgearswitch.IPModeUnknown {
				return nil
			}
			return osText(&m.Mode)
		},
		func(d netgearswitch.NsdpDevice) *string {
			if d.DhcpEnabled == nil {
				return nil
			}
			if *d.DhcpEnabled {
				return model.Ptr("dhcp")
			}
			return model.Ptr("static")
		})

	osSyslogOn = osSyslogField("remote logging on or off",
		func(s virtual.SyslogSim) string { return fmt.Sprint(s.AdminMode == 1) },
		func(s netgearswitch.SyslogConfig) *string { return osText(&s.Enabled) })
	osSyslogServers = osSyslogField("syslog collectors",
		func(s virtual.SyslogSim) string {
			var out []string
			for _, c := range s.Collectors {
				out = append(out, fmt.Sprintf("%s:%d/%d", c.Host, c.Port, c.Severity))
			}
			slices.Sort(out)
			return fmt.Sprint(out)
		},
		func(s netgearswitch.SyslogConfig) *string {
			var out []string
			for _, c := range s.Servers {
				out = append(out, fmt.Sprintf("%s:%d/%d", c.Host, c.Port, c.Severity))
			}
			slices.Sort(out)
			return osText(&out)
		})
)

func osSyslogField(name string, state func(virtual.SyslogSim) string, value func(netgearswitch.SyslogConfig) *string) osField {
	return osField{name: name,
		state: func(st *virtual.State) string { return state(st.Syslog) },
		reads: map[string]osRead{"get_syslog": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
			s, err := sw.GetSyslog(ctx)
			return value(s), err
		}}}
}

func osMgmtField(name string, state func(virtual.MgmtSim) string, value func(netgearswitch.MgmtIPConfig) *string, nsdpValue func(netgearswitch.NsdpDevice) *string) osField {
	return osField{name: name,
		state: func(st *virtual.State) string { return state(st.Mgmt) },
		reads: map[string]osRead{
			"get_mgmt_ip": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				ip, err := sw.GetMgmtIP(ctx)
				return value(ip), err
			},
			"nsdp_device": osNSDPDevice(nsdpValue),
		}}
}

func osMode(member, untagged bool) string {
	switch {
	case !member:
		return "excluded"
	case untagged:
		return "untagged"
	}
	return "tagged"
}

func osAddVlan(st *virtual.State) {
	st.Vlans[osVlan] = &virtual.VlanSim{Name: "before", Member: map[int]bool{}, Untagged: map[int]bool{}}
}

func osFaultyPoE(st *virtual.State) { *st.Poe[osPort] = virtual.PoeSim{Admin: true, Detect: 4} }

// osSetMembership is the same change that a write makes, in the fields that a
// model without switchport modes has.
func osSetMembership(member, untagged bool) func(*virtual.State) {
	return func(st *virtual.State) {
		st.Vlans[osVlan].Member[osPort] = member
		st.Vlans[osVlan].Untagged[osPort] = untagged
	}
}

func osCollector(st *virtual.State) {
	st.Syslog.Collectors = []virtual.SyslogCollectorSim{{Host: "192.0.2.7", Port: 514, Severity: 6, Status: 1, Index: 1}}
}

var osQuickCycle = netgearswitch.WithCycleTimeouts(snmp.PoeCycleTimeouts{Off: 10 * time.Second, On: 10 * time.Second, Poll: 5 * time.Millisecond})

// oneStateChanges has an entry for each write operation.
var oneStateChanges = map[string]osChange{
	"set_port_enabled": {
		prepare: func(st *virtual.State) {
			p := st.Ports[osPort]
			p.Admin, p.Link, p.Speed = true, true, 1000
		},
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.SetPortEnabled(ctx, osPort, false, w)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.Ports[osPort].Admin, st.Ports[osPort].Link = false, false }},
		fields: []osField{osAdmin, osLink},
	},
	"set_poe": {
		prepare: func(st *virtual.State) { *st.Poe[osPort] = virtual.PoeSim{Admin: true, Detect: 3, PowerMw: 5000} },
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.SetPoE(ctx, osPort, false, w)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.ApplyPoeAdmin(osPort, false) }},
		fields: []osField{osPoE},
	},
	"cycle_poe": {
		prepare: osFaultyPoE,
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.CyclePoE(ctx, osPort, w, osQuickCycle)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.Poe[osPort].Detect = 3 }},
		fields: []osField{osPoEFault},
	},
	"clear_poe_fault": {
		prepare: osFaultyPoE,
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.ClearPoEFault(ctx, osPort, w, osQuickCycle)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.Poe[osPort].Detect = 3 }},
		fields: []osField{osPoEFault},
	},
	"set_port_description": {
		prepare: func(st *virtual.State) { st.Ports[osPort].Description = model.Ptr("before") },
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.SetPortDescription(ctx, osPort, "after", w)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.Ports[osPort].Description = model.Ptr("after") }},
		fields: []osField{osDescription},
	},
	"set_port_speed": {
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.SetPortSpeed(ctx, osPort, netgearswitch.ForcedPortSpeed(100, true), w)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) {
			p := st.Ports[osPort]
			p.PhysicalMode = "100 Full"
			p.AutonegAdmin, p.SpeedAdmin, p.DuplexAdminMode = "2", "100", "3"
		}},
		fields: []osField{osSpeed},
	},
	"set_flow_control": {
		prepare: func(st *virtual.State) { st.Ports[osPort].FlowControl = false },
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.SetFlowControl(ctx, osPort, true, w)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.Ports[osPort].FlowControl = true }},
		fields: []osField{osFlowControl},
	},
	"set_pvid": {
		prepare: func(st *virtual.State) {
			osAddVlan(st)
			osSetMembership(true, true)(st) // the GS105PE refuses the PVID of a port that is no member
		},
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.SetPVID(ctx, osPort, osVlan, w)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.Pvids[osPort] = osVlan }},
		fields: []osField{osPVID},
	},
	"set_vlan_membership": {
		prepare: osAddVlan,
		prepareHTTP: func(st *virtual.State) {
			// The M4300's page refuses a port in access or trunk mode.
			if _, ok := st.SwitchportMode[osPort]; ok {
				st.SwitchportMode[osPort] = snmp.SwitchportModeGeneral
			}
		},
		steps:  []osWrite{osMember(netgearswitch.VlanTagged), osMember(netgearswitch.VlanUntagged), osMember(netgearswitch.VlanExcluded)},
		direct: []func(*virtual.State){osSetMembership(true, false), osSetMembership(true, true), osSetMembership(false, false)},
		fields: []osField{osMembership},
	},
	"create_vlan": {
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.CreateVlan(ctx, osVlan, "after", w)
		}},
		direct: []func(*virtual.State){osAddVlan},
		fields: []osField{osVlanList, osVlanName},
	},
	"delete_vlan": {
		prepare: func(st *virtual.State) {
			osAddVlan(st)
			st.Pvids[osPort] = osVlan
		},
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.DeleteVlan(ctx, osVlan, w)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) {
			delete(st.Vlans, osVlan)
			st.Pvids[osPort] = 1
		}},
		fields: []osField{osVlanList, osPVID},
	},
	"set_mgmt_ip": {
		prepare: func(st *virtual.State) { st.Mgmt.Mode = "dhcp" },
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.SetMgmtIP(ctx, "192.0.2.9", "255.255.255.128", "192.0.2.1", w)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) {
			st.Mgmt = virtual.MgmtSim{Address: "192.0.2.9", Netmask: "255.255.255.128", Gateway: "192.0.2.1", Mode: "static"}
		}},
		fields: []osField{osMgmtAddress, osMgmtNetmask, osMgmtGateway, osMgmtMode},
	},
	"set_hostname": {
		prepare: func(st *virtual.State) { st.Hostname = "before" },
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.SetHostname(ctx, "after", w)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.Hostname = "after" }},
		fields: []osField{osHostname},
	},
	"set_syslog_enabled": {
		prepare: func(st *virtual.State) { st.Syslog.AdminMode = 2 },
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.SetSyslogEnabled(ctx, true, w)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.Syslog.AdminMode = 1 }},
		fields: []osField{osSyslogOn},
	},
	"add_syslog_collector": {
		prepare: func(st *virtual.State) { st.Syslog.Collectors = nil },
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.AddSyslogCollector(ctx, "192.0.2.7", 514, 6, w)
		}},
		direct: []func(*virtual.State){osCollector},
		fields: []osField{osSyslogServers},
	},
	"remove_syslog_collector": {
		prepare: osCollector,
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.RemoveSyslogCollector(ctx, "192.0.2.7", w)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.Syslog.Collectors = nil }},
		fields: []osField{osSyslogServers},
	},
	"save_config":            {unreadable: "only SNMP can start a save and only SNMP can read its status; TestUnsavedCountsEveryProtocol in virtual checks what is saved"},
	"upload_certificate":     {unreadable: "no operation reads the certificate back"},
	"upload_certificate_scp": {unreadable: "no operation reads the certificate back"},
}

func osMember(mode netgearswitch.VlanMode) osWrite {
	return func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
		return sw.SetVlanMembership(ctx, osVlan, osPort, mode, w)
	}
}

// oneStateReadOnly has an entry for each read operation with values that no
// write operation changes: the change is made in State only.
var oneStateReadOnly = map[string]osChange{
	"get_users": {
		prepare: func(st *virtual.State) {
			st.Users = []virtual.UserSim{{Name: "admin", HTTPAccessMode: "Super User", CLIAccessMode: "Privilege-15"}}
		},
		direct: []func(*virtual.State){func(st *virtual.State) {
			st.Users = append(st.Users, virtual.UserSim{Name: "after", HTTPAccessMode: "Read Only", CLIAccessMode: "Privilege-1"})
		}},
		fields: []osField{{name: "user names",
			state: func(st *virtual.State) string {
				var names []string
				for _, u := range st.Users {
					names = append(names, u.Name)
				}
				return fmt.Sprint(names)
			},
			reads: map[string]osRead{"get_users": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				users, err := sw.GetUsers(ctx)
				var names []string
				for _, u := range users {
					names = append(names, u.Name)
				}
				return osText(&names), err
			}}}},
	},
	"get_services": {
		prepare: func(st *virtual.State) {
			for _, name := range []string{"http", "https", "ssh", "telnet"} { // no page is served unless all are there
				st.Services[name] = virtual.ServiceSim{Enabled: true}
			}
		},
		direct: []func(*virtual.State){func(st *virtual.State) { st.Services["telnet"] = virtual.ServiceSim{Enabled: false} }},
		fields: []osField{{name: "telnet on or off",
			state: func(st *virtual.State) string { return fmt.Sprint(st.Services["telnet"].Enabled) },
			reads: map[string]osRead{"get_services": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				rows, err := sw.GetServices(ctx)
				return osOf(rows, err, func(s netgearswitch.ServiceStatus) bool { return s.Name == "telnet" },
					func(s netgearswitch.ServiceStatus) *string { return osText(&s.Enabled) })
			}}}},
	},
	"get_stats": {
		prepare: func(st *virtual.State) {
			n := model.Ptr(uint64(1))
			p := st.Ports[osPort]
			p.RxOctets, p.TxOctets, p.RxUcast, p.TxUcast, p.RxErrors, p.TxErrors = n, n, n, n, n, n
		},
		direct: []func(*virtual.State){func(st *virtual.State) { st.Ports[osPort].RxErrors = model.Ptr(uint64(4321)) }},
		fields: []osField{{name: "receive errors",
			state: func(st *virtual.State) string {
				if n := st.Ports[osPort].RxErrors; n != nil {
					return fmt.Sprint(*n)
				}
				return "0"
			},
			reads: map[string]osRead{"get_stats": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				rows, err := sw.GetStats(ctx)
				return osOf(rows, err, func(s netgearswitch.PortStats) bool { return s.Port == osPort },
					func(s netgearswitch.PortStats) *string { return osText(s.RxErrors) })
			}}}},
	},
	"get_lldp": {
		direct: []func(*virtual.State){func(st *virtual.State) {
			st.Lldp = []virtual.LldpSim{{TimeMark: 1, LocalPort: osPort, RemIdx: 1, Chassis: "\x02\x00\x00\x00\x00\x09", PortID: "9", PortDesc: "nine", SysName: "after"}}
		}},
		fields: []osField{{name: "LLDP neighbours",
			state: func(st *virtual.State) string {
				var names []string
				for _, n := range st.Lldp {
					names = append(names, n.SysName)
				}
				slices.Sort(names)
				return fmt.Sprint(names)
			},
			reads: map[string]osRead{"get_lldp": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				rows, err := sw.GetLLDP(ctx)
				var names []string
				for _, n := range rows {
					if n.RemoteSysName != nil {
						names = append(names, *n.RemoteSysName)
					} else {
						names = append(names, "")
					}
				}
				slices.Sort(names)
				return osText(&names), err
			}}}},
	},
	"get_macs": {
		// Without the switch's own address, which the web readers leave out.
		prepare: func(st *virtual.State) {
			st.Macs = []virtual.MacSim{
				{Vlan: 1, MacBytes: [6]byte{2, 0, 0, 0, 0, 7}, BridgePort: osPort},
				{Vlan: 1, MacBytes: [6]byte{2, 0, 0, 0, 0, 8}, BridgePort: osPort},
			}
		},
		direct: []func(*virtual.State){func(st *virtual.State) {
			st.Macs = []virtual.MacSim{{Vlan: 1, MacBytes: [6]byte{2, 0, 0, 0, 0, 9}, BridgePort: osPort}}
		}},
		fields: []osField{{name: "number of MAC addresses",
			state: func(st *virtual.State) string { return strconv.Itoa(len(st.Macs)) },
			reads: map[string]osRead{"get_macs": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				rows, err := sw.GetMACs(ctx)
				return model.Ptr(strconv.Itoa(len(rows))), err
			}}}},
	},
	// The second of the two fault codes of RFC 3621, which one reader misses.
	"get_poe": {
		prepare: func(st *virtual.State) { *st.Poe[osPort] = virtual.PoeSim{Admin: true, Detect: 2} },
		direct:  []func(*virtual.State){func(st *virtual.State) { st.Poe[osPort].Detect = 6 }},
		fields:  []osField{osPoEOtherFault},
	},
	"get_sensors":   {unreadable: "not a setting, and the web page of the real GSM7252PS shows other sensors than its SNMP agent"},
	"get_event_log": {unreadable: "only SNMP reads the event log"},
}

// oneStateExceptions are the answers that do not follow the state, with the
// reason, by "backend operation/value" or "model backend operation/value". The
// test fails for one that does follow it.
var oneStateExceptions = map[string]string{
	"nsdp get_ports/on or off":            "NSDP has no port on/off value, so the reader says on for every port",
	"snmp get_poe/PoE otherFault":         "a fault in the library, as in Python: snmp.DetectMap has no 6, so SNMP says unknown where the other protocols say fault",
	"gs110emx http get_ports/description": "a fault in the library, as in Python: this reader returns the page's Port Description column as Name",
}

// osClients has a client for each of the model's backends.
type osClients map[model.Backend]*netgearswitch.Switch

func newOSClients(t *testing.T, vsw *virtual.VirtualSwitch, m *model.SwitchModel) osClients {
	t.Helper()
	out := osClients{}
	for _, b := range capabilities.BackendsFor(m) {
		host := vsw.Host
		opts := []netgearswitch.SwitchOption{netgearswitch.WithBackend(b)}
		switch b {
		case model.BackendSNMP:
			host = net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort))
			opts = append(opts, netgearswitch.WithSNMPCommunity("public"),
				netgearswitch.WithSNMPWriteCommunityResolver(func() (*string, error) { return model.Ptr("public"), nil }))
		case model.BackendNSDP:
			client, err := nsdp.NewUDPClient(vsw.Host, nsdp.WithServerPort(vsw.NsdpPort), nsdp.WithClientPort(0), nsdp.WithTimeout(facadeTestTimeout))
			if err != nil {
				t.Fatal(err)
			}
			opts = append(opts, netgearswitch.WithNSDPClient(client), netgearswitch.WithNSDPPassword("password"))
		case model.BackendHTTP:
			host = net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.HTTPPort))
			spec, err := webui.HTTPSpec(m)
			if err != nil {
				t.Fatal(err)
			}
			plain := *spec
			plain.Secure = false // the fake has no TLS
			opts = append(opts, netgearswitch.WithHTTPClient(webui.NewHTTPClient(host, "password", &plain)))
		case model.BackendSSH, model.BackendTelnet:
			opts = append(opts, netgearswitch.WithCLIUsername("admin"), netgearswitch.WithCLIPassword("password"),
				netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithTelnetPort(vsw.TelnetPort))
		default:
			t.Fatalf("no client for the %s backend: add it here", b)
		}
		sw, err := netgearswitch.New(m, host, opts...)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sw.Close() })
		out[b] = sw
	}
	return out
}

// osSkips collects what could not be checked, so that each reason is listed
// once with the combinations it covers.
type osSkips map[string][]string

func (s osSkips) add(reason, what string) {
	if !slices.Contains(s[reason], what) {
		s[reason] = append(s[reason], what)
	}
}

func (s osSkips) log(t *testing.T) {
	t.Helper()
	for _, reason := range slices.Sorted(maps.Keys(s)) {
		t.Logf("not checked: %s: %s", strings.Join(slices.Sorted(slices.Values(s[reason])), ", "), reason)
	}
}

// osRunner checks one change on one fake switch, over each protocol in turn.
type osRunner struct {
	m       *model.SwitchModel
	vsw     *virtual.VirtualSwitch
	clients osClients
	// seed is the state to start each run from.
	seed *virtual.State
	*osFindings
}

// osFindings is what the runs on one model found. They run in parallel, so hold
// mu to use the rest.
type osFindings struct {
	mu      sync.Mutex
	skips   osSkips
	checked map[string]bool
	// excepted has the entries of oneStateExceptions that were met, and whether
	// the answer ever differed from the state.
	excepted map[string]bool
}

func (f *osFindings) skip(reason, what string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.skips.add(reason, what)
}

// truth is each field's value in the state.
func (r *osRunner) truth(fields []osField) []string {
	r.vsw.State.LockState()
	defer r.vsw.State.UnlockState()
	var out []string
	for _, f := range fields {
		out = append(out, f.state(r.vsw.State))
	}
	return out
}

// check reads every field over every backend and compares it with the state.
func (r *osRunner) check(ctx context.Context, t *testing.T, writer, when string, fields []osField, want []string) {
	t.Helper()
	for i, f := range fields {
		for _, opName := range slices.Sorted(maps.Keys(f.reads)) {
			op, err := capabilities.OperationByName(opName)
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range capabilities.BackendsFor(r.m) {
				if len(f.reads) > 1 && op.Backends != nil && !slices.Contains(op.Backends, b) {
					continue // the other operation is the one for this backend
				}
				if c := capabilities.For(r.m, b, op); !c.Supported() {
					r.skip(c.Reason, fmt.Sprintf("%s over %s", f.name, b))
					continue
				}
				got, err := f.reads[opName](ctx, r.clients[b])
				where := fmt.Sprintf("%s, written over %s: %s reads %s over %s", when, writer, opName, f.name, b)
				if err != nil {
					t.Errorf("%s: %v", where, err)
					continue
				}
				key := fmt.Sprintf("%s %s/%s", b, opName, f.name)
				reason, excepted := oneStateExceptions[key]
				if !excepted {
					reason, excepted = oneStateExceptions[r.m.Key+" "+key]
				}
				r.mu.Lock()
				switch {
				case excepted:
					r.skips.add(reason, fmt.Sprintf("%s over %s", f.name, b))
					r.excepted[key] = r.excepted[key] || got == nil || *got != want[i]
				case got == nil:
					r.skips.add(fmt.Sprintf("the %s answer of this model does not have it", opName), fmt.Sprintf("%s over %s", f.name, b))
				case *got != want[i]:
					t.Errorf("%s as %q, the switch has %q", where, *got, want[i])
				default:
					r.checked[fmt.Sprintf("%s: %s -> %s", f.name, writer, b)] = true
				}
				r.mu.Unlock()
			}
		}
	}
}

// run makes the change through apply and checks each step.
func (r *osRunner) run(ctx context.Context, t *testing.T, writer string, change osChange, steps int, apply func(step int) error) {
	t.Helper()
	fields := change.fields
	// Read first, so that a copy made before the change is there to go stale.
	if slices.ContainsFunc(fields, func(f osField) bool { return f.name == osVlanName.name }) {
		fields = fields[:1] // the VLAN does not exist yet
	}
	before := r.truth(fields)
	r.check(ctx, t, writer, "before the change", fields, before)
	for step := range steps {
		if err := apply(step); err != nil {
			t.Errorf("step %d over %s: %v", step+1, writer, err)
			return
		}
		after := r.truth(change.fields)
		if slices.Equal(before, after[:len(before)]) {
			t.Errorf("step %d over %s succeeded but left the state at %q", step+1, writer, before)
			return
		}
		r.check(ctx, t, writer, fmt.Sprintf("after step %d", step+1), change.fields, after)
		before = after
	}
}

func newOSRunner(t *testing.T, m *model.SwitchModel, found *osFindings) *osRunner {
	t.Helper()
	vsw, err := virtual.NewVirtualSwitch(m.Key)
	if err != nil {
		t.Fatal(err)
	}
	// Reading a VLAN over HTTP is slow, and the seeds have many that no port
	// uses as its PVID.
	used := map[int]bool{1: true}
	for _, vid := range vsw.State.Pvids {
		used[vid] = true
	}
	maps.DeleteFunc(vsw.State.Vlans, func(vid int, _ *virtual.VlanSim) bool { return !used[vid] })
	seed := vsw.State.Snapshot()
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	return &osRunner{m: m, vsw: vsw, clients: newOSClients(t, vsw, m), seed: seed, osFindings: found}
}

// reset puts the switch back to its seed, so that the next run does not depend
// on the one before, and prepares it. Starting another switch would be slower:
// each makes an SSH host key.
func (r *osRunner) reset(prepare ...func(*virtual.State)) {
	st := r.vsw.State
	st.LockState()
	defer st.UnlockState()
	st.Restore(r.seed)
	r.seed = st.Snapshot() // Restore uses a snapshot up
	for _, p := range prepare {
		if p != nil {
			p(st)
		}
	}
}

func TestOneStateBehindAllProtocols(t *testing.T) {
	for _, op := range capabilities.WriteOperations {
		if _, ok := oneStateChanges[op.Name]; !ok {
			t.Errorf("write operation %s has no entry in oneStateChanges", op.Name)
		}
	}
	covered := map[string]bool{}
	for _, c := range oneStateChanges {
		for _, f := range c.fields {
			for name := range f.reads {
				covered[name] = true
			}
		}
	}
	for _, op := range capabilities.ReadOperations {
		if _, ok := oneStateReadOnly[op.Name]; !ok && !covered[op.Name] {
			t.Errorf("read operation %s has no entry in oneStateReadOnly, and no write is read back through it", op.Name)
		}
	}

	for _, m := range model.Models() {
		t.Run(m.Key, func(t *testing.T) {
			t.Parallel()
			osTestModel(t, m)
		})
	}
}

func osTestModel(t *testing.T, m *model.SwitchModel) {
	probe, err := virtual.NewVirtualSwitch(m.Key)
	if err != nil {
		t.Fatal(err)
	}
	if len(probe.State.Ports) == 0 {
		t.Skipf("not checked: the fake has no ports, VLANs or other settings for this model")
	}
	found := &osFindings{skips: osSkips{}, checked: map[string]bool{}, excepted: map[string]bool{}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	// The parallel subtests run after this function returns, and a cleanup after
	// they are done.
	t.Cleanup(func() {
		cancel()
		if len(found.checked) == 0 {
			t.Error("nothing was checked")
		}
		for key, differed := range found.excepted {
			if !differed {
				t.Errorf("%s follows the state after all: remove it from oneStateExceptions", key)
			}
		}
		t.Logf("checked %d combinations: %s", len(found.checked), strings.Join(slices.Sorted(maps.Keys(found.checked)), "; "))
		found.skips.log(t)
	})

	readable := func(c osChange) bool {
		return slices.ContainsFunc(c.fields, func(f osField) bool {
			for name := range f.reads {
				for _, b := range capabilities.BackendsFor(m) {
					if op, err := capabilities.OperationByName(name); err == nil && capabilities.For(m, b, op).Supported() {
						return true
					}
				}
			}
			return false
		})
	}
	direct := func(t *testing.T, r *osRunner, change osChange) {
		r.reset(change.prepare)
		r.run(ctx, t, "State", change, len(change.direct), func(step int) error {
			r.vsw.State.LockState()
			defer r.vsw.State.UnlockState()
			change.direct[step](r.vsw.State)
			return nil
		})
	}

	for _, op := range capabilities.WriteOperations {
		change := oneStateChanges[op.Name]
		if change.unreadable != "" {
			found.skip(change.unreadable, op.Name)
			continue
		}
		if !readable(change) {
			found.skip("no protocol of this model reads it", op.Name)
			continue
		}
		t.Run(op.Name, func(t *testing.T) {
			t.Parallel()
			r := newOSRunner(t, m, found)
			t.Run("State", func(t *testing.T) { direct(t, r, change) })
			for _, b := range capabilities.BackendsFor(m) {
				if c := capabilities.For(m, b, op); !c.Supported() {
					found.skip(c.Reason, fmt.Sprintf("%s over %s", op.Name, b))
					continue
				}
				t.Run(string(b), func(t *testing.T) {
					prepare := []func(*virtual.State){change.prepare}
					if b == model.BackendHTTP {
						prepare = append(prepare, change.prepareHTTP)
					}
					r.reset(prepare...)
					r.run(ctx, t, string(b), change, len(change.steps), func(step int) error {
						return change.steps[step](ctx, r.clients[b], netgearswitch.Write{Force: true})
					})
				})
			}
		})
	}
	for _, name := range slices.Sorted(maps.Keys(oneStateReadOnly)) {
		change := oneStateReadOnly[name]
		switch {
		case change.unreadable != "":
			found.skip(change.unreadable, name)
		case !readable(change):
			found.skip("no protocol of this model reads it", name)
		default:
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				r := newOSRunner(t, m, found)
				t.Run("State", func(t *testing.T) { direct(t, r, change) })
			})
		}
	}
}

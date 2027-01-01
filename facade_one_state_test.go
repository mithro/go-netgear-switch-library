package netgearswitch_test

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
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
	// each write the whole state must be as after the matching direct change,
	// and every protocol must show the fields.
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

func osIPv6Field(name string, state func(virtual.MgmtIPv6Sim) string, value func(netgearswitch.IPv6Config) *string) osField {
	return osField{name: name,
		state: func(st *virtual.State) string { return state(st.MgmtIPv6) },
		reads: map[string]osRead{"get_ipv6_config": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
			c, err := sw.GetIPv6Config(ctx)
			return value(c), err
		}}}
}

func osCounterField(name string, state func(*virtual.PortSim) uint64, value func(netgearswitch.PortStats) *uint64) osField {
	return osField{name: name,
		state: func(st *virtual.State) string { return fmt.Sprint(state(st.Ports[osPort])) },
		reads: map[string]osRead{"get_stats": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
			rows, err := sw.GetStats(ctx)
			return osOf(rows, err, func(s netgearswitch.PortStats) bool { return s.Port == osPort },
				func(s netgearswitch.PortStats) *string { return osText(value(s)) })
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

// osPoEConfigField is a value that PoeConfig holds. Its text is a number or the
// library's word.
func osPoEConfigField(name string, state func(st *virtual.State, c virtual.PoeConfigSim) string, value func(netgearswitch.PoEStatus) *string) osField {
	f := osPoEField(name, nil, value)
	f.state = func(st *virtual.State) string { return state(st, st.PoeConfig[osPort]) }
	return f
}

func osPoEBudgetField(name string, state func(*virtual.PoeBudgetSim) string, value func(netgearswitch.PoEBudget) *string) osField {
	return osField{name: name,
		state: func(st *virtual.State) string {
			if st.PoeBudget == nil {
				return "none"
			}
			return state(st.PoeBudget)
		},
		reads: map[string]osRead{"get_poe_budget": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
			rows, err := sw.GetPoEBudget(ctx)
			return osOf(rows, err, func(b netgearswitch.PoEBudget) bool { return b.Group == 1 }, value)
		}}}
}

// osPoELimitTypes are the words that the pages carry for a kind of limit, with
// the library's.
var osPoELimitTypes = map[string]string{"User": "user", "Dot3AF": "class", "Class": "class"}

// osPoEDetectionTypes are the words of the gs305ep's page that differ from the
// library's.
var osPoEDetectionTypes = map[string]string{"IEEE 802": "802.3af 4point only", "Legacy": "legacy only"}

// osNSDPDevice reads a value from the full NSDP record.
func osNSDPDevice(value func(netgearswitch.NsdpDevice) *string) osRead {
	return func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
		d, err := sw.NSDPDevice(ctx)
		return value(d), err
	}
}

var (
	osIPv6On = osIPv6Field("IPv6 on", func(m virtual.MgmtIPv6Sim) string { return fmt.Sprint(m.Enabled) },
		func(c netgearswitch.IPv6Config) *string { return osText(c.Enabled) })
	osIPv6Addresses = osIPv6Field("IPv6 addresses", func(m virtual.MgmtIPv6Sim) string {
		var out []string
		for _, a := range m.Addresses {
			out = append(out, fmt.Sprintf("%s/%d", netip.MustParseAddr(a.Address), a.PrefixLen))
		}
		return fmt.Sprint(out)
	}, func(c netgearswitch.IPv6Config) *string {
		var out []string
		for _, a := range c.Addresses {
			out = append(out, fmt.Sprintf("%s/%d", a.Address, a.PrefixLen))
		}
		return model.Ptr(fmt.Sprint(out))
	})
	osIPv6Gateway = osIPv6Field("IPv6 gateway", func(m virtual.MgmtIPv6Sim) string { return m.Gateway },
		func(c netgearswitch.IPv6Config) *string { return model.Ptr(strings.Join(c.Gateways, " ")) })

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

	// What the port draws and how it is configured. No write changes the
	// configuration.
	osPoEPower = osPoEField("PoE power",
		func(p *virtual.PoeSim) string {
			if !p.Admin || p.Detect != 3 {
				return "0"
			}
			return strconv.Itoa(p.PowerMw)
		},
		func(p netgearswitch.PoEStatus) *string { return osText(p.PowerMw) })
	osPoEConfig = []osField{
		osPoEConfigField("PoE priority",
			func(_ *virtual.State, c virtual.PoeConfigSim) string { return strings.ToLower(c.Priority) },
			func(p netgearswitch.PoEStatus) *string { return osText(p.Priority) }),
		osPoEConfigField("PoE mode",
			func(_ *virtual.State, c virtual.PoeConfigSim) string { return strings.ToLower(c.PowerMode) },
			func(p netgearswitch.PoEStatus) *string { return osText(p.PowerMode) }),
		osPoEConfigField("PoE limit type",
			func(_ *virtual.State, c virtual.PoeConfigSim) string { return osPoELimitTypes[c.LimitType] },
			func(p netgearswitch.PoEStatus) *string { return osText(p.LimitType) }),
		osPoEConfigField("PoE limit",
			func(_ *virtual.State, c virtual.PoeConfigSim) string { return strconv.Itoa(c.LimitMw) },
			func(p netgearswitch.PoEStatus) *string { return osText(p.PowerLimitMw) }),
		osPoEConfigField("PoE maximum power",
			func(_ *virtual.State, c virtual.PoeConfigSim) string { return strconv.Itoa(c.MaxPowerMw) },
			func(p netgearswitch.PoEStatus) *string { return osText(p.MaxPowerMw) }),
		osPoEConfigField("PoE detection type",
			func(_ *virtual.State, c virtual.PoeConfigSim) string {
				if word, ok := osPoEDetectionTypes[c.DetectionType]; ok {
					return word
				}
				return strings.ToLower(c.DetectionType)
			},
			func(p netgearswitch.PoEStatus) *string { return osText(p.DetectionType) }),
		// The FASTPATH switches know the class only of a device that they power.
		osPoEConfigField("PoE class",
			func(st *virtual.State, c virtual.PoeConfigSim) string {
				if st.ModelKey != "gs728tpp" && st.Poe[osPort].Detect != 3 {
					return "unknown"
				}
				return strconv.Itoa(c.Class)
			},
			func(p netgearswitch.PoEStatus) *string { return osText(p.PdClass) }),
	}
	osPoEBudget = []osField{
		osPoEBudgetField("PoE power in use",
			func(b *virtual.PoeBudgetSim) string { return strconv.Itoa(b.ConsumedMw) },
			func(b netgearswitch.PoEBudget) *string { return osText(b.ConsumedMw) }),
		osPoEBudgetField("PoE power available",
			func(b *virtual.PoeBudgetSim) string { return strconv.Itoa(b.NominalMw) },
			func(b netgearswitch.PoEBudget) *string { return osText(b.NominalMw) }),
		osPoEBudgetField("PoE supply status",
			func(b *virtual.PoeBudgetSim) string { return []string{"", "on", "off", "faulty"}[b.OperStatus] },
			func(b netgearswitch.PoEBudget) *string { return osText(b.OperStatus) }),
		osPoEBudgetField("PoE alarm threshold",
			func(b *virtual.PoeBudgetSim) string { return strconv.Itoa(b.ThresholdPercent) },
			func(b netgearswitch.PoEBudget) *string { return osText(b.ThresholdPercent) }),
	}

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

// osCreateVlan is what creating the VLAN does: on the M4300s, the trunks that
// allow it join.
func osCreateVlan(st *virtual.State, name string) {
	v := &virtual.VlanSim{Name: name, Member: map[int]bool{}, Untagged: map[int]bool{}}
	for port, mode := range st.SwitchportMode {
		if mode == snmp.SwitchportModeTrunk && slices.Contains(snmp.DecodeVlanBitmap(st.SwitchportAllowedVlans[port]), osVlan) {
			v.Member[port] = true
		}
	}
	st.Vlans[osVlan] = v
}

// osAddVlan prepares the VLAN without osPort.
func osAddVlan(st *virtual.State) {
	osCreateVlan(st, "before")
	if st.Vlans[osVlan].Member[osPort] {
		delete(st.Vlans[osVlan].Member, osPort)
		st.SwitchportAllowedVlans[osPort][(osVlan-1)/8] &^= 0x80 >> ((osVlan - 1) % 8)
	}
}

func osPoweringPoE(st *virtual.State) {
	*st.Poe[osPort] = virtual.PoeSim{Admin: true, Detect: 3, PowerMw: 5000}
	osSetPoEConfig(st, virtual.PoeConfigSim{Priority: "Low", PowerMode: "802.3at", LimitType: "User", LimitMw: 15400,
		MaxPowerMw: 30000, DetectionType: "802.3af 4point Only", Class: 3})
	p := st.Ports[osPort]
	p.Admin, p.Link, p.Speed = true, true, 1000
}

// osSetPoEConfig configures the port, on a model whose configuration is known.
func osSetPoEConfig(st *virtual.State, c virtual.PoeConfigSim) {
	if st.ModelKey == "gs305ep" { // whose page has other words for these
		c.LimitType = map[string]string{"User": "User", "Dot3AF": "Class"}[c.LimitType]
		c.DetectionType = map[string]string{"802.3af 4point Only": "IEEE 802", "Legacy Only": "Legacy"}[c.DetectionType]
	}
	if _, ok := st.PoeConfig[osPort]; ok {
		st.PoeConfig[osPort] = c
	}
}

func osFaultyPoE(st *virtual.State) {
	*st.Poe[osPort] = virtual.PoeSim{Admin: true, Detect: 4}
	st.Ports[osPort].Link = false // the device has no power
}

// osSetMembership is the same change that a write makes. On the M4300s it is
// the one that the CLI and the web page make, in general mode.
func osSetMembership(member, untagged bool) func(*virtual.State) {
	return func(st *virtual.State) {
		st.Vlans[osVlan].Member[osPort] = member
		st.Vlans[osVlan].Untagged[osPort] = untagged
		if _, ok := st.SwitchportMode[osPort]; ok {
			st.SwitchportGeneralTagged[osPort][osVlan] = member && !untagged
			st.SwitchportGeneralUntagged[osPort][osVlan] = untagged
			osGeneralMode(st)
		}
	}
}

// osGeneralMode puts osPort of an M4300 into general mode, where its two lists
// say which VLANs it is in.
func osGeneralMode(st *virtual.State) {
	st.SwitchportMode[osPort] = snmp.SwitchportModeGeneral
	for vid, v := range st.Vlans {
		v.Untagged[osPort] = st.SwitchportGeneralUntagged[osPort][vid]
		v.Member[osPort] = v.Untagged[osPort] || st.SwitchportGeneralTagged[osPort][vid]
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
		prepare: osPoweringPoE,
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.SetPoE(ctx, osPort, false, w)
		}},
		// The link too: a PoE device loses its power, and with it the link.
		direct: []func(*virtual.State){func(st *virtual.State) {
			st.Poe[osPort].Admin, st.Poe[osPort].Detect = false, 1
			st.Ports[osPort].Link = false
		}},
		// The configuration and the budget must stay as they are.
		fields: slices.Concat([]osField{osPoE, osLink, osPoEPower}, osPoEConfig, osPoEBudget),
	},
	// The priority, which every backend that has this operation can change. The
	// other settings are in TestFacadeSetPoEConfigAlikeOverTheWebAndTheCommandLine.
	"set_poe_config": {
		prepare: osPoweringPoE,
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.SetPoEConfig(ctx, osPort, netgearswitch.PoEConfig{Priority: model.Ptr(netgearswitch.PoEPriorityHigh)}, w)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) {
			c := st.PoeConfig[osPort]
			c.Priority = "High"
			st.PoeConfig[osPort] = c
		}},
		fields: slices.Concat([]osField{osPoE, osLink, osPoEPower}, osPoEConfig, osPoEBudget),
	},
	"cycle_poe": {
		prepare: osFaultyPoE,
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.CyclePoE(ctx, osPort, w, osQuickCycle)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.Poe[osPort].Detect = 2 }},
		fields: []osField{osPoEFault},
	},
	"clear_poe_fault": {
		prepare: osFaultyPoE,
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.ClearPoEFault(ctx, osPort, w, osQuickCycle)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.Poe[osPort].Detect = 2 }},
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
	// Auto, since not every web UI can set a fixed speed.
	"set_port_speed": {
		prepare: func(st *virtual.State) {
			p := st.Ports[osPort]
			p.Admin = true // some web UIs have no speed for a port that is off
			if st.ModelKey == "gs728tpp" {
				p.AutonegAdmin, p.SpeedAdmin, p.DuplexAdminMode = "2", "100", "3"
			} else {
				p.PhysicalMode, p.KeptType = "100 Full", 16 // SNMP keeps it, and the others do not know it
			}
		},
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return sw.SetPortSpeed(ctx, osPort, netgearswitch.AutoPortSpeed(), w)
		}},
		direct: []func(*virtual.State){func(st *virtual.State) {
			if p := st.Ports[osPort]; st.ModelKey == "gs728tpp" {
				p.AutonegAdmin = "1"
			} else {
				p.PhysicalMode = "Auto"
			}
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
			if _, ok := st.SwitchportMode[osPort]; !ok {
				osSetMembership(true, true)(st) // the GS105PE refuses the PVID of a port that is no member
			}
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
				osGeneralMode(st)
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
		direct: []func(*virtual.State){func(st *virtual.State) {
			osCreateVlan(st, "after")
		}},
		fields: []osField{osVlanList, osVlanName},
	},
	"delete_vlan": {
		prepare: func(st *virtual.State) {
			osAddVlan(st)
			st.Pvids[osPort] = osVlan
			if st.ModelKey == "gs305ep" { // whose web page may not show a PVID that the port is not in
				st.Vlans[osVlan].Member[osPort] = true
			}
		},
		prepareHTTP: func(st *virtual.State) {
			if st.ModelKey == "gs305ep" { // where the VLAN of a PVID stays
				st.Pvids[osPort] = 1
			}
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
	"set_service": {
		prepare: osServicesOn,
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.SetService(ctx, netgearswitch.ServiceHTTP, false, w)
			return err
		}},
		direct: []func(*virtual.State){func(st *virtual.State) {
			http := st.Services["http"]
			http.Enabled = false
			st.Services["http"] = http
		}},
		fields: []osField{osServiceField("http")},
	},
	"add_snmp_community": {
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.AddSNMPCommunity(ctx, netgearswitch.NewSNMPCommunityName("test-ro"),
				netgearswitch.SNMPCommunitySettings{Access: netgearswitch.SNMPReadOnly, AllowFrom: "192.0.2.0/24"}, w)
			return err
		}},
		direct: []func(*virtual.State){osCommunity},
		fields: []osField{osCommunities},
	},
	"change_snmp_community": {
		prepare: osCommunity,
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.ChangeSNMPCommunity(ctx, netgearswitch.SNMPCommunityRef{Position: model.Ptr(2)},
				netgearswitch.SNMPCommunitySettings{Access: netgearswitch.SNMPReadWrite, AllowFrom: "192.0.2.7"}, w)
			return err
		}},
		direct: []func(*virtual.State){func(st *virtual.State) {
			c := &st.SNMPCommunities[1]
			c.Access, c.Address, c.Mask = 2, "192.0.2.7", "255.255.255.255"
		}},
		fields: []osField{osCommunities},
	},
	"remove_snmp_community": {
		prepare: osCommunity,
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.RemoveSNMPCommunity(ctx, netgearswitch.SNMPCommunityRef{Position: model.Ptr(2)}, w)
			return err
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.SNMPCommunities = st.SNMPCommunities[:1] }},
		fields: []osField{osCommunities},
	},
	"set_ipv6_enabled": {
		prepare: osIPv6,
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.SetIPv6Enabled(ctx, false, w)
			return err
		}, func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.SetIPv6Enabled(ctx, true, w)
			return err
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.MgmtIPv6.Enabled = false }, func(st *virtual.State) { st.MgmtIPv6.Enabled = true }},
		fields: []osField{osIPv6On},
	},
	"set_ipv6_address": {
		prepare: osIPv6,
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.SetIPv6Address(ctx, "2001:DB8:0::7", 48, w)
			return err
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.MgmtIPv6.Addresses = append(st.MgmtIPv6.Addresses, osIPv6Address) }},
		fields: []osField{osIPv6Addresses},
	},
	"delete_ipv6_address": {
		prepare: func(st *virtual.State) {
			osIPv6(st)
			st.MgmtIPv6.Addresses = append(st.MgmtIPv6.Addresses, osIPv6Address, virtual.IPv6AddressSim{Address: "2001:db8::8", PrefixLen: 48, Configured: true})
		},
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.DeleteIPv6Address(ctx, "2001:db8::7", 48, w)
			return err
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.MgmtIPv6.Addresses = slices.Delete(st.MgmtIPv6.Addresses, 1, 2) }},
		fields: []osField{osIPv6Addresses},
	},
	"set_ipv6_gateway": {
		prepare: osIPv6,
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.SetIPv6Gateway(ctx, "2001:DB8::1", w)
			return err
		}, func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.SetIPv6Gateway(ctx, "fe80::1", w)
			return err
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.MgmtIPv6.Gateway = "2001:db8::1" }, func(st *virtual.State) { st.MgmtIPv6.Gateway = "fe80::1" }},
		fields: []osField{osIPv6Gateway},
	},
	"delete_ipv6_gateway": {
		prepare: func(st *virtual.State) { osIPv6(st); st.MgmtIPv6.Gateway = "2001:db8::1" },
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.DeleteIPv6Gateway(ctx, w)
			return err
		}},
		direct: []func(*virtual.State){func(st *virtual.State) { st.MgmtIPv6.Gateway = "" }},
		fields: []osField{osIPv6Gateway},
	},
	"generate_ssh_host_key": {
		prepare: osHostKeys("DSA"),
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.GenerateSSHHostKey(ctx, netgearswitch.SSHKeyRSA, w)
			return err
		}},
		direct: []func(*virtual.State){osHostKeys("Both")},
		fields: []osField{osHostKeyTypes},
	},
	"delete_ssh_host_key": {
		prepare: osHostKeys("Both"),
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.DeleteSSHHostKey(ctx, netgearswitch.SSHKeyRSA, w)
			return err
		}},
		direct: []func(*virtual.State){osHostKeys("DSA")},
		fields: []osField{osHostKeyTypes},
	},
	"upload_ssh_host_key_scp": {
		prepare: func(st *virtual.State) {
			osHostKeys("DSA")(st)
			st.ScpFiles = map[string]string{"scp://a@192.0.2.5/k": osHostKey()}
		},
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.UploadSSHHostKeySCP(ctx, netgearswitch.SCPHostKey{Source: "a@192.0.2.5", Password: "x", File: "/k", KeyPEM: osHostKey()}, w)
			return err
		}},
		direct: []func(*virtual.State){osHostKeys("Both")},
		fields: []osField{osHostKeyTypes},
	},
	"generate_https_certificate": {
		prepare: osCertificate("No"),
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.GenerateHTTPSCertificate(ctx, w)
			return err
		}},
		direct: []func(*virtual.State){osCertificate("Yes")},
		fields: []osField{osHasCertificate},
	},
	"delete_https_certificate": {
		prepare: osCertificate("Yes"),
		steps: []osWrite{func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
			_, err := sw.DeleteHTTPSCertificate(ctx, w)
			return err
		}},
		direct: []func(*virtual.State){osCertificate("No")},
		fields: []osField{osHasCertificate},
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
	"save_config":            {unreadable: "only SNMP has a status that can be read, and a save over the command line is in the switch's log at most; TestUnsavedCountsEveryProtocol in virtual checks what is saved"},
	"upload_certificate":     {unreadable: "only the switch's HTTPS server shows it, see certificate_test.go"},
	"upload_certificate_scp": {unreadable: "only the switch's HTTPS server shows it, see certificate_test.go"},
}

func osMember(mode netgearswitch.VlanMode) osWrite {
	return func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) error {
		return sw.SetVlanMembership(ctx, osVlan, osPort, mode, w)
	}
}

// osCommunity adds a second community to the one that the tests use.
func osCommunity(st *virtual.State) {
	st.SNMPCommunities = append(st.SNMPCommunities[:1:1], virtual.SNMPCommunitySim{Index: 2, Name: "test-ro",
		Address: "192.0.2.0", Mask: "255.255.255.0", Access: 1, Status: 1})
}

var osCommunities = osField{name: "SNMP communities",
	state: func(st *virtual.State) string {
		var out []string
		for _, c := range st.SNMPCommunities {
			out = append(out, fmt.Sprint(c.Index, len(c.Name), " ", c.Address, " ", c.Mask, " ", c.Access == 2, c.Status == 1))
		}
		return strings.Join(out, ";")
	},
	reads: map[string]osRead{"get_snmp_access": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
		access, err := sw.GetSNMPAccess(ctx)
		var out []string
		for _, c := range access.Communities {
			out = append(out, fmt.Sprint(c.Position, c.NameLength, " ", c.Address, " ", c.Mask, " ", c.Access == netgearswitch.SNMPReadWrite, c.Active()))
		}
		return model.Ptr(strings.Join(out, ";")), err
	}}}

func osServicesOn(st *virtual.State) {
	for _, name := range []string{"http", "https", "ssh", "telnet"} { // no page is served unless all are there
		st.Services[name] = virtual.ServiceSim{Enabled: true}
	}
}

// osHostKeys has all services on but SSH, whose host keys are present.
func osHostKeys(present string) func(*virtual.State) {
	return func(st *virtual.State) {
		osServicesOn(st)
		st.Services["ssh"] = virtual.ServiceSim{Present: present}
	}
}

var osHostKeyTypes = osField{name: "SSH on or off, and its host keys",
	state: func(st *virtual.State) string {
		types, _ := model.ParseSSHKeyTypes(st.Services["ssh"].Present)
		return fmt.Sprint(st.Services["ssh"].Enabled, types)
	},
	reads: map[string]osRead{"get_ssh_host_key_status": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
		s, err := sw.GetSSHHostKeyStatus(ctx)
		return model.Ptr(fmt.Sprint(s.SSHEnabled, s.Present)), err
	}}}

var osHostKey = sync.OnceValue(func() string {
	text, _ := makeHostKey(2048)
	return text
})

// osCertificate has all services on, with or without an HTTPS certificate.
func osCertificate(present string) func(*virtual.State) {
	return func(st *virtual.State) {
		osServicesOn(st)
		st.Services["https"] = virtual.ServiceSim{Enabled: true, Present: present}
	}
}

var osHasCertificate = osField{name: "HTTPS certificate",
	state: func(st *virtual.State) string { return fmt.Sprint(st.Services["https"].Present == "Yes") },
	reads: map[string]osRead{"get_https_certificate_status": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
		s, err := sw.GetHTTPSCertificateStatus(ctx)
		if err != nil || s.Present == nil {
			return nil, err
		}
		return model.Ptr(fmt.Sprint(*s.Present)), nil
	}}}

func osIPv6(st *virtual.State) {
	st.MgmtIPv6 = virtual.MgmtIPv6Sim{Enabled: true, Interface: "VLAN5", Addresses: []virtual.IPv6AddressSim{{Address: "fe80::7", PrefixLen: 64}}}
}

var osIPv6Address = virtual.IPv6AddressSim{Address: "2001:db8::7", PrefixLen: 48, Configured: true}

func osServiceField(name string) osField {
	return osField{name: name + " on or off",
		state: func(st *virtual.State) string { return fmt.Sprint(st.Services[name].Enabled) },
		reads: map[string]osRead{"get_services": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
			rows, err := sw.GetServices(ctx)
			return osOf(rows, err, func(s netgearswitch.ServiceStatus) bool { return s.Name == name },
				func(s netgearswitch.ServiceStatus) *string { return osText(&s.Enabled) })
		}}}
}

// oneStateReadOnly has an entry for each read operation with values that no
// write operation changes: the change is made in State only.
var oneStateReadOnly = map[string]osChange{
	"get_ipv6_config": {
		prepare: osIPv6,
		direct: []func(*virtual.State){func(st *virtual.State) {
			st.MgmtIPv6.DHCP = true
			st.MgmtIPv6.Autoconfig = true
		}},
		fields: []osField{
			osIPv6Field("DHCPv6", func(m virtual.MgmtIPv6Sim) string { return fmt.Sprint(m.DHCP) },
				func(c netgearswitch.IPv6Config) *string { return osText(c.DHCP) }),
			osIPv6Field("autoconfiguration", func(m virtual.MgmtIPv6Sim) string { return fmt.Sprint(m.Autoconfig) },
				func(c netgearswitch.IPv6Config) *string { return osText(c.Autoconfig) }),
		},
	},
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
		prepare: osServicesOn,
		direct:  []func(*virtual.State){func(st *virtual.State) { st.Services["telnet"] = virtual.ServiceSim{Enabled: false} }},
		fields:  []osField{osServiceField("telnet")},
	},
	"get_stats": {
		prepare: func(st *virtual.State) { setCounters(st.Ports[osPort], 0) },
		direct:  []func(*virtual.State){func(st *virtual.State) { setCounters(st.Ports[osPort], 1000) }},
		fields: []osField{
			osCounterField("packets received", func(p *virtual.PortSim) uint64 { return *p.RxUcast + *p.RxMcast + *p.RxBcast },
				func(s netgearswitch.PortStats) *uint64 { return s.RxPackets }),
			osCounterField("broadcast packets received", func(p *virtual.PortSim) uint64 { return *p.RxBcast },
				func(s netgearswitch.PortStats) *uint64 { return s.RxBroadcast }),
			osCounterField("receive errors", func(p *virtual.PortSim) uint64 { return *p.RxErrors },
				func(s netgearswitch.PortStats) *uint64 { return s.RxErrors }),
			osCounterField("FCS errors", func(p *virtual.PortSim) uint64 { return *p.RxFCSErrors },
				func(s netgearswitch.PortStats) *uint64 { return s.RxFCSErrors }),
			osCounterField("collisions", func(p *virtual.PortSim) uint64 { return *p.SingleCollisions + *p.MultipleCollisions },
				func(s netgearswitch.PortStats) *uint64 { return s.Collisions }),
		},
	},
	"get_lldp": {
		direct: []func(*virtual.State){func(st *virtual.State) {
			st.Lldp = []virtual.LldpSim{{TimeMark: 1, LocalPort: osPort, RemIdx: 1, Chassis: "\x02\x00\x00\x00\x00\x09", PortID: "9", PortDesc: "nine", SysName: "after"}}
		}},
		fields: []osField{{name: "LLDP neighbours",
			state: func(st *virtual.State) string {
				var names []string
				for _, n := range st.Lldp {
					names = append(names, osStartOfName(n.SysName))
				}
				slices.Sort(names)
				return fmt.Sprint(names)
			},
			reads: map[string]osRead{"get_lldp": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				rows, err := sw.GetLLDP(ctx)
				var names []string
				for _, n := range rows {
					if n.RemoteSysName != nil {
						names = append(names, osStartOfName(*n.RemoteSysName))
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
	"get_poe": {
		prepare: osPoweringPoE,
		direct: []func(*virtual.State){
			func(st *virtual.State) {
				st.Poe[osPort].PowerMw = 6100
				c := virtual.PoeConfigSim{Priority: "Low", PowerMode: "Legacy", LimitType: "Dot3AF", LimitMw: 7000,
					MaxPowerMw: 18000, DetectionType: "Legacy Only", Class: 2}
				if st.ModelKey == "gs728tpp" {
					c.Priority = "High"
				}
				osSetPoEConfig(st, c)
			},
			// The second of the two fault codes of RFC 3621, which one reader misses.
			func(st *virtual.State) { *st.Poe[osPort] = virtual.PoeSim{Admin: true, Detect: 6} },
		},
		fields: slices.Concat([]osField{osPoEOtherFault, osPoEPower}, osPoEConfig),
	},
	"get_poe_budget": {
		direct: []func(*virtual.State){func(st *virtual.State) {
			*st.PoeBudget = virtual.PoeBudgetSim{NominalMw: 720000, ConsumedMw: 51000, OperStatus: 3, ThresholdPercent: 80}
		}},
		fields: osPoEBudget,
	},
	"get_sensors": {
		direct: []func(*virtual.State){func(st *virtual.State) {
			for _, sensors := range [][]virtual.SensorSim{st.Sensors, st.HTTPSensors} {
				for i, s := range sensors {
					if s.Kind == "temperature" || s.Kind == "fan" && osIsNumber(s.Raw) {
						sensors[i].Raw = "77"
					}
				}
			}
			if len(st.EntityComponents) > 0 {
				st.EntityComponents = append(st.EntityComponents, virtual.EntitySim{Index: 9999, PhysClass: 7, Name: "Fan9", Descr: "Fan"})
			}
		}},
		fields: []osField{osSensor("fan speed", "fan", "RPM"), osSensor("temperature", "temperature", "C"), osFanInventory},
	},
	"get_snmp_access": {
		direct: []func(*virtual.State){func(st *virtual.State) {
			st.SNMPv3Users = []virtual.SNMPv3UserSim{{Name: "test-new", AuthProtocol: 3, PrivProtocol: 4}}
		}},
		fields: []osField{{name: "SNMPv3 users",
			state: func(st *virtual.State) string {
				if len(st.SNMPv3Users) == 0 {
					return "none"
				}
				return st.SNMPv3Users[0].Name
			},
			reads: map[string]osRead{"get_snmp_access": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				access, err := sw.GetSNMPAccess(ctx)
				if access.UsersNotRead {
					return nil, err
				}
				if len(access.Users) == 0 {
					return model.Ptr("none"), err
				}
				return &access.Users[0].Name, err
			}}}},
	},
	"get_event_log": {
		direct: []func(*virtual.State){func(st *virtual.State) {
			l := st.EventLog
			l.Rows[l.Total%len(l.Rows)] = virtual.EventRowSim{TimeText: l.Rows[(l.Total-1)%len(l.Rows)].TimeText, Message: "after"}
			l.Total++
		}},
		fields: []osField{{name: "newest event",
			state: func(st *virtual.State) string {
				l := st.EventLog
				return l.Rows[(l.Total-1)%len(l.Rows)].Message
			},
			reads: map[string]osRead{"get_event_log": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
				l, err := sw.GetEventLog(ctx)
				if err != nil {
					return nil, err
				}
				return &l.Events[0].Message, nil
			}}}},
	},
}

func osIsNumber(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}

// osSensor is the first sensor of a kind that has a reading. The web page of
// the real GSM7252PS shows other sensors than its SNMP agent and its command
// line, so no protocol there has both the fans' speed and a temperature.
func osSensor(name, kind, unit string) osField {
	return osField{name: name,
		state: func(st *virtual.State) string {
			for _, s := range slices.Concat(st.Sensors, st.HTTPSensors) {
				if s.Kind == kind && osIsNumber(s.Raw) {
					return s.Raw
				}
			}
			return "none"
		},
		reads: map[string]osRead{"get_sensors": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
			rows, err := sw.GetSensors(ctx)
			for _, s := range rows {
				if s.Kind == kind && s.Unit == unit {
					return osText(&s.Value), err
				}
			}
			return nil, err
		}}}
}

// osFanInventory is what the GS728TPP has over SNMP in place of readings.
var osFanInventory = osField{name: "number of fans in the inventory",
	state: func(st *virtual.State) string {
		n := 0
		for _, e := range st.EntityComponents {
			if e.PhysClass == 7 {
				n++
			}
		}
		return strconv.Itoa(n)
	},
	reads: map[string]osRead{"get_sensors": func(ctx context.Context, sw *netgearswitch.Switch) (*string, error) {
		rows, err := sw.GetSensors(ctx)
		n := 0
		for _, s := range rows {
			if s.Kind == "fan" && s.Unit == "inventory" {
				n++
			}
		}
		if n == 0 {
			return nil, err
		}
		return osText(&n), err
	}}}

// oneStateExceptions are the answers that do not follow the state, with the
// reason, by "backend operation/value" or "model backend operation/value". With
// "=text" behind it, only while the switch has that value. The test fails for one
// that is not needed.
var oneStateExceptions = map[string]string{
	"nsdp get_ports/on or off":                "NSDP has no port on/off value, so it is unknown for every port",
	"gs728tpp snmp get_poe/PoE priority=high": "no capture shows which number is High over SNMP, so the library returns the number",
}

// osNoPoEValue says which PoE values an answer does not have, and why. The keys
// are "backend" or "model backend"; the latter comes first. A PoE value that is
// missing and not here, or here and not missing, fails the test.
var osNoPoEValue = map[string]struct {
	values []string
	reason string
}{
	"snmp":           {[]string{"mode", "limit type", "limit", "maximum power", "detection type"}, "no known column has it"},
	"gsm7228ps snmp": {[]string{"mode", "limit type", "limit", "maximum power", "detection type", "power available"}, "no known column has it, and for the power available the switch says 0"},
	"gs728tpp snmp":  {[]string{"power", "mode", "limit type", "limit", "maximum power", "detection type"}, "no known column has it, and there is no vendor table with the power"},
	"ssh":            {[]string{"priority", "mode", "limit type", "limit", "detection type"}, "show poe port info all has no such column"},
	"telnet":         {[]string{"priority", "mode", "limit type", "limit", "detection type"}, "show poe port info all has no such column"},
	"m4300-16x ssh": {[]string{"priority", "mode", "limit type", "limit", "detection type", "power available", "power in use"},
		"show poe port info all has no such column, and the budget's powers have no unit"},
	"m4300-16x telnet": {[]string{"priority", "mode", "limit type", "limit", "detection type", "power available", "power in use"},
		"show poe port info all has no such column, and the budget's powers have no unit"},
	"gs728tpp http": {[]string{"mode", "limit type", "maximum power", "detection type"}, "the page's data does not have it"},
	"gs305ep http":  {[]string{"maximum power"}, "the captured pages do not have it"},
}

// osPoEMissing returns why the answer of a backend has no such PoE value, or "".
func osPoEMissing(m *model.SwitchModel, b model.Backend, name string) string {
	no, ok := osNoPoEValue[m.Key+" "+string(b)]
	if !ok {
		no = osNoPoEValue[string(b)]
	}
	if slices.Contains(no.values, strings.TrimPrefix(name, "PoE ")) {
		return no.reason
	}
	return ""
}

// osDifference is a setting that a write leaves at another value than the
// matching direct change does. It stands for one case per backend, operation and
// step, and all of them must occur.
type osDifference struct {
	model    string // "" for all
	backends string
	ops      string
	steps    string
	path     string // as in osSettings
	value    string
	reason   string
}

const (
	osNoName      = "it has no field for a VLAN name"
	osOnlyIP      = "this write sets only the address, netmask and gateway"
	osOffAndOn    = "there is no reset, so the library turns PoE off and on, and the fake then delivers power at once"
	osKeptBit     = "excluding a port keeps its untagged bit, as on the real GSM7252PS; it means nothing outside the VLAN"
	osWebUntagged = "a VLAN made on the web page of the real GSM7252PS has every untagged bit set and no member; what one made over SNMP or the command line has was not looked at"
	osSameMode    = "general mode is written out where it was the default"
	osToGeneral   = "the CLI obeys `vlan pvid` in general mode only, so the library sets that, and the port leaves the VLANs it had as a trunk"
	osNotGeneral  = "the general lists are read-only over SNMP, so the library uses the mode that gives this membership: trunk with a tagged VLAN, else access"
	osStaysTrunk  = "the port was a trunk, and SNMP keeps it one with its VLANs, where the CLI and the web page need general mode"
	osOneUntag    = "outside general mode a port has one untagged VLAN, which is also its PVID"
)

var oneStateWriteDifferences = []osDifference{
	{"", "nsdp", "create_vlan", "1", "Vlans[3777].Name", "", osNoName},
	{"gs105pe", "http", "create_vlan", "1", "Vlans[3777].Name", "", osNoName},
	{"", "nsdp", "set_mgmt_ip", "1", "Mgmt.Mode", "dhcp", osOnlyIP},
	{"", "snmp", "set_mgmt_ip", "1", "Mgmt.Mode", "dhcp", osOnlyIP},
	{"", "snmp", "cycle_poe clear_poe_fault", "1", "Poe[1].Detect", "3", osOffAndOn},
	{"gs305ep", "http", "cycle_poe clear_poe_fault", "1", "Poe[1].Detect", "3", osOffAndOn},
	{"gsm7252ps", "http ssh telnet", "set_vlan_membership", "3", "Vlans[3777].Untagged[1]", "true", osKeptBit},
	{"gsm7228ps", "http telnet", "set_vlan_membership", "3", "Vlans[3777].Untagged[1]", "true", osKeptBit},
	{"gsm7228ps", "telnet", "set_vlan_membership", "1 2 3", "SwitchportMode[1]", "3", osSameMode},
	{"gsm7228ps", "telnet", "set_pvid", "1", "SwitchportMode[1]", "3", osSameMode},

	// Port 1 of the M4300-24X is a trunk with VLANs 5, 10 and 90 tagged.
	{"m4300-24x", "ssh telnet", "set_pvid", "1", "SwitchportMode[1]", "3", osToGeneral},
	{"m4300-24x", "ssh telnet", "set_pvid", "1", "Vlans[5].Member[1]", "", osToGeneral},
	{"m4300-24x", "ssh telnet", "set_pvid", "1", "Vlans[10].Member[1]", "", osToGeneral},
	{"m4300-24x", "ssh telnet", "set_pvid", "1", "Vlans[90].Member[1]", "", osToGeneral},
	{"m4300-24x", "snmp", "set_vlan_membership", "1 2 3", "SwitchportMode[1]", "2", osStaysTrunk},
	{"m4300-24x", "snmp", "set_vlan_membership", "1 2 3", "Vlans[5].Member[1]", "true", osStaysTrunk},
	{"m4300-24x", "snmp", "set_vlan_membership", "1 2 3", "Vlans[10].Member[1]", "true", osStaysTrunk},
	{"m4300-24x", "snmp", "set_vlan_membership", "1 2 3", "Vlans[90].Member[1]", "true", osStaysTrunk},
	{"m4300-24x", "snmp", "set_vlan_membership", "1", "SwitchportAllowedVlans[1]", "1-3989,3991-4006,4008-4093", osStaysTrunk},
	{"m4300-24x", "snmp", "set_vlan_membership", "1", "SwitchportGeneralTagged[1][3777]", "", osNotGeneral},
	{"m4300-24x", "snmp", "set_vlan_membership", "2", "SwitchportGeneralUntagged[1][3777]", "", osNotGeneral},
	{"m4300-24x", "snmp", "set_vlan_membership", "2", "SwitchportAllowedVlans[1]", "2-3989,3991-4006,4008-4093", osOneUntag},
	{"m4300-24x", "snmp", "set_vlan_membership", "2", "SwitchportNativeVlan[1]", "3777", osOneUntag},
	{"m4300-24x", "snmp", "set_vlan_membership", "2", "Pvids[1]", "3777", osOneUntag},
	{"m4300-24x", "snmp", "set_vlan_membership", "2", "Vlans[1].Member[1]", "", osOneUntag},
	{"m4300-24x", "snmp", "set_vlan_membership", "2", "Vlans[1].Untagged[1]", "", osOneUntag},

	// Port 1 of the M4300-16X is in general mode, untagged in VLAN 1.
	{"m4300-16x", "snmp", "set_vlan_membership", "1", "SwitchportMode[1]", "2", osNotGeneral},
	{"m4300-16x", "snmp", "set_vlan_membership", "2 3", "SwitchportMode[1]", "1", osNotGeneral},
	{"m4300-16x", "snmp", "set_vlan_membership", "1 2 3", "SwitchportAllowedVlans[1]", "1,3777", osNotGeneral},
	{"m4300-16x", "snmp", "set_vlan_membership", "1 2 3", "SwitchportNativeVlan[1]", "1", osNotGeneral},
	{"m4300-16x", "snmp", "set_vlan_membership", "2", "SwitchportAccessVlan[1]", "3777", osNotGeneral},
	{"m4300-16x", "snmp", "set_vlan_membership", "3", "SwitchportAccessVlan[1]", "1", osNotGeneral},
	{"m4300-16x", "snmp", "set_vlan_membership", "1", "SwitchportGeneralTagged[1][3777]", "", osNotGeneral},
	{"m4300-16x", "snmp", "set_vlan_membership", "2", "SwitchportGeneralUntagged[1][3777]", "", osNotGeneral},
	{"m4300-16x", "snmp", "set_vlan_membership", "2", "Pvids[1]", "3777", osOneUntag},
	{"m4300-16x", "snmp", "set_vlan_membership", "2", "Vlans[1].Member[1]", "", osOneUntag},
	{"m4300-16x", "snmp", "set_vlan_membership", "2", "Vlans[1].Untagged[1]", "", osOneUntag},
}

// osDifferences has each case of oneStateWriteDifferences by "model backend
// operation step/path", with a model of "" for all, and the untagged bits of a VLAN
// made on the GSM7252PS's web page.
var osDifferences = func() map[string]osDifference {
	out := map[string]osDifference{}
	for _, d := range oneStateWriteDifferences {
		for _, b := range strings.Fields(d.backends) {
			for _, op := range strings.Fields(d.ops) {
				for _, step := range strings.Fields(d.steps) {
					out[fmt.Sprintf("%s %s %s %s/%s", d.model, b, op, step, d.path)] = d
				}
			}
		}
	}
	// 52 ports and 64 LAGs, as measured.
	for port := 1; port <= 481; port++ {
		if port <= 52 || port >= 418 {
			path := fmt.Sprintf("Vlans[%d].Untagged[%d]", osVlan, port)
			out["gsm7252ps http create_vlan 1/"+path] = osDifference{path: path, value: "true", reason: osWebUntagged}
		}
	}
	return out
}()

// oneStateUsed has the keys of oneStateExceptions and oneStateWriteDifferences
// that a run needed, the latter as in osDifferences.
var oneStateUsed sync.Map

// osClients has a client for each of the model's backends.
type osClients map[model.Backend]*netgearswitch.Switch

func newOSClients(t *testing.T, vsw *virtual.VirtualSwitch, m *model.SwitchModel, more ...netgearswitch.SwitchOption) osClients {
	t.Helper()
	out := osClients{}
	for _, b := range capabilities.BackendsFor(m) {
		host := vsw.Host
		opts := append([]netgearswitch.SwitchOption{netgearswitch.WithBackend(b)}, more...)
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
	op      string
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
}

func (f *osFindings) skip(reason, what string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.skips.add(reason, what)
}

// truth is each field's value in the state, and settings all of the state. Taking
// the lock makes SNMP look at the state again, so between a write and its reads
// this would hide a write that SNMP does not notice.
func (r *osRunner) truth(fields []osField) (values []string, settings map[string]string) {
	r.vsw.State.LockState()
	defer r.vsw.State.UnlockState()
	for _, f := range fields {
		values = append(values, f.state(r.vsw.State))
	}
	return values, osSettings(r.vsw.State)
}

// osNotSettings are the fields of the state that a write may leave different
// from the direct change.
var osNotSettings = map[string]string{
	"SaveConfig":        "how the fake saves, not what",
	"Fault":             "what goes wrong, not a setting",
	"PDUEgressWrites":   "notes for one SNMP request",
	"CliStatusLagReads": "counts down with each read over the command line",
}

// osSettings is every exported field of the state by its path, such as
// "Ports[1].Link". Because it finds the fields itself, a new one is compared
// too. What is false, zero or empty is left out: it is the same as missing.
func osSettings(st *virtual.State) map[string]string {
	out := map[string]string{}
	var walk func(path string, v reflect.Value)
	walk = func(path string, v reflect.Value) {
		switch v.Kind() {
		case reflect.Pointer:
			if !v.IsNil() {
				walk(path, v.Elem())
			}
		case reflect.Struct:
			for i := range v.NumField() {
				f := v.Type().Field(i)
				if _, skip := osNotSettings[f.Name]; !skip && f.IsExported() {
					walk(strings.TrimPrefix(path+"."+f.Name, "."), v.Field(i))
				}
			}
		case reflect.Map:
			for _, key := range v.MapKeys() {
				entry := fmt.Sprintf("%s[%v]", path, key)
				if v.Type().Elem().Kind() == reflect.Pointer {
					out[entry] = "exists" // also if it is all zero, as a new VLAN is
				}
				walk(entry, v.MapIndex(key))
			}
		case reflect.Slice, reflect.Array:
			if v.Type().Elem().Kind() == reflect.Uint8 {
				if v.Len() == snmp.SwitchportVlanBitmapBytes {
					out[path] = osRanges(snmp.DecodeVlanBitmap(v.Bytes()))
				} else if v.Len() > 0 {
					out[path] = fmt.Sprintf("%x", v)
				}
				return
			}
			for i := range v.Len() {
				walk(fmt.Sprintf("%s[%d]", path, i), v.Index(i))
			}
		default:
			if !v.IsZero() {
				out[path] = fmt.Sprint(v)
			}
		}
	}
	walk("", reflect.ValueOf(st).Elem())
	return out
}

// osRanges is a list of VLANs as "1-4,9".
func osRanges(ids []int) string {
	var out []string
	for i := 0; i < len(ids); i++ {
		first := i
		for i+1 < len(ids) && ids[i+1] == ids[i]+1 {
			i++
		}
		text := strconv.Itoa(ids[first])
		if i > first {
			text += "-" + strconv.Itoa(ids[i])
		}
		out = append(out, text)
	}
	return strings.Join(out, ",")
}

// compareState compares the state after a write with that after the matching
// direct change, in every setting of every port and VLAN and of the switch.
func (r *osRunner) compareState(t *testing.T, writer string, step int, got, want map[string]string) {
	t.Helper()
	paths := maps.Clone(got)
	maps.Copy(paths, want)
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		key := fmt.Sprintf(" %s %s %d/%s", writer, r.op, step, path)
		differs, known := osDifferences[key]
		if !known {
			key = r.m.Key + key
			differs, known = osDifferences[key]
		}
		expected := want[path]
		if known && differs.value != expected {
			oneStateUsed.Store(key, true)
			expected = differs.value
		}
		if got[path] != expected {
			t.Errorf("step %d over %s left %s at %q, want %q", step, writer, path, got[path], expected)
		}
	}
}

// osReading is one answer, to be compared with the state.
type osReading struct {
	field   int
	op      string
	backend model.Backend
	value   *string
}

// read reads every field over every one of backends, in that order.
func (r *osRunner) read(ctx context.Context, t *testing.T, writer, when string, fields []osField, backends []model.Backend) []osReading {
	t.Helper()
	var out []osReading
	for _, b := range backends {
		for i, f := range fields {
			for _, opName := range slices.Sorted(maps.Keys(f.reads)) {
				op, err := capabilities.OperationByName(opName)
				if err != nil {
					t.Fatal(err)
				}
				if len(f.reads) > 1 && op.Backends != nil && !slices.Contains(op.Backends, b) {
					continue // the other operation is the one for this backend
				}
				if c := capabilities.For(r.m, b, op); !c.Supported() {
					r.skip(c.Reason, fmt.Sprintf("%s over %s", f.name, b))
					continue
				}
				got, err := f.reads[opName](ctx, r.clients[b])
				if r.turnedOff(b) {
					if err == nil {
						t.Errorf("%s, written over %s: %s answered over %s, which is off", when, writer, opName, b)
					}
					continue
				}
				if err != nil {
					t.Errorf("%s, written over %s: %s of %s over %s: %v", when, writer, opName, f.name, b, err)
					continue
				}
				out = append(out, osReading{i, opName, b, got})
			}
		}
	}
	return out
}

// turnedOff reports whether the change, or the preparation for one of the SSH host keys,
// turned off the service that b needs.
func (r *osRunner) turnedOff(b model.Backend) bool {
	r.vsw.State.LockState()
	defer r.vsw.State.UnlockState()
	service, known := r.vsw.State.Services[string(b)]
	return known && !service.Enabled && (strings.Contains(r.op, "_service") || strings.Contains(r.op, "_ssh_host_key"))
}

// compare compares the readings with the state.
func (r *osRunner) compare(t *testing.T, writer, when string, fields []osField, readings []osReading, want []string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, got := range readings {
		name := fields[got.field].name
		what := fmt.Sprintf("%s over %s", name, got.backend)
		var key, reason string
		var excepted bool
		anyModel := fmt.Sprintf("%s %s/%s", got.backend, got.op, name)
		for _, k := range []string{anyModel, r.m.Key + " " + anyModel, r.m.Key + " " + anyModel + "=" + want[got.field]} {
			if why, ok := oneStateExceptions[k]; ok {
				key, reason, excepted = k, why, true
			}
		}
		missing := osPoEMissing(r.m, got.backend, name)
		if strings.HasPrefix(name, "PoE ") && (got.value == nil) != (missing != "") {
			t.Errorf("%s, written over %s: %s has a value: %t; the reason for having none is %q", when, writer, what, got.value != nil, missing)
			continue
		}
		switch {
		case missing != "":
			r.skips.add(missing, what)
		case excepted:
			r.skips.add(reason, what)
			if got.value == nil || *got.value != want[got.field] {
				oneStateUsed.Store(key, true)
			}
		case got.value == nil:
			r.skips.add(fmt.Sprintf("the %s answer of this model does not have it", got.op), what)
		case *got.value != want[got.field]:
			t.Errorf("%s, written over %s: %s reads %s as %q, the switch has %q", when, writer, got.op, what, *got.value, want[got.field])
		default:
			r.checked[fmt.Sprintf("%s: %s -> %s", name, writer, got.backend)] = true
		}
	}
}

// expected is the state after each of the direct changes. A write over a
// protocol must leave the same.
func (r *osRunner) expected(change osChange, prepare ...func(*virtual.State)) []map[string]string {
	r.reset(prepare...)
	var out []map[string]string
	for _, direct := range change.direct {
		r.direct(direct)
		_, settings := r.truth(nil)
		out = append(out, settings)
	}
	return out
}

func (r *osRunner) direct(change func(*virtual.State)) {
	r.vsw.State.LockState()
	defer r.vsw.State.UnlockState()
	change(r.vsw.State)
}

// run makes the change through apply and checks each step.
//
// Only SNMP is known to keep a copy of the state, and every other protocol makes
// it look again. So it is read just before a write and first after it.
func (r *osRunner) run(ctx context.Context, t *testing.T, writer string, change osChange, want []map[string]string, apply func(step int) error) {
	t.Helper()
	snmpFirst := capabilities.BackendsFor(r.m)
	slices.SortStableFunc(snmpFirst, func(a, b model.Backend) int {
		switch {
		case a == b:
			return 0
		case a == model.BackendSNMP:
			return -1
		case b == model.BackendSNMP:
			return 1
		}
		return 0
	})
	fields := change.fields
	// Read first, so that a copy made before the change is there to go stale.
	if slices.ContainsFunc(fields, func(f osField) bool { return f.name == osVlanName.name }) {
		fields = fields[:1] // the VLAN does not exist yet
	}
	readings := r.read(ctx, t, writer, "before the change", fields, snmpFirst)
	before, _ := r.truth(fields)
	r.compare(t, writer, "before the change", fields, readings, before)
	for step := range want {
		when := fmt.Sprintf("after step %d", step+1)
		if snmpFirst[0] == model.BackendSNMP {
			r.read(ctx, t, writer, "before "+when, fields, snmpFirst[:1]) // truth has made the copy old
		}
		if err := apply(step); err != nil {
			t.Errorf("step %d over %s: %v", step+1, writer, err)
			return
		}
		readings := r.read(ctx, t, writer, when, change.fields, snmpFirst)
		after, settings := r.truth(change.fields)
		if slices.Equal(before, after[:len(before)]) {
			t.Errorf("step %d over %s succeeded but left the state at %q", step+1, writer, before)
			return
		}
		r.compare(t, writer, when, change.fields, readings, after)
		r.compareState(t, writer, step+1, settings, want[step])
		before = after
	}
}

func newOSRunner(t *testing.T, m *model.SwitchModel, op string, found *osFindings) *osRunner {
	t.Helper()
	vsw := startfake.New(t, m.Key)
	// Reading a VLAN over HTTP is slow, and the seeds have many that no port
	// uses as its PVID.
	used := map[int]bool{1: true}
	for _, vid := range vsw.State.Pvids {
		used[vid] = true
	}
	maps.DeleteFunc(vsw.State.Vlans, func(vid int, _ *virtual.VlanSim) bool { return !used[vid] })
	seed := vsw.State.Snapshot()
	startfake.CheckLogins(t, vsw.State)
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	return &osRunner{m: m, op: op, vsw: vsw, clients: newOSClients(t, vsw, m), seed: seed, osFindings: found}
}

// reset puts the switch back to its seed, so that the next run does not depend
// on the one before, and prepares it. Starting another switch would be slower.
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
		if c, ok := oneStateChanges[op.Name]; !ok {
			t.Errorf("write operation %s has no entry in oneStateChanges", op.Name)
		} else if len(c.steps) != len(c.direct) {
			t.Errorf("%s has %d writes and %d direct changes", op.Name, len(c.steps), len(c.direct))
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

	if !strings.Contains(flag.Lookup("test.run").Value.String(), "/") { // else only some of the runs are made
		t.Cleanup(func() { // after all the parallel subtests
			for _, key := range slices.Concat(slices.Collect(maps.Keys(oneStateExceptions)), slices.Collect(maps.Keys(osDifferences))) {
				if _, used := oneStateUsed.Load(key); !used {
					t.Errorf("%q is not needed: remove it from oneStateExceptions or oneStateWriteDifferences", key)
				}
			}
		})
	}
	for _, m := range model.Models() {
		t.Run(m.Key, func(t *testing.T) {
			t.Parallel()
			osTestModel(t, m)
		})
	}
}

func osTestModel(t *testing.T, m *model.SwitchModel) {
	probe := startfake.New(t, m.Key)
	if len(probe.State.Ports) == 0 {
		t.Skipf("not checked: the fake has no ports, VLANs or other settings for this model")
	}
	found := &osFindings{skips: osSkips{}, checked: map[string]bool{}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	// The parallel subtests run after this function returns, and a cleanup after
	// they are done.
	t.Cleanup(func() {
		cancel()
		if len(found.checked) == 0 {
			t.Error("nothing was checked")
		}
		t.Logf("checked %d combinations: %s", len(found.checked), strings.Join(slices.Sorted(maps.Keys(found.checked)), "; "))
		found.skips.log(t)
	})

	readable := func(fields []osField) bool {
		return slices.ContainsFunc(fields, func(f osField) bool {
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
		want := r.expected(change, change.prepare)
		r.reset(change.prepare)
		r.run(ctx, t, "State", change, want, func(step int) error {
			r.direct(change.direct[step])
			return nil
		})
	}

	for _, op := range capabilities.WriteOperations {
		change := oneStateChanges[op.Name]
		if change.unreadable != "" {
			found.skip(change.unreadable, op.Name)
			continue
		}
		if !readable(change.fields[:1]) { // the one that the operation is about
			found.skip("no protocol of this model reads it", op.Name)
			continue
		}
		t.Run(op.Name, func(t *testing.T) {
			t.Parallel()
			r := newOSRunner(t, m, op.Name, found)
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
					want := r.expected(change, prepare...)
					r.reset(prepare...)
					r.run(ctx, t, string(b), change, want, func(step int) error {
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
		case !readable(change.fields):
			found.skip("no protocol of this model reads it", name)
		default:
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				r := newOSRunner(t, m, name, found)
				t.Run("State", func(t *testing.T) { direct(t, r, change) })
			})
		}
	}
}

// Turning PoE off and on again over any protocol leaves the configuration and
// the budget alone, and every protocol shows the same port afterwards.
func TestPoEOffAndOnOverEveryProtocol(t *testing.T) {
	setPoE, err := capabilities.OperationByName("set_poe")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range model.Models() {
		if m.PoEPortCount == 0 {
			continue
		}
		t.Run(m.Key, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			r := newOSRunner(t, m, "set_poe", &osFindings{skips: osSkips{}, checked: map[string]bool{}})
			off := oneStateChanges["set_poe"]
			for _, writer := range capabilities.BackendsFor(m) {
				if !capabilities.For(m, writer, setPoE).Supported() {
					continue
				}
				want := r.expected(osChange{direct: []func(*virtual.State){off.direct[0], func(st *virtual.State) {
					// The fake delivers power at once, but only searches after a write to
					// the managed web pages. The link does not come back.
					st.Poe[osPort].Admin, st.Poe[osPort].Detect = true, 3
					if writer == model.BackendHTTP && m.Key != "gs305ep" {
						st.Poe[osPort].Detect = 2
					}
				}}}, off.prepare)
				r.reset(off.prepare)
				for step, on := range []bool{false, true} {
					when := fmt.Sprintf("after PoE on is %t", on)
					if err := r.clients[writer].SetPoE(ctx, osPort, on, netgearswitch.Write{Force: true}); err != nil {
						t.Fatalf("%s over %s: %v", when, writer, err)
					}
					readers := capabilities.BackendsFor(m)
					if slices.Contains(readers, model.BackendTelnet) {
						// The command line's PoE status lags behind by one read.
						if _, err := r.clients[model.BackendTelnet].GetPoE(ctx); err != nil {
							t.Fatal(err)
						}
					}
					readings := r.read(ctx, t, string(writer), when, off.fields, readers)
					values, settings := r.truth(off.fields)
					r.compare(t, string(writer), when, off.fields, readings, values)
					r.compareState(t, string(writer), step+1, settings, want[step])
				}
			}
			if len(r.checked) == 0 {
				t.Error("nothing was checked")
			}
		})
	}
}

// osStartOfName is the part of a neighbour's name that the command line shows.
func osStartOfName(name string) string { return name[:min(len(name), 14)] }

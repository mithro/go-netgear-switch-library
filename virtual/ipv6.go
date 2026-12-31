package virtual

import (
	"fmt"
	"slices"
	"strings"
)

func cloneMgmtIPv6(m MgmtIPv6Sim) MgmtIPv6Sim {
	m.Addresses, m.Gateways = slices.Clone(m.Addresses), slices.Clone(m.Gateways)
	return m
}

func cliEnabled(on bool) string {
	if on {
		return "Enabled"
	}
	return "Disabled"
}

// renderNetworkIPv6 returns what "show network" and, on the M4300s, "show ip management"
// say about IPv6. The lines are those of the captures in fastpath/testdata/cli. ASSUMED:
// "None" without DHCPv6, which is the word of NETGEAR's MIB, "Disabled" for what is off,
// and that nothing but the values changes then.
func (f *CliFace) renderNetworkIPv6() []string {
	m := f.state.MgmtIPv6
	var lines []string
	add := func(label, value string) { // cliDotted has one dot fewer than the captures
		lines = append(lines, strings.TrimRight(label+strings.Repeat(".", 47-len(label))+" "+value, " "))
	}
	if f.usesIPManagementDialect() {
		if m.Interface == "" {
			return []string{"", "IPv6 Management Interface is not Configured."}
		}
		lines = append(lines, "")
		add("IPv6 Interface Status/Operational Mode", "Up")
		add("IPv6 Management Interface", m.Interface)
		for i, a := range m.Addresses {
			text := fmt.Sprintf("%s/%d", a.Address, a.PrefixLen)
			if a.Origin != "" {
				text += " [" + a.Origin + "]"
			}
			if i > 0 {
				lines = append(lines, strings.Repeat(" ", 48)+text)
				continue
			}
			add("IPv6 Prefix is ", text)
		}
		add("IPv6 Default Gateway", strings.Join(m.Gateways, ""))
		add("IPv6 Next Hop Interface", "")
		add("IPv6 Routing Mode", "Enabled")
		add("IPv6 Enable Mode", cliEnabled(m.Enabled))
		add("Address DHCP Mode", cliEnabled(m.DHCP))
		return lines
	}
	add("IPv6 Administrative Mode", cliEnabled(m.Enabled))
	for _, a := range m.Addresses {
		add("IPv6 Prefix is ", fmt.Sprintf("%s/%d", a.Address, a.PrefixLen))
	}
	for _, g := range m.Gateways {
		add("IPv6 Default Router", g)
	}
	protocol := "None"
	if m.DHCP {
		protocol = "DHCP"
	}
	add("Configured IPv6 Protocol", protocol)
	add("IPv6 AutoConfig Mode", cliEnabled(m.Autoconfig))
	return lines
}

// RenderGS728TPPIPv6 returns the IPv6 settings of the management interface, with the
// sections and fields of the answer that is quoted in issue #28 of the Python library,
// from a switch with firmware 6.0.1.30. It lists multicast groups too, of which ff02::1 is
// here. ASSUMED: 2 for off.
func RenderGS728TPPIPv6(state *State) string {
	m := state.MgmtIPv6
	onOff := func(on bool) int {
		if on {
			return 1
		}
		return 2
	}
	id := strings.TrimPrefix(m.Interface, "VLAN")
	name := "<interfaceName>" + xmlEscape(m.Interface) + "</interfaceName>"
	where := name + "<interfaceType>3</interfaceType><interfaceID>" + id + "</interfaceID>"
	var b strings.Builder
	fmt.Fprintf(&b, "<IPv6InterfaceList type=\"section\"><InterfaceEntry><interfaceID>%s</interfaceID><interfaceType>3</interfaceType>%s"+
		"<DADAttemptsNo>1</DADAttemptsNo><status>%d</status><MTU>1500</MTU><statelessAutoconfigEnable>%d</statelessAutoconfigEnable>"+
		"<ICMPUnreachSendEnable>1</ICMPUnreachSendEnable><MLDVersion>2</MLDVersion></InterfaceEntry></IPv6InterfaceList>",
		id, name, onOff(m.Enabled), onOff(m.Autoconfig))
	b.WriteString("<IPv6AddressList type=\"section\">")
	entry := func(kind int, address, origin string, length int) {
		fmt.Fprintf(&b, "<IPv6addressEntry>%s<type>%d</type><EUI64Enable></EUI64Enable><IPv6Address>%s</IPv6Address>"+
			"<origin>%s</origin><status>1</status><prefixLength>%d</prefixLength></IPv6addressEntry>", where, kind, xmlEscape(address), xmlEscape(origin), length)
	}
	for _, a := range m.Addresses {
		kind := 2
		if strings.HasPrefix(strings.ToLower(a.Address), "fe80") {
			kind = 1
		}
		entry(kind, a.Address, a.Origin, a.PrefixLen)
	}
	entry(4, "ff02::1", "", 128)
	b.WriteString("</IPv6AddressList><IPv6GatewayList type=\"section\">")
	for _, g := range m.Gateways {
		fmt.Fprintf(&b, "<GatewayEntry>%s<addrType>2</addrType><IPv6Address>%s</IPv6Address></GatewayEntry>", name, xmlEscape(g))
	}
	b.WriteString("</IPv6GatewayList><IPv4InterfaceList type=\"section\"><ifEntry>" + name +
		"<IPAddr>" + state.Mgmt.Address + "</IPAddr><subnetMask>" + state.Mgmt.Netmask + "</subnetMask><owner>2</owner></ifEntry></IPv4InterfaceList>")
	return goAheadWcd(b.String())
}

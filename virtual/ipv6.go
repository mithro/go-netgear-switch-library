package virtual

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// shownGateways are the configured default router and the learnt ones.
func (m *MgmtIPv6Sim) shownGateways() []string {
	if m.Gateway == "" {
		return m.Gateways
	}
	return append([]string{m.Gateway}, slices.DeleteFunc(slices.Clone(m.Gateways), func(g string) bool { return sameAddr(g, m.Gateway) })...)
}

func sameAddr(a, b string) bool {
	left, err := netip.ParseAddr(a)
	right, otherErr := netip.ParseAddr(b)
	return err == nil && otherErr == nil && left == right
}

func (m *MgmtIPv6Sim) find(address string) int {
	return slices.IndexFunc(m.Addresses, func(a IPv6AddressSim) bool { return sameAddr(a.Address, address) })
}

// add configures an address. It reports false for one that is there already, or cannot be.
func (m *MgmtIPv6Sim) add(address string, length int) bool {
	a, err := netip.ParseAddr(address)
	if err != nil || !a.Is6() || a.IsMulticast() || length < 1 || length > 128 || m.find(address) >= 0 {
		return false
	}
	m.Addresses = append(m.Addresses, IPv6AddressSim{Address: address, PrefixLen: length, Configured: true})
	return true
}

// remove takes a configured address away. It reports false if there is none like it.
func (m *MgmtIPv6Sim) remove(address string, length int) bool {
	i := m.find(address)
	if i < 0 || !m.Addresses[i].Configured || m.Addresses[i].PrefixLen != length {
		return false
	}
	m.Addresses = slices.Delete(slices.Clone(m.Addresses), i, i+1)
	return true
}

var (
	cliNetworkIPv6RE        = regexp.MustCompile(`^(no )?network ipv6 (enable|address|gateway)(?: (\S+))?$`)
	cliNetworkIPv6AddressRE = regexp.MustCompile(`^([0-9A-Fa-f:]+)/(\d+)$`)
)

// networkIPv6 answers the commands "network ipv6 ...", which are FROM THE MANUAL of the
// gsm7252ps. ASSUMED: that they are answered with nothing, also to remove what is not
// configured, and that an address that is there already is refused.
func (f *CliFace) networkIPv6(no bool, what, argument string) string {
	m := &f.state.MgmtIPv6
	if f.state.ModelKey != "gsm7252ps" || f.mode() != "exec" {
		return cliInvalid
	}
	switch {
	case what == "enable" && argument == "":
		m.Enabled = !no
	case what == "gateway" && no && argument == "":
		m.Gateway = ""
	case what == "gateway" && !no:
		if a, err := netip.ParseAddr(argument); err != nil || !a.Is6() {
			return cliInvalid
		}
		m.Gateway = argument
	case what == "address" && no && argument == "": // ASSUMED: all of them
		m.Addresses = slices.DeleteFunc(slices.Clone(m.Addresses), func(a IPv6AddressSim) bool { return a.Configured })
	case what == "address":
		parts := cliNetworkIPv6AddressRE.FindStringSubmatch(argument)
		if parts == nil {
			return cliInvalid
		}
		length, _ := strconv.Atoi(parts[2])
		if no {
			m.remove(parts[1], length)
		} else if !m.add(parts[1], length) {
			return cliInvalid
		}
	default:
		return cliInvalid
	}
	return cliAccepted
}

type goaheadIPv6AddressListXML struct {
	Action  string `xml:"action,attr"`
	Entries []struct {
		InterfaceName string `xml:"interfaceName"`
		InterfaceType string `xml:"interfaceType"`
		InterfaceID   string `xml:"interfaceID"`
		Type          string `xml:"type"`
		Address       string `xml:"IPv6Address"`
		PrefixLength  int    `xml:"prefixLength"`
		EUI64Enable   string `xml:"EUI64Enable"`
	} `xml:"IPv6addressEntry"`
}

type goaheadIPv6GatewayListXML struct {
	Action  string `xml:"action,attr"`
	Entries []struct {
		InterfaceName string `xml:"interfaceName"`
		AddrType      string `xml:"addrType"`
		Address       string `xml:"IPv6Address"`
	} `xml:"GatewayEntry"`
}

func linkLocal(address string) bool {
	a, err := netip.ParseAddr(address)
	return err == nil && a.IsLinkLocalUnicast()
}

// applyGoAheadIPv6 does what the gs728tpp's page asks for, in the order of the request. The
// fields are those that the page's script sends. ASSUMED: that the switch refuses everything
// that this refuses, such as a second gateway beside the first.
func applyGoAheadIPv6(state *State, addresses []goaheadIPv6AddressListXML, gateways []goaheadIPv6GatewayListXML) error {
	m := &state.MgmtIPv6
	kind := func(address, local string) string {
		if linkLocal(address) {
			return local
		}
		return "2"
	}
	for _, list := range addresses {
		for _, e := range list.Entries {
			ok := e.InterfaceName == m.Interface && e.Type == kind(e.Address, "1")
			switch list.Action {
			case "set":
				ok = ok && e.InterfaceType == "3" && "VLAN"+e.InterfaceID == m.Interface && e.EUI64Enable == "2" && m.add(e.Address, e.PrefixLength)
			case "delete":
				ok = ok && m.remove(e.Address, e.PrefixLength)
			default:
				ok = false
			}
			if !ok {
				return fmt.Errorf("cannot %s the address %s", list.Action, e.Address)
			}
		}
	}
	for _, list := range gateways {
		for _, e := range list.Entries {
			ok := e.InterfaceName == m.Interface && e.AddrType == kind(e.Address, "3")
			switch list.Action {
			case "set":
				ok = ok && m.Gateway == ""
				if ok {
					m.Gateway = e.Address
				}
			case "delete":
				ok = ok && sameAddr(m.Gateway, e.Address)
				if ok {
					m.Gateway = ""
				}
			default:
				ok = false
			}
			if !ok {
				return fmt.Errorf("cannot %s the gateway %s", list.Action, e.Address)
			}
		}
	}
	return nil
}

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
// say about IPv6. The lines are those of the captures in fastpath/testdata/cli, where the gsm7252ps alone writes addresses in upper case. ASSUMED:
// "None" without DHCPv6, which is the word of NETGEAR's MIB, "Disabled" for what is off,
// and that nothing but the values changes then.
func (f *CliFace) renderNetworkIPv6() []string {
	m := f.state.MgmtIPv6
	written := strings.ToLower
	if f.state.ModelKey == "gsm7252ps" {
		written = strings.ToUpper
	}
	var lines []string
	add := func(label, value string) { // the captures have no space at the end
		lines = append(lines, strings.TrimRight(cliDotted(label, value), " "))
	}
	if f.usesIPManagementDialect() {
		if m.Interface == "" {
			return []string{"", "IPv6 Management Interface is not Configured."}
		}
		lines = append(lines, "")
		add("IPv6 Interface Status/Operational Mode", "Up")
		add("IPv6 Management Interface", m.Interface)
		for i, a := range m.Addresses {
			text := fmt.Sprintf("%s/%d", written(a.Address), a.PrefixLen)
			if a.Origin != "" {
				text += " [" + a.Origin + "]"
			}
			if i > 0 {
				lines = append(lines, strings.Repeat(" ", 48)+text)
				continue
			}
			add("IPv6 Prefix is ", text)
		}
		add("IPv6 Default Gateway", written(strings.Join(m.shownGateways(), "")))
		add("IPv6 Next Hop Interface", "")
		add("IPv6 Routing Mode", "Enabled")
		add("IPv6 Enable Mode", cliEnabled(m.Enabled))
		add("Address DHCP Mode", cliEnabled(m.DHCP))
		return lines
	}
	add("IPv6 Administrative Mode", cliEnabled(m.Enabled))
	for _, a := range m.Addresses {
		add("IPv6 Prefix is ", fmt.Sprintf("%s/%d", written(a.Address), a.PrefixLen))
	}
	for _, g := range m.shownGateways() {
		add("IPv6 Default Router", written(g))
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
// here. ASSUMED: 2 for off. The origin of an address that was configured is not known, so it is
// left empty.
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
	for _, g := range m.shownGateways() {
		fmt.Fprintf(&b, "<GatewayEntry>%s<addrType>2</addrType><IPv6Address>%s</IPv6Address></GatewayEntry>", name, xmlEscape(g))
	}
	b.WriteString("</IPv6GatewayList><IPv4InterfaceList type=\"section\"><ifEntry>" + name +
		"<IPAddr>" + state.Mgmt.Address + "</IPAddr><subnetMask>" + state.Mgmt.Netmask + "</subnetMask><owner>2</owner></ifEntry></IPv4InterfaceList>")
	return goAheadWcd(b.String())
}

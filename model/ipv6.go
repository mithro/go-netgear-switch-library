package model

// Values of [IPv6Address].Scope.
const (
	IPv6LinkLocal = "link-local"
	IPv6Global    = "global"
)

// Known values of [IPv6Address].Origin.
const (
	IPv6FromDHCP           = "dhcp"
	IPv6FromAutoconfigured = "autoconfigured"
)

// IPv6Address is one IPv6 address of a switch.
type IPv6Address struct {
	// Address is in the short lower-case form of RFC 5952, whatever the switch writes.
	Address string `json:"address"`
	// PrefixLen is the length of the prefix, 0 to 128.
	PrefixLen int `json:"prefix_len"`
	// Scope is [IPv6LinkLocal] or [IPv6Global], worked out from the address. A unique
	// local address (fd00::/8) is global, as in RFC 4193.
	Scope string `json:"scope"`
	// Origin is [IPv6FromDHCP], [IPv6FromAutoconfigured] or nil. Nil means that it is not
	// known, not that somebody configured the address.
	Origin *string `json:"origin"`
	// OriginText is what the switch itself says with the address, or nil if it says
	// nothing: the word in brackets behind it on the M4300 models, such as "DHCP", and
	// the number of the origin on the GS728TPP. It is given for unknown words too. A word in
	// brackets can be a state of the address and no origin, such as "TENT" for one that is
	// still being checked; only "DHCP" was seen.
	OriginText *string `json:"origin_text"`
}

// IPv6Config is the IPv6 side of a switch's management interface. A nil field was not
// shown by the switch.
type IPv6Config struct {
	// Enabled is whether IPv6 is on.
	Enabled *bool `json:"enabled"`
	// Interface is the management interface in the switch's own words, "vlan 5" or "VLAN5".
	// It is nil on the GSM7252PS and S3300: they have one management interface for IPv4 and
	// IPv6 and give no name for it, only the "Management VLAN ID", which is not read here.
	Interface *string `json:"interface"`
	// Addresses are all unicast addresses, in the order of the switch.
	Addresses []IPv6Address `json:"addresses"`
	// Gateways are the default routers, in the order of the switch, in the form of
	// RFC 5952. There can be several. Whether one was configured or learnt from a
	// router is not shown.
	Gateways []string `json:"gateways"`
	// DHCP is whether the switch asks for an address with DHCPv6.
	DHCP *bool `json:"dhcp"`
	// Autoconfig is whether it makes itself addresses from router advertisements.
	Autoconfig *bool `json:"autoconfig"`
}

// IPv6ChangeResult is what a change of the IPv6 side of the management interface did.
type IPv6ChangeResult struct {
	// Before is what the switch showed just before.
	Before IPv6Config `json:"before"`
	// After is what was read back. If Changed is false it is Before.
	After IPv6Config `json:"after"`
	// Changed is false if the switch was as asked already, so that nothing was sent.
	Changed bool `json:"changed"`
	// Warnings are sentences for a person: what is not known, what could be cut off, and
	// whether the change is saved.
	Warnings []string `json:"warnings"`
}

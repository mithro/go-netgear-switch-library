//go:build crosslang

package crosslang

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"maps"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// writeCase is one use of a write operation. Nothing here says what should
// happen: the test is that every combination of library and fake agrees.
type writeCase struct {
	name      string
	args      arguments
	protected []int
}

// writeOp is how one write operation is exercised.
type writeOp struct {
	// observe names the reads that show the operation's effect.
	observe []string
	// cases builds the uses for one model.
	cases func(f facts) []writeCase
}

// usual is the case that must work wherever the operation is supported: the
// first, or the first that is forced, since the table takes force for granted.
func (o writeOp) usual(f facts) writeCase {
	cases := o.cases(f)
	for _, c := range cases {
		if c.args["force"] == true && c.protected == nil {
			return c
		}
	}
	return cases[0]
}

// programCases are the cases of op that TestCLI and TestMCPResults run on one
// model and backend: all of them on the first model that has op over b, so that
// no argument can go astray in a program, and the usual one on the others,
// which TestWrites compares in full.
func programCases(m *model.SwitchModel, b model.Backend, op string) []writeCase {
	f := factsFor(m)
	usual := []writeCase{writeOps[op].usual(f)}
	switch first := firstWith(m, b, op); {
	case first && waitTools[op]:
		// Python's waits for a port that is not there until it times out.
		return slices.DeleteFunc(writeOps[op].cases(f), func(c writeCase) bool {
			return c.name != usual[0].name && c.name != "protected"
		})
	case first:
		return writeOps[op].cases(f)
	case waitTools[op] && supports(m, b, op):
		return nil
	}
	return usual
}

// facts are what a model's seed offers the cases to act on.
type facts struct {
	port    int
	poePort int // powers something, if any port does
	powers  bool
	noPort  int
	vlan    int // exists, and is not VLAN 1
	member  int // a port in vlan, or 0
	// vlanPort is port, or, if that is a trunk, one that is in VLAN 1 alone.
	vlanPort int
	// memberPort is a port in memberVLAN that is no trunk, or 0.
	memberPort, memberVLAN int
	trunkPort              int // or 0
	// pvidPort is vlanPort, or, if that is tagged in a VLAN, one that is not. It stays on
	// the GS305EP, whose web UI takes only a VLAN that the port is in.
	pvidPort   int
	taggedPort int // trunkPort, or, if there is none, a port that is tagged in a VLAN
	// and does not have vlan as its PVID, or 0
	freeVLAN  int
	collector string // configured already
	cert, key string
}

func factsFor(m *model.SwitchModel) facts {
	st := seedState(m.Key)
	f := facts{port: 2, poePort: 2, noPort: 999, freeVLAN: 777}
	for p := m.PortCount; p > 0; p-- {
		if poe := st.Poe[p]; poe != nil && poe.PowerMw > 0 {
			f.poePort, f.powers = p, true
		}
	}
	trunk := func(p int) bool { return st.SwitchportMode[p] == snmp.SwitchportModeTrunk }
	f.vlanPort = f.port
	for p := m.PortCount; p > 0; p-- {
		if trunk(p) {
			f.trunkPort = p
		} else if trunk(f.port) && st.Pvids[p] == 1 {
			f.vlanPort = p
		}
	}
	tagged := func(p int) bool {
		for _, vlan := range st.Vlans {
			if vlan.Member[p] && !vlan.Untagged[p] {
				return true
			}
		}
		return false
	}
	f.pvidPort, f.taggedPort = f.vlanPort, f.trunkPort
	for p := m.PortCount; p > 0; p-- {
		if m.Key != "gs305ep" && tagged(f.vlanPort) && !tagged(p) {
			f.pvidPort = p
		}
	}
	for _, id := range slices.Sorted(maps.Keys(st.Vlans)) {
		if id == 1 {
			continue
		}
		first := f.vlan == 0
		if first {
			f.vlan = id
		}
		for _, p := range slices.Sorted(maps.Keys(st.Vlans[id].Member)) {
			if p > m.PortCount {
				break
			}
			if first && f.member == 0 {
				f.member = p
			}
			if f.memberPort == 0 && !trunk(p) {
				f.memberPort, f.memberVLAN = p, id
			}
		}
	}
	if f.vlan == 0 {
		f.vlan = 2
	}
	for p := m.PortCount; p > 0 && f.trunkPort == 0; p-- {
		if tagged(p) && st.Pvids[p] != f.vlan {
			f.taggedPort = p
		}
	}
	f.collector = st.Syslog.Collectors[0].Host
	f.cert, f.key = testCertificate()
	return f
}

// testCertificate is made for the run: no key belongs in the repository.
var testCertificate = sync.OnceValues(func() (string, string) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		panic(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
})

// perPort adds, to a port operation's own cases, the ways any of them can be
// refused for the port: it is protected, or the switch has no such port.
func perPort(port, noPort int, disruptive arguments, cases ...writeCase) []writeCase {
	with := func(extra arguments) arguments {
		out := maps.Clone(disruptive)
		maps.Copy(out, extra)
		return out
	}
	for i := range cases {
		if _, ok := cases[i].args["port"]; !ok {
			cases[i].args["port"] = port
		}
	}
	return append(cases,
		writeCase{name: "protected", args: with(arguments{"port": port}), protected: []int{port}},
		writeCase{name: "protected-forced", args: with(arguments{"port": port, "force": true}), protected: []int{port}},
		writeCase{name: "no-such-port", args: with(arguments{"port": noPort})},
		writeCase{name: "port-zero", args: with(arguments{"port": 0})},
	)
}

var writeOps = map[string]writeOp{
	"set_port_enabled": {[]string{"get_ports"}, func(f facts) []writeCase {
		return perPort(f.port, f.noPort, arguments{"enabled": false},
			writeCase{name: "off", args: arguments{"enabled": false}},
			writeCase{name: "on", args: arguments{"enabled": true}},
		)
	}},
	"set_poe": {[]string{"get_poe", "get_poe_budget"}, func(f facts) []writeCase {
		return perPort(f.poePort, f.noPort, arguments{"on": false},
			writeCase{name: "off", args: arguments{"on": false}},
			writeCase{name: "on", args: arguments{"on": true}},
		)
	}},
	"cycle_poe": {[]string{"get_poe", "get_poe_budget"}, func(f facts) []writeCase {
		return perPort(f.poePort, f.noPort, arguments{}, writeCase{name: "cycle", args: arguments{}})
	}},
	"clear_poe_fault": {[]string{"get_poe", "get_poe_budget"}, func(f facts) []writeCase {
		return perPort(f.poePort, f.noPort, arguments{}, writeCase{name: "clear", args: arguments{}})
	}},
	"set_port_description": {[]string{"get_ports"}, func(f facts) []writeCase {
		return perPort(f.port, f.noPort, arguments{"description": "crosslang"},
			writeCase{name: "set", args: arguments{"description": "crosslang port"}},
			writeCase{name: "clear", args: arguments{"description": ""}},
			writeCase{name: "markup", args: arguments{"description": `a<b>&'c'`}},
			writeCase{name: "quote", args: arguments{"description": `say "hi"`}},
			writeCase{name: "not-ascii", args: arguments{"description": "Büro"}},
			writeCase{name: "newline", args: arguments{"description": "one\ntwo"}},
			writeCase{name: "too-long", args: arguments{"description": strings.Repeat("x", 300)}},
		)
	}},
	"set_port_speed": {[]string{"get_ports"}, func(f facts) []writeCase {
		speed := func(mbps int, full bool) arguments { return arguments{"mbps": mbps, "full_duplex": full} }
		return perPort(f.port, f.noPort, speed(100, true),
			writeCase{name: "auto", args: speed(0, false)},
			writeCase{name: "100-full", args: speed(100, true)},
			writeCase{name: "10-half", args: speed(10, false)},
			writeCase{name: "1000-full", args: speed(1000, true)},
			writeCase{name: "10000-full", args: speed(10000, true)},
			writeCase{name: "nonsense", args: speed(123, true)},
		)
	}},
	"set_flow_control": {[]string{"get_ports"}, func(f facts) []writeCase {
		return perPort(f.port, f.noPort, arguments{"enabled": true},
			writeCase{name: "on", args: arguments{"enabled": true}},
			writeCase{name: "off", args: arguments{"enabled": false}},
		)
	}},
	"set_pvid": {[]string{"get_pvids", "get_vlans"}, func(f facts) []writeCase {
		cases := perPort(f.pvidPort, f.noPort, arguments{"vlan": f.vlan},
			writeCase{name: "existing-vlan", args: arguments{"vlan": f.vlan}},
			writeCase{name: "vlan-1", args: arguments{"vlan": 1}},
			writeCase{name: "no-such-vlan", args: arguments{"vlan": f.freeVLAN}},
			writeCase{name: "vlan-0", args: arguments{"vlan": 0}},
			writeCase{name: "vlan-4095", args: arguments{"vlan": 4095}},
		)
		if f.taggedPort != 0 {
			cases = append(cases, writeCase{name: "trunk", args: arguments{"port": f.taggedPort, "vlan": f.vlan}})
		}
		return cases
	}},
	"set_vlan_membership": {[]string{"get_vlans", "get_pvids"}, func(f facts) []writeCase {
		member := func(vlan int, mode model.VlanMode) arguments {
			return arguments{"vlan": vlan, "mode": string(mode)}
		}
		cases := perPort(f.vlanPort, f.noPort, member(f.vlan, model.VlanTagged),
			writeCase{name: "tagged", args: member(f.vlan, model.VlanTagged)},
			writeCase{name: "untagged", args: member(f.vlan, model.VlanUntagged)},
			writeCase{name: "excluded", args: member(f.vlan, model.VlanExcluded)},
			writeCase{name: "excluded-from-vlan-1", args: member(1, model.VlanExcluded)},
			writeCase{name: "no-such-vlan", args: member(f.freeVLAN, model.VlanTagged)},
		)
		if f.memberPort != 0 {
			for _, mode := range []model.VlanMode{model.VlanTagged, model.VlanUntagged, model.VlanExcluded} {
				args := member(f.memberVLAN, mode)
				args["port"] = f.memberPort
				cases = append(cases, writeCase{name: "member-to-" + string(mode), args: args})
			}
		}
		if f.trunkPort != 0 {
			for _, mode := range []model.VlanMode{model.VlanTagged, model.VlanUntagged, model.VlanExcluded} {
				args := member(f.vlan, mode)
				args["port"] = f.trunkPort
				cases = append(cases, writeCase{name: "trunk-to-" + string(mode), args: args})
			}
		}
		return cases
	}},
	"create_vlan": {[]string{"get_vlans"}, func(f facts) []writeCase {
		vlan := func(id int, name string) arguments { return arguments{"vlan": id, "name": name} }
		return []writeCase{
			{name: "new", args: vlan(f.freeVLAN, "crosslang")},
			{name: "no-name", args: vlan(f.freeVLAN, "")},
			{name: "existing", args: vlan(f.vlan, "crosslang")},
			{name: "vlan-0", args: vlan(0, "crosslang")},
			{name: "vlan-4095", args: vlan(4095, "crosslang")},
			{name: "name-with-space", args: vlan(f.freeVLAN, "cross lang")},
			{name: "name-not-ascii", args: vlan(f.freeVLAN, "Büro")},
			{name: "name-too-long", args: vlan(f.freeVLAN, strings.Repeat("x", 300))},
		}
	}},
	"delete_vlan": {[]string{"get_vlans", "get_pvids"}, func(f facts) []writeCase {
		cases := []writeCase{
			{name: "existing", args: arguments{"vlan": f.vlan}},
			{name: "existing-forced", args: arguments{"vlan": f.vlan, "force": true}},
			{name: "no-such-vlan", args: arguments{"vlan": f.freeVLAN}},
			{name: "vlan-1", args: arguments{"vlan": 1, "force": true}},
		}
		if f.member != 0 {
			cases = append(cases, writeCase{name: "protected", args: arguments{"vlan": f.vlan}, protected: []int{f.member}})
		}
		return cases
	}},
	"set_mgmt_ip": {[]string{"get_mgmt_ip"}, func(facts) []writeCase {
		ip := func(address, netmask, gateway string, force bool) arguments {
			return arguments{"address": address, "netmask": netmask, "gateway": gateway, "force": force}
		}
		return []writeCase{
			{name: "forced", args: ip("192.0.2.10", "255.255.255.0", "192.0.2.1", true)},
			{name: "not-forced", args: ip("192.0.2.10", "255.255.255.0", "192.0.2.1", false)},
			{name: "bad-address", args: ip("not-an-address", "255.255.255.0", "192.0.2.1", true)},
			{name: "no-gateway", args: ip("192.0.2.10", "255.255.255.0", "", true)},
		}
	}},
	"set_hostname": {[]string{"get_hostname"}, func(facts) []writeCase {
		return []writeCase{
			{name: "set", args: arguments{"name": "crosslang-switch"}},
			{name: "empty", args: arguments{"name": ""}},
			{name: "space", args: arguments{"name": "cross lang"}},
			{name: "not-ascii", args: arguments{"name": "Büro"}},
			{name: "too-long", args: arguments{"name": strings.Repeat("x", 300)}},
		}
	}},
	"set_syslog_enabled": {[]string{"get_syslog"}, func(facts) []writeCase {
		return []writeCase{
			{name: "on", args: arguments{"enabled": true}},
			{name: "off", args: arguments{"enabled": false}},
		}
	}},
	"add_syslog_collector": {[]string{"get_syslog"}, func(f facts) []writeCase {
		add := func(host string, port, severity int) arguments {
			return arguments{"host": host, "port": port, "severity": severity}
		}
		return []writeCase{
			{name: "address", args: add("192.0.2.77", 514, 6)},
			{name: "other-port-and-severity", args: add("192.0.2.77", 1514, 3)},
			{name: "name", args: add("logs.example", 514, 6)},
			{name: "ipv6", args: add("2001:db8::1", 514, 6)},
			{name: "already-there", args: add(f.collector, 514, 6)},
			{name: "bad-severity", args: add("192.0.2.77", 514, 9)},
			{name: "bad-port", args: add("192.0.2.77", 70000, 6)},
			{name: "empty", args: add("", 514, 6)},
		}
	}},
	"remove_syslog_collector": {[]string{"get_syslog"}, func(f facts) []writeCase {
		return []writeCase{
			{name: "existing", args: arguments{"host": f.collector}},
			{name: "no-such-collector", args: arguments{"host": "192.0.2.99"}},
		}
	}},
	"upload_certificate": {nil, func(f facts) []writeCase {
		pair := func(cert, key string, force bool) arguments {
			return arguments{"cert_pem": cert, "key_pem": key, "force": force}
		}
		return []writeCase{
			{name: "forced", args: pair(f.cert, f.key, true)},
			{name: "not-forced", args: pair(f.cert, f.key, false)},
			{name: "bad-key", args: pair(f.cert, "not a key", true)},
			{name: "bad-cert", args: pair("not a certificate", f.key, true)},
		}
	}},
	"upload_certificate_scp": {nil, func(facts) []writeCase {
		scp := func(chain bool) arguments {
			return arguments{"scp_source": "certs@192.0.2.5", "scp_password": "scp-password", "remote_dir": "/staging", "chain": chain}
		}
		return []writeCase{{name: "server", args: scp(false)}, {name: "chain", args: scp(true)}}
	}},
}

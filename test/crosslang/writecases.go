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
)

// writeCase is one use of a write operation. Nothing here says what should
// happen: the test is that every combination of library and fake agrees.
type writeCase struct {
	name      string
	args      arguments
	protected []int
	// detail marks a case about an odd argument or a second way to a refusal.
	// Those run on one model of each class for each backend (see TestWrites);
	// the others run on every model.
	detail bool
}

// writeOp is how one write operation is exercised.
type writeOp struct {
	// observe names the reads that show the operation's effect.
	observe []string
	// cases builds the uses for one model.
	cases func(f facts) []writeCase
}

// usual are the arguments of the one case that the CLI and MCP tests run: the
// first, or the one that is forced, since the table takes force for granted.
func (o writeOp) usual(f facts) arguments {
	cases := o.cases(f)
	for _, c := range cases {
		if c.args["force"] == true {
			return c.args
		}
	}
	return cases[0].args
}

// facts are what a model's seed offers the cases to act on.
type facts struct {
	port       int
	poePort    int // powers something, if any port does
	powers     bool
	noPort     int
	vlan       int // exists, and is not VLAN 1
	memberPort int // a member of vlan, or 0
	freeVLAN   int
	collector  string // configured already
	cert, key  string
}

func factsFor(m *model.SwitchModel) facts {
	st := seedState(m.Key)
	f := facts{port: 2, poePort: 2, noPort: 999, vlan: 2, freeVLAN: 777}
	for p := m.PortCount; p > 0; p-- {
		if poe := st.Poe[p]; poe != nil && poe.PowerMw > 0 {
			f.poePort, f.powers = p, true
		}
	}
	ids := slices.Sorted(maps.Keys(st.Vlans))
	for _, id := range ids {
		if id != 1 {
			f.vlan = id
			for _, p := range slices.Sorted(maps.Keys(st.Vlans[id].Member)) {
				if p <= m.PortCount {
					f.memberPort = p
					break
				}
			}
			break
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
		writeCase{name: "protected-forced", detail: true, args: with(arguments{"port": port, "force": true}), protected: []int{port}},
		writeCase{name: "no-such-port", args: with(arguments{"port": noPort})},
		writeCase{name: "port-zero", detail: true, args: with(arguments{"port": 0})},
	)
}

var writeOps = map[string]writeOp{
	"set_port_enabled": {[]string{"get_ports"}, func(f facts) []writeCase {
		return perPort(f.port, f.noPort, arguments{"enabled": false},
			writeCase{name: "off", args: arguments{"enabled": false}},
			writeCase{name: "on", args: arguments{"enabled": true}},
		)
	}},
	"set_poe": {[]string{"get_poe"}, func(f facts) []writeCase {
		return perPort(f.poePort, f.noPort, arguments{"on": false},
			writeCase{name: "off", args: arguments{"on": false}},
			writeCase{name: "on", args: arguments{"on": true}},
		)
	}},
	"cycle_poe": {[]string{"get_poe"}, func(f facts) []writeCase {
		return perPort(f.poePort, f.noPort, arguments{}, writeCase{name: "cycle", args: arguments{}})
	}},
	"clear_poe_fault": {[]string{"get_poe"}, func(f facts) []writeCase {
		return perPort(f.poePort, f.noPort, arguments{}, writeCase{name: "clear", args: arguments{}})
	}},
	"set_port_description": {[]string{"get_ports"}, func(f facts) []writeCase {
		return perPort(f.port, f.noPort, arguments{"description": "crosslang"},
			writeCase{name: "set", args: arguments{"description": "crosslang port"}},
			writeCase{name: "clear", args: arguments{"description": ""}},
			writeCase{name: "markup", detail: true, args: arguments{"description": `a<b>&'c'`}},
			writeCase{name: "quote", detail: true, args: arguments{"description": `say "hi"`}},
			writeCase{name: "not-ascii", detail: true, args: arguments{"description": "Büro"}},
			writeCase{name: "newline", detail: true, args: arguments{"description": "one\ntwo"}},
			writeCase{name: "too-long", detail: true, args: arguments{"description": strings.Repeat("x", 300)}},
		)
	}},
	"set_port_speed": {[]string{"get_ports"}, func(f facts) []writeCase {
		speed := func(mbps int, full bool) arguments { return arguments{"mbps": mbps, "full_duplex": full} }
		return perPort(f.port, f.noPort, speed(100, true),
			writeCase{name: "auto", args: speed(0, false)},
			writeCase{name: "100-full", args: speed(100, true)},
			writeCase{name: "10-half", detail: true, args: speed(10, false)},
			writeCase{name: "1000-full", detail: true, args: speed(1000, true)},
			writeCase{name: "10000-full", detail: true, args: speed(10000, true)},
			writeCase{name: "nonsense", detail: true, args: speed(123, true)},
		)
	}},
	"set_flow_control": {[]string{"get_ports"}, func(f facts) []writeCase {
		return perPort(f.port, f.noPort, arguments{"enabled": true},
			writeCase{name: "on", args: arguments{"enabled": true}},
			writeCase{name: "off", args: arguments{"enabled": false}},
		)
	}},
	"set_pvid": {[]string{"get_pvids", "get_vlans"}, func(f facts) []writeCase {
		return perPort(f.port, f.noPort, arguments{"vlan": f.vlan},
			writeCase{name: "existing-vlan", args: arguments{"vlan": f.vlan}},
			writeCase{name: "vlan-1", detail: true, args: arguments{"vlan": 1}},
			writeCase{name: "no-such-vlan", args: arguments{"vlan": f.freeVLAN}},
			writeCase{name: "vlan-0", detail: true, args: arguments{"vlan": 0}},
			writeCase{name: "vlan-4095", detail: true, args: arguments{"vlan": 4095}},
		)
	}},
	"set_vlan_membership": {[]string{"get_vlans", "get_pvids"}, func(f facts) []writeCase {
		member := func(vlan int, mode model.VlanMode) arguments {
			return arguments{"vlan": vlan, "mode": string(mode)}
		}
		cases := perPort(f.port, f.noPort, member(f.vlan, model.VlanTagged),
			writeCase{name: "tagged", args: member(f.vlan, model.VlanTagged)},
			writeCase{name: "untagged", args: member(f.vlan, model.VlanUntagged)},
			writeCase{name: "excluded", args: member(f.vlan, model.VlanExcluded)},
			writeCase{name: "excluded-from-vlan-1", detail: true, args: member(1, model.VlanExcluded)},
			writeCase{name: "no-such-vlan", args: member(f.freeVLAN, model.VlanTagged)},
		)
		if f.memberPort != 0 {
			for _, mode := range []model.VlanMode{model.VlanTagged, model.VlanUntagged, model.VlanExcluded} {
				args := member(f.vlan, mode)
				args["port"] = f.memberPort
				cases = append(cases, writeCase{name: "member-to-" + string(mode), args: args})
			}
		}
		return cases
	}},
	"create_vlan": {[]string{"get_vlans"}, func(f facts) []writeCase {
		vlan := func(id int, name string) arguments { return arguments{"vlan": id, "name": name} }
		return []writeCase{
			{name: "new", args: vlan(f.freeVLAN, "crosslang")},
			{name: "no-name", detail: true, args: vlan(f.freeVLAN, "")},
			{name: "existing", args: vlan(f.vlan, "crosslang")},
			{name: "vlan-0", detail: true, args: vlan(0, "crosslang")},
			{name: "vlan-4095", detail: true, args: vlan(4095, "crosslang")},
			{name: "name-with-space", detail: true, args: vlan(f.freeVLAN, "cross lang")},
			{name: "name-not-ascii", detail: true, args: vlan(f.freeVLAN, "Büro")},
			{name: "name-too-long", detail: true, args: vlan(f.freeVLAN, strings.Repeat("x", 300))},
		}
	}},
	"delete_vlan": {[]string{"get_vlans", "get_pvids"}, func(f facts) []writeCase {
		cases := []writeCase{
			{name: "existing", args: arguments{"vlan": f.vlan}},
			{name: "existing-forced", args: arguments{"vlan": f.vlan, "force": true}},
			{name: "no-such-vlan", args: arguments{"vlan": f.freeVLAN}},
			{name: "vlan-1", detail: true, args: arguments{"vlan": 1, "force": true}},
		}
		if f.memberPort != 0 {
			cases = append(cases, writeCase{name: "protected", args: arguments{"vlan": f.vlan}, protected: []int{f.memberPort}})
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
			{name: "bad-address", detail: true, args: ip("not-an-address", "255.255.255.0", "192.0.2.1", true)},
			{name: "no-gateway", detail: true, args: ip("192.0.2.10", "255.255.255.0", "", true)},
		}
	}},
	"set_hostname": {[]string{"get_hostname"}, func(facts) []writeCase {
		return []writeCase{
			{name: "set", args: arguments{"name": "crosslang-switch"}},
			{name: "empty", detail: true, args: arguments{"name": ""}},
			{name: "space", detail: true, args: arguments{"name": "cross lang"}},
			{name: "not-ascii", detail: true, args: arguments{"name": "Büro"}},
			{name: "too-long", detail: true, args: arguments{"name": strings.Repeat("x", 300)}},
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
			{name: "other-port-and-severity", detail: true, args: add("192.0.2.77", 1514, 3)},
			{name: "name", detail: true, args: add("logs.example", 514, 6)},
			{name: "ipv6", detail: true, args: add("2001:db8::1", 514, 6)},
			{name: "already-there", detail: true, args: add(f.collector, 514, 6)},
			{name: "bad-severity", detail: true, args: add("192.0.2.77", 514, 9)},
			{name: "bad-port", detail: true, args: add("192.0.2.77", 70000, 6)},
			{name: "empty", detail: true, args: add("", 514, 6)},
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
			{name: "bad-key", detail: true, args: pair(f.cert, "not a key", true)},
			{name: "bad-cert", detail: true, args: pair("not a certificate", f.key, true)},
		}
	}},
	"upload_certificate_scp": {nil, func(facts) []writeCase {
		scp := func(chain bool) arguments {
			return arguments{"scp_source": "certs@192.0.2.5", "scp_password": "scp-password", "remote_dir": "/staging", "chain": chain}
		}
		return []writeCase{{name: "server", args: scp(false)}, {name: "chain", args: scp(true)}}
	}},
}

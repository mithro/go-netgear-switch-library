package main

import (
	"fmt"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
)

// operations names the library's operation of each command that uses a backend and does
// one thing only.
var operations = map[string]string{
	"gngsw ports": "get_ports", "gngsw stats": "get_stats", "gngsw vlans": "get_vlans", "gngsw pvids": "get_pvids",
	"gngsw lldp": "get_lldp", "gngsw macs": "get_macs", "gngsw sensors": "get_sensors", "gngsw poe-budget": "get_poe_budget",
	"gngsw users": "get_users", "gngsw services": "get_services", "gngsw events": "get_event_log", "gngsw nsdp-device": "nsdp_device",
	"gngsw ip": "get_mgmt_ip", "gngsw ip6": "get_ipv6_config", "gngsw hostname": "get_hostname", "gngsw syslog": "get_syslog", "gngsw poe": "get_poe",
	"gngsw set-poe-config": "set_poe_config", "gngsw port": "set_port_enabled", "gngsw describe": "set_port_description",
	"gngsw speed": "set_port_speed", "gngsw flow-control": "set_flow_control", "gngsw set-service": "set_service",
	"gngsw ssh-host-key-status": "get_ssh_host_key_status", "gngsw generate-ssh-host-key": "generate_ssh_host_key",
	"gngsw delete-ssh-host-key": "delete_ssh_host_key", "gngsw https-certificate-status": "get_https_certificate_status",
	"gngsw generate-https-certificate": "generate_https_certificate", "gngsw delete-https-certificate": "delete_https_certificate",
	"gngsw save-config": "save_config", "gngsw cycle-poe": "cycle_poe", "gngsw clear-poe-fault": "clear_poe_fault",
	"gngsw upload-certificate": "upload_certificate", "gngsw upload-certificate-scp": "upload_certificate_scp",
	"gngsw upload-ssh-host-key-scp": "upload_ssh_host_key_scp",
	"gngsw pvid":                    "set_pvid", "gngsw vlan set": "set_vlan_membership", "gngsw vlan create": "create_vlan",
	"gngsw vlan delete": "delete_vlan", "gngsw ip set": "set_mgmt_ip", "gngsw ip6 set": "set_ipv6_enabled", "gngsw ip6 add": "set_ipv6_address",
	"gngsw ip6 del": "delete_ipv6_address", "gngsw ip6 gateway": "set_ipv6_gateway", "gngsw ip6 del-gateway": "delete_ipv6_gateway",
	"gngsw hostname set": "set_hostname",
	"gngsw syslog set":   "set_syslog_enabled", "gngsw syslog add": "add_syslog_collector", "gngsw syslog remove": "remove_syslog_collector",
	"gngsw snmp-access": "get_snmp_access", "gngsw snmp-community add": "add_snmp_community",
	"gngsw snmp-community change": "change_snmp_community", "gngsw snmp-community remove": "remove_snmp_community",
}

// remarkOnLogin says on standard error what the login of this command does to the switch,
// what a pin does not protect in it, and which of the pins given as flags it does not
// check. Pins from the inventory are for all commands, so the last is not said of them.
func (cc *cmdContext) remarkOnLogin(sw *netgearswitch.Switch) {
	if cc.command == "gngsw record" {
		return // it uses several backends, checks every pin, and says all this in its plan
	}
	backend := cc.uses
	if backend == "" {
		var err error
		if backend, err = sw.ResolveBackend(); err != nil {
			return // the command itself says so
		}
	}
	if op, ok := operations[cc.command]; ok {
		if cc.uses == "" && sw.RequireNamedBackend(op) != nil {
			return // so is this
		}
		if can, err := capabilities.ForKey(sw.Model().Key, backend, op); err == nil && !can.Supported() {
			return // it is refused before anything is sent
		}
	}
	if !cc.flags.noCredentials {
		if warning := sw.LoginWarning(backend); warning != "" {
			say(cc.app.Stderr, "warning: ", warning)
		}
		if warning := sw.PinWarning(backend); warning != "" {
			say(cc.app.Stderr, "warning: ", warning)
			return
		}
	}
	if cc.flags.https != nil && backend != netgearswitch.BackendHTTP {
		say(cc.app.Stderr, "note: ", fmt.Sprintf("--https changes nothing here: this command uses %s, not the web UI", backend))
	}
	for _, port := range []struct {
		flag  string
		given int
		of    netgearswitch.Backend
	}{{"--ssh-port", cc.flags.sshPort, netgearswitch.BackendSSH}, {"--telnet-port", cc.flags.telnetPort, netgearswitch.BackendTelnet}} {
		if port.given != 0 && backend != port.of {
			say(cc.app.Stderr, "note: ", fmt.Sprintf("%s changes nothing here: this command uses %s", port.flag, backend))
		}
	}
	for _, pin := range []struct {
		flag, what string
		given      []string
		checked    bool
	}{
		{"--ssh-host-key-sha256", "SSH", cc.flags.sshHostKeys, backend == netgearswitch.BackendSSH || operations[cc.command] == "upload_ssh_host_key_scp"},
		// upload-ssh-host-key-scp compares the new key with it, and upload-certificate-scp the
		// new certificate with the next one.
		{"--https-certificate-sha256", "HTTPS", cc.flags.httpsCertificates, backend == netgearswitch.BackendHTTP || operations[cc.command] == "upload_certificate_scp"},
	} {
		if len(pin.given) > 0 && !pin.checked {
			say(cc.app.Stderr, "note: ", fmt.Sprintf("%s is not checked: this command uses %s, not %s", pin.flag, backend, pin.what))
		}
	}
}

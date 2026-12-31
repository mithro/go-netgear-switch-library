// Command gngsw-mcp is a Model Context Protocol server that lets an AI
// assistant read NETGEAR switches and, if allowed, configure them.
//
// Usage:
//
//	gngsw-mcp [flags]
//
// # Flags
//
//	-transport NAME   stdio or streamable-http (default stdio)
//	-host ADDRESS     address to listen on for streamable-http (default 127.0.0.1)
//	-port PORT        TCP port for streamable-http (default 8000)
//
// The environment variables NGSW_MCP_TRANSPORT, NGSW_MCP_HOST and NGSW_MCP_PORT
// set the same things; a flag wins.
//
// With stdio the client starts the server itself. A typical client
// configuration is:
//
//	{
//	  "mcpServers": {
//	    "netgear-switch": {
//	      "command": "gngsw-mcp",
//	      "env": {"NGSW_INVENTORY": "/etc/switches.toml"}
//	    }
//	  }
//	}
//
// With streamable-http the endpoint is http://HOST:PORT/mcp. It has no
// authentication: anyone who can reach the port can use every tool, and can have
// the server's credentials sent to an address of their choice. Keep it on the
// loopback address, or behind something that checks who is calling. On any other
// address the server prints a warning when it starts, and an empty -host is
// refused.
//
// Requests that a browser sends for a page of another site are refused. On a
// loopback address that keeps web pages out. On any other address it does not
// stop DNS rebinding, by which a web page can still reach the server through a
// browser that can.
//
// A session whose client sends nothing for an hour is ended, even if the client
// is still connected. The client must then start a new one.
//
// # Choosing a switch
//
// Tools take either switch, a name from the inventory file, or host and model.
// The inventory is the file in NGSW_INVENTORY, or the tool's config argument;
// its format is described in the documentation of the netgearswitch package.
// The SNMP communities can also come from NGSW_COMMUNITY and
// NGSW_WRITE_COMMUNITY. The admin password is the tool's http_password argument or
// http.password in the inventory. It serves the web UI, SSH, telnet and NSDP
// writes.
//
// The web UI is used over plain HTTP except on the M4300-16X. On the GSM7252PS, S3300 and
// M4300-24X the inventory's https.use = true asks for HTTPS, and the environment variable
// NGSW_HTTPS (true or false) does so for every switch and wins. The web UI of a switch that
// cannot do what it says is then refused, and the rest works. No tool argument changes it.
// Nobody has tried HTTPS on these three. Without a pinned certificate, whatever answers at
// the switch's address gets the password, and with upload_certificate the private key: set
// https.certificate_sha256 in the inventory.
//
// If the inventory pins an SSH host key or an HTTPS certificate, a tool that goes over SSH
// or a web UI used over HTTPS sends nothing to anything else. Over telnet, a web UI over
// plain HTTP, SNMP and NSDP nothing is checked, and this server does NOT say so,
// where gngsw warns that the password goes out unprotected. Choose the backend with that
// in mind.
//
// On the S3300 (gsm7228ps) every login to the web UI makes the switch save its running
// configuration, so with backend "http" even a read makes unsaved changes permanent, and
// upload_certificate always logs in there. The descriptions of the backend argument and of
// upload_certificate say so. No tool uses the web UI of an S3300 otherwise.
//
// The backend "console" is the serial port of the switch. It works only for a switch
// whose entry in NGSW_INVENTORY has console.device. No tool argument names a port, nor an
// inventory with one, so that a model cannot type into any device or address. The console
// is never a default, takes some seconds, and is refused while somebody is logged in
// there. After a change its result has "warnings": the console was logged out, which by
// NETGEAR's help loses unsaved changes, and nobody has tried what that means. They also
// say if it may still be logged in; after a read only the server's log does.
//
// Prefer the inventory: what a tool gets as an argument, such as community,
// http_password, scp_password or key_pem, has been seen by the model that wrote the
// call and by whatever keeps a record of it.
//
// # Tools
//
// Always available:
//
//	list_switches, get_support, identify, snapshot, get_device, get_event_log,
//	get_hostname, get_https_certificate, get_https_certificate_status, get_ipv6_config, get_lldp,
//	get_macs, get_mgmt_ip, get_poe, get_poe_budget, get_ports, get_pvids, get_sensors, get_services,
//	get_snmp_access, get_ssh_host_key, get_ssh_host_key_status, get_stats, get_syslog,
//	get_users, get_vlans
//
// Available only if NGSW_MCP_ALLOW_WRITES is 1, true, yes or on:
//
//	add_syslog_collector, change_snmp_community, clear_poe_fault, create_vlan, cycle_poe,
//	delete_https_certificate, delete_ipv6_address, delete_ipv6_gateway, delete_ssh_host_key,
//	delete_vlan, generate_https_certificate, generate_ssh_host_key, remove_snmp_community,
//	remove_syslog_collector, save_config, set_flow_control, set_hostname,
//	set_ipv6_address, set_ipv6_enabled, set_ipv6_gateway, set_mgmt_ip, set_poe, set_poe_config, set_port_description, set_port_enabled,
//	set_port_speed, set_pvid, set_service, set_syslog_enabled, set_vlan_membership,
//	upload_certificate, upload_certificate_scp, upload_ssh_host_key_scp
//
// Writes follow the protected-port rules of the netgearswitch package; the force argument
// overrides them. set_pvid and set_vlan_membership also need it for a trunk port over
// ssh, telnet and the console on the M4300s and S3300, since they can take the port out
// of its other VLANs there; their descriptions say which trunks are recognised. The
// server does not ask for confirmation. That is up to the client.
//
// An SSH host key or HTTPS certificate that the inventory pins is checked before the
// password is sent. No argument sets or skips that. A client that gives host, model and
// a password itself does not use the inventory, nor its pins.
//
// get_https_certificate and get_ssh_host_key show what a switch presents to whoever
// connects. They log in nowhere and check nothing. They take only switch, a name
// from the inventory in NGSW_INVENTORY, so that a client cannot use them to scan
// other addresses or ports. An error from them means that nothing is known, not
// that there is no certificate or key, or that the service is off.
//
// On a GS728TPP get_poe over SNMP takes about 45 seconds, because the switch
// answers slowly. That is longer than some clients wait, so raise the client's
// timeout or pass backend "http".
//
// A tool returns the same JSON as "gngsw --json". An operation the switch or
// backend does not support returns an object with "unsupported", "op" and
// "detail" in place of the data; one this library does not implement has
// "not_implemented", and any other failure "error".
//
// set_service needs force to turn off the service it goes over itself, or the last one
// that lets anybody in, as far as the switch says. With NGSW_HTTPS, or https.use in the
// inventory, that also goes for what these chose, HTTP or HTTPS. The check and the
// command are two steps, so two calls at once that turn off each other's service can lock
// everybody out. Its commands come from NETGEAR's manuals and nobody has recorded them on
// a switch.
//
// set_ipv6_enabled, set_ipv6_address, delete_ipv6_address, set_ipv6_gateway and
// delete_ipv6_gateway need force for what the server's own connection needs. On a
// console, or through a tunnel, that is not known, and a warning says so. They work with
// "backend" ssh, telnet or console on the GSM7252PS, and, but for the first, http on the
// GS728TPP.
//
// get_snmp_access gives the length of a community's name but never the name, which is a
// secret, and no tool adds a community, since the name would be in the call. Use
// "gngsw snmp-access --show-names" and "gngsw snmp-community add" for these.
// change_snmp_community and remove_snmp_community take the position. They need force
// for what could end the access over SNMP, and to give more access than before. What they
// remove, this server cannot put back. The three work over SNMP, and with "backend" ssh,
// telnet or console on the GSM7252PS and M4300s. Nobody has tried them on a real switch.
//
// generate_ssh_host_key and delete_ssh_host_key work over telnet or the console, with SSH
// off. upload_ssh_host_key_scp works over the same two, and turns SSH off and on again itself.
// It makes the switch fetch a key of the user's own from an SCP server. It takes the public
// key only, so that the private one is in no call. Logging in with a key is not supported.
//
// generate_https_certificate and delete_https_certificate work over ssh, telnet and the
// console. The switch's own certificate is weak and ends after a year, so
// upload_certificate_scp is better. Nobody has tried them on a real switch.
//
// save_config saves everything that is running, also changes made by others. It works
// over SNMP on the GSM7252PS and S3300, and with "backend" ssh, telnet or console on
// these and the M4300s (S3300: no ssh). Its "ok" is true only if the switch was seen to
// save, which over the command line only its log shows, and only on an S3300 as far as is
// known; "said" has its answer. So on the others "outcome" is normally "not_confirmed",
// which is no failure (that has "error"), and saving again shows nothing more. On an
// S3300 it may show nothing more either, since only the saves of web logins were seen in
// its log. "unconfirmed" says why. With "also_said" the switch said something that puts
// the save in doubt, so it may have failed. That the S3300 has the command is assumed.
// Nobody has yet restarted a switch to check the saved configuration.
//
// # Stopping
//
// On SIGINT or SIGTERM a write that is running may go on for up to 80 seconds. One
// that puts something back when it is cut short, which are cycle_poe,
// clear_poe_fault, upload_certificate_scp and upload_ssh_host_key_scp, is cancelled after 10
// seconds, and gets up to 75 seconds more to put PoE, HTTPS or SSH back on. A certificate copy that is
// still under way 20 seconds into those is given up, and HTTPS turned on over a new
// connection, perhaps while the switch still copies. After a host key's copy that is given up,
// SSH stays off. All of this ends within
// the 90 seconds that systemd waits by default. New writes are refused meanwhile. A
// second signal stops the server at once.
//
// When the client hangs up, a write may go on for up to 3 minutes. It is then
// cancelled, and gets the 75 seconds if it has something to put back. If the client
// cancels a request, its write is cancelled at once, and also gets time to clean up; a
// certificate copy may then go on for 2 minutes before HTTPS is turned on again.
//
// # An error in Go 1.26 and 1.27
//
// Programs built with Go 1.26 or 1.27 can stand still for a minute or two, seldom
// (https://go.dev/issue/81759). This server keeps a timer running that limits it to about
// a tenth of a second. That was tested on Linux; by the issue's comments it should help on
// other systems too.
package main

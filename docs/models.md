# The models

One section for each supported model: what to look out for, what works over which protocol,
and what was measured on a real one.

## Before you change something

**A change can be lost at a restart.** The M4300s, GSM7252PS and S3300 forget what was not
saved. Saving keeps everything that is in the running configuration, also what others changed.

| Model | How to save |
|---|---|
| GSM7252PS, S3300 | `save_config`, over SNMP. Both accepted this request from another program, but nobody has checked with a restart, or run this library's own on a real one. Over the command line too, as on the M4300s |
| S3300 | besides, every login to its web UI saves, see [WEB-2](hardware-findings.md#web-2-2026-12-30-a-login-to-the-s3300s-web-ui-saves-the-configuration) |
| M4300-24X, M4300-16X | `save_config` over SSH, telnet or the console, which has to be named: `--backend ssh`. Nobody has recorded what a switch answers, so it is reported as not confirmed, see [SAVE-2](hardware-findings.md#save-2-open-saving-the-configuration-with-write-memory) |
| GS728TPP | not with this library. INFERRED from one change of its IPv6 address: it saves a change at once, see [IPV6-1](hardware-findings.md#ipv6-1-open-the-ipv6-management-address). Nobody has checked with a restart |
| GS110EMX, GS305EP, GS105PE | no way to save is known here, nor whether a change needs it |
| M7300, XS748T | not with this library. Nothing is known |

There is one more: `upload_certificate_scp`, on the GSM7252PS and both M4300s, saves everything
as part of its work.

**Some changes are refused unless you force them,** with `Write.Force` in Go, `--force` for
`gngsw`, and `force` in the MCP tools:

- What would disturb a protected port. **None is protected until you name it,** so name your
  uplink: `WithProtectedPorts`, or `protected_ports` in the inventory.
- Over SSH, telnet and the console on the M4300s and S3300, the PVID or VLAN membership of a trunk, because
  it can take the port out of its other VLANs. Not every trunk is recognised. SNMP, the default,
  leaves the port's other tagged VLANs alone, so a trunk needs no `Force` there.
- Always: the management address, uploading a certificate, deleting an SSH host key or the
  HTTPS certificate, and deleting a VLAN over NSDP. Each can cut you off, or cannot be undone.
- Turning off the service that the call itself uses, or the last one that lets anybody in, and
  generating a host key or certificate on a stack.
- Generating an HTTPS certificate on the switch while it has one, while HTTPS is on, or if one is
  pinned.
- An SNMP community that this program uses, and the last one that can write. Over SNMP, the one that
  the change itself goes out with is refused with `Force` too, and so is every change if the switch
  hides the names; the command line can change the first. Over MCP, giving more access with a
  community needs `force` as well.

**`set_service`, `generate_ssh_host_key`, `delete_ssh_host_key`, `upload_ssh_host_key_scp`,
`generate_https_certificate`, `delete_https_certificate` and the operations on SNMP access were never tried on a real switch.** They follow NETGEAR's manuals and MIB. Have a serial
console at hand.

**The speed and flow control of a port over SNMP** were not tried on a real switch either. SNMP
is the default of the M4300s, GSM7252PS and S3300, so there such a change is refused until you
name a backend: `--backend` for `gngsw`, `backend` in the MCP tools, `Write.Backend` or
`WithBackend` in Go.

**Nothing listed here restarts the switch.** Only `Writer.Reboot` in the packages `fastpath` and
`webui` does.

## The serial console

On the GSM7252PS, both M4300s and the S3300, whatever works over SSH or telnet also works over
the serial console. The tables below leave it out, since it is never chosen by itself:

    gngsw --model m4300-16x --backend console --console /dev/ttyUSB0 ports

`NGSW_CONSOLE`, or `console.device` in the inventory, can name it too; in Go it is `WithConsole`.
The MCP server uses only the inventory's.

**No console of a real switch was ever recorded or tried.** All of this is assumed from telnet
and from NETGEAR's manuals. [CONSOLE-1](hardware-findings.md#console-1-open-the-serial-console)
says which parts, and what to record.

- **Nothing checks which switch it is.** A cable in the wrong port is another switch.
- **Speed:** 115200 baud, 8N1, without flow control. NETGEAR says that some older switches have
  9600 and that it is printed next to the port. The GSM7252PS may be one: then use
  `--console-baud 9600`.
- **The S3300's port** is for NETGEAR's own support and needs a special adapter, going by an
  excerpt of its hardware guide.
- **One user at a time.** The port is locked while it is used, and one that another program has
  locked is refused. No lock file `/var/lock/LCK..NAME` is left: a program that looks only for
  that finds the port taken when it opens it, or, as root, not at all. If somebody is logged in, that is an error, unless you give
  `--console-use-open-session`. In a configuration mode it always is.
- **Before the login** the program listens, and types nothing while something is printed. It
  deletes a line that somebody left half typed. The password goes only to the password prompt.
- **Not while the switch starts.** A silent moment of a start cannot be told from a console
  that waits. The keys can then stop the automatic boot or choose from a boot menu.
- **At the end it logs out,** answers "no" if the switch asks whether to save, and warns if the
  logout did not work, or if nothing was typed because a restart had been confirmed. If the program is killed, the console stays logged in, for 5 minutes by
  the manual's default.

- **After a change, look again.** NETGEAR's help for the logout says "Any unsaved changes are
  lost". It may mean only what a restart loses anyway, but nobody has tried it. So `gngsw`
  warns after each change over the console, and the MCP server has it in `warnings`: read the
  setting back with another command, then use `save-config` if it is to stay. In Go,
  `Switch.LogoutWarning` has the text, and `SaveConfig` before `Close` saves in the same session.

A console on another machine:

| Way | Works |
|---|---|
| ser2net with the accepter `tcp`: `--console tcp://HOST:PORT` | yes. The password goes over the network unencrypted, and anybody who reaches that port can use the console |
| the same through SSH: `ssh -L 2001:localhost:2001 HOST`, then `--console tcp://localhost:2001` | yes, encrypted |
| ser2net with `telnet`, also with RFC 2217 | no. This is noticed and refused: use another port with `tcp` |
| only SSH to that machine, without ser2net | run `gngsw` there; or `socat` makes a local terminal of it: `socat pty,raw,echo=0,link=$HOME/console exec:"ssh HOST socat - /dev/ttyUSB0,raw,echo=0,b115200"`. This was not tried. The lock is then on the local one only |

The speed of a console server's port is set there, and `--console-baud` is refused.

For ser2net 4, in `ser2net.yaml`, for this machine alone and the tunnel above:

```yaml
connection: &switch1
    accepter: tcp,127.0.0.1,2001
    connector: serialdev,/dev/ttyUSB0,115200n81,local
    options:
      kickolduser: false
      max-connections: 1
```

ser2net 4.6.4 took this, with a simulated switch on a pseudo-terminal in place of `/dev/ttyUSB0`.
Leave `kickolduser` off: with it a second user cuts off the first, whose session stays logged
in for the second. The file that Debian installs turns it on for its examples. Leave
`max-connections` at 1, or two people type into one session. Both are ser2net's own defaults.

## How to read this page

- The tables are written by `go generate ./capabilities` from the code. The text around
  them is written by hand; the generator leaves it alone.
- **Measured** means on a real switch, by the
  [Python project](https://github.com/mithro/python-netgear-switch-library) unless it says
  otherwise. What this library itself has done on real switches is under
  [Status](../README.md#status).
- An operation in a table is one that the library implements. That does not mean that it was
  tried on a real switch.
- `*`: `gngsw support MODEL` and `go doc ./capabilities` say what to know about it.
- **General mode** is one of the switch's port modes, beside access and trunk: the port then
  follows VLAN lists of its own, which usually hold only VLAN 1.
- **Login scheme** is how the web UI takes the password, as package `webui` calls it. You need
  it only to work on the library.
- **Recording still missing** names what `gngsw record` can still get by reading only. See
  [recording.md](recording.md) first: a web login can save the configuration, and some
  passwords go unencrypted. No model has been recorded with it yet.
- [hardware-findings.md](hardware-findings.md) has the evidence, and all that is still open.

A name in the column "Operations" is that of a method: `get_poe` is `Switch.GetPoE`. The
first protocol of a model is its default. For an operation that it does not have, name
another: `WithReadBackend` or `Write.Backend` in Go, `--backend` for `gngsw`, `backend` in
the MCP tools.

## Contents

<!-- contents: generated by go generate ./capabilities -->

- [m4300-24x](#m4300-24x): M4300-24X (XSM4324CS)
- [m4300-16x](#m4300-16x): M4300-16X (XSM4316)
- [gsm7252ps](#gsm7252ps): GSM7252PS
- [gsm7228ps](#gsm7228ps): GSM7228PS (S3300)
- [gs110emx](#gs110emx): GS110EMX
- [gs305ep](#gs305ep): GS305EP
- [m7300](#m7300): M7300-24XF
- [xs748t](#xs748t): XS748T
- [gs728tpp](#gs728tpp): GS728TPP
- [gs105pe](#gs105pe): GS105PE

<!-- end contents -->

## m4300-24x

- **Not saved until you save it,** with `save_config` over SSH or telnet, or a restart undoes
  your change. "Not confirmed" is its normal end here, and saving again shows nothing more, see
  [SAVE-2](hardware-findings.md#save-2-open-saving-the-configuration-with-write-memory).
- **Over SNMP**, a port has one untagged VLAN: making it untagged in another replaces the first,
  and taking it out of its only one makes it untagged in VLAN 1. If it is tagged in VLAN 1,
  that is refused, with `Force` too.
  The library puts it in access mode if it has no tagged VLAN then, and in trunk mode otherwise.
- **Over SSH and telnet**, a change of PVID or VLAN membership puts the port in general mode.
  That could cut off what is behind a trunk, so a trunk needs `Force`, see
  [TRUNK-1](hardware-findings.md#trunk-1-open-a-ports-switchport-mode-over-the-command-line).

<!-- m4300-24x: generated by go generate ./capabilities -->

| M4300-24X (XSM4324CS) | |
|---|---|
| Product line | Fully Managed |
| Ports | 28, none supplies power |
| SNMP | version 2c, UDP port 161 |
| web UI | HTTP, port 80; login scheme `cheetah_v1` |
| SSH | port 22 |
| telnet | port 23 |

| Works over | Operations |
|---|---|
| SNMP, web UI, SSH, telnet | `get_ports`, `get_stats`, `get_vlans`, `get_pvids`, `get_lldp`, `get_macs`, `get_sensors`, `get_mgmt_ip`, `get_hostname`, `get_syslog`, `set_port_enabled`, `set_vlan_membership`, `set_mgmt_ip`, `remove_syslog_collector` |
| web UI, SSH, telnet | `get_users`, `get_services` |
| web UI, SSH\*, telnet\* | `get_ssh_host_key_status` |
| SSH\*, telnet\* | `get_https_certificate_status`, `save_config`, `set_service`, `generate_https_certificate`, `delete_https_certificate` |
| SNMP\*, SSH\*, telnet\* | `get_snmp_access`, `add_snmp_community`, `change_snmp_community`, `remove_snmp_community` |
| SSH, telnet | `get_ipv6_config`, `add_syslog_collector`, `upload_certificate_scp` |
| SNMP, SSH, telnet | `set_port_description`, `set_pvid`, `create_vlan`, `delete_vlan`, `set_hostname`, `set_syslog_enabled` |
| SNMP\*, web UI\*, SSH, telnet | `set_port_speed`, `set_flow_control` |
| telnet\* | `generate_ssh_host_key`, `delete_ssh_host_key`, `upload_ssh_host_key_scp` |
| refused, not checked: SNMP | `get_event_log` |
| refused, not checked: SNMP, web UI | `get_ipv6_config` |
| refused, not checked: web UI | `set_pvid` |
| refused, not checked: SNMP, web UI, SSH, telnet | `set_ipv6_enabled`, `set_ipv6_address`, `delete_ipv6_address`, `set_ipv6_gateway`, `delete_ipv6_gateway` |
| not available | `get_poe`, `get_poe_budget`, `nsdp_device`, `set_poe`, `set_poe_config`, `cycle_poe`, `clear_poe_fault`, `upload_certificate` |

<!-- end m4300-24x -->

- **Firmware seen:** 12.0.13.8.
- **Fewer ports than registered.** The switch reports 24 ports, and that is how many a read
  returns.
- **VLAN membership over SNMP** is written to NETGEAR's own table. Measured: the standard port
  lists can be written only while no port of the whole switch is in access mode, and 21 of
  the 24 were. The standard list of untagged ports accepts a write and drops it.
- **The web UI** answers 403 without a `Referer` header; the library sends one.
- **The web UI over HTTPS** has to be asked for, with `WithHTTPS(true)`, `--https` or
  `https.use = true`. Pin the certificate too, or whatever answers at the address gets the
  password. [Nobody has tried it](hardware-findings.md#https-1-open-the-web-ui-over-https-on-request).
- **The PVID over the web UI:** the library can write the page, but nobody has tried it on a real
  switch, so it is refused. Use SNMP, SSH or telnet, see
  [PVID-1](hardware-findings.md#pvid-1-2026-12-30-setting-a-pvid-on-the-web-page-of-the-managed-models).
- **HTTPS certificate:** over SCP, not over the web UI.
- **Not known:** whether a web login saves the configuration; its event
  log, which was never captured.
- **Recording still missing:** a command line session (`gngsw record DIR`), as the
  switch sent it; with `--backend http`, the page that creates VLANs, whose address is a guess.

## m4300-16x

- **Not saved until you save it,** with `save_config` over SSH or telnet, or a restart undoes
  your change. "Not confirmed" is its normal end here, and saving again shows nothing more, see
  [SAVE-2](hardware-findings.md#save-2-open-saving-the-configuration-with-write-memory).
- **Over SNMP**, a port has one untagged VLAN, as on the M4300-24X.
- **Over SSH and telnet**, a change of PVID or VLAN membership puts the port in general mode,
  so a trunk needs `Force`, as on the M4300-24X.

<!-- m4300-16x: generated by go generate ./capabilities -->

| M4300-16X (XSM4316) | |
|---|---|
| Product line | Fully Managed |
| Ports | 16, 16 of them with PoE |
| SNMP | version 2c, UDP port 161 |
| web UI | HTTPS, port 49152; login scheme `cheetah_v1` |
| SSH | port 22 |
| telnet | port 23 |

| Works over | Operations |
|---|---|
| SNMP, web UI, SSH, telnet | `get_ports`, `get_stats`, `get_vlans`, `get_pvids`, `get_lldp`, `get_macs`, `get_poe`, `get_sensors`, `get_mgmt_ip`, `get_syslog`, `set_port_enabled`, `set_poe`, `cycle_poe`, `clear_poe_fault`, `set_vlan_membership`, `remove_syslog_collector` |
| SNMP, SSH\*, telnet\* | `get_poe_budget` |
| SNMP, SSH, telnet | `get_hostname`, `set_port_description`, `set_pvid`, `create_vlan`, `delete_vlan`, `set_hostname`, `set_syslog_enabled` |
| web UI, SSH, telnet | `get_users`, `get_services`, `set_mgmt_ip` |
| web UI, SSH\*, telnet\* | `get_ssh_host_key_status` |
| SSH\*, telnet\* | `get_https_certificate_status`, `save_config`, `set_service`, `generate_https_certificate`, `delete_https_certificate` |
| SNMP\*, SSH\*, telnet\* | `get_snmp_access`, `add_snmp_community`, `change_snmp_community`, `remove_snmp_community` |
| SSH, telnet | `get_ipv6_config`, `add_syslog_collector`, `upload_certificate_scp` |
| SNMP\*, web UI\*, SSH\*, telnet\* | `set_poe_config` |
| SNMP\*, web UI\*, SSH, telnet | `set_port_speed`, `set_flow_control` |
| telnet\* | `generate_ssh_host_key`, `delete_ssh_host_key`, `upload_ssh_host_key_scp` |
| refused, not checked: web UI | `get_poe_budget` |
| refused, not checked: SNMP | `get_event_log` |
| refused, not checked: SNMP, web UI | `get_ipv6_config` |
| refused, not checked: SNMP, web UI, SSH, telnet | `set_ipv6_enabled`, `set_ipv6_address`, `delete_ipv6_address`, `set_ipv6_gateway`, `delete_ipv6_gateway` |
| not available | `nsdp_device`, `upload_certificate` |

<!-- end m4300-16x -->

- **Firmware seen:** 12.0.19.15, another one than on the M4300-24X. So what was measured on
  one of the two does not count for the other.
- **The web UI is on HTTPS, port 49152.** It is the only model whose web UI the library uses
  over HTTPS without being asked. It also wants
  an `Origin` header with each form; the library sends it.
- **VLAN membership over SNMP** is written to NETGEAR's own table. Measured on port 1: the
  standard port lists can be written while no port of the switch is in access mode. An
  untagged member is set by access mode, so that way would block itself.
- **PoE budget over SNMP** is in watts here, measured against the power of the ports.
- **Management address over SNMP:** without netmask and gateway, compared with its command
  line.
- **PoE over the command line** follows the manual: `show poe` gives powers without a unit
  there, so the budget has none if the switch does the same, and changing the configuration
  has [never been tried](hardware-findings.md#poe-2-2026-12-31-changing-the-poe-configuration).
- **PoE limit and detection over SNMP** follow the text of NETGEAR's MIB and have never been
  tried, so [SNMP has to be named](hardware-findings.md#more-than-the-priority-over-snmp) for them.
- **Not known:** what `show poe` prints, and its web page with the PoE budget; whether a web
  login saves the configuration.
- **Recording still missing:** a command line session with `show poe` and `show poe port
  configuration all` (`gngsw record DIR`); with
  `--backend http`, the pages for the services, with the PoE budget and for creating VLANs, whose
  addresses are guesses, and those with the PVIDs and the system information.

## gsm7252ps

- **Not saved until you save it,** with `save_config`. Nobody has checked with a restart that it
  works.

<!-- gsm7252ps: generated by go generate ./capabilities -->

| GSM7252PS | |
|---|---|
| Product line | Fully Managed |
| Ports | 52, 48 of them with PoE |
| SNMP | version 2c, UDP port 161 |
| web UI | HTTP, port 80; login scheme `cheetah_form` |
| SSH | port 22 |
| telnet | port 23 |

| Works over | Operations |
|---|---|
| SNMP, web UI, SSH, telnet | `get_ports`, `get_stats`, `get_vlans`, `get_pvids`, `get_lldp`, `get_macs`, `get_poe`, `get_poe_budget`, `get_sensors`, `get_mgmt_ip`, `get_hostname`, `get_syslog`, `set_port_enabled`, `set_poe`, `cycle_poe`, `clear_poe_fault`, `set_pvid`, `set_vlan_membership`, `create_vlan`, `delete_vlan` |
| web UI, SSH, telnet | `get_users`, `get_services`, `set_mgmt_ip` |
| web UI, SSH\*, telnet\* | `get_ssh_host_key_status` |
| SSH\*, telnet\* | `get_https_certificate_status`, `set_service`, `set_ipv6_enabled`, `set_ipv6_address`, `delete_ipv6_address`, `set_ipv6_gateway`, `delete_ipv6_gateway`, `generate_https_certificate`, `delete_https_certificate` |
| SNMP | `get_event_log` |
| SNMP\*, SSH\*, telnet\* | `get_snmp_access`, `save_config`, `add_snmp_community`, `change_snmp_community`, `remove_snmp_community` |
| SSH, telnet | `get_ipv6_config`, `add_syslog_collector`, `upload_certificate_scp` |
| SNMP\*, web UI\*, SSH\*, telnet\* | `set_poe_config` |
| SNMP, SSH, telnet | `set_port_description`, `set_hostname`, `set_syslog_enabled`, `remove_syslog_collector` |
| SNMP\*, web UI\*, SSH, telnet | `set_port_speed` |
| SNMP\*, SSH, telnet | `set_flow_control` |
| telnet\* | `generate_ssh_host_key`, `delete_ssh_host_key`, `upload_ssh_host_key_scp` |
| refused, not checked: SNMP, web UI | `get_ipv6_config`, `set_ipv6_enabled`, `set_ipv6_address`, `delete_ipv6_address`, `set_ipv6_gateway`, `delete_ipv6_gateway` |
| not available | `nsdp_device`, `upload_certificate` |

<!-- end gsm7252ps -->

- **Firmware seen:** 10.0.0.53, on two switches.
- **VLAN membership over SNMP** is written to the standard port lists, both in one request.
  Measured. It has no rows in NETGEAR's own table.
- **The PVID over the web UI** was changed on a real switch by the Python library, in 9 to
  12 s. A port in a LAG is refused there, see
  [PVID-1](hardware-findings.md#pvid-1-2026-12-30-setting-a-pvid-on-the-web-page-of-the-managed-models).
  The port need not be in the VLAN: untagged traffic then goes to the new VLAN at once.
- **No backend checks whether a port is a trunk** before it sets a PVID on this model, neither
  SNMP nor the command line nor the web UI. List uplinks in `protected_ports`.
- **VLANs over the web UI** were created and deleted on a real switch. One change took 8 to
  18 s with 102 VLANs, see
  [VLAN-1](hardware-findings.md#vlan-1-2026-12-30-creating-and-deleting-vlans-on-the-gsm7252pss-web-page).
- **SSH is old:** the key exchange diffie-hellman-group14-sha1 and an RSA host key signed
  with SHA-1. The M4300s are the same. The library offers both, but a current OpenSSH may
  refuse them.
- **The PoE priority** has no "medium" here.
- **Changing the PoE configuration over the command line** follows the manual, and has
  [never been tried](hardware-findings.md#poe-2-2026-12-31-changing-the-poe-configuration).
- **PoE limit and detection over SNMP** follow the text of NETGEAR's MIB and have never been
  tried, so [SNMP has to be named](hardware-findings.md#more-than-the-priority-over-snmp) for them.
- **PoE budget over SNMP** is in milliwatts, measured on both switches.
- **The web UI over HTTPS** has to be asked for, with `WithHTTPS(true)`, `--https` or
  `https.use = true`, and then with TLS 1.0, which is weak.
  Pin the certificate too, or whatever answers at the address gets the password.
  [Nobody has tried it](hardware-findings.md#https-1-open-the-web-ui-over-https-on-request).
- **Saving over SNMP** was accepted from another program, see
  [SAVE-1](hardware-findings.md#save-1-2026-12-12-saving-the-configuration-over-snmp).
- **HTTPS certificate:** over SCP, not over the web UI.
- **Not known:** whether a web login saves the configuration; how the VLAN page refuses.
- **Recording still missing:** a command line session with `show poe port configuration all`
  (`gngsw record DIR`), as the switch sent it.

## gsm7228ps

This is the S3300-52X-PoE+. `s3300` is another name for the key.

- **Every login to the web UI saves the configuration,** also one only to read, see
  [WEB-2](hardware-findings.md#web-2-2026-12-30-a-login-to-the-s3300s-web-ui-saves-the-configuration).
  Otherwise a change is not saved until you do it, with `save_config`. Nobody has checked with
  a restart that it works.
- **Over telnet**, a change of PVID or VLAN membership puts the port in general mode. The
  library cannot tell a trunk on this model, so every port with a tagged VLAN needs `Force`.
- **A wrong SNMP write community gets no answer,** like a switch that is off. If reads work
  and writes time out, look there first. Other agents do the same; it was measured here.
- **HTTPS certificate:** over the web UI, not over SCP. By NETGEAR's manual, HTTPS has to be off
  for it. The certificate and its key are sent unencrypted, unless HTTPS is asked for, and then
  to whatever answers, unless the certificate is pinned. The login saves the configuration.
- **The web UI over HTTPS** has to be asked for, with `WithHTTPS(true)`, `--https` or
  `https.use = true`, and then with TLS 1.0, which is weak. Pin the certificate
  too, or whatever answers at the address gets the password, and the key of a new certificate.
  By the manual HTTPS is off until you turn it on. [Nobody has tried it](hardware-findings.md#https-1-open-the-web-ui-over-https-on-request).

<!-- gsm7228ps: generated by go generate ./capabilities -->

| GSM7228PS (S3300) | |
|---|---|
| Product line | Smart Managed Pro |
| Ports | 52, 48 of them with PoE |
| SNMP | version 2c, UDP port 161 |
| web UI | HTTP, port 80; login scheme `cheetah_form` |
| telnet | port 60000 |

| Works over | Operations |
|---|---|
| SNMP, web UI, telnet | `get_ports`, `get_stats`, `get_vlans`, `get_pvids`, `get_lldp`, `get_macs`, `get_poe`, `get_poe_budget`, `get_mgmt_ip`, `get_hostname`, `get_syslog`, `set_port_enabled`, `set_poe`, `cycle_poe`, `clear_poe_fault`, `set_vlan_membership` |
| SNMP, telnet | `get_sensors`, `set_pvid`, `create_vlan`, `delete_vlan`, `set_hostname`, `set_syslog_enabled`, `remove_syslog_collector` |
| telnet | `get_users`, `get_services`, `get_ipv6_config`, `add_syslog_collector` |
| SNMP | `get_event_log` |
| SNMP\* | `get_snmp_access`, `add_snmp_community`, `change_snmp_community`, `remove_snmp_community` |
| SNMP\*, web UI\* | `set_poe_config` |
| SNMP, web UI\*, telnet | `set_port_description` |
| SNMP\*, web UI\*, telnet | `set_port_speed`, `set_flow_control` |
| web UI, telnet | `set_mgmt_ip` |
| SNMP\*, telnet\* | `save_config` |
| web UI | `upload_certificate` |
| refused, not checked: telnet | `get_snmp_access`, `set_poe_config`, `add_snmp_community`, `change_snmp_community`, `remove_snmp_community` |
| refused, not checked: SNMP, web UI | `get_ipv6_config` |
| refused, not checked: web UI | `set_pvid`, `create_vlan`, `delete_vlan` |
| refused, not checked: SNMP, web UI, telnet | `set_ipv6_enabled`, `set_ipv6_address`, `delete_ipv6_address`, `set_ipv6_gateway`, `delete_ipv6_gateway` |
| not available | `get_ssh_host_key_status`, `get_https_certificate_status`, `nsdp_device`, `set_service`, `generate_ssh_host_key`, `delete_ssh_host_key`, `upload_ssh_host_key_scp`, `generate_https_certificate`, `delete_https_certificate`, `upload_certificate_scp` |

<!-- end gsm7228ps -->

- **Firmware seen:** 6.6.4.26.
- **Telnet is on port 60000,** and there is no SSH. Measured from the switch's own list of
  open ports.
- **VLAN membership over SNMP** is written to the standard port lists, in two requests.
  Measured: adding a port also makes it untagged, and in a single request that wins, so a
  tagged member would end up untagged.
- **Found by its product number,** not by its description: that of the S3300-28X, which is not
  supported, cannot be told apart.
- **PoE limit and detection over SNMP** follow the text of NETGEAR's MIB and have never been
  tried, so [SNMP has to be named](hardware-findings.md#more-than-the-priority-over-snmp) for them.
- **PoE budget over SNMP** is in milliwatts, and the power available reads 0, while the
  command line and the web page say 390 W. The library then reports it as not known.
- **Saving over SNMP** was accepted from another program, see
  [SAVE-1](hardware-findings.md#save-1-2026-12-12-saving-the-configuration-over-snmp).
- **The PVID over the web UI** is refused, as on the M4300-24X. Use SNMP or telnet.
- **Not known:** whether a write over SNMP or the web UI saves too; the commands that turn
  services on and off.
- **Recording still missing:** a command line session with `show poe port configuration all`
  (`gngsw --backend telnet record DIR`; the password goes unencrypted); with `--backend http`,
  the pages for HTTPS and telnet. That one saves the configuration.
- **VLANs over the web UI** can be read and changed, but not created or deleted. The page for it
  was captured and the library can write it, but nobody has tried that on a real switch, and
  a mistake on it could erase all VLANs. Use SNMP or telnet, see
  [VLAN-3](hardware-findings.md#vlan-3-open-creating-and-deleting-vlans-on-the-s3300s-web-page).

## gs110emx

- **Over NSDP, deleting a VLAN always needs `Force`.**
- **NSDP and the web UI disagreed about a port.** On 2026-10-14 port 6 of one switch was tagged
  in VLAN 4 over NSDP and untagged on the web page. Which is right is not known
  ([issue #20](https://github.com/mithro/python-netgear-switch-library/issues/20) of the
  Python library). So compare both before you change a VLAN.
- **Turning on a port over the web UI** sets its speed to auto, because the page has one
  setting for both.
- **NSDP answers only in the switch's own network.** Three of these answered a computer there,
  and none answered through a VPN (measured on 2026-12-30).
- **NSDP can be turned off,** by hand in the web UI, under System > Management > Discovery and
  Management. The library can neither read nor change that, see
  [NSDP-1](hardware-findings.md#nsdp-1-open-whether-nsdp-is-on-and-turning-it-on-and-off).
- **Setting the management address over the web UI** was
  [never tried](hardware-findings.md#mgmt-1-open-the-management-address-on-the-gs110emxs-web-page). An error
  can mean that it worked and the switch has moved, over NSDP too.
- **Whether a change survives a restart** is not known.

<!-- gs110emx: generated by go generate ./capabilities -->

| GS110EMX | |
|---|---|
| Product line | Plus |
| Ports | 10, none supplies power |
| NSDP | UDP port 63322, from port 63321 |
| web UI | HTTP, port 80; login scheme `gambit` |

| Works over | Operations |
|---|---|
| NSDP, web UI | `get_ports`, `get_stats`, `get_vlans`, `get_pvids`, `get_mgmt_ip`, `get_hostname`, `set_pvid`, `set_vlan_membership`, `set_hostname` |
| NSDP | `nsdp_device`, `create_vlan`, `delete_vlan` |
| web UI | `set_port_enabled` |
| NSDP, web UI\* | `set_port_description`, `set_mgmt_ip` |
| web UI\* | `set_port_speed`, `set_flow_control` |
| refused, not checked: web UI | `create_vlan`, `delete_vlan` |
| not available | `get_lldp`, `get_macs`, `get_poe`, `get_poe_budget`, `get_sensors`, `get_users`, `get_services`, `get_ssh_host_key_status`, `get_https_certificate_status`, `get_syslog`, `get_event_log`, `get_snmp_access`, `get_ipv6_config`, `set_poe`, `set_poe_config`, `cycle_poe`, `clear_poe_fault`, `save_config`, `set_service`, `add_snmp_community`, `change_snmp_community`, `remove_snmp_community`, `set_ipv6_enabled`, `set_ipv6_address`, `delete_ipv6_address`, `set_ipv6_gateway`, `delete_ipv6_gateway`, `generate_ssh_host_key`, `delete_ssh_host_key`, `upload_ssh_host_key_scp`, `generate_https_certificate`, `delete_https_certificate`, `set_syslog_enabled`, `add_syslog_collector`, `remove_syslog_collector`, `upload_certificate`, `upload_certificate_scp` |

<!-- end gs110emx -->

- **Firmware seen:** 1.0.2.8 on three switches, one of which had 1.0.1.4 before.
- **No SNMP and no command line,** like all Plus switches.
- **NSDP has no table of MAC addresses, no LLDP and no sensors.** Measured by asking for every
  tag. No tag is known to turn a port on or off, and two were never explained; use the web UI.
- **NSDP writes** need the newer kind of password, a token from the password and a number that
  changes with each read. Measured. Several wrong ones lock writes for a while.
- **The web UI has few places.** It refuses new logins once about five are open, so close the
  `Switch`. Logging out frees the place at once, measured.
- **Reading VLANs over the web UI** failed on a real switch in July 2026. The cause is fixed, but
  this library has not tried it there since, see
  [HW-1](hardware-findings.md#hw-1-2026-07-31-gs110emx-http-get_vlans-fails-on-live-firmware).
- **VLANs over the web UI** can be read and changed, but not created or deleted: that page was
  never tried, and a mistake on it could erase all VLANs. Use NSDP, see
  [VLAN-2](hardware-findings.md#vlan-2-open-creating-and-deleting-vlans-on-the-gs110emxs-web-page).
- **Not known:** the speed code of a link of 2.5 or 5 Gbit/s over NSDP.
- **Recording still missing:** NSDP beside the port page, with a link of 2.5 or 5 Gbit/s
  (`gngsw record DIR`, then `--backend http`); the script `/function.js`, which comes with the
  second.

## gs305ep

**Nobody has used this library, or the Python one, on a GS305EP.** What it knows is from
other projects.

- **PoE is only in the web UI.** NSDP, the default, does not have it, so name the web UI.
- **A PoE change sends all settings of the port,** as read just before. A port whose settings
  the switch says it could not read is refused.
- **Over NSDP, deleting a VLAN always needs `Force`.**
- **NSDP** probably answers only in the switch's own network, as was measured on the
  [GS110EMX](#gs110emx).
- **NSDP can be turned off,** by hand in the web UI, under SETTINGS > SWITCH DISCOVERY, and may be
  gone from firmware 1.0.1.4 on, see
  [NSDP-1](hardware-findings.md#nsdp-1-open-whether-nsdp-is-on-and-turning-it-on-and-off).
- **Whether a change survives a restart** is not known.

<!-- gs305ep: generated by go generate ./capabilities -->

| GS305EP | |
|---|---|
| Product line | Plus |
| Ports | 5, 4 of them with PoE |
| NSDP | UDP port 63322, from port 63321 |
| web UI | HTTP, port 80; login scheme `merge_hash_cgi` |

| Works over | Operations |
|---|---|
| NSDP, web UI\* | `get_ports`, `get_stats`, `get_vlans`, `get_pvids`, `set_port_description`, `set_pvid`, `set_vlan_membership`, `create_vlan`, `delete_vlan` |
| web UI\* | `get_poe`, `set_poe`, `set_poe_config`, `cycle_poe`, `clear_poe_fault`, `set_port_speed`, `set_flow_control` |
| NSDP | `get_mgmt_ip`, `get_hostname`, `nsdp_device`, `set_mgmt_ip`, `set_hostname` |
| refused, not checked: NSDP, web UI | `get_poe_budget` |
| not available | `get_lldp`, `get_macs`, `get_sensors`, `get_users`, `get_services`, `get_ssh_host_key_status`, `get_https_certificate_status`, `get_syslog`, `get_event_log`, `get_snmp_access`, `get_ipv6_config`, `set_port_enabled`, `save_config`, `set_service`, `add_snmp_community`, `change_snmp_community`, `remove_snmp_community`, `set_ipv6_enabled`, `set_ipv6_address`, `delete_ipv6_address`, `set_ipv6_gateway`, `delete_ipv6_gateway`, `generate_ssh_host_key`, `delete_ssh_host_key`, `upload_ssh_host_key_scp`, `generate_https_certificate`, `delete_https_certificate`, `set_syslog_enabled`, `add_syslog_collector`, `remove_syslog_collector`, `upload_certificate`, `upload_certificate_scp` |

<!-- end gs305ep -->

- **Firmware seen:** none. The login and PoE pages come from another project's captures of a
  real one, whose firmware is not known. The pages for ports, counters and VLANs are those of
  its sister, the GS308EP.
- **NSDP:** nothing was measured. The library assumes that it works as on the GS110EMX.
- **Its management address** is not in the web UI as far as known; use NSDP.
- **Not known:** nearly everything else, see
  [WEB-1](hardware-findings.md#web-1-2026-12-30-what-the-plus-switches-web-pages-rest-on) and
  [POE-1](hardware-findings.md#poe-1-2026-12-30-what-is-not-known-about-poe).
- **Recording still missing:** everything. `gngsw record DIR` for NSDP and the firmware, then
  `--backend http` for the pages; best with one port turned off, one with a fixed speed, and a
  VLAN with tagged and untagged ports.

## m7300

**Registered from a data sheet.** Nobody has used this library, or the Python one, on it. That
its SNMP agent has the same tables as the M4300's is a guess, and so is every write.

<!-- m7300: generated by go generate ./capabilities -->

| M7300-24XF | |
|---|---|
| Product line | Fully Managed |
| Ports | 24, none supplies power |
| SNMP | version 2c, UDP port 161 |

| Works over | Operations |
|---|---|
| SNMP\* | `get_ports`, `get_stats`, `get_vlans`, `get_pvids`, `get_lldp`, `get_macs`, `get_sensors`, `get_mgmt_ip`, `get_hostname`, `get_syslog`, `set_port_enabled`, `set_port_description`, `set_pvid`, `set_vlan_membership`, `create_vlan`, `delete_vlan`, `set_hostname`, `set_syslog_enabled`, `remove_syslog_collector` |
| refused, not checked: SNMP | `get_event_log`, `get_snmp_access`, `get_ipv6_config`, `set_port_speed`, `set_flow_control`, `set_mgmt_ip`, `add_snmp_community`, `change_snmp_community`, `remove_snmp_community` |
| not available | `get_poe`, `get_poe_budget`, `get_users`, `get_services`, `get_ssh_host_key_status`, `get_https_certificate_status`, `nsdp_device`, `set_poe`, `set_poe_config`, `cycle_poe`, `clear_poe_fault`, `save_config`, `set_service`, `set_ipv6_enabled`, `set_ipv6_address`, `delete_ipv6_address`, `set_ipv6_gateway`, `delete_ipv6_gateway`, `generate_ssh_host_key`, `delete_ssh_host_key`, `upload_ssh_host_key_scp`, `generate_https_certificate`, `delete_https_certificate`, `add_syslog_collector`, `upload_certificate`, `upload_certificate_scp` |

<!-- end m7300 -->

- **Firmware seen:** none.
- **Not known:** everything that only a real one can show. If it has a web UI or a
  command line, the library does not know them.
- **Recording still missing:** everything. `gngsw record DIR` reads its SNMP tables.

## xs748t

**Registered from a data sheet.** Nobody has used this library, or the Python one, on it. That
its SNMP agent has the same tables as the S3300's is a guess, and so is every write.

<!-- xs748t: generated by go generate ./capabilities -->

| XS748T | |
|---|---|
| Product line | Smart Managed Pro |
| Ports | 48, none supplies power |
| SNMP | version 2c, UDP port 161 |

| Works over | Operations |
|---|---|
| SNMP\* | `get_ports`, `get_stats`, `get_vlans`, `get_pvids`, `get_lldp`, `get_macs`, `get_sensors`, `get_mgmt_ip`, `get_hostname`, `get_syslog`, `set_port_enabled`, `set_port_description`, `set_pvid`, `set_vlan_membership`, `create_vlan`, `delete_vlan`, `set_hostname`, `set_syslog_enabled`, `remove_syslog_collector` |
| refused, not checked: SNMP | `get_event_log`, `get_snmp_access`, `get_ipv6_config`, `set_port_speed`, `set_flow_control`, `set_mgmt_ip`, `add_snmp_community`, `change_snmp_community`, `remove_snmp_community` |
| not available | `get_poe`, `get_poe_budget`, `get_users`, `get_services`, `get_ssh_host_key_status`, `get_https_certificate_status`, `nsdp_device`, `set_poe`, `set_poe_config`, `cycle_poe`, `clear_poe_fault`, `save_config`, `set_service`, `set_ipv6_enabled`, `set_ipv6_address`, `delete_ipv6_address`, `set_ipv6_gateway`, `delete_ipv6_gateway`, `generate_ssh_host_key`, `delete_ssh_host_key`, `upload_ssh_host_key_scp`, `generate_https_certificate`, `delete_https_certificate`, `add_syslog_collector`, `upload_certificate`, `upload_certificate_scp` |

<!-- end xs748t -->

- **Firmware seen:** none.
- **Not known:** everything that only a real one can show, and whether its web UI is like
  that of a model here.
- **Recording still missing:** everything. `gngsw record DIR` reads its SNMP tables.

## gs728tpp

- **Whether a change survives a restart** was not tried. The startup configuration had a new IPv6
  address and gateway right after they were set, so the switch seems to save by itself. This
  library has no way to save there.
- **A wrong SNMP write community gets no answer,** like a switch that is off. Measured: reads
  worked and every write timed out.
- **The web UI sends the password in the address of a request,** not encrypted, so a proxy may
  write it to its log.
- **HTTPS certificate:** over the web UI, RSA keys only. By NETGEAR's manual, HTTPS has to be off
  for it. The certificate and its key are sent unencrypted.

<!-- gs728tpp: generated by go generate ./capabilities -->

| GS728TPP | |
|---|---|
| Product line | Smart Managed Pro |
| Ports | 28, 24 of them with PoE |
| SNMP | version 2c, UDP port 161 |
| web UI | HTTP, port 80; login scheme `xml_api` |

| Works over | Operations |
|---|---|
| SNMP, web UI | `get_ports`, `get_vlans`, `get_pvids`, `get_lldp`, `get_macs`, `get_poe`, `get_sensors`, `get_mgmt_ip`, `get_hostname`, `set_port_enabled`, `set_poe`, `cycle_poe`, `clear_poe_fault`, `set_port_description`, `set_pvid`, `set_vlan_membership`, `delete_vlan`, `set_hostname` |
| SNMP | `get_stats` |
| SNMP\* | `get_poe_budget` |
| web UI | `get_ipv6_config`, `create_vlan`, `upload_certificate` |
| web UI\* | `set_poe_config`, `set_port_speed`, `set_ipv6_address`, `delete_ipv6_address`, `set_ipv6_gateway`, `delete_ipv6_gateway` |
| refused, not checked: web UI | `get_poe_budget` |
| refused, not checked: SNMP | `get_ipv6_config`, `set_ipv6_address`, `delete_ipv6_address`, `set_ipv6_gateway`, `delete_ipv6_gateway` |
| refused, not checked: SNMP, web UI | `set_ipv6_enabled` |
| not available | `get_users`, `get_services`, `get_ssh_host_key_status`, `get_https_certificate_status`, `get_syslog`, `get_event_log`, `get_snmp_access`, `nsdp_device`, `set_flow_control`, `set_mgmt_ip`, `save_config`, `set_service`, `add_snmp_community`, `change_snmp_community`, `remove_snmp_community`, `generate_ssh_host_key`, `delete_ssh_host_key`, `upload_ssh_host_key_scp`, `generate_https_certificate`, `delete_https_certificate`, `set_syslog_enabled`, `add_syslog_collector`, `remove_syslog_collector`, `upload_certificate_scp` |

<!-- end gs728tpp -->

- **Firmware seen:** 6.0.1.30.
- **Its SNMP agent has only standard tables,** none of NETGEAR's own. Measured. So the fans and
  power supplies are listed without a reading, and the power of a PoE port is missing. The web
  UI has the power, and says whether each fan and power supply is healthy.
- **No VLAN can be created over SNMP:** the agent refused every documented way. Measured. Use
  the web UI. Changing and deleting VLANs works over SNMP.
- **Reading PoE over SNMP is slow,** about 45 s; the web UI is quicker.
- **The PoE budget is only over SNMP,** without a unit. Watts is inferred, and the answer says
  so: `PowerUnitConfirmed` is false.
- **This library cannot set the management address.**
- **Not known:** whether a web login saves the configuration; the unit of the power limit of a
  port.
- **Recording still missing:** the SNMP tables with port counters, speeds and neighbours
  (`gngsw record DIR`). Its web page with the PoE budget has to be saved by hand: the address
  is not known.

## gs105pe

- **Over NSDP, deleting a VLAN always needs `Force`.**
- **NSDP** probably answers only in the switch's own network, as was measured on the
  [GS110EMX](#gs110emx).
- **NSDP can be turned off,** by hand in the web UI, under System > Management > Switch Management
  Mode. "Web browser only" is the default from firmware 1.6.0.6 on, see
  [NSDP-1](hardware-findings.md#nsdp-1-open-whether-nsdp-is-on-and-turning-it-on-and-off).
- **Whether a change survives a restart** is not known.

<!-- gs105pe: generated by go generate ./capabilities -->

| GS105PE | |
|---|---|
| Product line | Plus |
| Ports | 5, none supplies power |
| NSDP | UDP port 63322, from port 63321 |
| web UI | HTTP, port 80; login scheme `merge_hash_cgi` |

| Works over | Operations |
|---|---|
| NSDP, web UI | `get_ports`, `get_stats`, `get_vlans`, `get_pvids`, `get_mgmt_ip`, `get_hostname`, `set_pvid`, `set_vlan_membership`, `create_vlan`, `delete_vlan` |
| NSDP | `nsdp_device`, `set_port_description`, `set_mgmt_ip`, `set_hostname` |
| web UI\* | `set_port_speed`, `set_flow_control` |
| not available | `get_lldp`, `get_macs`, `get_poe`, `get_poe_budget`, `get_sensors`, `get_users`, `get_services`, `get_ssh_host_key_status`, `get_https_certificate_status`, `get_syslog`, `get_event_log`, `get_snmp_access`, `get_ipv6_config`, `set_port_enabled`, `set_poe`, `set_poe_config`, `cycle_poe`, `clear_poe_fault`, `save_config`, `set_service`, `add_snmp_community`, `change_snmp_community`, `remove_snmp_community`, `set_ipv6_enabled`, `set_ipv6_address`, `delete_ipv6_address`, `set_ipv6_gateway`, `delete_ipv6_gateway`, `generate_ssh_host_key`, `delete_ssh_host_key`, `upload_ssh_host_key_scp`, `generate_https_certificate`, `delete_https_certificate`, `set_syslog_enabled`, `add_syslog_collector`, `remove_syslog_collector`, `upload_certificate`, `upload_certificate_scp` |

<!-- end gs105pe -->

- **Firmware seen:** V1.6.0.4, and V1.6.0.17 by another project. The port page of the newer one
  has a column more; the library reads both.
- **No PoE to read or control.** It passes on the power that it gets. Its web UI has no page for
  PoE; measured.
- **No table of MAC addresses, LLDP or sensors,** over NSDP or the web UI.
- **Logs in like the GS305EP,** but has other pages.
- **Not known:** how it shows a port that is turned off; what it answers when a login has
  ended.
- **Recording still missing:** NSDP beside the port page, with one port turned off
  (`gngsw record DIR`, then `--backend http`).

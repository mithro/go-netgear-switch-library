// Command gngsw reads and configures NETGEAR switches.
//
// Usage:
//
//	gngsw [flags] command [arguments]
//
// Name the switch with --host and --model, or with --config and --switch to
// take it from an inventory file:
//
//	gngsw --host 192.0.2.10 --model gsm7252ps --community public ports
//	gngsw --config switches.toml --switch rack1 --json vlans
//
// "gngsw models" lists the model keys. The inventory format is described in the
// documentation of the netgearswitch package.
//
// # Flags for every command
//
//	--backend NAME               use snmp, nsdp, http, ssh, telnet or console, and no
//	                             other
//	--community TEXT             SNMP read community
//	--community-file FILE        file with the SNMP read community
//	--config FILE                inventory file
//	--console DEVICE             serial console, or tcp://HOST:PORT; see below
//	--console-baud N             its speed, if that is not 115200
//	--console-use-open-session   use it also if somebody is logged in there
//	--host ADDRESS               switch address, with --model; a port in it is for
//	                             SNMP and the web UI only, and SSH and telnet
//	                             are refused without --ssh-port or --telnet-port
//	--http-password TEXT         admin password: web UI, SSH, telnet and NSDP writes
//	--http-password-file FILE    file with the admin password
//	--https                      use the web UI over HTTPS, --https=false over plain HTTP
//	--https-certificate-sha256 FINGERPRINT
//	                             certificate to expect at --host, on the M4300-16X or
//	                             with --https; checked over the web UI
//	--json                       print JSON
//	--model KEY                  model key, with --host
//	--nsdp-interface NAME        network interface for NSDP
//	--ssh-host-key-sha256 FINGERPRINT
//	                             SSH host key to expect at --host; checked over SSH
//	--ssh-port PORT              port of SSH, 22 if not given
//	--switch NAME                switch name in the inventory
//	--telnet-port PORT           port of telnet, 60000 on the S3300 and 23 elsewhere if
//	                             not given
//	-v, --verbose                print more about errors
//	--write-community TEXT       SNMP write community
//	--write-community-file FILE  file with the SNMP write community
//
// A pin (--ssh-host-key-sha256, --https-certificate-sha256, or from the inventory) is
// checked only by a command that goes over SSH or that web UI. Most models use SNMP unless
// --backend says otherwise, and SNMP checks neither. If a pin given as a flag is not
// checked, a note says so. If the password of a switch with a pin goes over a connection
// that checks nothing, there is a warning.
//
// The web UI is used over plain HTTP, which sends the password unencrypted, except on the
// M4300-16X. On the GSM7252PS, S3300 and M4300-24X HTTPS can be asked for: with --https, or
// else the environment variable NGSW_HTTPS (true or false), or else https.use = true in the
// inventory. Neither is ever tried in place of the other. Nobody has tried this on a real
// switch. It does not choose the web UI, which is what --backend http is for; a note says
// so if --https changes nothing. Any certificate is accepted unless one is pinned: then
// whatever answers at the address gets the password, and with upload-certificate the key.
//
// NGSW_HTTPS is for all switches. If one cannot do what it says, or has a pinned certificate
// while it says false, only its web UI is refused, when a command first uses that.
//
// On the S3300 (gsm7228ps) every login to the web UI makes the switch save its running
// configuration, so with --backend http even a read makes unsaved changes permanent,
// whoever made them. upload-certificate always logs in there. Each such command prints a
// warning first, on standard error. Without --backend http the other commands do not use
// the web UI of an S3300.
//
// # Commands that read
//
//	capture OUTPUT     save a snapshot and an SNMP walk to a JSON file;
//	                   --snapshot-only leaves out the walk. Known
//	                   secrets are left out of it, but read the file
//	                   before you share it
//	events             the switch's own log, newest first; --limit N (default
//	                   50), --port N
//	hostname           host name
//	https-certificate  the certificate the switch presents over HTTPS
//	identify           ask the switch for its model over SNMP
//	ip                 management address
//	ip6                IPv6 addresses and gateways of the management interface;
//	                   not over SNMP, the default
//	lldp               LLDP neighbours
//	macs               MAC address table
//	models             the known models; needs no switch
//	nsdp-device        everything a Plus switch reports over NSDP
//	poe                PoE state and configuration of each port
//	poe-budget         PoE power the switch can supply and is supplying
//	ports              port state
//	pvids              default VLAN of each port
//	record DIRECTORY   record what nobody has seen of a switch yet, for the
//	                   authors; see below; --dry-run, --port N,
//	                   --hide-names, --yes
//	sensors            temperature, fans and power supplies
//	services           whether HTTP, HTTPS, SSH and telnet are on
//	show               ports, VLANs, PoE and more in one snapshot
//	snmp-access        who may use SNMP: communities, without their names, and
//	                   SNMPv3 users; --show-names prints the names
//	https-certificate-status  whether the switch has an HTTPS certificate
//	ssh-host-key       the host key the switch presents over SSH
//	ssh-host-key-status  which types of SSH host key the switch has
//	stats              port counters
//	support MODEL      what a model can do over each backend, and why not, or
//	                   over the chosen backend only; needs no switch
//	syslog             remote logging settings
//	users              login accounts
//	vlans              VLANs and their ports
//
// https-certificate and ssh-host-key log in nowhere and send no password, and
// --backend is refused with them. They check nothing: compare the fingerprint with
// one you trust. As text, not with --json, they end with the lines for the inventory
// that make gngsw expect what they show, if nothing is pinned yet. If they fail,
// nothing is known about the certificate or key. That does not mean that there is
// none, or that HTTPS or SSH is off. HTTPS is looked for on port 443, on the
// M4300-16X on 49152, and SSH on port 22.
//
// record is slow and careful: some web pages, "show" commands and SNMP tables, one
// after the other, on every interface that the model has, except that telnet needs
// --backend telnet, because it sends the password unencrypted, and the serial console
// --backend console. It prints what it will
// do and asks first; without a terminal it needs --yes. With --dry-run it prints
// everything that it would send, sends nothing and needs no password. It logs in at most
// once on each interface, and stops when a switch does not answer or asks something
// unexpected. --port says which port the commands for one port are about, and can be
// repeated. Known passwords, communities and sessions, and what looks like a password,
// key or hash, are taken out before anything is written. Read all of it before you give
// it to anybody. --hide-names also replaces host names, descriptions and neighbours'
// names, as far as they are recognised.
//
// # Commands that write
//
//	clear-poe-fault PORT                  restart PoE on a port in fault
//	cycle-poe PORT                        turn PoE off and on
//	delete-https-certificate              delete the switch's HTTPS certificate
//	delete-ssh-host-key rsa|dsa           delete the switch's SSH host key; always
//	                                      needs --force
//	describe PORT DESCRIPTION             set a port's description; '' clears it
//	flow-control PORT on|off              802.3x flow control
//	generate-https-certificate            make the switch generate an HTTPS
//	                                      certificate; upload-certificate-scp
//	                                      with one of your own is better
//	generate-ssh-host-key rsa|dsa         make the switch generate an SSH host key
//	hostname set NAME                     set the host name
//	ip set ADDRESS NETMASK GATEWAY        set the management address
//	ip6 add ADDRESS/LENGTH                add an IPv6 address to the management
//	                                      interface; this and the next three on the
//	                                      GSM7252PS and GS728TPP only
//	ip6 del ADDRESS/LENGTH                remove an IPv6 address
//	ip6 del-gateway                       remove the IPv6 gateway
//	ip6 gateway ADDRESS                   set the IPv6 gateway
//	ip6 set on|off                        IPv6 on the management interface;
//	                                      GSM7252PS only
//	poe PORT on|off|cycle|clear-fault     control PoE
//	port PORT up|down                     enable or disable a port
//	pvid PORT VLAN                        set a port's default VLAN
//	save-config                           save the running configuration; the
//	                                      M4300s need SSH, telnet or
//	                                      console for it
//	set-poe-config PORT                   change a port's PoE settings;
//	                                      --priority, --power-mode, --limit-type,
//	                                      --limit-mw, --detection
//	set-service SERVICE on|off            http, https, ssh or telnet access;
//	                                      GSM7252PS and M4300 only, over
//	                                      the ssh, telnet or console
//	                                      backend
//	snmp-community add                    add an SNMP community; --name-file FILE,
//	                                      --access read-only|read-write (default
//	                                      read-only),
//	                                      --allow-from any|ADDRESS|NETWORK
//	snmp-community change POSITION        change it; --access, --allow-from,
//	                                      --inactive, --name-file FILE
//	snmp-community remove POSITION        remove it; --inactive, --name-file FILE
//	speed PORT RATE                       fix the speed in Mbit/s, or auto;
//	                                      --duplex (default full)
//	syslog add ADDRESS                    add a collector; --port (default 514),
//	                                      --severity (default 6)
//	syslog remove ADDRESS                 remove a collector
//	syslog set on|off                     turn remote logging on or off
//	upload-certificate                    HTTPS certificate over the web UI;
//	                                      --cert FILE, --key FILE; always needs
//	                                      --force
//	upload-certificate-scp                HTTPS certificate over SCP;
//	                                      --scp-source USER@HOST,
//	                                      --scp-password-file FILE,
//	                                      --remote-dir DIRECTORY (default
//	                                      /var/lib/switchcert/staging),
//	                                      --chain, --cert FILE to compare with;
//	                                      always needs --force
//	upload-ssh-host-key-scp               SSH host key of your own over SCP;
//	                                      --scp-source USER@HOST,
//	                                      --scp-password-file FILE,
//	                                      --remote-file PATH, --key FILE, a
//	                                      copy to check
//	vlan create VLAN NAME                 create a VLAN
//	vlan delete VLAN                      delete a VLAN
//	vlan set VLAN PORT MODE               untagged, tagged or excluded
//
// Each of them asks before it changes anything, and takes these flags:
//
//	--dry-run   print what would be done and send nothing. What gngsw would refuse
//	            without asking the switch, such as VLAN 5000, a backend that cannot
//	            do it or a protected port without --force, is refused with the same
//	            exit code. The switch is not asked, so it can still refuse the rest.
//	            Its passwords and communities are not read or asked for
//	--force     allow a write that disturbs a protected port, "pvid" and
//	            "vlan set" on a trunk port, "set-service" and
//	            "snmp-community" where they could lock you out (see
//	            below), "ip6" for what gngsw's own connection needs, "generate-ssh-host-key" on a stack,
//	            "upload-ssh-host-key-scp" over a key that is there or with
//	            SSH on, and the few that always need it, such as "ip set"
//	-y, --yes   do not ask; warnings are printed all the same, but for that of
//	            save-config, which is always true
//
// For upload-certificate-scp, put BASE-server.pem in the remote directory first,
// and BASE-root.pem as well with --chain. BASE is the switch address with each
// "." replaced by "-", such as 192-0-2-10. HTTPS is on afterwards, even if it was
// off before.
//
// Both uploads check the certificate before they send anything, for
// upload-certificate-scp only with --cert, and afterwards compare it with what the
// switch presents. If the switch took it but presents another one, or could not be
// asked, the command says so and fails. After upload-certificate that is expected while
// HTTPS is off, as the manuals want it: turn HTTPS on and run https-certificate. If
// upload-certificate-scp copied the certificate and only the save is open, the error says
// so, and whether the new one is in use: do not upload it again.
//
// upload-ssh-host-key-scp works over telnet and console only. It checks the key given with
// --key, which is not sent, and prints its fingerprint. If SSH is on, it turns it off for the
// copy and on again, and compares the key that the switch presents, unless it does not know
// where SSH is; then it says so before it asks. That SSH is off is never saved.
//
// Protected ports come from the inventory, so with --host there are none.
//
// Over ssh, telnet and console on the M4300s and S3300, "pvid" and "vlan set" put the port
// in switchport mode general, which can take it out of its other VLANs. A trunk
// port, such as an uplink, is therefore refused without --force, protected or not.
// On the S3300 that is every port that is tagged in a VLAN. A trunk that carries only
// its native VLAN, and a member of a LAG, are not recognised and not refused.
// A dry run contacts no switch, so it only prints a warning about this.
//
// set-service refuses without --force to turn off the service it goes over itself,
// and the last one that lets anybody in, as far as the switch says. The check and the
// command are two steps, so two people who turn off each other's service at the same
// moment can lock everybody out. Its commands come from NETGEAR's manuals and nobody
// has recorded them on a switch. It prints what else the service needs and what is
// not known.
//
// The name of an SNMP community is its password. snmp-access shows only its length,
// and the snmp-community commands take a name from a file or standard input, or the
// position that snmp-access shows. These four work over SNMP on the GSM7252PS, S3300
// and M4300s, as the text of NETGEAR's MIB says, and with --backend ssh, telnet or console on the
// GSM7252PS and M4300s, as its manuals say. Nobody has tried them on a real
// switch. Without --force, change and remove refuse what could end the access over
// SNMP: a community that gngsw itself uses, and the last read-write one. Over SNMP, change never
// takes the write community that it uses itself, nor any other if the switch hides the
// names, so that it is not known which one that is. On the command line the switch may
// log the name of the community, and telnet sends it without encryption. If a step fails,
// the error says what is or may be left behind and how to finish or remove it. The question
// of change and remove shows what is at the position, and nothing is sent if the list
// changed until the answer. On the command line a removal moves the later ones up by one.
//
// Changes are lost when the switch restarts unless they are saved. On the S3300 the next
// login to the web UI saves them, whoever logs in; that of the command that made a change
// comes before it, so it should not (inferred, not measured). save-config
// saves them, on the M4300s only with --backend ssh, telnet or console, and upload-certificate-scp as
// part of its work. Both save everything that is running, including unsaved changes made
// by others.
// save-config prints whether the switch was seen to save. Nobody has yet restarted
// a switch to check the saved configuration.
//
// # Interrupting a write
//
// The first Ctrl-C or SIGTERM ends a write as soon as it is safe, which can take a
// minute: over SNMP, and over the web UI of the GS728TPP, cycling PoE or clearing
// a PoE fault first puts PoE back as it was, and upload-certificate-scp turns
// HTTPS back on if it was on, as upload-ssh-host-key-scp does with SSH. For that it waits up to 2 minutes for the end of a copy
// that the switch has begun, so it can take 4 minutes. The snmp-community commands
// finish what they began, and stopping them at once can leave the community out of
// service. The error says what is known about the change; read the setting back. The
// second signal stops the command at once.
//
// # Credentials
//
// The SNMP read community is taken from --community or --community-file, then the
// environment variable NGSW_COMMUNITY, then the inventory. If none of them has it, it
// is asked for, but only on a model with SNMP and not if --backend names another
// backend. The write community is taken from --write-community or
// --write-community-file, then NGSW_WRITE_COMMUNITY, then the inventory. The admin
// password is taken from --http-password or --http-password-file, then http.password
// in the inventory. It serves the web UI, SSH, telnet and NSDP writes, and the user
// name for SSH and telnet is admin.
//
// Other users of the computer may be able to see the arguments of a running program, so
// --community, --write-community, --http-password and a password in --scp-source give
// a warning, even if the command then fails. The read community "public" does not,
// since everybody knows it. Use a file or the inventory instead.
//
// A file holds the secret as its only line. The line break at the end is not part of
// it, but spaces are, with a warning. Bytes that are not UTF-8 are sent as they are. An
// empty file is an error. If the permissions let other users read or change the file
// there is a warning, also for a file on standard input, though not on Windows, where
// this is not checked. The name "-" stands for one line of standard input, and only one
// flag can have it. At a terminal gngsw says what to type, and what is typed is shown.
// The next line answers the question before a write; without one, and without --yes,
// nothing is changed:
//
//	gngsw --host 192.0.2.10 --model gsm7252ps --http-password-file - --backend http ports <pw.txt
//
// # The serial console
//
// --backend console uses the command line on the switch's serial port, for every command
// that works over SSH or telnet on the GSM7252PS, the M4300s and the S3300. The S3300's
// port seems to be for NETGEAR's support only and to need a special adapter. The console
// has to be asked for, and needs no --host:
//
//	gngsw --model m4300-24x --backend console --console /dev/ttyUSB0 --http-password-file pw.txt ports
//
// The console is that of --console, or the environment variable NGSW_CONSOLE, or
// console.device of the inventory. It is an error if the last two name different ones, as
// the wrong console is another switch, and nothing else notices that. The speed is
// that of --console-baud, NGSW_CONSOLE_BAUD or console.baud, or 115200. The user name is
// admin and the password that of the web UI.
//
// A port at another machine works if that has a console server which passes on every byte,
// such as ser2net with "tcp", not "telnet": --console tcp://HOST:PORT. The password goes
// there unencrypted. An SSH tunnel to such a port encrypts it: "ssh -L
// 2001:localhost:2001 HOST" and --console tcp://localhost:2001.
//
// A console is shared, so gngsw is careful with it. It takes the port for itself, and
// refuses one that another program has locked. It listens first, and types nothing while
// something is printed, as during a start. But do not use it while the switch starts: a start
// that prints nothing for a while cannot be told from a console that waits, and the keys can
// then stop the automatic boot or choose from a boot menu. It deletes a line that somebody left half
// typed. If somebody is logged in, it refuses, unless --console-use-open-session is given,
// and always in a configuration mode. It types the password only at the password prompt
// after its user name, and once. At the end it logs out, and warns if that did not work.
// Ctrl-C does that too; a killed gngsw leaves the console logged in.
//
// NETGEAR's help for that logout says "Any unsaved changes are lost". Nobody has tried whether
// it takes back what is running, so gngsw warns after each change over the console: read the
// setting back with another command, then use save-config if it is to stay.
//
// No console of a switch was ever recorded: that it behaves as telnet does is assumed.
// See "record".
//
// # Exit codes
//
//	0  success, or a dry run that refuses nothing; one that does gives the
//	   code of the change itself: 1, 2 or 4
//	1  error, or the answer to the question was no; also if the switch accepted a
//	   change and it could not be read back, which the error then says
//	2  wrong usage
//	3  the switch did not read back as requested; for save-config also that
//	   nothing showed that the switch saved
//	4  refused to protect a port, a trunk, or your access to the switch;
//	   see --force
//
// The completion command writes shell completion scripts.
package main

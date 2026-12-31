package cmdsecret

import (
	"strings"
	"testing"
)

// In a command here, <...> is what has to be hidden.
func TestHide(t *testing.T) {
	for _, marked := range []string{
		// Both manuals.
		"snmp-server community <Zzqx>",
		"no snmp-server community ipaddr 192.0.2.0 <Zzqx>",
		"snmp-server community ipmask 255.255.255.0 <Zzqx>",
		"snmp-server community rw <Zzqx>",
		`snmp-s com <"Zzqx Zzqx" rw>`,
		"snmptrap <Zzqx ipaddr 192.0.2.7 snmpversion snmpv2>",
		"no snmptrap mode <Zzqx 192.0.2.7>",
		"username snmpv3 encryption bob des <Zzqx>",
		`USERNAME  SNMPv3 encryption "bob b" DES  <Zzqx>`,
		"username snmpv3 encryption encrypted bob des <Zzqx>",
		"username snmpv3 encryption encrypted des <Zzqx>", // a user "encrypted"
		"users snmpv3 encryption bob des <Zzqx>",
		"user s e bob d <Zzqx>",
		"CLI:admin: username bob password <Zzqx level 15>",
		`username "bob b" password <"Zzqx Zzqx" level 15>`,
		"username bob password <Zzqx Zzqx>",
		"username bob password <Zzqx encrypted override-complexity-check>",
		"username bob level 1 password <Zzqx>",
		"username bob level 1 override-complexity-check password <Zzqx Zzqx>",
		"username password password <Zzqx>",
		"usern bob p <Zzqx Zzqx>",
		"user bob pass <Zzqx> level 1",
		"us bob l 1 o p <Zzqx>",
		"user 1 password <Zzqx Zzqx>",
		"user 1 password <encrypted 42 65 74 74 65 72>",
		"enable password <Zzqx>",
		"en p <Zzqx> encrypted",
		"enable password encrypted <Zzqx>",
		`(Switch) #enable password <"Zzqx Zzqx">`,
		"password <Zzqx>",
		"(Switch) (Config-line)# password <Zzqx> encrypted",
		"CLI:admin:password <Zzqx>",
		"  passw <Zzqx>  ",
		"password encrypted <42 65>",
		"key <Zzqx>",
		"(Tacacs)#key encrypted <Zzqx Zzqx>",
		"radius server key auth 192.0.2.7 <encrypted Zzqx>",
		"radius server key acct radius.example <Zzqx>",
		"tacacs-server key <Zzqx>",
		"tacacs-server key <encrypted Zzqx>",
		"no tacacs-server key <Zzqx>",
		"tacacs-s k <Zzqx>",
		"tacacs-server keystring <Zzqx>",
		"ip vrrp 1 authentication simple <Zzqx>",
		"ip ospf authentication encrypt <Zzqx 5>",
		"ip rip auth s <Zzqx>",
		"area 1 virtual-link 192.0.2.7 authentication encrypt <Zzqx 5>",

		// The manual of the M4300.
		"client 192.0.2.7 server-key <7 Zzqx>",
		"server-key <Zzqx>",
		"proxy-ip-address 192.0.2.7 port 80 username bob password <0 Zzqx>",
		"proxy-ip-address 192.0.2.7 password <Zzqx>",
		"exception dump ftp-server 192.0.2.7 username bob password <Zzqx>",

		// Other switches.
		"snmp-server community-group <Zzqx admins>",
		"snmp-server host 192.0.2.7 <traps version 2 Zzqx>",
		"snmp-server user bob <admins auth md5 Zzqx>",
		"sntp authentication-key 1 md5 <Zzqx>",
		"ntp authentication-key 1 <Zzqx>",
		"radius-server host 192.0.2.7 key <Zzqx>",
		"radius-server key <7 Zzqx>",
		"tacacs-server host 192.0.2.7 timeout 5 key <Zzqx>",

		"copy scp://bob:<Zzqx>@192.0.2.7/a/b nvram:script",
		"copy nvram:script sftp://bob:<Zz@q/x>@[2001:db8::7]/x noverify",
		"copy ftp://bob:<Zzqx>@192.0.2.7/x ftp://bob:<Zzqx>@192.0.2.8/x",

		"username bob password <Zzqx>\r\nsnmptrap <Zzqx>\nLink Up: 1/0/7",
		`key <"Zzqx snmptrap Zzqx" encrypted>`, // one within the other
		"password <Zzqx>\r\nkey <Zzqx>\r\n",

		// These may be a password too.
		"Password <changed>",
		"User admin password <changed>",
	} {
		plain := strings.NewReplacer("<", "", ">", "").Replace(marked)
		want := ""
		for i, part := range strings.Split(marked, "<") {
			if i > 0 {
				_, rest, _ := strings.Cut(part, ">")
				part = "(hidden)" + rest
			}
			want += part
		}
		if got := Hide(plain); got != want {
			t.Errorf("%q: %q, want %q", plain, got, want)
		}
	}
}

func TestOrdinaryTextStays(t *testing.T) {
	for _, text := range []string{
		"",
		"Link Up: 1/0/7  ",
		"Password changed for user admin",
		"User admin password changed by console",
		"Enable password is not set",
		"Invalid password entered",
		"there is no password set",
		"Password:\r\nWelcome",
		"Key exchange failed",
		"SSHD: host key is missing",
		"Authentication failed for user bob from 192.0.2.7",
		"User bob logged in from 192.0.2.7",
		"SNMP community list changed",
		"snmpTrapTask: queue is full",
		"snmp-server contact office",
		"snmp-server enable traps linkmode",
		"no snmptrap source-interface",
		"snmptrap source-interface 1/0/1",
		"username bob nopassword level 1",
		"username bob level 1",
		"username bob unlock",
		"no username bob",
		"username snmpv3 accessmode bob readonly",
		"username snmpv3 authentication bob md5",
		"username snmpv3 encryption bob none",
		"username snmpv3 encryption bob des",
		"no username snmpv3 encryption bob",
		"passwords min-length 8",
		"passwords strength minimum numeric-characters 2",
		"enable authentication default",
		"no enable password",
		"no password",
		"radius server host auth 192.0.2.7 name office port 1812",
		"radius server key auth 192.0.2.7", // it asks for the key
		"radius server msgauth 192.0.2.7",
		"tacacs-server host 192.0.2.7",
		"tacacs-server keystring",
		"ignore server-key",
		"auth-type session-key",
		"crypto key generate rsa",
		"lacp admin key 5",
		"ip ospf authentication none",
		"aaa authentication login default local",
		"sntp server 192.0.2.7",
		"exception dump ftp-server 192.0.2.7",
		"copy scp://bob@192.0.2.7/x nvram:script",
		"copy tftp://192.0.2.7/x nvram:script",
		"http://192.0.2.7:8080/x",
	} {
		if got := Hide(text); got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
}

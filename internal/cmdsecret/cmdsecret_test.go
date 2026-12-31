package cmdsecret

import (
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// In a command here, {...} is what has to be hidden.
func TestHideInMessage(t *testing.T) {
	for _, marked := range []string{
		// Both manuals.
		"snmp-server community {Zzqx}",
		"no snmp-server community ipaddr 192.0.2.0 {Zzqx}",
		"snmp-server community ipmask 255.255.255.0 {Zzqx}",
		"snmp-server community rw {Zzqx}",
		`snmp-s com {"Zzqx Zzqx" rw}`,
		"snmptrap {Zzqx ipaddr 192.0.2.7 snmpversion snmpv2}",
		"no snmptrap mode {Zzqx 192.0.2.7}",
		"username snmpv3 encryption bob des {Zzqx}",
		`USERNAME  SNMPv3 encryption "bob b" DES  {Zzqx}`,
		"username snmpv3 encryption encrypted bob des {Zzqx}",
		"username snmpv3 encryption encrypted des {Zzqx}", // a user "encrypted"
		"users snmpv3 encryption bob des {Zzqx}",
		"user snmpv en bob d {Zzqx}",
		"CLI:admin: username bob password {Zzqx level 15}",
		`username "bob b" password {"Zzqx Zzqx" level 15}`,
		"username bob password {Zzqx Zzqx}",
		"username bob password {Zzqx encrypted override-complexity-check}",
		"username bob level 1 password {Zzqx}",
		"username bob level 1 override-complexity-check password {Zzqx Zzqx}",
		"username password password {Zzqx}",
		"usern bob pas {Zzqx Zzqx}",
		"user bob pass {Zzqx level 1}",
		"user bob l 1 o pas {Zzqx}",
		"user 1 password {Zzqx Zzqx}",
		"user 1 password {encrypted 42 65 74 74 65 72}",
		"enable password {Zzqx}",
		"ena pas {Zzqx encrypted}",
		"enable password {encrypted Zzqx}",
		`(Switch) #enable password {"Zzqx Zzqx"}`,
		"password {Zzqx}",
		"(Switch) (Config-line)# password {Zzqx encrypted}",
		"CLI:admin:password {Zzqx}",
		"  passw {Zzqx  }",
		"password {encrypted 42 65}",
		"key {Zzqx}",
		"(Tacacs)#key {encrypted Zzqx Zzqx}",
		"radius server key auth 192.0.2.7 {encrypted Zzqx}",
		"radius server key acct radius.example {Zzqx}",
		"tacacs-server key {Zzqx}",
		"tacacs-server key {encrypted Zzqx}",
		"no tacacs-server key {Zzqx}",
		"tacacs-s k {Zzqx}",
		"tacacs-server keystring {Zzqx}",
		"ip vrrp 1 authentication simple {Zzqx}",
		"ip ospf authentication encrypt {Zzqx 5}",
		"ip rip auth si {Zzqx}",
		"area 1 virtual-link 192.0.2.7 authentication encrypt {Zzqx 5}",

		// The manual of the M4300.
		"client 192.0.2.7 server-key {7 Zzqx}",
		"server-key {Zzqx}",
		"proxy-ip-address 192.0.2.7 port 80 username bob password {0 Zzqx}",
		"proxy-ip-address 192.0.2.7 password {Zzqx}",
		"exception dump ftp-server 192.0.2.7 username bob password {Zzqx}",

		// Other switches.
		"snmp-server community-group {Zzqx admins}",
		"snmp-server host 192.0.2.7 {traps version 2 Zzqx}",
		"snmp-server user bob {admins auth md5 Zzqx}",
		"sntp authentication-key {1 md5 Zzqx}",
		"ntp authentication-key {1 Zzqx}",
		"radius-server host 192.0.2.7 key {Zzqx}",
		"radius-server key {7 Zzqx}",
		"tacacs-server host 192.0.2.7 timeout 5 key {Zzqx}",

		"copy scp://bob:{Zzqx}@192.0.2.7/a/b nvram:script",
		"copy scp://bob:{Zz@qx}@192.0.2.7/a/k.key nvram:sshkey-rsa2",
		"copy nvram:script sftp://bob:{Zz@q/x}@[2001:db8::7]/x noverify",
		"copy ftp://bob:{Zzqx@192.0.2.7/x ftp://bob:Zzqx}@192.0.2.8/x",

		`key {"Zzqx snmptrap Zzqx" encrypted}`, // one within the other

		// A log can have more around the command.
		"CLI: enable password {Zzqx (success)}",
		"CLI: enable password {Zzqx, OK}",
		"CLI: password {Zzqx ; exit}",
		"User:admin Command:key {Zzqx Status:ok}",
		"executed 'enable password {Zzqx' from 192.0.2.7}",
		"executed 'password {Zzqx' from 192.0.2.7}",
		`"password {Zzqx"}`,
		"[admin] password {Zzqx}",
		"exit; password {Zzqx}",
		"exit, password {Zzqx}",
		"cmd=password {Zzqx}",
		"admin|password {Zzqx}",
		"admin/key {Zzqx}",
		"admin - key {Zzqx}",
		"(Switch) >password {Zzqx Zzqx}",
		"(Config)key {Zzqx Zzqx}",
		"password {Zzqx Zzqx}",
		"password {7 Zzqx}",
		"key {7 Zzqx}",
		"enable password {level 15 Zzqx}",
		"user bob password {Zzqx Zzqx}",
		"username\tbob\t password\t{Zzqx}",
		"Password changed by bob, password {Zzqx}",
		"snmptrap source-interface 1; snmptrap {Zzqx}",

		// A line break can be anywhere.
		"username bob password\r\n{Zzqx}",
		"username bob password {Zzqx\r\nZzqx}",
		"enable password\n{Zzqx}",
		"Link Up\npassword {Zzqx}",

		// Other words for a secret.
		"username bob secret {Zzqx}",
		"username bob privilege 15 password {Zzqx}",
		"username snmpv3 authentication bob md5 {Zzqx}",
		"enable secret {Zzqx}",
		"enable secret {5 Zzqx}",
		"set passphrase {Zzqx}",
		"key-string {Zzqx}",
		"crypto pre-shared-key {Zzqx}",

		`copy "scp://:{Zz qx}@192.0.2.7/x" nvram:script`,
		"copy scp://:{Zzqx}@192.0.2.7/x nvram:script",
		`copy "scp://bob:{Zz "qx}@192.0.2.7/x" nvram:script`,

		// Digits are a password too after a user name, and even after none.
		"copy scp://bob:{12345678}@192.0.2.7/x nvram:script",
		"copy scp://bob:{1234/ab}@192.0.2.7/x nvram:script",
		"copy ftp://bob:{12 34}@192.0.2.7/x nvram:script",
		"copy sftp://bob.smith:{1234/ab}@192.0.2.7/x nvram:script",
		"copy scp://:{1234/ab}@192.0.2.7/x nvram:script",
		"copy scp://192.0.2.7:{1234}@192.0.2.8/x nvram:script",
		"copy http://bob:{12345678}@192.0.2.7/x nvram:script",
		"copy http://:{1234/ab}@192.0.2.7/x nvram:script",
		"username bob password {scp://a:b@c d}", // one within the other

		// A sentence can have the password.
		"Password {changed from Zzqx to Zzqy}",
		"Password {changed with Zzqx}",
		"Password {changed to Zzqx}",
		"Password {changed by bob with Zzqx}",
		"Password {is changed to Zzqx}",
		"Password {updated for bob: Zzqx}",
		"Password {updated for bob:Zzqx}",
		"Password {for bob: Zzqx changed}",
		"Password {changed by bob due to age: Zzqx}",
		"Password {changed at 12:34 to Zzqx}",
		"password {for bob Zzqx}",
		"password {is Zzqx}",
		"Password {changed Zzqx}",
		"Password {changed for bob from 192.0.2.7: Zzqx}",
		"Password {changed for bob from 2001:db8::7 to Zzqx}",
		"Password {changed for bob via https://192.0.2.7:Zzqx}",
		"Password {changed for bob via https://192.0.2.7/?x=Zzqx}",
		"Password {changed for bob via https://Zzqx@192.0.2.7/}",
		"Password {changed for bob via https://bob:Zzqx@192.0.2.7/}",
		"User admin password {reset to Zzqx}",

		"password: {Zzqx Zzqx}",
		"Password:{Zzqx}",
		"password={Zzqx}",
		"New password = {Zzqx}",
		"http_password={Zzqx}",
		"username=bob&password={Zzqx&level=1}",
		`"newPassword":{"Zzqx","n":1}`,
		"passwd: {Zzqx}",
		"pass={Zzqx}",
		"secret={Zzqx}",
		"pass: {12}",
		"password: {12 fail: 0}",
		"key: {Zzqx Zzqx}",
		"key={Zzqx}",
		"tacacs_key = {Zzqx}",
		"key-string: {Zzqx}",
		"Community: {Zzqx}",
		"community={Zzqx, access=ro}",
		"SNMP community name: {Zzqx}",
		`"community":{"Zzqx"}`,
		"passwd {Zzqx}",
		"user bob passwd {Zzqx}",

		// After a colon or prompt it is taken for a command.
		"Error: password {expired}",
		"#key {mismatch}",
	} {
		plain := strings.NewReplacer("{", "", "}", "").Replace(marked)
		want := ""
		for i, part := range strings.Split(marked, "{") {
			if i > 0 {
				_, rest, _ := strings.Cut(part, "}")
				part = "(hidden)" + rest
			}
			want += part
		}
		if got := HideInMessage(plain); got != want {
			t.Errorf("%q: %q, want %q", plain, got, want)
		}
	}
}

func TestOrdinaryMessagesStay(t *testing.T) {
	for _, text := range []string{
		"",
		"Link Up: 1/0/7  ",
		"Password changed for user admin",
		"User admin password changed by console",
		"Enable password is not set",
		"Invalid password entered",
		"Password changed",
		"Password Changed.",
		"Enable password updated!",
		"User admin password expired",
		"Password for user bob changed",
		"Password has been reset by console",
		"Password must have 8 characters",
		"Key mismatch",
		"SSH-key rejected",
		"us 5 p 2",
		"en p 5",
		"PR 5 of 7 p done",
		"Keys present",
		"snmptr source-interface 1/0/1",
		"http://192.0.2.7:80/a?mail=bob@example.org",
		"sftp://192.0.2.7:22 for bob@example.org",
		"there is no password set",
		"Password:\r\nWelcome",
		"Password: ",
		"Password: changed by admin",
		"passwd changed for bob",
		"password will expire in 5 days",
		"password change failed",
		"Password change failed for user bob",
		"Password changed by bob from 192.0.2.7",
		"Password changed for bob at 12:34",
		"Password changed for bob on Jan 01 12:34:56",
		"Password changed for user bob from 192.0.2.7:4022",
		"Password changed for user bob from 2001:db8::7",
		"Password changed for user bob from fe80::7%1.",
		"Password changed for user bob from [2001:db8::7]:4022 at 12:34:56",
		"Password changed for user bob via https://192.0.2.7:8443/base/x.html",
		"Self test pass: 12 fail: 0",
		"Self test pass=12, failed=0",
		"SSH key: missing",
		"monkey: brown",
		"Password rejected due to its length",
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
		"copy scp://bob@192.0.2.7/a/k.key nvram:sshkey-rsa2",
		"copy tftp://192.0.2.7/x nvram:script",
		"http://192.0.2.7:8080/x",
	} {
		if got := HideInMessage(text); got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
}

// mark puts [] around what was found.
func mark(text string, spans []Span) string {
	slices.SortFunc(spans, func(a, b Span) int { return a.Start - b.Start })
	out, at := "", 0
	for _, span := range spans {
		if span.Start >= at {
			out += text[at:span.Start] + "[" + text[span.Start:span.End] + "]"
			at = span.End
		}
	}
	return out + text[at:]
}

func TestInPage(t *testing.T) {
	for _, want := range []string{
		"<td>username bob password [Zzqx level 1]</td><td>x</td>",
		"<td>snmptrap [Zzqx]</td><td>snmptrap [Zzqx]</td>",
		"<td>username&nbsp;bob&nbsp;password&nbsp;[Zzqx]</td>",
		`{"log":"username bob password [Zzqx level 1]","n":1}`,
		`{"log":"username bob password [\"Zz qx\" level 1]","n":1}`,
		`x = 'username bob password [Zzqx]'; y = "z";`,
		`don't: <a title="username bob password [Zzqx]" href="/x">`,
		`<td>username bob password ["Zz qx" level 1]</td>`,
		`x = "username bob password [Zzqx]\nLink Up";`,
		`<a title="username bob password [Zzqx]&#10;Link Up">`,
		`<a title="username bob password [Zzqx]&#xA;Link Up">`,
		`<a href="scp://bob:[Zzqx]@192.0.2.7/x">x</a>`,
		"username bob password [Zzqx]\r\n<p>",

		`<a href="scp://bob:[12345678]@192.0.2.7/x">x</a>`,
		"http://192.0.2.7:80/a?mail=bob@example.org",
		"x = `scp://bob:[Zzqx]`+`z@h`;",
		"http://h:80/a,http://h:80/b,scp://bob:[Zz@qx]@h",
		"scp://bob:[Zzqx]@h scp://bob:x scp://bob:[Zzqx]@h",

		"<td>CLI: password [Zzqx]</td>",
		"<td>CLI:admin:password [Zzqx]</td>",
		"<td>CLI:admin: enable password [Zzqx]</td>",
		"<td>CLI:192.0.2.7:bob:key [Zzqx]</td>",
		"<td>(Switch) #password [Zzqx]</td>",
		"<td>(Switch) &gt;password [Zzqx]</td>",
		"<td>(Switch)&nbsp;&#62;enable password [Zzqx]</td>",
		"<td>(Switch)&nbsp;#enable&nbsp;password&nbsp;[Zzqx]</td>",
		"(Switch) (Config-line)# user bob password [Zzqx level 1]<br>",
		"<td>proxy-ip-address 192.0.2.7 password [Zzqx]</td><td>proxy-ip-address 192.0.2.7 password [Zzqx]</td>",

		// After a digit a quote begins no string.
		`<td>12" rack username bob password [Zz"qx]</td>`,
		`<td>6' rack username bob password [Zz'qx]</td>`,
		`f("username bob password [Zzqx]", 12, "username bob password [Zzqx]");`,
		"don\"t\nusername bob password [Zz\"qx]\n",

		// These stay, as docs/recording.md says.
		"<td>password Zzqx</td>",
		"<td>key Zzqx</td>",
		"<td>enable password Zzqx</td>",
		"<td>user bob password Zzqx</td>",
		"<td>password encrypted Zzqx</td>",
		"<td>key encrypted Zzqx</td>",
		"#password input { color: red }",
		":not(.x) #password input { color: red }",

		"<td>Username and password </td><td>x</td>",
		"<td>Username and password required</td>",
		`x = "snmptrap " + name + "y";`,
		`x = "snmptrap ";`,
		"var snmptrap = 5;",
		"<td>Keys Present</td>",
		"<td>Key Length</td>",
		"<option>Key 1</option>",
		"<td>Password Aging</td>",
		"<td>Enable Password Status</td>",
		"<th>Users  Password Status</th>",
		"{a:key }",
	} {
		text := strings.NewReplacer("[", "", "]", "").Replace(want)
		if got := mark(text, InPage(text)); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

// A page can be one line of megabytes. A time that grows with the square of the length would be
// 1024 times as long here, and one that grows with the length 32 times.
func growsWithTheSquare(t *testing.T, name, part string, length int, search func(text string)) {
	t.Helper()
	const times = 32
	shortest := func(text string, runs int) time.Duration {
		best := time.Duration(math.MaxInt64)
		for range runs {
			start := time.Now()
			search(text)
			best = min(best, time.Since(start))
		}
		return max(best, 1)
	}
	short, long := strings.Repeat(part, length/len(part)), strings.Repeat(part, times*length/len(part))
	grown := 0.0
	for range 5 { // another program can hold up a run, but hardly each
		if grown = float64(shortest(long, 1)) / float64(shortest(short, 5)); grown < 200 {
			return
		}
	}
	t.Errorf("%s: %d times the length takes %.0f times as long", name, times, grown)
}

var longLines = map[string]string{
	"commands":       "<td>username bob password Zzqx</td>",
	"without tags":   "snmptrap = 1; username and password (Switch) #password = ",
	"a port":         "http://h:80/a,",
	"a port, spaces": "http://h:80/a ",
	"no at":          "scp://bob:Zzqx,",
	"no at, spaces":  "scp://bob:Zzqx ",
	"passwords":      "scp://bob:Zzqx@h ",
	"open quotes":    `username "bob password Zzqx<`,
	"trap source":    "snmptrap source-interface ",
	"another start":  "proxy-ip-address 192.0.2.7 password Zzqx<",
	"key later":      "radius-server host 192.0.2.7 <",
}

func TestOneLongLine(t *testing.T) {
	for name, part := range longLines {
		growsWithTheSquare(t, name, part, 1<<10, func(text string) { InPage(text) })
	}
}

// The same without the expressions, whose time would hide a short search from the start of the
// line. Each secret is short, as in a URL, or the first would go up to the end of the line and
// nothing be left to search.
func TestEndsInOneLongLine(t *testing.T) {
	for name, part := range longLines {
		for kind, ends := range map[string]func(text string) endFunc{
			"line": func(text string) endFunc { return toLineEnd(text)() },
			"page": func(text string) endFunc { return (&quoteScanner{text: text}).end },
			"URL":  func(text string) endFunc { return urlEnd(text, " <", (&quoteScanner{text: text}).end) },
		} {
			growsWithTheSquare(t, name+", "+kind, part, 4<<10, func(text string) {
				end, from := ends(text), 0
				for start := max(strings.LastIndex(part, "Zzqx"), 9); start < len(text); start += len(part) {
					if start >= from {
						from = end("scp://bob:", start, min(start+4, len(text)))
					}
				}
			})
		}
	}
}

func TestInSession(t *testing.T) {
	for _, want := range []string{
		"(Switch) #enable password [Zzqx Zzqx]\r\n(Switch) #",
		"(Switch) >password [Zzqx]\r\n",
		"(Tacacs)#key [Zzqx]\r\n",
		"key encrypted [Zzqx Zzqx]\r\n",
		"enable password level 15 [Zzqx]",
		"username bob level 1 password [Zzqx Zzqx]",
		"user bob password encrypted [Zzqx Zzqx]",
		"user 1 password [Zzqx Zzqx]",
		"client 192.0.2.7 server-key [7 Zzqx]",
		"enable secret level 5 [Zzqx]",
		"sntp authentication-key 1 md5 [Zzqx]",
		"copy http://:[Zzqx]@192.0.2.7/x nvram:script",
		"copy scp://bob:[12345678]@192.0.2.7/x nvram:script",

		"Key switch",
		"Key Length: 1024",
		"Keys Present",
		"Key 1",
		"Password Aging (days)",
		"Users  Password Status\r\n",
		"SSHD: key exchange",
	} {
		text := strings.NewReplacer("[", "", "]", "").Replace(want)
		if got := mark(text, InSession(text)); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// The captures of the repository have no command with a secret.
func TestCapturesStay(t *testing.T) {
	files := 0
	err := filepath.WalkDir("../..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); path != "../.." && strings.HasPrefix(name, ".") || name == "tmp" {
				return filepath.SkipDir
			}
			return nil
		}
		if ext := filepath.Ext(path); !strings.Contains(filepath.ToSlash(path), "/testdata/") || ext == ".go" || ext == ".md" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			text := string(data)
			found := InPage(text)
			if !strings.Contains(text, "<") {
				found = append(found, InSession(text)...)
			}
			for _, span := range found {
				t.Errorf("%q would be hidden", text[max(0, span.Start-40):span.End])
			}
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 200 {
		t.Errorf("only %d captures", files)
	}
}

package recording

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

func cleanText(t *testing.T, s *Secrets, text string, what kind) string {
	t.Helper()
	out, err := s.clean([][]byte{[]byte(text)}, what)
	if err != nil {
		t.Fatal(err)
	}
	return string(out[0])
}

func TestKnownSecretsInEveryForm(t *testing.T) {
	const secret = `p&s"w<o'r+d/ é`
	s := &Secrets{}
	s.Add("admin password", secret)
	for name, text := range map[string]string{
		"plain": secret, "query": url.QueryEscape(secret), "path": url.PathEscape(secret),
		"lower case": strings.ToLower(url.QueryEscape(secret)),
		"base64":     base64.StdEncoding.EncodeToString([]byte(secret)), "hex": hex.EncodeToString([]byte(secret)),
		"HEX":     strings.ToUpper(hex.EncodeToString([]byte(secret))),
		"HTML":    "p&amp;s&quot;w&lt;o&#39;r+d/ é",
		"wrapped": secret[:4] + "\r\n" + secret[4:],
	} {
		if got := cleanText(t, s, "before "+text+" after", knownOnly); got != "before [REMOVED] after" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// A secret can come in pieces, and each piece keeps its place.
func TestSecretAcrossChunks(t *testing.T) {
	s := &Secrets{}
	s.Add("admin password", testSecret)
	var chunks [][]byte
	for _, b := range []byte("a " + testSecret + " b") {
		chunks = append(chunks, []byte{b})
	}
	out, err := s.clean(chunks, knownOnly)
	if err != nil || len(out) != len(chunks) {
		t.Fatalf("%d chunks, %v", len(out), err)
	}
	joined := ""
	for _, chunk := range out {
		joined += string(chunk)
	}
	if joined != "a [REMOVED] b" || string(out[len(out)-1]) != "b" {
		t.Errorf("%q", joined)
	}
}

func TestPatterns(t *testing.T) {
	s := &Secrets{}
	for text, secret := range map[string]string{
		"username admin password abcXYZ level 15":     "abcXYZ",
		"enable password encrypted 0011aabb":          "0011aabb",
		"snmp-server community qqzz rw":               "qqzz",
		"Shared Secret....... s3kr1t":                 "s3kr1t",
		"users snmpv3 encryption x\nauth-key 9f8e7d":  "9f8e7d",
		"hash $1$abcd$efgh.ijk end":                   "$1$abcd$efgh.ijk",
		"key 00112233445566778899aabbccddeeff end":    "00112233445566778899aabbccddeeff",
		"-----BEGIN RSA PRIVATE KEY-----\nAAAA\nBBBB": "BBBB",
	} {
		if got := cleanText(t, s, text, terminalText); strings.Contains(got, secret) || !strings.Contains(got, "[REMOVED]") {
			t.Errorf("%q: %q", text, got)
		}
	}
	for text, secret := range map[string]string{
		`<input type="password" name="x" value="abc">`:      "abc",
		`<INPUT value='tok123' type=hidden name=csrfToken>`: "tok123",
		`<input type=hidden name="hash" value=4f4f>`:        "4f4f",
		`var sessionId = "zzz9";`:                           "zzz9",
		`<Community>qqzz</Community>`:                       "qqzz",
		"Set-Cookie: SID=abcdef; path=/":                    "abcdef",
		`<a href="/x.html?Gambit=abcdefgh">`:                "abcdefgh",
	} {
		if got := cleanText(t, s, text, webText); strings.Contains(got, secret) || !strings.Contains(got, "[REMOVED]") {
			t.Errorf("%q: %q", text, got)
		}
	}
	for _, text := range []string{"VLAN 1 default", "Password:", "1/0/1 28:c6:8e:00:00:01", "<td>PoE</td>"} {
		if got := cleanText(t, s, text, terminalText); got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
	if len(s.Replaced()) == 0 {
		t.Error("nothing was counted")
	}
}

// The mark for a secret must not hold a secret.
func TestAnotherMark(t *testing.T) {
	s := &Secrets{}
	s.Add("admin password", "REMOVED")
	if got := cleanText(t, s, "a REMOVED b", knownOnly); got != "a [########] b" {
		t.Errorf("%q", got)
	}
}

// Nothing is written if a secret cannot be taken out.
func TestSecretThatStaysPreventsWriting(t *testing.T) {
	s := &Secrets{}
	for _, secret := range []string{"E", "#", "-", "~"} { // one in every mark
		s.Add("admin password", secret)
	}
	r := smallRecording(t)
	directory := t.TempDir()
	if _, err := r.Write(context.Background(), directory, s, false); err == nil {
		t.Error("written")
	}
	if files, err := os.ReadDir(directory); err != nil || len(files) != 0 {
		t.Errorf("%d files, %v", len(files), err)
	}
}

func smallRecording(t *testing.T) *Recording {
	t.Helper()
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	stream := &Stream{}
	for _, event := range []Event{
		{Data: []byte("(attic-sw) >")}, {Sent: true, Data: []byte("enable\r\n")}, {Data: []byte("Password:")}, {Sent: true, Data: []byte(testSecret + "\r\n")},
		{Data: []byte("(attic-sw) #")}, {Sent: true, Data: []byte("show running-config interface 1/0/1\r\n")},
		{Data: []byte("show running-config interface 1/0/1\r\ndescription 'Alice desk'\r\npassword " + testSecret + "\r\nxy\r\n(attic-sw) #")},
	} {
		stream.Add(event.Sent, event.Data)
	}
	return &Recording{
		Model: m, Host: "attic-sw.example", Started: time.Unix(0, 0), Notes: []string{"ssh: complete"},
		Presented: map[string]any{"ssh_host_key": "none"},
		Tables: []Table{{OID: "1.3.6.1.2.1.1", Rows: []snmp.Row{
			{OID: "1.3.6.1.2.1.1.4.0", SnmpType: "OctetString", Value: "bob@" + testSecret},
			{OID: "1.3.6.1.2.1.1.5.0", SnmpType: "OctetString", Value: "attic-sw"},
			{OID: "1.3.6.1.2.1.1.6.0", SnmpType: "OctetString", Value: "xy"},
			{OID: "1.3.6.1.2.1.31.1.1.1.18.1", SnmpType: "OctetString", Value: []byte("Alice desk")},
		}}},
		Web: []Exchange{{
			Method: "GET", Path: "/" + testSecret + "/a page.html", Status: 200, Header: http.Header{"Set-Cookie": {"SID=" + testSecret}},
			Body: []byte("<title>attic-sw</title><!-- " + url.QueryEscape(testSecret) + " -->"),
		}, {Method: "GET", Path: "/x/" + testSecret + ".html", Status: 200, Body: []byte("x")}},
		Sessions: []Session{{model.BackendSSH, stream}},
	}
}

func readAll(t *testing.T, directory string) (names, text string) {
	t.Helper()
	files, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(directory, f.Name())) //nolint:gosec // our own
		if err != nil {
			t.Fatal(err)
		}
		if info, err := f.Info(); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, %v", f.Name(), info.Mode(), err)
		}
		names += f.Name() + "\n"
		text += string(data)
		if strings.HasSuffix(f.Name(), ".jsonl") {
			for line := range strings.Lines(string(data)) {
				if !json.Valid([]byte(line)) {
					t.Errorf("%s: not JSON: %s", f.Name(), line)
				}
			}
		}
	}
	return names, text
}

func TestWrite(t *testing.T) {
	for _, hide := range []bool{false, true} {
		s := &Secrets{}
		s.Add("admin password", testSecret)
		directory := t.TempDir()
		summary, err := smallRecording(t).Write(context.Background(), directory, s, hide)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(summary, PrivateNote+"\n") {
			t.Errorf("the summary begins with %.80q", summary)
		}
		names, text := readAll(t, directory)
		if !strings.Contains(text, `"from":"program","data":"[REMOVED]\r\n"`) || !strings.Contains(text, `"from":"program","data":"show running-config`) {
			t.Errorf("hide %v: what the program sent is not there", hide)
		}
		for _, secret := range []string{testSecret, url.QueryEscape(testSecret), testSecret[:7]} { // a file name has no "+"
			if strings.Contains(names+text+summary, secret) {
				t.Errorf("hide %v: a secret was written", hide)
			}
		}
		aliceHex := hex.EncodeToString([]byte("Alice desk"))
		for _, name := range []string{"attic-sw", "Alice desk", aliceHex} {
			if strings.Contains(text, name) == hide {
				t.Errorf("hide %v: %q there: %v", hide, name, !hide)
			}
		}
		if !strings.Contains(summary, "xy") && !strings.Contains(summary, "too short") {
			t.Errorf("the short name is not mentioned:\n%s", summary)
		}
		for _, want := range []string{"SUMMARY.txt", "presented.json", "snmp.jsonl", "web.jsonl", "web-01-a-page.html.txt", "session-ssh.jsonl"} {
			if !strings.Contains(names, want+"\n") {
				t.Errorf("no %s in\n%s", want, names)
			}
		}
		if _, err := smallRecording(t).Write(context.Background(), directory, s, hide); err == nil {
			t.Error("files were written over")
		}
	}
}

func TestHiddenNamesKeepTheirLength(t *testing.T) {
	s := &Secrets{}
	insteads := s.HideNames([]Name{{"host name", "attic-sw"}, {"VLAN", "ab"}, {"port description", "Alice's long desk name"}})
	if len(insteads[0]) != len("attic-sw") || insteads[1] != "" {
		t.Errorf("%q", insteads)
	}
	got := cleanText(t, s, "attic-sw attic-swan ATTIC-SW ab Alice's long de", knownOnly)
	want := insteads[0] + " attic-swan " + insteads[0] + " ab " + insteads[2][:len("Alice's long de")]
	if got != want {
		t.Errorf("%q, want %q", got, want)
	}
}

// Text around what was replaced can make up another secret.
func TestSecretMadeByAReplacement(t *testing.T) {
	s := &Secrets{}
	s.Add("admin password", testSecret)
	s.Add("SNMP community", "x[REMOVED]y")
	if out, err := s.clean([][]byte{[]byte("x" + testSecret + "y")}, knownOnly); err == nil {
		t.Errorf("%q", out)
	}
}

// The summary is shown on the terminal too, so it hides what the files hide.
func TestSummaryShowsNoSecret(t *testing.T) {
	const own = `a"b\c` + "\u00e9" + `d'e`
	for _, hide := range []bool{false, true} {
		s := &Secrets{}
		s.Add("admin password", own)
		r := smallRecording(t)
		r.Notes = []string{"http: NOT COMPLETE: " + own + " and " + strconv.Quote(own)}
		r.Tables[0].Rows = append(r.Tables[0].Rows,
			snmp.Row{OID: "1.3.6.1.2.1.31.1.1.1.18.2", SnmpType: "OctetString", Value: "wifi password: hunter2abc"},
			snmp.Row{OID: "1.3.6.1.2.1.31.1.1.1.18.3", SnmpType: "OctetString", Value: "desk " + own})
		summary, err := r.Write(context.Background(), t.TempDir(), s, hide)
		if err != nil {
			t.Fatal(err)
		}
		quoted := strconv.Quote(own)
		for _, secret := range []string{"hunter2abc", own, quoted[1 : len(quoted)-1]} {
			if strings.Contains(summary, secret) {
				t.Errorf("hide %v: %s is in\n%s", hide, secret, summary)
			}
		}
		if !hide && !strings.Contains(summary, `"wifi password: [REMOVED]"`) {
			t.Errorf("the name is not listed:\n%s", summary)
		}
	}
}

func TestNamesInTheCertificate(t *testing.T) {
	for _, hide := range []bool{false, true} {
		r := smallRecording(t)
		r.Presented["https_certificate"] = model.PresentedCertificate{
			Subject: `CN=closet.example,O=Bob\, Carol & Co,C=US`, Issuer: "CN=Attic CA+OU=NETGEAR", Names: []string{"closet.example", "www.closet.example", "192.0.2.7"}, SHA256: "AA:BB",
		}
		directory := t.TempDir()
		summary, err := r.Write(context.Background(), directory, &Secrets{}, hide)
		if err != nil {
			t.Fatal(err)
		}
		_, text := readAll(t, directory)
		for _, name := range []string{"closet", "Bob", "Carol", "Attic CA"} {
			if strings.Contains(text+summary, name) == hide {
				t.Errorf("hide %v: %s there: %v", hide, name, !hide)
			}
		}
		if strings.Contains(summary, `"US"`) || strings.Contains(summary, `"NETGEAR"`) {
			t.Errorf("listed as a name that somebody chose:\n%s", summary)
		}
		for _, kept := range []string{"C=US", "NETGEAR", "192.0.2.7", "AA:BB"} {
			if !strings.Contains(text, kept) {
				t.Errorf("hide %v: %s is gone", hide, kept)
			}
		}
	}
}

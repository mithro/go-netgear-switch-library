package recording

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The file of a script can differ from what the switch sent, so the index has the size and
// SHA-256 of that.
func TestScriptsKeepTheirSHA256(t *testing.T) {
	const script = `var passwordField = "pwd";`
	r := Recording{Model: &model.SwitchModel{Key: "gsm7252ps"}, Web: []Exchange{
		{Method: "GET", Path: "/scripts/xui_common.js", Status: http.StatusOK, Body: []byte(script)},
		{Method: "GET", Path: "/scripts/xui_types.js", Status: http.StatusNotFound, Body: []byte("not found")},
		{Method: "GET", Path: "/telnet.html", Status: http.StatusOK, Body: []byte("a page")},
	}}
	secrets := &Secrets{}
	files, err := webFiles(r.Web, secrets)
	if err != nil {
		t.Fatal(err)
	}
	index := string(files[0].data)
	want := fmt.Sprintf(`"original_bytes":%d,"original_sha256":"%s"`, len(script), hex.EncodeToString(sumOf(script)))
	if lines := strings.Split(index, "\n"); !strings.Contains(lines[0], want) || strings.Count(index, "original_") != 2 {
		t.Errorf("%s\nwant %s in the first line only", index, want)
	}
	if got := string(files[1].data); strings.Contains(got, "pwd") {
		t.Errorf("the file has %q", got)
	}
	const warning = "NETGEAR's scripts: do not publish them"
	if text := r.summary(files, secrets.Replaced(), nil, false); strings.Count(text, warning) != 1 || !strings.Contains(text, "value in a script: 1") {
		t.Errorf("summary:\n%s", text)
	}
	r.Web = r.Web[1:]
	if text := r.summary(files, nil, nil, false); strings.Contains(text, warning) {
		t.Errorf("without a script:\n%s", text)
	}
}

// Whoever has the file and the checksum of the original could try passwords until it fits.
func TestNoChecksumOfAScriptWithAKnownSecret(t *testing.T) {
	const script = `var user = "s3kr1t-word";`
	secrets := &Secrets{}
	secrets.Add("password", "s3kr1t-word")
	files, err := webFiles([]Exchange{
		{Method: "GET", Path: "/scripts/a.js", Status: http.StatusOK, Body: []byte(script)},
		{Method: "GET", Path: "/scripts/b.js", Status: http.StatusOK, Body: []byte("var b;")},
	}, secrets)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(files[0].data), "\n")
	if strings.Contains(lines[0], "original_") || !strings.Contains(lines[0], "a.js") || !strings.Contains(lines[1], "original_sha256") {
		t.Errorf("web.jsonl:\n%s", files[0].data)
	}
	if strings.Contains(string(files[1].data), "s3kr1t-word") {
		t.Errorf("the file has %q", files[1].data)
	}
}

func sumOf(text string) []byte {
	sum := sha256.Sum256([]byte(text))
	return sum[:]
}

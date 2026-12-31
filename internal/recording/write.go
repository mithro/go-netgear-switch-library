package recording

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
)

// Session is a command line session over one interface.
type Session struct {
	Over   model.Backend // SSH or telnet
	Stream *Stream       // all that went over it
}

// Recording is all that one run got, before anything is taken out. It stays in memory.
type Recording struct {
	Model     *model.SwitchModel // as given to the program
	Host      string             // as given to the program
	Started   time.Time          // when the run began
	Presented map[string]any     // the certificate and the host key, or why there is none
	Tables    []Table            // from SNMP
	NSDP      *nsdp.Packet       // the reply, nil without one
	Web       []Exchange         // the login first
	Sessions  []Session          // command lines
	Notes     []string           // what happened on each interface
}

// PrivateNote is the first line of a summary.
const PrivateNote = "PRIVATE until somebody has read all of it: a secret that this program did not know, in a place it did not expect, is still in here."

type file struct {
	name string
	data []byte
}

// Write takes the secrets out and writes the files to directory, which must exist and
// be empty. If it cannot clean one of them it writes nothing. It returns the summary.
func (r *Recording) Write(ctx context.Context, directory string, secrets *Secrets, hideNames bool) (string, error) {
	found := r.names(ctx)
	var insteads []string
	if hideNames {
		insteads = secrets.HideNames(found)
	}
	files, err := r.files(secrets)
	if err != nil {
		return "", err
	}
	summary := secrets.Text(r.summary(files, secrets.Replaced(), secrets.listNames(found, insteads), hideNames))
	files = append(files, file{"SUMMARY.txt", []byte(summary)})
	for _, f := range files {
		if err := writeNew(filepath.Join(directory, f.name), f.data); err != nil {
			return "", err
		}
	}
	return summary, nil
}

// writeNew never writes to a file that is there already.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the user names the directory
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (r *Recording) names(ctx context.Context) []Name {
	n := &names{}
	if host := hostName(r.Host); host != "" {
		n.add("address given for the switch", host)
	}
	n.presented(r.Presented)
	n.snmp(r.Tables)
	n.nsdp(r.NSDP)
	n.web(ctx, r.Model, r.Web)
	for _, session := range r.Sessions {
		n.shell(ctx, r.Model, session.Stream.Events())
	}
	return n.list
}

var hostNameRE = regexp.MustCompile(`^[A-Za-z0-9_-]*[A-Za-z_-][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*`)

// hostName is host without a port, or "" for an address.
func hostName(host string) string {
	name := hostNameRE.FindString(host)
	if strings.Contains(strings.TrimPrefix(host, name), ":") && strings.Count(host, ":") > 1 {
		return "" // IPv6
	}
	return name
}

func (r *Recording) files(secrets *Secrets) ([]file, error) {
	var files []file
	add := func(name string, data []byte, err error) error {
		if err == nil && len(data) > 0 {
			files = append(files, file{name, data})
		}
		return err
	}
	if len(r.Presented) > 0 {
		data, err := encode(r.Presented)
		if err == nil {
			var cleaned [][]byte
			if cleaned, err = secrets.clean([][]byte{data}, knownOnly); err == nil {
				data = cleaned[0]
			}
		}
		if err := add("presented.json", data, err); err != nil {
			return nil, err
		}
	}
	data, err := snmpLines(r.Tables, secrets)
	if err := add("snmp.jsonl", data, err); err != nil {
		return nil, err
	}
	data, err = nsdpText(r.NSDP, secrets)
	if err := add("nsdp.json", data, err); err != nil {
		return nil, err
	}
	pages, err := webFiles(r.Web, secrets)
	if err != nil {
		return nil, err
	}
	files = append(files, pages...)
	for _, session := range r.Sessions {
		data, err := sessionLines(session.Stream.Events(), secrets)
		if err := add("session-"+string(session.Over)+".jsonl", data, err); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// encode writes JSON without turning < and & into numbers.
func encode(values ...any) ([]byte, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	for _, value := range values {
		if err := encoder.Encode(value); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), nil
}

type sessionLine struct {
	Time string `json:"time"`
	From string `json:"from"`
	Data string `json:"data"` // one character for each byte
}

const stamp = "2006-01-02T15:04:05.000Z07:00"

func sessionLines(events []Event, secrets *Secrets) ([]byte, error) {
	cleaned := make([][]byte, len(events))
	for _, sent := range []bool{false, true} { // each direction is one stream
		var chunks [][]byte
		var places []int
		for i, event := range events {
			if event.Sent == sent {
				chunks, places = append(chunks, event.Data), append(places, i)
			}
		}
		out, err := secrets.clean(chunks, terminalText)
		if err != nil {
			return nil, err
		}
		for i, place := range places {
			cleaned[place] = out[i]
		}
	}
	lines := make([]any, len(events))
	for i, event := range events {
		from := "switch"
		if event.Sent {
			from = "program"
		}
		lines[i] = sessionLine{event.At.UTC().Format(stamp), from, latin1(cleaned[i])}
	}
	return encode(lines...)
}

type snmpLine struct {
	OID   string `json:"oid"`
	Type  string `json:"type"`
	Value any    `json:"value,omitempty"`
	Hex   string `json:"hex,omitempty"`
}

func snmpLines(tables []Table, secrets *Secrets) ([]byte, error) {
	var lines []any
	for _, table := range tables {
		note := map[string]any{"table": table.OID, "rows": len(table.Rows)}
		if table.Cut {
			note["cut"] = true
		}
		lines = append(lines, note)
		for _, row := range table.Rows {
			line := snmpLine{OID: row.OID, Type: row.SnmpType}
			switch value := row.Value.(type) {
			case string:
				cleaned, err := secrets.clean([][]byte{[]byte(value)}, terminalText)
				if err != nil {
					return nil, err
				}
				line.Value = string(cleaned[0])
			case []byte:
				cleaned, err := secrets.clean([][]byte{value}, terminalText)
				if err != nil {
					return nil, err
				}
				line.Hex = hex.EncodeToString(cleaned[0])
			default:
				line.Value = value
			}
			lines = append(lines, line)
		}
	}
	return encode(lines...)
}

func nsdpText(reply *nsdp.Packet, secrets *Secrets) ([]byte, error) {
	if reply == nil {
		return nil, nil
	}
	var lines []any
	for _, entry := range reply.TLVs {
		cleaned, err := secrets.clean([][]byte{entry.Value}, terminalText)
		if err != nil {
			return nil, err
		}
		line := map[string]string{"tag": fmt.Sprintf("%04x", uint16(entry.Tag)), "hex": hex.EncodeToString(cleaned[0])}
		switch {
		case entry.Tag == nsdp.TagHostname:
			line["text"] = latin1(cleaned[0])
		case entry.Tag == nsdp.TagPortName && len(cleaned[0]) > 1:
			line["text"] = latin1(cleaned[0][1:]) // after the number of the port
		}
		lines = append(lines, line)
	}
	return encode(lines...)
}

type webLine struct {
	Time    string   `json:"time"`
	Request string   `json:"request"`
	Fields  []string `json:"form_fields,omitempty"`
	Status  int      `json:"status,omitempty"`
	Headers []string `json:"headers,omitempty"`
	File    string   `json:"file,omitempty"`
	Failed  string   `json:"failed,omitempty"`
	// Bytes and SHA256 are those of a script as the switch sent it. What looks like a
	// secret is replaced in the file, also where it is only code. They are left out if a
	// known secret was in the script, since the rest of it is public: whoever has the
	// checksum could try passwords until it fits.
	Bytes  int    `json:"original_bytes,omitempty"`
	SHA256 string `json:"original_sha256,omitempty"`
}

var notInFileRE = regexp.MustCompile(`[^A-Za-z0-9._]+`)

// pageFile is the file for the page with the number n. An address of the GS728TPP names
// its page after "file=".
func pageFile(n int, path string) string {
	if _, after, ok := strings.Cut(path, "{file="); ok {
		path, _, _ = strings.Cut(after, "}")
	}
	path, _, _ = strings.Cut(path, "?")
	name := strings.Trim(notInFileRE.ReplaceAllString(path[strings.LastIndexByte(path, '/')+1:], "-"), "-.")
	if name == "" {
		name = "start"
	}
	return fmt.Sprintf("web-%02d-%s.txt", n, name)
}

func webFiles(exchanges []Exchange, secrets *Secrets) ([]file, error) {
	var files []file
	var lines []any
	for i, exchange := range exchanges {
		parts := []string{exchange.Path, exchange.Failed, headerText(exchange.Header)}
		for j, part := range parts {
			cleaned, err := secrets.clean([][]byte{[]byte(part)}, webText)
			if err != nil {
				return nil, err
			}
			parts[j] = string(cleaned[0])
		}
		body, err := secrets.clean([][]byte{exchange.Body}, webText)
		if err != nil {
			return nil, err
		}
		line := webLine{
			Time: exchange.At.UTC().Format(stamp), Request: exchange.Method + " " + parts[0],
			Fields: exchange.Fields, Status: exchange.Status, Failed: parts[1],
		}
		if parts[2] != "" {
			line.Headers = strings.Split(parts[2], "\n")
		}
		if exchange.isScript() && len(secrets.knownSpans(latin1(exchange.Body))) == 0 {
			sum := sha256.Sum256(exchange.Body)
			line.Bytes, line.SHA256 = len(exchange.Body), hex.EncodeToString(sum[:])
		}
		if len(body[0]) > 0 {
			line.File = pageFile(i+1, parts[0])
			files = append(files, file{line.File, body[0]})
		}
		lines = append(lines, line)
	}
	index, err := encode(lines...)
	if err != nil || len(lines) == 0 {
		return nil, err
	}
	return append([]file{{"web.jsonl", index}}, files...), nil
}

// isScript reports whether the switch answered with one of its scripts.
func (e Exchange) isScript() bool {
	path, _, _ := strings.Cut(e.Path, "?")
	return strings.HasSuffix(path, ".js") && e.Status == http.StatusOK && len(e.Body) > 0
}

func headerText(header http.Header) string {
	var lines []string
	for name, values := range header {
		for _, value := range values {
			lines = append(lines, name+": "+value)
		}
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

func (r *Recording) summary(files []file, replaced, listed []string, hidden bool) string {
	var out strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&out, format+"\n", args...) }
	list := func(heading, none string, lines []string) {
		line("\n%s", heading)
		if len(lines) == 0 {
			lines = []string{none}
		}
		for _, text := range lines {
			line("- %s", text)
		}
	}
	line(PrivateNote)
	line("Read each file before you publish it or send it to anybody.")
	line("\nModel %s at %s, %s", r.Model.Key, r.Host, r.Started.UTC().Format(time.RFC3339))
	list("What happened:", "nothing", r.Notes)
	list("Replaced as secrets, and how often:", "nothing", slices.DeleteFunc(slices.Clone(replaced), isName))
	if hidden {
		list("Names that were replaced, and how often:", "none", slices.DeleteFunc(slices.Clone(replaced), func(s string) bool { return !isName(s) }))
	}
	list(fmt.Sprintf("Names that people or neighbours chose, %d found. Others may be there too:", len(listed)), "none", listed)
	line("\nStill there on purpose: MAC and IP addresses, serial numbers, firmware versions.")
	if slices.ContainsFunc(r.Web, Exchange.isScript) {
		line("\nThe files whose names end in .js.txt are NETGEAR's scripts: do not publish them.")
	}
	names := make([]string, len(files))
	for i, f := range files {
		names[i] = fmt.Sprintf("%s, %d bytes", f.name, len(f.data))
	}
	list("Files:", "none", names)
	return out.String()
}

func isName(replaced string) bool { return strings.HasPrefix(replaced, "name: ") }

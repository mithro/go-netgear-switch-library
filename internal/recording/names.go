package recording

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// Name is a text that a person or a neighbour chose. It is no secret, but may be private.
type Name struct {
	Kind string // where it was found
	Text string // the name itself
}

// names collects names, each once.
type names struct{ list []Name }

// ownNameRE has the names that switches give by themselves.
var ownNameRE = regexp.MustCompile(`(?i)^(?:default|management|vlan ?[0-9]*|auto[- ]?(?:voip|video)|voice(?: vlan)?|admin|[0-9.:]*|-|n/?a|none|unknown)$`)

func (n *names) add(kind, text string) {
	text = strings.Trim(text, " \t\r\n\x00")
	if text == "" || ownNameRE.MatchString(text) || slices.ContainsFunc(n.list, func(x Name) bool { return x.Text == text }) {
		return
	}
	n.list = append(n.list, Name{kind, text})
}

func (n *names) pointer(kind string, text *string) {
	if text != nil {
		n.add(kind, *text)
	}
}

func (n *names) lldp(neighbours []model.LLDPNeighbor) {
	for _, neighbour := range neighbours {
		n.pointer("neighbour's name", neighbour.RemoteSysName)
		n.pointer("neighbour's port", neighbour.RemotePortDesc)
		n.pointer("neighbour's description", neighbour.RemoteSysDesc)
	}
}

func (n *names) vlans(vlans []model.VLANInfo) {
	for _, vlan := range vlans {
		n.pointer("VLAN", vlan.Name)
	}
}

// Columns with names, in the tables of the plan.
var nameColumns = []struct{ oid, kind string }{
	{"1.3.6.1.2.1.1.4", "contact"},
	{"1.3.6.1.2.1.1.5", "host name"},
	{"1.3.6.1.2.1.1.6", "location"},
	{"1.3.6.1.2.1.31.1.1.1.18", "port description"},
	{"1.0.8802.1.1.2.1.4.1.1.8", "neighbour's port"},
	{"1.0.8802.1.1.2.1.4.1.1.9", "neighbour's name"},
	{"1.0.8802.1.1.2.1.4.1.1.10", "neighbour's description"},
}

func (n *names) snmp(tables []Table) {
	for _, table := range tables {
		for _, row := range table.Rows {
			for _, column := range nameColumns {
				if !strings.HasPrefix(row.OID, column.oid+".") {
					continue
				}
				switch value := row.Value.(type) {
				case string:
					n.add(column.kind, value)
				case []byte:
					n.add(column.kind, string(value))
				}
			}
		}
	}
}

// makerRE has parts of a certificate's name that say nothing about the owner.
var makerRE = regexp.MustCompile(`(?i)^(?:[a-z]{2}|netgear.*)$`)

func (n *names) presented(values map[string]any) {
	for _, value := range values {
		certificate, ok := value.(model.PresentedCertificate)
		if !ok {
			continue
		}
		for _, part := range slices.Concat(strings.FieldsFunc(certificate.Subject, betweenParts), strings.FieldsFunc(certificate.Issuer, betweenParts), certificate.Names) {
			if _, value, ok := strings.Cut(part, "="); ok {
				part = value
			}
			if !makerRE.MatchString(strings.TrimSpace(part)) {
				n.add("certificate's name", part)
			}
		}
	}
}

func betweenParts(r rune) bool { return r == ',' || r == '+' }

func (n *names) nsdp(reply *nsdp.Packet) {
	if reply == nil {
		return
	}
	for _, entry := range reply.TLVs {
		switch {
		case entry.Tag == nsdp.TagHostname:
			n.add("host name", string(entry.Value))
		case entry.Tag == nsdp.TagPortName && len(entry.Value) > 1:
			n.add("port description", string(entry.Value[1:]))
		}
	}
}

var (
	dottedNameRE = regexp.MustCompile(`(?mi)^[ \t]*(System Name|System Location|System Contact|Host ?name|Port Description|Interface Description|Description|Location|Contact)[ \t]*(?:\.{2,}|:)[ \t]*(\S.*?)[ \t\r]*$`)
	configNameRE = regexp.MustCompile(`(?m)^[ \t]*(description) (?:'([^'\r\n]+)'|"([^"\r\n]+)"|(\S.*?))[ \t\r]*$`)
	vlanNameRE   = regexp.MustCompile(`(?m)^[0-9]{1,4}[ \t]+(\S.*?)[ \t]{2,}(?:Static|Default|Dynamic|Auto)`)
)

// shell looks through the answers of a session.
func (n *names) shell(ctx context.Context, m *model.SwitchModel, events []Event) {
	spec, err := fastpath.CLISpec(m)
	if err != nil {
		return
	}
	answers := answersOf(events)
	for command, answer := range answers {
		for _, found := range dottedNameRE.FindAllStringSubmatch(answer, -1) {
			n.add(strings.ToLower(found[1]), found[2])
		}
		for _, found := range configNameRE.FindAllStringSubmatch(answer, -1) {
			n.add("port description", found[2]+found[3]+found[4])
		}
		if command == spec.VlanBriefCmd {
			for _, found := range vlanNameRE.FindAllStringSubmatch(answer, -1) {
				n.add("VLAN", found[1])
			}
		}
	}
	for _, event := range events {
		if prompt := promptRE.FindStringSubmatch(lastLine(string(event.Data))); !event.Sent && prompt != nil && !strings.EqualFold(prompt[1], m.Key) {
			n.add("host name", prompt[1])
		}
	}
	if reader, err := fastpath.NewReader(shellReplay(answers), m); err == nil {
		if neighbours, err := reader.GetLLDP(ctx); err == nil {
			n.lldp(neighbours)
		}
	}
}

// answersOf splits what the switch sent by the commands that it answers.
func answersOf(events []Event) map[string]string {
	answers := map[string]string{}
	command, answer := "", ""
	for _, event := range events {
		if !event.Sent {
			answer += string(event.Data)
			continue
		}
		line, ok := strings.CutSuffix(string(event.Data), "\r\n")
		if !ok { // on a console
			line, ok = strings.CutSuffix(string(event.Data), "\r")
		}
		if ok {
			answers[command] = answer
			command, answer = line, ""
		}
	}
	answers[command] = answer
	for command, answer := range answers {
		answer = strings.ReplaceAll(answer, "\r", "")
		first, rest, _ := strings.Cut(answer, "\n")
		if strings.Contains(first, command) { // an echo
			answer = rest
		}
		answers[command] = answer[:strings.LastIndexByte(answer, '\n')+1] // without the prompt
	}
	return answers
}

var errNotRecorded = errors.New("not recorded")

// shellReplay answers a reader from a recording.
type shellReplay map[string]string

func (s shellReplay) Run(_ context.Context, command string) (string, error) {
	if answer, ok := s[command]; ok {
		return answer, nil
	}
	return "", errNotRecorded
}
func (shellReplay) RunSCPCopy(context.Context, string, string) (string, error) {
	return "", errNotRecorded
}
func (shellReplay) RunWriteMemory(context.Context, string, bool) (string, error) {
	return "", errNotRecorded
}
func (shellReplay) RunReload(context.Context, string) error { return errNotRecorded }
func (shellReplay) Close() error                            { return nil }

// web lets the library's own reader look for names in the pages.
func (n *names) web(ctx context.Context, m *model.SwitchModel, exchanges []Exchange) {
	pages := webReplay{}
	for _, exchange := range exchanges {
		if !exchange.forLogin && exchange.Status == 200 {
			pages[exchange.Path] = string(exchange.Body)
		}
	}
	reader, err := webui.NewReader(pages, m)
	if err != nil {
		return
	}
	if ports, err := reader.GetPorts(ctx); err == nil {
		for _, port := range ports {
			n.pointer("port description", port.Description)
		}
	}
	if vlans, err := reader.GetVLANs(ctx); err == nil {
		n.vlans(vlans)
	}
	if neighbours, err := reader.GetLLDP(ctx); err == nil {
		n.lldp(neighbours)
	}
	if name, err := reader.GetHostname(ctx); err == nil {
		n.add("host name", name)
	}
}

// webReplay answers a reader from a recording.
type webReplay map[string]string

func (webReplay) Login(context.Context) error { return nil }
func (w webReplay) GetPage(_ context.Context, path string) (string, error) {
	if page, ok := w[path]; ok {
		return page, nil
	}
	return "", errNotRecorded
}
func (webReplay) PostForm(context.Context, string, map[string]string) (string, error) {
	return "", errNotRecorded
}
func (webReplay) PostMultipart(context.Context, string, map[string]string, webui.MultipartFile) (string, error) {
	return "", errNotRecorded
}
func (webReplay) PostXML(context.Context, string, string) (string, error) {
	return "", errNotRecorded
}

const (
	shortName = 3 // a shorter one would be found in ordinary words
	cutName   = 8 // tables cut long names; so much of one is still taken for it
)

type hiddenName struct {
	name    Name
	instead string
	forms   []form
}

// HideNames makes list be replaced too, each by a text of the same length. It returns
// the replacements in the order of list, "" for a name that is too short.
func (s *Secrets) HideNames(list []Name) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	insteads := make([]string, len(list))
	for i, name := range list {
		if len(name.Text) < shortName {
			continue
		}
		instead := "N" + strings.ToUpper(strconv.FormatInt(int64(len(s.names)+1), 36))
		instead += strings.Repeat("_", max(0, len(name.Text)-len(instead)))
		hidden := hiddenName{name: name, instead: instead}
		for _, text := range written(name.Text) {
			re, has := spaced(text), text
			if runes := []rune(latin1([]byte(text))); len(runes) > cutName {
				has = string(fromLatin1(string(runes[:cutName])))
				re = spaced(has)
				for _, r := range runes[cutName:] {
					re += "(?:" + gap + regexp.QuoteMeta(string(r))
				}
				re += strings.Repeat(")?", len(runes)-cutName)
			}
			hidden.forms = append(hidden.forms, form{squeeze(latin1([]byte(has))), regexp.MustCompile("(?i)" + re)})
		}
		s.names = append(s.names, hidden)
		insteads[i] = instead
	}
	return insteads
}

func (s *Secrets) nameSpans(text string) []span {
	squeezed := squeeze(text)
	s.mu.Lock()
	defer s.mu.Unlock()
	var spans []span
	for _, name := range s.names {
		for _, form := range name.forms {
			for _, at := range form.find(text, squeezed) {
				if at[0] > 0 && inWord(text[at[0]-1]) && inWord(text[at[0]]) || at[1] < len(text) && inWord(text[at[1]]) && inWord(text[at[1]-1]) {
					continue // part of a longer word
				}
				instead := name.instead[:min(len(name.instead), max(shortName, at[1]-at[0]))]
				spans = append(spans, span{at[0], at[1], "name: " + name.name.Kind, instead})
			}
		}
	}
	return spans
}

func inWord(b byte) bool {
	return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9'
}

// listNames says for the summary which names were found.
func (s *Secrets) listNames(list []Name, insteads []string) []string {
	lines := make([]string, len(list))
	for i, name := range list {
		switch {
		case insteads == nil:
			lines[i] = fmt.Sprintf("%s: %q", name.Kind, s.found(name.Text))
		case insteads[i] == "":
			lines[i] = name.Kind + ": one that is too short to be replaced, and so still there"
		default:
			lines[i] = name.Kind + ": now " + insteads[i]
		}
	}
	return lines
}

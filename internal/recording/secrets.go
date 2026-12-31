package recording

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/mithro/go-netgear-switch-library/internal/cmdsecret"
)

// Secrets finds passwords and the like in what a switch sent, and replaces them. With
// [Secrets.HideNames] it does the same with names.
type Secrets struct {
	mu    sync.Mutex
	known []knownSecret
	names []hiddenName
	count map[string]int
}

type knownSecret struct {
	label, value string
	forms        []form
}

// gap may stand between two characters of a secret: a line end where the terminal
// wrapped, or a telnet command.
const gap = "(?:\r|\n|\x00|\u00ff[\u00fb-\u00fe](?s:.))*"

var gapRE = regexp.MustCompile(gap)

// squeeze takes out the gaps and the case, to tell quickly that something is not there.
func squeeze(text string) string { return strings.ToLower(gapRE.ReplaceAllString(text, "")) }

// form is one way to write something. Searching a long page for each expression would
// take minutes, so has is looked for first, in the squeezed text.
type form struct {
	has string
	re  *regexp.Regexp
}

func (f form) find(text, squeezed string) [][]int {
	if !strings.Contains(squeezed, f.has) {
		return nil
	}
	return f.re.FindAllStringIndex(text, -1)
}

// spaced is an expression for text with a gap after each character.
func spaced(text string) string {
	var re strings.Builder
	for i, r := range latin1([]byte(text)) {
		if i > 0 {
			re.WriteString(gap)
		}
		re.WriteString(regexp.QuoteMeta(string(r)))
	}
	return re.String()
}

// written returns the ways in which a page or a request may write text.
func written(text string) []string {
	forms := []string{
		text,
		url.QueryEscape(text), url.PathEscape(text), strings.ReplaceAll(url.QueryEscape(text), "+", "%20"),
		strings.ReplaceAll(text, "\xff", "\xff\xff"), // telnet
	}
	quoted := strconv.Quote(text) // as an error has it, or JSON
	forms = append(forms, quoted[1:len(quoted)-1])
	for _, quote := range []string{`"`, "&quot;", "&#34;", "&#x22;"} {
		for _, apostrophe := range []string{"'", "&apos;", "&#39;", "&#x27;"} {
			forms = append(forms, strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, quote, "'", apostrophe).Replace(text))
		}
	}
	slices.Sort(forms)
	return slices.Compact(forms)
}

// Add makes value known. An empty one is ignored.
func (s *Secrets) Add(label, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if value == "" || slices.ContainsFunc(s.known, func(k knownSecret) bool { return k.value == value }) {
		return
	}
	forms := append(written(value), base64.StdEncoding.EncodeToString([]byte(value)), base64.RawURLEncoding.EncodeToString([]byte(value)))
	if len(value) >= 4 { // the hex of a short one is in any number
		forms = append(forms, hex.EncodeToString([]byte(value)))
	}
	known := knownSecret{label: label, value: value}
	for _, text := range forms {
		flags := ""
		if text != value {
			flags = "(?i)" // %2f and %2F
		}
		known.forms = append(known.forms, form{squeeze(latin1([]byte(text))), regexp.MustCompile(flags + spaced(text))})
	}
	s.known = append(s.known, known)
}

// pattern finds secrets that nobody told us. Its first group is what gets replaced, or
// all of it if it has no group.
type pattern struct {
	label string
	re    *regexp.Regexp
}

const secretWord = `(?:pass(?:word|wort|wd|phrase)?|pwd|secret|community|encrypted|(?:auth|priv|encrypt|shared|radius|tacacs)[a-z]*[-_ ]?key|key-string)`

var commonPatterns = []pattern{
	{"private key", regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)`)},
	{"password hash", regexp.MustCompile(`\$[0-9][a-z]?\$[^\s"'<>]+`)},
	{"32 or more hex digits, maybe a hash or key", regexp.MustCompile(`\b[0-9A-Fa-f]{32,}\b`)},
}

const (
	between     = `(?:[ \t]*(?:[:=]|\.{2,})[ \t]*|[ \t]+)`
	secretValue = `("[^"\r\n]+"|'[^'\r\n]+'|[^\s:=.]\S*)`
)

var textPatterns = append([]pattern{
	{"value after a word like password", regexp.MustCompile(`(?i)\b(?:` + secretWord + `|psk|pin)\b` + between + `(?:(?:name|is|r[ow]|mode|ip(?:addr|mask)[ \t]+[0-9.]+|[0-9]|encrypted)` + between + `)*` + secretValue)},
	{"key of a numbered type", regexp.MustCompile(`(?i)\bkey[ \t]+[0-9][ \t]+` + secretValue)},
}, commonPatterns...)

var webPatterns = append([]pattern{
	{"value in a script", regexp.MustCompile(`(?i)\b[\w.-]*(?:` + secretWord + `|token|sessionid|gambit)[\w-]*["']?\s*[:=]\s*["']([^"'\r\n]+)["']`)},
	{"value in XML", regexp.MustCompile(`(?i)<[\w:]*(?:` + secretWord + `|token|sessionid)\w*>([^<]+)<`)},
	{"web session", regexp.MustCompile(`(?i)\bgambit=([\w%.-]+)`)},
	{"web session", regexp.MustCompile(`(?im)^set-cookie: [^=;\r\n]+=([^;\r\n]+)`)},
}, commonPatterns...)

var (
	inputRE       = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	secretInputRE = regexp.MustCompile(`(?i)\btype\s*=\s*["']?password|\b(?:name|id)\s*=\s*["']?[\w.-]*(?:pass|pwd|hash|token|csrf|gambit|secret|community)`)
	inputValueRE  = regexp.MustCompile(`(?i)\bvalue\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'>]+))`)
)

// span is a part of a text to replace, by a mark, or by instead for a name.
type span struct {
	start, end     int
	label, instead string
}

func (s *Secrets) knownSpans(text string) []span {
	squeezed := squeeze(text)
	s.mu.Lock()
	defer s.mu.Unlock()
	var spans []span
	for _, known := range s.known {
		for _, form := range known.forms {
			for _, at := range form.find(text, squeezed) {
				spans = append(spans, span{start: at[0], end: at[1], label: known.label})
			}
		}
	}
	return spans
}

func patternSpans(text string, patterns []pattern) []span {
	var spans []span
	for _, p := range patterns {
		for _, at := range p.re.FindAllStringSubmatchIndex(text, -1) {
			if len(at) > 2 {
				at = at[2:]
			}
			spans = append(spans, span{start: at[0], end: at[1], label: p.label})
		}
	}
	return spans
}

// commandSpans finds the secrets in commands, which a log can have too.
func commandSpans(text string) []span {
	var spans []span
	for _, found := range cmdsecret.Find(text) {
		spans = append(spans, span{start: found.Start, end: found.End, label: "secret in a command"})
	}
	return spans
}

// inputSpans finds the values of inputs for a password or token.
func inputSpans(text string) []span {
	var spans []span
	for _, input := range inputRE.FindAllStringIndex(text, -1) {
		tag := text[input[0]:input[1]]
		if !secretInputRE.MatchString(tag) {
			continue
		}
		for _, at := range inputValueRE.FindAllStringSubmatchIndex(tag, -1) {
			for group := 2; group < len(at); group += 2 {
				if at[group] >= 0 {
					spans = append(spans, span{start: input[0] + at[group], end: input[0] + at[group+1], label: "input for a password or token"})
				}
			}
		}
	}
	return spans
}

// kind says which patterns a text is searched with, besides the known secrets.
type kind int

const (
	knownOnly kind = iota
	terminalText
	webText
)

// clean replaces the secrets in chunks, which are parts of one stream. A secret may
// begin in one chunk and end in a later one.
func (s *Secrets) clean(chunks [][]byte, what kind) ([][]byte, error) {
	mark, err := s.mark()
	if err != nil {
		return nil, err
	}
	texts := make([]string, len(chunks))
	for i, chunk := range chunks {
		texts[i] = latin1(chunk)
	}
	whole := strings.Join(texts, "")
	spans := s.knownSpans(whole)
	switch what {
	case knownOnly:
	case terminalText:
		spans = append(append(spans, patternSpans(whole, textPatterns)...), commandSpans(whole)...)
	case webText:
		spans = append(append(spans, patternSpans(whole, webPatterns)...), inputSpans(whole)...)
		for _, found := range commandSpans(whole) {
			if tag := strings.IndexByte(whole[found.start:found.end], '<'); tag > 0 {
				found.end = found.start + tag
			}
			spans = append(spans, found)
		}
	}
	spans = merge(append(spans, s.nameSpans(whole)...))

	out := make([][]byte, len(chunks))
	start, next := 0, 0
	for i, text := range texts {
		var cleaned strings.Builder
		end := start + len(text)
		for at := start; at < end; {
			for next < len(spans) && spans[next].end <= at {
				next++
			}
			if next == len(spans) || spans[next].start >= end {
				cleaned.WriteString(whole[at:end])
				break
			}
			if found := spans[next]; found.start >= at {
				cleaned.WriteString(whole[at:found.start])
				if found.instead == "" {
					found.instead = mark
				}
				cleaned.WriteString(found.instead)
			}
			at = min(spans[next].end, end)
		}
		out[i] = fromLatin1(cleaned.String())
		start = end
	}
	if left := latin1(slices.Concat(out...)); len(s.knownSpans(left))+len(s.nameSpans(left)) > 0 {
		return nil, errors.New("a known secret or name is still there after the replacement, so nothing is written")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.count == nil {
		s.count = map[string]int{}
	}
	for _, found := range spans {
		s.count[found.label]++
	}
	return out, nil
}

// merge sorts spans and joins those that overlap. A name inside a secret goes with it.
func merge(spans []span) []span {
	slices.SortStableFunc(spans, func(a, b span) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return b.end - a.end
	})
	var merged []span
	for _, next := range spans {
		if n := len(merged); n > 0 && next.start < merged[n-1].end {
			last := &merged[n-1]
			if next.instead != "" && last.instead != "" && next.end <= last.end {
				continue // a name within a longer one
			}
			if last.instead != "" {
				last.label = next.label
			}
			last.instead, last.end = "", max(last.end, next.end)
			continue
		}
		merged = append(merged, next)
	}
	return merged
}

// mark is what stands for a secret. It must not contain one itself.
func (s *Secrets) mark() (string, error) {
	for _, mark := range []string{"[REMOVED]", "[########]", "<------>", "{~~~~}"} {
		if len(s.knownSpans(mark)) == 0 {
			return mark, nil
		}
	}
	return "", errors.New("the known secrets are too short to be told from other text, so nothing can be written")
}

// Text replaces the known secrets and names in a text of our own, such as an error.
func (s *Secrets) Text(text string) string {
	out, err := s.clean([][]byte{[]byte(text)}, knownOnly)
	if err != nil {
		return "(not shown: " + err.Error() + ")"
	}
	return string(out[0])
}

// found is Text for something that a switch sent, so also without what looks like a
// secret. It must be called before the text is quoted.
func (s *Secrets) found(text string) string {
	out, err := s.clean([][]byte{[]byte(text)}, terminalText)
	if err != nil {
		return "(not shown: " + err.Error() + ")"
	}
	return string(out[0])
}

// Replaced says how often each kind of secret was replaced.
func (s *Secrets) Replaced() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var lines []string
	for label, n := range s.count {
		lines = append(lines, fmt.Sprintf("%s: %d", label, n))
	}
	slices.Sort(lines)
	return lines
}

// latin1 has one character for each byte, so that any bytes can be searched and
// written as JSON.
func latin1(data []byte) string {
	runes := make([]rune, len(data))
	for i, b := range data {
		runes[i] = rune(b)
	}
	return string(runes)
}

func fromLatin1(text string) []byte {
	data := make([]byte, 0, len(text))
	for _, r := range text {
		data = append(data, byte(r)) //nolint:gosec // latin1 made it from a byte
	}
	return data
}

// Package cmdsecret finds the secrets in commands of a switch's command line, in text such as
// a log or the recording of a session: passwords, keys and the names of SNMP communities.
package cmdsecret

import (
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// The notation of the lists below is that of a regular expression, but
//   - a space is one or more spaces or tabs, also as a page writes them,
//   - {usern|ame} is a word of which the switch takes the start for the whole, here from
//     "usern" on. What is needed at least is a guess,
//   - {*} is any word, or several in quotes.
//
// The secret comes after the expression, which ends with the first character of it.
//
// "Both manuals" are NETGEAR's 202-11054-02 (GSM7252PS) and 202-11814-02 (M4300).

// commands are recognised by their words alone, in every text. The secret goes up to the end
// of the line, since it can have spaces, in quotes or, as hex, without.
var commands = []string{
	// Both manuals. The name after snmptrap is the community that the trap is sent with.
	`{snmp-s|erver} {com|munity} (?:(?:ipaddr|ipaddress|ipmask) [0-9.]+ |(?:mode|ro|rw) )?`,
	`{snmpt|rap} (?:(?:snmpversion|ipaddr|mode) )?`,
	`(?:{user|name}|users) {sn|mpv3} {en|cryption} (?:{en|crypted} )?{*} (?:{d|es}|aes[0-9]*) `,
	`{usern|ame} {*} ` + level + `{pas|sword} `, // and exception dump ftp-server HOST username
	`{ena|ble} {pas|sword} (?:{enc|rypted}|{l|evel} [0-9]+|[07]) `,
	`{user|name} {*} ` + level + `{pas|sword} (?:{enc|rypted}|[07]) `,
	`{user|name} [0-9]+ {pas|sword} `, // captive portal
	`{rad|ius} {s|erver} {k|ey} (?:auth|acct) {*} `,
	`{tacacs-s|erver} {k|eystring} `,              // and key
	`{aut|hentication} (?:{si|mple}|{en|crypt}) `, // ip ospf, ip rip, ip vrrp, area virtual-link

	// Only the manual of the M4300.
	`{server-k|ey} `, // and client HOST server-key
	`{prox|y-ip-address} {*} (?:[^\r\n]*? )??{pas|sword} `,

	// In neither manual, but other switches have them.
	`{snmp-s|erver} {com|munity}-[a-z]+ `, // community-map, community-group
	`{snmp-s|erver} {ho|st} {*} `,
	`{snmp-s|erver} {us|er} {*} `,
	`(?:{user|name}|users) {sn|mpv3} {aut|hentication} (?:{en|crypted} )?{*} (?:md5|sha[0-9]*) `,
	`{usern|ame} {*} (?:privilege [0-9]+ )?(?:{pas|sword}|secret) `,
	`{ena|ble} secret (?:{l|evel} [0-9]+|[0-9]) `,
	`(?:sntp|ntp) {authentication-k|ey} {*} (?:{m|d5} )?`,
	`(?:radius|tacacs)-server (?:host {*} (?:[^\r\n]*? )??)?key `,
}

const level = `(?:{l|evel} {*} (?:{o|verride-complexity-check} )?)?`

// lineCommands are the same, in a session and in a log. In a page they could be a label.
//
// A password or key alone is that of a line, a user or a server, in the mode for it. After a
// prompt it is a command, whatever follows. Both manuals have them.
var lineCommands = []string{
	`^[ \t]*(?:{pas|sword}|key|{keyst|ring}) (?:{enc|rypted}|7) `,
	`[#>][ \t]*` + alone,
}

// pageCommands are those of lineCommands that a page can only mean as a command: after "CLI:"
// and maybe a user, as in a log, or after a prompt such as "(Switch) #" or "(Switch) &gt;". After "#" alone they
// could be a style sheet, as after ":not(.x) #".
var pageCommands = []string{
	`\bCLI:(?:[^\r\n<>"']{0,80}:)?` + pageSpace + alone,
	`(?:^|[^\w-])\([^()\r\n<>"']{1,80}\)` + pageSpace + `(?:#|&gt;|&#62;)` + pageSpace + alone,
}

const (
	pageSpace = `(?:[ \t]|&nbsp;|&#160;)*`
	alone     = `(?:(?:{ena|ble} |{user|name} {*} ` + level + `)?{pas|sword}|key|{keyst|ring}) `
)

// logCommands are for a log only, where hiding too much is better than hiding too little. A
// message can quote a command in many ways.
var logCommands = []string{
	`[:)][ \t]*` + alone,
}

// sentences are for a log only too, and can be plain words as well, such as "Password changed
// for user admin". Those that look like plainWords stay.
var sentences = []string{
	`(?:^|[\];,=|/"'-])[ \t]*(?:{pas|sword}|key|{keyst|ring}) `,
	`{ena|ble} {pas|sword} `,
	`{user|name} {*} ` + level + `{pas|sword} `,
	`\b(?:secret|passphrase|passwd|key-string|pre-shared-key) `,
}

// values are the same for "password: X", "password=X" and "newPassword":"X". A line break
// after the colon ends them: "Password:" alone is what a login asks.
var values = []string{
	`(?:password|passwd|passphrase|pwd|secret|\bpass)["']?[ \t]*[:=][ \t]*`,
	`(?:\b|_)(?:key(?:-?string)?|community(?: (?:name|string))?)["']?[ \t]*[:=][ \t]*`,
}

// A test says "pass: 12 fail: 0".
var (
	passRE  = regexp.MustCompile(`(?i)^pass[ \t]*[:=]`)
	countRE = regexp.MustCompile(`(?i)^[0-9]+[ \t,;/]+fail(?:ed|ures?)?[ \t]*[:=][ \t]*[0-9]+\b`)
)

// plainWords is what a message says of a password. A password that is such a word stays too.
var plainWords = regexp.MustCompile(`(?i)^(?:` +
	outcome + `[.!]?|` +
	outcome + `[.,;]? (?:for|by|from|on|at|in|via|after|because|due|failed|successfully)\b.*|` +
	`(?:for|of) .* ` + outcome + `[.!]?|` +
	`(?:is|was|has|has been) (?:not|too|required|` + outcome + `)\b.*|` +
	`will expire\b.*|` +
	`(?:too|must|does|cannot|not) .*)\s*$`)

// "set" and "loaded" are not among them, since those messages lose just the one word.
const outcome = `(?:change )?(?:changed|expired|failed|mismatch|incorrect|invalid|rejected|accepted|updated|reset|deleted|generated|missing|exchange)`

// Such words are not plain if a password can follow, as in "changed from X to Y", "changed
// with X" or "updated for bob: X". A time or an address has a colon as well, and "due to"
// gives a reason.
var (
	nameRE   = regexp.MustCompile(`(?i)\b(?:to|with)\b|[:=]`)
	noNameRE = regexp.MustCompile(`(?i)\bdue to\b|\b[0-9]{1,2}:[0-9]{2}:[0-9]{2}\b|\bat [0-9]{1,2}:[0-9]{2}(?::[0-9]{2})?\b`)
)

func isPlain(text string) bool {
	if !plainWords.MatchString(text) {
		return false
	}
	words := slices.DeleteFunc(strings.Fields(text), isAddress)
	return !nameRE.MatchString(noNameRE.ReplaceAllString(strings.Join(words, " "), ""))
}

// isAddress is whether word is an IP address, maybe with a port, or the URL of a web page
// without anything in it that can be a secret.
func isAddress(word string) bool {
	word = strings.Trim(word, ".,;()")
	if _, err := netip.ParseAddrPort(word); err == nil {
		return true
	}
	if _, err := netip.ParseAddr(strings.Trim(word, "[]")); err == nil {
		return true
	}
	page, err := url.Parse(word)
	return err == nil && (page.Scheme == "http" || page.Scheme == "https") && page.Host != "" &&
		page.User == nil && !strings.ContainsAny(word, "?#=")
}

// urlPassword is SCHEME://USER:PASSWORD@HOST, as copy may take it. The manuals have the user
// in it but not the password. The last @ counts, since a password can have one.
//
// A password with a space or a quote is found in a log only, by copyPassword: that reads up to
// the last @ of the line, which would damage a page.
var (
	urlPassword  = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@"'<>]*:([^\s"'<>])`)
	copyPassword = regexp.MustCompile(`(?i)\b(?:scp|sftp|ftp)://[^\s/:@"'<>]*:([^\r\n])`)
	// portRE is a port instead, after a host.
	portRE = regexp.MustCompile(`^[0-9]+(?:/|\s)`)
	copyRE = regexp.MustCompile(`(?i)^(?:scp|sftp|ftp)://`)
	ipRE   = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){3}$`)
)

// isPort is whether what follows the colon at the end of url is a port. For copy a name before
// it is a user, and only an address is a host.
func isPort(url, after string) bool {
	_, host, _ := strings.Cut(strings.TrimSuffix(url, ":"), "://")
	return host != "" && (!copyRE.MatchString(url) || ipRE.MatchString(host)) && portRE.MatchString(after)
}

// trapSource is the one form of snmptrap without a secret.
var trapSource = regexp.MustCompile(`(?i)^snmpt[a-z]*[ \t]+source-interface(?:\s|$)`)

// Only by chance, a label such as "Username and password", or a script such as "snmptrap = 1",
// has the form of a command.
var (
	labelRE = regexp.MustCompile(`(?i)^username[ \t]+(?:and|or|/|&amp;)[ \t]`)
	codeRE  = regexp.MustCompile(`^[-=:+?!)&|,;}\]]+(?:[ \t\r\n"'(]|$)`)
)

var (
	everywhere = append([]*regexp.Regexp{urlPassword}, expressions(commands)...)
	inLines    = expressions(lineCommands)
	inPages    = expressions(pageCommands)
	inLogs     = append([]*regexp.Regexp{copyPassword}, expressions(logCommands)...)
	inSentence = expressions(sentences)
	inValues   = expressions(values)
)

var wordRE = regexp.MustCompile(`\{([^|{}]+)\|([^|{}]*)\}`)

func expressions(list []string) []*regexp.Regexp {
	all := make([]*regexp.Regexp, len(list))
	for i, command := range list {
		command = wordRE.ReplaceAllStringFunc(command, func(word string) string {
			parts := wordRE.FindStringSubmatch(word)
			re := ""
			for _, letter := range slices.Backward(strings.Split(parts[2], "")) {
				re = `(?:` + letter + re + `)?`
			}
			return `\b` + parts[1] + re
		})
		all[i] = regexp.MustCompile(`(?im)` + strings.NewReplacer(
			`{*}`, `(?:"[^"\r\n]*"|\S+)`,
			`[ \t]`, `[ \t]`, // not the space in it
			` `, `(?:[ \t]|&nbsp;|&#160;)+`,
		).Replace(command) + `(\S)`)
	}
	return all
}

// Span is the place of a secret in a text. What follows the secret in its line can be part
// of it.
type Span struct {
	Start int // Start is the index of the first byte.
	End   int // End is the index after the last byte.
}

// endFunc says where the secret from start on ends, at limit at the latest. If that is at start,
// there is none, and the search goes on there. No start is before that of the last call.
type endFunc func(command string, start, limit int) int

// find looks for the lists in text. ends returns a function for each expression.
//
// A page can be one line of megabytes with many commands. So no expression reads on after the
// start of a secret, and no ends may read the line from its start for each.
func find(text string, ends func() endFunc, lists ...[]*regexp.Regexp) []Span {
	var spans []Span
	for _, re := range slices.Concat(lists...) {
		end := ends()
		switch re {
		case urlPassword:
			end = urlEnd(text, " \t\r\n\f\v\"'<>", end)
		case copyPassword:
			end = urlEnd(text, "\r\n", end)
		}
		for from := 0; ; {
			at := re.FindStringSubmatchIndex(text[from:])
			if at == nil {
				break
			}
			start := from + at[2]
			command := text[from+at[0] : start]
			from = start
			if !trapSource.MatchString(text[start-len(command):]) {
				from = end(command, start, len(text))
			}
			if from > start {
				spans = append(spans, Span{start, from})
			}
		}
	}
	return spans
}

// lineEnd returns where the line ends that start is in.
func lineEnd(text string, start int) int {
	if i := strings.IndexAny(text[start:], "\r\n"); i >= 0 {
		return start + i
	}
	return len(text)
}

// toLineEnd is for find: a secret goes up to the end of its line.
func toLineEnd(text string) func() endFunc {
	return func() endFunc {
		end := 0
		return func(_ string, start, limit int) int {
			if start >= end {
				end = lineEnd(text, start)
			}
			return min(end, limit)
		}
	}
}

// urlEnd is for find: the password in a URL goes up to the last @ before one of stops, but not
// beyond end.
func urlEnd(text, stops string, end endFunc) endFunc {
	stop, last := 0, 0 // of the part that was looked at last
	return func(url string, start, _ int) int {
		if start >= stop {
			if stop = strings.IndexAny(text[start:], stops); stop < 0 {
				stop = len(text) - start
			}
			stop += start
			last = start + strings.LastIndexByte(text[start:stop], '@')
		}
		if last <= start || isPort(url, text[start:]) {
			return start
		}
		return end(url, start, last)
	}
}

// InSession returns the secrets in the text of a session on the command line, or in a value
// that a switch sent. They can overlap.
func InSession(text string) []Span { return find(text, toLineEnd(text), everywhere, inLines) }

// InPage returns the secrets in a web page, script or header. They can overlap, and each ends
// before the next tag, line break or end of the string that it is in. A password or key alone
// is found only after "CLI:" or a prompt, and so is one after "enable" or "user NAME", since a
// label can look the same.
func InPage(text string) []Span {
	return find(text, func() endFunc {
		quotes := quoteScanner{text: text}
		return func(command string, start, limit int) int {
			if labelRE.MatchString(command) || codeRE.MatchString(text[start:]) {
				return start
			}
			return quotes.end(command, start, limit)
		}
	}, everywhere, inPages)
}

var breakRE = regexp.MustCompile(`(?i)^(?:<|&#0*(?:10|13);|&#x0*[ad];)`)

// quoteScanner goes through a page once and knows which string it is in.
type quoteScanner struct {
	text string
	at   int
	open byte // the quote that began the string at at, or 0
}

// end is an endFunc.
func (q *quoteScanner) end(_ string, start, limit int) int {
	for ; q.at < start; q.at++ {
		c := q.text[q.at]
		switch {
		case c == '\r' || c == '\n':
			q.open = 0
		case q.escape(q.at):
			q.at++
		case c != '"' && c != '\'' && c != '`':
		case c == q.open:
			q.open = 0
		case q.open == 0 && (q.at == 0 || !isInWord(c, q.text[q.at-1])):
			q.open = c
		}
	}
	for i := q.at; i < limit; i++ {
		c := q.text[i]
		switch {
		case c == '\r' || c == '\n' || q.open != 0 && c == q.open:
			return i
		case q.escape(i):
			if strings.IndexByte("nr", q.text[i+1]) >= 0 {
				return i
			}
			i++
		case (c == '<' || c == '&') && breakRE.MatchString(q.text[i:]):
			return i
		}
	}
	return limit
}

// escape is whether a backslash at i, in a string, takes the next character with it.
func (q *quoteScanner) escape(i int) bool {
	return q.text[i] == '\\' && q.open != 0 && i+1 < len(q.text) && q.text[i+1] != '\r' && q.text[i+1] != '\n'
}

// isInWord is whether quote after before begins no string: an apostrophe as in "don't", or
// inches or feet as in 12".
func isInWord(quote, before byte) bool {
	return quote != '`' && before >= '0' && before <= '9' || quote == '\'' && isLetter(before)
}

func isLetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// unlessPlain is toLineEnd for sentences.
func unlessPlain(text string) func() endFunc {
	return func() endFunc {
		return func(command string, start, limit int) int {
			end := min(lineEnd(text, start), limit)
			if isPlain(text[start:end]) || passRE.MatchString(command) && countRE.MatchString(text[start:end]) {
				return start
			}
			return end
		}
	}
}

// HideInMessage returns a message of a log with "(hidden)" for each secret. A line break may
// stand anywhere in a command.
func HideInMessage(text string) string {
	var spans []Span
	for _, text := range []string{text, strings.NewReplacer("\r", " ", "\n", " ").Replace(text)} {
		spans = append(spans, find(text, toLineEnd(text), everywhere, inLines, inLogs)...)
		spans = append(spans, find(text, unlessPlain(text), inSentence)...)
	}
	spans = append(spans, find(text, unlessPlain(text), inValues)...)
	slices.SortFunc(spans, func(a, b Span) int { return a.Start - b.Start })
	var out strings.Builder
	at := 0
	for _, span := range spans {
		if span.Start >= at {
			out.WriteString(text[at:span.Start] + "(hidden)")
		}
		at = max(at, span.End)
	}
	return out.String() + text[at:]
}

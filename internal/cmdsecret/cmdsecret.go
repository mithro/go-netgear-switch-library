// Package cmdsecret finds the secrets in commands of a switch's command line, in text such as
// a log or the recording of a session: passwords, keys and the names of SNMP communities.
package cmdsecret

import (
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
// The secret comes after the expression.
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
	`{prox|y-ip-address} {*} (?:[^\r\n]* )?{pas|sword} `,

	// In neither manual, but other switches have them.
	`{snmp-s|erver} {com|munity}-[a-z]+ `, // community-map, community-group
	`{snmp-s|erver} {ho|st} {*} `,
	`{snmp-s|erver} {us|er} {*} `,
	`(?:{user|name}|users) {sn|mpv3} {aut|hentication} (?:{en|crypted} )?{*} (?:md5|sha[0-9]*) `,
	`{usern|ame} {*} (?:privilege [0-9]+ )?(?:{pas|sword}|secret) `,
	`{ena|ble} secret (?:{l|evel} [0-9]+|[0-9]) `,
	`(?:sntp|ntp) {authentication-k|ey} {*} (?:{m|d5} )?`,
	`(?:radius|tacacs)-server (?:host {*} (?:[^\r\n]* )?)?key `,
}

const level = `(?:{l|evel} {*} (?:{o|verride-complexity-check} )?)?`

// lineCommands are the same, in a session and in a log. In a page they could be a label.
//
// A password or key alone is that of a line, a user or a server, in the mode for it. After a
// prompt it is a command, whatever follows. Both manuals have them.
var lineCommands = []string{
	`^[ \t]*(?:{pas|sword}|key|{keyst|ring}) (?:{enc|rypted}|7) `,
	`[#>][ \t]*(?:(?:{ena|ble} |{user|name} {*} ` + level + `)?{pas|sword}|key|{keyst|ring}) `,
}

// logCommands are for a log only, where hiding too much is better than hiding too little. A
// message can quote a command in many ways.
var logCommands = []string{
	`[:)][ \t]*(?:(?:{ena|ble} |{user|name} {*} ` + level + `)?{pas|sword}|key|{keyst|ring}) `,
}

// sentences are for a log only too, and can be plain words as well, such as "Password changed
// for user admin". Those that look like plainWords stay.
var sentences = []string{
	`(?:^|[\];,=|/"'-])[ \t]*(?:{pas|sword}|key|{keyst|ring}) `,
	`{ena|ble} {pas|sword} `,
	`{user|name} {*} ` + level + `{pas|sword} `,
	`\b(?:secret|passphrase|key-string|pre-shared-key) `,
}

// plainWords is what a message says of a password. A password that is such a word stays too.
var plainWords = regexp.MustCompile(`(?i)^(?:` +
	outcome + `[.!]?|` +
	outcome + `[.,;]? (?:for|by|from|on|at|in|via|with|after|because|due|failed|successfully)\b.*|` +
	`(?:for|of) .* ` + outcome + `[.!]?|` +
	`(?:is|was|has|has been) (?:not|too|required|` + outcome + `)\b.*|` +
	`(?:too|must|does|cannot|not) .*)\s*$`)

// "set" and "loaded" are not among them, since those messages lose just the one word.
const outcome = `(?:changed|expired|failed|mismatch|incorrect|invalid|rejected|accepted|updated|reset|deleted|generated|missing|exchange)`

// urlPassword is SCHEME://USER:PASSWORD@HOST, as copy may take it. The manuals have the user
// in it but not the password. The last @ counts, since a password can have one.
//
// A password with a space or a quote is found in a log only, by copyPassword: that reads up to
// the last @ of the line, which would damage a page.
var (
	urlPassword  = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@"'<>]*:([^\s"'<>]+)@`)
	copyPassword = regexp.MustCompile(`(?i)\b(?:scp|sftp|ftp)://[^\s/:@"'<>]*:([^\r\n]+)@`)
	// portRE is a port instead.
	portRE = regexp.MustCompile(`^[0-9]+(?:/|\s|$)`)
)

// trapSource is the one form of snmptrap without a secret.
var trapSource = regexp.MustCompile(`(?i)^snmpt[a-z]*[ \t]+source-interface(?:\s|$)`)

// Only by chance, a label such as "Username and password", or a script such as "snmptrap = 1",
// has the form of a command.
var (
	labelRE = regexp.MustCompile(`(?i)^username[ \t]+(?:and|or|/|&amp;)[ \t]`)
	codeRE  = regexp.MustCompile(`^[-=:+?!)&|,;}\]]+(?:[ \t"'(]|$)`)
)

var (
	everywhere = append([]*regexp.Regexp{urlPassword}, expressions(commands)...)
	inLines    = expressions(lineCommands)
	inLogs     = append([]*regexp.Regexp{copyPassword}, expressions(logCommands)...)
	inSentence = expressions(sentences)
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
		).Replace(command) + `(\S[^\r\n]*)`)
	}
	return all
}

// Span is the place of a secret in a text. What follows the secret in its line can be part
// of it.
type Span struct {
	Start int // Start is the index of the first byte.
	End   int // End is the index after the last byte.
}

// find looks for the lists in text. ends says where the secret from start to end really ends. If
// that is at start, there is none, and the search goes on there.
func find(text string, ends func(command string, start, end int) int, lists ...[]*regexp.Regexp) []Span {
	var spans []Span
	for _, re := range slices.Concat(lists...) {
		for from := 0; ; {
			at := re.FindStringSubmatchIndex(text[from:])
			if at == nil {
				break
			}
			start, end := from+at[2], from+at[3]
			isPort := (re == urlPassword || re == copyPassword) && portRE.MatchString(text[start:end])
			if isPort || trapSource.MatchString(text[from+at[0]:end]) {
				end = start
			} else if ends != nil {
				end = ends(text[from+at[0]:start], start, end)
			}
			if end > start {
				spans = append(spans, Span{start, end})
			}
			from = end
		}
	}
	return spans
}

// InSession returns the secrets in the text of a session on the command line, or in a value
// that a switch sent. They can overlap.
func InSession(text string) []Span { return find(text, nil, everywhere, inLines) }

// InPage returns the secrets in a web page, script or header. They can overlap, and each ends
// before the next tag, line break or end of the string that it is in. A password or key alone
// is not found, nor is one after "enable" or "user NAME", since a label can look the same.
func InPage(text string) []Span {
	return find(text, func(command string, start, end int) int {
		if labelRE.MatchString(command) || codeRE.MatchString(text[start:end]) {
			return start
		}
		line := strings.LastIndexAny(text[:start], "\r\n") + 1
		return start + pageEnd(text[line:end], start-line)
	}, everywhere)
}

var breakRE = regexp.MustCompile(`(?i)^(?:<|&#0*(?:10|13);|&#x0*[ad];)`)

// pageEnd returns how far the text from start on can be a secret.
func pageEnd(line string, start int) int {
	open := byte(0) // the quote that began the string at i
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && open != 0 && i+1 < len(line):
			if i >= start && strings.IndexByte("nr", line[i+1]) >= 0 {
				return i - start
			}
			i++
		case i >= start && (c == '<' || c == '&') && breakRE.MatchString(line[i:]):
			return i - start
		case c != '"' && c != '\'' && c != '`':
		case c == open:
			if i >= start {
				return i - start
			}
			open = 0
		case open == 0 && i < start && (c != '\'' || i == 0 || !isLetter(line[i-1])):
			open = c
		}
	}
	return len(line) - start
}

func isLetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// HideInMessage returns a message of a log with "(hidden)" for each secret. A line break may
// stand anywhere in a command.
func HideInMessage(text string) string {
	var spans []Span
	for _, text := range []string{text, strings.NewReplacer("\r", " ", "\n", " ").Replace(text)} {
		spans = append(spans, find(text, nil, everywhere, inLines, inLogs)...)
		spans = append(spans, find(text, func(_ string, start, end int) int {
			if plainWords.MatchString(text[start:end]) {
				return start
			}
			return end
		}, inSentence)...)
	}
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

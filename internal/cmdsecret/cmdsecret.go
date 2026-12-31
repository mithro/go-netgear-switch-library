// Package cmdsecret finds the secrets in commands of a switch's command line, in text such as
// a log or the recording of a session: passwords, keys and the names of SNMP communities.
package cmdsecret

import (
	"regexp"
	"slices"
	"strings"
)

// The notation of the lists below is that of a regular expression, but
//   - a space is one or more spaces or tabs,
//   - {usern|ame} is a word of which the switch takes the start for the whole, here from
//     "usern" on. What is needed at least is a guess, and rather too short than too long,
//   - {*} is any word, or several in quotes,
//   - {start} is where a command can start: at the start of a line, or after a prompt or a
//     colon.
//
// The secret comes after the expression.
//
// "Both manuals" are NETGEAR's 202-11054-02 (GSM7252PS) and 202-11814-02 (M4300).

// commands are recognised by their words alone. The secret goes up to the end of the line,
// since it can have spaces, in quotes or, as hex, without.
var commands = []string{
	// Both manuals. The name after snmptrap is the community that the trap is sent with.
	`{snmp-s|erver} {com|munity} (?:(?:ipaddr|ipaddress|ipmask) [0-9.]+ |(?:mode|ro|rw) )?`,
	`{snmpt|rap} (?:(?:snmpversion|ipaddr|mode) )?`,
	`(?:{us|ername}|users) {s|nmpv3} {e|ncryption} (?:{e|ncrypted} )?{*} (?:{d|es}|aes[0-9]*) `,
	`{usern|ame} {*} (?:{l|evel} {*} (?:{o|verride-complexity-check} )?)?{p|assword} `, // and exception dump ftp-server HOST username
	`(?:{start}{pas|sword}|(?:{en|able}|{us|ername} {*}) {p|assword}) {enc|rypted} `,
	`{us|er} [0-9]+ {p|assword} `, // captive portal
	`{rad|ius} {s|erver} {k|ey} (?:auth|acct) {*} `,
	`{tacacs-s|erver} {k|eystring} `, // and key
	`{start}{key|string} {enc|rypted} `,
	`{au|thentication} (?:{s|imple}|{e|ncrypt}) `, // ip ospf, ip rip, ip vrrp, area virtual-link

	// Only the manual of the M4300.
	`{server-k|ey} `, // and client HOST server-key
	`{pr|oxy-ip-address} {*} (?:[^\r\n]* )?{p|assword} `,

	// In neither manual, but other switches have them.
	`{snmp-s|erver} {com|munity}-[a-z]+ `, // community-map, community-group
	`{snmp-s|erver} {ho|st} {*} `,
	`{snmp-s|erver} {us|er} {*} `,
	`(?:sntp|ntp) {authentication-k|ey} {*} (?:{m|d5} )?`,
	`(?:radius|tacacs)-server (?:host {*} (?:[^\r\n]* )?)?key `,
}

// ambiguous are those that a message in plain words can look like, such as "Password changed
// for user admin". So the secret must be one word, or several in quotes, and only what the
// command allows may follow. "Password changed" alone, or after "User admin", still loses its
// last word: it could be the password.
//
// Both manuals have them. A password or key alone is that of a line, a user or a server, in
// the mode for it.
var ambiguous = []string{
	`{start}(?:{pas|sword}|{key|string}) `,
	`{en|able} {p|assword} `,
	`{us|ername} {*} (?:{l|evel} {*} (?:{o|verride-complexity-check} )?)?{p|assword} `,
}

const afterAmbiguous = `(?: (?:{l|evel}|{enc|rypted}|{o|verride-complexity-check})(?: [^\r\n]*)?)?[ \t]*(?:[\r\n]|\z)`

// urlPassword is SCHEME://USER:PASSWORD@HOST, as copy may take it. The manuals have the user
// in it but not the password. The last @ counts, since a password can have one.
var urlPassword = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@"'<>]*:([^\s"'<>]+)@`)

// noSecret is the one form of these commands that has none.
var noSecret = regexp.MustCompile(`(?i)^snmptrap[ \t]+source-interface(?:\s|$)`)

var expressions = compile()

func compile() []*regexp.Regexp {
	all := []*regexp.Regexp{urlPassword}
	for _, command := range commands {
		all = append(all, expression(command+`(\S[^\r\n]*)`))
	}
	for _, command := range ambiguous {
		all = append(all, expression(command+`("[^"\r\n]*"|\S+)`+afterAmbiguous))
	}
	return all
}

var wordRE = regexp.MustCompile(`\{([^|{}]+)\|([^|{}]*)\}`)

func expression(command string) *regexp.Regexp {
	command = wordRE.ReplaceAllStringFunc(command, func(word string) string {
		parts := wordRE.FindStringSubmatch(word)
		re := ""
		for _, letter := range slices.Backward(strings.Split(parts[2], "")) {
			re = `(?:` + letter + re + `)?`
		}
		return `\b` + parts[1] + re
	})
	return regexp.MustCompile(`(?im)` + strings.NewReplacer(
		`{*}`, `(?:"[^"\r\n]*"|\S+)`,
		`{start}`, `(?:^[ \t]*|[:#>)][ \t]*)`,
		`[ \t]`, `[ \t]`, // not the space in it
		` `, `[ \t]+`,
	).Replace(command))
}

// Span is the place of a secret in a text. What follows the secret in its line can be part
// of it.
type Span struct {
	Start int // Start is the index of the first byte.
	End   int // End is the index after the last byte.
}

// Find returns the secrets in text, in order and without overlaps.
func Find(text string) []Span {
	var spans []Span
	for _, re := range expressions {
		for _, at := range re.FindAllStringSubmatchIndex(text, -1) {
			if !noSecret.MatchString(text[at[0]:at[1]]) {
				spans = append(spans, Span{at[2], at[3]})
			}
		}
	}
	slices.SortFunc(spans, func(a, b Span) int { return a.Start - b.Start })
	var merged []Span
	for _, span := range spans {
		if n := len(merged); n > 0 && span.Start < merged[n-1].End {
			merged[n-1].End = max(merged[n-1].End, span.End)
			continue
		}
		merged = append(merged, span)
	}
	return merged
}

// Hide returns text with "(hidden)" for each secret.
func Hide(text string) string {
	var out strings.Builder
	at := 0
	for _, span := range Find(text) {
		out.WriteString(text[at:span.Start] + "(hidden)")
		at = span.End
	}
	return out.String() + text[at:]
}

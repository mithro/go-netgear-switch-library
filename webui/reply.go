package webui

import (
	"cmp"
	"fmt"
	htmlpkg "html"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"
)

var (
	// Scripts and tags say little to a reader. The last may have no end.
	replyMarkupRE = regexp.MustCompile(`(?is)<(script|style)\b.*?(?:</(script|style)>|$)|<[^>]*>|<[a-z/!][^>]*$`)
	// A secret of somebody else, such as of a session that has ended: a long word,
	// or whatever follows a telling name.
	replyTokenRE = regexp.MustCompile(`(?i)\w{16,}|\b(?:\w*passw\w*|pwd|sid|\w*session\w*|\w*token|hash|cookie)["']?\s*[=:]\s*\S+`)
)

// hiddenSecret stands for a secret. No secret is looked for inside it, so a
// password like "d" or "hidden" cannot make the text grow with every pass.
const hiddenSecret = "[hidden]"

const (
	// maxQuoted is how much of an answer is looked at.
	maxQuoted = 32 << 10
	// maxSecretEnd is longer than any secret in its longest form. A longer answer
	// loses that much at its end, where a secret may have been cut in two.
	maxSecretEnd = 1 << 10
)

// quoteReply returns the start of the text in reply, in quotes, for an error
// message. The values of form that the switch had given out, and the password and
// session of w, are hidden.
func (w *Writer) quoteReply(reply string, form map[string]string) string {
	const most = 200
	hide := func(text string) string { return hideSecrets(text, form["hash"]) }
	if s, ok := w.session.(secretHider); ok {
		hide = func(text string) string { return s.HideSecrets(text, form["hash"]) }
	}
	text, cut := reply, len(reply) > maxQuoted
	if cut {
		text = strings.ToValidUTF8(reply[:maxQuoted], "")
	}
	// Before the tags go, since a secret may look like one, and after, since a tag
	// or an entity may stand in the middle of a secret.
	text = htmlpkg.UnescapeString(replyMarkupRE.ReplaceAllString(hide(text), " "))
	runes := []rune(strings.Join(strings.Fields(hide(text)), " "))
	if cut {
		runes = runes[:max(0, len(runes)-maxSecretEnd)]
	}
	// After the cut, so as not to take a mark for part of a word.
	runes = []rune(replyTokenRE.ReplaceAllString(string(runes), hiddenSecret))
	switch {
	case len(runes) == 0 && cut:
		return fmt.Sprintf("%d bytes, which do not start with a text", len(reply))
	case len(runes) == 0 && strings.TrimSpace(reply) != "":
		return fmt.Sprintf("%d bytes without a text", len(reply))
	case len(runes) > most || cut:
		return fmt.Sprintf("%q (shortened)", string(runes[:min(most, len(runes))]))
	}
	return fmt.Sprintf("%q", string(runes))
}

// quoteDeviceText returns in quotes what the switch wrote in raw for the user to
// read, such as why it refused a change. Unlike [Writer.quoteReply] it hides only
// the secrets themselves, so as not to lose a word of the reason.
func quoteDeviceText(raw string, hide func(string) string) string {
	return fmt.Sprintf("%q", deviceText(hide(htmlpkg.UnescapeString(raw))))
}

// gs110emxRefusal returns the errMsg of a GS110EMX page for an error message, or ""
// if there is none.
func (w *Writer) gs110emxRefusal(page string) string {
	if ParseGS110EMXErrMsg(page) == "" {
		return ""
	}
	return quoteDeviceText(errMsgRE.FindStringSubmatch(page)[1], func(text string) string {
		if s, ok := w.session.(secretHider); ok {
			return s.HideSecrets(text)
		}
		return text
	})
}

// secretHider is a session that knows its secrets. See [HTTPClient.HideSecrets].
type secretHider interface {
	HideSecrets(text string, more ...string) string
}

// hideSecrets replaces every secret in text, however it is written; see
// secretPattern. All are replaced in one pass, the longest first, so that no part
// of a secret remains because another one is inside it.
func hideSecrets(text string, secrets ...string) string {
	var patterns []string
	for _, secret := range secrets {
		if p := secretPattern(secret); p != "" {
			patterns = append(patterns, p)
		}
	}
	if len(patterns) == 0 {
		return text
	}
	// The mark is found too, so nothing is looked for inside it. Several secrets in a
	// row get one mark.
	patterns = append(patterns, regexp.QuoteMeta(hiddenSecret))
	re := regexp.MustCompile(`(?i)(?:` + strings.Join(patterns, "|") + `)+`)
	re.Longest()
	return re.ReplaceAllLiteralString(text, hiddenSecret)
}

// secretPattern matches secret in any letter case and with space inside it, where
// each character may be as it is or written for HTML, an address, JSON or
// JavaScript.
func secretPattern(secret string) string {
	const longest = 1 << 10 // of a secret whose every form is looked for
	if len(secret) > longest {
		return regexp.QuoteMeta(secret)
	}
	var out strings.Builder
	between := ""
	for _, r := range secret {
		if unicode.IsSpace(r) {
			between = `(?:\s|\+|%20|&nbsp;|&#160;|&#32;|\\+u0020|\\+x20)*`
			continue
		}
		if out.Len() > 0 {
			out.WriteString(cmp.Or(between, `\s*`))
		}
		between = ""
		out.WriteString(characterPattern(r))
	}
	return out.String()
}

var htmlNames = map[rune]string{'&': "amp", '<': "lt", '>': "gt", '"': "quot", '\'': "apos"}

func characterPattern(r rune) string {
	percent, unicodeEscape := "", ""
	for _, b := range []byte(string(r)) {
		percent += fmt.Sprintf("%%%02x", b)
	}
	for _, unit := range utf16.Encode([]rune{r}) {
		unicodeEscape += fmt.Sprintf(`\\+u%04x`, unit)
	}
	forms := []string{`\\*` + regexp.QuoteMeta(string(r)), percent, unicodeEscape, fmt.Sprintf(`&#0*%d;?`, r), fmt.Sprintf(`&#x0*%x;?`, r)}
	if name := htmlNames[r]; name != "" {
		forms = append(forms, `\\*&`+name+`;`)
	}
	if r <= unicode.MaxLatin1 {
		forms = append(forms, fmt.Sprintf(`\\+x%02x`, r))
	}
	return "(?:" + strings.Join(forms, "|") + ")"
}

// HideSecrets returns text with the password of the switch, the session and more
// replaced by "[hidden]", also where they are written for HTML, an address or
// JavaScript. It is for showing what a switch answered. Two forms are not found: one
// that is encoded twice, and any but the plain one of a secret over 1 KB.
func (c *HTTPClient) HideSecrets(text string, more ...string) string {
	secrets := append([]string{c.password, c.getToken(), c.getSessionPath()}, more...)
	for _, cookie := range c.client.Jar.Cookies(c.cookieURL()) {
		if cookie.Name == c.spec.CookieName || cookie.Name == c.spec.OtherCookieName {
			secrets = append(secrets, cookie.Value)
		}
	}
	return hideSecrets(text, secrets...)
}

package webui

import (
	"fmt"
	htmlpkg "html"
	"net/url"
	"regexp"
	"strings"
)

var (
	// Scripts and tags say little to a reader.
	replyMarkupRE = regexp.MustCompile(`(?is)<(script|style)\b.*?</(script|style)>|<[^>]*>`)
	// A secret of somebody else, such as of a session that has ended: a long word,
	// or whatever follows a telling name.
	replyTokenRE = regexp.MustCompile(`(?i)\w{16,}|\b(?:\w*passw\w*|pwd|sid|\w*session\w*|\w*token|hash|cookie)["']?\s*[=:]\s*\S+`)
)

const hiddenSecret = "[hidden]"

// quoteReply returns the start of the text in reply, in quotes, for an error
// message. The values of form that the switch had given out, and the password and
// session of w, are hidden.
func (w *Writer) quoteReply(reply string, form map[string]string) string {
	const most = 200
	hide := func(text string) string {
		if s, ok := w.session.(interface{ HideSecrets(string) string }); ok {
			text = s.HideSecrets(text)
		}
		return hideSecret(text, form["hash"])
	}
	// Before the tags go, since a secret may look like one, and after, since a tag
	// or an entity may stand in the middle of a secret.
	text := htmlpkg.UnescapeString(replyMarkupRE.ReplaceAllString(hide(reply), " "))
	text = replyTokenRE.ReplaceAllString(hide(text), hiddenSecret)
	runes := []rune(strings.Join(strings.Fields(text), " "))
	switch {
	case len(runes) == 0 && strings.TrimSpace(reply) != "":
		return fmt.Sprintf("%d bytes without a text", len(reply))
	case len(runes) > most:
		return fmt.Sprintf("%q (shortened)", string(runes[:most]))
	}
	return fmt.Sprintf("%q", string(runes))
}

// hideSecret replaces secret in text, also where it is written for HTML or an
// address, in other letter case, or with space inside it.
func hideSecret(text, secret string) string {
	for _, form := range []string{secret, htmlpkg.EscapeString(secret), url.QueryEscape(secret), url.PathEscape(secret)} {
		var pattern []string
		for _, r := range form {
			if s := strings.TrimSpace(string(r)); s != "" {
				pattern = append(pattern, regexp.QuoteMeta(s))
			}
		}
		if len(pattern) > 0 {
			text = regexp.MustCompile(`(?i)`+strings.Join(pattern, `\s*`)).ReplaceAllLiteralString(text, hiddenSecret)
		}
	}
	return text
}

// HideSecrets returns text with the password of the switch and the session replaced
// by "[hidden]". It is for showing what a switch answered.
func (c *HTTPClient) HideSecrets(text string) string {
	text = hideSecret(text, c.password)
	text = hideSecret(text, c.getToken())
	for _, cookie := range c.client.Jar.Cookies(c.cookieURL()) {
		if cookie.Name == c.spec.CookieName {
			text = hideSecret(text, cookie.Value)
		}
	}
	return text
}

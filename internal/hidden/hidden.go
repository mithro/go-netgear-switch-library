// Package hidden is what the String methods show in place of a secret.
package hidden

// Text is "(hidden)", or "" if there is no secret.
func Text(secret string) string {
	if secret == "" {
		return ""
	}
	return "(hidden)"
}

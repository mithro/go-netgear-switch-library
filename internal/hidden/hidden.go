// Package hidden is what the String methods show in place of a secret. fmt does not call
// them for a value in an unexported field of another struct, so there the secret shows.
package hidden

// Text is "(hidden)", or "" if there is no secret.
func Text(secret string) string {
	if secret == "" {
		return ""
	}
	return "(hidden)"
}

package webui

const MaxQuoted = maxQuoted

// QuoteReply is quoteReply for a session of any kind.
func QuoteReply(s Session, reply string, form map[string]string) string {
	return (&Writer{session: s}).quoteReply(reply, form)
}

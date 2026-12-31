package webui

const MaxQuoted = maxQuoted

// QuoteReply is quoteReply for a session of any kind.
func QuoteReply(s Session, reply string, form map[string]string) string {
	return (&Writer{session: s}).quoteReply(reply, form)
}

// For the tests in package webui_test, which use the fake.

// VlanListHas is vlanListHas.
var VlanListHas = vlanListHas

// XuiPvidForm is xuiPvidForm with the layout of the model of spec.
func XuiPvidForm(spec *HTTPModelSpec, page XuiListPage, row XuiRow, vlan int) (map[string]string, error) {
	return xuiPvidForm(page, xuiPvidLayouts[spec.ModelKey], row, vlan)
}

// PostBounced is a POST answered with the GS110EMX's login redirect.
func PostBounced(path string) error { return &postBouncedError{path: path} }

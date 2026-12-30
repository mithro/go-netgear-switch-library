package fmtx

import (
	"fmt"
	"sort"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// ModelRow is one model in the output of "gngsw models". The order of the
// fields is the order of the JSON keys.
type ModelRow struct {
	// Key is the registry key.
	Key string `json:"key"`
	// DisplayName is the name for people.
	DisplayName string `json:"display_name"`
	// Class is the product line.
	Class string `json:"class"`
	// Ports is the nominal number of ports.
	Ports int `json:"ports"`
	// Backends lists the backends the model speaks, sorted by name.
	Backends []string `json:"backends"`
	// Verified is false for a model registered from a data sheet only.
	Verified bool `json:"verified"`
}

// ModelRows returns one row for each model, in the order given.
func ModelRows(models []*model.SwitchModel) []ModelRow {
	rows := make([]ModelRow, len(models))
	for i, m := range models {
		backends := make([]string, len(m.Backends))
		for j, b := range m.Backends {
			backends[j] = string(b)
		}
		sort.Strings(backends)
		rows[i] = ModelRow{
			Key:         m.Key,
			DisplayName: m.DisplayName,
			Class:       string(m.Class),
			Ports:       m.PortCount,
			Backends:    backends,
			Verified:    m.Verified,
		}
	}
	return rows
}

// ModelsText returns one line for each row: key, name and backends, and
// "[UNVERIFIED]" for a model registered from a data sheet only.
func ModelsText(rows []ModelRow) string {
	lines := make([]string, len(rows))
	for i, row := range rows {
		suffix := ""
		if !row.Verified {
			suffix = "  [UNVERIFIED]"
		}
		lines[i] = fmt.Sprintf("%s %s %s%s",
			ljust(row.Key, 12), ljust(row.DisplayName, 24), strings.Join(row.Backends, "+"), suffix)
	}
	return strings.Join(lines, "\n")
}

package capabilities

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// These give the generator, which is in capabilities_test, the lists that
// TestGoMatrixMatchesPinnedPythonMatrix checks against Python's table.

// RefusedOnlyHere returns the verdicts that Python has as supported and this package not.
func RefusedOnlyHere() []string { return byOperation(deliberateDifferences) }

// SupportedOnlyHere returns the verdicts that this package has as supported and Python not.
func SupportedOnlyHere() []string { return byOperation(onlyInGo) }

// OperationsOnlyHere returns the operations that Python's table does not have.
func OperationsOnlyHere() []string { return slices.Sorted(maps.Keys(pendingInPython)) }

// byOperation returns lines such as "set_pvid over http: gsm7228ps, gsm7252ps", sorted.
func byOperation[V any](verdicts map[matrixKey]V) []string {
	models := map[string][]string{}
	for k := range verdicts {
		what := fmt.Sprintf("%s over %s", k.operation, k.backend)
		models[what] = append(models[what], k.modelKey)
	}
	var lines []string
	for _, what := range slices.Sorted(maps.Keys(models)) {
		slices.Sort(models[what])
		lines = append(lines, what+": "+strings.Join(models[what], ", "))
	}
	return lines
}

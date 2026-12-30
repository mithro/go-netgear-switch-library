// Package poe holds what the backends share about Power over Ethernet: the words
// of its settings, the powers of its budget, and the check for a complete table.
//
// Its errors are plain. Each backend adds where the text came from and its own
// error to wrap.
package poe

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// word returns text as the constant in known that it spells, in any case. An
// empty text is nil. Another word comes back as the switch spelled it, so it is
// neither lost nor given a guessed meaning.
func word[T ~string](text string, known ...T) *T {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	if lower := T(strings.ToLower(text)); slices.Contains(known, lower) {
		return &lower
	}
	return model.Ptr(T(text))
}

// PowerMode reads a power-up mode as a web page shows it.
func PowerMode(text string) *model.PoEPowerMode {
	return word(text, model.PoEPowerModeDot3AF, model.PoEPowerModeLegacy, model.PoEPowerModePreDot3AT,
		model.PoEPowerModeDot3AT, model.PoEPowerModeUPoE)
}

// Priority reads a priority.
func Priority(text string) *model.PoEPriority {
	return word(text, model.PoEPriorityLow, model.PoEPriorityMedium, model.PoEPriorityHigh, model.PoEPriorityCritical)
}

// LimitType reads a kind of power limit as a web page shows it.
func LimitType(text string) *model.PoELimitType {
	return word(text, model.PoELimitTypeNone, model.PoELimitTypeClass, model.PoELimitTypeUser)
}

// DetectionType reads a detection type as a web page carries it.
func DetectionType(text string) *model.PoEDetectionType {
	return word(text, model.PoEDetectionTypeNone, model.PoEDetectionTypeLegacyOnly,
		model.PoEDetectionTypeDot3AF4Point, model.PoEDetectionTypeDot3AF4PointLegacy,
		model.PoEDetectionTypeDot3AF2Point, model.PoEDetectionTypeDot3AF2PointLegacy)
}

// Class reads a class: "4", "Class4" or "Unknown".
func Class(text string) *model.PoEClass {
	return word(strings.TrimPrefix(strings.TrimSpace(text), "Class"), model.PoEClass0, model.PoEClass1,
		model.PoEClass2, model.PoEClass3, model.PoEClass4, model.PoEClassUnknown)
}

// milliwatts is what one of each unit is. The GSM7252PS uses two of these words
// in one answer.
var milliwatts = map[string]float64{"mW": 1, "W": 1000, "Watt": 1000, "Watts": 1000}

var numberRE = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,9})?$`)

// Milliwatts converts a power to milliwatts. An empty number is nil, as the
// switch did not report one. A number that is not one, or another unit than "mW",
// "W", "Watt" or "Watts", is an error.
func Milliwatts(number, unit string) (*int, error) {
	if number == "" {
		return nil, nil
	}
	scale, ok := milliwatts[unit]
	if !ok {
		return nil, fmt.Errorf("the power %q has the unit %q, not mW or W", number, unit)
	}
	if !numberRE.MatchString(number) {
		return nil, fmt.Errorf("%q is not a power", number)
	}
	v, err := strconv.ParseFloat(number, 64)
	if err != nil {
		return nil, err
	}
	return model.Ptr(int(math.Round(v * scale))), nil
}

// PortPower is [Milliwatts] for a port. No capture shows a port with PoE off, so a
// text such as "N/A" is no error there, but nil.
func PortPower(on bool, number, unit string) (*int, error) {
	if !on && !numberRE.MatchString(number) {
		return nil, nil
	}
	return Milliwatts(number, unit)
}

// Row is one port of a PoE table. It is read in two steps, because a write needs
// only the state of its own port: a setting that is not understood must not stop
// it, nor make its result look unverified.
type Row struct {
	// Port is the port number.
	Port int
	// State reads whether PoE is on, what the port is doing, and its power.
	State func() (model.PoEStatus, error)
	// Config adds the configuration. It is nil for a table that has none.
	Config func(*model.PoEStatus) error
}

// Statuses reads the state and configuration of every row.
func Statuses(rows []Row) ([]model.PoEStatus, error) {
	out := make([]model.PoEStatus, 0, len(rows))
	for _, row := range rows {
		s, err := row.State()
		if err != nil {
			return nil, err
		}
		if row.Config != nil {
			if err := row.Config(&s); err != nil {
				return nil, err
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// CheckEveryPort returns an error unless statuses is ports 1 to m.PoEPortCount,
// once each.
//
// A table that was cut short looks whole. A port that occurs twice is refused
// too: the units of a stack number their ports alike, so one could hide a gap in
// another.
func CheckEveryPort(m *model.SwitchModel, statuses []model.PoEStatus) error {
	seen := make(map[int]bool, len(statuses))
	for _, s := range statuses {
		if seen[s.Port] {
			return fmt.Errorf("model %q: PoE port %d occurs more than once", m.Key, s.Port)
		}
		if s.Port < 1 || s.Port > m.PoEPortCount {
			return fmt.Errorf("model %q has PoE ports 1-%d, but the switch also listed port %d", m.Key, m.PoEPortCount, s.Port)
		}
		seen[s.Port] = true
	}
	var missing []int
	for port := 1; port <= m.PoEPortCount; port++ {
		if !seen[port] {
			missing = append(missing, port)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("model %q has PoE ports 1-%d, but the switch did not list %v", m.Key, m.PoEPortCount, missing)
	}
	return nil
}

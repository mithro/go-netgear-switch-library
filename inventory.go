package netgearswitch

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/internal/pin"
	"github.com/mithro/go-netgear-switch-library/model"
)

// SwitchConfig is one switch from an inventory file. Pass it to [FromConfig] to
// get a [Switch]. Secrets are kept as they were written, for example
// "${SWITCH_PASSWORD}", until they are needed.
type SwitchConfig struct {
	// Name is the switch's name in the inventory: the NAME of [switches.NAME].
	Name string
	// Model is the registry entry for the model key.
	Model *model.SwitchModel
	// Host is the address or host name, with a port for SNMP and the web UI if they are not
	// on the usual one. SSH and telnet then need SSHPort or TelnetPort. See [New].
	Host string
	// SNMPCommunity is the read community from snmp.community, used as written,
	// or nil when not set.
	SNMPCommunity *string
	// SNMPWriteCommunitySpec is the unresolved snmp.write_community, or nil
	// when not set. Use [SwitchConfig.SNMPWriteCommunity] for the value.
	SNMPWriteCommunitySpec *string
	// HTTPPasswordSpec is the unresolved http.password, or nil when not set.
	// Use [SwitchConfig.HTTPPassword] for the value.
	HTTPPasswordSpec *string
	// NSDPInterface is the network interface from nsdp.interface, or nil when
	// not set.
	NSDPInterface *string
	// SSHHostKeySHA256 are the fingerprints from ssh.host_key_sha256, or nil when not
	// set. See [WithSSHHostKey].
	SSHHostKeySHA256 []string
	// HTTPS is https.use, or nil when not set. See [WithHTTPS].
	HTTPS *bool
	// HTTPSCertificateSHA256 are the fingerprints from https.certificate_sha256, or nil
	// when not set. See [WithHTTPSCertificate].
	HTTPSCertificateSHA256 []string
	// SSHPort and TelnetPort are ssh.port and telnet.port, or 0 when not set. See
	// [WithSSHPort].
	SSHPort, TelnetPort int
	// ConsoleDevice is the serial console from console.device, or "" when not set. See
	// [WithConsole].
	ConsoleDevice string
	// ConsoleBaud is the console's speed from console.baud, or 0 when not set.
	ConsoleBaud int
	// ProtectedPorts lists the ports from protected_ports, sorted and without
	// duplicates.
	ProtectedPorts []int
}

// SNMPWriteCommunity resolves the write community, or returns nil when none is
// configured. The arguments and errors are those of [ResolveSecret].
func (c SwitchConfig) SNMPWriteCommunity(env func(string) (string, bool), runner SecretRunner) (*string, error) {
	return ResolveSecret(c.SNMPWriteCommunitySpec, env, runner)
}

// HTTPPassword resolves the web UI password, or returns nil when none is
// configured. The arguments and errors are those of [ResolveSecret].
func (c SwitchConfig) HTTPPassword(env func(string) (string, bool), runner SecretRunner) (*string, error) {
	return ResolveSecret(c.HTTPPasswordSpec, env, runner)
}

// isLiteralSecret reports whether spec is a "literal" secret value -- one
// that is neither an "${ENV_VAR}" reference nor a "!command" -- mirroring
// Python config._is_literal. A nil spec (field absent from the inventory)
// is never literal.
func isLiteralSecret(spec *string) bool {
	if spec == nil {
		return false
	}
	s := *spec
	if strings.HasPrefix(s, "${") && strings.HasSuffix(s, "}") {
		return false
	}
	return !strings.HasPrefix(s, "!")
}

// asStringPtr returns nil for a nil (absent) value, or a pointer to v's
// string form when v is already known (by the caller) to be a string.
func asStringPtr(v any) *string {
	if v == nil {
		return nil
	}
	s := v.(string) //nolint:forcetypeassert // caller has already type-checked v.
	return &s
}

// subtable fetches table[key] as a TOML table (map[string]any), defaulting
// to an empty table when the key is absent. ok is false when the key is
// present but not a table.
func subtable(table map[string]any, key string) (sub map[string]any, ok bool) {
	v, present := table[key]
	if !present {
		return map[string]any{}, true
	}
	sub, ok = v.(map[string]any)
	return sub, ok
}

// switchFromTable validates and builds one SwitchConfig from a decoded
// [switches.NAME] table, porting Python config._switch_from_table's
// validation order and error text exactly. hasLiteral reports whether
// either secret spec on this switch is a literal value (triggering the
// caller's secure-file check).
func switchFromTable(name string, table map[string]any) (cfg SwitchConfig, hasLiteral bool, err error) {
	modelRaw, hasModel := table["model"]
	if !hasModel {
		return SwitchConfig{}, false, fmt.Errorf("switch %q is missing required key %q: %w", name, "model", model.ErrConfig)
	}
	hostRaw, hasHost := table["host"]
	if !hasHost {
		return SwitchConfig{}, false, fmt.Errorf("switch %q is missing required key %q: %w", name, "host", model.ErrConfig)
	}
	modelKey, modelIsStr := modelRaw.(string)
	host, hostIsStr := hostRaw.(string)
	if !modelIsStr || !hostIsStr {
		return SwitchConfig{}, false, fmt.Errorf("switch %q: 'model' and 'host' must be strings: %w", name, model.ErrConfig)
	}
	if err := model.CheckHost(host); err != nil {
		return SwitchConfig{}, false, fmt.Errorf("switch %q: %w", name, err)
	}

	snmp, snmpOK := subtable(table, "snmp")
	http, httpOK := subtable(table, "http")
	nsdp, nsdpOK := subtable(table, "nsdp")
	if !snmpOK || !httpOK || !nsdpOK {
		return SwitchConfig{}, false, fmt.Errorf("switch %q: snmp/http/nsdp must be tables: %w", name, model.ErrConfig)
	}

	ports, portsErr := protectedPorts(table)
	if portsErr != nil {
		return SwitchConfig{}, false, fmt.Errorf("switch %q: %w: %w", name, portsErr, model.ErrConfig)
	}

	for _, field := range []struct {
		label string
		value any
	}{
		{"snmp.community", snmp["community"]},
		{"snmp.write_community", snmp["write_community"]},
		{"http.password", http["password"]},
		{"nsdp.interface", nsdp["interface"]},
	} {
		if field.value != nil {
			if _, ok := field.value.(string); !ok {
				return SwitchConfig{}, false, fmt.Errorf("switch %q: %s must be a string: %w", name, field.label, model.ErrConfig)
			}
		}
	}

	sm, err := model.GetModel(modelKey)
	if err != nil {
		return SwitchConfig{}, false, err
	}

	writeSpec := asStringPtr(snmp["write_community"])
	passwordSpec := asStringPtr(http["password"])
	hasLiteral = isLiteralSecret(writeSpec) || isLiteralSecret(passwordSpec)

	cfg = SwitchConfig{
		Name:                   name,
		Model:                  sm,
		Host:                   host,
		SNMPCommunity:          asStringPtr(snmp["community"]),
		SNMPWriteCommunitySpec: writeSpec,
		HTTPPasswordSpec:       passwordSpec,
		NSDPInterface:          asStringPtr(nsdp["interface"]),
		ProtectedPorts:         ports,
	}
	if err := cfg.readConsole(table); err != nil {
		return SwitchConfig{}, false, fmt.Errorf("switch %q: %w", name, err)
	}
	if err := cfg.readCLIPorts(table); err != nil {
		return SwitchConfig{}, false, fmt.Errorf("switch %q: %w", name, err)
	}
	if err := cfg.readPins(table); err != nil {
		if errors.Is(err, model.ErrConfig) {
			return SwitchConfig{}, false, fmt.Errorf("switch %q: %w", name, err)
		}
		return SwitchConfig{}, false, fmt.Errorf("switch %q: %w: %w", name, err, model.ErrConfig)
	}
	return cfg, hasLiteral, nil
}

// readConsole reads console.device and console.baud. An unknown key there is an error: a
// misspelt speed would only show as a console that cannot be read.
func (c *SwitchConfig) readConsole(table map[string]any) error {
	raw, present := table["console"]
	if !present {
		return nil
	}
	console, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("console must be a table with device and perhaps baud: %w", model.ErrConfig)
	}
	for _, key := range slices.Sorted(maps.Keys(console)) {
		switch value := console[key].(type) {
		case string:
			if key == "device" {
				c.ConsoleDevice = value
				continue
			}
		case int64:
			if key == "baud" && value > 0 && value <= math.MaxInt32 {
				c.ConsoleBaud = int(value)
				continue
			}
		}
		return fmt.Errorf("console.%s: only device, a string, and baud, a number above 0, are known there: %w", key, model.ErrConfig)
	}
	if !c.Model.HasCommandLine() {
		return fmt.Errorf("a console is given, but model %q has no command line: %w", c.Model.Key, model.ErrConfig)
	}
	return fastpath.CheckConsole(c.ConsoleDevice, c.ConsoleBaud)
}

// readCLIPorts reads ssh.port and telnet.port. An unknown key beside telnet.port is an error,
// as in the other tables of this library alone: Python does not know them.
func (c *SwitchConfig) readCLIPorts(table map[string]any) error {
	for _, of := range []struct {
		name    string
		backend model.Backend
		to      *int
	}{{"ssh", model.BackendSSH, &c.SSHPort}, {"telnet", model.BackendTelnet, &c.TelnetPort}} {
		settings, ok := subtable(table, of.name)
		if !ok {
			return fmt.Errorf("%s must be a table: %w", of.name, model.ErrConfig)
		}
		for key := range settings {
			if of.name == "telnet" && key != portField {
				return fmt.Errorf("telnet.%s: only port is known there: %w", key, model.ErrConfig)
			}
		}
		value, present := settings[portField]
		if !present {
			continue
		}
		port, ok := value.(int64)
		if !ok || port < 1 || port > math.MaxUint16 {
			return fmt.Errorf("%s.%s must be a number from 1 to 65535: %w", of.name, portField, model.ErrConfig)
		}
		if !c.Model.HasBackend(of.backend) {
			return fmt.Errorf("%s.%s is given, but model %q has no %s: %w", of.name, portField, c.Model.Key, of.name, model.ErrConfig)
		}
		*of.to = int(port)
	}
	return nil
}

const (
	hostKeyField     = "host_key_sha256"
	certificateField = "certificate_sha256"
	useField         = "use"
	portField        = "port"
)

// checkPinPlaces refuses everything in an inventory that looks like a pin but would not be
// read. Elsewhere unknown keys are ignored, but a pin that is ignored protects nothing, and
// nobody would notice.
func checkPinPlaces(path toml.Key, value any) error {
	switch value := value.(type) {
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(value)) {
			at := append(slices.Clone(path), key)
			if err := checkPinPlace(at, value[key]); err != nil {
				return err
			}
			if err := checkPinPlaces(at, value[key]); err != nil {
				return err
			}
		}
	case []map[string]any:
		for _, item := range value {
			if err := checkPinPlaces(path, item); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range value {
			if err := checkPinPlaces(path, item); err != nil {
				return err
			}
		}
	case string:
		// A pin can have any name, such as tls.pin, so its value counts too. Only 64
		// hexadecimal digits alone can be a secret as well, and then the names say it.
		names := path
		if path[0] == "switches" {
			names = path[min(2, len(path)):] // not that of the switch
		}
		secret := plainDigits.MatchString(strings.TrimSpace(value)) && holdsSecret.MatchString(strings.ToLower(strings.Join(names, " ")))
		home := len(path) == 4 && path[0] == "switches" && (path[2] == "ssh" || path[2] == "https") // checked above
		if !home && !secret && pin.Looks(value) {
			return pinError(path, "%s holds a fingerprint, which would be ignored, and a pin there protects nothing. A pin is ssh.%s or https.%s of a switch",
				path, hostKeyField, certificateField)
		}
	}
	return nil
}

var (
	looksLikePin = regexp.MustCompile(`hostkey|certificate|fingerprint|sha256|(cert|ssl|tls|key)(sha1|md5)`)
	holdsSecret  = regexp.MustCompile(`pass|pwd|secret|token|community|communities|credential|psk|(api|auth).?key`)
	plainDigits  = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)
)

// checkPinPlace is checkPinPlaces for one key. The places above it were checked before.
func checkPinPlace(path toml.Key, value any) error {
	inSwitch := len(path) > 2 && path[0] == "switches"
	if path[0] == "switches" && !inSwitch {
		return nil // the name of a switch can be anything
	}
	last := path[len(path)-1]
	home := strings.ToLower(strings.TrimSpace(last))
	isHome := home == "ssh" || home == "https"
	fields := map[string][]string{"ssh": {hostKeyField, portField}, "https": {useField, certificateField}}
	if inSwitch && len(path) == 3 && isHome && home == last {
		table, ok := value.(map[string]any)
		if !ok {
			return pinError(path, "ssh and https must be tables")
		}
		if len(table) == 0 {
			return pinError(path, "the table %s is empty; it can have %s", last, strings.Join(fields[last], " and "))
		}
		return nil
	}
	if inSwitch && len(path) == 4 && fields[path[2]] != nil {
		if slices.Contains(fields[path[2]], last) {
			return nil
		}
		return pinError(path, "unknown key %q in the table %s; it can have %s", last, path[2], strings.Join(fields[path[2]], " and "))
	}
	switch value.(type) {
	case map[string]any, []map[string]any:
	default:
		isHome = false
	}
	if !isHome && !looksLikePin.MatchString(strings.NewReplacer("-", "", "_", "", ".", "", " ", "").Replace(strings.ToLower(last))) {
		return nil
	}
	hint := ""
	if isHome && inSwitch && len(path) > 3 {
		hint = fmt.Sprintf(". A dotted key belongs to the table above it: put the line directly under [%s], above [%s]", path[:2], path[:3])
	}
	return pinError(path, "%s would be ignored, and a pin there protects nothing. A pin is ssh.%s or https.%s of a switch, spelled like that%s",
		path, hostKeyField, certificateField, hint)
}

func pinError(path toml.Key, format string, args ...any) error {
	err := fmt.Errorf("%w: %w", fmt.Errorf(format, args...), model.ErrConfig)
	if path[0] == "switches" && len(path) > 1 {
		return fmt.Errorf("switch %q: %w", path[1], err)
	}
	return err
}

// readPins reads https.use and the fingerprints of ssh.host_key_sha256 and
// https.certificate_sha256.
// checkPinPlaces has looked at the rest of the two tables.
func (c *SwitchConfig) readPins(table map[string]any) error {
	ssh, sshOK := subtable(table, "ssh")
	https, httpsOK := subtable(table, "https")
	if !sshOK || !httpsOK {
		return fmt.Errorf("ssh and https must be tables")
	}
	var err error
	if value := ssh[hostKeyField]; value != nil {
		if c.SSHHostKeySHA256, err = fingerprints("ssh."+hostKeyField, value); err != nil {
			return err
		}
		if _, err := readHostKeyPins(c.Model, c.SSHHostKeySHA256); err != nil {
			return err
		}
	}
	if value := https[useField]; value != nil {
		use, ok := value.(bool)
		if !ok {
			return fmt.Errorf("https.%s must be true or false", useField)
		}
		if err := checkHTTPS(c.Model, &use); err != nil {
			return err
		}
		c.HTTPS = &use
	}
	if value := https[certificateField]; value != nil {
		if c.HTTPSCertificateSHA256, err = fingerprints("https."+certificateField, value); err != nil {
			return err
		}
		if _, err := readCertificatePins(c.Model, c.HTTPS, c.HTTPSCertificateSHA256); err != nil {
			return err
		}
	}
	return nil
}

// fingerprints takes one string or a list of them. The result is never nil.
func fingerprints(field string, value any) ([]string, error) {
	list, ok := value.([]any)
	if !ok {
		list = []any{value}
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		text, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%s must be a string or a list of strings", field)
		}
		out = append(out, text)
	}
	return out, nil
}

// protectedPorts extracts and validates the optional protected_ports list
// (default: empty), returning it sorted ascending with duplicates removed.
// The result is never nil, matching this codebase's convention for port
// collections (see model.VLANInfo's doc comment) and Python's
// frozenset(ports) default of an empty-but-present frozenset. A non-list
// value, or any element that isn't a TOML integer (including bools -- TOML
// 1.0 allows mixed-type arrays, and a bool never satisfies the int64 type
// assertion below), is rejected.
func protectedPorts(table map[string]any) ([]int, error) {
	raw, present := table["protected_ports"]
	if !present {
		return []int{}, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("protected_ports must be a list of ints")
	}

	seen := make(map[int]struct{}, len(list))
	ports := make([]int, 0, len(list))
	for _, elem := range list {
		iv, ok := elem.(int64)
		if !ok {
			return nil, fmt.Errorf("protected_ports must be a list of ints")
		}
		p := int(iv)
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

// LoadInventory reads a TOML inventory file and returns its switches by name.
// See the package documentation for the format. It resolves no secrets.
//
// A missing or mistyped field, or a file that holds a literal secret and is
// readable by others (not checked on Windows), returns an error wrapping
// [ErrConfig]. An unknown model returns one wrapping [ErrUnknownModel]. Unknown keys
// are ignored, except in the tables ssh and https and where one looks like a pinned
// key or certificate in the wrong place. An error opening or parsing the file is
// returned as it is.
func LoadInventory(path string) (map[string]SwitchConfig, error) {
	return LoadInventoryEnv(path, os.LookupEnv)
}

// LoadInventoryEnv is [LoadInventory]; env is not used, because loading
// resolves no secrets. Pass an environment to [SwitchConfig.HTTPPassword] and
// [SwitchConfig.SNMPWriteCommunity] instead.
func LoadInventoryEnv(path string, env func(string) (string, bool)) (map[string]SwitchConfig, error) {
	_ = env

	var data map[string]any
	if _, err := toml.DecodeFile(path, &data); err != nil {
		return nil, err
	}
	if err := checkPinPlaces(nil, data); err != nil {
		return nil, err
	}

	switchesTable := map[string]any{}
	if raw, present := data["switches"]; present {
		table, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("top-level [switches] must be a table: %w", model.ErrConfig)
		}
		switchesTable = table
	}

	result := make(map[string]SwitchConfig, len(switchesTable))
	anyLiteral := false
	for name, raw := range switchesTable {
		table, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("[switches.%s] must be a table: %w", name, model.ErrConfig)
		}
		cfg, hasLiteral, err := switchFromTable(name, table)
		if err != nil {
			return nil, err
		}
		if hasLiteral {
			anyLiteral = true
		}
		result[name] = cfg
	}

	if anyLiteral {
		if err := EnsureSecureFile(path); err != nil {
			return nil, err
		}
	}
	return result, nil
}

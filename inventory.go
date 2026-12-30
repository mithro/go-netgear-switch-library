package netgearswitch

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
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
	// Host is the address or host name.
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
	// HTTPSCertificateSHA256 are the fingerprints from https.certificate_sha256, or nil
	// when not set. See [WithHTTPSCertificate].
	HTTPSCertificateSHA256 []string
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
	if err := cfg.readPins(table); err != nil {
		if errors.Is(err, model.ErrConfig) {
			return SwitchConfig{}, false, fmt.Errorf("switch %q: %w", name, err)
		}
		return SwitchConfig{}, false, fmt.Errorf("switch %q: %w: %w", name, err, model.ErrConfig)
	}
	return cfg, hasLiteral, nil
}

const (
	hostKeyField     = "host_key_sha256"
	certificateField = "certificate_sha256"
)

// readPins reads the fingerprints of ssh.host_key_sha256 and https.certificate_sha256.
// Unlike elsewhere, an unknown key in these tables is an error, and so are these two
// anywhere else: a pin with a typing error in its name would protect nothing.
func (c *SwitchConfig) readPins(table map[string]any) error {
	for place, value := range table {
		sub, _ := value.(map[string]any)
		for key := range sub {
			if place == "ssh" && key != hostKeyField || place == "https" && key != certificateField {
				return fmt.Errorf("unknown key %q in the table %s", key, place)
			}
		}
	}
	for field, home := range map[string]string{hostKeyField: "ssh", certificateField: "https"} {
		wrong := []any{table}
		for place, value := range table {
			if place != home {
				wrong = append(wrong, value)
			}
		}
		for _, place := range wrong {
			if sub, ok := place.(map[string]any); ok && sub[field] != nil {
				return fmt.Errorf("%s belongs in the table %s", field, home)
			}
		}
	}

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
	if value := https[certificateField]; value != nil {
		if c.HTTPSCertificateSHA256, err = fingerprints("https."+certificateField, value); err != nil {
			return err
		}
		if _, err := readCertificatePins(c.Model, c.HTTPSCertificateSHA256); err != nil {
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
// readable by others, returns an error wrapping [ErrConfig]. An unknown model
// returns one wrapping [ErrUnknownModel]. Unknown keys are ignored, except in the
// tables ssh and https. An error opening or parsing the file is returned as it is.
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

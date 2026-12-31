// Package resolve turns command-line flags or MCP tool arguments into a Switch.
//
// A credential is taken from the first of these that has it: the flag, the
// environment variable, the inventory file, and, for the SNMP read community
// only, a prompt.
package resolve

import (
	"cmp"
	"fmt"
	"os"
	"strconv"
	"strings"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/internal/hidden"
	"github.com/mithro/go-netgear-switch-library/model"
)

// Params holds what the caller gave. An empty string means "not given".
type Params struct {
	// Switch names an entry of the inventory file Config. When set, Host and
	// Model are ignored.
	Switch string
	// Config is the path to an inventory TOML file (--config). Required
	// when Switch is set; unused on the Host/Model path.
	Config string

	// Host is the switch's address, used with Model when Switch is empty.
	Host string
	// Model is the registry key or alias of the model at Host.
	Model string

	// Community is the SNMP read community (--community). Wins over the
	// NGSW_COMMUNITY env var, the inventory's snmp.community, and the
	// interactive prompt.
	Community string
	// WriteCommunity is the SNMP write community (--write-community).
	// Wins over the NGSW_WRITE_COMMUNITY env var and the inventory's
	// snmp.write_community secret spec.
	WriteCommunity string
	// Backend is the default backend of the Switch: "snmp", "nsdp", "http",
	// "ssh", "telnet" or "console", in lower case. Empty means the model's own
	// default.
	Backend string
	// NeedsSNMP says that the command uses SNMP whatever Backend says, as
	// identify does, so an unknown read community is asked for.
	NeedsSNMP bool
	// NoCredentials says that the command needs no community or password, so an
	// unknown read community is not asked for.
	NoCredentials bool
	// NSDPInterface names the network interface for NSDP. It wins over the
	// inventory's nsdp.interface.
	NSDPInterface string
	// Console is the serial console, a device or "tcp://HOST:PORT", for the backend
	// "console" only. It wins over NGSW_CONSOLE and the inventory's console.device.
	Console string
	// ConsoleBaud is the speed of the console, or 0. It wins over NGSW_CONSOLE_BAUD and
	// the inventory's console.baud.
	ConsoleBaud int
	// ConsoleUseOpenSession allows the use of a session that is logged in already.
	ConsoleUseOpenSession bool
	// HTTPPassword is the admin password for the web UI, SSH, telnet and NSDP
	// writes. It wins over the inventory's http.password.
	HTTPPassword string
	// SSHPort and TelnetPort are the ports of SSH and telnet, or 0. They win over the
	// inventory's ssh.port and telnet.port.
	SSHPort, TelnetPort int
	// SSHHostKeySHA256 and HTTPSCertificateSHA256 are the fingerprints to expect of a
	// switch given with Host, nil if there are none. For one from the inventory they
	// must be in it.
	SSHHostKeySHA256, HTTPSCertificateSHA256 []string
	// HTTPS says whether the web UI is used over HTTPS, nil if that was not given. It wins
	// over the NGSW_HTTPS env var and the inventory's https.use.
	HTTPS *bool
}

// String hides the communities and the password from fmt, which does not call it for a value in an
// unexported field of another struct.
func (p Params) String() string { return fmt.Sprintf("%+v", p.shown()) }

// GoString hides the communities and the password from fmt.
func (p Params) GoString() string { return fmt.Sprintf("%#v", p.shown()) }

func (p Params) shown() any {
	type plain Params
	out := plain(p)
	out.Community, out.WriteCommunity, out.HTTPPassword = hidden.Text(out.Community), hidden.Text(out.WriteCommunity), hidden.Text(out.HTTPPassword)
	return out
}

// PromptFunc shows label and returns one line of input. Without one nothing is
// asked, which suits a caller that is not interactive.
type PromptFunc func(label string) (string, error)

// options holds Resolve's injectable dependencies (env lookup + the
// interactive prompt), configured via Option. Unexported: callers only
// ever see the With* constructors.
type options struct {
	env    func(string) (string, bool)
	prompt PromptFunc
}

// Option configures one [Resolve] call.
type Option func(*options)

// WithEnv sets the function that looks up environment variables. The default is
// os.LookupEnv.
func WithEnv(env func(string) (string, bool)) Option {
	return func(o *options) { o.env = env }
}

// WithPrompt lets [Resolve] ask for an SNMP read community that was not given.
// It asks only for models that have SNMP.
func WithPrompt(p PromptFunc) Option {
	return func(o *options) { o.prompt = p }
}

// resolveOptions applies opts, in order, over Resolve's defaults (the
// process's real environment, no interactive prompt).
func resolveOptions(opts []Option) options {
	o := options{env: os.LookupEnv}
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

// Resolve returns the Switch that p describes. It may read the inventory file
// and may prompt, but does not contact the switch and does not look up any
// other secret; that happens on first use. The caller must close the result.
func Resolve(p Params, opts ...Option) (*netgearswitch.Switch, error) {
	o := resolveOptions(opts)
	if p.NoCredentials {
		o.prompt = nil
	}

	if p.Switch != "" {
		return fromInventory(p, o)
	}
	if p.Host != "" && p.Model != "" {
		return fromHostModel(p, o)
	}
	if p.Model != "" && p.Backend == string(model.BackendConsole) && !p.NeedsSNMP {
		// A new switch has no address yet.
		device, _, err := console(p, o.env, "", 0)
		if err != nil {
			return nil, err
		}
		if p.Host = device; device != "" {
			return fromHostModel(p, o)
		}
		return nil, errNoConsole
	}
	return nil, fmt.Errorf("specify --switch <name> (with --config) or both --host and --model: %w", model.ErrConfig)
}

// fromInventory resolves p via an inventory lookup, mirroring resolve.py's
// _from_inventory exactly (see its module-level doc comment for the
// shared-HTTP-password-spec rationale repeated on Params.HTTPPassword).
func fromInventory(p Params, o options) (*netgearswitch.Switch, error) {
	if p.SSHHostKeySHA256 != nil || p.HTTPSCertificateSHA256 != nil {
		return nil, fmt.Errorf("--ssh-host-key-sha256 and --https-certificate-sha256 are for --host; for a switch from the inventory put them there, as ssh.host_key_sha256 and https.certificate_sha256: %w", model.ErrConfig)
	}
	if p.Config == "" {
		return nil, fmt.Errorf("--switch requires --config <inventory.toml>: %w", model.ErrConfig)
	}
	inventory, err := netgearswitch.LoadInventory(p.Config)
	if err != nil {
		return nil, err
	}
	cfg, ok := inventory[p.Switch]
	if !ok {
		return nil, fmt.Errorf("switch %q not found in %s: %w", p.Switch, p.Config, model.ErrConfig)
	}

	https, err := httpsOverride(p.HTTPS, o.env)
	if err != nil {
		return nil, err
	}
	var refused error // instead of the web password
	if p.HTTPS == nil && https != nil {
		refused = variableRefused(cfg.Model, *https, cfg.HTTPSCertificateSHA256)
	}
	if https != nil && refused == nil {
		cfg.HTTPS = https
	}

	cfg.SSHPort, cfg.TelnetPort = cmp.Or(p.SSHPort, cfg.SSHPort), cmp.Or(p.TelnetPort, cfg.TelnetPort)

	// --nsdp-interface wins over the inventory's nsdp.interface; feed the
	// (possibly overridden) value through FromConfig's own mapping rather
	// than re-deriving it, mirroring _nsdp_interface.
	cfg.NSDPInterface = nsdpInterfaceOverride(p.NSDPInterface, cfg.NSDPInterface)

	backend, err := parseBackend(p.Backend)
	if err != nil {
		return nil, err
	}
	community, err := readCommunity(p.Community, o.env, cfg.SNMPCommunity, o.prompt, usesSNMP(cfg.Model, backend, p.NeedsSNMP))
	if err != nil {
		return nil, err
	}

	var fcOpts []netgearswitch.SwitchOption
	if community != nil {
		fcOpts = append(fcOpts, netgearswitch.WithSNMPCommunity(*community))
	}

	// The write community ALWAYS gets its own resolver here (mirroring
	// _from_inventory always passing both snmp_write_community and
	// snmp_write_community_resolver to SyncSwitch): a literal --write-
	// community/NGSW_WRITE_COMMUNITY override wins immediately, else the
	// inventory's own snmp.write_community secret spec is resolved lazily
	// -- using o.env (the INJECTED environment), not FromConfig's own
	// hardcoded os.LookupEnv, so this whole path stays testable without
	// touching the process's real environment.
	writeOverride := writeCommunityOverride(p.WriteCommunity, o.env)
	fcOpts = append(fcOpts, netgearswitch.WithSNMPWriteCommunityResolver(
		writeCommunityResolver(writeOverride, func() (*string, error) { return cfg.SNMPWriteCommunity(o.env, nil) }),
	))

	// The ONE HTTPPassword resolver feeds BOTH the NSDP and HTTP password
	// cells (mirroring _from_inventory's single `password_resolver`
	// passed to both nsdp_password_resolver and http_password_resolver):
	// Plus-class models share one web-admin secret across both protocols.
	// --http-password wins immediately (config_resolver is never even
	// invoked -- a read-only op on an SNMP switch must never force
	// resolution of an absent web password); else the inventory's
	// http.password secret spec is resolved lazily via o.env.
	pwResolver := httpPasswordResolver(p.HTTPPassword, func() (*string, error) { return cfg.HTTPPassword(o.env, nil) })
	fcOpts = append(fcOpts, netgearswitch.WithNSDPPasswordResolver(pwResolver), netgearswitch.WithHTTPPasswordResolver(pwResolver))
	if refused != nil {
		fcOpts = append(fcOpts, refuseWeb(refused, pwResolver)...)
	}

	if backend != nil {
		fcOpts = append(fcOpts, netgearswitch.WithBackend(*backend))
	}
	consoleOpts, err := consoleOptions(p, o.env, cfg.ConsoleDevice, cfg.ConsoleBaud)
	if err != nil {
		return nil, err
	}
	fcOpts = append(fcOpts, consoleOpts...)

	return netgearswitch.FromConfig(cfg, fcOpts...)
}

// fromHostModel resolves p via --host/--model directly, with no inventory,
// mirroring resolve.py's resolve_switch host/model branch exactly: a Plus
// switch (NSDP/HTTP) reached this way still needs --nsdp-interface/
// --http-password to be usable -- there is no config value to fall back
// to on this path, only the CLI flags themselves.
func fromHostModel(p Params, o options) (*netgearswitch.Switch, error) {
	m, err := netgearswitch.GetModel(p.Model)
	if err != nil {
		return nil, err
	}

	backend, err := parseBackend(p.Backend)
	if err != nil {
		return nil, err
	}
	community, err := readCommunity(p.Community, o.env, nil, o.prompt, usesSNMP(m, backend, p.NeedsSNMP))
	if err != nil {
		return nil, err
	}

	swOpts := []netgearswitch.SwitchOption{netgearswitch.WithSSHPort(p.SSHPort), netgearswitch.WithTelnetPort(p.TelnetPort)}
	if community != nil {
		swOpts = append(swOpts, netgearswitch.WithSNMPCommunity(*community))
	}
	if writeOverride := writeCommunityOverride(p.WriteCommunity, o.env); writeOverride != nil {
		swOpts = append(swOpts, netgearswitch.WithSNMPWriteCommunityResolver(writeCommunityResolver(writeOverride, nil)))
	}
	if iface := nsdpInterfaceOverride(p.NSDPInterface, nil); iface != nil {
		swOpts = append(swOpts, netgearswitch.WithNSDPInterface(*iface))
	}
	pwResolver := httpPasswordResolver(p.HTTPPassword, nil)
	if p.HTTPPassword != "" {
		swOpts = append(swOpts, netgearswitch.WithNSDPPasswordResolver(pwResolver), netgearswitch.WithHTTPPasswordResolver(pwResolver))
	}

	https, err := httpsOverride(p.HTTPS, o.env)
	if err != nil {
		return nil, err
	}
	fromVariable := p.HTTPS == nil && https != nil
	var refused error
	if fromVariable && p.HTTPSCertificateSHA256 == nil {
		refused = variableRefused(m, *https, nil)
	}
	switch {
	case refused != nil:
		swOpts = append(swOpts, refuseWeb(refused, pwResolver)...)
	case https != nil:
		swOpts = append(swOpts, netgearswitch.WithHTTPS(*https))
	}
	if p.SSHHostKeySHA256 != nil {
		swOpts = append(swOpts, netgearswitch.WithSSHHostKey(p.SSHHostKeySHA256...))
	}
	if p.HTTPSCertificateSHA256 != nil {
		swOpts = append(swOpts, netgearswitch.WithHTTPSCertificate(p.HTTPSCertificateSHA256...))
	}

	if backend != nil {
		swOpts = append(swOpts, netgearswitch.WithBackend(*backend))
	}
	consoleOpts, err := consoleOptions(p, o.env, "", 0)
	if err != nil {
		return nil, err
	}
	swOpts = append(swOpts, consoleOpts...)

	sw, err := netgearswitch.New(m, p.Host, swOpts...)
	if err != nil && fromVariable {
		err = fmt.Errorf("%w (NGSW_HTTPS is %t)", err, *https)
	}
	return sw, err
}

// variableRefused is why NGSW_HTTPS cannot be followed for m, with these pins, or nil. The
// variable is for all switches, so it must not stop what does not use the web UI.
func variableRefused(m *model.SwitchModel, on bool, pins []string) error {
	opts := []netgearswitch.SwitchOption{netgearswitch.WithHTTPS(on)}
	if pins != nil {
		opts = append(opts, netgearswitch.WithHTTPSCertificate(pins...))
	}
	if _, err := netgearswitch.New(m, "192.0.2.1", opts...); err != nil {
		return fmt.Errorf("the web UI is not used, because NGSW_HTTPS is %t: %w", on, err)
	}
	return nil
}

// refuseWeb makes every login to the web UI fail with why. The command line otherwise takes
// its password from there, so that is set apart.
func refuseWeb(why error, password func() (*string, error)) []netgearswitch.SwitchOption {
	return []netgearswitch.SwitchOption{
		netgearswitch.WithHTTPPasswordResolver(func() (*string, error) { return nil, why }),
		netgearswitch.WithCLIPasswordResolver(password),
	}
}

// httpsOverride is the flag, or else the environment variable NGSW_HTTPS, or nil. A value
// that cannot be read is an error, as it may have been meant to protect the password.
func httpsOverride(flag *bool, env func(string) (string, bool)) (*bool, error) {
	if flag != nil {
		return flag, nil
	}
	value, _ := env("NGSW_HTTPS")
	on := false
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "":
		return nil, nil
	case "1", "true", "yes", "on":
		on = true
	case "0", "false", "no", "off":
	default:
		return nil, fmt.Errorf("NGSW_HTTPS is %q; it must be true or false: %w", value, model.ErrConfig)
	}
	return &on, nil
}

var errNoConsole = fmt.Errorf("the console backend needs --console DEVICE, NGSW_CONSOLE or console.device in the inventory: %w", model.ErrConfig)

// consoleOptions are those for the backend "console". Any other one leaves what the
// inventory says to FromConfig, and does not look at the environment.
func consoleOptions(p Params, env func(string) (string, bool), device string, baud int) ([]netgearswitch.SwitchOption, error) {
	if p.Backend != string(model.BackendConsole) {
		if p.Console != "" || p.ConsoleBaud != 0 || p.ConsoleUseOpenSession {
			return nil, fmt.Errorf("--console, --console-baud and --console-use-open-session are for --backend console: %w", model.ErrConfig)
		}
		return nil, nil
	}
	device, baud, err := console(p, env, device, baud)
	if err != nil {
		return nil, err
	}
	if device == "" {
		return nil, errNoConsole
	}
	options := []netgearswitch.SwitchOption{netgearswitch.WithConsole(device, baud)}
	if p.ConsoleUseOpenSession {
		options = append(options, netgearswitch.WithOpenConsoleSession())
	}
	return options, nil
}

// console finds the console: the flag, NGSW_CONSOLE, or that of the inventory. The speed
// comes from its flag, or from the same place as the console; the environment's also goes
// with the flag for the console.
//
// The environment holds for every switch. If the inventory names another console for this
// one, that is an error: the wrong one is another switch.
func console(p Params, env func(string) (string, bool), device string, baud int) (string, int, error) {
	fromEnv, _ := env("NGSW_CONSOLE")
	envBaud := 0
	if text, _ := env("NGSW_CONSOLE_BAUD"); text != "" {
		var err error
		if envBaud, err = strconv.Atoi(text); err != nil || envBaud <= 0 {
			return "", 0, fmt.Errorf("NGSW_CONSOLE_BAUD is %q, not a speed: %w", text, model.ErrConfig)
		}
	}
	switch {
	case p.Console != "":
		device, baud = p.Console, envBaud
	case fromEnv != "" && device != "" && fromEnv != device:
		return "", 0, fmt.Errorf("NGSW_CONSOLE is %q, but the inventory has the console %q for this switch; say which with --console: %w", fromEnv, device, model.ErrConfig)
	case fromEnv != "":
		if device = fromEnv; envBaud != 0 {
			baud = envBaud
		}
	}
	if p.ConsoleBaud != 0 {
		baud = p.ConsoleBaud
	}
	return device, baud, nil
}

// usesSNMP reports whether operations on m will go over SNMP: it has SNMP, and
// --backend does not name another protocol or the command ignores it (always).
func usesSNMP(m *model.SwitchModel, backend *model.Backend, always bool) bool {
	return m.HasBackend(model.BackendSNMP) && (always || backend == nil || *backend == model.BackendSNMP)
}

// readCommunity resolves the SNMP read community by precedence CLI flag ->
// NGSW_COMMUNITY env var -> config value -> interactive prompt, mirroring
// resolve.py's _read_community exactly (including its doc comment below).
//
// Only a switch that will be reached over SNMP (see usesSNMP) needs a read
// community. On a Plus (NSDP/HTTP-only) switch, or with --backend http, prompting for one is both
// pointless and, in a non-interactive context (piped stdin), a hard block
// on the NSDP/HTTP reads entirely -- snmpBackend=false (or prompt==nil)
// skips the prompt tier and returns (nil, nil) instead.
//
// A bare Enter at the prompt (or any all-whitespace reply) must NOT become
// a literal empty-string SNMP community; it is treated as unresolved so
// the library's existing lazy CredentialError fires at SNMP-build time
// instead (CLI/env/config tiers are out of scope here, same as Python).
func readCommunity(flag string, env func(string) (string, bool), configValue *string, prompt PromptFunc, snmpBackend bool) (*string, error) {
	if flag != "" {
		v := flag
		return &v, nil
	}
	if v, _ := env("NGSW_COMMUNITY"); v != "" {
		return &v, nil
	}
	if configValue != nil && *configValue != "" {
		return configValue, nil
	}
	if snmpBackend && prompt != nil {
		typed, err := prompt("SNMP read community: ")
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(typed) == "" {
			return nil, nil
		}
		return &typed, nil
	}
	return nil, nil
}

// writeCommunityOverride resolves a LITERAL write-community override by
// precedence CLI flag -> NGSW_WRITE_COMMUNITY env var, mirroring
// resolve.py's _write_community_override exactly -- including its
// deliberate ASYMMETRY with readCommunity's NGSW_COMMUNITY tier: the flag
// check here IS a truthy/"not given" check (an empty --write-community is
// indistinguishable from an absent one, matching Python's `if
// args.write_community:`), but the ENV check is NOT -- Python's
// `env.get("NGSW_WRITE_COMMUNITY")` is returned AS-IS, with no truthy
// guard, so a PRESENT-BUT-BLANK NGSW_WRITE_COMMUNITY="" is a real
// (blank-string) override that LOCKS IN "" over the inventory's own
// snmp.write_community spec, rather than falling through to it. Only an
// ABSENT env var (env's second return value false) falls through. Get
// this wrong (e.g. treating "" the same as absent) and a blank env var
// meant to explicitly clear the write community instead silently
// resurrects the inventory's spec -- fail-open where Python fails-closed.
func writeCommunityOverride(flag string, env func(string) (string, bool)) *string {
	if flag != "" {
		v := flag
		return &v
	}
	if v, ok := env("NGSW_WRITE_COMMUNITY"); ok {
		return &v
	}
	return nil
}

// writeCommunityResolver combines a literal override (from
// writeCommunityOverride, possibly nil) with a lazy config resolver
// (possibly nil, e.g. on the --host/--model path) into the single
// resolver function netgearswitch.WithSNMPWriteCommunityResolver accepts:
// the literal wins immediately, WITHOUT ever invoking configResolver (a
// read-only op must never force resolution of an absent inventory
// secret); otherwise configResolver is called, or (nil, nil) if there is
// none. Mirrors the precedence SyncSwitch's own snmp_write_community
// (literal) vs snmp_write_community_resolver (lazy) constructor
// parameters apply.
func writeCommunityResolver(literal *string, configResolver func() (*string, error)) func() (*string, error) {
	return func() (*string, error) {
		if literal != nil {
			return literal, nil
		}
		if configResolver != nil {
			return configResolver()
		}
		return nil, nil
	}
}

// nsdpInterfaceOverride returns flag (wrapped) when given, else
// configValue unchanged -- mirroring resolve.py's _nsdp_interface exactly.
// configValue is nil on the --host/--model path (no inventory).
func nsdpInterfaceOverride(flag string, configValue *string) *string {
	if flag != "" {
		v := flag
		return &v
	}
	return configValue
}

// httpPasswordResolver returns the single resolver fed to BOTH the NSDP
// and HTTP password cells (see Params.HTTPPassword's doc comment),
// mirroring resolve.py's _http_password_resolver exactly: the CLI flag
// wins when given, returned directly WITHOUT ever invoking configResolver
// (lazy, like the inventory resolver it wraps -- a read-only op on an
// SNMP switch must never force resolution of an absent web password);
// otherwise falls back to configResolver (nil on the --host/--model path).
func httpPasswordResolver(flag string, configResolver func() (*string, error)) func() (*string, error) {
	return func() (*string, error) {
		if flag != "" {
			v := flag
			return &v, nil
		}
		if configResolver != nil {
			return configResolver()
		}
		return nil, nil
	}
}

// backendNames maps every --backend flag value this library accepts to
// its model.Backend, mirroring resolve.py's `Backend[name.upper()]` enum
// lookup -- except keyed directly by the lowercase wire value (this
// codebase's model.Backend constants ARE their lowercase string value, see
// model/registry.go), so no case-folding happens here: an upper-case or
// mixed-case flag value is rejected, not normalised.
var backendNames = map[string]model.Backend{
	string(model.BackendSNMP):    model.BackendSNMP,
	string(model.BackendNSDP):    model.BackendNSDP,
	string(model.BackendHTTP):    model.BackendHTTP,
	string(model.BackendSSH):     model.BackendSSH,
	string(model.BackendTelnet):  model.BackendTelnet,
	string(model.BackendConsole): model.BackendConsole,
}

// parseBackend validates name against the 6 lowercase backend names
// (--backend snmp|nsdp|http|ssh|telnet|console), mirroring resolve.py's
// _backend: an empty name (flag not given) returns (nil, nil), leaving
// the model's own default resolution in place; any other unrecognised
// name is an error wrapping model.ErrConfig.
func parseBackend(name string) (*model.Backend, error) {
	if name == "" {
		return nil, nil
	}
	b, ok := backendNames[name]
	if !ok {
		return nil, fmt.Errorf("unknown backend %q; must be one of snmp, nsdp, http, ssh, telnet, console: %w", name, model.ErrConfig)
	}
	return &b, nil
}

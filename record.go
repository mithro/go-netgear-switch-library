package netgearswitch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/internal/recording"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

const (
	recordPause = time.Second
	recordRow   = 20 * time.Millisecond
	recordLimit = 30 * time.Minute
)

// recordQuiet is how long the dialogue waits after each prompt. A variable for the tests.
var recordQuiet = 500 * time.Millisecond

// RecordOptions are the choices for [Switch.Record].
type RecordOptions struct {
	// Ports are the ports for the commands that show one port. Empty means port 1.
	Ports []int
	// HideNames replaces host names, descriptions and other names that people or
	// neighbours chose by texts of the same length.
	HideNames bool
	// Pause is the time between two requests. Zero means one second.
	Pause time.Duration
	// Progress, if not nil, is called with a line about each step.
	Progress func(string)
}

func (o RecordOptions) timing() recording.Timing {
	timing := recording.Timing{Pause: recordPause, Row: recordRow, Quiet: recordQuiet}
	if o.Pause > 0 {
		timing.Pause, timing.Row = o.Pause, min(o.Pause, recordRow)
	}
	return timing
}

// RecordingInterface is what [Switch.Record] sends over one interface.
type RecordingInterface struct {
	// Backend is the interface.
	Backend model.Backend
	// Lines has everything that is sent, in order.
	Lines []string

	plan recording.Plan
}

// RecordingPlan is what [Switch.Record] would do.
type RecordingPlan struct {
	// Host and Model are those of the switch.
	Host, Model string
	// Interfaces are the ones used, one after the other.
	Interfaces []RecordingInterface
	// Identities is what is read first, without a login: the HTTPS certificate and the
	// SSH host key, and which of them are compared with a pinned one.
	Identities []string
	// Warnings are sentences about what is not protected, what stays behind on the
	// switch, and what a web login may do to its saved configuration.
	Warnings []string
	// Effect says in a few words what the requests do to the switch.
	Effect string
	// LeftOut has a line for each interface that is not used, with the reason.
	LeftOut []string
	// Requests is the number of requests, where each SNMP table counts as one. It
	// takes one for each row, and nobody knows how many a switch has.
	Requests int
	// Pauses is how long the pauses between the requests are together, without those
	// between SNMP rows.
	Pauses time.Duration
}

// PlanRecording returns what [Switch.Record] would do. It contacts nothing and needs no
// password.
func (s *Switch) PlanRecording(options RecordOptions) (RecordingPlan, error) {
	plan := RecordingPlan{Host: s.host, Model: s.model.Key, Effect: "none of them sets anything"}
	for _, backend := range []model.Backend{model.BackendNSDP, model.BackendSNMP, model.BackendHTTP, model.BackendSSH, model.BackendTelnet, model.BackendConsole} {
		switch {
		case s.backend != nil && *s.backend != backend:
			if s.model.HasBackend(backend) || backend == model.BackendConsole && s.console != nil {
				plan.LeftOut = append(plan.LeftOut, fmt.Sprintf("%s: only %s was asked for", backend, *s.backend))
			}
			continue
		case s.backend == nil && backend == model.BackendConsole && s.console != nil:
			plan.LeftOut = append(plan.LeftOut, "console: somebody may be using it, so it has to be asked for by name")
			continue
		case s.backend == nil && !s.model.HasBackend(backend):
			continue
		case s.backend == nil && backend == model.BackendTelnet:
			plan.LeftOut = append(plan.LeftOut, "telnet: it sends the password unencrypted, so it has to be asked for by name")
			continue
		case s.backend == nil && backend == model.BackendHTTP:
			why := "a web login " + s.webLoginMay() + " save its running configuration"
			if !s.webIsEncrypted() {
				why += ", and " + webUnencrypted[s.model.HasBackend(model.BackendNSDP)]
			}
			plan.LeftOut = append(plan.LeftOut, "http: "+why+", so it has to be asked for by name")
			continue
		}
		if backend == model.BackendConsole && s.console == nil {
			return RecordingPlan{}, fmt.Errorf("no serial console is given for %q: %w", s.host, model.ErrConfig)
		}
		list, err := recording.For(s.model, backend, options.Ports)
		if err != nil {
			return RecordingPlan{}, err
		}
		lines, err := s.recordingLines(backend, list)
		if err != nil {
			return RecordingPlan{}, err
		}
		plan.Interfaces = append(plan.Interfaces, RecordingInterface{backend, lines, list})
		if backend == model.BackendHTTP {
			plan.Effect = "the web login " + s.webLoginMay() + " SAVE its running configuration"
		}
		plan.Warnings = append(plan.Warnings, s.recordingWarnings(backend)...)
		plan.Requests += list.Requests()
		pause := options.timing().Pause
		if _, ok := cliTransports[backend]; ok {
			pause += recordQuiet
		}
		plan.Pauses += time.Duration(list.Requests()) * pause
	}
	for _, identity := range s.identities(plan) {
		plan.Identities = append(plan.Identities, identity.line())
		plan.Requests++
		plan.Pauses += options.timing().Pause
	}
	return plan, nil
}

// webUnencrypted says what goes over a web UI without HTTPS, on a Plus model or another.
var webUnencrypted = map[bool]string{
	false: "it sends the password unencrypted",
	true:  "it sends a hash of the password unencrypted, from which a weak one can be guessed",
}

// webLoginSaves says what a web login does to the saved configuration, or that nobody knows.
func (s *Switch) webLoginSaves() string {
	if warning := s.LoginWarning(model.BackendHTTP); warning != "" {
		return warning
	}
	return "it is not known whether a web login makes this switch save its running configuration, as the S3300 does; then changes that nobody has saved would become permanent"
}

func (s *Switch) webLoginMay() string {
	if s.LoginWarning(model.BackendHTTP) != "" {
		return "makes the switch"
	}
	return "may make the switch"
}

func (s *Switch) webIsEncrypted() bool {
	spec, err := webui.HTTPSpec(s.model)
	return err == nil && spec.Secure
}

func (s *Switch) recordingWarnings(backend model.Backend) []string {
	var warnings []string
	if warning := s.PinWarning(backend); warning != "" {
		warnings = append(warnings, warning)
	}
	switch backend {
	case model.BackendSNMP:
		warnings = append(warnings, "SNMP v2c sends the community unencrypted, as with every other command")
	case model.BackendTelnet:
		warnings = append(warnings, "telnet sends the password unencrypted")
	case model.BackendConsole:
		warnings = append(warnings, "nothing checks that this console is that of the switch at "+s.host)
		if s.remoteConsole() {
			warnings = append(warnings, "the password goes to the console server unencrypted")
		}
	case model.BackendHTTP:
		warnings = append(warnings, s.webLoginSaves())
		if !s.webIsEncrypted() {
			warnings = append(warnings, "the web UI is used without HTTPS: "+webUnencrypted[s.model.HasBackend(model.BackendNSDP)])
		}
		if spec, err := webui.HTTPSpec(s.model); err == nil && spec.LogoutPath == "" {
			warnings = append(warnings, "no logout page is known for this model, so the web login stays open until the switch ends it. A switch takes only a few at a time: do not repeat this often")
		}
	}
	return warnings
}

// identity is something that a switch presents without a login.
type identity struct {
	name, what string
	pinned     []string
	used       bool // the interface it belongs to is in the plan
	get        func(context.Context) (value any, sha256 string, err error)
}

func (i identity) line() string {
	line := "read the " + i.what + ", without a login"
	if i.pinned != nil {
		line += ", and send nothing else if it is not a pinned one"
	}
	return line
}

// identities are those to read: on every interface that could be used, or only on the one
// asked for, and wherever one is pinned.
func (s *Switch) identities(plan RecordingPlan) []identity {
	if s.backend != nil && *s.backend == model.BackendConsole {
		return nil // nothing goes over the network, and what is there says nothing about the console
	}
	used := func(backend model.Backend) bool {
		return slices.ContainsFunc(plan.Interfaces, func(use RecordingInterface) bool { return use.Backend == backend })
	}
	wanted := func(backend model.Backend) bool { return s.backend == nil || *s.backend == backend }
	var list []identity
	pinned := s.PinnedIdentities(model.BackendHTTP)
	if _, err := s.httpsAddress(); err == nil && (wanted(model.BackendHTTP) || pinned != nil) {
		list = append(list, identity{"https_certificate", "HTTPS certificate", pinned, used(model.BackendHTTP), func(ctx context.Context) (any, string, error) {
			value, err := s.GetHTTPSCertificate(ctx)
			if err == nil && pinned != nil && !value.KeyProven { // anybody can send a copy
				err = fmt.Errorf("nothing shows that its sender has the key: %s", strings.Join(value.Warnings, "; "))
			}
			return value, value.SHA256, err
		}})
	}
	keys := s.PinnedIdentities(model.BackendSSH)
	if s.model.HasBackend(model.BackendSSH) && (wanted(model.BackendSSH) || keys != nil) {
		list = append(list, identity{"ssh_host_key", "SSH host key", keys, used(model.BackendSSH), func(ctx context.Context) (any, string, error) {
			value, err := s.GetSSHHostKey(ctx)
			return value, value.SHA256, err
		}})
	}
	return list
}

const hangUp = "hang up, without an answer if the switch asks about unsaved changes"

// recordingLines adds to the plan what comes before and after it.
func (s *Switch) recordingLines(backend model.Backend, plan recording.Plan) ([]string, error) {
	lines := plan.Lines()
	switch backend {
	case model.BackendHTTP:
		spec, err := webui.HTTPSpec(s.model)
		if err != nil {
			return nil, err
		}
		before := []string{"log in, once: GET " + spec.LoginPath + ", then the password"}
		after := "no logout page is known: the login stays open until the switch ends it"
		if spec.LogoutPath != "" {
			after = "log out: GET " + spec.LogoutPath
		}
		return append(append(before, lines...), after), nil
	case model.BackendSSH:
		return append([]string{"log in, once"}, append(lines, hangUp)...), nil
	case model.BackendTelnet:
		return append([]string{"log in, once, with the password unencrypted"}, append(lines, hangUp)...), nil
	case model.BackendConsole:
		return append([]string{
			"open " + s.console.device + " for this program alone, listen for a second, and type nothing while something is printed",
			"press Ctrl-U, which deletes a line that is half typed, and Enter; log in, once",
		}, append(lines, `log out with "logout", unless that has happened already, and answer "n" if the switch asks to save`)...), nil
	default:
		return lines, nil
	}
}

// Record reads what this library does not know yet about a switch, and writes it to new
// files in directory, which it creates. It sends only what [Switch.PlanRecording]
// lists: "show" commands, GETs of web pages, SNMP GET and GETNEXT, one NSDP read. A
// guard at each connection refuses anything else.
//
// None of that sets anything, but a web login has a side effect on the S3300 (gsm7228ps):
// the switch saves its running configuration, so unsaved changes become permanent.
// Whether other models do so is not known. So the web UI is only used with [WithBackend], and
// so is telnet, which sends the password unencrypted, as a web UI without HTTPS does.
//
// It first reads the HTTPS certificate and the SSH host key. If one is pinned and another
// comes, or none can be read, nothing else is sent, so no password or community either.
//
// It uses one interface after the other, or only that of [WithBackend], and logs in at
// most once on each. If the switch refuses a connection or a login, the next interface is
// tried. Any other trouble, such as a time-out or an unexpected question, ends the
// recording. Either way what was read is written, and the error says what went wrong.
//
// Passwords, communities, sessions, keys and hashes are taken out before anything is
// written. A secret that the program does not know may stay, so a person must read the
// files before they are published. The text returned is the summary, which is also in
// the directory. Every password that is needed is looked up before anything is sent.
//
// A console is only used with [WithBackend] too, and the recording then has its login and
// logout as well.
//
// Close any other use of the switch first. Injected clients such as [WithSNMPClient]
// are refused, since nothing would guard them.
func (s *Switch) Record(ctx context.Context, directory string, options RecordOptions) (string, error) {
	if s.snmpClient != nil || s.nsdpClient != nil || s.httpClient != nil || s.cliClient != nil {
		return "", fmt.Errorf("a recording makes its own connections, so no client can be given to it: %w", model.ErrConfig)
	}
	plan, err := s.PlanRecording(options)
	if err != nil {
		return "", err
	}
	run := &recordRun{
		sw: s, options: options, secrets: &recording.Secrets{},
		out: &recording.Recording{Model: s.model, Host: s.host, Started: time.Now(), Presented: map[string]any{}},
	}
	if err := run.credentials(plan); err != nil {
		return "", err
	}
	if err := os.Mkdir(directory, 0o700); err != nil {
		return "", fmt.Errorf("the recording needs a new directory: %w: %w", err, model.ErrConfig)
	}

	ctx, cancel := context.WithTimeout(ctx, recordLimit)
	defer cancel()
	trouble := run.identities(ctx, plan)
	if trouble == nil {
		trouble = run.interfaces(ctx, plan)
	}
	if trouble != nil {
		trouble = cleanedError{trouble, run.secrets.Text(trouble.Error())}
	}
	// Not with ctx: what there is gets written even after a cancellation.
	summary, err := run.out.Write(context.WithoutCancel(ctx), directory, run.secrets, options.HideNames)
	if err != nil {
		_ = os.Remove(directory) // only if nothing is in it
		return "", errors.Join(fmt.Errorf("the recording was not written: %w", err), trouble)
	}
	return summary, trouble
}

// cleanedError has the text of another error without the secrets. It does not give out
// that error, whose text has them.
type cleanedError struct {
	err  error
	text string
}

func (e cleanedError) Error() string        { return e.text }
func (e cleanedError) Is(target error) bool { return errors.Is(e.err, target) }

type recordRun struct {
	sw        *Switch
	options   RecordOptions
	secrets   *recording.Secrets
	out       *recording.Recording
	community string
	web, cli  string // passwords
}

// credentials looks up what plan needs, and makes every secret known that the program
// was given.
func (r *recordRun) credentials(plan RecordingPlan) error {
	need := map[model.Backend]bool{}
	for _, use := range plan.Interfaces {
		need[use.Backend] = true
	}
	hint := func(err error) error {
		if err == nil || r.sw.backend != nil {
			return err
		}
		return fmt.Errorf("%w (nothing was sent; with one backend chosen, only its credential is needed)", err)
	}
	if need[model.BackendSNMP] {
		community, err := requireSNMPCommunity(r.sw.host, r.sw.snmpCommunity)
		if err != nil {
			return hint(err)
		}
		r.community = community
	}
	r.addSecret("SNMP community", r.sw.snmpCommunity)
	for _, credential := range []struct {
		label  string
		cell   *resolveOnce
		needed bool
		take   func(*string) error
	}{
		{"admin password", r.sw.httpPassword, need[model.BackendHTTP], func(value *string) (err error) {
			r.web, err = requireHTTPPassword(r.sw.host, value)
			return err
		}},
		{"admin password", r.sw.cliPassword, need[model.BackendSSH] || need[model.BackendTelnet] || need[model.BackendConsole], func(value *string) (err error) {
			r.cli, err = requireCLIPassword(r.sw.host, value)
			return err
		}},
		{"admin password", r.sw.nsdpPassword, false, nil},
		{"SNMP community", r.sw.snmpWriteCommunity, false, nil},
	} {
		if credential.cell == nil {
			if credential.needed {
				return hint(credential.take(nil))
			}
			continue
		}
		value, err := credential.cell.resolve()
		switch {
		case err != nil && credential.needed:
			return hint(err)
		case err != nil: // its text may name a command of the inventory
			r.note("An " + credential.label + " that this recording does not need could not be looked up, so the files were not searched for it.")
			continue
		}
		r.addSecret(credential.label, value)
		if credential.needed {
			if err := credential.take(value); err != nil {
				return hint(err)
			}
		}
	}
	return nil
}

func (r *recordRun) addSecret(label string, value *string) {
	if value != nil {
		r.secrets.Add(label, *value)
	}
}

func (r *recordRun) note(text string) { r.out.Notes = append(r.out.Notes, text) }

// interfaces uses one interface after the other, and stops after trouble that is not
// harmless.
func (r *recordRun) interfaces(ctx context.Context, plan RecordingPlan) error {
	var troubles []error
	stopped := false
	for _, use := range plan.Interfaces {
		if stopped {
			r.note(fmt.Sprintf("%s: not tried after the trouble", use.Backend))
			continue
		}
		if r.options.Progress != nil {
			r.options.Progress(fmt.Sprintf("%s: %d requests", use.Backend, use.plan.Requests()))
		}
		err := r.use(ctx, use)
		if err == nil {
			r.note(fmt.Sprintf("%s: complete", use.Backend))
			continue
		}
		troubles = append(troubles, fmt.Errorf("%s: %w", use.Backend, err))
		r.note(fmt.Sprintf("%s: NOT COMPLETE: %s", use.Backend, err)) // Write takes the secrets out
		stopped = !recording.Harmless(err)
	}
	r.out.Notes = append(r.out.Notes, plan.LeftOut...)
	return errors.Join(troubles...)
}

func (r *recordRun) use(ctx context.Context, use RecordingInterface) (err error) {
	timing := r.options.timing()
	switch use.Backend {
	case model.BackendSNMP:
		r.out.Tables, err = recording.SNMP(ctx, snmp.NewGoSNMPClient(r.sw.host, r.community), use.plan, timing)
		return err
	case model.BackendNSDP:
		client, err := buildNSDPClient(r.sw)
		if err != nil {
			return err
		}
		r.out.NSDP, err = recording.NSDP(ctx, client, use.plan)
		return err
	case model.BackendHTTP:
		return r.pages(ctx, use.plan)
	default:
		return r.shell(ctx, use)
	}
}

// identities records what the switch presents, and compares it with the pinned ones, before
// anything secret is sent.
func (r *recordRun) identities(ctx context.Context, plan RecordingPlan) error {
	for _, id := range r.sw.identities(plan) {
		value, sha256, err := id.get(ctx)
		switch {
		case err != nil && id.pinned != nil:
			err = fmt.Errorf("%w: the %s could not be compared with the pinned one, so nothing shows that this is the switch: %w; to record all the same, take that pin out for this run", recording.ErrTrouble, id.what, err)
		case ctx.Err() != nil:
			err = fmt.Errorf("%w: %w", recording.ErrTrouble, context.Cause(ctx))
		case err != nil && id.used && timedOut(err):
			err = fmt.Errorf("%w: %w", recording.ErrTrouble, err)
		case err != nil:
			r.out.Presented[id.name] = "could not be read: " + err.Error()
			err = nil
		default:
			r.out.Presented[id.name] = value
			if id.pinned != nil && !slices.Contains(id.pinned, sha256) {
				err = fmt.Errorf("%w: the %s is %s, which is not pinned: either the switch has a new one or this is not the switch: %w", recording.ErrTrouble, id.what, sha256, model.ErrIdentityMismatch)
			}
		}
		if err != nil {
			r.note("NOT COMPLETE, stopped before any password or community was sent: " + err.Error())
			return err
		}
		if err := recording.Wait(ctx, r.options.timing().Pause); err != nil {
			return err
		}
	}
	return nil
}

func timedOut(err error) bool {
	var network net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.As(err, &network) && network.Timeout() || strings.Contains(err.Error(), "time ran out")
}

func (r *recordRun) pages(ctx context.Context, plan recording.Plan) error {
	spec, err := webui.HTTPSpec(r.sw.model)
	if err != nil {
		return err
	}
	r.note("http: " + r.sw.webLoginSaves())
	guard := recording.NewWeb(spec, plan.Pages, r.secrets)
	options := []webui.ClientOption{webui.WithTransportAround(guard.Around)}
	if r.sw.httpsCertificateList != nil {
		options = append(options, webui.WithCertificateSHA256(r.sw.httpsCertificateList.Fingerprints()...))
	}
	err = guard.Run(ctx, webui.NewHTTPClient(httpHost(r.sw.host, spec), r.web, spec, options...), r.options.timing())
	r.out.Web = guard.Exchanges()
	return err
}

func (r *recordRun) shell(ctx context.Context, use RecordingInterface) error {
	stream := &recording.Stream{}
	r.out.Sessions = append(r.out.Sessions, recording.Session{Over: use.Backend, Stream: stream})
	var trace func(bool, []byte)
	if use.Backend != model.BackendSSH {
		trace = stream.Add // with the login
	}
	transport, err := r.sw.dialCLI(ctx, use.Backend, r.cli, trace)
	if err != nil {
		return fmt.Errorf("%w: %w", recording.ErrTrouble, err)
	}
	if trace != nil {
		stream = nil
	}
	return recording.Shell(ctx, transport, use.plan.Commands, r.cli, stream, r.options.timing(), r.secrets)
}

// dialCLI connects and logs in over backend, unless ctx ends first. trace is not for SSH.
func (s *Switch) dialCLI(ctx context.Context, backend model.Backend, password string, trace func(sent bool, data []byte)) (fastpath.Transport, error) {
	host, _ := splitHost(s.host) // a port there is for SNMP and the web UI
	if backend == model.BackendConsole {
		config := s.consoleConfig(password)
		config.Trace = trace
		return dialTransport(ctx, config)
	}
	if backend == model.BackendTelnet {
		spec, err := fastpath.CLISpec(s.model)
		if err != nil {
			return nil, err
		}
		port := spec.TelnetPort
		if s.telnetPort != nil {
			port = *s.telnetPort
		}
		return dialTransport(ctx, fastpath.TelnetConfig{
			Host: host, Port: port, Username: s.cliUsername, Password: password, Trace: trace,
		})
	}
	config := fastpath.SSHConfig{Host: host, Port: 22, Username: s.cliUsername, Password: password}
	if s.sshPort != nil {
		config.Port = *s.sshPort
	}
	if s.sshHostKeyList != nil {
		config.HostKeySHA256 = s.sshHostKeyList.Fingerprints()
	}
	return dialTransport(ctx, config)
}

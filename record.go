package netgearswitch

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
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
	// recordQuiet is about how long the dialogue waits after each prompt.
	recordQuiet = 500 * time.Millisecond
)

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
	timing := recording.Timing{Pause: recordPause, Row: recordRow}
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
	plan := RecordingPlan{Host: s.host, Model: s.model.Key}
	for _, backend := range []model.Backend{model.BackendNSDP, model.BackendSNMP, model.BackendHTTP, model.BackendSSH, model.BackendTelnet, model.BackendConsole} {
		switch {
		case s.backend != nil && *s.backend != backend:
			if s.model.HasBackend(backend) {
				plan.LeftOut = append(plan.LeftOut, fmt.Sprintf("%s: only %s was asked for", backend, *s.backend))
			}
			continue
		case s.backend == nil && !s.model.HasBackend(backend):
			continue
		case s.backend == nil && backend == model.BackendTelnet:
			plan.LeftOut = append(plan.LeftOut, "telnet: it sends the password unencrypted, so it has to be asked for by name")
			continue
		case s.backend == nil && backend == model.BackendConsole:
			plan.LeftOut = append(plan.LeftOut, "console: not recorded")
			continue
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
		plan.Requests += list.Requests()
		pause := options.timing().Pause
		if backend == model.BackendSSH || backend == model.BackendTelnet {
			pause += recordQuiet
		}
		plan.Pauses += time.Duration(list.Requests()) * pause
	}
	return plan, nil
}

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
		if _, err := s.httpsAddress(); err == nil {
			before = append([]string{"read the HTTPS certificate, without a login"}, before...)
		}
		after := "no logout page is known: the login stays open until the switch ends it"
		if spec.LogoutPath != "" {
			after = "log out: GET " + spec.LogoutPath
		}
		return append(append(before, lines...), after), nil
	case model.BackendSSH:
		return append([]string{"read the SSH host key, without a login", "log in, once"}, append(lines, "hang up")...), nil
	case model.BackendTelnet:
		return append([]string{"log in, once, with the password unencrypted"}, append(lines, "hang up")...), nil
	default:
		return lines, nil
	}
}

// Record reads what this library does not know yet about a switch, and writes it to new
// files in directory, which it creates. It sends only what [Switch.PlanRecording]
// lists: "show" commands, GETs of web pages, SNMP GET and GETNEXT, one NSDP read. A
// guard at each connection refuses anything else.
//
// It uses one interface after the other, or only that of [WithBackend], and logs in at
// most once on each. If the switch refuses a connection or a login, the next interface
// is tried. Any other trouble, such as a time-out or an unexpected question, ends the
// recording. Either way what was read is written, and the error says what went wrong.
//
// Passwords, communities, sessions, keys and hashes are taken out before anything is
// written. A secret that the program does not know may stay, so a person must read the
// files before they are published. The text returned is the summary, which is also in
// the directory. Every password that is needed is looked up before anything is sent.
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
	trouble := run.interfaces(ctx, plan)
	// Not with ctx: what there is gets written even after a cancellation.
	summary, err := run.out.Write(context.WithoutCancel(ctx), directory, run.secrets, options.HideNames)
	if err != nil {
		_ = os.Remove(directory) // only if nothing is in it
		return "", errors.Join(fmt.Errorf("the recording was not written: %w", err), trouble)
	}
	return summary, trouble
}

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
		{"admin password", r.sw.cliPassword, need[model.BackendSSH] || need[model.BackendTelnet], func(value *string) (err error) {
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
		r.note(fmt.Sprintf("%s: NOT COMPLETE: %s", use.Backend, r.secrets.Text(err.Error())))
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
		if err := presentedTo(ctx, r, "https_certificate", r.sw.GetHTTPSCertificate); err != nil {
			return err
		}
		return r.pages(ctx, use.plan)
	default:
		if use.Backend == model.BackendSSH {
			if err := presentedTo(ctx, r, "ssh_host_key", r.sw.GetSSHHostKey); err != nil {
				return err
			}
		}
		return r.shell(ctx, use)
	}
}

// presentedTo records a certificate or host key, or why there is none. Only a switch
// that does not answer is trouble.
func presentedTo[T any](ctx context.Context, r *recordRun, name string, get func(context.Context) (T, error)) error {
	value, err := get(ctx)
	switch {
	case err == nil:
		r.out.Presented[name] = value
	case errors.Is(err, model.ErrUnsupportedCapability), errors.Is(err, model.ErrKnownUnimplemented):
		return nil
	case ctx.Err() != nil || timedOut(err):
		return fmt.Errorf("%w: %w", recording.ErrTrouble, err)
	default:
		r.out.Presented[name] = "could not be read: " + err.Error()
	}
	return recording.Wait(ctx, r.options.timing().Pause)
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
	if use.Backend == model.BackendTelnet {
		trace = stream.Add // with the login
	}
	transport, err := r.sw.dialCLI(use.Backend == model.BackendTelnet, r.cli, trace)
	if err != nil {
		return fmt.Errorf("%w: %w", recording.ErrTrouble, err)
	}
	if trace != nil {
		stream = nil
	}
	return recording.Shell(ctx, transport, use.plan.Commands, r.cli, stream, r.options.timing(), r.secrets)
}

// dialCLI connects and logs in over telnet or SSH. trace is for telnet only.
func (s *Switch) dialCLI(telnet bool, password string, trace func(sent bool, data []byte)) (fastpath.Transport, error) {
	host, _ := splitHost(s.host) // a port there is for SNMP and the web UI
	if telnet {
		spec, err := fastpath.CLISpec(s.model)
		if err != nil {
			return nil, err
		}
		port := spec.TelnetPort
		if s.telnetPort != nil {
			port = *s.telnetPort
		}
		return fastpath.NewTelnetTransport(fastpath.TelnetConfig{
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
	return fastpath.NewSSHTransport(config)
}

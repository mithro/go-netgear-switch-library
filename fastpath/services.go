package fastpath

// services.go turns the switch's management services on and off. Python has no
// counterpart.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/ipv6"
	"github.com/mithro/go-netgear-switch-library/model"
)

// serviceOnCmds are the commands that turn a service on; "no " before one turns it
// off. They belong in privileged mode, not in configuration mode.
//
// FROM THE MANUAL, no switch's answer was recorded: see
// CliModelSpec.ServiceWriteSource. The certificate deployment sends the HTTPS pair.
var serviceOnCmds = map[model.Service]string{
	model.ServiceHTTP:   "ip http server",
	model.ServiceHTTPS:  "ip http secure-server",
	model.ServiceTelnet: "ip telnet server enable",
	model.ServiceSSH:    "ip ssh server enable",
}

func serviceCmd(service model.Service, on bool) string {
	if on {
		return serviceOnCmds[service]
	}
	return "no " + serviceOnCmds[service]
}

// switchService sends the command once and returns what the switch answered, which
// is not an error by itself.
func switchService(ctx context.Context, session Session, service model.Service, on bool) (said string, err error) {
	return session.Run(ctx, serviceCmd(service, on))
}

// CheckServiceWrites returns nil if [Writer.SetService] works on m. Otherwise the
// error wraps [model.ErrUnsupportedCapability] and says why.
func CheckServiceWrites(m *model.SwitchModel) error {
	spec, err := CLISpec(m)
	if err != nil {
		return err
	}
	if spec.ServiceWriteSource == "" {
		return fmt.Errorf("model %q: no manual describes the command line of its S3300 firmware, and nobody has recorded "+
			"how it turns a service on or off: %w", m.Key, model.ErrUnsupportedCapability)
	}
	return nil
}

// entryLine is a line of a service's page that can say that nobody gets in although
// the service is on.
type entryLine struct {
	label string
	count bool // the number of sessions allowed, where 0 lets nobody in
}

// entryLines are the lines looked at. A page without one says nothing about it.
//
// "Max SSH Sessions Allowed" was captured on the command line of a GSM7252PS and an
// M4300-24X. The others are FROM THE MANUAL for the M4300, and not in the lines that
// were kept of the captures, so they may be missing. The manual gives 0 sessions the
// meaning that nobody can connect for SSH and telnet; for the web it is ASSUMED.
var entryLines = map[model.Service][]entryLine{
	model.ServiceHTTP:   {{"Maximum Allowable HTTP Sessions", true}},
	model.ServiceHTTPS:  {{"Maximum Allowable HTTPS Sessions", true}, {certificateLabel, false}},
	model.ServiceTelnet: {{"Maximum Number of Remote Connection Sessions", true}, {telnetLoginsLabel, false}},
	model.ServiceSSH:    {{"Max SSH Sessions Allowed", true}, {hostKeysLabel, false}},
}

const (
	telnetLoginsLabel = "Allow New Telnet Sessions"
	certificateLabel  = "Certificate Present"
	hostKeysLabel     = "Keys Present"
)

// The words after the labels that are not counts, but for the certificate, see
// certificateWord. The manual has "yes" and "no" for
// telnet. For the host keys, saved web pages show "Both", and the page of the
// M4300-24X also knows "RSA", "DSA" and "None". ASSUMED: that the command line uses
// the same words, and all others. "DSA" is a no, since nobody can log in: see entry.
var (
	yesWords = []string{"yes", "true", "present", "both", "rsa"}
	noWords  = []string{"no", "false", "not present", "none", "dsa"}
)

// entry is what one entryLine says.
type entry struct {
	label, said string
	closed      bool // nobody gets in
	unclear     bool // a word or number that is not known
	overruled   bool // closed or unclear, but this session got in; see letIn
}

func (e entry) String() string {
	switch {
	case e.said == "":
		return fmt.Sprintf("%q is empty, which may mean that there are none", e.label)
	case strings.EqualFold(e.said, "dsa"):
		return fmt.Sprintf("%q is %q, a type with which neither this library nor a current OpenSSH logs in", e.label, e.said)
	}
	return fmt.Sprintf("%q is %q", e.label, e.said)
}

// readEntries returns the entryLines of service that text has.
func readEntries(service model.Service, text string) []entry {
	var out []entry
	for _, line := range entryLines[service] {
		said, there := serviceField(text, line.label)
		if said == "" && (!there || line.label != hostKeysLabel) {
			continue
		}
		e := entry{label: line.label, said: truncateWords(said, 200)}
		switch {
		case line.count:
			n, err := strconv.Atoi(said)
			e.closed, e.unclear = err == nil && n == 0, err != nil || n < 0
		case line.label == certificateLabel:
			has := certificateWord(said)
			e.closed, e.unclear = isFalse(has), has == nil
		default:
			word := strings.ToLower(said)
			e.closed = slices.Contains(noWords, word)
			e.unclear = !e.closed && !slices.Contains(yesWords, word)
			// The manual gives both words for this one, so another is not a yes.
			e.closed = e.closed || e.unclear && line.label == telnetLoginsLabel
		}
		out = append(out, e)
	}
	return out
}

// serviceStates is what the three service pages say.
type serviceStates struct {
	list    []model.ServiceStatus
	entries map[model.Service][]entry
	// generating is the type of the SSH host key that is being made, or "" if there is none
	// or the switch does not say. oddGenerating is what it says if that is another word,
	// such as "No": no switch's word for it was recorded.
	generating, oddGenerating string
	// makingCertificate is whether the switch is making an HTTPS certificate, and
	// oddCertificate what it says instead of a word that is known.
	makingCertificate bool
	oddCertificate    string
}

// letIn notes that this session goes over service. Over SSH that shows that the switch
// has a host key, whatever it says of them. It shows nothing about new logins, so the
// lines about the number of sessions and about new telnet logins stay as they are.
func (s serviceStates) letIn(service model.Service) {
	for i, e := range s.entries[service] {
		if e.label == hostKeysLabel && (e.closed || e.unclear) {
			e.closed, e.unclear, e.overruled = false, false, true
			s.entries[service][i] = e
		}
	}
}

// closed returns the line that says that nobody gets in over service.
func (s serviceStates) closed(service model.Service) (entry, bool) {
	for _, e := range s.entries[service] {
		if e.closed {
			return e, true
		}
	}
	return entry{}, false
}

// noWayIn is closed, and also true if the switch names no host key and does not say that
// it has none.
func (s serviceStates) noWayIn(service model.Service) (entry, bool) {
	if e, known := s.line(service, hostKeysLabel); known && e.said == "" && !e.overruled {
		return e, true
	}
	return s.closed(service)
}

// line returns what the switch says after label, if it does.
func (s serviceStates) line(service model.Service, label string) (entry, bool) {
	for _, e := range s.entries[service] {
		if e.label == label {
			return e, true
		}
	}
	return entry{}, false
}

func (s serviceStates) of(service model.Service) model.ServiceStatus {
	for _, status := range s.list {
		if status.Name == string(service) {
			return status
		}
	}
	return model.ServiceStatus{Name: string(service)} // parseServices returns all four
}

// on lists the services that are on.
func (s serviceStates) on() []model.Service {
	out := []model.Service{}
	for _, status := range s.list {
		if status.Enabled {
			out = append(out, model.Service(status.Name))
		}
	}
	return out
}

// waysIn lists the services other than except over which a login may work.
func (s serviceStates) waysIn(except model.Service) []model.Service {
	return slices.DeleteFunc(s.on(), func(service model.Service) bool {
		_, closed := s.noWayIn(service)
		return service == except || closed
	})
}

// describe names services with their ports.
func (s serviceStates) describe(services []model.Service) string {
	parts := make([]string, len(services))
	for i, service := range services {
		parts[i] = string(service)
		if port := s.of(service).Port; port != nil {
			parts[i] += " (port " + strconv.Itoa(*port) + ")"
		}
	}
	return strings.Join(parts, ", ")
}

// CarriedBy returns the backend that names what session runs over: BackendSSH,
// BackendTelnet or BackendConsole. It returns "" if that is not known, as for a
// [Transport] or a Session of the caller's own. Such a Session can say it with a
// method CarriedBy() model.Backend.
func CarriedBy(session Session) model.Backend {
	if s, ok := session.(interface{ CarriedBy() model.Backend }); ok {
		return s.CarriedBy()
	}
	return ""
}

// CarriedBy returns what the driver's transport is, for the transports of this
// package; see the function [CarriedBy].
func (d *ShellDriver) CarriedBy() model.Backend {
	switch d.transport.(type) {
	case *sshTransport:
		return model.BackendSSH
	case *telnetTransport:
		return model.BackendTelnet
	case *serialTransport:
		return model.BackendConsole
	}
	return ""
}

// ConnectedTo returns the two ends of the network connection that session uses, its own
// and the switch's, or addresses that are not valid if they are not known, as over a serial
// console, and for a [Transport] or a Session of the caller's own. Such a Session can say
// it with a method ConnectedTo() (local, remote netip.Addr).
func ConnectedTo(session Session) (local, remote netip.Addr) {
	if s, ok := session.(interface {
		ConnectedTo() (local, remote netip.Addr)
	}); ok {
		return s.ConnectedTo()
	}
	return local, remote
}

// ConnectedTo returns the ends of the driver's connection, for SSH and telnet transports of
// this package; see the function [ConnectedTo].
func (d *ShellDriver) ConnectedTo() (local, remote netip.Addr) {
	switch t := d.transport.(type) {
	case *sshTransport:
		return ipv6.Ends(t.conn)
	case *telnetTransport:
		return ipv6.Ends(t.conn)
	}
	return local, remote
}

// inUse says why turning service off may end the writer's own session, or returns "".
func (w *Writer) inUse(service model.Service) string {
	if service != model.ServiceSSH && service != model.ServiceTelnet {
		if w.serviceUse == nil {
			return "" // no command line runs over the web UI
		}
		return w.serviceUse(service)
	}
	switch carrier := CarriedBy(w.session); carrier {
	case model.Backend(service):
		return fmt.Sprintf("this call itself goes over %s, so its session may end, and no new one could be opened", service)
	case "":
		return fmt.Sprintf("it is not known whether this session goes over %s", service)
	}
	return ""
}

// guardLockOut refuses, without force, to turn service off if that could cut off
// this session or leave no way in.
func (w *Writer) guardLockOut(service model.Service, states serviceStates, force bool) error {
	if force {
		return nil
	}
	var why []string
	if s := w.inUse(service); s != "" {
		why = append(why, s)
	}
	left := states.waysIn(service)
	if len(left) == 0 {
		why = append(why, "nothing else would be left to manage the switch with, except a serial console: "+
			states.offAfter(service)+"; whether SNMP is on cannot be read")
	}
	if len(why) == 0 {
		return nil
	}
	if len(left) > 0 {
		why = append(why, "it would leave on: "+states.describe(left)+", which nobody has tried to log in to")
	}
	return fmt.Errorf("turning %s off was refused: %s. Nothing was changed; pass force=true to do it anyway: %w",
		service, strings.Join(why, "; "), model.ErrLockOut)
}

// offAfter says why none of the other services counts as a way in.
func (s serviceStates) offAfter(service model.Service) string {
	var parts []string
	for _, other := range s.on() {
		if e, closed := s.noWayIn(other); closed && other != service {
			lets := "lets"
			if !e.closed { // the switch says nothing after "Keys Present"
				lets = "may let"
			}
			parts = append(parts, fmt.Sprintf("%s is on but %s nobody in (%s)", other, lets, e))
		}
	}
	if len(parts) == 0 {
		return "the other services are off"
	}
	return strings.Join(append(parts, "any other service is off"), ", ")
}

// SetService turns one of the switch's management services on or off and reads all
// of them back, with "show ip http", "show telnetcon" and "show ip ssh". If the
// service is as asked already, it sends nothing. It works on gsm7252ps, m4300-24x
// and m4300-16x; gsm7228ps, and [model.ServiceSNMP] everywhere, give an error
// wrapping [model.ErrUnsupportedCapability].
//
// FROM THE MANUAL, never recorded on a switch: the commands. The GSM7252PS manual
// is for version 10.0 (the switch we know has 10.0.0.53), and the M4300 one for
// 12.0.15 and earlier: our M4300-24X has 12.0.13.8, but our M4300-16X has 12.0.19.15,
// which is newer.
//
// Without force, turning a service off gives an error wrapping [model.ErrLockOut],
// and nothing is sent, in two cases:
//
//   - The session itself goes over the service, or it is not known whether it does;
//     see [CarriedBy]. Over a serial console neither SSH nor telnet is in use.
//   - No other of the four would be left on. One that is on does not count if the
//     same pages say that nobody gets in: no sessions allowed, no certificate, no
//     host key but a DSA one, or no new telnet logins. If they do not say, it counts,
//     except that SSH does not if "Keys Present" has no word after it. If this
//     session goes over SSH, there is a host key, so that line does not matter.
//     Whether a firewall, an access list or a password keeps you out is not known.
//
// The check and the command are two steps. Two callers that each turn off the other
// one's service at the same time can so close every way in without force. Nothing
// here can prevent that.
//
// The command is sent once, and a question from the switch is not answered. Any
// output is an error wrapping [ErrCliCommandRejected] that says how the service
// reads afterwards. If the state could not be read back, as when the switch ends
// the session, the error says that the outcome is NOT KNOWN. An error wrapping
// [ErrNothingChanged] came before the command.
//
// While the switch generates an SSH host key, SSH is not turned on, nor HTTPS while it
// generates a certificate: the error wraps [ErrNothingChanged].
//
// Turning a service on does not create a certificate or host keys, nor change who
// may log in; the result's warnings say what to check. The change is not saved, so a
// restart brings the old state back.
func (w *Writer) SetService(ctx context.Context, service model.Service, on bool, force bool) (model.SetServiceResult, error) {
	var none model.SetServiceResult
	if err := service.CheckSwitchable(); err != nil {
		return none, err
	}
	if err := CheckServiceWrites(w.model); err != nil {
		return none, err
	}
	before, err := w.reader.services(ctx)
	if err != nil {
		return none, fmt.Errorf("%w, because the services could not be read: %w", ErrNothingChanged, err)
	}
	was := before.of(service)
	if was.Enabled == on {
		return model.SetServiceResult{Before: was, After: was, StillOn: before.on(), Warnings: []string{}}, nil
	}
	if !on {
		if err := w.guardLockOut(service, before, force); err != nil {
			return none, err
		}
	}

	if on && service == model.ServiceSSH && before.generating != "" {
		return none, fmt.Errorf("%w: the switch is generating an SSH host key (%s), and SSH must be off until that is done; look with %s",
			ErrNothingChanged, before.generating, lookAtKeys)
	}

	if on && service == model.ServiceHTTPS && before.makingCertificate {
		return none, fmt.Errorf("%w: the switch is generating an HTTPS certificate, and the manuals do not say what becomes of that if HTTPS is turned on; look with %s",
			ErrNothingChanged, w.next("https-certificate-status"))
	}

	if err := ctx.Err(); err != nil {
		return none, fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	said, err := switchService(ctx, w.session, service, on)
	if notSent(err) {
		return none, fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	if err != nil {
		return none, unknownService(service, on, "", err)
	}
	said = strings.TrimSpace(said)
	after, err := w.reader.services(ctx)
	// If the connection failed only then, another one can tell, unless this turned it off.
	if errors.Is(err, ErrCliTransport) && (on || CarriedBy(w.session) != model.Backend(service)) && renewSession(w.session, err) {
		after, err = w.reader.services(ctx)
	}
	if err != nil && said == "" { // it accepted the command
		return none, errNotReadBack(fmt.Sprintf("%q", serviceCmd(service, on)), unknownServiceError{fmt.Sprintf("whether %s is %s is NOT KNOWN", service, onOff(on)), "", err})
	}
	if err != nil {
		return none, unknownService(service, on, said, err)
	}
	is := after.of(service)
	hint := ""
	if e, known := after.line(service, certificateLabel); on && !is.Enabled && known && e.closed {
		hint = fmt.Sprintf("; the switch says that %s, and %s. %s", e, needsCertificate, getACertificate)
	}
	if said != "" {
		return none, errAnswer(said, "%q: %s; %s now reads as %s%s", serviceCmd(service, on), said, service, onOff(is.Enabled), hint)
	}
	if is.Enabled != on {
		return none, &model.WriteVerificationError{
			Msg: fmt.Sprintf("%s did not read back as %s%s", service, onOff(on), hint), Before: onOff(was.Enabled), After: onOff(is.Enabled),
		}
	}
	return model.SetServiceResult{
		Before: was, After: is, Changed: true, StillOn: after.on(), Warnings: w.serviceWarnings(service, on, before, after),
	}, nil
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// unknownService is the error of a command that was sent, after which the state could
// not be read.
func unknownService(service model.Service, on bool, said string, err error) error {
	answer := ""
	if said != "" {
		answer = fmt.Sprintf(" and answered with %q", said)
	}
	return unknownServiceError{fmt.Sprintf("%q was sent%s, but the state could not be read back, so whether %s is %s is NOT KNOWN",
		serviceCmd(service, on), answer, service, onOff(on)), said, err}
}

// unknownServiceError says that the state of a service is not known. A caller that finds it
// out after all takes only said and err out of it.
type unknownServiceError struct {
	what string
	said string // what the switch answered to the command
	err  error
}

func (e unknownServiceError) Error() string {
	return fmt.Sprintf("%s; read the setting back another way: %v", e.what, e.err)
}
func (e unknownServiceError) Unwrap() error { return e.err }

// serviceWarnings says what a person should know after a change.
func (w *Writer) serviceWarnings(service model.Service, on bool, before, after serviceStates) []string {
	var out []string
	_, closed := after.closed(service)
	if on {
		switch service {
		case model.ServiceHTTPS:
			out = append(out, after.needs(service, "a certificate", certificateLabel))
			if before.oddCertificate != "" {
				out = append(out, fmt.Sprintf("the switch said %q for %q, which this library does not know; if it was generating a certificate, HTTPS should have stayed off until that was done",
					before.oddCertificate, makingCertificateLabel))
			}
		case model.ServiceSSH:
			out = append(out, after.needs(service, "host keys", hostKeysLabel))
			if before.oddGenerating != "" {
				out = append(out, fmt.Sprintf("the switch said %q for %q, which this library does not know; if it was generating a key, SSH should have stayed off until that was done",
					before.oddGenerating, generatingLabel))
			}
		default:
			out = append(out, serviceTitle(service)+" sends passwords unencrypted")
		}
	}
	keys, _ := after.line(service, hostKeysLabel)
	if on && !closed && !keys.overruled { // that has a warning of its own, below
		out = append(out, "every user of the switch can now log in over "+serviceTitle(service)+", unless an access list or the like prevents it")
	}
	if !on {
		if s := w.inUse(service); s != "" {
			out = append(out, s)
		}
		if left := after.waysIn(service); len(left) > 0 {
			out = append(out, "left on: "+after.describe(left)+"; that they are on is all that is known, nobody has tried to log in")
		} else {
			out = append(out, "nothing is left to manage the switch with, except a serial console and perhaps SNMP")
		}
	}
	for _, open := range after.on() {
		if e, closed := after.closed(open); closed {
			out = append(out, fmt.Sprintf("%s is on but lets nobody in: %s", open, e))
			continue
		}
		for _, e := range after.entries[open] {
			if e.unclear {
				what := ", which this library does not know"
				if e.said == "" {
					what = ""
				}
				out = append(out, fmt.Sprintf("whether %s lets anybody in is not known: %s%s", open, e, what))
			}
			if e.overruled {
				out = append(out, fmt.Sprintf("the switch says that %s, although this session goes over %s; a new login may fail", e, open))
			}
		}
	}
	if _, known := after.line(model.ServiceTelnet, telnetLoginsLabel); !known && after.of(model.ServiceTelnet).Enabled {
		out = append(out, fmt.Sprintf("whether telnet lets anybody in is not known: the switch does not say %q", telnetLoginsLabel))
	}
	for _, other := range model.SwitchableServices {
		if was, is := before.of(other).Enabled, after.of(other).Enabled; other != service && was != is {
			out = append(out, fmt.Sprintf("%s also changed, from %s to %s", other, onOff(was), onOff(is)))
		}
	}
	return append(out, "the change is not saved, so a restart of the switch brings the old state back; save_config saves all that is running")
}

const getACertificate = "Upload one (\"upload-certificate-scp\"), or have the switch generate one (\"generate-https-certificate\")"

// needs says what service cannot work without, and what the switch says about it.
func (s serviceStates) needs(service model.Service, what, label string) string {
	if e, known := s.line(service, label); known {
		text := fmt.Sprintf("%s needs %s; the switch says that %s", serviceTitle(service), what, e)
		if (e.closed || e.said == "") && service == model.ServiceSSH {
			text += ". To make one, turn SSH off again and generate it over telnet (" + makeRSAKey + ")"
		}
		if e.closed && service == model.ServiceHTTPS {
			text += ". " + getACertificate
		}
		return text
	}
	return fmt.Sprintf("%s needs %s; the switch does not say whether it has any", serviceTitle(service), what)
}

func serviceTitle(service model.Service) string {
	if service == model.ServiceTelnet {
		return "telnet"
	}
	return strings.ToUpper(string(service))
}

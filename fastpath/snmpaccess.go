package fastpath

// snmpaccess.go reads and changes the SNMP communities on the command line. Python has no
// counterpart.
//
// The name of a community is its password. A command that changes one contains it, and the
// answer to "show snmpcommunity" contains all of them. So no error here repeats a command,
// an answer or an error of the session, see hiddenError.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/access"
	"github.com/mithro/go-netgear-switch-library/model"
)

// SNMPAccessCaveat is what the operations on SNMP communities rest on, besides
// CliModelSpec.ServiceWriteSource.
const SNMPAccessCaveat = "the commands come from a manual and the table that shows the communities from a sample in the manual of another " +
	"maker's switch, IBM's CN1610, with the column names of NETGEAR's manuals; none of it was ever recorded on a switch or tried on one"

// SNMPAccessRefusal returns why the communities of m cannot be read or changed on its
// command line, or "" if they can. unverified is true if only a recording is missing.
func SNMPAccessRefusal(m *model.SwitchModel) (reason string, unverified bool) {
	spec, err := CLISpec(m)
	if err != nil {
		return err.Error(), false
	}
	if spec.SNMPCommunityCmd == "" {
		return fmt.Sprintf("model %q: no manual describes the command line of its S3300 firmware, and nobody has recorded "+
			"how it shows or changes the SNMP communities (UNVERIFIED-pending-capture); use the SNMP backend", m.Key), true
	}
	return "", false
}

// hiddenError has a text of its own instead of that of err, which can contain the name of a
// community. [errors.Is] sees err all the same, but [errors.As] and Unwrap do not give it out.
type hiddenError struct {
	text string
	err  error
}

func (e *hiddenError) Error() string        { return e.text }
func (e *hiddenError) GoString() string     { return e.text }
func (e *hiddenError) Is(target error) bool { return errors.Is(e.err, target) }

// hideNames replaces an error of the session. what is the command without the name.
func hideNames(what string, err error) error {
	text := "failed"
	switch {
	case notSent(err):
		text = "was not sent"
	case errors.Is(err, ErrCliWrongAnswer):
		text = "got an answer that does not belong to it"
	case errors.Is(err, ErrCliTransport):
		text = "was sent, but the connection failed or the answer did not end"
	}
	switch {
	case errors.Is(err, context.Canceled):
		text += ", as this was cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		text += ", as the time ran out"
	}
	return &hiddenError{fmt.Sprintf("%s %s (what the session says is not shown, since it can contain the name of a community)", what, text), err}
}

// answerPhrases are the parts of refusals that are quoted. The rest of an answer can be the
// name of a community.
var answerPhrases = regexp.MustCompile(`(?i)invalid input|unrecognized command|command not found|incomplete command|ambiguous command`)

// errHiddenAnswer is errAnswer without the answer.
func errHiddenAnswer(answer, format string, a ...any) error {
	said := "which is not shown, since it can contain the name of a community"
	if known := answerPhrases.FindString(answer); known != "" {
		said = fmt.Sprintf("with the words %q", known)
	}
	return errAnswer(answer, "%s: the answer has %d characters, %s", fmt.Sprintf(format, a...), len(strings.TrimSpace(answer)), said)
}

// The table, in the manual of the CN1610 (IBM SC27-6292-00). NETGEAR's manuals describe the
// same five columns but have no sample.
//
//	SNMP Community Name Client IP Address Client IP Mask    Access Mode Status
//	------------------- ----------------- ----------------- ----------- -------
//	public              0.0.0.0           0.0.0.0           Read Only   Enable
//	private             0.0.0.0           0.0.0.0           Read/Write Enable
//
// ASSUMED: that a community that is off reads "Disable". If another word is there, or in
// place of "Read Only" or "Read/Write", the row counts, and the word is not known.
const communityHead = "SNMP Community Name Client IP Address Client IP Mask Access Mode Status"

var (
	communityRulerRE = regexp.MustCompile(`^-+ +(-+) +-+ +-+ +-+$`)
	communityRowRE   = regexp.MustCompile(`^(\S.*?) +(\d+\.\d+\.\d+\.\d+) +(\d+\.\d+\.\d+\.\d+) +(\S.*)$`)
	communityModeRE  = regexp.MustCompile(`^(Read Only|Read/Write)(?: +(\S+))?$`)
)

// unknownWords are what the table has for the access and status, by position, where that is
// not known.
type unknownWords map[int]string

// errUnknownList is wrapped by the errors of parseSNMPCommunities.
var errUnknownList = errors.New("the list of SNMP communities is not understood")

type unknownListError struct{ error }

func (e unknownListError) Unwrap() error        { return e.error }
func (e unknownListError) Is(target error) bool { return target == errUnknownList }

// parseSNMPCommunities reads that table and nothing else: any other text is an error,
// and never a list without communities.
func parseSNMPCommunities(text string) ([]model.SNMPCommunity, unknownWords, error) {
	lines := splitLines(strings.Trim(strings.ReplaceAll(text, "\r", ""), "\n"))
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " ")
	}
	misfit := func(format string, a ...any) error {
		return unknownListError{errHiddenAnswer(text, "the list of SNMP communities: %s", fmt.Sprintf(format, a...))}
	}
	if len(lines) < 2 || strings.Join(strings.Fields(lines[0]), " ") != communityHead {
		return nil, nil, misfit("it does not start with the columns that are known")
	}
	ruler := communityRulerRE.FindStringSubmatchIndex(lines[1])
	if ruler == nil {
		return nil, nil, misfit("there are not five columns under its head")
	}
	out, unknown := []model.SNMPCommunity{}, unknownWords{}
	for i, line := range lines[2:] {
		c := model.SNMPCommunity{Position: i + 1, State: model.SNMPCommunityNotKnown, Access: model.SNMPAccessNotKnown, ThisConnection: model.Ptr(false)}
		m := communityRowRE.FindStringSubmatchIndex(line)
		if m == nil {
			return nil, nil, misfit("line %d is no name with an address and a mask", c.Position)
		}
		name := line[m[2]:m[3]]
		if strings.Contains(name, " ") && m[4] != ruler[2] {
			return nil, nil, misfit("where the name in line %d ends is not clear", c.Position)
		}
		if len(name) > model.MaxSNMPCommunityName {
			return nil, nil, misfit("the name in line %d has %d characters, and %d are the most", c.Position, len(name), model.MaxSNMPCommunityName)
		}
		c.Name, c.NameLength = model.NewSNMPCommunityName(name), len(name)
		c.Address, c.Mask = line[m[4]:m[5]], line[m[6]:m[7]]
		var err error
		if c.AllowFrom, err = model.SNMPAllowFrom(c.Address, c.Mask); err != nil {
			return nil, nil, misfit("the address or the mask in line %d is none", c.Position)
		}
		words := communityModeRE.FindStringSubmatch(line[m[8]:])
		if words != nil {
			c.Access = map[string]model.SNMPAccessMode{"Read Only": model.SNMPReadOnly, "Read/Write": model.SNMPReadWrite}[words[1]]
			switch words[2] {
			case "Enable":
				c.State = model.SNMPCommunityActive
			case "Disable":
				c.State = model.SNMPCommunityNotInService
			}
		}
		if !c.Known() {
			unknown[c.Position] = truncateWords(line[m[8]:], 60)
		}
		out = append(out, c)
	}
	return out, unknown, nil
}

// notQuoted takes the place of text of the switch in which a community may stand: a later
// command, or the end of a console session, can still get the rest of an answer.
const notQuoted = "text that is not shown, since it can contain the name of an SNMP community"

// bareCommunityRowRE matches a row of the table whose head is not there.
var bareCommunityRowRE = regexp.MustCompile(`\d+(?:\.\d+){3} +\d+(?:\.\d+){3} +(?:Read|$)`)

func mayNameCommunity(text string) bool {
	return strings.Contains(strings.ToLower(text), "community") || bareCommunityRowRE.MatchString(text)
}

// maskedName reports whether the switch seems to show stars instead of the name.
func maskedName(c model.SNMPCommunity) bool { return strings.Trim(c.Name.Reveal(), "*") == "" }

const maskedNames = "the list has names of stars only, so the switch seems to hide them"

// snmpCommunities reads the list. It may be empty.
func (r *Reader) snmpCommunities(ctx context.Context) ([]model.SNMPCommunity, unknownWords, error) {
	if reason, _ := SNMPAccessRefusal(r.model); reason != "" {
		return nil, nil, fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	// A command without secrets goes first, so that the error of a login that fails, for
	// instance, can be shown.
	if _, err := r.session.Run(ctx, r.spec.HostsCmd); err != nil {
		return nil, nil, err
	}
	return r.listCommunities(ctx)
}

func (r *Reader) listCommunities(ctx context.Context) ([]model.SNMPCommunity, unknownWords, error) {
	text, err := r.session.Run(ctx, r.spec.SNMPCommunityCmd)
	if err != nil {
		return nil, nil, hideNames(fmt.Sprintf("%q", r.spec.SNMPCommunityCmd), err)
	}
	return parseSNMPCommunities(text)
}

// GetSNMPAccess lists the SNMP communities, on gsm7252ps, m4300-24x and m4300-16x. Their
// names are in the result, but hidden, see [model.SNMPCommunityName]. Its SNMPv3 users are
// not read, so UsersNotRead is true.
//
// Never recorded on a switch: what "show snmpcommunity" prints. The columns are from
// NETGEAR's manuals, and their layout and the words "Read Only", "Read/Write" and "Enable"
// from a sample in the manual of IBM's CN1610, whose command line is related. "Disable"
// is ASSUMED. For another word the access or the state is "not known", with a warning; such a
// community can be removed but not changed. Any other text is an error wrapping
// [ErrCliCommandRejected], which does not quote the switch where a name could be in it.
//
// The table has no numbers, so a Position is the place in the list, from 1. Over SNMP the
// same community can have another one.
func (r *Reader) GetSNMPAccess(ctx context.Context) (model.SNMPAccess, error) {
	list, unknown, err := r.snmpCommunities(ctx)
	if err != nil {
		return model.SNMPAccess{}, err
	}
	out := model.SNMPAccess{Communities: list, UsersNotRead: true, Warnings: []string{
		"the positions are the places in this list, since the command line shows no numbers. SNMP can have others, so change a community with the backend that listed it",
	}}
	if CarriedBy(r.session) == model.BackendTelnet {
		out.Warnings = append(out.Warnings, "the names of all communities crossed the network without encryption, as telnet has none")
	}
	if slices.ContainsFunc(list, maskedName) {
		out.Warnings = append(out.Warnings, maskedNames+", and such a community cannot be changed on the command line")
	}
	for _, c := range list {
		if words, ok := unknown[c.Position]; ok {
			out.Warnings = append(out.Warnings, fmt.Sprintf("the switch shows %q for the access and status of the community at position %d. This program does not "+
				"know that, so the community may be in use, and it can be removed but not changed", words, c.Position))
		}
		out.Warnings = append(out.Warnings, access.OpenWarnings(c)...)
	}
	return out, nil
}

// WithSNMPCommunityUse tells the Writer whether the program itself uses a community over
// SNMP. [Writer.ChangeSNMPCommunity] and [Writer.RemoveSNMPCommunity] then need force for
// it. uses returns nil if that is not known, which needs force too.
func WithSNMPCommunityUse(uses func(name model.SNMPCommunityName) *bool) WriterOption {
	return func(w *Writer) { w.usesCommunity = uses }
}

// typedNameRE matches the names that can be typed. The manuals call a name alphanumeric. The
// other three are ordinary in words of this command line, such as host names.
var typedNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// communityWords can stand where the name does in "snmp-server community NAME", in the
// manuals or in the other syntax that NETGEAR and related switches have. The switch also
// takes the start of a word for the word.
var communityWords = []string{"ipaddress", "ipmask", "mode", "no", "ro", "rw", "su", "view"}

// checkTypedName refuses a name that the command line could take for something else.
func checkTypedName(name model.SNMPCommunityName) error {
	if err := name.Check(); err != nil {
		return err
	}
	if !typedNameRE.MatchString(name.Reveal()) {
		return fmt.Errorf("the name of the SNMP community has a character other than letters, digits, \".\", \"-\" and \"_\", and how the command line "+
			"takes that is not known; nothing was sent. The SNMP backend can use such a name: %w", model.ErrConfig)
	}
	if slices.ContainsFunc(communityWords, func(word string) bool { return strings.HasPrefix(word, strings.ToLower(name.Reveal())) }) {
		return fmt.Errorf("the name of the SNMP community is, or begins, one of the words %s, for which the command line could take it; "+
			"nothing was sent. The SNMP backend can use such a name: %w", strings.Join(communityWords, ", "), model.ErrConfig)
	}
	return nil
}

// The manuals of all three models allow six.
const maxSNMPCommunities = 6

// snmpAccessTimeout is the most that one change may take once it has begun.
const snmpAccessTimeout = 2 * time.Minute

// communityChange is one write to the list, for its steps and their errors.
type communityChange struct {
	name     model.SNMPCommunityName
	before   *model.SNMPCommunity // nil for a new one
	list     []model.SNMPCommunity
	settings model.SNMPCommunitySettings
	backend  model.Backend
	last     string // the last command that went out and changes something, with NAME for the name
}

func (c *communityChange) sent() bool { return c.last != "" }

// byHand is what is left if this program does not understand the list any more, or, if now
// is not nil, only the words for the access and state of that community.
func (c *communityChange) byHand(now *model.SNMPCommunity) string {
	can := "This program cannot repair that"
	if now != nil {
		can = "This program can still remove the community, but not change it or turn it on. To remove it, use " +
			c.tool("remove_snmp_community", now.Position, !access.MayBeUsed(*now), model.SNMPCommunitySettings{})
	}
	return fmt.Sprintf("%s. The last command that went out was %q. By hand, on the switch's own command line and with the name of the community "+
		"for NAME, \"show snmpcommunity\" shows the communities; after \"configure\", \"snmp-server community mode NAME\" turns it on, and "+
		"\"no snmp-server community NAME\" removes it. Do not save the configuration before that", can, c.last)
}

func (c *communityChange) tool(op string, position int, inactive bool, s model.SNMPCommunitySettings) string {
	return access.Tool(op, position, inactive, s, c.backend)
}

// left says what a change that stopped has left behind, and what to do about it.
func (c *communityChange) left(now *model.SNMPCommunity, list []model.SNMPCommunity) string {
	var none model.SNMPCommunitySettings
	switch {
	case c.before == nil && now == nil && len(list) > len(c.list):
		return "The switch has more communities than before, but none with this name, so it may show another name for it, or have taken the command for another one. " +
			"Look with get_snmp_access, and remove what should not be there. Do not save the configuration before that"
	case c.before == nil && now == nil:
		return "There is no community with this name, as before"
	case c.before != nil && now != nil && access.Same(*c.before, *now):
		return "The community is as it was before"
	case now == nil:
		return "The community is not in the list any more"
	case now.Active() && c.before == nil:
		return fmt.Sprintf("The switch now has %s, which CAN BE USED. To remove it, use %s", now, c.tool("remove_snmp_community", now.Position, false, none))
	case now.Active():
		return fmt.Sprintf("The switch now has %s, which can be used", now)
	}
	return fmt.Sprintf("The switch now has %s, which cannot be used; to finish it, use %s; to remove it, use %s. Do not save the configuration before that",
		now, c.tool("change_snmp_community", now.Position, true, c.settings), c.tool("remove_snmp_community", now.Position, true, none))
}

// configure sends commands in configuration mode until one fails. Each stands beside its
// text without the name. last is the last that went out, without the name, or "".
func (w *Writer) configure(ctx context.Context, commands [][2]string) (last string, err error) {
	send := func(command, shown string) error {
		out, err := w.session.Run(ctx, command)
		if err != nil {
			return hideNames(fmt.Sprintf("%q", shown), err)
		}
		if strings.TrimSpace(out) != "" {
			return errHiddenAnswer(out, "%q", shown)
		}
		return nil
	}
	if err := send(w.spec.ConfigureCmd, w.spec.ConfigureCmd); err != nil {
		return "", err
	}
	defer func() { _ = leaveMode(ctx, w.session, w.spec.ExitCmd, 1) }() // see readBack
	for _, c := range commands {
		err := send(c[0], c[1])
		if err != nil && notSent(err) {
			return last, err
		}
		if last = c[1]; err != nil {
			return last, err
		}
	}
	return last, nil
}

// communityCmd returns "snmp-server community WORDS NAME", and the same without the name.
func communityCmd(name model.SNMPCommunityName, no bool, words string) [2]string {
	command := "snmp-server community " + words
	if words != "" {
		command += " "
	}
	if no {
		command = "no " + command
	}
	return [2]string{command + name.Reveal(), command + "NAME"}
}

// readBack is snmpCommunities once a command with a name may have gone out. A session that
// failed over it can say so in its next error, which is then hidden.
//
// cause is what stopped the change, or nil. After one, or if the session was lost on the
// way out of configuration mode, a new session may serve: what follows only reads.
func (w *Writer) readBack(ctx context.Context, c *communityChange, cause error) ([]model.SNMPCommunity, unknownWords, error) {
	if cause != nil {
		renewSession(w.session, cause)
	}
	_, err := w.session.Run(ctx, w.spec.HostsCmd)
	if err != nil && cause == nil && renewSession(w.session, err) {
		_, err = w.session.Run(ctx, w.spec.HostsCmd)
	}
	if err != nil {
		text := err.Error()
		if mayNameCommunity(text) || strings.Contains(text, c.name.Reveal()) ||
			slices.ContainsFunc(c.list, func(o model.SNMPCommunity) bool { return strings.Contains(text, o.Name.Reveal()) }) {
			err = hideNames(fmt.Sprintf("%q", w.spec.HostsCmd), err)
		}
		return nil, nil, err
	}
	return w.reader.listCommunities(ctx)
}

// communityStep sends commands once each and reads the list back. It is done if every one
// was taken without a word and done says so of the community, which is nil if it is not in
// the list. If not, the error says how the switch is now, or that this is NOT KNOWN.
func (w *Writer) communityStep(ctx context.Context, what string, c *communityChange, commands [][2]string,
	done func(now *model.SNMPCommunity) bool) (now *model.SNMPCommunity, list []model.SNMPCommunity, err error) {
	last, cause := w.configure(ctx, commands)
	if last != "" {
		c.last = last
	}
	if cause != nil && !c.sent() {
		return nil, nil, fmt.Errorf("%w: %s: %w", ErrNothingChanged, what, cause)
	}
	list, unknown, err := w.readBack(ctx, c, cause)
	if err != nil {
		next := "Look with get_snmp_access, and do not repeat the change before that"
		if errors.Is(err, errUnknownList) {
			next = c.byHand(nil)
		}
		text := "what the switch has now is NOT KNOWN. It may have the community unfinished, open to every address, or out of service. " + next
		if cause == nil {
			return nil, nil, errNotReadBack(what, fmt.Errorf("%s: %w", text, err))
		}
		return nil, nil, fmt.Errorf("%s: the list of communities cannot be read back, so %s (%s): %w", what, text, err.Error(), cause)
	}
	now = access.Find(list, c.name)
	switch {
	case now != nil && !now.Known():
		if cause == nil {
			cause = ErrCliCommandRejected
		}
		return nil, nil, &StoppedPartWayError{fmt.Errorf("%s: whether the switch did it, and whether the community can be used, is NOT KNOWN: the list has %q for its access "+
			"and status, which this program does not know. The switch now has %s. %s: %w", what, unknown[now.Position], now, c.byHand(now), cause)}
	case cause != nil && done(now):
		return nil, nil, &StoppedPartWayError{fmt.Errorf("%s: this step is done, but the change stopped there because the answer was not as expected or did not come. %s: %w",
			what, c.left(now, list), cause)}
	case cause != nil:
		return nil, nil, &StoppedPartWayError{fmt.Errorf("%s: this step is not complete. %s: %w", what, c.left(now, list), cause)}
	case !done(now):
		verify := &model.WriteVerificationError{Msg: fmt.Sprintf("%s: the switch took the command, but did not do it. %s", what, c.left(now, list))}
		if c.before != nil {
			verify.Before = *c.before
		}
		if now != nil {
			verify.After = *now
		}
		return nil, nil, verify
	}
	return now, list, nil
}

// offCmd takes a community out of service.
func offCmd(name model.SNMPCommunityName) [2]string { return communityCmd(name, true, "mode") }

// isOff is what the list must say after that.
func isOff(c *model.SNMPCommunity) bool { return c != nil && c.Known() && !c.Active() }

// settleCommunity gives the community its settings while it is out of service, reads them
// back, and only then turns it on.
func (w *Writer) settleCommunity(ctx context.Context, c *communityChange, now, want model.SNMPCommunity) (*model.SNMPCommunity, []model.SNMPCommunity, error) {
	if now.Active() {
		if _, _, err := w.communityStep(ctx, "taking the community out of service", c, [][2]string{offCmd(c.name)}, isOff); err != nil {
			return nil, nil, err
		}
	}
	var commands [][2]string
	if now.Address != want.Address {
		commands = append(commands, communityCmd(c.name, false, "ipaddr "+want.Address))
	}
	if now.Mask != want.Mask {
		commands = append(commands, communityCmd(c.name, false, "ipmask "+want.Mask))
	}
	if now.Access != want.Access {
		word := "ro"
		if want.Access == model.SNMPReadWrite {
			word = "rw"
		}
		commands = append(commands, communityCmd(c.name, false, word))
	}
	if len(commands) > 0 {
		if _, _, err := w.communityStep(ctx, "setting the access and address", c, commands,
			func(c *model.SNMPCommunity) bool { return isOff(c) && access.SameSettings(*c, want) }); err != nil {
			return nil, nil, err
		}
	}
	return w.communityStep(ctx, "turning the community on", c, [][2]string{communityCmd(c.name, false, "mode")},
		func(c *model.SNMPCommunity) bool { return c != nil && c.Active() && access.SameSettings(*c, want) })
}

// finishSNMPAccess lets a change that has begun go on when the caller gives up, since half
// of one can leave a community out of service.
func finishSNMPAccess(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), snmpAccessTimeout)
}

// AddSNMPCommunity adds a community. Both settings must be given, and
// [model.AnySNMPAddress] means no restriction.
//
// The commands are from NETGEAR's manuals and were never tried on a switch: "snmp-server
// community NAME" and the same with "ipaddr ADDRESS", "ipmask MASK", "ro", "rw" or "mode"
// before the name. For the M4300, an article of NETGEAR has another form, with everything on one
// line, which is not used. The community is created and taken out of service at once, in one
// visit to configuration mode, then given its settings, and turned on only when they were read
// back. BETWEEN THE FIRST TWO COMMANDS everybody may be able to use it, probably for reading
// only: the manuals do not say what a new one has. If the connection fails there, that lasts.
//
// Each command is sent once. Any answer to it stops the change. The error then says what
// the switch has now, or that this is NOT KNOWN, and never contains the name. An error
// wrapping [ErrNothingChanged] came before the first command. Nothing is removed again by
// itself.
//
// The name can have letters, digits, ".", "-" and "_", and must not be the beginning of a
// word of the command, such as "ro"; anything else is an error wrapping [model.ErrConfig],
// as is a name that is there already or a seventh community. By their manuals, the switches
// log every command by default, so the name can get into the switch's log and to its syslog
// servers. force does nothing.
func (w *Writer) AddSNMPCommunity(ctx context.Context, name model.SNMPCommunityName, settings model.SNMPCommunitySettings, _ bool) (model.SNMPCommunityResult, error) {
	var none model.SNMPCommunityResult
	if err := checkTypedName(name); err != nil {
		return none, err
	}
	if settings.Access == "" || settings.AllowFrom == "" {
		return none, fmt.Errorf("a new SNMP community needs its access and who may use it, which is %q for no restriction: %w", model.AnySNMPAddress, model.ErrConfig)
	}
	want := model.SNMPCommunity{Name: name}
	if err := access.Apply(&want, settings); err != nil {
		return none, err
	}
	list, _, err := w.reader.snmpCommunities(ctx)
	if err != nil {
		return none, fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	if c := access.Find(list, name); c != nil {
		return none, fmt.Errorf("a community with this name is there already, at position %d; nothing was sent: %w", c.Position, model.ErrConfig)
	}
	if len(list) >= maxSNMPCommunities {
		return none, fmt.Errorf("the switch has %d communities, and its manual allows %d; nothing was sent: %w", len(list), maxSNMPCommunities, model.ErrConfig)
	}
	if slices.ContainsFunc(list, maskedName) {
		return none, errMasked("a new one could not be found again")
	}
	if err := ctx.Err(); err != nil {
		return none, fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	ctx, cancel := finishSNMPAccess(ctx)
	defer cancel()
	change := &communityChange{name: name, list: list, settings: settings, backend: CarriedBy(w.session)}
	now, _, err := w.communityStep(ctx, "creating the community, out of service", change, [][2]string{communityCmd(name, false, ""), offCmd(name)}, isOff)
	if err != nil {
		return none, err
	}
	now, after, err := w.settleCommunity(ctx, change, *now, want)
	if err != nil {
		return none, err
	}
	return w.communityResult(change, now, after), nil
}

func errMasked(so string) error {
	return fmt.Errorf("%w: %w", ErrNothingChanged, errCliCommand("%s, and %s; the SNMP backend is another way", maskedNames, so))
}

// ChangeSNMPCommunity changes the access of a community, or who may use it, or both, and
// reads it back. As over SNMP it is taken out of service for that, so nobody can use it for
// a moment, and nobody has it half changed.
//
// These need force, or the error wraps [model.ErrLockOut]: a community that the program
// itself uses over SNMP, see [WithSNMPCommunityUse], and taking write access or addresses
// away from the last read-write one. Since the command line does not depend on them, force
// lifts both. For ref see [model.SNMPCommunityRef]; its Position is that of
// [Reader.GetSNMPAccess].
//
// For the commands, what a name may contain and the errors see [Writer.AddSNMPCommunity].
// The list is read just before the first command. A change that another program makes after that is not noticed
// before the next step.
func (w *Writer) ChangeSNMPCommunity(ctx context.Context, ref model.SNMPCommunityRef, settings model.SNMPCommunitySettings, force bool) (model.SNMPCommunityResult, error) {
	var none model.SNMPCommunityResult
	if settings.Empty() && !ref.Inactive {
		return none, fmt.Errorf("there is nothing to change: give the access, who may use the community, or both: %w", model.ErrConfig)
	}
	if err := access.Apply(&model.SNMPCommunity{}, settings); err != nil {
		return none, err
	}
	list, unknown, before, err := w.chooseCommunity(ctx, ref)
	if err != nil {
		return none, err
	}
	if !before.Known() {
		return none, fmt.Errorf("%w: %w", ErrNothingChanged, errCliCommand("the list has %q for the access and status of the community at position %d, which this program does "+
			"not know, so it could not see what a change does. It can remove the community", unknown[before.Position], before.Position))
	}
	want := before
	if err := access.Apply(&want, settings); err != nil {
		return none, err
	}
	want.State = model.SNMPCommunityActive
	if access.Same(before, want) {
		return model.SNMPCommunityResult{Before: &before, After: &before, Warnings: []string{}}, nil
	}
	if err := access.RefuseWithoutForce(before, access.GivesMore(before, want, settings), w.couldLockOut(list, before, &want)); err != nil && !force {
		return none, err
	}
	if err := ctx.Err(); err != nil {
		return none, fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	ctx, cancel := finishSNMPAccess(ctx)
	defer cancel()
	change := &communityChange{name: before.Name, before: &before, list: list, settings: settings, backend: CarriedBy(w.session)}
	now, after, err := w.settleCommunity(ctx, change, before, want)
	if err != nil {
		return none, err
	}
	return w.communityResult(change, now, after), nil
}

// RemoveSNMPCommunity removes a community and reads the list back. It needs force for the
// same ones as [Writer.ChangeSNMPCommunity], which also says what else to know. The
// communities after it move up by one, so a Position from before is another one then.
func (w *Writer) RemoveSNMPCommunity(ctx context.Context, ref model.SNMPCommunityRef, force bool) (model.SNMPCommunityResult, error) {
	var none model.SNMPCommunityResult
	list, _, before, err := w.chooseCommunity(ctx, ref)
	if err != nil {
		return none, err
	}
	if err := access.RefuseWithoutForce(before, nil, w.couldLockOut(list, before, nil)); err != nil && !force {
		return none, err
	}
	if err := ctx.Err(); err != nil {
		return none, fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	ctx, cancel := finishSNMPAccess(ctx)
	defer cancel()
	change := &communityChange{name: before.Name, before: &before, list: list, backend: CarriedBy(w.session)}
	_, after, err := w.communityStep(ctx, "removing the community", change, [][2]string{communityCmd(before.Name, true, "")},
		func(c *model.SNMPCommunity) bool { return c == nil })
	if err != nil {
		return none, err
	}
	return w.communityResult(change, nil, after), nil
}

// chooseCommunity reads the list and finds the community that ref names, if its name can be
// typed.
func (w *Writer) chooseCommunity(ctx context.Context, ref model.SNMPCommunityRef) (list []model.SNMPCommunity, unknown unknownWords, c model.SNMPCommunity, err error) {
	if err := access.CheckRef(ref); err != nil {
		return nil, nil, c, err
	}
	if list, unknown, err = w.reader.snmpCommunities(ctx); err != nil {
		return nil, nil, c, fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	if c, err = access.Choose(list, ref, "The SNMP backend is another way"); err != nil {
		return nil, nil, c, err
	}
	if maskedName(c) {
		return nil, nil, c, errMasked(fmt.Sprintf("the command needs the one of position %d", c.Position))
	}
	return list, unknown, c, checkTypedName(c.Name)
}

// couldLockOut says why a change can take the access over SNMP from somebody. after is nil
// for a removal.
func (w *Writer) couldLockOut(list []model.SNMPCommunity, c model.SNMPCommunity, after *model.SNMPCommunity) []string {
	if !access.MayBeUsed(c) {
		return nil
	}
	var why []string
	if w.usesCommunity != nil {
		if uses := w.usesCommunity(c.Name); uses == nil {
			why = append(why, "it is not known whether this program itself uses it over SNMP")
		} else if *uses {
			why = append(why, "this program itself uses it over SNMP")
		}
	}
	if access.LastWriter(list, c, after) {
		is := "is"
		if !c.Known() {
			is = "may be"
		}
		why = append(why, "it "+is+" the last one with write access")
	}
	return why
}

// communityResult is the result of c, after which the switch has list.
func (w *Writer) communityResult(c *communityChange, now *model.SNMPCommunity, list []model.SNMPCommunity) model.SNMPCommunityResult {
	r := model.SNMPCommunityResult{Before: c.before, After: now, Changed: true}
	if now != nil {
		r.Warnings = access.OpenWarnings(*now)
		if access.WritesForMore(c.before, *now) {
			r.Warnings = append(r.Warnings, fmt.Sprintf("the community at position %d is read-write, and addresses can now change the switch with it that could not before", now.Position))
		}
	}
	// A removal moves those after it up.
	others := func(list []model.SNMPCommunity) (out []model.SNMPCommunity) {
		for _, o := range list {
			if !o.Name.Is(c.name) {
				o.Position = 0
				out = append(out, o)
			}
		}
		return out
	}
	if now == nil && c.before.Position <= len(list) {
		r.Warnings = append(r.Warnings, "the communities after it have moved up by one position. Look with get_snmp_access before you change or remove another one")
	}
	if !slices.EqualFunc(others(c.list), others(list), access.Same) {
		r.Warnings = append(r.Warnings, "the rest of the list changed too, by this or by somebody else, so look at it with get_snmp_access")
	}
	if c.backend == model.BackendTelnet {
		r.Warnings = append(r.Warnings, "the name of the community crossed the network without encryption, as telnet has none, and so did the names of the others when the list was read")
	}
	r.Warnings = append(r.Warnings,
		"by its manual the switch logs every command by default, so the name of the community can be in its log now, and at its syslog servers, to which it went without encryption",
		"the change is not saved. save_config saves it, with the backend ssh, telnet or console. Until it is saved, a restart of the switch should undo it, which nobody has tried",
		"these commands come from NETGEAR's manual, and nobody has tried them on a real switch")
	return r
}

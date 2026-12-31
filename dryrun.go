package netgearswitch

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// DryRun returns the error with which write is refused before anything is sent to the
// switch, or nil. write makes one change, on the Switch and with the context that it gets:
//
//	err := sw.DryRun(ctx, func(ctx context.Context, sw *Switch) error {
//		return sw.CreateVlan(ctx, 5000, "x", Write{})
//	})
//
// That Switch is like s, but it stops write at the first request, connection or password
// that write needs. So the checks, their order and the texts are those of the change
// itself. No connection is opened, no password or write community is looked up, and s is
// not changed.
//
// nil means only that this library does not refuse the change by itself. Whatever depends
// on the switch is not checked: a port that a web page has to list, a VLAN that has to
// exist, a trunk or LAG member that needs Force, a password that is missing or wrong. Nor
// is anything checked over a backend from [RegisterWriteBackend], whose code could
// connect by itself, or that a client from [WithNSDPClient] can write, which the change
// itself refuses if it can only read.
func (s *Switch) DryRun(ctx context.Context, write func(context.Context, *Switch) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx) // so that nothing waits or tries again after the stop
	defer cancel()
	t := &trial{cancel: cancel}
	if err := write(ctx, s.onTrial(t)); !t.stopped.Load() {
		return err
	}
	return nil
}

// errDryRun is what a write gets in place of its first request.
var errDryRun = errors.New("this is a dry run, so nothing was sent")

// trial is one call of [Switch.DryRun].
type trial struct {
	cancel  context.CancelFunc
	stopped atomic.Bool
}

// stop ends the trial: from here on the write needs the switch or a secret.
func (t *trial) stop() error {
	t.stopped.Store(true)
	t.cancel()
	return errDryRun
}

// onTrial returns a Switch with the settings of s that reaches neither the switch nor a
// secret.
func (s *Switch) onTrial(t *trial) *Switch {
	secret := func() *resolveOnce { return newResolveOnce(func() (*string, error) { return nil, t.stop() }) }
	web := newLazyHTTPSession(func() (webui.Session, error) { return nil, t.stop() })
	out := &Switch{
		trial: t,

		model: s.model, host: s.host, backend: s.backend, protectedPorts: s.protectedPorts,
		nsdpInterface: s.nsdpInterface, nsdpOptions: s.nsdpOptions,
		https: s.https, httpsPort: s.httpsPort,
		cliUsername: s.cliUsername, sshPort: s.sshPort, telnetPort: s.telnetPort,
		console: s.console, useOpenConsole: s.useOpenConsole,
		sshHostKeys: s.sshHostKeys, sshHostKeyList: s.sshHostKeyList,
		httpsCertificates: s.httpsCertificates, httpsCertificateList: s.httpsCertificateList,

		snmpClient: trialSNMP{t}, snmpWriteClient: trialSNMP{t},
		snmpWriteCommunity: secret(), nsdpPassword: newResolveOnce(func() (*string, error) { return new(string), nil }),
		httpPassword: secret(), cliPassword: secret(),
		httpSessionCache: web,
		// No stop: a certificate that cannot be read beforehand does not end an upload.
		readCertificate: func(context.Context) (model.PresentedCertificate, error) {
			return model.PresentedCertificate{}, errDryRun
		},
		openCLISession: func(context.Context, *Switch, cliTransportKind) (fastpath.Session, error) { return nil, t.stop() },

		cliSessionCache: make(map[cliTransportKind]*lazyCLISession),
		cliTurn:         make(chan struct{}, 1),
		readerCache:     make(map[model.Backend]BackendReader),
		writerCache:     make(map[model.Backend]BackendWriter),
	}
	if s.httpClient != nil {
		out.httpClient = web
	}
	if s.cliClient != nil {
		session := newLazyCLISession(func(context.Context) (fastpath.Session, error) { return nil, t.stop() })
		session.carrier = fastpath.CarriedBy(s.cliClient)
		out.cliClient = session
	}
	if s.nsdpClient != nil {
		out.nsdpClient = trialNSDP{t}
	}
	return out
}

type trialSNMP struct{ *trial }

var _ snmp.CommunityUser = trialSNMP{}

func (t trialSNMP) Get(context.Context, []string) ([]snmp.Row, error) { return nil, t.stop() }
func (t trialSNMP) Walk(context.Context, string) ([]snmp.Row, error)  { return nil, t.stop() }
func (t trialSNMP) Set(context.Context, snmp.SetVarbind) error        { return t.stop() }
func (t trialSNMP) SetMany(context.Context, []snmp.SetVarbind) error  { return t.stop() }

// UsesCommunity cannot tell without looking the community up.
func (t trialSNMP) UsesCommunity(model.SNMPCommunityName) bool {
	_ = t.stop()
	return false
}

type trialNSDP struct{ *trial }

func (t trialNSDP) Read(context.Context, []nsdp.Tag) (*nsdp.Packet, error) { return nil, t.stop() }
func (t trialNSDP) Write(context.Context, []nsdp.TLVEntry, string) (*nsdp.Packet, error) {
	return nil, t.stop()
}

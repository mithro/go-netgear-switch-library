//go:build crosslang

package crosslang

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

const (
	fakeCommunity = "crosslang-community"
	fakePassword  = "crosslang-password"
	// writes over NSDP are checked against the password in the fake's state.
	fakeNSDPPassword = "password"
)

// fake is one virtual switch, from either library, serving one backend at the
// port a real switch does, on a loopback address of its own.
type fake struct {
	lang    string // "Go" or "Python"
	host    string
	model   *model.SwitchModel
	backend model.Backend
	// goState is the Go fake's live state.
	goState *virtual.State
	// worker and id name the Python fake.
	worker *worker
	id     int
	// pristine is state() before anything was written.
	pristine string
	closers  []func()
}

func (f *fake) close() {
	for _, fn := range slices.Backward(f.closers) {
		fn()
	}
}

// useFake is a freshly seeded fake for the rest of t. A fake that is as good as
// new afterwards serves again, since starting one is most of the cost of a case.
func (w *worker) useFake(t *testing.T, lang string, m *model.SwitchModel, backend model.Backend) *fake {
	t.Helper()
	if want := m.Key + "/" + string(backend); w.idleFor != want {
		w.closeIdle()
		w.idleFor = want
	}
	var f *fake
	if idle := w.idle[lang]; len(idle) > 0 {
		f, w.idle[lang] = idle[len(idle)-1], idle[:len(idle)-1]
	} else {
		if lang == "Go" {
			f = startGoFake(t, m, backend)
		} else {
			f = startPythonFake(t, w, m, backend)
		}
		f.pristine = f.state(t)
	}
	t.Cleanup(func() {
		if f.renew(t) {
			w.idle[lang] = append(w.idle[lang], f)
		} else {
			f.close()
		}
	})
	return f
}

// renew reports whether f is as it was when it started.
func (f *fake) renew(t *testing.T) bool {
	t.Helper()
	switch f.backend {
	case model.BackendHTTP, model.BackendNSDP:
		return false // these keep sessions and salts outside the state, and start fast
	}
	f.reset(t)
	return f.state(t) == f.pristine
}

// seedState is what a fake starts with: the library's seed, with something added
// for each write to act on where the seed has nothing. The worker's furnish()
// does the same to Python's.
//
// It has the switchport defaults of an M4300 already: the fake fills them in when
// it is first read, and a library that refuses before it reads anything would
// seem to leave another state than one that does not.
func seedState(modelKey string) *virtual.State {
	st := virtual.BuildState(modelKey)
	st.SNMPCommunities = []virtual.SNMPCommunitySim{{Index: 1, Name: fakeCommunity, Address: "0.0.0.0", Mask: "0.0.0.0", Access: 2, Status: 1}}
	if len(st.Syslog.Collectors) == 0 {
		st.Syslog.Collectors = []virtual.SyslogCollectorSim{{Host: "192.0.2.200", Port: 514, Severity: 6, Status: 1, Index: 1}}
	}
	if len(st.Ports) == 0 {
		for p := 1; p <= 4; p++ {
			st.Ports[p] = virtual.NewPortSim(fmt.Sprintf("0/%d", p), true, true, 1000)
			st.Pvids[p] = 1
		}
		all := map[int]bool{1: true, 2: true, 3: true, 4: true}
		st.Vlans[1] = &virtual.VlanSim{Name: "default", Member: all, Untagged: maps.Clone(all)}
		st.Vlans[2] = &virtual.VlanSim{Name: "two", Member: map[int]bool{3: true}, Untagged: map[int]bool{}}
	}
	st.OIDMap()
	return st
}

// reset seeds a fake again while it runs. Restarting one costs more, and drops
// the connections to it.
func (f *fake) reset(t *testing.T) {
	t.Helper()
	if f.goState == nil {
		f.worker.must(t, "reset", map[string]any{"fake": f.id}, nil)
		return
	}
	v, fresh := reflect.ValueOf(f.goState).Elem(), reflect.ValueOf(seedState(f.model.Key)).Elem()
	f.goState.LockState()
	defer f.goState.UnlockState()
	for i := range v.NumField() {
		if v.Type().Field(i).IsExported() {
			v.Field(i).Set(fresh.Field(i))
		}
	}
}

// refresh makes a Go fake as good as new. An HTTP or NSDP one gets another
// address: a program that is being started just then can hold the old listener
// for a moment after it is closed.
func (f *fake) refresh(t *testing.T) {
	t.Helper()
	switch f.backend {
	case model.BackendHTTP, model.BackendNSDP: // see renew
		f.close()
		*f = *startGoFake(t, f.model, f.backend)
	default:
		f.reset(t)
	}
}

func (w *worker) closeIdle() {
	for _, fakes := range w.idle {
		for _, f := range fakes {
			f.close()
		}
	}
	w.idle = map[string][]*fake{}
}

var fakeCount atomic.Int64

func nextHost() (string, int) {
	n := int(fakeCount.Add(1))
	return fmt.Sprintf("127.77.%d.%d", n/250, n%250+1), n
}

// password is what the backend under test accepts.
func (f *fake) password() string {
	if f.backend == model.BackendNSDP {
		return fakeNSDPPassword
	}
	return fakePassword
}

// startGoFake serves only backend, so that a library which dials another one
// than it was asked for finds nothing there.
func startGoFake(t *testing.T, m *model.SwitchModel, backend model.Backend) *fake {
	t.Helper()
	host, _ := nextHost()
	f := &fake{lang: "Go", host: host, model: m, backend: backend, goState: seedState(m.Key)}
	type face interface {
		Start() (int, error)
		Stop() error
	}
	var srv face
	proxyPort := 0
	secure := false
	switch backend {
	case model.BackendSNMP:
		s := virtual.NewSnmpFace(virtual.NewMibView(f.goState), fakeCommunity, host)
		s.SetPort(161)
		srv = s
	case model.BackendNSDP:
		s := virtual.NewNsdpFace(f.goState, host)
		s.SetPort(63322)
		srv = s
	case model.BackendHTTP:
		spec, err := webui.HTTPSpec(m)
		if err != nil {
			t.Fatal(err)
		}
		s := virtual.NewHTTPFace(f.goState, spec, fakePassword, host)
		if spec.Secure {
			proxyPort, secure = webPort(spec), true
		} else {
			s.SetPort(webPort(spec))
		}
		srv = s
	case model.BackendSSH, model.BackendTelnet:
		spec, err := fastpath.CLISpec(m)
		if err != nil {
			t.Fatal(err)
		}
		if backend == model.BackendSSH {
			srv, proxyPort = virtual.NewSSHFace(f.goState, spec, cliUsername, fakePassword, host), 22
		} else {
			srv, proxyPort = virtual.NewTelnetFace(f.goState, spec, cliUsername, fakePassword, host), spec.TelnetPort
		}
	default:
		t.Fatalf("no Go fake for backend %s", backend)
	}
	port, err := srv.Start()
	if err != nil {
		t.Fatalf("Go fake %s/%s: %v", m.Key, backend, err)
	}
	f.closers = append(f.closers, func() { _ = srv.Stop() })
	if proxyPort != 0 {
		f.closers = append(f.closers, startProxy(t, host, proxyPort, port, secure))
	}
	if !secure {
		startHTTPS(t, f)
	}
	return f
}

// startHTTPS starts the HTTPS server of a Go fake, which shows what an upload did to
// the certificate. Python's fake has none.
func startHTTPS(t *testing.T, f *fake) {
	t.Helper()
	spec, err := webui.HTTPSpec(f.model)
	if err != nil {
		return // a model without a web UI
	}
	srv, err := virtual.NewHTTPSFace(virtual.NewHTTPFace(f.goState, spec, fakePassword, f.host), f.model.Key)
	if errors.Is(err, model.ErrUnsupportedCapability) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	srv.SetPort(443)
	if spec.Secure {
		srv.SetPort(webPort(spec))
	}
	if _, err := srv.Start(); err != nil {
		t.Fatalf("Go fake %s/https: %v", f.model.Key, err)
	}
	f.closers = append(f.closers, func() { _ = srv.Stop() })
}

// startPythonFake runs inside w.
func startPythonFake(t *testing.T, w *worker, m *model.SwitchModel, backend model.Backend) *fake {
	t.Helper()
	return startPythonFakeWith(t, w, m, backend, nil)
}

// startPythonFakeWith adds options to worker.py's start.
func startPythonFakeWith(t *testing.T, w *worker, m *model.SwitchModel, backend model.Backend, options map[string]any) *fake {
	t.Helper()
	host, id := nextHost()
	f := &fake{lang: "Python", host: host, model: m, backend: backend, worker: w, id: id}
	port, proxyPort := 0, 0
	switch backend {
	case model.BackendSNMP:
		port = 161
	case model.BackendNSDP:
		port = 63322
	case model.BackendHTTP:
		spec, err := webui.HTTPSpec(m)
		if err != nil {
			t.Fatal(err)
		}
		if spec.Secure {
			proxyPort = webPort(spec)
		} else {
			port = webPort(spec)
		}
	case model.BackendSSH:
		port = 22
	case model.BackendTelnet:
		spec, err := fastpath.CLISpec(m)
		if err != nil {
			t.Fatal(err)
		}
		port = spec.TelnetPort
	}
	var started struct {
		Port int `json:"port"`
	}
	args := map[string]any{
		"model": m.Key, "backend": backend, "fake": id, "host": host, "port": port,
		"community": fakeCommunity, "password": fakePassword,
	}
	maps.Copy(args, options)
	w.must(t, "start", args, &started)
	f.closers = append(f.closers, func() { _ = w.request("stop", map[string]any{"fake": id}, nil) })
	if proxyPort != 0 {
		f.closers = append(f.closers, startProxy(t, host, proxyPort, started.Port, true))
	}
	return f
}

func webPort(spec *webui.HTTPModelSpec) int {
	switch {
	case spec.WebPort != nil:
		return *spec.WebPort
	case spec.Secure:
		return 443
	}
	return 80
}

// state is everything the fake holds, as comparable text. Only fakes of one
// language compare with each other: the two keep their state differently.
func (f *fake) state(t *testing.T) string {
	t.Helper()
	if f.goState != nil {
		return f.anonymous(canonicalGo(f.exportedFields()))
	}
	var raw json.RawMessage
	f.worker.must(t, "state", map[string]any{"fake": f.id}, &raw)
	text, err := canonicalJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	return f.anonymous(text)
}

// anonymous removes the fake's own address, which some writes store.
func (f *fake) anonymous(text string) string {
	return strings.NewReplacer(f.host, "HOST", strings.ReplaceAll(f.host, ".", "-"), "HOST").Replace(text)
}

// exportedFields copies the exported fields of a state into a map: its private
// ones are locks and callbacks.
func (f *fake) exportedFields() map[string]any {
	f.goState.LockState()
	defer f.goState.UnlockState()
	v := reflect.ValueOf(f.goState).Elem()
	out := map[string]any{}
	for i := range v.NumField() {
		// PDUEgressWrites is the bookkeeping of the last SET, not state.
		if field := v.Type().Field(i); field.IsExported() && field.Name != "PDUEgressWrites" {
			out[field.Name] = v.Field(i).Interface()
		}
	}
	out["SaveConfig"] = f.goState.SaveConfig.Requests
	if f.backend != model.BackendHTTP || !webui.HTTPSpecs[f.model.Key].LoginSavesConfig {
		// Otherwise it changes with each login, which says nothing of the write.
		out["Unsaved"] = f.goState.Unsaved()
	}
	return out
}

// tlsConfig has the kind of certificate a switch has: self-signed.
var tlsConfig = sync.OnceValues(func() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{ //nolint:gosec // a loopback test server
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}, nil
})

// startProxy forwards host:from to host:to, for faces that cannot be told which
// port to listen on, or that serve plain HTTP where the switch serves HTTPS.
func startProxy(t *testing.T, host string, from, to int, secure bool) (stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(from)))
	if err != nil {
		t.Fatal(err)
	}
	if secure {
		cfg, err := tlsConfig()
		if err != nil {
			t.Fatal(err)
		}
		ln = tls.NewListener(ln, cfg)
	}
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = in.Close() }()
				out, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(to)))
				if err != nil {
					return
				}
				defer func() { _ = out.Close() }()
				go func() {
					_, _ = io.Copy(out, in)
					_ = out.(*net.TCPConn).CloseWrite()
				}()
				_, _ = io.Copy(in, out)
			}()
		}
	}()
	return func() { _ = ln.Close() }
}

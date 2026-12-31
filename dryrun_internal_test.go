package netgearswitch

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
)

// Every field of a Switch is either a setting that a dry run has too, or something that
// could reach the switch or a secret, which it must not have. A new field has to be put
// into one of the two, and into onTrial.
func TestADryRunHasEverySetting(t *testing.T) {
	settings := map[string]bool{
		"model": true, "host": true, "backend": true, "protectedPorts": true, "nsdpInterface": true, "nsdpOptions": true,
		"https": true, "httpsPort": true, "cliUsername": true, "sshPort": true, "telnetPort": true, "console": true, "useOpenConsole": true,
		"sshHostKeys": true, "sshHostKeyList": true, "httpsCertificates": true, "httpsCertificateList": true,
	}
	replaced := map[string]bool{
		"trial": true, "snmpClient": true, "snmpCommunity": true, "snmpWriteCommunity": true, "snmpWriteClient": true, "nsdpClient": true,
		"nsdpPassword": true, "httpPassword": true, "httpClient": true, "httpSessionMu": true, "httpSessionCache": true, "cliClient": true,
		"cliPassword": true, "cliSessionMu": true, "cliSessionCache": true, "readCertificate": true, "openCLISession": true, "cliTurn": true,
		"mu": true, "readerCache": true, "writerCache": true,
	}
	m, err := model.GetModel("m4300-16x")
	if err != nil {
		t.Fatal(err)
	}
	pin := "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	sw, err := New(m, "192.0.2.1", WithBackend(model.BackendHTTP), WithProtectedPorts(1), WithNSDPInterface("eth0"), WithHTTPS(true),
		WithHTTPSPort(444), WithSSHPort(23), WithTelnetPort(24), WithConsole("/dev/ttyS0", 9600), WithOpenConsoleSession(),
		WithSNMPCommunity("c"), WithSNMPWriteCommunityResolver(func() (*string, error) { return nil, nil }), WithHTTPPassword("p"), WithCLIPassword("p"), WithNSDPPassword("p"),
		WithSSHHostKey(pin), WithHTTPSCertificate(strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatal(err)
	}
	sw.nsdpOptions = []nsdp.Option{nsdp.WithClientPort(1)}
	sw.httpSessionCache = newLazyHTTPSession(nil) // as after a read
	from, to := reflect.ValueOf(sw).Elem(), reflect.ValueOf(sw.onTrial(&trial{cancel: func() {}})).Elem()
	for i := range from.NumField() {
		name := from.Type().Field(i).Name
		if settings[name] == replaced[name] {
			t.Errorf("%s: put it into one of the two lists, and into onTrial", name)
		}
		a, b := from.Field(i), to.Field(i)
		if !settings[name] {
			switch a.Kind() {
			case reflect.Pointer, reflect.Func, reflect.Chan, reflect.Map:
				if !a.IsNil() && a.Pointer() == b.Pointer() {
					t.Errorf("%s: a dry run has the one of the Switch itself", name)
				}
			}
			continue
		}
		same := false
		if a.Kind() == reflect.Slice {
			same = a.Pointer() == b.Pointer() && a.Len() == b.Len()
		} else {
			same = a.Equal(b)
		}
		if a.IsZero() || !same {
			t.Errorf("%s: a dry run has %v in place of %v", name, b, a)
		}
	}
}

// Nobody knows what the code of a registered backend does when it is made, so a dry run
// does not call it.
func TestADryRunLeavesRegisteredBackendsAlone(t *testing.T) {
	sw := newTestSwitch(t, fakeModel("fake", model.BackendSNMP))
	withRegisteredBackend(t, model.BackendSNMP, func(*Switch) (BackendReader, error) {
		t.Error("the reader was made")
		return &fakeReader{}, nil
	})
	withRegisteredWriteBackend(t, model.BackendSNMP, func(*Switch) (BackendWriter, error) {
		t.Error("the writer was made")
		return &fakeWriter{}, nil
	})
	for what, call := range map[string]func(context.Context, *Switch) error{
		"write": func(ctx context.Context, sw *Switch) error { return sw.SetPoE(ctx, 1, true, Write{}) },
		"read":  func(ctx context.Context, sw *Switch) error { _, err := sw.GetPorts(ctx); return err },
	} {
		if err := sw.DryRun(t.Context(), call); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// The NSDP client of a dry run is one that sends nothing, also if the caller gave none.
func TestADryRunHasItsOwnNSDPClient(t *testing.T) {
	sw := newTestSwitch(t, fakeModel("fake", model.BackendNSDP))
	stopped := &trial{cancel: func() {}}
	client, err := buildNSDPClient(sw.onTrial(stopped))
	if got, ok := client.(trialNSDP); err != nil || !ok || got.trial != stopped {
		t.Errorf("got a %T, %v", client, err)
	}
	if client, err := buildNSDPClient(sw); err != nil || client == nil {
		t.Errorf("the change itself got a %T, %v", client, err)
	} else if _, ok := client.(trialNSDP); ok {
		t.Error("the change itself got the client of a dry run")
	}
}

package netgearswitch_test

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
)

var (
	// sameInOtherWords has the reasons of the table that hold for many cells, with what
	// the error of the backend, which has words of its own, must say then.
	sameInOtherWords = map[*regexp.Regexp]*regexp.Regexp{
		regexp.MustCompile(`has no PSE ports`):                                               regexp.MustCompile(`no (web )?PoE|no PSE ports`),
		regexp.MustCompile(`is served only over|knows no web page|has no MAC/FDB table tag`): regexp.MustCompile(``),
	}
	// advice is a backend that an error sends the reader to.
	advice = regexp.MustCompile(`(?i)\buse the (\w+) backend|\bthe (command line) can|\b(?:the|a) (CLI) backend`)
)

// What the table refuses, the library refuses for the same reason, and an error
// that names another backend names one that does it.
func TestRefusalsAsTheTableSays(t *testing.T) {
	password := func() (*string, error) { return model.Ptr("x"), nil }
	refused, advised := 0, 0
	for _, m := range model.Models() {
		sw, err := netgearswitch.New(m, "127.0.0.1", netgearswitch.WithSNMPCommunity("x"),
			netgearswitch.WithSNMPWriteCommunityResolver(password), netgearswitch.WithNSDPPasswordResolver(password),
			netgearswitch.WithHTTPPasswordResolver(password), netgearswitch.WithCLIPasswordResolver(password))
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range m.Backends {
			for _, op := range capabilities.Operations {
				c := capabilities.For(m, b, op)
				if c.Supported() || !takesBackend(sw, op) {
					continue
				}
				refused++
				cell := m.Key + "/" + string(b) + "/" + op.Name
				err := callOver(sw, b, operationFacadeMethod[op.Name])
				if !errors.Is(err, model.ErrUnsupportedCapability) {
					t.Errorf("%s: %v, and the table says %s", cell, err, c.Reason)
					continue
				}
				if op.Name == "add_syslog_collector" && strings.Contains(err.Error(), "measured") != (m.Key == "m4300-24x") {
					t.Errorf("%s: it was measured on the M4300-24X only: %v", cell, err)
				}
				if !sameReason(err.Error(), c.Reason) {
					t.Errorf("%s: the library says\n%v\nand the table\n%s", cell, err, c.Reason)
				}
				for _, to := range advice.FindAllStringSubmatch(err.Error(), -1) {
					advised++
					other := model.Backend(strings.ToLower(to[1]))
					if to[2] != "" || to[3] != "" {
						other = model.BackendTelnet
					}
					if !capabilities.For(m, other, op).Supported() {
						t.Errorf("%s points to %s, which does not do it: %v", cell, other, err)
					}
				}
			}
		}
	}
	if refused < 200 || advised < 10 {
		t.Errorf("only %d refusals and %d pointers were compared", refused, advised)
	}
}

func sameReason(err, reason string) bool {
	if strings.Contains(err, reason) {
		return true
	}
	for general, says := range sameInOtherWords {
		if general.MatchString(reason) {
			return says.MatchString(err)
		}
	}
	return false
}

// takesBackend is false for the operations that have one way only: the certificate
// uploads and nsdp_device.
func takesBackend(sw *netgearswitch.Switch, op capabilities.Operation) bool {
	in := reflect.ValueOf(sw).MethodByName(operationFacadeMethod[op.Name]).Type()
	for i := range in.NumIn() {
		if t := in.In(i); t == reflect.TypeFor[netgearswitch.Write]() || t == reflect.TypeFor[[]netgearswitch.ReadOption]() {
			return true
		}
	}
	return false
}

// callOver calls a method of the facade over one backend, with arguments that any switch takes.
func callOver(sw *netgearswitch.Switch, b model.Backend, method string) error {
	call := reflect.ValueOf(sw).MethodByName(method)
	args := []reflect.Value{reflect.ValueOf(context.Background())}
	for i := 1; i < call.Type().NumIn(); i++ {
		in := call.Type().In(i)
		var arg any
		switch reflect.Zero(in).Interface().(type) {
		case netgearswitch.Write:
			arg = netgearswitch.Write{Backend: &b, Force: true}
		case []netgearswitch.ReadOption:
			arg = netgearswitch.WithReadBackend(b)
		case []netgearswitch.CycleOption, []netgearswitch.SaveConfigOption:
			continue
		case netgearswitch.PoEConfig:
			arg = netgearswitch.PoEConfig{Priority: model.Ptr(model.PoEPriorityLow)}
		case netgearswitch.PortSpeed:
			arg = netgearswitch.AutoPortSpeed()
		case netgearswitch.VlanMode:
			arg = model.VlanTagged
		case netgearswitch.Service:
			arg = netgearswitch.ServiceHTTP
		case netgearswitch.SNMPCommunityName:
			arg = model.NewSNMPCommunityName("test-new")
		case netgearswitch.SNMPCommunitySettings:
			arg = netgearswitch.SNMPCommunitySettings{Access: model.SNMPReadOnly, AllowFrom: "192.0.2.7"}
		case netgearswitch.SNMPCommunityRef:
			arg = netgearswitch.SNMPCommunityRef{Position: model.Ptr(2)}
		case netgearswitch.SSHKeyType:
			arg = netgearswitch.SSHKeyRSA
		case netgearswitch.SCPHostKey:
			arg = netgearswitch.SCPHostKey{Source: "a@192.0.2.5", File: "/k", PublicKey: publicKey()}
		case int:
			arg = 2
		case bool:
			arg = true
		case string:
			arg = "192.0.2.7"
		}
		args = append(args, reflect.ValueOf(arg))
	}
	out := call.Call(args)
	err, _ := out[len(out)-1].Interface().(error)
	return err
}

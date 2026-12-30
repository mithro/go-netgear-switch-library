package webui_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// A host no URL can be made from is a clear error from every call, on every
// model, not a panic.
func TestHTTPClientRefusesAnUnusableHost(t *testing.T) {
	ctx := context.Background()
	for key, spec := range webui.HTTPSpecs {
		for _, host := range []string{
			"", "127.0.0.1:8161:49152", "::1", "::1:49152", "[::1", "[127.0.0.1:1]", "127.0.0.1:", "127.0.0.1:http",
			"http://127.0.0.1", "127.0.0.1/x", "127.0.0.1?x", "127.0.0.1#x", "a b", "user:hunter2@127.0.0.1",
		} {
			c := webui.NewHTTPClient(host, "password", spec)
			_, getErr := c.GetPage(ctx, "/x")
			_, postErr := c.PostForm(ctx, "/x", nil)
			for _, err := range []error{c.Login(ctx), getErr, postErr} {
				if !errors.Is(err, model.ErrConfig) || strings.Contains(err.Error(), "hunter2") {
					t.Errorf("%s, host %q: err = %v, want ErrConfig without the password", key, host, err)
				}
			}
			if err := c.Close(); err != nil {
				t.Errorf("%s, host %q: Close: %v", key, host, err)
			}
		}
	}
}

// Usable hosts get as far as the network: the closed port, not the host, is at
// fault.
func TestHTTPClientAcceptsUsableHosts(t *testing.T) {
	for _, host := range []string{"127.0.0.1:1", "localhost:1", "[::1]:1"} {
		err := webui.NewHTTPClient(host, "password", webui.HTTPSpecs["m4300-16x"]).Login(context.Background())
		if err == nil || errors.Is(err, model.ErrConfig) || !errors.Is(err, model.ErrHTTP) {
			t.Errorf("host %q: err = %v, want a connection failure", host, err)
		}
	}
}

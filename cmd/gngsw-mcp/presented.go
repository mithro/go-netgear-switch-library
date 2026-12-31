package main

import (
	"context"
	"fmt"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// presentedIn is the input of the tools that show what a switch presents. They
// connect to any address without a login, so the address may come only from the
// inventory of whoever runs the server: with a host or a config argument a client
// could use them to scan ports.
type presentedIn struct {
	Switch string `json:"switch" jsonschema:"name of a switch in the inventory file that $NGSW_INVENTORY names"`
}

const presentedDoc = " Nothing is checked and no login is made: compare the SHA-256 fingerprint with one from a trusted " +
	"source. An error means that nothing is known, NOT that there is none or that the service is off. Takes only the " +
	"name of a switch in the server's own inventory."

func registerPresentedTools(s *mcp.Server, env EnvFunc) {
	registerPresented(s, env, "get_https_certificate",
		"The certificate the switch's HTTPS server presents: names, dates, key size, fingerprint, and warnings about "+
			"what is weak or expired. If it could not be read, get_https_certificate_status can tell on the GSM7252PS and M4300 whether there "+
			"is one and whether HTTPS is on.", (*netgearswitch.Switch).GetHTTPSCertificate)
	registerPresented(s, env, "get_ssh_host_key",
		"The host key the switch's SSH server presents: type, size and fingerprint.",
		(*netgearswitch.Switch).GetSSHHostKey)
}

func registerPresented[T any](s *mcp.Server, env EnvFunc, name, description string, get func(*netgearswitch.Switch, context.Context) (T, error)) {
	addTool(s, &mcp.Tool{Name: name, Description: description + presentedDoc},
		func(ctx context.Context, _ *mcp.CallToolRequest, in presentedIn) (*mcp.CallToolResult, any, error) {
			config, _ := env(inventoryEnvVar)
			if config == "" {
				return nil, nil, fmt.Errorf("this tool reads only switches of the server's own inventory, and the server was started without $%s: %w",
					inventoryEnvVar, model.ErrConfig)
			}
			if in.Switch == "" {
				return nil, nil, fmt.Errorf("`switch` must be the name of a switch in the inventory: %w", model.ErrConfig)
			}
			sw, err := newSwitch(resolve.Params{Switch: in.Switch, Config: config, NoCredentials: true}, resolve.WithEnv(env))
			if err != nil {
				return nil, nil, err
			}
			defer closeSwitch(sw)
			v, opErr := get(sw, ctx)
			return jsonResult(readResult(name, v, opErr))
		})
}

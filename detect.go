// detect.go: DetectModel, the free-function discovery entry point a caller
// uses BEFORE it can construct a Switch at all -- ported from
// src/netgear_switch/sync_api.py's module-level detect_model() (the
// normative source; that repo is read-only from here). Any discrepancy
// between this file and the pinned Python source is a bug in this file. See
// docs/superpowers/plans/2026-07-30-slice-03-dossier-facade.md (D-FAC) §2.11
// -- DetectModel is Identify's pre-construction twin: same
// build-default-or-reuse-injected-client shape, just without a *Switch to
// hang the community/client off of.

package netgearswitch

import (
	"context"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// detectConfig holds DetectModel's resolved options; unexported, mutated
// only via DetectOption functions applied in DetectModel.
type detectConfig struct {
	community *string
	client    snmp.Client
}

// DetectOption configures one [DetectModel] call.
type DetectOption func(*detectConfig)

// WithDetectCommunity sets the SNMP read community. It has no effect together
// with [WithDetectClient].
func WithDetectCommunity(s string) DetectOption {
	return func(c *detectConfig) { c.community = &s }
}

// WithDetectClient makes DetectModel use c instead of opening its own SNMP
// client. The caller keeps ownership of c.
func WithDetectClient(c snmp.Client) DetectOption {
	return func(cfg *detectConfig) { cfg.client = c }
}

// DetectModel asks a switch over SNMP what it is, for a caller that does not
// know the model yet. host may carry a port, as "192.0.2.10:161".
//
// If Key is set in the result, pass it to [GetModel]. It is nil when the switch
// answered but is not a registered model. Without a community or a client the
// call returns an error wrapping [ErrCredential]. Plus switches have no SNMP
// and do not answer.
func DetectModel(ctx context.Context, host string, opts ...DetectOption) (model.DetectedModel, error) {
	if err := ctx.Err(); err != nil {
		return model.DetectedModel{}, err
	}
	if err := model.CheckHost(host); err != nil {
		return model.DetectedModel{}, err
	}

	var cfg detectConfig
	for _, opt := range opts {
		opt(&cfg)
	}

	client := cfg.client
	if client == nil {
		community, err := requireSNMPCommunity(host, cfg.community)
		if err != nil {
			return model.DetectedModel{}, err
		}
		client = snmp.NewGoSNMPClient(host, community)
	}
	return snmp.ReadSystemInfo(ctx, client)
}

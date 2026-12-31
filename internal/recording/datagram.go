package recording

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// maxRows is a limit for one table. The largest expected has some 2500.
const maxRows = 10000

// SNMPReader is the part of [snmp.GoSNMPClient] that sends only GET and GETNEXT.
type SNMPReader interface {
	// Get sends one GET.
	Get(ctx context.Context, oids []string) ([]snmp.Row, error)
	// WalkNext sends one GETNEXT for each row.
	WalkNext(ctx context.Context, baseOID string, each func(snmp.Row) error) error
}

// snmpGuard refuses every OID that this package may not read, whatever the plan says.
type snmpGuard struct{ client SNMPReader }

func (g snmpGuard) check(oid string) error {
	if !allowedOID(oid) {
		return fmt.Errorf("%w: the guard refused the OID %s, which is not in the list", ErrTrouble, oid)
	}
	return nil
}

func (g snmpGuard) Get(ctx context.Context, oids []string) ([]snmp.Row, error) {
	for _, oid := range oids {
		if err := g.check(oid); err != nil {
			return nil, err
		}
	}
	return g.client.Get(ctx, oids)
}

func (g snmpGuard) WalkNext(ctx context.Context, baseOID string, each func(snmp.Row) error) error {
	if err := g.check(baseOID); err != nil {
		return err
	}
	return g.client.WalkNext(ctx, baseOID, each)
}

// Table is what a switch has below one OID.
type Table struct {
	OID  string     // of the table
	Rows []snmp.Row // in the order of the switch
	Cut  bool       // at maxRows
}

var errEnough = errors.New("enough rows")

// SNMP reads the tables and values of plan. After an error it returns what it has.
func SNMP(ctx context.Context, client SNMPReader, plan Plan, timing Timing) ([]Table, error) {
	guard := snmpGuard{client}
	var out []Table
	for i, oid := range slices.Concat(plan.Tables, plan.Values) {
		if i > 0 {
			if err := Wait(ctx, timing.Pause); err != nil {
				return out, err
			}
		}
		table, err := Table{OID: oid}, error(nil)
		if i >= len(plan.Tables) {
			table.Rows, err = guard.Get(ctx, []string{oid})
			if err != nil && strings.Contains(err.Error(), "absent OID") {
				err = nil // the switch answered that it has none
			}
		} else {
			err = guard.WalkNext(ctx, oid, func(row snmp.Row) error {
				if len(table.Rows) == maxRows {
					return errEnough
				}
				table.Rows = append(table.Rows, row)
				return Wait(ctx, timing.Row)
			})
			if errors.Is(err, errEnough) {
				table.Cut, err = true, nil
			}
		}
		out = append(out, table)
		if err != nil {
			return out, fmt.Errorf("%w: %w", ErrTrouble, err)
		}
	}
	return out, nil
}

// NSDP sends the one read of plan. client cannot write.
func NSDP(ctx context.Context, client nsdp.Client, plan Plan) (*nsdp.Packet, error) {
	for _, tag := range plan.Tags {
		if !slices.Contains(tags, tag) {
			return nil, fmt.Errorf("%w: the guard refused the NSDP tag %04x, which is not in the list", ErrTrouble, uint16(tag))
		}
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	reply, err := client.Read(ctx, plan.Tags)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTrouble, err)
	}
	return reply, nil
}

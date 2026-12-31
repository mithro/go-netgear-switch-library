package webui

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/poe"
	"github.com/mithro/go-netgear-switch-library/model"
)

// goaheadPoELimitReason is why the power limit of a gs728tpp cannot be set.
const goaheadPoELimitReason = "its page takes a power limit of 0 to 30000 without a unit, " +
	"where the manual says up to 15400 mW, so what a value would do is not known"

// SetPoEConfig changes the PoE configuration of port. Supported by gs305ep,
// gsm7228ps, gsm7252ps and m4300-16x, and by gs728tpp for the priority alone.
//
// None of this was ever tried on a real switch. On the three managed models it is
// the request that switches PoE on and off, which was, with other values from the
// lists of the captured page. On the gs728tpp the priorities are the page's own,
// and it is assumed that a request may name the priority alone, as it may name on
// or off. On the gs305ep the request and its numbers are those of the ntgrrc
// project; see also [Writer.SetPoE].
//
// A power limit is 3000 mW to the most that the port can deliver, in steps of
// 100 mW on the gs305ep and of 10 mW on the m4300-16x, and needs the limit type
// user. A value that the switch does not offer gives an error wrapping
// [model.ErrUnsupportedCapability], and one that makes no sense [model.ErrConfig];
// nothing is sent then. A protected port needs force for every change. On the three
// managed models so does a new limit below what the port delivers now, and a change to
// the mode 802.3af ("Disable" on the gsm7252ps) if that is more than 15.4 W. The page of the gs305ep with
// the settings does not show the power, so there nothing warns.
//
// The request is sent once. Afterwards the port must have the new settings and the
// others as before, or the error is a [model.WriteVerificationError]. Whether the
// switch takes the power off the port for a moment is not known.
func (w *Writer) SetPoEConfig(ctx context.Context, port int, c model.PoEConfig, force bool) error {
	path := w.spec.PoEConfigPath
	if isGoAheadDialect(w.spec) {
		path = w.spec.PoEStatusPath // it has no page of its own for the configuration
	}
	path, err := requirePath(w.model.Key, path, "web PoE config")
	if err != nil {
		return err
	}
	if err := poe.CheckChange(c); err != nil {
		return err
	}
	var goaheadPriority string
	if isGoAheadDialect(w.spec) {
		if goaheadPriority, err = goaheadPoEConfig(w.model, c); err != nil {
			return err
		}
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	if w.spec.HTMLDialect == HTMLDialectStandard {
		return w.changeGS305EPPoE(ctx, path, port, nil, c)
	}
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	before, err := w.poeConfig(html, port)
	if err != nil {
		return err
	}
	if isGoAheadDialect(w.spec) {
		err = w.goaheadWrite(ctx, poePriorityBody(portInterfaceName(port), goaheadPriority), fmt.Sprintf("the PoE priority of port %d", port))
	} else {
		err = w.applyXUIPoEConfig(ctx, path, html, c, before, force)
	}
	if err != nil {
		return err
	}
	if html, err = w.session.GetPage(ctx, path); err != nil {
		return errUnverified(fmt.Sprintf("PoE port %d", port), err)
	}
	after, err := w.poeConfig(html, port)
	if err != nil {
		return errUnverified(fmt.Sprintf("PoE port %d", port), err)
	}
	return poe.Verify(c, before, after)
}

// poeConfig reads all of one port from the PoE page.
func (w *Writer) poeConfig(html string, port int) (model.PoEStatus, error) {
	rows, err := poeRows(w.spec, html)
	if err != nil {
		return model.PoEStatus{}, err
	}
	row, err := poeRowOf(rows, port)
	if err != nil {
		return model.PoEStatus{}, err
	}
	s, err := row.State()
	if err != nil {
		return s, err
	}
	return s, row.Others(&s)
}

// goaheadPoEConfig returns the code of the priority in c, the one setting that the
// page of a gs728tpp can change here.
func goaheadPoEConfig(m *model.SwitchModel, c model.PoEConfig) (string, error) {
	if c.PowerLimitMw != nil {
		return "", fmt.Errorf("model %q: %s: %w", m.Key, goaheadPoELimitReason, model.ErrUnsupportedCapability)
	}
	if c != (model.PoEConfig{Priority: c.Priority}) {
		return "", fmt.Errorf("model %q: its page can change only the PoE priority, and has no setting for the power mode, "+
			"limit type or detection type: %w", m.Key, model.ErrUnsupportedCapability)
	}
	return poe.Code("priority", *c.Priority, goaheadPoEPriority)
}

func (w *Writer) applyXUIPoEConfig(ctx context.Context, path, html string, c model.PoEConfig, before model.PoEStatus, force bool) error {
	page := xePoEPages[w.spec.ModelKey] // which poeRows has found
	labels := page.allLabels(html)
	watts := strings.HasSuffix(page.headings[xePoeLimit], "(W)")
	step := 1
	if watts {
		step = 10 // the page has two decimals
	}
	if err := poe.CheckLimit(c, before, step); err != nil {
		return err
	}
	if !force {
		if err := poe.CheckDraw(c, before); err != nil {
			return err
		}
	}
	cells := map[string]string{}
	if err := errors.Join(
		putCode(cells, xePoePriority, "priority", c.Priority, offered(page, xePoePriority, labels, poe.Priority)),
		putCode(cells, xePoeMode, "power mode", c.PowerMode, offered(page, xePoeMode, labels, poe.PowerMode)),
		putCode(cells, xePoeLimitType, "limit type", c.LimitType, offered(page, xePoeLimitType, labels, poe.LimitType)),
		putCode(cells, xePoeDetection, "detection type", c.DetectionType, offered(page, xePoeDetection, nil, poe.DetectionType)),
	); err != nil {
		return err
	}
	if c.PowerLimitMw != nil {
		cells[xePoeLimit] = fmt.Sprint(*c.PowerLimitMw)
		if watts {
			cells[xePoeLimit] = fmt.Sprintf("%d.%02d", *c.PowerLimitMw/1000, *c.PowerLimitMw%1000/10)
		}
	}
	changes := map[string]string{}
	for column, value := range cells {
		changes["v_"+column] = value
	}
	_, err := w.applyXUIPoE(ctx, path, html, before.Port, changes, fmt.Sprintf("the PoE configuration of port %d", before.Port))
	return err
}

// offered returns the choices of a column, each with what [Reader.GetPoE] makes of
// it, so that a value which was read can be written back.
func offered[T ~string](page *xePoEPage, column string, labels map[[2]string]string, read func(string) *T) map[string]T {
	out := map[string]T{}
	for _, value := range page.offers[column] {
		shown, ok := labels[[2]string{column, value}]
		if !ok {
			shown = value
		}
		out[value] = *read(shown)
	}
	return out
}

package recording

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// countingSNMP has rows endless rows below each table.
type countingSNMP struct {
	asked []string
	rows  int
	err   error
}

func (c *countingSNMP) Get(_ context.Context, oids []string) ([]snmp.Row, error) {
	c.asked = append(c.asked, oids...)
	return []snmp.Row{{OID: oids[0], SnmpType: "Integer", Value: 1}}, c.err
}

func (c *countingSNMP) WalkNext(_ context.Context, base string, each func(snmp.Row) error) error {
	c.asked = append(c.asked, base)
	for range c.rows {
		if err := each(snmp.Row{OID: base + ".1", SnmpType: "Integer", Value: 1}); err != nil {
			return err
		}
	}
	return c.err
}

func TestSNMPGuardRefuses(t *testing.T) {
	const vendor = "1.3.6.1.4.1.4526.10"
	for _, oid := range []string{
		"1.3.6.1", "1.3.6.1.2.1", "1.3.6.1.2.1.10", "1.3.6.1.2.1.16.10", "1.3.6.1.2.1.1055", "1.3.6.1.6.3", vendor, vendor + ".1.3", vendor + ".1.3.1", vendor + ".1.20", "",
	} {
		for _, plan := range []Plan{{Tables: []string{oid}}, {Values: []string{oid}}} {
			client := &countingSNMP{}
			if _, err := SNMP(context.Background(), client, plan, quick); !errors.Is(err, ErrTrouble) || len(client.asked) != 0 {
				t.Errorf("%q: asked for %q, %v", oid, client.asked, err)
			}
		}
	}
}

func TestSNMPLimitAndTrouble(t *testing.T) {
	client := &countingSNMP{rows: maxRows + 5}
	timing := quick
	timing.Row = 0
	tables, err := SNMP(context.Background(), client, Plan{Tables: tables[:2]}, timing)
	if err != nil || len(tables) != 2 || len(tables[0].Rows) != maxRows || !tables[0].Cut {
		t.Errorf("%d tables, %v", len(tables), err)
	}
	client = &countingSNMP{rows: 1, err: errors.New("time ran out")}
	tables, err = SNMP(context.Background(), client, Plan{Tables: []string{"1.3.6.1.2.1.1", "1.3.6.1.2.1.26"}}, quick)
	if !errors.Is(err, ErrTrouble) || Harmless(err) || len(client.asked) != 1 || len(tables) != 1 {
		t.Errorf("after an error: %d tables, asked for %q, %v", len(tables), client.asked, err)
	}
}

type countingNSDP struct{ reads int }

func (c *countingNSDP) Read(context.Context, []nsdp.Tag) (*nsdp.Packet, error) {
	c.reads++
	return &nsdp.Packet{}, nil
}

func TestNSDPGuardRefuses(t *testing.T) {
	for _, tag := range []nsdp.Tag{nsdp.TagPassword, nsdp.TagReboot, nsdp.TagFactoryReset} {
		client := &countingNSDP{}
		if _, err := NSDP(context.Background(), client, Plan{Tags: []nsdp.Tag{nsdp.TagModel, tag}}); !errors.Is(err, ErrTrouble) || client.reads != 0 {
			t.Errorf("tag %04x: %d reads, %v", uint16(tag), client.reads, err)
		}
	}
}

type webServer struct{ sent []string }

func (w *webServer) RoundTrip(req *http.Request) (*http.Response, error) {
	w.sent = append(w.sent, req.Method+" "+req.URL.RequestURI())
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("<html>"))}, nil
}

// The guard lets nothing through but what the plan has, and each page once.
func TestWebGuardRefuses(t *testing.T) {
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := webui.HTTPSpec(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []struct {
		method, address string
		listed          bool // in the plan by mistake
	}{
		{"POST", "/page.html", true}, {"PUT", "/page.html", true}, {"DELETE", "/page.html", true}, {"HEAD", "/page.html", true},
		{"GET", "/other.html", false}, {"GET", "/page.html?x=1", false},
		{"GET", "/reboot.cgi", true}, {"GET", "/page.html?action=save", true}, {"GET", "/ports_rw.html", true}, {"GET", "/factory_default.html", true},
	} {
		inner := &webServer{}
		pages := []Page{{Path: "/page.html"}}
		if request.listed {
			pages = append(pages, Page{Path: request.address})
		}
		guard := NewWeb(spec, pages, &Secrets{})
		around := guard.Around(inner)
		guard.enter(webPages)
		send := func(method, address string) error {
			req, err := http.NewRequestWithContext(context.Background(), method, "http://192.0.2.1"+address, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := around.RoundTrip(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			return err
		}
		if err := send(request.method, request.address); !errors.Is(err, ErrTrouble) || len(inner.sent) != 0 {
			t.Errorf("%s %s: sent %q, %v", request.method, request.address, inner.sent, err)
		}
		if err := send("GET", "/page.html"); err == nil {
			t.Errorf("%s %s: the guard goes on", request.method, request.address)
		}
	}

	inner := &webServer{}
	guard := NewWeb(spec, []Page{{Path: "/page.html"}}, &Secrets{})
	guard.Around(inner)
	guard.enter(webPages)
	for i := range 2 {
		req, err := http.NewRequestWithContext(context.Background(), "GET", "http://192.0.2.1/page.html", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := guard.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if (err == nil) != (i == 0) || len(inner.sent) != 1 {
			t.Errorf("page read %d times: sent %q, %v", i+1, inner.sent, err)
		}
	}

	inner = &webServer{}
	guard = NewWeb(spec, []Page{{Path: "/page.html"}}, &Secrets{})
	around := guard.Around(inner)
	post := func() error {
		to := spec.LoginPostPath
		if to == "" {
			to = spec.LoginPath
		}
		req, err := http.NewRequestWithContext(context.Background(), "POST", "http://192.0.2.1"+to, strings.NewReader("pwd="+testSecret))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := around.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if err := post(); err != nil {
		t.Fatal(err)
	}
	if err := post(); err == nil || len(inner.sent) != 1 {
		t.Errorf("a second login: sent %q, %v", inner.sent, err)
	}
	if exchanges := guard.Exchanges(); len(exchanges) != 1 || len(exchanges[0].Fields) != 1 || exchanges[0].Fields[0] != "pwd" {
		t.Errorf("recorded %+v", exchanges)
	}
}

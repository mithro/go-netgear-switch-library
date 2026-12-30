//go:build crosslang

package crosslang

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
)

// mcpServers is a running gngsw-mcp and a running ngsw-mcp.
type mcpServers struct{ goServer, pythonServer *mcp.ClientSession }

func startMCPServers(t *testing.T, writes bool) mcpServers {
	t.Helper()
	if err := exec.Command(needPython(t, "python3"), "-c", "import mcp").Run(); err != nil {
		t.Fatalf("the Python reference has no MCP SDK; run `make python-reference` again (import mcp: %v)", err)
	}
	env := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(),
		"NGSW_WRITE_COMMUNITY=" + fakeCommunity,
	}
	if writes {
		env = append(env, "NGSW_MCP_ALLOW_WRITES=1")
	}
	start := func(program string) *mcp.ClientSession {
		cmd := exec.Command(program)
		cmd.Env = env
		client := mcp.NewClient(&mcp.Implementation{Name: "crosslang", Version: "0"}, nil)
		ctx, cancel := context.WithTimeout(context.Background(), suiteTimeout)
		defer cancel()
		session, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
		if err != nil {
			t.Fatalf("starting %s: %v", program, err)
		}
		t.Cleanup(func() { _ = session.Close() })
		return session
	}
	return mcpServers{start(goProgram("gngsw-mcp")), start(needPython(t, "ngsw-mcp"))}
}

// mcpSchema is what a client can tell from a tool's input schema: for each
// argument its types, whether it is required, and its default.
func mcpSchema(t *testing.T, tool *mcp.Tool) map[string]string {
	t.Helper()
	raw, err := json.Marshal(tool.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	type property struct {
		Type    any             `json:"type"`
		AnyOf   []property      `json:"anyOf"`
		Default json.RawMessage `json:"default"`
	}
	var schema struct {
		Properties map[string]property `json:"properties"`
		Required   []string            `json:"required"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for name, p := range schema.Properties {
		var types []string
		for _, alt := range append(p.AnyOf, p) {
			switch v := alt.Type.(type) {
			case string:
				types = append(types, v)
			case []any:
				for _, one := range v {
					types = append(types, fmt.Sprint(one))
				}
			}
		}
		slices.Sort(types)
		def := string(p.Default)
		if def == "" {
			def = "null" // "default": null and no default say the same thing
		}
		out[name] = fmt.Sprintf("%s, required %t, default %s",
			strings.Join(types, " or "), slices.Contains(schema.Required, name), def)
	}
	return out
}

// TestMCPTools compares the tools both servers list, with writes enabled and
// not, and every argument of each.
func TestMCPTools(t *testing.T) {
	for _, writes := range []bool{false, true} {
		t.Run(fmt.Sprintf("writes=%t", writes), func(t *testing.T) {
			servers := startMCPServers(t, writes)
			goTools, pyTools := listTools(t, servers.goServer), listTools(t, servers.pythonServer)
			g, p := slices.Sorted(maps.Keys(goTools)), slices.Sorted(maps.Keys(pyTools))
			g = slices.DeleteFunc(g, func(tool string) bool { return pendingWrites[tool] != "" })
			if !slices.Equal(g, p) {
				t.Errorf("tools:\n  Go     %v\n  Python %v", g, p)
			}
			for name, tool := range goTools {
				if pyTools[name] == nil {
					continue
				}
				g, p := mcpSchema(t, tool), mcpSchema(t, pyTools[name])
				for arg := range maps.Keys(merged(g, p)) {
					if g[arg] != p[arg] {
						t.Errorf("%s argument %s:\n  Go     %q\n  Python %q", name, arg, g[arg], p[arg])
					}
				}
			}
			for _, op := range capabilities.WriteOperations {
				if writes && goTools[op.Name] == nil {
					t.Errorf("no tool for %s", op.Name)
				}
			}
			for _, op := range capabilities.ReadOperations {
				if goTools[mcpReadTool(op.Name)] == nil {
					t.Errorf("no tool for %s", op.Name)
				}
			}
		})
	}
}

func merged(a, b map[string]string) map[string]string {
	out := maps.Clone(a)
	maps.Copy(out, b)
	return out
}

func mcpReadTool(op string) string {
	if op == "nsdp_device" {
		return "get_device"
	}
	return op
}

func listTools(t *testing.T, session *mcp.ClientSession) map[string]*mcp.Tool {
	t.Helper()
	out := map[string]*mcp.Tool{}
	for tool, err := range session.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		out[tool.Name] = tool
	}
	return out
}

// mcpResult is what came back from a call: the kind of answer, and its text
// blocks.
type mcpResult struct {
	kind  string
	texts []string
}

func callMCP(t *testing.T, session *mcp.ClientSession, tool string, args map[string]any) mcpResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*suiteTimeout)
	defer cancel()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return mcpResult{kind: "protocol error", texts: []string{err.Error()}}
	}
	out := mcpResult{kind: "result"}
	if res.IsError {
		out.kind = "tool error"
	}
	for _, c := range res.Content {
		text, ok := c.(*mcp.TextContent)
		if !ok {
			t.Fatalf("%s returned a %T", tool, c)
		}
		out.texts = append(out.texts, text.Text)
	}
	return out
}

// mcpValues gives both servers' data in canonical form. Go always sends one
// block of JSON. The Python SDK sends a list as one block for each item, and a
// string as it is (see TestMCPTextBlocks), so what Go sent says how to put
// Python's together.
func mcpValues(goRes, pyRes mcpResult) (goValue, pyValue string) {
	parse := func(text string) (value any, canonical string) {
		// Both write a reading that is not a number as Python does, which is
		// not JSON.
		text = strings.ReplaceAll(text, ": NaN", `: "nan"`)
		if err := json.Unmarshal([]byte(text), &value); err != nil {
			return nil, "not JSON: " + text
		}
		if object, ok := value.(map[string]any); ok && object["op"] != nil {
			// The libraries word their errors differently.
			for _, k := range []string{"error", "detail"} {
				if object[k] != nil {
					object[k] = "(text)"
				}
			}
			return value, canonicalGo(object)
		}
		canonical, err := canonicalJSON(json.RawMessage(text))
		if err != nil {
			canonical = "not JSON: " + text
		}
		return value, canonical
	}
	value, goValue := parse(strings.Join(goRes.texts, ""))
	switch value := value.(type) {
	case []any:
		texts := pyRes.texts
		if len(value) > 0 {
			if pair, ok := value[0].([]any); ok && len(texts)%len(pair) == 0 {
				// Python's SDK sends (port, VLAN) as two blocks.
				texts = nil
				for p := range slices.Chunk(pyRes.texts, len(pair)) {
					texts = append(texts, "["+strings.Join(p, ",")+"]")
				}
			}
		}
		_, pyValue = parse("[" + strings.Join(texts, ",") + "]")
	case string:
		pyValue = canonicalGo(strings.Join(pyRes.texts, ""))
	default:
		_, pyValue = parse(strings.Join(pyRes.texts, ","))
	}
	return goValue, pyValue
}

func compareMCP(goRes, pyRes mcpResult) map[string]string {
	found := map[string]string{}
	if goRes.kind != pyRes.kind {
		found["kind"] = fmt.Sprintf("  Go     %s: %s\n  Python %s: %s", goRes.kind, shorten(goRes.texts), pyRes.kind, shorten(pyRes.texts))
	} else if goRes.kind == "result" {
		if g, p := mcpValues(goRes, pyRes); g != p {
			found["result"] = "  Go, then Python, " + firstDifference(g, p)
		}
	}
	return found
}

func shorten(texts []string) string {
	s := strings.Join(texts, " ")
	return s[:min(len(s), 300)]
}

// waitTools wait two seconds between looks at the port, which over MCP cannot
// be hurried, so they run on one model for each backend: one that has a port
// powering something, since the CLI writers wait a minute for any other port
// (see writeDifferences).
var waitTools = map[string]bool{"cycle_poe": true, "clear_poe_fault": true}

// noBackendArgument are the tools that take no backend: each is served by one.
var noBackendArgument = map[string]bool{"upload_certificate": true, "upload_certificate_scp": true, "nsdp_device": true}

// mcpArguments spells a write case's arguments as the tools do.
func mcpArguments(op string, args arguments) map[string]any {
	out := map[string]any{}
	maps.Copy(out, args)
	switch op {
	case "add_syslog_collector", "remove_syslog_collector":
		out["host_address"] = out["host"]
		delete(out, "host")
	case "set_port_speed":
		out["rate"], out["duplex"] = rateText(args)
		delete(out, "mbps")
		delete(out, "full_duplex")
	}
	return out
}

func rateText(args arguments) (rate, duplex string) {
	mbps, full := args["mbps"].(int), args["full_duplex"].(bool)
	duplex = "half"
	if full {
		duplex = "full"
	}
	switch {
	case mbps == 0:
		return "auto", "full"
	case mbps >= 10000:
		return fmt.Sprintf("%dG", mbps/1000), duplex
	}
	return fmt.Sprint(mbps), duplex
}

// nsdpTurn keeps programs that speak NSDP apart: both languages' clients bind
// the same UDP port, which can serve only one of them at a time.
var nsdpTurn sync.Mutex

// TestMCPResults calls every tool on every model and backend with both servers,
// against the same Go fake, and compares the answers, and for writes the state
// the fake is left in.
func TestMCPResults(t *testing.T) {
	pool := make(chan mcpServers, maxWorkers())
	for range maxWorkers() {
		pool <- startMCPServers(t, true)
	}
	waited := map[string]bool{}
	eachModelBackend(t, func(t *testing.T, m *model.SwitchModel, b model.Backend) {
		wait := map[string]bool{}
		for _, op := range sharedWrites() {
			key := op.Name + "/" + string(b)
			if waitTools[op.Name] && !waited[key] && supports(m, b, op.Name) && factsFor(m).powers {
				waited[key], wait[op.Name] = true, true
			}
		}
		t.Parallel()
		servers := <-pool
		defer func() { pool <- servers }()
		f := startGoFake(t, m, b)
		defer f.close()

		selector := map[string]any{
			"host": f.host, "model": m.Key, "community": fakeCommunity, "http_password": f.password(),
		}
		compare := func(op, tool string, args map[string]any) {
			all := maps.Clone(selector)
			if !noBackendArgument[op] {
				all["backend"] = string(b)
			}
			maps.Copy(all, args)
			name := strings.Join([]string{m.Key, string(b), tool}, "/")
			t.Run(tool, func(t *testing.T) {
				if m.HasBackend(model.BackendNSDP) {
					nsdpTurn.Lock()
					defer nsdpTurn.Unlock()
				}
				var results []mcpResult
				var states []string
				for _, server := range []*mcp.ClientSession{servers.goServer, servers.pythonServer} {
					results = append(results, callMCP(t, server, tool, all))
					states = append(states, f.state(t))
					f.reset(t)
				}
				found := compareMCP(results[0], results[1])
				if states[0] != states[1] {
					found["state"] = "  after Go, then after Python, " + firstDifference(states[0], states[1])
				}
				found = transportOnly(found, b, strings.Join(results[1].texts, ""))
				mcpDifferences.check(t, name, found)
			})
		}
		// served says whether this is the backend on which to call op.
		served := func(op string) bool {
			return !noBackendArgument[op] || supports(m, b, op) && !(b == model.BackendTelnet && m.HasBackend(model.BackendSSH))
		}
		for _, op := range capabilities.ReadOperations {
			if served(op.Name) {
				compare(op.Name, mcpReadTool(op.Name), nil)
			}
		}
		compare("snapshot", "snapshot", nil)
		seed := factsFor(m)
		for _, op := range sharedWrites() {
			if !served(op.Name) || waitTools[op.Name] && !wait[op.Name] && supports(m, b, op.Name) {
				continue
			}
			compare(op.Name, op.Name, mcpArguments(op.Name, writeOps[op.Name].cases(seed)[0].args))
		}
	})
	t.Cleanup(func() {
		if wholeRun() {
			mcpDifferences.checkAllUsed(t)
		}
	})
}

// TestMCPArguments compares how the servers answer calls that are wrong, and
// the tools that need no particular switch.
func TestMCPArguments(t *testing.T) {
	servers := startMCPServers(t, true)
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	f := startGoFake(t, m, model.BackendSNMP)
	defer f.close()
	inventory := writeInventory(t, f)
	sel := func(extra map[string]any) map[string]any {
		out := map[string]any{"host": f.host, "model": m.Key, "community": fakeCommunity}
		maps.Copy(out, extra)
		return out
	}
	for _, c := range []struct {
		name, tool string
		args       map[string]any
	}{
		{"identify", "identify", sel(nil)},
		{"nulls", "get_hostname", sel(map[string]any{"switch": nil, "config": nil, "backend": nil})},
		{"inventory", "get_hostname", map[string]any{"switch": "b-first", "config": inventory}},
		{"list", "list_switches", map[string]any{"config": inventory}},
		{"list-no-config", "list_switches", map[string]any{}},
		{"list-no-file", "list_switches", map[string]any{"config": inventory + ".none"}},
		{"no-selector", "get_ports", map[string]any{}},
		{"no-such-switch", "get_ports", map[string]any{"switch": "none", "config": inventory}},
		{"no-such-model", "get_ports", map[string]any{"host": f.host, "model": "none"}},
		{"no-community", "get_ports", map[string]any{"host": f.host, "model": m.Key}},
		{"backend-upper-case", "get_hostname", sel(map[string]any{"backend": "SNMP"})},
		{"backend-empty", "get_hostname", sel(map[string]any{"backend": ""})},
		{"switch-empty", "get_hostname", sel(map[string]any{"switch": ""})},
		{"backend-unknown", "get_hostname", sel(map[string]any{"backend": "smoke"})},
		{"backend-not-on-model", "get_hostname", sel(map[string]any{"backend": "nsdp"})},
		{"events-one-port", "get_event_log", sel(map[string]any{"port": 2, "limit": 3})},
		{"events-limit-0", "get_event_log", sel(map[string]any{"limit": 0})},
		{"events-no-such-port", "get_event_log", sel(map[string]any{"port": 999})},
		{"missing-argument", "set_pvid", sel(map[string]any{"port": 2})},
		{"wrong-type", "set_pvid", sel(map[string]any{"port": "two", "vlan": 5})},
		{"number-as-text", "set_pvid", sel(map[string]any{"port": "2", "vlan": 1})},
		{"unknown-argument", "get_hostname", sel(map[string]any{"colour": "red"})},
		{"unknown-tool", "get_colour", sel(nil)},
		{"bad-mode", "set_vlan_membership", sel(map[string]any{"vlan": 1, "port": 2, "mode": "sideways"})},
		{"bad-rate", "set_port_speed", sel(map[string]any{"port": 2, "rate": "fast"})},
		{"protected", "set_port_enabled", map[string]any{"switch": "b-first", "config": inventory, "port": 2, "enabled": false}},
		{"protected-forced", "set_port_enabled", map[string]any{"switch": "b-first", "config": inventory, "port": 2, "enabled": false, "force": true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			goRes := callMCP(t, servers.goServer, c.tool, c.args)
			goState := f.state(t)
			f.reset(t)
			found := compareMCP(goRes, callMCP(t, servers.pythonServer, c.tool, c.args))
			if s := f.state(t); s != goState {
				found["state"] = "  after Go, then after Python, " + firstDifference(goState, s)
			}
			f.reset(t)
			mcpArgumentDifferences.check(t, c.name, found)
		})
	}
	mcpArgumentDifferences.checkAllUsed(t)
}

// writeInventory lists f, and a second switch, out of order.
func writeInventory(t *testing.T, f *fake) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "inventory.toml")
	text := fmt.Sprintf(`
[switches.b-first]
model = %q
host = %q
protected_ports = [2]
[switches.b-first.snmp]
community = %q
write_community = %q

[switches.a-second]
model = "gs110emx"
host = "192.0.2.1"
`, f.model.Key, f.host, fakeCommunity, fakeCommunity)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestMCPTextBlocks pins the one difference in form which mcpValues undoes.
func TestMCPTextBlocks(t *testing.T) {
	servers := startMCPServers(t, false)
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	f := startGoFake(t, m, model.BackendSNMP)
	defer f.close()
	args := map[string]any{"host": f.host, "model": m.Key, "community": fakeCommunity}
	goList, pyList := callMCP(t, servers.goServer, "get_ports", args), callMCP(t, servers.pythonServer, "get_ports", args)
	if len(goList.texts) != 1 || len(pyList.texts) != m.PortCount {
		t.Errorf("get_ports came in %d blocks from Go and %d from Python, want 1 and %d", len(goList.texts), len(pyList.texts), m.PortCount)
	}
	goName, pyName := callMCP(t, servers.goServer, "get_hostname", args), callMCP(t, servers.pythonServer, "get_hostname", args)
	if want := []string{fmt.Sprintf("%q", pyName.texts[0])}; !slices.Equal(goName.texts, want) {
		t.Errorf("get_hostname = %q from Go, want JSON of %q from Python", goName.texts, pyName.texts)
	}
}

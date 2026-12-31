//go:build crosslang

package crosslang

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
type mcpServers struct{ goServer, pythonServer *mcpServer }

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
	return mcpServers{startMCPServer(t, goProgram("gngsw-mcp"), env), startMCPServer(t, needPython(t, "ngsw-mcp"), env)}
}

// mcpSchema is what a tool's input schema says of each argument: whether it is
// required, and every keyword, in the one of several ways to say the same thing
// that Python's has. Words for people are left to compareTools.
func mcpSchema(t *testing.T, tool *mcp.Tool) (args map[string]string, rest map[string]any) {
	t.Helper()
	raw, err := json.Marshal(tool.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &rest); err != nil {
		t.Fatal(err)
	}
	required, _ := rest["required"].([]any)
	properties, _ := rest["properties"].(map[string]any)
	delete(rest, "required")
	delete(rest, "properties")
	args = map[string]string{}
	for name, p := range properties {
		p := p.(map[string]any)
		delete(p, "description")
		delete(p, "title")
		if types, ok := p["type"].([]any); ok {
			var anyOf []any
			for _, one := range types {
				anyOf = append(anyOf, map[string]any{"type": one})
			}
			p["anyOf"] = anyOf
			delete(p, "type")
		}
		if def, ok := p["default"]; ok && def == nil {
			delete(p, "default") // "default": null and no default say the same
		}
		args[name] = fmt.Sprintf("required %t, %s", slices.Contains(required, any(name)), render(p, true))
	}
	return args, rest
}

// compareTools compares all that the servers say of a tool.
func compareTools(t *testing.T, goTool, pyTool *mcp.Tool) findings {
	t.Helper()
	found := findings{}
	differ := func(part, a, b string) {
		if a != b {
			found[part] = finding{a + " | " + b, fmt.Sprintf("  Go     %s\n  Python %s", a, b)}
		}
	}
	yes := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	g, goRest := mcpSchema(t, goTool)
	p, pyRest := mcpSchema(t, pyTool)
	for arg := range maps.Keys(merged(g, p)) {
		differ("argument "+arg, g[arg], p[arg])
	}
	unknown := func(rest map[string]any) string {
		v, there := rest["additionalProperties"]
		switch {
		case v == false:
			return "refused"
		case !there || v == true:
			return "dropped"
		}
		return fmt.Sprint(v)
	}
	differ("unknown arguments", unknown(goRest), unknown(pyRest))
	differ("titles", yes(goRest["title"] != nil), yes(pyRest["title"] != nil))
	differ("output schema", yes(goTool.OutputSchema != nil), yes(pyTool.OutputSchema != nil))
	for _, rest := range []map[string]any{goRest, pyRest} {
		delete(rest, "additionalProperties")
		delete(rest, "title")
	}
	// Whatever else there is, in the schema or beside it.
	left := func(tool *mcp.Tool, rest map[string]any) string {
		other := *tool
		other.Description, other.InputSchema, other.OutputSchema = "", rest, nil
		raw, err := json.Marshal(other)
		if err != nil {
			t.Fatal(err)
		}
		text, err := canonicalJSON(raw)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	differ("anything else", left(goTool, goRest), left(pyTool, pyRest))
	words := func(tool *mcp.Tool) string {
		return strings.ReplaceAll(strings.Join(strings.Fields(tool.Description), " "), "``", "")
	}
	if a, b := words(goTool), words(pyTool); a != b {
		sum := sha256.Sum256([]byte(b))
		found["description"] = finding{fmt.Sprintf("%x", sum[:4]), fmt.Sprintf("  Go     %s\n  Python %s", a, b)}
	}
	return found
}

// TestMCPTools compares the tools both servers list, with writes enabled and
// not, and all that is said of each. Go also describes the arguments one by one,
// which Python's server never does; those words are compared with nothing.
func TestMCPTools(t *testing.T) {
	for _, writes := range []bool{false, true} {
		t.Run(fmt.Sprintf("writes=%t", writes), func(t *testing.T) {
			servers := startMCPServers(t, writes)
			goTools, pyTools := listTools(t, servers.goServer), listTools(t, servers.pythonServer)
			g, p := slices.Sorted(maps.Keys(goTools)), slices.Sorted(maps.Keys(pyTools))
			g = slices.DeleteFunc(g, func(tool string) bool { return pendingWrites[tool] != "" || goOnlyReads[tool] != "" })
			if !slices.Equal(g, p) {
				t.Errorf("tools:\n  Go     %v\n  Python %v", g, p)
			}
			for name, tool := range goTools {
				if pyTools[name] == nil {
					continue
				}
				mcpToolDifferences.check(t, name, compareTools(t, tool, pyTools[name]), nil)
			}
			for _, op := range capabilities.WriteOperations {
				// There is none that adds a community: the model would see its name.
				if writes && goTools[op.Name] == nil && op.Name != "add_snmp_community" {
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
	if wholeRun() {
		mcpToolDifferences.checkAllUsed(t)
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

func listTools(t *testing.T, server *mcpServer) map[string]*mcp.Tool {
	t.Helper()
	out := map[string]*mcp.Tool{}
	for tool, err := range server.Tools(context.Background(), nil) {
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
	// split is true for Python's: its SDK does not send a value as one block of
	// JSON (see mcpValues).
	split bool
}

func callMCP(t *testing.T, server *mcpServer, tool string, args map[string]any) mcpResult {
	t.Helper()
	res, stacks, err := server.call(t, 2*suiteTimeout, tool, args)
	if err != nil {
		// Neither is ever right, also if it happens to both servers.
		switch program := filepath.Base(server.cmd.Path); {
		case errors.Is(err, context.DeadlineExceeded):
			t.Errorf("%s gave no answer to %s. It was doing this:\n%s", program, tool, stacks)
		case errors.Is(err, io.EOF), errors.Is(err, mcp.ErrConnectionClosed):
			t.Errorf("%s ended during %s: %v. It wrote:\n%s", program, tool, err, server.lastWords(t))
		}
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
// Python's together. With anyOrder, rows in another order are the same.
func mcpValues(goRes, pyRes mcpResult, anyOrder bool) (goValue, pyValue string) {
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
		canonical, err := canonicalText(json.RawMessage(text), anyOrder)
		if err != nil {
			canonical = "not JSON: " + text
		}
		return value, canonical
	}
	value, goValue := parse(strings.Join(goRes.texts, ""))
	if !pyRes.split {
		_, pyValue = parse(strings.Join(pyRes.texts, ""))
		return goValue, pyValue
	}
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

// answer sums a result up: "value", or for a write "ok", "error" or
// "unsupported", or the kind of what is not a result.
func (r mcpResult) answer() string {
	if r.kind != "result" {
		return r.kind
	}
	var object map[string]any
	if json.Unmarshal([]byte(strings.Join(r.texts, "")), &object) != nil || object["op"] == nil {
		return "value"
	}
	for _, k := range []string{"unsupported", "error", "ok"} {
		if v, there := object[k]; there && v != false && v != nil {
			return k
		}
	}
	return "error"
}

// mcpDescribes is how compareMCP shows two different outcomes of a library.
func mcpDescribes(goOutcome, pyOutcome string) parts {
	answer := func(outcome string) string {
		switch outcome {
		case ok:
			return "ok"
		case unsupported, "NotImplementedError":
			return "unsupported"
		case "ValueError", "OSError", "UnicodeEncodeError": // not a NetgearSwitchError
			return "tool error"
		}
		return "error"
	}
	g, p := answer(goOutcome), answer(pyOutcome)
	switch {
	case g == p:
		return parts{}
	case p == "tool error":
		return parts{"kind": g + " | " + p}
	}
	return parts{"result": g + " | " + p}
}

// compareMCP adds to found how two results differ.
func compareMCP(found findings, goRes, pyRes mcpResult) findings {
	how := goRes.answer() + " | " + pyRes.answer()
	if goRes.kind != pyRes.kind {
		found["kind"] = finding{how, fmt.Sprintf("  first  %s: %s\n  second %s: %s", goRes.kind, shorten(goRes.texts), pyRes.kind, shorten(pyRes.texts))}
	} else if goRes.kind == "result" {
		if g, p := mcpValues(goRes, pyRes, true); g != p {
			found["result"] = finding{how, "  " + firstDifference(g, p)}
		} else if g, p := mcpValues(goRes, pyRes, false); g != p {
			found["order"] = finding{how, "  " + firstDifference(g, p)}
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
	case "upload_certificate_scp":
		out["force"] = true // which only Go's tool has; Python's drops it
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
	eachModelBackend(t, func(t *testing.T, m *model.SwitchModel, b model.Backend) {
		t.Parallel()
		servers := <-pool
		defer func() { pool <- servers }()
		f := startGoFake(t, m, b)
		defer func() { f.close() }()
		other := f
		if pythonDialsSSH(m, b) {
			other = startGoFake(t, m, model.BackendSSH)
			defer other.close()
		}
		compare := func(op, tool, name string, mustWork bool, protected []int, args map[string]any) {
			caller := func(name string, server *mcpServer, f *fake) contender[mcpResult] {
				return contender[mcpResult]{name, f, func() mcpResult {
					all := map[string]any{
						"host": f.host, "model": m.Key, "community": fakeCommunity, "http_password": f.password(),
					}
					if !noBackendArgument[op] {
						all["backend"] = string(f.backend)
					}
					if protected != nil {
						delete(all, "host")
						delete(all, "model")
						all["config"], all["switch"] = protectingInventory(t, f, protected), "protected"
					}
					maps.Copy(all, args)
					res := callMCP(t, server, tool, all)
					res.split = server == servers.pythonServer
					for i, text := range res.texts {
						res.texts[i] = f.withoutOnlyGo(f.anonymous(text), res.split)
					}
					return res
				}}
			}
			t.Run(name, func(t *testing.T) {
				if m.HasBackend(model.BackendNSDP) {
					nsdpTurn.Lock()
					defer nsdpTurn.Unlock()
				}
				second := caller("Python", servers.pythonServer, f)
				if other != f {
					second = caller("Go over SSH", servers.goServer, other)
				}
				goRes, pyRes, found := runBoth(t, caller("Go", servers.goServer, f), second)
				compareMCP(found, goRes, pyRes)
				if kind := goRes.answer(); mustWork && kind != "ok" && kind != "value" {
					found[success] = finding{shorten(goRes.texts), "  supported, but Go says " + shorten(goRes.texts)}
				}
				name := strings.Join([]string{m.Key, string(b), name}, "/")
				var inherited parts
				if other == f {
					inherited = asLibraries(t, name, mcpDescribes)
				}
				mcpDifferences.check(t, name, found, inherited)
			})
		}
		// served says whether this is the backend on which to call op.
		served := func(op string) bool {
			return !noBackendArgument[op] || supports(m, b, op) && !pythonDialsSSH(m, b)
		}
		for _, op := range sharedReads() {
			if served(op.Name) && !onlyGoHas(m, b, op.Name) {
				compare(op.Name, mcpReadTool(op.Name), mcpReadTool(op.Name), supports(m, b, op.Name), nil, nil)
			}
		}
		compare("snapshot", "snapshot", "snapshot", true, nil, nil)
		for _, op := range sharedWrites() {
			if !served(op.Name) || onlyGoHas(m, b, op.Name) {
				continue
			}
			usual := writeOps[op.Name].usual(factsFor(m)).name
			for _, c := range programCases(m, b, op.Name) {
				compare(op.Name, op.Name, op.Name+"/"+c.name, supports(m, b, op.Name) && c.name == usual,
					c.protected, mcpArguments(op.Name, c.args))
			}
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
	defer func() { f.close() }()
	inventory := writeInventory(t, f)
	atHost := filepath.Join(t.TempDir(), "at.toml")
	if err := os.WriteFile(atHost, []byte("[switches.s]\nmodel = 'gs110emx'\nhost = 'admin:fake-only@192.0.2.1'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sel := func(extra map[string]any) map[string]any {
		out := map[string]any{"host": f.host, "model": m.Key, "community": fakeCommunity}
		maps.Copy(out, extra)
		return out
	}
	// What must work, with something to say. The others are refusals, or may be.
	mustWork := map[string]bool{
		"identify": true, "nulls": true, "inventory": true, "list": true, "list-password-in-host": true,
		"switch-empty": true, "events-one-port": true, "protected-forced": true,
	}
	for _, c := range []struct {
		name, tool string
		args       map[string]any
	}{
		{"identify", "identify", sel(nil)},
		{"nulls", "get_hostname", sel(map[string]any{"switch": nil, "config": nil, "backend": nil})},
		{"inventory", "get_hostname", map[string]any{"switch": "b-first", "config": inventory}},
		{"list", "list_switches", map[string]any{"config": inventory}},
		{"list-password-in-host", "list_switches", map[string]any{"config": atHost}},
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
			goRes, pyRes, found := runBoth(t,
				contender[mcpResult]{"Go", f, func() mcpResult { return callMCP(t, servers.goServer, c.tool, c.args) }},
				contender[mcpResult]{"Python", f, func() mcpResult {
					res := callMCP(t, servers.pythonServer, c.tool, c.args)
					res.split = true
					return res
				}})
			mcpArgumentDifferences.check(t, c.name, compareMCP(found, goRes, pyRes), nil)
			if kind := goRes.answer(); mustWork[c.name] && (kind != "value" && kind != "ok" || strings.Join(goRes.texts, "") == "[]") {
				t.Errorf("%s: gngsw-mcp must do this, but says %s", c.name, shorten(goRes.texts))
			}
			delete(mustWork, c.name)
		})
	}
	mcpArgumentDifferences.checkAllUsed(t)
	if len(mustWork) > 0 && wholeRun() {
		t.Errorf("no such cases: %v", slices.Sorted(maps.Keys(mustWork)))
	}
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

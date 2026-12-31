package main

import (
	"bytes"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The console breaks in the table of communities or in a change. No name, and no part of
// one, is in a tool's result, its warnings, the server's log or the result of the next call.
func TestNoCommunityIsShownWhenTheConsoleBreaks(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	for word, call := range map[string]struct {
		tool string
		args map[string]any
	}{
		"show snmpcommunity":       {"get_snmp_access", map[string]any{}},
		"no snmp-server community": {"remove_snmp_community", map[string]any{"position": 2, "expect_access": "read-only", "force": true}},
	} {
		var breaks atomic.Int32
		var mu sync.Mutex
		var results strings.Builder
		logged.Reset()
		place := func(t *testing.T, after int, silent bool) {
			t.Parallel()
			vsw := startfake.New(t, "gsm7252ps", virtual.WithConsole())
			vsw.State.SNMPCommunities = append(vsw.State.SNMPCommunities,
				virtual.SNMPCommunitySim{Index: 2, Name: "Zzqx-one", Address: "0.0.0.0", Mask: "0.0.0.0", Access: 1, Status: 1})
			if err := vsw.Start(); err != nil {
				t.Fatal(err)
			}
			addr, cut := startfake.HangUp(t, fmt.Sprintf("127.0.0.1:%d", vsw.ConsolePort), word, after, silent)
			inventory := filepath.Join(t.TempDir(), "switches.toml")
			const entry = "[switches.a]\nmodel = \"gsm7252ps\"\nhost = \"192.0.2.1\"\nhttp.password = \"${PASSWORD}\"\nconsole.device = \"tcp://%s\"\n"
			if err := os.WriteFile(inventory, fmt.Appendf(nil, entry, addr), 0o600); err != nil {
				t.Fatal(err)
			}
			session := newTestSession(t, BuildServer(mapEnv(map[string]string{inventoryEnvVar: inventory, "PASSWORD": "password", writeEnvVar: "1"})))
			args := map[string]any{"switch": "a", "backend": "console"}
			maps.Copy(args, call.args)
			result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: call.tool, Arguments: args}) // callTool ends it too early
			if err != nil {
				t.Fatal(err)
			}
			first := textOf(t, result)
			next := textOf(t, callTool(t, session, "get_ports", map[string]any{"switch": "a", "backend": "console"}))
			mu.Lock()
			results.WriteString(first + next)
			mu.Unlock()
			_ = vsw.Stop()
			if cut() {
				breaks.Add(1)
			}
		}
		t.Run(call.tool, func(t *testing.T) {
			for after := 0; after < 600; after += 23 {
				t.Run(strconv.Itoa(after), func(t *testing.T) { place(t, after, false) })
			}
			// Only silence makes the logout quote the screen. It takes 30 seconds.
			for after := 200; after < 320 && call.tool == "get_snmp_access"; after += 17 {
				t.Run("silent/"+strconv.Itoa(after), func(t *testing.T) { place(t, after, true) })
			}
		})
		all := results.String() + logged.String()
		if strings.Contains(all, "Zz") || strings.Contains(all, "qx") {
			t.Errorf("%s shows a name: %s", call.tool, all)
		}
		if breaks.Load() < 5 || !strings.Contains(all, "may still be logged in") {
			t.Errorf("%s: the line broke %d times: %s", call.tool, breaks.Load(), all)
		}
	}
}

package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// An argument that holds a secret and has the wrong type is refused without being shown.
func TestSecretArgumentsAreNotRepeated(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7228ps")
	session := newTestSession(t, BuildServer(writeEnabledEnv(nil)))
	const secret = "do-not-show-this"
	for _, name := range secretArguments {
		tool := map[string]string{"community": "get_ports", "http_password": "get_ports", "key_pem": "upload_certificate", "cert_pem": "upload_certificate", "scp_source": "upload_certificate_scp", "scp_password": "upload_certificate_scp", "public_key": "upload_ssh_host_key_scp"}[name]
		for _, value := range []string{`{"pem": "` + secret + `"}`, `["` + secret + `"]`, `12345678`, `true`} {
			res := callTool(t, session, tool, map[string]any{"host": vsw.Host, "model": "gsm7228ps", name: json.RawMessage(value)})
			if text := textOf(t, res); !res.IsError || strings.Contains(text, secret) || strings.Contains(text, "12345678") || !strings.Contains(text, name) {
				t.Errorf("%s = %s: %s", name, value, text)
			}
		}
		// Nor is it shown when something else is wrong with the call.
		for _, wrong := range []map[string]any{{"model": 7}, {"colour": "red"}, {}} {
			args := map[string]any{"host": vsw.Host, "model": "gsm7228ps", name: secret, "force": "maybe"}
			for k, v := range wrong {
				args[k] = v
			}
			res := callTool(t, session, tool, args)
			if text := textOf(t, res); !res.IsError || strings.Contains(text, secret) {
				t.Errorf("%s with %v: %s", name, wrong, text)
			}
		}
	}
	res := callTool(t, session, "get_hostname", map[string]any{"host": vsw.Host, "model": "gsm7228ps", "http_password": nil, "community": nil})
	if text := textOf(t, res); strings.Contains(text, "must be a string") {
		t.Errorf("null is allowed: %s", text)
	}
}

// Every argument whose name looks like that of a secret is on the list.
func TestSecretArgumentsAreAllListed(t *testing.T) {
	listed := map[string]bool{"write_community": true} // which does not exist
	for _, name := range secretArguments {
		listed[name] = true
	}
	for tool, def := range listToolDefs(t, newTestSession(t, BuildServer(writeEnabledEnv(nil)))) {
		schema, err := json.Marshal(def.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var parsed struct{ Properties map[string]any }
		if err := json.Unmarshal(schema, &parsed); err != nil {
			t.Fatal(err)
		}
		for name := range parsed.Properties {
			if !listed[name] && (strings.Contains(name, "password") || strings.Contains(name, "community") || strings.Contains(name, "pem") || strings.Contains(name, "key") || strings.Contains(name, "secret") || strings.Contains(name, "source")) {
				t.Errorf("%s: %q is not in secretArguments", tool, name)
			}
		}
	}
}

func TestUploadCertificateTool_EmptyKey(t *testing.T) {
	certPEM, keyPEM := newKeyPair(t)
	for _, modelKey := range []string{"gsm7228ps", "gs728tpp"} {
		vsw := startVirtualSwitch(t, modelKey)
		session := newTestSession(t, BuildServer(writeEnabledEnv(nil)))
		got := jsonObjectOf(t, callTool(t, session, "upload_certificate", map[string]any{
			"host": fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort), "model": modelKey, "http_password": "password",
			"cert_pem": certPEM + keyPEM, "key_pem": "", "force": true,
		}))
		vsw.State.LockState()
		sent := vsw.State.UploadedCert != nil
		vsw.State.UnlockState()
		if text := fmt.Sprint(got["error"]); !strings.Contains(text, "the private key is empty") || got["ok"] == true || sent {
			t.Errorf("%s: %v, sent %v", modelKey, got, sent)
		}
	}
}

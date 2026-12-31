package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// addTool is mcp.AddTool with an input schema that says what the Python
// server's does and Go's types alone do not: the default of an optional
// argument (from a `default` struct tag holding JSON, or false for a bool), and
// that an optional argument without a default may be null.
func addTool[In any](s *mcp.Server, tool *mcp.Tool, handler mcp.ToolHandlerFor[In, any]) {
	schema, err := inputSchema[In]()
	if err != nil {
		panic(fmt.Sprintf("tool %s: %s", tool.Name, err)) // as mcp.AddTool does for a bad schema
	}
	if _, ok := reflect.TypeFor[In]().FieldByName("backendField"); ok {
		schema.Properties["backend"].Description += ". " + webLoginNote
	}
	tool.InputSchema = schema
	mcp.AddTool(s, tool, handler)
}

// webLoginNote tells a client before its call what a web login does to some models. A
// result could tell it only afterwards.
var webLoginNote = func() string {
	var names []string
	for _, m := range model.Models() {
		if spec, err := webui.HTTPSpec(m); err == nil && spec.LoginSavesConfig {
			names = append(names, m.DisplayName)
		}
	}
	return "WARNING: every login to the web UI (http) of a " + strings.Join(names, " or ") + ", also one only to read, makes the switch save " +
		"its running configuration, so changes that were not saved become permanent, whoever made them"
}()

// secretArguments are the arguments of any tool whose value must not be repeated. The
// file for cert_pem can hold the key too, public_key be the private one by mistake, and scp_source a password, "user:password@host".
var secretArguments = []string{"cert_pem", "community", "http_password", "key_pem", "public_key", "scp_password", "scp_source"}

// hideSecrets answers a call that has something other than text in a secret argument.
// The SDK would refuse it as well, but with the whole value in its message, and that ends
// up in the client's logs.
func hideSecrets(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		params, ok := req.GetParams().(*mcp.CallToolParamsRaw)
		if !ok || params == nil {
			return next(ctx, method, req)
		}
		var given map[string]json.RawMessage
		if json.Unmarshal(params.Arguments, &given) != nil {
			return next(ctx, method, req) // no object, which the SDK refuses without showing it
		}
		for _, name := range secretArguments {
			value := bytes.TrimSpace(given[name])
			if len(value) == 0 || value[0] == '"' || string(value) == "null" {
				continue
			}
			var res mcp.CallToolResult
			res.SetError(fmt.Errorf("argument %q must be a string; what was given is not shown here, as it may hold a secret", name))
			return &res, nil
		}
		if params.Name == "change_snmp_community" || params.Name == "remove_snmp_community" {
			// The name of a community can be given by mistake where its position belongs.
			position := bytes.TrimSpace(given["position"])
			if len(position) > 0 && (position[0] < '0' || position[0] > '9') && position[0] != '-' {
				var res mcp.CallToolResult
				res.SetError(errors.New("argument \"position\" must be a number from get_snmp_access; what was given is not shown here, as it may be a secret"))
				return &res, nil
			}
		}
		return next(ctx, method, req)
	}
}

func inputSchema[In any]() (*jsonschema.Schema, error) {
	schema, err := jsonschema.For[In](nil)
	if err != nil {
		return nil, err
	}
	for _, field := range reflect.VisibleFields(reflect.TypeFor[In]()) {
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "" || !strings.Contains(options, "omitempty") {
			continue
		}
		kind := field.Type
		if kind.Kind() == reflect.Pointer {
			kind = kind.Elem()
		}
		def := field.Tag.Get("default")
		if def == "" && kind.Kind() == reflect.Bool {
			def = "false"
		}
		prop := schema.Properties[name]
		base := prop.Type
		for _, t := range prop.Types {
			if t != "null" {
				base = t
			}
		}
		if def != "" {
			prop.Type, prop.Types, prop.Default = base, nil, json.RawMessage(def)
		} else {
			prop.Type, prop.Types = "", []string{"null", base}
		}
	}
	return schema, nil
}

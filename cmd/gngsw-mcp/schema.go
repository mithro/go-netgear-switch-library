package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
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
	tool.InputSchema = schema
	mcp.AddTool(s, tool, handler)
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

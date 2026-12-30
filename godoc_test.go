package netgearswitch_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestExportedIdentifiersAreDocumented fails for a package without a package
// comment, and for an exported identifier without a comment: functions,
// methods, types, constants, variables, struct fields and interface methods. A
// constant or variable may be covered by the comment of its group. The directory
// test holds only test support and is left out.
func TestExportedIdentifiersAreDocumented(t *testing.T) {
	fset := token.NewFileSet()
	packageDoc := map[string]bool{} // directory -> has a package comment
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != "." && (strings.HasPrefix(name, ".") || name == "testdata" || name == "tmp" || path == "test") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		dir := filepath.Dir(path)
		packageDoc[dir] = packageDoc[dir] || documented(file.Doc)
		for _, id := range undocumented(file) {
			t.Errorf("%s: exported %s has no comment", fset.Position(id.Pos()), id.Name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(packageDoc) < 10 {
		t.Errorf("found only %d packages", len(packageDoc))
	}
	for dir, ok := range packageDoc {
		if !ok {
			t.Errorf("package in %s has no package comment", dir)
		}
	}
}

// documented reports whether one of the comments has text.
func documented(comments ...*ast.CommentGroup) bool {
	for _, c := range comments {
		if strings.TrimSpace(c.Text()) != "" {
			return true
		}
	}
	return false
}

// undocumented returns the exported identifiers of file without a comment.
func undocumented(file *ast.File) []*ast.Ident {
	var found []*ast.Ident
	check := func(id *ast.Ident, comments ...*ast.CommentGroup) {
		if id.IsExported() && !documented(comments...) {
			found = append(found, id)
		}
	}
	for _, decl := range file.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			if exportedReceiver(decl) {
				check(decl.Name, decl.Doc)
			}
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				switch spec := spec.(type) {
				case *ast.TypeSpec:
					check(spec.Name, spec.Doc, decl.Doc)
					if spec.Name.IsExported() {
						for _, member := range members(spec.Type) {
							for _, id := range member.Names {
								check(id, member.Doc, member.Comment)
							}
						}
					}
				case *ast.ValueSpec:
					for _, id := range spec.Names {
						check(id, spec.Doc, spec.Comment, decl.Doc)
					}
				}
			}
		}
	}
	return found
}

// exportedReceiver reports whether fn is a function, or a method of an exported
// type.
func exportedReceiver(fn *ast.FuncDecl) bool {
	if fn.Recv == nil {
		return true
	}
	typ := fn.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	id, ok := typ.(*ast.Ident)
	return !ok || id.IsExported()
}

// members returns the fields of a struct type or the methods of an interface
// type.
func members(typ ast.Expr) []*ast.Field {
	switch typ := typ.(type) {
	case *ast.StructType:
		return typ.Fields.List
	case *ast.InterfaceType:
		return typ.Methods.List
	}
	return nil
}

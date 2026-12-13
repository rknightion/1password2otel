// Package archtest enforces repository-wide Go import and layering boundaries
// via AST inspection.
package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const modulePrefix = "github.com/rknightion/1password2otel/"

func archViolations(rel string, file *ast.File) []string {
	isTest := strings.HasSuffix(rel, "_test.go")
	var violations []string
	for _, spec := range file.Imports {
		imp, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		if reason := checkImport(rel, isTest, imp); reason != "" {
			violations = append(violations, fmt.Sprintf("%s: forbidden import %q (%s)", rel, imp, reason))
		}
	}
	return violations
}

func checkImport(rel string, isTest bool, imp string) string {
	// 1. Standard-library testing only (everywhere, including tests).
	if imp == "github.com/stretchr/testify" || strings.HasPrefix(imp, "github.com/stretchr/testify/") {
		return "use Go standard-library testing only, not testify"
	}

	if isTest {
		// 5. 1Password Go SDK isolation: only internal/onepassword may import onepassword-sdk-go.
		if !strings.HasPrefix(rel, "internal/onepassword/") {
			if imp == "github.com/1password/onepassword-sdk-go" || strings.HasPrefix(imp, "github.com/1password/onepassword-sdk-go/") {
				return "only internal/onepassword may import github.com/1password/onepassword-sdk-go"
			}
		}

		return ""
	}

	// 2. Deprecated io/ioutil forbidden in production code.
	if imp == "io/ioutil" {
		return "use os or io instead of deprecated io/ioutil"
	}

	// 3. Leaf packages must not import higher-level internal packages.
	if strings.HasPrefix(rel, "internal/telemetry/semconv/") {
		if strings.HasPrefix(imp, modulePrefix+"internal/") {
			return "semconv is a leaf package and must not import internal packages"
		}
	}
	if strings.HasPrefix(rel, "internal/safefile/") {
		if strings.HasPrefix(imp, modulePrefix+"internal/") {
			return "safefile is a leaf package and must not import internal packages"
		}
	}
	if strings.HasPrefix(rel, "internal/onepassword/") {
		if strings.HasPrefix(imp, modulePrefix+"internal/") {
			return "internal/onepassword must remain isolated from other internal packages"
		}
	}

	// 4. OTel/OTLP SDK isolation: only internal/telemetry and internal/otlp touch OTel SDKs or OTLP protobufs.
	inOTelLayer := strings.HasPrefix(rel, "internal/telemetry/") || strings.HasPrefix(rel, "internal/otlp/")
	if !inOTelLayer {
		switch {
		case imp == "go.opentelemetry.io/otel" ||
			strings.HasPrefix(imp, "go.opentelemetry.io/otel/sdk/") ||
			strings.HasPrefix(imp, "go.opentelemetry.io/otel/exporters/") ||
			strings.HasPrefix(imp, "go.opentelemetry.io/otel/metric") ||
			strings.HasPrefix(imp, "go.opentelemetry.io/proto/otlp/"):
			return "only internal/telemetry and internal/otlp may import OTel SDK or OTLP protobuf packages"
		}
	}

	// 5. 1Password Go SDK isolation: only internal/onepassword may import onepassword-sdk-go.
	if !strings.HasPrefix(rel, "internal/onepassword/") {
		if imp == "github.com/1password/onepassword-sdk-go" || strings.HasPrefix(imp, "github.com/1password/onepassword-sdk-go/") {
			return "only internal/onepassword may import github.com/1password/onepassword-sdk-go"
		}
	}

	return ""
}

func TestImportBoundaries(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	var violations []string
	files := 0
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			files++
			violations = append(violations, archViolations(filepath.ToSlash(rel), file)...)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files == 0 {
		t.Fatal("archtest scanned zero Go files")
	}
	if len(violations) != 0 {
		t.Fatalf("architecture boundary violations:\n%s", strings.Join(violations, "\n"))
	}
}

func TestImportBoundariesNegativeCases(t *testing.T) {
	cases := []struct {
		name    string
		rel     string
		source  string
		wantBad bool
	}{
		{
			name:    "clean poller",
			rel:     "internal/poller/poller.go",
			source:  "package poller\nimport \"github.com/rknightion/1password2otel/internal/telemetry\"\n",
			wantBad: false,
		},
		{
			name:    "testify forbidden in tests",
			rel:     "internal/app/app_test.go",
			source:  "package app\nimport \"github.com/stretchr/testify/require\"\n",
			wantBad: true,
		},
		{
			name:    "onepassword cannot import otlp",
			rel:     "internal/onepassword/client.go",
			source:  "package onepassword\nimport \"github.com/rknightion/1password2otel/internal/otlp\"\n",
			wantBad: true,
		},
		{
			name:    "poller cannot import otel sdk directly",
			rel:     "internal/poller/poller.go",
			source:  "package poller\nimport \"go.opentelemetry.io/otel/sdk/metric\"\n",
			wantBad: true,
		},
		{
			name:    "events cannot import onepassword sdk directly",
			rel:     "internal/events/process.go",
			source:  "package events\nimport \"github.com/1password/onepassword-sdk-go\"\n",
			wantBad: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, tc.rel, tc.source, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			got := len(archViolations(tc.rel, f)) > 0
			if got != tc.wantBad {
				t.Fatalf("got violation=%v, want %v", got, tc.wantBad)
			}
		})
	}
}

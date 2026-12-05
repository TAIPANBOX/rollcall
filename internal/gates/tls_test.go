package gates

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// tlsVerificationIdents are the identifiers that disable or replace TLS
// certificate verification, or change whom it verifies: ServerName checks the
// certificate against another name than the one dialled, and DialTLS and
// DialTLSContext hand the whole handshake to other code. None of them may
// appear in non-test Go source.
var tlsVerificationIdents = map[string]bool{
	"InsecureSkipVerify":    true,
	"VerifyPeerCertificate": true,
	"VerifyConnection":      true,
	"ServerName":            true,
	"DialTLS":               true,
	"DialTLSContext":        true,
}

// TestNoInsecureSkipVerify fails on any identifier in tlsVerificationIdents in
// non-test Go source. TLS verification is never disabled or replaced, anywhere
// in the repository. Test files are excluded so test code may build broken
// fixtures.
func TestNoInsecureSkipVerify(t *testing.T) {
	root := requireRoot(t)
	fset := token.NewFileSet()
	sources := 0
	var offenders []string

	err := walkRepo(root, func(path string) error {
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		sources++
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", relPath(root, path), err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && tlsVerificationIdents[id.Name] {
				pos := fset.Position(id.Pos())
				offenders = append(offenders, fmt.Sprintf("%s:%d (%s)", relPath(root, pos.Filename), pos.Line, id.Name))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if sources == 0 {
		t.Fatalf("measured nothing: no non-test .go files under %s", root)
	}
	if len(offenders) > 0 {
		t.Errorf("TLS certificate verification may never be disabled or replaced; found at: %s",
			strings.Join(offenders, ", "))
	}
}

// rootsGuardRel is the one file that may set the roots a TLS client verifies against: the
// guarded client of internal/channel, which adds option telegram_ca to the system roots for the
// Telegram client (invariant I34).
const rootsGuardRel = "internal/channel/guard.go"

// TestRootCAsOnlyAddedToSystemRoots holds the part of invariant I9 that option telegram_ca
// touches: setting tls.Config.RootCAs changes whom a client trusts without disabling
// verification, so it is allowed in rootsGuardRel alone, and no non-test code builds a pool from
// nothing (x509.NewCertPool), so every pool a client verifies against starts from the system
// roots (x509.SystemCertPool) and telegram_ca only adds to them.
func TestRootCAsOnlyAddedToSystemRoots(t *testing.T) {
	root := requireRoot(t)
	fset := token.NewFileSet()
	sources := 0
	var offenders []string
	err := walkRepo(root, func(path string) error {
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		sources++
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", relPath(root, path), err)
		}
		rel := relPath(root, path)
		ast.Inspect(file, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			pos := fset.Position(id.Pos())
			switch {
			case id.Name == "RootCAs" && rel != rootsGuardRel:
				offenders = append(offenders, fmt.Sprintf("%s:%d sets RootCAs outside %s", rel, pos.Line, rootsGuardRel))
			case id.Name == "NewCertPool":
				offenders = append(offenders, fmt.Sprintf("%s:%d builds a pool from nothing (NewCertPool) instead of adding to x509.SystemCertPool", rel, pos.Line))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if sources == 0 {
		t.Fatalf("measured nothing: no non-test .go files under %s", root)
	}
	if len(offenders) > 0 {
		t.Errorf("the roots a TLS client trusts may only be the system roots with telegram_ca added, in %s: %s",
			rootsGuardRel, strings.Join(offenders, ", "))
	}
}

// init registers the teeth cases for TestRootCAsOnlyAddedToSystemRoots.
func init() {
	toothCases = append(toothCases,
		toothCase{
			// The review of PR 21: ServerName changes which name the certificate is checked
			// against, DialTLS and DialTLSContext hand the whole handshake to other code.
			name: "tls_server_name", gate: "TestNoInsecureSkipVerify",
			plant: func(t *testing.T, dst string) {
				writeFile(t, filepath.Join(dst, "internal", "channel", "planted_sni.go"),
					"package channel\n\nimport \"crypto/tls\"\n\nvar planted = &tls.Config{ServerName: \"api.telegram.org\"}\n")
			},
			outcome: wantFail, expect: "planted_sni.go:5 (ServerName)",
		},
		toothCase{
			name: "tls_dial_tls", gate: "TestNoInsecureSkipVerify",
			plant: func(t *testing.T, dst string) {
				writeFile(t, filepath.Join(dst, "internal", "channel", "planted_dialtls.go"),
					"package channel\n\nimport \"net/http\"\n\nvar planted = &http.Transport{DialTLS: nil}\n")
			},
			outcome: wantFail, expect: "planted_dialtls.go:5 (DialTLS)",
		},
		toothCase{
			name: "tls_dial_tls_context", gate: "TestNoInsecureSkipVerify",
			plant: func(t *testing.T, dst string) {
				writeFile(t, filepath.Join(dst, "cmd", "rollcalld", "planted_dialtlsctx.go"),
					"package main\n\nimport \"net/http\"\n\nvar planted = &http.Transport{DialTLSContext: nil}\n")
			},
			outcome: wantFail, expect: "planted_dialtlsctx.go:5 (DialTLSContext)",
		},
		toothCase{name: "roots_clean", gate: "TestRootCAsOnlyAddedToSystemRoots", outcome: wantPass},
		toothCase{
			name: "roots_set_outside_guard", gate: "TestRootCAsOnlyAddedToSystemRoots",
			plant: func(t *testing.T, dst string) {
				writeFile(t, filepath.Join(dst, "cmd", "rollcalld", "planted_roots.go"),
					"package main\n\nimport \"crypto/tls\"\n\nvar planted = &tls.Config{RootCAs: nil}\n")
			},
			outcome: wantFail, expect: "planted_roots.go:5 sets RootCAs outside",
		},
		toothCase{
			name: "roots_pool_from_nothing", gate: "TestRootCAsOnlyAddedToSystemRoots",
			plant: func(t *testing.T, dst string) {
				writeFile(t, filepath.Join(dst, "internal", "channel", "planted_pool.go"),
					"package channel\n\nimport \"crypto/x509\"\n\nvar planted = x509.NewCertPool()\n")
			},
			outcome: wantFail, expect: "builds a pool from nothing",
		},
		toothCase{
			name: "roots_no_sources", gate: "TestRootCAsOnlyAddedToSystemRoots",
			plant: func(t *testing.T, dst string) {
				removeGoSources(t, dst)
			},
			outcome: wantFail, expect: "measured nothing",
		},
	)
}

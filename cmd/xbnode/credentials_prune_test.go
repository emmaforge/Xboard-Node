package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
)

// TestPruneCredentialKeys_RemovesExportPrefixedLines covers the audit
// finding that lines written as "export FOO_TOKEN=..." were never
// pruned because the comparison key kept the "export " prefix, leaving
// deleted instances' tokens on disk.
func TestPruneCredentialKeys_RemovesExportPrefixedLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "credentials.env")
	content := "FOO_TOKEN=plain-secret\nexport BAR_TOKEN=exported-secret\nKEEP_TOKEN=keep-me\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write credentials: %v", err)
	}

	removed := []config.Config{
		{Panel: config.PanelConfig{TokenEnv: "FOO_TOKEN"}},
		{Panel: config.PanelConfig{TokenEnv: "BAR_TOKEN"}},
	}
	if err := pruneCredentialKeys(path, removed); err != nil {
		t.Fatalf("pruneCredentialKeys: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read pruned credentials: %v", err)
	}
	got := string(data)
	if strings.Contains(got, "FOO_TOKEN") || strings.Contains(got, "plain-secret") {
		t.Fatalf("plain token line survived pruning:\n%s", got)
	}
	if strings.Contains(got, "BAR_TOKEN") || strings.Contains(got, "exported-secret") {
		t.Fatalf("export-prefixed token line survived pruning:\n%s", got)
	}
	if !strings.Contains(got, "KEEP_TOKEN=keep-me") {
		t.Fatalf("unrelated token line was pruned:\n%s", got)
	}
}

// TestAtomicWriteFile_PreservesPermAndContent verifies the CLI's
// temp+rename writes land with the requested permissions even when a
// loose temp file is left over from an interrupted write.
func TestAtomicWriteFile_PreservesPermAndContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(path+".tmp", []byte("stale"), 0o644); err != nil {
		t.Fatalf("seed leftover tmp: %v", err)
	}
	if err := atomicWriteFile(path, []byte("fresh: true\n"), 0o600); err != nil {
		t.Fatalf("atomicWriteFile: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat result: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("config perm = %o, want 0600", got)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read result: %v", err)
	}
	if string(data) != "fresh: true\n" {
		t.Fatalf("config content = %q", data)
	}
}

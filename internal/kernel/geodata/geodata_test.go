package geodata

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAtomicDownloadVerifiesChecksum(t *testing.T) {
	data := []byte("fake-geo-database-content")
	sum := sha256.Sum256(data)
	mux := http.NewServeMux()
	mux.HandleFunc("/geoip.dat", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(data) })
	mux.HandleFunc("/geoip.dat.sha256", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(hex.EncodeToString(sum[:]) + "  geoip.dat\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "geoip.dat")
	if err := atomicDownload(dst, srv.URL+"/geoip.dat"); err != nil {
		t.Fatalf("atomicDownload: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read dst: %v", err)
	}
	if string(got) != string(data) {
		t.Fatalf("dst content = %q, want %q", got, data)
	}
}

func TestAtomicDownloadRejectsBadChecksum(t *testing.T) {
	data := []byte("fake-geo-database-content")
	mux := http.NewServeMux()
	mux.HandleFunc("/geoip.dat", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(data) })
	mux.HandleFunc("/geoip.dat.sha256", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("0", 64) + "  geoip.dat\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "geoip.dat")
	if err := atomicDownload(dst, srv.URL+"/geoip.dat"); err == nil {
		t.Fatal("expected error on checksum mismatch")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("dst should not exist after mismatch, stat err = %v", err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestAtomicDownloadWithoutSidecarStillInstalls(t *testing.T) {
	data := []byte("fake-geo-database-content")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sha256") {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "geoip.dat")
	if err := atomicDownload(dst, srv.URL+"/geoip.dat"); err != nil {
		t.Fatalf("atomicDownload without sidecar: %v", err)
	}
}

func TestEnsureAdsRuleSet(t *testing.T) {
	data := []byte("fake-srs-rule-set")
	mux := http.NewServeMux()
	// No .sha256 sidecar on purpose: the SagerNet rule-set branch
	// publishes none, so the download must still install the file.
	mux.HandleFunc("/geosite-category-ads-all.srs", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(data) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	oldURL := AdsRuleSetURL
	AdsRuleSetURL = srv.URL + "/geosite-category-ads-all.srs"
	defer func() { AdsRuleSetURL = oldURL }()

	dir := t.TempDir()
	if AdsRuleSetReady(dir) {
		t.Fatal("AdsRuleSetReady on empty dir")
	}
	if err := EnsureAdsRuleSet(dir); err != nil {
		t.Fatalf("EnsureAdsRuleSet: %v", err)
	}
	got, err := os.ReadFile(AdsRuleSetPath(dir))
	if err != nil {
		t.Fatalf("read rule-set: %v", err)
	}
	if string(got) != string(data) {
		t.Fatalf("rule-set content = %q, want %q", got, data)
	}
	if !AdsRuleSetReady(dir) {
		t.Fatal("AdsRuleSetReady after download")
	}
	// Second call keeps the existing file (no re-download).
	if err := EnsureAdsRuleSet(dir); err != nil {
		t.Fatalf("second EnsureAdsRuleSet: %v", err)
	}
}

func TestFileReadyRejectsEmptyFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if FileReady(dir, "geosite.dat") {
		t.Fatal("FileReady on empty file")
	}
	if FileReady(dir, "missing.dat") {
		t.Fatal("FileReady on missing file")
	}
}

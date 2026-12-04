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
	"time"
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

// overrideAdsURLs points all three stacked rule-set URLs at a local test
// server, restoring them when the test ends.
func overrideAdsURLs(t *testing.T, base string) {
	t.Helper()
	old1, old2, old3 := AdsRuleSetURL, HageziRuleSetURL, AdRulesRuleSetURL
	AdsRuleSetURL = base + "/" + AdsRuleSetFile
	HageziRuleSetURL = base + "/" + HageziRuleSetFile
	AdRulesRuleSetURL = base + "/" + AdRulesRuleSetFile
	t.Cleanup(func() { AdsRuleSetURL, HageziRuleSetURL, AdRulesRuleSetURL = old1, old2, old3 })
}

// serveAdsRuleSets serves the three stacked rule-set files from contents
// (keyed by file name) and counts hits per file. No .sha256 sidecar is
// served on purpose: neither SagerNet's rule-set branch nor razaxq's
// publishes one, so the download must still install the file.
func serveAdsRuleSets(t *testing.T, contents map[string][]byte, hits map[string]int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sha256") {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		data, ok := contents[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		hits[name]++
		_, _ = w.Write(data)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestEnsureAdsRuleSet(t *testing.T) {
	contents := map[string][]byte{
		AdsRuleSetFile:     []byte("fake-srs-sagernet"),
		HageziRuleSetFile:  []byte("fake-srs-hagezi"),
		AdRulesRuleSetFile: []byte("fake-srs-adrules"),
	}
	hits := map[string]int{}
	srv := serveAdsRuleSets(t, contents, hits)
	overrideAdsURLs(t, srv.URL)

	dir := t.TempDir()
	if len(ReadyAdsRuleSets(dir)) != 0 {
		t.Fatal("ReadyAdsRuleSets on empty dir")
	}
	if err := EnsureAdsRuleSet(dir); err != nil {
		t.Fatalf("EnsureAdsRuleSet: %v", err)
	}
	for file, want := range contents {
		got, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		if string(got) != string(want) {
			t.Fatalf("%s content = %q, want %q", file, got, want)
		}
		if hits[file] != 1 {
			t.Fatalf("%s hits = %d, want 1", file, hits[file])
		}
	}
	ready := ReadyAdsRuleSets(dir)
	if len(ready) != 3 {
		t.Fatalf("ReadyAdsRuleSets = %d, want 3", len(ready))
	}
	wantTags := []string{"geosite-category-ads-all", "hagezi-normal", "chn-adrules"}
	for i, rs := range ready {
		if rs.Tag != wantTags[i] {
			t.Fatalf("ready[%d].Tag = %q, want %q", i, rs.Tag, wantTags[i])
		}
	}
	// Second call keeps the existing files (no re-download).
	if err := EnsureAdsRuleSet(dir); err != nil {
		t.Fatalf("second EnsureAdsRuleSet: %v", err)
	}
	for file := range contents {
		if hits[file] != 1 {
			t.Fatalf("%s hits after second ensure = %d, want 1", file, hits[file])
		}
	}
}

// TestReadyAdsRuleSets: only files that are present and non-empty get a
// block rule — a failed download degrades to the remaining lists
// instead of taking the node down.
func TestReadyAdsRuleSets(t *testing.T) {
	dir := t.TempDir()
	if got := ReadyAdsRuleSets(dir); len(got) != 0 {
		t.Fatalf("empty dir: %v", got)
	}
	// Two of three present (hagezi failed to download): those two, in
	// stack order, with their local paths. An empty file counts as
	// missing.
	if err := os.WriteFile(filepath.Join(dir, AdsRuleSetFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, AdRulesRuleSetFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, HageziRuleSetFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ready := ReadyAdsRuleSets(dir)
	if len(ready) != 2 {
		t.Fatalf("ready = %d, want 2", len(ready))
	}
	if ready[0].Tag != "geosite-category-ads-all" || ready[1].Tag != "chn-adrules" {
		t.Fatalf("ready tags = %+v, want SagerNet + AdRules in order", ready)
	}
	if ready[0].Path != filepath.Join(dir, AdsRuleSetFile) {
		t.Fatalf("ready[0].Path = %q", ready[0].Path)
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

// TestRefreshAdsData covers the weekly auto-update (v1.0.6, stacked to
// three rule-sets in v1.0.7): missing files are downloaded, fresh files
// are left alone (no HTTP hit), a stale file is re-downloaded, and
// changed is true only when some content actually differs — so the
// daemon restarts the kernel only then.
func TestRefreshAdsData(t *testing.T) {
	contents := map[string][]byte{
		AdsRuleSetFile:     []byte("srs-v1"),
		HageziRuleSetFile:  []byte("hagezi-v1"),
		AdRulesRuleSetFile: []byte("adrules-v1"),
		// Block rule-sets must be served locally too: the sing-box
		// branch of RefreshAdsData refreshes them as well (v1.0.8),
		// and this test must stay hermetic.
		BlockPublicTrackerRuleSetFile: []byte("tracker-v1"),
		BlockPTRuleSetFile:            []byte("pt-v1"),
		BlockIPFSRuleSetFile:          []byte("ipfs-v1"),
		BlockAntivirusRuleSetFile:     []byte("av-v1"),
		BlockVPNRuleSetFile:           []byte("vpn-v1"),
	}
	hits := map[string]int{}
	srv := serveAdsRuleSets(t, contents, hits)
	overrideAdsURLs(t, srv.URL)
	overrideBlockURLs(t, srv.URL)

	dir := t.TempDir()

	// Missing: all three download, changed.
	changed, err := RefreshAdsData(dir, "singbox", false)
	if err != nil || !changed {
		t.Fatalf("missing: changed=%v err=%v", changed, err)
	}
	for file, want := range contents {
		if got, _ := os.ReadFile(filepath.Join(dir, file)); string(got) != string(want) {
			t.Fatalf("%s content = %q, want %q", file, got, want)
		}
		if hits[file] != 1 {
			t.Fatalf("%s hits = %d, want 1", file, hits[file])
		}
	}

	// Fresh, same content: no download at all.
	changed, err = RefreshAdsData(dir, "singbox", false)
	if err != nil || changed {
		t.Fatalf("fresh: changed=%v err=%v", changed, err)
	}
	for file := range contents {
		if hits[file] != 1 {
			t.Fatalf("%s hits = %d, want 1 (no re-download for fresh files)", file, hits[file])
		}
	}

	// Stale ONE file, upstream changed: re-downloads just that file,
	// changed — the daemon must restart for it.
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(AdsRuleSetPath(dir), old, old); err != nil {
		t.Fatal(err)
	}
	contents[AdsRuleSetFile] = []byte("srs-v2")
	changed, err = RefreshAdsData(dir, "singbox", false)
	if err != nil || !changed {
		t.Fatalf("stale+changed: changed=%v err=%v", changed, err)
	}
	if got, _ := os.ReadFile(AdsRuleSetPath(dir)); string(got) != "srs-v2" {
		t.Fatalf("content = %q, want srs-v2", got)
	}
	if hits[AdsRuleSetFile] != 2 || hits[HageziRuleSetFile] != 1 || hits[AdRulesRuleSetFile] != 1 {
		t.Fatalf("hits = %v, want only the stale file re-downloaded", hits)
	}

	// Stale, upstream identical: re-downloads but changed is false,
	// so the daemon must NOT restart the kernel for it.
	if err := os.Chtimes(AdsRuleSetPath(dir), old, old); err != nil {
		t.Fatal(err)
	}
	changed, err = RefreshAdsData(dir, "singbox", false)
	if err != nil || changed {
		t.Fatalf("stale+identical: changed=%v err=%v", changed, err)
	}

	// Force on fresh files with changed content: re-downloads, changed.
	contents[HageziRuleSetFile] = []byte("hagezi-v2")
	changed, err = RefreshAdsData(dir, "singbox", true)
	if err != nil || !changed {
		t.Fatalf("force: changed=%v err=%v", changed, err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, HageziRuleSetFile)); string(got) != "hagezi-v2" {
		t.Fatalf("content = %q, want hagezi-v2", got)
	}

	// Download failure with stale files: error, changed is false, old
	// files intact.
	srv.Close()
	for _, rs := range SingboxAdsRuleSets() {
		if err := os.Chtimes(filepath.Join(dir, rs.File), old, old); err != nil {
			t.Fatal(err)
		}
	}
	changed, err = RefreshAdsData(dir, "singbox", false)
	if err == nil || changed {
		t.Fatalf("failed download: changed=%v err=%v", changed, err)
	}
	if got, _ := os.ReadFile(AdsRuleSetPath(dir)); string(got) != "srs-v2" {
		t.Fatalf("content after failed refresh = %q, want srs-v2 (old file kept)", got)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, HageziRuleSetFile)); string(got) != "hagezi-v2" {
		t.Fatalf("hagezi content after failed refresh = %q, want hagezi-v2", got)
	}
}

// TestRefreshAdsDataXray exercises the xray branch (geosite.dat) with a
// local test server, mirroring the sing-box cases in miniature.
func TestRefreshAdsDataXray(t *testing.T) {
	content := []byte("fake-geosite-dat")
	mux := http.NewServeMux()
	mux.HandleFunc("/geosite.dat", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(content) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	oldURL := xrayGeoSiteURL
	xrayGeoSiteURL = srv.URL + "/geosite.dat"
	defer func() { xrayGeoSiteURL = oldURL }()

	dir := t.TempDir()
	changed, err := RefreshAdsData(dir, "xray", false)
	if err != nil || !changed {
		t.Fatalf("missing: changed=%v err=%v", changed, err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "geosite.dat")); string(got) != "fake-geosite-dat" {
		t.Fatalf("content = %q", got)
	}
	// Fresh: no re-download.
	changed, err = RefreshAdsData(dir, "xray", false)
	if err != nil || changed {
		t.Fatalf("fresh: changed=%v err=%v", changed, err)
	}
}

// TestEnsureAdsRuleSetStale: a kernel start refreshes stale rule-sets
// instead of loading week-old rules.
func TestEnsureAdsRuleSetStale(t *testing.T) {
	contents := map[string][]byte{
		AdsRuleSetFile:     []byte("srs-new"),
		HageziRuleSetFile:  []byte("hagezi-new"),
		AdRulesRuleSetFile: []byte("adrules-new"),
	}
	hits := map[string]int{}
	srv := serveAdsRuleSets(t, contents, hits)
	overrideAdsURLs(t, srv.URL)

	dir := t.TempDir()
	if err := os.WriteFile(AdsRuleSetPath(dir), []byte("srs-old"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(AdsRuleSetPath(dir), old, old); err != nil {
		t.Fatal(err)
	}
	if err := EnsureAdsRuleSet(dir); err != nil {
		t.Fatalf("EnsureAdsRuleSet: %v", err)
	}
	if got, _ := os.ReadFile(AdsRuleSetPath(dir)); string(got) != "srs-new" {
		t.Fatalf("content = %q, want srs-new", got)
	}
	for file, want := range contents {
		if got, _ := os.ReadFile(filepath.Join(dir, file)); string(got) != string(want) {
			t.Fatalf("%s content = %q, want %q", file, got, want)
		}
	}
}

// overrideBlockURLs points all five block rule-set URLs at a local test
// server, restoring them when the test ends.
func overrideBlockURLs(t *testing.T, base string) {
	t.Helper()
	old1, old2, old3, old4, old5 := BlockPublicTrackerRuleSetURL, BlockPTRuleSetURL, BlockIPFSRuleSetURL, BlockAntivirusRuleSetURL, BlockVPNRuleSetURL
	BlockPublicTrackerRuleSetURL = base + "/" + BlockPublicTrackerRuleSetFile
	BlockPTRuleSetURL = base + "/" + BlockPTRuleSetFile
	BlockIPFSRuleSetURL = base + "/" + BlockIPFSRuleSetFile
	BlockAntivirusRuleSetURL = base + "/" + BlockAntivirusRuleSetFile
	BlockVPNRuleSetURL = base + "/" + BlockVPNRuleSetFile
	t.Cleanup(func() {
		BlockPublicTrackerRuleSetURL, BlockPTRuleSetURL, BlockIPFSRuleSetURL, BlockAntivirusRuleSetURL, BlockVPNRuleSetURL = old1, old2, old3, old4, old5
	})
}

// serveBlockRuleSets serves the five block rule-set files from contents
// (keyed by file name) and counts hits per file. Same shape as
// serveAdsRuleSets: no .sha256 sidecar is served, matching the upstream
// rule-set branch.
func serveBlockRuleSets(t *testing.T, contents map[string][]byte, hits map[string]int) *httptest.Server {
	t.Helper()
	return serveAdsRuleSets(t, contents, hits)
}

// blockRuleSetFiles is the five block rule-set file names in
// SingboxBlockRuleSets order.
func blockRuleSetFiles() []string {
	return []string{
		BlockPublicTrackerRuleSetFile,
		BlockPTRuleSetFile,
		BlockIPFSRuleSetFile,
		BlockAntivirusRuleSetFile,
		BlockVPNRuleSetFile,
	}
}

func TestEnsureBlockRuleSets(t *testing.T) {
	contents := map[string][]byte{
		BlockPublicTrackerRuleSetFile: []byte("fake-srs-public-tracker"),
		BlockPTRuleSetFile:            []byte("fake-srs-pt"),
		BlockIPFSRuleSetFile:          []byte("fake-srs-ipfs"),
		BlockAntivirusRuleSetFile:     []byte("fake-srs-antivirus"),
		BlockVPNRuleSetFile:           []byte("fake-srs-vpnservices"),
	}
	hits := map[string]int{}
	srv := serveBlockRuleSets(t, contents, hits)
	overrideBlockURLs(t, srv.URL)

	dir := t.TempDir()
	if len(ReadyBlockRuleSets(dir)) != 0 {
		t.Fatal("ReadyBlockRuleSets on empty dir")
	}
	if err := EnsureBlockRuleSets(dir); err != nil {
		t.Fatalf("EnsureBlockRuleSets: %v", err)
	}
	for file, want := range contents {
		got, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		if string(got) != string(want) {
			t.Fatalf("%s content = %q, want %q", file, got, want)
		}
		if hits[file] != 1 {
			t.Fatalf("%s hits = %d, want 1", file, hits[file])
		}
	}
	ready := ReadyBlockRuleSets(dir)
	if len(ready) != 5 {
		t.Fatalf("ReadyBlockRuleSets = %d, want 5", len(ready))
	}
	wantTags := []string{"geosite-category-public-tracker", "geosite-category-pt", "geosite-category-ipfs", "geosite-category-antivirus", "geosite-category-vpnservices"}
	for i, rs := range ready {
		if rs.Tag != wantTags[i] {
			t.Fatalf("ready[%d].Tag = %q, want %q", i, rs.Tag, wantTags[i])
		}
		if rs.Path != filepath.Join(dir, rs.File) {
			t.Fatalf("ready[%d].Path = %q, want %q", i, rs.Path, filepath.Join(dir, rs.File))
		}
	}
	// ReadyBlockRuleSetsFor with the PT tracker tags returns exactly
	// the three tracker sets, in order.
	pt := ReadyBlockRuleSetsFor(dir, BlockPTTrackerTags...)
	if len(pt) != 3 {
		t.Fatalf("ReadyBlockRuleSetsFor(PT tags) = %d, want 3", len(pt))
	}
	for i, tag := range BlockPTTrackerTags {
		if pt[i].Tag != tag {
			t.Fatalf("pt[%d].Tag = %q, want %q", i, pt[i].Tag, tag)
		}
	}
	// Single-tag filters.
	av := ReadyBlockRuleSetsFor(dir, BlockAntivirusTag)
	if len(av) != 1 || av[0].Tag != BlockAntivirusTag {
		t.Fatalf("ReadyBlockRuleSetsFor(antivirus) = %+v, want 1 antivirus set", av)
	}
	comp := ReadyBlockRuleSetsFor(dir, BlockCompetitorTag)
	if len(comp) != 1 || comp[0].Tag != BlockCompetitorTag {
		t.Fatalf("ReadyBlockRuleSetsFor(competitor) = %+v, want 1 vpnservices set", comp)
	}
	// Second call keeps the existing files (no re-download).
	if err := EnsureBlockRuleSets(dir); err != nil {
		t.Fatalf("second EnsureBlockRuleSets: %v", err)
	}
	for file := range contents {
		if hits[file] != 1 {
			t.Fatalf("%s hits after second ensure = %d, want 1", file, hits[file])
		}
	}
}

// TestReadyBlockRuleSets: only files that are present and non-empty get
// a block rule — a failed download degrades to the remaining lists
// instead of taking the node down.
func TestReadyBlockRuleSets(t *testing.T) {
	dir := t.TempDir()
	if got := ReadyBlockRuleSets(dir); len(got) != 0 {
		t.Fatalf("empty dir: %v", got)
	}
	// Two of five present (pt failed to download, the rest missing):
	// those two, in stack order, with their local paths. An empty file
	// counts as missing.
	if err := os.WriteFile(filepath.Join(dir, BlockPublicTrackerRuleSetFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, BlockAntivirusRuleSetFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, BlockPTRuleSetFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ready := ReadyBlockRuleSets(dir)
	if len(ready) != 2 {
		t.Fatalf("ready = %d, want 2", len(ready))
	}
	if ready[0].Tag != "geosite-category-public-tracker" || ready[1].Tag != "geosite-category-antivirus" {
		t.Fatalf("ready tags = %+v, want public-tracker + antivirus in order", ready)
	}
	if ready[0].Path != filepath.Join(dir, BlockPublicTrackerRuleSetFile) {
		t.Fatalf("ready[0].Path = %q", ready[0].Path)
	}
	// A tag whose file is empty/missing filters to nothing.
	if got := ReadyBlockRuleSetsFor(dir, "geosite-category-pt"); len(got) != 0 {
		t.Fatalf("ReadyBlockRuleSetsFor(pt on empty file) = %v, want empty", got)
	}
	if got := ReadyBlockRuleSetsFor(dir, "geosite-category-nope"); len(got) != 0 {
		t.Fatalf("ReadyBlockRuleSetsFor(unknown tag) = %v, want empty", got)
	}
}

// TestRefreshAdsDataBlockRuleSets covers the v1.0.8 block rule-sets in
// the sing-box branch of RefreshAdsData: missing files are downloaded,
// fresh files are left alone (no HTTP hit), a stale file is
// re-downloaded, and changed is true only when some content actually
// differs. The ads rule-sets are served by the same local server so
// the refresh stays hermetic.
func TestRefreshAdsDataBlockRuleSets(t *testing.T) {
	contents := map[string][]byte{
		AdsRuleSetFile:                []byte("srs-v1"),
		HageziRuleSetFile:             []byte("hagezi-v1"),
		AdRulesRuleSetFile:            []byte("adrules-v1"),
		BlockPublicTrackerRuleSetFile: []byte("tracker-v1"),
		BlockPTRuleSetFile:            []byte("pt-v1"),
		BlockIPFSRuleSetFile:          []byte("ipfs-v1"),
		BlockAntivirusRuleSetFile:     []byte("av-v1"),
		BlockVPNRuleSetFile:           []byte("vpn-v1"),
	}
	blockFiles := blockRuleSetFiles()
	hits := map[string]int{}
	srv := serveAdsRuleSets(t, contents, hits)
	overrideAdsURLs(t, srv.URL)
	overrideBlockURLs(t, srv.URL)

	dir := t.TempDir()

	// Missing: all five block files download, changed.
	changed, err := RefreshAdsData(dir, "singbox", false)
	if err != nil || !changed {
		t.Fatalf("missing: changed=%v err=%v", changed, err)
	}
	for _, file := range blockFiles {
		if got, _ := os.ReadFile(filepath.Join(dir, file)); string(got) != string(contents[file]) {
			t.Fatalf("%s content = %q, want %q", file, got, contents[file])
		}
		if hits[file] != 1 {
			t.Fatalf("%s hits = %d, want 1", file, hits[file])
		}
	}

	// Fresh, same content: no download at all.
	changed, err = RefreshAdsData(dir, "singbox", false)
	if err != nil || changed {
		t.Fatalf("fresh: changed=%v err=%v", changed, err)
	}
	for _, file := range blockFiles {
		if hits[file] != 1 {
			t.Fatalf("%s hits = %d, want 1 (no re-download for fresh files)", file, hits[file])
		}
	}

	// Stale ONE file, upstream changed: re-downloads just that file,
	// changed — the daemon must restart for it.
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, BlockPTRuleSetFile), old, old); err != nil {
		t.Fatal(err)
	}
	contents[BlockPTRuleSetFile] = []byte("pt-v2")
	changed, err = RefreshAdsData(dir, "singbox", false)
	if err != nil || !changed {
		t.Fatalf("stale+changed: changed=%v err=%v", changed, err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, BlockPTRuleSetFile)); string(got) != "pt-v2" {
		t.Fatalf("content = %q, want pt-v2", got)
	}
	for _, file := range blockFiles {
		want := 1
		if file == BlockPTRuleSetFile {
			want = 2
		}
		if hits[file] != want {
			t.Fatalf("hits[%s] = %d, want %d (only the stale file re-downloaded)", file, hits[file], want)
		}
	}

	// Stale, upstream identical: re-downloads but changed is false,
	// so the daemon must NOT restart the kernel for it.
	if err := os.Chtimes(filepath.Join(dir, BlockPTRuleSetFile), old, old); err != nil {
		t.Fatal(err)
	}
	changed, err = RefreshAdsData(dir, "singbox", false)
	if err != nil || changed {
		t.Fatalf("stale+identical: changed=%v err=%v", changed, err)
	}

	// Force on fresh files with changed content: re-downloads, changed.
	contents[BlockAntivirusRuleSetFile] = []byte("av-v2")
	changed, err = RefreshAdsData(dir, "singbox", true)
	if err != nil || !changed {
		t.Fatalf("force: changed=%v err=%v", changed, err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, BlockAntivirusRuleSetFile)); string(got) != "av-v2" {
		t.Fatalf("content = %q, want av-v2", got)
	}

	// Download failure with stale files: error, changed is false, old
	// files intact. (Ads files are fresh after the force step, so only
	// the stale block files hit the closed server.)
	srv.Close()
	for _, file := range blockFiles {
		if err := os.Chtimes(filepath.Join(dir, file), old, old); err != nil {
			t.Fatal(err)
		}
	}
	changed, err = RefreshAdsData(dir, "singbox", false)
	if err == nil || changed {
		t.Fatalf("failed download: changed=%v err=%v", changed, err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, BlockPTRuleSetFile)); string(got) != "pt-v2" {
		t.Fatalf("content after failed refresh = %q, want pt-v2 (old file kept)", got)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, BlockAntivirusRuleSetFile)); string(got) != "av-v2" {
		t.Fatalf("av content after failed refresh = %q, want av-v2", got)
	}
}

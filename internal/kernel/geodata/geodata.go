package geodata

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cedar2025/xboard-node/internal/nlog"
)

const (
	singboxGeoIPURL   = "https://github.com/SagerNet/sing-geoip/releases/latest/download/geoip.db"
	singboxGeoSiteURL = "https://github.com/SagerNet/sing-geosite/releases/latest/download/geosite.db"
	xrayGeoIPURL      = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"
)

// xrayGeoSiteURL is a var (not const) so tests can point it at a local
// httptest server instead of the network — same reason as AdsRuleSetURL.
var xrayGeoSiteURL = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"

// AdsRuleSetFile is the sing-box .srs rule-set backing the built-in
// ad-blocking rule (v1.0.5). sing-box 1.12 removed the legacy geosite.db,
// so geoip:/geosite: rule fields are dead on sing-box — rule_sets are the
// only supported path. The per-category .srs files live on the rule-set
// branch of SagerNet/sing-geosite (the release assets only carry .db).
const AdsRuleSetFile = "geosite-category-ads-all.srs"

// AdsRuleSetURL is a var (not const) so tests can point it at a local
// httptest server instead of the network.
var AdsRuleSetURL = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs"

// HageziRuleSetFile / HageziRuleSetURL and AdRulesRuleSetFile /
// AdRulesRuleSetURL are the two community ad-blocking lists stacked
// next to the SagerNet one (v1.0.7). The SagerNet list is only 909
// entries — measured 2026-11-27 it covers 0.2% of Loyalsoldier's
// category-ads-all — while these two are the big maintained DNS
// blocklists other sing-box users actually use, converted to .srs and
// re-published daily by razaxq/dns-blocklists-sing-box:
//   - hagezi-normal: HaGeZi Multi NORMAL, ~180k AdGuard rules
//   - chn-adrules: AdRules, the domestic list, ~215k AdGuard rules
//
// All three are fetched from fixed URLs, so the weekly auto-update
// keeps working with no self-hosted rebuild pipeline (the 2026-11-27
// concern about a hand-compiled .srs going stale).
const HageziRuleSetFile = "hagezi-normal.srs"

// HageziRuleSetURL is a var (not const) so tests can point it at a local
// httptest server instead of the network.
var HageziRuleSetURL = "https://raw.githubusercontent.com/razaxq/dns-blocklists-sing-box/rule-set/hagezi-normal.srs"

const AdRulesRuleSetFile = "chn-adrules.srs"

// AdRulesRuleSetURL is a var (not const) so tests can point it at a local
// httptest server instead of the network.
var AdRulesRuleSetURL = "https://raw.githubusercontent.com/razaxq/dns-blocklists-sing-box/rule-set/chn-adrules.srs"

// Block rule-set files backing the V2bX-style block rules (v1.0.8):
// public trackers, private trackers, IPFS, antivirus update services
// and rival VPN services. Like the ads lists, these are per-category
// .srs files on the rule-set branch of SagerNet/sing-geosite — the
// release assets only carry .db, and sing-box 1.12 removed the legacy
// geosite.db, so rule_sets are the only supported path.
const BlockPublicTrackerRuleSetFile = "geosite-category-public-tracker.srs"

// BlockPublicTrackerRuleSetURL is a var (not const) so tests can point
// it at a local httptest server instead of the network.
var BlockPublicTrackerRuleSetURL = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-public-tracker.srs"

const BlockPTRuleSetFile = "geosite-category-pt.srs"

// BlockPTRuleSetURL is a var (not const) so tests can point it at a
// local httptest server instead of the network.
var BlockPTRuleSetURL = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-pt.srs"

const BlockIPFSRuleSetFile = "geosite-category-ipfs.srs"

// BlockIPFSRuleSetURL is a var (not const) so tests can point it at a
// local httptest server instead of the network.
var BlockIPFSRuleSetURL = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ipfs.srs"

const BlockAntivirusRuleSetFile = "geosite-category-antivirus.srs"

// BlockAntivirusRuleSetURL is a var (not const) so tests can point it
// at a local httptest server instead of the network.
var BlockAntivirusRuleSetURL = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-antivirus.srs"

const BlockVPNRuleSetFile = "geosite-category-vpnservices.srs"

// BlockVPNRuleSetURL is a var (not const) so tests can point it at a
// local httptest server instead of the network.
var BlockVPNRuleSetURL = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-vpnservices.srs"

// BlockPTTrackerTags groups the three tracker rule-set tags (public
// trackers, private trackers, IPFS) behind the single BT/PT block
// rule. BlockAntivirusTag and BlockCompetitorTag are the tags behind
// the antivirus-update and rival-VPN-services block rules.
var BlockPTTrackerTags = []string{"geosite-category-public-tracker", "geosite-category-pt", "geosite-category-ipfs"}

const BlockAntivirusTag = "geosite-category-antivirus"

const BlockCompetitorTag = "geosite-category-vpnservices"

// AdsRuleSet is one stacked sing-box ad-blocking rule-set: the tag used
// in the sing-box config, the file name under the geo data dir, the
// download URL, and the local path (filled in by ReadyAdsRuleSets).
type AdsRuleSet struct {
	Tag  string
	File string
	URL  string
	Path string
}

// SingboxAdsRuleSets is the stacked ad-blocking data for the sing-box
// kernel, in the order the block rules are emitted. The URLs are read
// from the vars at call time so tests can point them at a local server.
// The three lists overlap but none covers everything on its own:
// SagerNet is the only one with pangle.cn, hagezi covers the foreign
// lists best, AdRules covers the domestic ones — so they stack instead
// of replacing each other.
func SingboxAdsRuleSets() []AdsRuleSet {
	return []AdsRuleSet{
		{Tag: "geosite-category-ads-all", File: AdsRuleSetFile, URL: AdsRuleSetURL},
		{Tag: "hagezi-normal", File: HageziRuleSetFile, URL: HageziRuleSetURL},
		{Tag: "chn-adrules", File: AdRulesRuleSetFile, URL: AdRulesRuleSetURL},
	}
}

// ReadyAdsRuleSets returns the stacked sing-box ads rule-sets whose
// data files are present and non-empty, with their local paths filled
// in — only these get a block rule. A file that failed to download is
// simply skipped, never fatal (2026-11-27 incident: a rule without its
// data file took nbnet-2006 down).
func ReadyAdsRuleSets(dir string) []AdsRuleSet {
	ready := make([]AdsRuleSet, 0, 3)
	for _, rs := range SingboxAdsRuleSets() {
		if FileReady(dir, rs.File) {
			rs.Path = filepath.Join(dir, rs.File)
			ready = append(ready, rs)
		}
	}
	return ready
}

// SingboxBlockRuleSets is the stacked block rule-set data for the
// sing-box kernel, in the order the block rules are emitted: public
// trackers, private trackers, IPFS, antivirus, rival VPN services.
// The URLs are read from the vars at call time so tests can point
// them at a local server.
func SingboxBlockRuleSets() []AdsRuleSet {
	return []AdsRuleSet{
		{Tag: "geosite-category-public-tracker", File: BlockPublicTrackerRuleSetFile, URL: BlockPublicTrackerRuleSetURL},
		{Tag: "geosite-category-pt", File: BlockPTRuleSetFile, URL: BlockPTRuleSetURL},
		{Tag: "geosite-category-ipfs", File: BlockIPFSRuleSetFile, URL: BlockIPFSRuleSetURL},
		{Tag: "geosite-category-antivirus", File: BlockAntivirusRuleSetFile, URL: BlockAntivirusRuleSetURL},
		{Tag: "geosite-category-vpnservices", File: BlockVPNRuleSetFile, URL: BlockVPNRuleSetURL},
	}
}

// ReadyBlockRuleSets returns the stacked sing-box block rule-sets
// whose data files are present and non-empty, with their local paths
// filled in — only these get a block rule. A file that failed to
// download is simply skipped, never fatal (same never-brick guard as
// ReadyAdsRuleSets: a rule without its data file took nbnet-2006 down
// in 2026-11-27).
func ReadyBlockRuleSets(dir string) []AdsRuleSet {
	ready := make([]AdsRuleSet, 0, 5)
	for _, rs := range SingboxBlockRuleSets() {
		if FileReady(dir, rs.File) {
			rs.Path = filepath.Join(dir, rs.File)
			ready = append(ready, rs)
		}
	}
	return ready
}

// ReadyBlockRuleSetsFor filters ReadyBlockRuleSets to the given tags,
// keeping the SingboxBlockRuleSets order.
func ReadyBlockRuleSetsFor(dir string, tags ...string) []AdsRuleSet {
	want := make(map[string]bool, len(tags))
	for _, tag := range tags {
		want[tag] = true
	}
	ready := make([]AdsRuleSet, 0, len(tags))
	for _, rs := range ReadyBlockRuleSets(dir) {
		if want[rs.Tag] {
			ready = append(ready, rs)
		}
	}
	return ready
}

// AdsRuleSetPathFor returns the local path of one stacked ads rule-set
// file.
func AdsRuleSetPathFor(dir, file string) string {
	return filepath.Join(dir, file)
}

// AdsRuleSetMaxAge is how old the ad-blocking data may get before it is
// re-downloaded (v1.0.6: weekly auto-update). The daemon checks every
// hour and restarts the kernel when a refresh actually changes the file;
// kernel starts also refresh a stale file. A stale file is never a
// failure: if the re-download fails, the old file stays and the node
// keeps blocking with the old rules.
const AdsRuleSetMaxAge = 7 * 24 * time.Hour

// XrayGeoSiteFile is the xray geo database backing the built-in
// ad-blocking rule (xray reads the category natively from geosite.dat).
const XrayGeoSiteFile = "geosite.dat"

// AdsRuleSetPath returns the local path of the ads rule-set file.
func AdsRuleSetPath(dir string) string {
	return filepath.Join(dir, AdsRuleSetFile)
}

// AdsRuleSetReady reports whether the ads rule-set file is present and
// non-empty. Callers use it as a guard: a missing file must skip the ads
// rule, never fail the whole kernel config (2026-11-27 incident: a
// geosite rule without its data file took nbnet-2006 down).
func AdsRuleSetReady(dir string) bool {
	return FileReady(dir, AdsRuleSetFile)
}

// FileReady reports whether name exists under dir and is non-empty.
func FileReady(dir, name string) bool {
	fi, err := os.Stat(filepath.Join(dir, name))
	return err == nil && fi.Size() > 0
}

// EnsureAdsRuleSet downloads the stacked ads rule-set files when they
// are missing, empty or older than AdsRuleSetMaxAge. A failed download
// returns an error; callers must warn and carry on with the files that
// are there (or without the ads rules when there is no file at all)
// instead of failing the node. One file failing does not stop the
// others from being fetched — the first error is returned.
func EnsureAdsRuleSet(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create geo_data_dir %q: %w", dir, err)
	}
	var firstErr error
	for _, rs := range SingboxAdsRuleSets() {
		if err := ensureFile(dir, rs.File, rs.URL, AdsRuleSetMaxAge, false); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// EnsureBlockRuleSets downloads the stacked block rule-set files
// when they are missing, empty or older than AdsRuleSetMaxAge. Same
// semantics as EnsureAdsRuleSet: a failed download returns an error,
// one file failing does not stop the others from being fetched, and
// the first error is returned.
func EnsureBlockRuleSets(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create geo_data_dir %q: %w", dir, err)
	}
	var firstErr error
	for _, rs := range SingboxBlockRuleSets() {
		if err := ensureFile(dir, rs.File, rs.URL, AdsRuleSetMaxAge, false); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// RefreshAdsData re-downloads the ad-blocking data for kernelType
// ("singbox" or "xray") when it is missing, empty or older than
// AdsRuleSetMaxAge; force ignores the age. For sing-box it refreshes
// all three stacked ads rule-sets plus the five block rule-sets
// (v1.0.8); for xray the single geosite.dat, which covers everything.
// It reports whether any file content actually changed, so callers restart
// the kernel only when the rules really changed — a no-op upstream
// never interrupts traffic. A failed download keeps the old file and
// is reported, but it does not stop the other files from refreshing
// and does not hide a change that did happen.
func RefreshAdsData(dir, kernelType string, force bool) (bool, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, fmt.Errorf("create geo_data_dir %q: %w", dir, err)
	}
	if kernelType == "xray" {
		return refreshOneFile(dir, XrayGeoSiteFile, xrayGeoSiteURL, force)
	}
	changed := false
	var firstErr error
	for _, rs := range SingboxAdsRuleSets() {
		ok, err := refreshOneFile(dir, rs.File, rs.URL, force)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		changed = changed || ok
	}
	// v1.0.8: the sing-box branch also refreshes the five block
	// rule-sets, with the same semantics — their changed flag is ORed
	// into the result and the first error is returned.
	for _, rs := range SingboxBlockRuleSets() {
		ok, err := refreshOneFile(dir, rs.File, rs.URL, force)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		changed = changed || ok
	}
	return changed, firstErr
}

// refreshOneFile re-downloads a single geo data file when missing, empty
// or stale (or always when force) and reports whether its content
// actually changed. A failed download keeps the old file.
func refreshOneFile(dir, name, url string, force bool) (bool, error) {
	dst := filepath.Join(dir, name)
	oldSum, _ := fileSHA256(dst)
	if err := ensureFile(dir, name, url, AdsRuleSetMaxAge, force); err != nil {
		return false, err
	}
	newSum, err := fileSHA256(dst)
	if err != nil {
		return false, fmt.Errorf("read refreshed geo database %q: %w", dst, err)
	}
	if oldSum == nil {
		return true, nil // newly created: the kernel must load it
	}
	return !bytes.Equal(oldSum, newSum), nil
}

func fileSHA256(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

var httpClient = &http.Client{Timeout: 10 * time.Minute}

// maxGeoDownloadBytes caps a geo database download. Real geo files are
// tens of MB; an unbounded copy (the old behaviour) let a stalled or
// malicious server fill the disk.
const maxGeoDownloadBytes = 256 << 20 // 256 MiB

var checksumClient = &http.Client{Timeout: 30 * time.Second}

func Ensure(dir string, needGeoIP, needGeoSite bool, kernelType string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create geo_data_dir %q: %w", dir, err)
	}

	type entry struct {
		name string
		url  string
	}

	var files []entry
	if kernelType == "singbox" {
		if needGeoIP {
			files = append(files, entry{"geoip.db", singboxGeoIPURL})
		}
		if needGeoSite {
			files = append(files, entry{"geosite.db", singboxGeoSiteURL})
		}
	} else {
		if needGeoIP {
			files = append(files, entry{"geoip.dat", xrayGeoIPURL})
		}
		if needGeoSite {
			files = append(files, entry{"geosite.dat", xrayGeoSiteURL})
		}
	}

	var firstErr error
	for _, f := range files {
		if err := ensureFile(dir, f.name, f.url, 0, false); err != nil {
			nlog.Core().Warn("geo database auto-download failed", "file", f.name, "error", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func ensureFile(dir, name, url string, maxAge time.Duration, force bool) error {
	dst := filepath.Join(dir, name)
	fi, statErr := os.Stat(dst)
	if !force && statErr == nil && fi.Size() > 0 {
		// Fresh enough: keep it. maxAge <= 0 means "no age limit"
		// (the missing-only behaviour for non-ads geo files, whose
		// callers never pass a max age).
		if maxAge <= 0 || time.Since(fi.ModTime()) < maxAge {
			return nil
		}
	}
	// Missing, empty, stale or forced: (re-)download. atomicDownload
	// writes to a temp file and renames into place, so a failed
	// download never touches the existing file.
	reason := "missing, downloading automatically"
	switch {
	case force:
		reason = "refresh forced, re-downloading"
	case statErr == nil && fi.Size() > 0:
		reason = "stale, re-downloading"
	}
	nlog.Core().Info("geo database "+reason, "file", name, "url", url)
	if err := atomicDownload(dst, url); err != nil {
		return err
	}
	if fi, err := os.Stat(dst); err == nil {
		nlog.Core().Info("geo database ready", "file", name, "size_kb", fi.Size()/1024)
	}
	return nil
}

func atomicDownload(dst, url string) error {
	resp, err := httpClient.Get(url)
	if err != nil {
		return fmt.Errorf("http get %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTP status from %s: %s", url, resp.Status)
	}

	// Unique temp file in the destination directory (same filesystem, so
	// the final rename is atomic). The old fixed dst+".tmp" name let
	// concurrent downloads clobber each other and left a predictable
	// path for a local attacker to pre-plant.
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, ".geo-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)

	// Bounded copy + streaming SHA-256 in one pass.
	h := sha256.New()
	limited := io.LimitReader(resp.Body, maxGeoDownloadBytes+1)
	written, err := io.Copy(io.MultiWriter(f, h), limited)
	if err != nil {
		f.Close()
		return fmt.Errorf("write geo database: %w", err)
	}
	if written > maxGeoDownloadBytes {
		f.Close()
		return fmt.Errorf("geo database from %s exceeds %d bytes", url, maxGeoDownloadBytes)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	// Verify against the upstream's published "<file>.sha256" sidecar
	// when one exists. A mismatch is fatal and the temp file is never
	// renamed into place. If no sidecar is published, warn (the file is
	// still installed, as before) — geo upstreams do not all publish
	// sidecars, so failing hard here would break geo downloads outright.
	if err := verifyGeoChecksum(url, h); err != nil {
		return err
	}

	if err := os.Rename(tmp, dst); err != nil {
		return fmt.Errorf("rename to destination: %w", err)
	}
	return nil
}

// verifyGeoChecksum checks the downloaded data against url+".sha256"
// when the sidecar is available. sum is the streaming hash already
// computed during download.
func verifyGeoChecksum(url string, sum interface{ Sum([]byte) []byte }) error {
	resp, err := checksumClient.Get(url + ".sha256")
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		nlog.Core().Warn("no SHA-256 sidecar published for geo database; skipping checksum verification", "url", url)
		return nil
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read geo checksum: %w", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return fmt.Errorf("empty geo checksum file for %s", url)
	}
	expected := fields[0]
	actual := hex.EncodeToString(sum.Sum(nil))
	if actual != expected {
		return fmt.Errorf("geo database SHA-256 mismatch for %s: expected %s, got %s", url, expected, actual)
	}
	return nil
}

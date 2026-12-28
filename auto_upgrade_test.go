package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
)

var (
	probeBinOnce sync.Once
	probeBinData []byte
	probeBinErr  error
)

func buildProbeBinary(t *testing.T, targetVersion string) []byte {
	t.Helper()
	// Build a minimal cross-platform executable that prints AGY_TEST_PROBE_VER
	// (defaulting to targetVersion) when invoked with --update-version.
	probeBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "agy-probe-build-*")
		if err != nil {
			probeBinErr = err
			return
		}
		defer os.RemoveAll(dir)
		src := `package main
import (
	"fmt"
	"os"
)
func main() {
	if len(os.Args) == 2 && os.Args[1] == "--update-version" {
		if v := os.Getenv("AGY_TEST_PROBE_VER"); v != "" {
			fmt.Println(v)
			return
		}
		fmt.Println("0.4.99")
	}
}
`
		srcPath := filepath.Join(dir, "main.go")
		if err := os.WriteFile(srcPath, []byte(src), 0600); err != nil {
			probeBinErr = err
			return
		}
		outName := "probe"
		if runtime.GOOS == "windows" {
			outName += ".exe"
		}
		outPath := filepath.Join(dir, outName)
		cmd := exec.Command("go", "build", "-o", outPath, srcPath)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off")
		if out, err := cmd.CombinedOutput(); err != nil {
			probeBinErr = &exec.Error{Name: "go build probe", Err: err}
			_ = out
			return
		}
		probeBinData, probeBinErr = os.ReadFile(outPath)
	})
	if probeBinErr != nil {
		t.Fatalf("buildProbeBinary failed: %v", probeBinErr)
	}
	t.Setenv("AGY_TEST_PROBE_VER", targetVersion)
	return probeBinData
}

func TestAutoUpgradeServerAndLocalSwitch(t *testing.T) {
	const nextVer = "0.4.99"
	probeBytes := buildProbeBinary(t, nextVer)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	rel, err := familyupdate.DescribeFor(familyupdate.PlatformID(), clientKind, nextVer, bytes.NewReader(probeBytes), priv)
	if err != nil {
		t.Fatalf("DescribeFor failed: %v", err)
	}

	origKey := releasePublicKey
	releasePublicKey = pubHex
	t.Cleanup(func() { releasePublicKey = origKey })

	// Isolate env audit so local dev proxies/hosts never block syncRun in tests.
	prevEnv := environSource
	prevHosts := hostsFileReader
	prevWinINet := winINetProxyProbe
	environSource = func() []string { return nil }
	hostsFileReader = func() ([]byte, error) { return nil, nil }
	winINetProxyProbe = func() (winINetProxyConfig, error) { return winINetProxyConfig{}, nil }
	t.Cleanup(func() {
		environSource = prevEnv
		hostsFileReader = prevHosts
		winINetProxyProbe = prevWinINet
	})

	setupHarness := func(t *testing.T, policyFn func(req *http.Request) clientPolicy) (
		dirs paths,
		updateHits *atomic.Int32,
		manualUpgradeHeaders func() []string,
	) {
		t.Helper()
		now := time.Now()
		dirs = testPaths(t)
		stubIdentity(t, account)
		family := newFakeFamily(now)
		updateHits = &atomic.Int32{}
		var mu sync.Mutex
		var manualHdrs []string
		var manualTargetHdrs []string

		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			switch req.URL.Path {
			case "/v1/policy":
				_, _ = io.ReadAll(io.LimitReader(req.Body, 8192))
				mu.Lock()
				manualHdrs = append(manualHdrs, req.Header.Get(hdrManualUpgrade))
				manualTargetHdrs = append(manualTargetHdrs, req.Header.Get(hdrManualTarget))
				mu.Unlock()
				pol := policyFn(req)
				rw.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(rw).Encode(pol)
				return
			case "/v1/update":
				updateHits.Add(1)
				rw.Header().Set("Content-Type", "application/octet-stream")
				rw.Header().Set("Content-Length", strconv.Itoa(len(probeBytes)))
				_, _ = rw.Write(probeBytes)
				return
			}
			family.ServeHTTP(rw, req)
		}))
		t.Cleanup(srv.Close)

		// Join as view-only (scope={}) so syncRun finishes cleanly right after /v1/policy
		// without needing local `agy usage` CLI execution.
		if _, err := dirs.join(srv.URL+"#"+family.secret+family.permit.Code, scope{}); err != nil {
			t.Fatalf("join failed: %v", err)
		}
		return dirs, updateHits, func() []string {
			mu.Lock()
			defer mu.Unlock()
			for i, capVal := range manualTargetHdrs {
				if capVal != "1" {
					t.Errorf("policy request #%d sent %s=%q, want \"1\"", i, hdrManualTarget, capVal)
				}
			}
			out := make([]string, len(manualHdrs))
			copy(out, manualHdrs)
			return out
		}
	}

	t.Run("server_autoUpgrade_false_suppresses_silent_upgrade_even_with_signed_release_and_targetVersion", func(t *testing.T) {
		dirs, updateHits, _ := setupHarness(t, func(*http.Request) clientPolicy {
			return clientPolicy{
				IntervalSeconds: 300,
				UploadAllowed:   false,
				AutoUpgrade:     boolPtr(false),
				TargetVersion:   nextVer,
				Update:          &rel,
			}
		})

		// Local preference defaults to ON.
		if !dirs.localAutoUpgradeEnabled() {
			t.Fatal("expected localAutoUpgradeEnabled to default to true")
		}

		// Both non-forced (watcher/startup) and forced syncRun MUST NOT download or install.
		for _, force := range []bool{false, true} {
			st := dirs.syncRun(force)
			if updateHits.Load() != 0 {
				t.Fatalf("force=%v: expected 0 /v1/update requests when server autoUpgrade=false, got %d", force, updateHits.Load())
			}
			if st.Update != "" {
				t.Fatalf("force=%v: expected empty st.Update when suppressed, got %q", force, st.Update)
			}
			if familyupdate.Newer(st.Update, version) {
				t.Fatalf("force=%v: watch restart condition must stay false when server autoUpgrade=false", force)
			}
			if st.ServerAutoUpgrade == nil || *st.ServerAutoUpgrade {
				t.Fatalf("force=%v: expected ServerAutoUpgrade=false, got %+v", force, st.ServerAutoUpgrade)
			}
			if st.AvailableUpdate != nextVer {
				t.Fatalf("force=%v: expected AvailableUpdate=%q, got %q", force, nextVer, st.AvailableUpdate)
			}
		}

		// Staged plugin-updates directory must remain absent.
		if _, err := os.Stat(filepath.Join(dirs.data, "plugin-updates", clientKind+".json")); !os.IsNotExist(err) {
			t.Fatalf("expected no staged update pointer when server autoUpgrade=false, err=%v", err)
		}

		// currentStatus reflects persisted ServerAutoUpgrade=false and AvailableUpdate.
		cur := dirs.currentStatus()
		if cur.ServerAutoUpgrade == nil || *cur.ServerAutoUpgrade {
			t.Fatalf("currentStatus().ServerAutoUpgrade = %v, want false", cur.ServerAutoUpgrade)
		}
		if cur.AvailableUpdate != nextVer {
			t.Fatalf("currentStatus().AvailableUpdate = %q, want %q", cur.AvailableUpdate, nextVer)
		}
	})

	t.Run("server_autoUpgrade_false_with_omitted_update_reports_server_disabled_on_manual_check", func(t *testing.T) {
		dirs, updateHits, manualHdrs := setupHarness(t, func(*http.Request) clientPolicy {
			return clientPolicy{
				IntervalSeconds: 300,
				UploadAllowed:   false,
				AutoUpgrade:     boolPtr(false),
				Update:          nil,
			}
		})

		st := dirs.syncRun(true)
		if updateHits.Load() != 0 || st.Update != "" || st.AvailableUpdate != "" {
			t.Fatalf("unexpected syncRun status: %+v hits=%d", st, updateHits.Load())
		}
		if st.ServerAutoUpgrade == nil || *st.ServerAutoUpgrade {
			t.Fatalf("expected ServerAutoUpgrade=false, got %v", st.ServerAutoUpgrade)
		}

		up := dirs.manualUpgrade()
		if updateHits.Load() != 0 {
			t.Fatalf("expected 0 /v1/update calls when server omits update, got %d", updateHits.Load())
		}
		if up.UpgradeResult != "server-disabled" {
			t.Fatalf("manualUpgrade().UpgradeResult = %q, want %q", up.UpgradeResult, "server-disabled")
		}
		hdrs := manualHdrs()
		if len(hdrs) < 2 || hdrs[len(hdrs)-1] != "1" {
			t.Fatalf("expected %s=1 header on manualUpgrade, got %v", hdrManualUpgrade, hdrs)
		}
	})

	t.Run("local_switch_off_suppresses_silent_upgrade_while_manual_upgrade_still_installs_signed_release", func(t *testing.T) {
		dirs, updateHits, manualHdrs := setupHarness(t, func(*http.Request) clientPolicy {
			// Legacy/default server: omits AutoUpgrade (defaults ON) and offers signed Release.
			return clientPolicy{
				IntervalSeconds: 300,
				UploadAllowed:   false,
				Update:          &rel,
			}
		})

		// Disable silent auto-upgrade locally.
		if err := dirs.setLocalAutoUpgrade(false); err != nil {
			t.Fatalf("setLocalAutoUpgrade(false) failed: %v", err)
		}
		if dirs.localAutoUpgradeEnabled() {
			t.Fatal("expected localAutoUpgradeEnabled to be false after disabling")
		}

		// Silent syncRun MUST NOT download or install.
		st := dirs.syncRun(true)
		if updateHits.Load() != 0 {
			t.Fatalf("expected 0 /v1/update requests with local switch OFF, got %d", updateHits.Load())
		}
		if st.Update != "" {
			t.Fatalf("expected empty st.Update with local switch OFF, got %q", st.Update)
		}
		if st.AutoUpgrade == nil || *st.AutoUpgrade {
			t.Fatalf("expected st.AutoUpgrade=false, got %v", st.AutoUpgrade)
		}
		if st.ServerAutoUpgrade == nil || !*st.ServerAutoUpgrade {
			t.Fatalf("expected st.ServerAutoUpgrade=true (default), got %v", st.ServerAutoUpgrade)
		}
		if st.AvailableUpdate != nextVer {
			t.Fatalf("expected st.AvailableUpdate=%q, got %q", nextVer, st.AvailableUpdate)
		}

		// Explicit manual upgrade DOES download, verify Ed25519 signature, and stage the release!
		up := dirs.manualUpgrade()
		if updateHits.Load() != 1 {
			t.Fatalf("expected 1 /v1/update request on manualUpgrade, got %d", updateHits.Load())
		}
		if up.UpgradeResult != "installed" {
			t.Fatalf("manualUpgrade().UpgradeResult = %q, want %q", up.UpgradeResult, "installed")
		}
		if up.Update != nextVer {
			t.Fatalf("manualUpgrade().Update = %q, want %q", up.Update, nextVer)
		}
		if up.AvailableUpdate != "" {
			t.Fatalf("manualUpgrade().AvailableUpdate = %q, want empty after install", up.AvailableUpdate)
		}
		// Local switch stays OFF even after one-time manual upgrade.
		if dirs.localAutoUpgradeEnabled() {
			t.Fatal("manualUpgrade must not silently flip localAutoUpgradeEnabled back to true")
		}
		hdrs := manualHdrs()
		if len(hdrs) < 2 || hdrs[0] != "" || hdrs[len(hdrs)-1] != "1" {
			t.Fatalf("unexpected %s headers: %v", hdrManualUpgrade, hdrs)
		}
		// Verify staged pointer file exists and matches signed release.
		rawPtr, err := os.ReadFile(filepath.Join(dirs.data, "plugin-updates", clientKind+".json"))
		if err != nil {
			t.Fatalf("expected staged update pointer after manualUpgrade: %v", err)
		}
		var staged familyupdate.Release
		if err := json.Unmarshal(rawPtr, &staged); err != nil || staged.Version != nextVer {
			t.Fatalf("staged pointer = %+v (err=%v), want version %s", staged, err, nextVer)
		}
	})

	t.Run("server_autoUpgrade_false_with_manualTarget_true_installs_when_local_on", func(t *testing.T) {
		dirs, updateHits, manualHdrs := setupHarness(t, func(req *http.Request) clientPolicy {
			if req.Header.Get(hdrManualTarget) != "1" {
				t.Errorf("expected %s=1 header on /v1/policy, got %q", hdrManualTarget, req.Header.Get(hdrManualTarget))
			}
			return clientPolicy{
				IntervalSeconds: 300,
				UploadAllowed:   false,
				AutoUpgrade:     boolPtr(false),
				ManualTarget:    true,
				TargetVersion:   nextVer,
				Update:          &rel,
			}
		})

		if !dirs.localAutoUpgradeEnabled() {
			t.Fatal("expected localAutoUpgradeEnabled to default to true")
		}

		st := dirs.syncRun(true)
		if updateHits.Load() != 1 {
			t.Fatalf("expected 1 /v1/update request for admin manualTarget when localAuto=true, got %d", updateHits.Load())
		}
		if st.Update != nextVer {
			t.Fatalf("st.Update = %q, want %q", st.Update, nextVer)
		}
		if st.AvailableUpdate != "" {
			t.Fatalf("st.AvailableUpdate = %q, want empty after install", st.AvailableUpdate)
		}
		if st.ManualTarget {
			t.Fatal("st.ManualTarget = true, want false after install")
		}
		if st.ServerAutoUpgrade == nil || *st.ServerAutoUpgrade {
			t.Fatalf("st.ServerAutoUpgrade = %v, want false", st.ServerAutoUpgrade)
		}
		_ = manualHdrs()

		rawPtr, err := os.ReadFile(filepath.Join(dirs.data, "plugin-updates", clientKind+".json"))
		if err != nil {
			t.Fatalf("expected staged update pointer after manualTarget install: %v", err)
		}
		var staged familyupdate.Release
		if err := json.Unmarshal(rawPtr, &staged); err != nil || staged.Version != nextVer {
			t.Fatalf("staged pointer = %+v (err=%v), want version %s", staged, err, nextVer)
		}
	})

	t.Run("server_autoUpgrade_false_with_manualTarget_true_respects_local_off", func(t *testing.T) {
		dirs, updateHits, manualHdrs := setupHarness(t, func(*http.Request) clientPolicy {
			return clientPolicy{
				IntervalSeconds: 300,
				UploadAllowed:   false,
				AutoUpgrade:     boolPtr(false),
				ManualTarget:    true,
				TargetVersion:   nextVer,
				Update:          &rel,
			}
		})

		if err := dirs.setLocalAutoUpgrade(false); err != nil {
			t.Fatalf("setLocalAutoUpgrade(false) failed: %v", err)
		}

		st := dirs.syncRun(true)
		if updateHits.Load() != 0 {
			t.Fatalf("expected 0 /v1/update requests when localAuto=false even with manualTarget=true, got %d", updateHits.Load())
		}
		if st.Update != "" {
			t.Fatalf("st.Update = %q, want empty when localAuto=false", st.Update)
		}
		if st.AvailableUpdate != nextVer {
			t.Fatalf("st.AvailableUpdate = %q, want %q", st.AvailableUpdate, nextVer)
		}
		if !st.ManualTarget {
			t.Fatal("st.ManualTarget = false, want true when localAuto=false defers targeted upgrade")
		}
		if st.ServerAutoUpgrade == nil || *st.ServerAutoUpgrade {
			t.Fatalf("st.ServerAutoUpgrade = %v, want false", st.ServerAutoUpgrade)
		}

		cur := dirs.currentStatus()
		if cur.AvailableUpdate != nextVer || !cur.ManualTarget {
			t.Fatalf("currentStatus() = %+v, want AvailableUpdate=%q ManualTarget=true", cur, nextVer)
		}

		// Explicit manual upgrade installs the targeted release and clears ManualTarget.
		up := dirs.manualUpgrade()
		if updateHits.Load() != 1 {
			t.Fatalf("expected 1 /v1/update request on manualUpgrade, got %d", updateHits.Load())
		}
		if up.UpgradeResult != "installed" || up.Update != nextVer || up.AvailableUpdate != "" || up.ManualTarget {
			t.Fatalf("unexpected manualUpgrade status: %+v", up)
		}
		if dirs.localAutoUpgradeEnabled() {
			t.Fatal("manualUpgrade must not flip localAutoUpgradeEnabled back to true")
		}
		_ = manualHdrs()
	})

	t.Run("default_both_on_allows_silent_auto_upgrade", func(t *testing.T) {
		dirs, updateHits, _ := setupHarness(t, func(*http.Request) clientPolicy {
			return clientPolicy{
				IntervalSeconds: 300,
				UploadAllowed:   false,
				AutoUpgrade:     boolPtr(true),
				Update:          &rel,
			}
		})

		st := dirs.syncRun(true)
		if updateHits.Load() != 1 {
			t.Fatalf("expected 1 /v1/update request when both server & local ON, got %d", updateHits.Load())
		}
		if st.Update != nextVer {
			t.Fatalf("st.Update = %q, want %q", st.Update, nextVer)
		}
		if st.AutoUpgrade == nil || !*st.AutoUpgrade {
			t.Fatalf("st.AutoUpgrade = %v, want true", st.AutoUpgrade)
		}
		if st.ServerAutoUpgrade == nil || !*st.ServerAutoUpgrade {
			t.Fatalf("st.ServerAutoUpgrade = %v, want true", st.ServerAutoUpgrade)
		}
	})

	t.Run("corrupt_preferences_file_fails_safe_and_rewrites_cleanly", func(t *testing.T) {
		dirs := testPaths(t)
		if err := ensureDataDir(dirs.data); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dirs.data, localPrefsFile), []byte("{corrupt"), 0600); err != nil {
			t.Fatal(err)
		}
		if dirs.localAutoUpgradeEnabled() {
			t.Fatal("corrupt preferences.json must fail-safe to false")
		}
		if err := dirs.setLocalAutoUpgrade(true); err != nil {
			t.Fatalf("setLocalAutoUpgrade(true) failed to repair corrupt prefs: %v", err)
		}
		if !dirs.localAutoUpgradeEnabled() {
			t.Fatal("expected localAutoUpgradeEnabled=true after rewrite")
		}
	})
}

func TestPolicyAutoUpgradeDecodeBackwardCompat(t *testing.T) {
	now := time.Now()
	dirs := testPaths(t)
	stubIdentity(t, account)
	_ = dirs

	var payload string
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/v1/policy" {
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte(payload))
	}))
	t.Cleanup(srv.Close)

	member := membership{
		Server: srv.URL,
		redemption: redemption{
			Permit: testPermit(now),
			Upload: hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32)),
		},
	}

	// Legacy server omitting autoUpgrade -> defaults ON.
	payload = `{"intervalSeconds":300,"uploadAllowed":true}`
	pol, err := member.policy(context.Background(), clientKind, version, "")
	if err != nil {
		t.Fatalf("legacy policy decode failed: %v", err)
	}
	if !pol.autoUpgradeAllowed() {
		t.Fatal("omitted autoUpgrade must default to true")
	}

	// New server returning autoUpgrade:false + manualTarget:true + targetVersion + unknown future field.
	payload = `{"intervalSeconds":300,"uploadAllowed":true,"autoUpgrade":false,"manualTarget":true,"targetVersion":"0.4.22","futureField":123}`
	pol, err = member.policy(context.Background(), clientKind, version, "")
	if err != nil {
		t.Fatalf("new policy decode failed: %v", err)
	}
	if pol.autoUpgradeAllowed() {
		t.Fatal("autoUpgrade:false must decode to autoUpgradeAllowed() == false")
	}
	if !pol.ManualTarget {
		t.Fatal("manualTarget:true must decode to ManualTarget == true")
	}
	if pol.TargetVersion != "0.4.22" {
		t.Fatalf("TargetVersion = %q, want 0.4.22", pol.TargetVersion)
	}
}

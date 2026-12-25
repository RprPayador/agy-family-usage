package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func newPinnedTestServer(t *testing.T, handler http.Handler) (*httptest.Server, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, base64.RawURLEncoding.EncodeToString(der)
}

func newConnectProxyServer(t *testing.T, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		hits.Add(1)
		target, err := net.DialTimeout("tcp", r.Host, 3*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			target.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, _, err := hj.Hijack()
		if err != nil {
			target.Close()
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() {
			_, _ = io.Copy(target, clientConn)
			target.Close()
		}()
		go func() {
			_, _ = io.Copy(clientConn, target)
			clientConn.Close()
		}()
	}))
	t.Cleanup(proxy.Close)
	return proxy
}

func TestEnvProxyURLAndNoProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:7897")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:7897")
	t.Setenv("NO_PROXY", "internal.local,.corp.example,10.0.0.0/8")

	reqRemote, _ := http.NewRequest(http.MethodPost, "https://family.example.com:7863/v1/check", nil)
	got, err := envProxyURL(reqRemote)
	if err != nil || got == nil || got.String() != "http://127.0.0.1:7897" {
		t.Fatalf("expected HTTPS_PROXY for remote host, got %v err=%v", got, err)
	}

	for _, directURL := range []string{
		"https://127.0.0.1:7863/v1/check",
		"https://localhost:7863/v1/check",
		"https://internal.local/v1/check",
		"https://api.corp.example/v1/check",
		"https://10.1.2.3:7863/v1/check",
	} {
		req, _ := http.NewRequest(http.MethodPost, directURL, nil)
		if u, err := envProxyURL(req); err != nil || u != nil {
			t.Fatalf("expected direct for %s, got proxy=%v err=%v", directURL, u, err)
		}
	}
}

func TestProxyKeepAlivePinnedTLSAndDeadProxyDirectFallback(t *testing.T) {
	now := time.Now()
	family := newFakeFamily(now)
	srv, certB64 := newPinnedTestServer(t, family)
	member := membership{
		Server: srv.URL,
		Cert:   certB64,
		redemption: redemption{
			Permit: family.permit,
			Upload: family.upload,
		},
	}

	// 1. Healthy CONNECT proxy tunnels pinned TLS cleanly (keeping RootCAs + VerifyConnection).
	var proxyHits atomic.Int32
	proxySrv := newConnectProxyServer(t, &proxyHits)
	proxyURL, _ := url.Parse(proxySrv.URL)
	prevResolver := proxyResolver
	proxyResolver = func(*http.Request) (*url.URL, error) { return proxyURL, nil }
	t.Cleanup(func() { proxyResolver = prevResolver })

	rep1, err := member.panelReport(context.Background())
	if err != nil || rep1.Group != "Group" {
		t.Fatalf("proxied pinned TLS request failed: err=%v rep=%+v", err, rep1)
	}
	if proxyHits.Load() < 1 {
		t.Fatalf("expected request to use configured CONNECT proxy, hits=%d", proxyHits.Load())
	}
	// Second request reuses pooled keep-alive connection over the existing CONNECT tunnel.
	rep2, err := member.panelReport(context.Background())
	if err != nil || rep2.Group != "Group" {
		t.Fatalf("second keep-alive proxied request failed: err=%v rep=%+v", err, rep2)
	}
	if proxyHits.Load() != 1 {
		t.Fatalf("expected pooled keep-alive reuse (1 CONNECT tunnel), got %d tunnels", proxyHits.Load())
	}

	// 2. Dead proxy falls back cleanly to direct dial with the same pinned TLS verification.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	ln.Close()
	deadProxyURL, _ := url.Parse("http://" + deadAddr)
	proxyResolver = func(*http.Request) (*url.URL, error) { return deadProxyURL, nil }

	// Clear cached idle proxy conn by using a second pinned server so direct dial is forced.
	srv2, certB64_2 := newPinnedTestServer(t, family)
	member2 := member
	member2.Server = srv2.URL
	member2.Cert = certB64_2

	rep3, err := member2.panelReport(context.Background())
	if err != nil || rep3.Group != "Group" {
		t.Fatalf("dead proxy did not fall back cleanly to direct pinned TLS: err=%v rep=%+v", err, rep3)
	}

	// 3. Wrong pinned leaf cert MUST still be rejected both via proxy and direct fallback.
	wrongPin := member2
	wrongPin.Cert = certB64 // cert of srv, not srv2
	if _, err := wrongPin.panelReport(context.Background()); err == nil {
		t.Fatal("mismatched pinned certificate was accepted")
	}
}

func TestReadOnlyCheckRetriesOnceOnTransientOfflineNotOnDenied(t *testing.T) {
	now := time.Now()
	family := newFakeFamily(now)
	var attempts atomic.Int32
	var mode atomic.Int32 // 0 = fail first with 502 then succeed, 1 = always 401 denied

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if mode.Load() == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if n == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		family.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	member := membership{
		Server:     srv.URL,
		redemption: redemption{Permit: family.permit, Upload: family.upload},
	}

	// panelReport retries once on transient 502 -> succeeds on attempt 2.
	rep, err := member.panelReport(context.Background())
	if err != nil || rep.Group != "Group" || attempts.Load() != 2 {
		t.Fatalf("panelReport retry failed: err=%v group=%q attempts=%d", err, rep.Group, attempts.Load())
	}

	// report() also retries once on transient 502 -> succeeds on attempt 2.
	attempts.Store(0)
	rep, err = member.report(context.Background())
	if err != nil || rep.Group != "Group" || attempts.Load() != 2 {
		t.Fatalf("report retry failed: err=%v group=%q attempts=%d", err, rep.Group, attempts.Load())
	}

	// 401 denied MUST NOT retry (exactly 1 attempt).
	attempts.Store(0)
	mode.Store(1)
	if _, err := member.panelReport(context.Background()); err != denied || attempts.Load() != 1 {
		t.Fatalf("denied should fail immediately without retry: err=%v attempts=%d", err, attempts.Load())
	}
}

func TestReadReportConcurrentCheckAndFreshQuotaCacheReuse(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	dirs := testPaths(t)
	stubIdentity(t, account)
	family := newFakeFamily(now)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/check" {
			time.Sleep(180 * time.Millisecond)
		}
		family.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	if _, err := dirs.join(srv.URL+"#"+family.secret+family.permit.Code, scope{}); err != nil {
		t.Fatal(err)
	}

	reset := now.Add(3 * 24 * time.Hour).UTC()
	rawUsage := []byte(`{"status":"SUCCESS","email":"` + account + `","command":{"name":"usage","data":{"groups":[` +
		`{"name":"Gemini Models","description":"Models within this group: Gemini Neon, Gemini Carbon","buckets":[` +
		`{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.8,"reset_time":"` + reset.Format(time.RFC3339) + `"}]}]}}}`)

	var quotaCalls atomic.Int32
	prevUsage := usageSource
	usageSource = func(ctx context.Context, _ paths) []byte {
		quotaCalls.Add(1)
		select {
		case <-time.After(180 * time.Millisecond):
			return rawUsage
		case <-ctx.Done():
			return nil
		}
	}
	t.Cleanup(func() { usageSource = prevUsage })

	// 1. Cold quota cache: /v1/check (180ms) and localQuota (180ms) run concurrently (<330ms instead of >=360ms).
	startAt := time.Now()
	res1 := dirs.readReport(false)
	elapsed := time.Since(startAt)
	if res1.Report == nil || res1.ReportState != "" || quotaCalls.Load() != 1 {
		t.Fatalf("cold concurrent readReport failed: state=%q calls=%d", res1.ReportState, quotaCalls.Load())
	}
	if elapsed >= 340*time.Millisecond {
		t.Fatalf("expected concurrent /v1/check + localQuota (<340ms), took %v", elapsed)
	}

	// 2. Warm quota cache (<2 min): readReport reuses quota.json without spawning agy usage at all.
	res2 := dirs.readReport(false)
	if res2.Report == nil || res2.ReportState != "" || quotaCalls.Load() != 1 {
		t.Fatalf("warm cache should not re-run agy usage: state=%q calls=%d", res2.ReportState, quotaCalls.Load())
	}
	if len(res2.Report.Pools) != 1 || res2.Report.Pools[0].Used == nil || *res2.Report.Pools[0].Used != 20 {
		raw, _ := json.Marshal(res2.Report.Pools)
		t.Fatalf("warm cached quota was not overlaid: %s", raw)
	}
}

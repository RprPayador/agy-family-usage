package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
)

const maxHostsFileBytes = 4 << 20

var (
	proxyEnvBlocked       = errors.New("proxy-env-blocked")
	errHostsFileTruncated = errors.New("hosts-file-truncated")
)

// agyEnvSignIns mirrors magpie-plus/internal/provider/agy_keyring.go.
// When any of these environment variables is non-empty (ignoring surrounding
// whitespace), AGY CLI does not run on the system keyring/credential manager
// sign-in (while Antigravity Desktop still uses the system keyring), so CLI
// attribution must treat the active CLI identity as empty.
var agyEnvSignIns = []string{
	"GEMINI_API_KEY",
	"GOOGLE_API_KEY",
	"AGY_ADC_AUTH",
	"GOOGLE_GENAI_USE_VERTEXAI",
}

// High-risk reverse-proxy / MITM API endpoint environment overrides (blocking).
var endpointOverrideEnvVars = []string{
	"CODE_ASSIST_ENDPOINT",
	"GOOGLE_GEMINI_BASE_URL",
	"GEMINI_API_BASE_URL",
}

// TLS certificate verification disable environment variables (blocking when set to "0").
// Reported using the server-accepted custom-ca:<VAR> prefix for /v1/policy compatibility.
var tlsDisableEnvVars = []string{
	"NODE_TLS_REJECT_UNAUTHORIZED",
}

// Custom CA trust environment variables recorded as non-blocking audit signals
// so legitimate developer/enterprise CA bundles (Conda, Python, curl, corp CA)
// are not blocked while remaining visible for diagnostics.
var customCAEnvVars = []string{
	"SSL_CERT_FILE",
	"SSL_CERT_DIR",
	"NODE_EXTRA_CA_CERTS",
	"REQUESTS_CA_BUNDLE",
	"CURL_CA_BUNDLE",
	"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
}

// Low-risk proxy environment variables recorded as audit signals without
// blocking sync when no high-risk tampering is present.
var proxyEnvVars = []string{
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"ALL_PROXY",
	"GRPC_PROXY",
}

// officialGoogleHosts are the official Antigravity / Cloud Code API endpoints
// matched by evidence.go. Any static hosts override for these names is treated
// as a high-risk transparent proxy / hijack signal.
var officialGoogleHosts = []string{
	"cloudcode-pa.googleapis.com",
	"daily-cloudcode-pa.googleapis.com",
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// winINetProxyConfig represents Windows WinINET proxy settings (per-user HKCU
// or machine-level HKLM when ProxySettingsPerUser == 0).
type winINetProxyConfig struct {
	ProxyEnable   bool
	ProxyServer   string
	AutoConfigURL string
}

// envAuditInput bundles all external inputs required for environment and
// transport auditing so unit tests can inject deterministic values with no
// host side effects.
type envAuditInput struct {
	Environ        []string
	HostsContent   []byte
	HostsReadErr   error
	HostsTruncated bool
	WinINet        winINetProxyConfig
}

// envAuditResult summarizes blocking tamper signals and low-risk proxy audit
// signals. It intentionally contains only variable names, hostnames, and
// credential-stripped summaries — never secret values or proxy passwords.
type envAuditResult struct {
	Blocked          bool
	EnvSignInVars    []string
	EndpointVars     []string
	TLSDisableVars   []string
	CustomCAVars     []string
	HostsHijacks     []string
	ProxyVars        []string
	WinINetProxy     bool
	WinINetProxyHost string
	Reasons          []string
	Signals          []string
}

var (
	environSource     = os.Environ
	hostsFileReader   = readDefaultHostsFile
	winINetProxyProbe = readSystemWinINetProxy
)

func envMapUpper(environ []string) map[string][]string {
	out := make(map[string][]string, len(environ))
	for _, entry := range environ {
		key, val, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(strings.TrimSpace(key))
		if upper == "" {
			continue
		}
		if trimmed := strings.TrimSpace(val); trimmed != "" {
			out[upper] = append(out[upper], trimmed)
		}
	}
	return out
}

// detectEnvSignInOverride returns the canonical variable name of the first
// non-empty (after trimming whitespace) agyEnvSignIns variable found in
// environ, or "" if none is set.
func detectEnvSignInOverride(environ []string) string {
	env := envMapUpper(environ)
	for _, name := range agyEnvSignIns {
		if len(env[name]) > 0 {
			return name
		}
	}
	return ""
}

func readDefaultHostsFile() ([]byte, error) {
	path := defaultHostsPath()
	if path == "" {
		return nil, nil
	}
	return readHostsFile(path)
}

func readHostsFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxHostsFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxHostsFileBytes {
		return data[:maxHostsFileBytes], errHostsFileTruncated
	}
	return data, nil
}

// runEnvAudit collects the current process environment, system hosts file, and
// Windows WinINET proxy configuration (where applicable) and evaluates them.
// Missing hosts files and registry read errors are tolerated; unreadable or
// oversized hosts files fail closed.
func runEnvAudit() envAuditResult {
	hostsContent, hostsErr := hostsFileReader()
	hostsTruncated := errors.Is(hostsErr, errHostsFileTruncated)
	if hostsTruncated {
		hostsErr = nil
	}
	winINet, _ := winINetProxyProbe()
	return auditEnvironment(envAuditInput{
		Environ:        environSource(),
		HostsContent:   hostsContent,
		HostsReadErr:   hostsErr,
		HostsTruncated: hostsTruncated,
		WinINet:        winINet,
	})
}

// auditEnvironment is a pure, side-effect-free evaluator for environment,
// hosts, and WinINET transport risk signals.
func auditEnvironment(in envAuditInput) envAuditResult {
	var res envAuditResult
	env := envMapUpper(in.Environ)

	for _, name := range agyEnvSignIns {
		if len(env[name]) > 0 {
			res.EnvSignInVars = append(res.EnvSignInVars, name)
			res.Signals = append(res.Signals, "env-signin:"+name)
		}
	}

	for _, name := range endpointOverrideEnvVars {
		if len(env[name]) > 0 {
			res.EndpointVars = append(res.EndpointVars, name)
			res.Reasons = append(res.Reasons, "endpoint-override:"+name)
			res.Blocked = true
		}
	}

	for _, name := range tlsDisableEnvVars {
		if slices.Contains(env[name], "0") {
			res.TLSDisableVars = append(res.TLSDisableVars, name)
			res.Reasons = append(res.Reasons, "custom-ca:"+name)
			res.Blocked = true
		}
	}

	for _, name := range customCAEnvVars {
		if len(env[name]) > 0 {
			res.CustomCAVars = append(res.CustomCAVars, name)
			res.Signals = append(res.Signals, "custom-ca:"+name)
		}
	}

	if hijacks := auditHostsContent(in.HostsContent); len(hijacks) > 0 {
		res.HostsHijacks = hijacks
		for _, h := range hijacks {
			res.Reasons = append(res.Reasons, "hosts-hijack:"+h)
		}
		res.Blocked = true
	}
	if in.HostsTruncated {
		res.HostsHijacks = append(res.HostsHijacks, "audit-truncated")
		res.Reasons = append(res.Reasons, "hosts-hijack:audit-truncated")
		res.Blocked = true
	}
	if in.HostsReadErr != nil {
		res.HostsHijacks = append(res.HostsHijacks, "audit-unreadable")
		res.Reasons = append(res.Reasons, "hosts-hijack:audit-unreadable")
		res.Blocked = true
	}

	for _, name := range proxyEnvVars {
		if len(env[name]) > 0 {
			res.ProxyVars = append(res.ProxyVars, name)
			res.Signals = append(res.Signals, "proxy-env:"+name)
		}
	}

	var winINetParts []string
	if in.WinINet.ProxyEnable && strings.TrimSpace(in.WinINet.ProxyServer) != "" {
		res.WinINetProxy = true
		if host := sanitizeProxySummary(in.WinINet.ProxyServer); host != "" {
			winINetParts = append(winINetParts, host)
		}
	}
	if pac := strings.TrimSpace(in.WinINet.AutoConfigURL); pac != "" {
		res.WinINetProxy = true
		if pacHost := sanitizeSingleProxyTarget(pac); pacHost != "" {
			winINetParts = append(winINetParts, "pac="+pacHost)
		}
	}
	if res.WinINetProxy {
		res.WinINetProxyHost = strings.Join(winINetParts, ";")
		if res.WinINetProxyHost != "" {
			res.Signals = append(res.Signals, "wininet-proxy:"+res.WinINetProxyHost)
		} else {
			res.Signals = append(res.Signals, "wininet-proxy")
		}
	}

	return res
}

// diagnosticSummary returns a stable, secret-free slice of audit entries
// suitable for persisting in stateData.Audit and reportStatus.Audit.
func (r envAuditResult) diagnosticSummary() []string {
	total := len(r.Reasons) + len(r.Signals)
	if total == 0 {
		return nil
	}
	out := make([]string, 0, total)
	out = append(out, r.Reasons...)
	out = append(out, r.Signals...)
	return out
}

func classifyHostsAddr(raw string) string {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return "invalid-ip"
	}
	addr = addr.WithZone("").Unmap()
	switch {
	case addr.IsLoopback():
		return "loopback"
	case addr.IsUnspecified():
		return "unspecified"
	case addr.IsPrivate():
		return "private"
	case addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast():
		return "link-local"
	case cgnatPrefix.Contains(addr):
		return "cgnat"
	case !addr.IsGlobalUnicast():
		return "non-global"
	default:
		return "static-override"
	}
}

func auditHostsContent(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	var findings []string
	seen := map[string]bool{}
	reader := bufio.NewReader(bytes.NewReader(raw))
	for {
		line, err := readHostsLine(reader)
		if len(line) > 0 {
			auditHostsLine(line, seen, &findings)
		}
		if err != nil {
			break
		}
	}
	return findings
}

func readHostsLine(reader *bufio.Reader) (string, error) {
	var buf []byte
	inComment := false
	for {
		chunk, isPrefix, err := reader.ReadLine()
		if !inComment && len(chunk) > 0 {
			if idx := bytes.IndexByte(chunk, '#'); idx >= 0 {
				buf = append(buf, chunk[:idx]...)
				inComment = true
			} else {
				buf = append(buf, chunk...)
			}
		}
		if !isPrefix || err != nil {
			if len(buf) == 0 {
				return "", err
			}
			return string(buf), err
		}
	}
}

func auditHostsLine(line string, seen map[string]bool, findings *[]string) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return
	}
	ipField := fields[0]
	for _, host := range fields[1:] {
		normalized := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if !slices.Contains(officialGoogleHosts, normalized) {
			continue
		}
		kind := classifyHostsAddr(ipField)
		entry := normalized + "->" + kind
		if !seen[entry] {
			seen[entry] = true
			*findings = append(*findings, entry)
		}
	}
}

// sanitizeProxySummary removes any embedded userinfo/credentials from a proxy
// URL or WinINET ProxyServer specification (e.g.
// "http=user:secret@proxy.local:8080;https=proxy2.local:8443") and returns a
// compact, credential-free host summary.
func sanitizeProxySummary(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parts := strings.Split(raw, ";")
	var cleaned []string
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		prefix := ""
		target := part
		if eq := strings.IndexByte(part, '='); eq > 0 && !strings.Contains(part[:eq], "://") {
			prefix = strings.ToLower(strings.TrimSpace(part[:eq])) + "="
			target = strings.TrimSpace(part[eq+1:])
		}
		host := sanitizeSingleProxyTarget(target)
		if host != "" {
			cleaned = append(cleaned, prefix+host)
		}
	}
	return strings.Join(cleaned, ";")
}

func sanitizeSingleProxyTarget(target string) string {
	if target == "" {
		return ""
	}
	candidate := target
	hasScheme := strings.Contains(candidate, "://")
	if !hasScheme {
		candidate = "http://" + candidate
	}
	if u, err := url.Parse(candidate); err == nil && u.Host != "" {
		if hasScheme {
			return strings.ToLower(u.Scheme) + "://" + u.Host
		}
		return u.Host
	}
	// Fallback: strip any userinfo before '@' and drop path/query.
	if at := strings.LastIndexByte(target, '@'); at >= 0 {
		target = target[at+1:]
	}
	if slash := strings.IndexAny(target, "/?#"); slash >= 0 {
		target = target[:slash]
	}
	return strings.TrimSpace(target)
}

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
)

//go:embed panel.html
var familyPanel string

const panelURI = "ui://agy-usage/family.html"
const panelMIME = "text/html;profile=mcp-app"
const panelTokenPlaceholder = "__AGY_PANEL_TOKEN__"
const restartRequiredState = "restart-required"
const maxDiskVersionFileBytes = 32 << 10

var panelDiskUpgradeProbe func(paths) string

func readRegularVersionFile(path string, maxBytes int64) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxBytes {
		return ""
	}
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		return ""
	}
	var doc struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return ""
	}
	candidate := strings.TrimSpace(doc.Version)
	if !familyupdate.Newer(candidate, "0.0.0") {
		return ""
	}
	return candidate
}

// detectInstalledUpgrade checks whether a newer plugin version has been
// installed on disk (manifest.json, plugin.json, or staged update descriptor)
// while this long-lived MCP process is still running an older in-memory binary.
// Fails open safely (returns "") whenever metadata files are absent or unreadable.
func (dirs paths) detectInstalledUpgrade() string {
	if panelDiskUpgradeProbe != nil {
		return panelDiskUpgradeProbe(dirs)
	}
	best := ""
	consider := func(candidate string) {
		if candidate == "" || !familyupdate.Newer(candidate, version) {
			return
		}
		if best == "" || familyupdate.Newer(candidate, best) {
			best = candidate
		}
	}
	if exePath, err := executablePath(); err == nil && strings.TrimSpace(exePath) != "" {
		root := pluginRootDirWithHome(exePath, dirs.home)
		if root != "" {
			consider(readRegularVersionFile(filepath.Join(root, "manifest.json"), maxDiskVersionFileBytes))
			consider(readRegularVersionFile(filepath.Join(root, "plugin.json"), maxDiskVersionFileBytes))
		}
	}
	if dataDir := strings.TrimSpace(dirs.data); dataDir != "" {
		consider(readRegularVersionFile(filepath.Join(dataDir, "plugin-updates", clientKind+".json"), 4096))
	}
	if trusted := strings.TrimSpace(dirs.trustedDataDir()); trusted != "" && trusted != strings.TrimSpace(dirs.data) {
		consider(readRegularVersionFile(filepath.Join(trusted, "plugin-updates", clientKind+".json"), 4096))
	}
	return best
}

func restartRequiredResult(installed string) panelResult {
	status := reportStatus{
		State:            restartRequiredState,
		Version:          version,
		InstalledVersion: installed,
	}
	res := localResult(status)
	res.ReportState = restartRequiredState
	return res
}

type commandReport struct {
	Local       reportStatus  `json:"local"`
	Report      *familyReport `json:"report,omitempty"`
	ReportState string        `json:"reportState,omitempty"`
}

type panelResult struct {
	commandReport
	Personal []personalWindow       `json:"personal"`
	Limits   map[string]memberLimit `json:"limits,omitempty"`
}

func (member membership) panelReportOnce(ctx context.Context) (familyReport, error) {
	headers := map[string]string{
		"Accept":                  reportMediaType,
		"X-Magpie-Family-Metrics": "1",
		"X-Magpie-Family-Limits":  "1",
		hdrEstimateMeta:           "1",
	}
	response, err := member.raw(ctx, http.MethodPost, "/v1/check", member.Upload, nil, headers)
	if err != nil {
		return familyReport{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return familyReport{}, offline
	}
	if response.Header.Get("Content-Type") != reportMediaType {
		return familyReport{}, reportUnavailable
	}
	var report familyReport
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(body) > limit || !decodeResponse(body, &report) || report.Group == "" || report.Now <= 0 ||
		len(report.Members) == 0 || len(report.Members) > 64 || len(report.Pools) > 32 || len(report.Limits) > 32 {
		return familyReport{}, reportUnavailable
	}
	return report, nil
}

func (member membership) panelReport(ctx context.Context) (familyReport, error) {
	return runReadOnlyCheckWithRetry(ctx, member.panelReportOnce)
}

func localResult(status reportStatus) panelResult {
	return panelResult{commandReport: commandReport{Local: status}, Personal: []personalWindow{}}
}

func (dirs paths) panelStatus() panelResult {
	return dirs.readReport(true)
}

func (dirs paths) readReport(withPersonal bool) panelResult {
	if newer := dirs.detectInstalledUpgrade(); newer != "" {
		return restartRequiredResult(newer)
	}
	member, status := dirs.loadStatus()
	result := localResult(status)
	if member == (membership{}) {
		if status.State == "identity" {
			result.ReportState = "identity"
		}
		return result
	}
	login := dirs.login()
	if !member.Permit.matches(login, time.Now().UnixMilli()) {
		result.ReportState = "identity"
		if member.Permit.Until <= time.Now().UnixMilli() {
			result.ReportState = "expired"
		}
		return result
	}
	if runEnvAudit().Blocked {
		result.ReportState = proxyEnvBlocked.Error()
		return result
	}
	httpCtx, httpCancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer httpCancel()

	// Reuse fresh cached quota.json (<2 min for same login/membership) without
	// spawning `agy usage`; otherwise run localQuota concurrently with /v1/check.
	qc, haveFreshQuota := dirs.readCachedQuota(member, login, quotaCacheTTL)
	if haveFreshQuota && cachedQuotaHasExpiredPool([]byte(qc.Raw), login, member.Permit, qc.At, time.Now().UnixMilli()) {
		haveFreshQuota = false
	}
	var quotaCh chan quotaCache
	var qCancel context.CancelFunc
	if !haveFreshQuota {
		var qCtx context.Context
		qCtx, qCancel = context.WithTimeout(context.Background(), 10*time.Second)
		defer qCancel()
		quotaCh = make(chan quotaCache, 1)
		go func() {
			fetched := dirs.localQuota(qCtx, member, login)
			if fetched.Raw == "" {
				if stale, ok := dirs.readCachedQuota(member, login, quotaOverlayFallback); ok {
					fetched = stale
				}
			}
			quotaCh <- fetched
		}()
	}

	var report familyReport
	var limits map[string]memberLimit
	var err error
	if withPersonal {
		report, err = member.panelReport(httpCtx)
		limits = report.Limits
	} else {
		report, err = member.report(httpCtx)
		limits = report.Limits
	}
	if err != nil {
		if qCancel != nil {
			qCancel()
			<-quotaCh
		}
	} else {
		if quotaCh != nil {
			qc = <-quotaCh
		}
		nowMS := time.Now().UnixMilli()
		localPools := parseLocalUsage([]byte(qc.Raw), login, member.Permit, qc.At)
		overlayLocalQuota(&report, localPools, member, qc.At, nowMS)
		if withPersonal {
			result.Personal = dirs.personal(member, login, &report, nowMS, result.Local.Interval)
			if len(result.Personal) == 0 {
				scanCtx, scanCancel := context.WithTimeout(context.Background(), 8*time.Second)
				result.Personal = dirs.scanPersonalReadOnly(scanCtx, member, login, &report, localPools, nowMS)
				scanCancel()
			}
		}
		err = dirs.guard(member, login, time.Now())
		if err == nil && runEnvAudit().Blocked {
			err = proxyEnvBlocked
		}
	}
	if err != nil {
		result.Personal = []personalWindow{}
		result.ReportState = err.Error()
		return result
	}
	result.Report = &report
	result.Limits = limits
	return result
}

func overlayLocalQuota(report *familyReport, localPools []localQuotaReading, member membership, readAt, now int64) {
	if report == nil || len(localPools) == 0 || readAt <= 0 || now-readAt > (10*time.Minute).Milliseconds() || readAt > now+(2*time.Minute).Milliseconds() {
		return
	}
	for _, lp := range localPools {
		idx := -1
		for i := range report.Pools {
			if report.Pools[i].Name == lp.Pool {
				idx = i
				break
			}
		}
		if idx >= 0 {
			p := &report.Pools[idx]
			// Guard against cross-cycle contamination when both sides carry a reset deadline.
			if lp.Reset > 0 && p.Reset > 0 && lp.Reset != p.Reset {
				continue
			}
			if p.Used == nil || (lp.Read > p.Read && (lp.Reset > 0 || p.Reset == 0)) {
				u := lp.Used
				p.Used = &u
				p.Read = lp.Read
				p.QuotaReadAt = lp.Read / 1000
				p.QuotaSource = "agy-cli"
				if lp.Reset > 0 && p.Reset == 0 {
					p.Reset = lp.Reset
					if p.Start == 0 {
						p.Start = lp.Reset - week
					}
				}
				if p.LastUsageAt > 0 && p.QuotaReadAt >= p.LastUsageAt-60 {
					p.QuotaBehindUsage = false
					p.QuotaLagSeconds = 0
				}
			}
			if lp.SessionUsed != nil && (p.SessionUsed == nil || lp.Read >= p.Read) {
				su := *lp.SessionUsed
				p.SessionUsed = &su
				p.SessionReset = lp.SessionReset
			}
			continue
		}
		if len(report.Pools) >= 32 {
			continue
		}
		if lp.Reset == 0 || member.Scope == (scope{}) {
			u := lp.Used
			mp := memberPool{
				Name:        lp.Pool,
				Used:        &u,
				Read:        lp.Read,
				Reset:       lp.Reset,
				QuotaSource: "agy-cli",
				QuotaReadAt: lp.Read / 1000,
			}
			if lp.Reset > 0 {
				mp.Start = lp.Reset - week
			}
			if lp.SessionUsed != nil {
				su := *lp.SessionUsed
				mp.SessionUsed = &su
				mp.SessionReset = lp.SessionReset
			}
			report.Pools = append(report.Pools, mp)
		}
	}
}

type panelAction struct {
	Op          string `json:"op"`
	Invite      string `json:"invite"`
	Scope       scope  `json:"scope"`
	Consent     bool   `json:"consent"`
	History     *bool  `json:"history,omitempty"`
	AutoUpgrade *bool  `json:"autoUpgrade,omitempty"`
	PanelToken  string `json:"panelToken,omitempty"`
}

func (dirs paths) panelAction(input panelAction) panelResult {
	if newer := dirs.detectInstalledUpgrade(); newer != "" {
		return restartRequiredResult(newer)
	}
	switch input.Op {
	case "status", "":
		return dirs.panelStatus()
	case "sync":
		status := dirs.syncRun(true)
		result := dirs.panelStatus()
		result.Local = status
		return result
	case "join":
		if input.Scope.Gateway {
			return localResult(reportStatus{State: "invite"})
		}
		selection := input.Scope
		if selection == (scope{}) {
			selection = scope{CLI: true, Desktop: true}
		}
		history := true
		if input.History != nil {
			history = *input.History
		}
		status, err := dirs.joinHistory(input.Invite, selection, history)
		if err != nil {
			status.State = err.Error()
			return localResult(status)
		}
		dirs.startWatch()
		return dirs.panelStatus()
	case "leave":
		return localResult(dirs.stopWithConsent(input.Consent))
	case "set-auto-upgrade":
		if input.AutoUpgrade == nil {
			return localResult(reportStatus{State: "invite"})
		}
		if err := dirs.setLocalAutoUpgrade(*input.AutoUpgrade); err != nil {
			return localResult(reportStatus{State: invalidStorage.Error()})
		}
		return localResult(dirs.currentStatus())
	case "upgrade":
		return localResult(dirs.manualUpgrade())
	default:
		return localResult(reportStatus{State: "invite"})
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type panelSession struct {
	dirs       paths
	panelToken string
}

func newPanelSession(dirs paths) *panelSession {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		panic(err)
	}
	return &panelSession{
		dirs:       dirs,
		panelToken: hex.EncodeToString(buf[:]),
	}
}

func servePanel(dirs paths, input io.Reader, output io.Writer) {
	session := newPanelSession(dirs)
	lines := bufio.NewScanner(input)
	lines.Buffer(make([]byte, 4096), 256<<10)
	send := json.NewEncoder(output)
	for lines.Scan() {
		var request rpcRequest
		var response rpcResponse
		response.JSONRPC, response.ID = "2.0", json.RawMessage("null")
		if json.Unmarshal(lines.Bytes(), &request) != nil {
			response.Error = &rpcError{Code: -32700, Message: "Invalid JSON"}
		} else if request.JSONRPC != "2.0" || request.Method == "" {
			response.Error = &rpcError{Code: -32600, Message: "Invalid request"}
		} else if len(request.ID) == 0 {
			continue
		} else {
			response.ID = request.ID
			response.Result, response.Error = session.handlePanelRPC(request)
		}
		if send.Encode(response) != nil {
			return
		}
	}
}

func panelResource() map[string]any {
	return map[string]any{"uri": panelURI, "name": "家庭组用量", "mimeType": panelMIME}
}

func panelTools() []map[string]any {
	empty := map[string]any{"type": "object", "additionalProperties": false}
	entry := map[string]any{
		"name": "family_usage", "title": "家庭组用量", "description": "打开当前家庭的用量面板。",
		"inputSchema": empty, "annotations": map[string]bool{"readOnlyHint": true},
		"_meta": map[string]any{
			"ui": map[string]any{"resourceUri": panelURI, "visibility": []string{"app"}},
			"com.google.antigravity/ui": map[string]any{"entrypoints": []map[string]string{
				{"type": "global", "title": "家庭组用量"}, {"type": "aux_pane", "title": "家庭组用量"},
			}},
		},
	}
	local := map[string]any{
		"name": "family_panel_action", "description": "在家庭组用量页面查看或管理本机授权。",
		"inputSchema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"op"}, "properties": map[string]any{
			"op":          map[string]any{"type": "string", "enum": []string{"status", "sync", "join", "leave", "set-auto-upgrade", "upgrade"}},
			"scope":       map[string]string{"type": "object"},
			"invite":      map[string]string{"type": "string"},
			"consent":     map[string]string{"type": "boolean"},
			"history":     map[string]string{"type": "boolean"},
			"autoUpgrade": map[string]string{"type": "boolean"},
			"panelToken":  map[string]string{"type": "string"},
		}},
		"annotations": map[string]bool{
			"readOnlyHint":    false,
			"destructiveHint": true,
			"idempotentHint":  false,
			"openWorldHint":   true,
		},
		"_meta": map[string]any{"ui": map[string]any{"visibility": []string{"app"}}},
	}
	return []map[string]any{entry, local}
}

func (s *panelSession) validPanelToken(candidate string) bool {
	return len(s.panelToken) > 0 && subtle.ConstantTimeCompare([]byte(candidate), []byte(s.panelToken)) == 1
}

func (s *panelSession) handlePanelRPC(request rpcRequest) (any, *rpcError) {
	bad := &rpcError{Code: -32602, Message: "Invalid parameters"}
	switch request.Method {
	case "initialize":
		var args struct {
			Version string `json:"protocolVersion"`
		}
		if json.Unmarshal(request.Params, &args) != nil {
			return nil, bad
		}
		switch args.Version {
		case "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-01-26":
		default:
			args.Version = "2025-11-25"
		}
		return map[string]any{"protocolVersion": args.Version, "serverInfo": map[string]string{"name": "agy-family-usage", "version": version},
			"capabilities": map[string]any{"tools": map[string]any{}, "resources": map[string]any{}}}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": panelTools()}, nil
	case "resources/list":
		return map[string]any{"resources": []any{panelResource()}}, nil
	case "resources/templates/list":
		return map[string]any{"resourceTemplates": []any{}}, nil
	case "resources/read":
		var args struct {
			URI string `json:"uri"`
		}
		if json.Unmarshal(request.Params, &args) != nil || args.URI != panelURI {
			return nil, bad
		}
		content := panelResource()
		delete(content, "name")
		content["text"] = strings.Replace(familyPanel, panelTokenPlaceholder, s.panelToken, 1)
		return map[string]any{"contents": []any{content}}, nil
	case "tools/call":
		var args struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if json.Unmarshal(request.Params, &args) != nil {
			return nil, bad
		}
		content := []map[string]string{{"type": "text", "text": "家庭组用量"}}
		if args.Name == "family_usage" {
			return map[string]any{"content": content}, nil
		}
		var action panelAction
		if args.Name != "family_panel_action" || !strict(args.Arguments, &action) {
			return nil, bad
		}
		switch action.Op {
		case "status", "":
		default:
			if !s.validPanelToken(action.PanelToken) {
				return nil, &rpcError{Code: -32001, Message: "Unauthorized panel action"}
			}
		}
		return map[string]any{"content": content, "structuredContent": s.dirs.panelAction(action)}, nil
	default:
		return nil, &rpcError{Code: -32601, Message: "Method not found"}
	}
}

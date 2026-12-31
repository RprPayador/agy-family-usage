package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

type tokens struct {
	Input  int64 `json:"in"`
	Output int64 `json:"out"`
	Write  int64 `json:"cache_write"`
	Read   int64 `json:"cache_read"`
	Hour   int64 `json:"cache_write_1h"`
}

func (counts tokens) valid() bool {
	return min(counts.Input, counts.Output, counts.Read, counts.Write, counts.Hour) >= 0 &&
		max(counts.Input, counts.Output, counts.Read, counts.Write) <= 1<<31 && counts.Hour <= counts.Write &&
		counts.Input+counts.Output+counts.Read+counts.Write > 0
}

type call struct {
	tokens
	ID            string    `json:"response_id"`
	Model         string    `json:"model"`
	At            time.Time `json:"t"`
	Began, End    time.Time `json:"-"`
	Overlap       bool      `json:"-"`
	DesktopRoot   string    `json:"-"`
	VSCodeHub     bool      `json:"-"`
	ConfirmedSelf bool      `json:"-"`
}

const (
	desktopLogBufBytes        = 128 << 10
	desktopLogOverlap         = 64
	maxDesktopLogDelta        = 16 << 20
	maxDesktopLogEntries      = 100000
	desktopLogSkew            = 2 * time.Minute
	desktopProofMaxAge        = 14 * 24 * time.Hour
	maxDesktopProofs          = 20000
	verifiedCallMaxAge        = 14 * 24 * time.Hour
	maxVerifiedCalls          = 100000
	maxGenMetadataRow         = 33554432
	stepsMaxAttempts          = 3
	maxStepDBCacheEntries     = 2048
	stepTempDirPrefix         = "agy-steps-"
	stepTempRemoveMaxAttempts = 5
	stepTempDirMaxAge         = 30 * time.Minute
	stepTempCleanupInterval   = 10 * time.Minute
	stepCopyChunkBytes        = 1 << 20
	genMetadataBatchSize      = 256
	maxStepScanWorkers        = 4
)

// SQLite conversation scanning budgets (variables so unit tests can exercise
// limits with small fixtures).
var (
	maxCLISessionDirs        = 2048
	maxConversationDBFiles   = 2048
	maxConversationDBBytes   = int64(256 << 20)
	maxConversationStepsRows = 50000
	maxGenMetadataTotalBytes = int64(64 << 20)
	maxConversationDBTimeout = 10 * time.Second
	stepStaticQuiesceWindow  = 2 * time.Second
	newConversationDBContext = func(ctx context.Context) (context.Context, context.CancelFunc) {
		if maxConversationDBTimeout > 0 {
			return context.WithTimeout(ctx, maxConversationDBTimeout)
		}
		return ctx, func() {}
	}

	errStepDBTooLarge   = errors.New("step database exceeds snapshot size limit")
	errStepDBNotRegular = errors.New("step database path is not a regular file")
	statStepDBFn        = statStepDB
)

var (
	maxDesktopLogBytes       int64 = 64 << 20
	maxLogIDEntries                = maxDesktopLogEntries
	maxVSCodeStateDBBytes    int64 = 64 << 20
	maxVSCodeStateValueBytes int64 = 16 << 20
	maxVSCodeStateDBTimeout        = 3 * time.Second
	maxVSCodeHubLogFiles           = 256
	maxHubDiscoveryFileBytes int64 = 64 << 10
)

const (
	vscodeExtensionStateKey = "google.google-antigravity"
	vscodeAccountSwitchFile = "vscode-account-switch.json"
)

var (
	processName              = regexp.MustCompile(`^(?:acp-server-\d{8}_\d{6}-\d+|cli-\d{8}_\d{6})\.log$`)
	consumer                 = regexp.MustCompile(`^I\d{4} \d\d:\d\d:\d\d\.\d+\s+\d+ server_oauth\.go:\d+\] applyAuthResult: email=([^,\s]+), authMethod=consumer, quotaProject=$`)
	direct                   = regexp.MustCompile(`^I\d{4} \d\d:\d\d:\d\d\.\d+\s+\d+ http_helpers\.go:\d+\] URL: https://(?:daily-)?cloudcode-pa\.googleapis\.com/v1internal:(?:streamGenerateContent\?alt=sse|generateContent) Trace: [\w-]+ ResponseID: ([\w-]{12,128})$`)
	desktopTime              = regexp.MustCompile(`^I(\d{4} \d\d:\d\d:\d\d\.\d+)`)
	vscodeHubPIDPattern      = regexp.MustCompile(`Starting language server process with pid (\d+)`)
	hubDiscoveryName         = regexp.MustCompile(`^hub_\d+\.json$`)
	desktopLogPrefix         = []byte("ERROR: logging before google.Init: ")
	desktopAuthModulePattern = regexp.MustCompile(`(?i)(?:^|\s)[a-z0-9_/-]*(?:auth|oauth|login|session)[a-z0-9_.-]*\.go:\d+\]`)
	desktopSignOutPattern    = regexp.MustCompile(`(?i)\b(?:logout|signout|sign_out|sign-out)\b`)
	deployment               = regexp.MustCompile(`^(gemini-.+)-[a-z]$`)
	effort                   = regexp.MustCompile(`-(?:extra-high|extra-low|minimal|low|medium|high|xhigh|none|thinking)$`)
	geminiExperiment         = regexp.MustCompile(`^(gemini-.+)-(?:control|treatment|baseline|canary|experiment|shadow|variant)(?:-[a-z0-9]+)?$`)
	displayParen             = regexp.MustCompile(`\s*\([^)]*\)\s*$`)
	spaceGaps                = regexp.MustCompile(`[\s_]+`)
	claudeDot                = regexp.MustCompile(`^(claude-[a-z]+-\d+)\.(\d+.*)$`)
)

var agyRoleAliases = map[string]string{
	"gemini-pro-orchestrator":        "gemini-4-carbon",
	"gemini-pro-orchestrator-carbon": "gemini-4-carbon",
	"gemini-pro-orchestrator-argon":  "gemini-4-argon",
	"gemini-pro-orchestrator-g1-pro": "gemini-4-argon",
	"gemini-pro-orchestrator-neon":   "gemini-4-neon",
	"gemini-pro-orchestrator-helium": "gemini-4-helium",
	"gemini-flash-worker-agy":        "gemini-4-hydrogen",
}

var agyDisplayRoleAliases = map[string]string{
	"orchestrator (carbon)": "gemini-4-carbon",
	"orchestrator (argon)":  "gemini-4-argon",
	"orchestrator (neon)":   "gemini-4-neon",
	"orchestrator (helium)": "gemini-4-helium",
	"gemini flash":          "gemini-4-hydrogen",
}

var agyCanonicalAliases = map[string]string{
	"gemini-neon":                   "gemini-4-neon",
	"gemini-carbon":                 "gemini-4-carbon",
	"gemini-argon":                  "gemini-4-argon",
	"gemini-helium":                 "gemini-4-helium",
	"gemini-hydrogen":               "gemini-4-hydrogen",
	"gemini-3.1-pro":                "gemini-3.1-pro-preview",
	"gemini-3-pro":                  "gemini-3.1-pro-preview",
	"gemini-3-flash":                "gemini-3-flash-preview",
	"gemini-3.1-flash-lite-preview": "gemini-3.1-flash-lite",
	"gemini-3-flash-agent":          "gemini-3.5-flash",
}

func familyID(model string) string {
	s := normalize(model)
	if s == "" {
		return ""
	}
	if mapped, ok := agyDisplayRoleAliases[s]; ok {
		return mapped
	}
	for _, prefix := range []string{"antigravity/", "agy-cli/", "agy-cli-plugin/", "google/", "anthropic/", "openai/"} {
		if after, ok := strings.CutPrefix(s, prefix); ok && after != "" {
			s = after
			break
		}
	}
	if strings.ContainsAny(s, " ()") {
		cleaned := strings.TrimSpace(displayParen.ReplaceAllString(s, ""))
		if mapped, ok := agyDisplayRoleAliases[cleaned]; ok {
			return mapped
		}
		if strings.HasPrefix(cleaned, "gemini ") || strings.HasPrefix(cleaned, "claude ") || strings.HasPrefix(cleaned, "gpt-") || strings.HasPrefix(cleaned, "gpt ") {
			s = spaceGaps.ReplaceAllString(cleaned, "-")
		}
	}
	if strings.HasPrefix(s, "claude-") {
		for claudeDot.MatchString(s) {
			s = claudeDot.ReplaceAllString(s, "$1-$2")
		}
	}
	for range 6 {
		before := s
		s = effort.ReplaceAllString(s, "")
		if strings.HasPrefix(s, "gemini-") {
			s = deployment.ReplaceAllString(s, "$1")
			s = strings.TrimSuffix(s, "-tiered")
			s = strings.TrimSuffix(s, "-trial")
			s = geminiExperiment.ReplaceAllString(s, "$1")
		}
		if s == before {
			break
		}
	}
	if mapped, ok := agyRoleAliases[s]; ok {
		s = mapped
	}
	if mapped, ok := agyCanonicalAliases[s]; ok {
		s = mapped
	}
	// Canonicalize claude-mythos-* to claude-fable-* so reported model names
	// match server-side publicTokenRates.
	if after, ok := strings.CutPrefix(s, "claude-mythos-"); ok && after != "" {
		s = "claude-fable-" + after
	}
	return s
}

func logIDs(path, login string) ([]string, bool) {
	ids, valid, _ := scanCLILog(path, login)
	return ids, valid
}

// scanCLILog scans a CLI server log and returns:
//   - ids: ResponseIDs observed in complete log lines
//   - valid: true only when the log is complete, within size limits, and
//     every applyAuthResult matches login before any ResponseID
//   - authConflict: true only when an explicit applyAuthResult line contradicts
//     login (foreign account, non-consumer authMethod, or non-empty quotaProject).
//     Active-log partial EOF lines, size limits, I/O errors, or missing auth lines
//     keep authConflict=false so previously verified calls are not evicted.
func scanCLILog(path, login string) (ids []string, valid bool, authConflict bool) {
	login = normalize(login)
	if login == "" {
		return nil, false, false
	}
	file, err := openRegularLogFile(path)
	if err != nil {
		return nil, false, false
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, desktopLogBufBytes)
	authenticated := false
	valid = true
	var scanned int64
	var overlap [desktopLogOverlap]byte
	var bridge [desktopLogOverlap * 2]byte
	for {
		line, err := reader.ReadSlice('\n')
		scanned += int64(len(line))
		if scanned > maxDesktopLogBytes {
			return ids, false, authConflict
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			if bytes.Contains(line, []byte("applyAuthResult:")) {
				valid = false
			}
			overlapLen := min(len(line), desktopLogOverlap)
			copy(overlap[:overlapLen], line[len(line)-overlapLen:])
			for errors.Is(err, bufio.ErrBufferFull) {
				var chunk []byte
				chunk, err = reader.ReadSlice('\n')
				scanned += int64(len(chunk))
				if scanned > maxDesktopLogBytes {
					return ids, false, authConflict
				}
				if len(chunk) > 0 {
					headLen := min(len(chunk), desktopLogOverlap)
					n := copy(bridge[:], overlap[:overlapLen])
					n += copy(bridge[n:], chunk[:headLen])
					if bytes.Contains(bridge[:n], []byte("applyAuthResult:")) || bytes.Contains(chunk, []byte("applyAuthResult:")) {
						valid = false
					}
					if len(chunk) >= desktopLogOverlap {
						overlapLen = desktopLogOverlap
						copy(overlap[:overlapLen], chunk[len(chunk)-desktopLogOverlap:])
					} else {
						tailStart := max(0, n-desktopLogOverlap)
						overlapLen = copy(overlap[:], bridge[tailStart:n])
					}
				}
			}
			if errors.Is(err, io.EOF) {
				return ids, valid && authenticated, authConflict
			}
			if err != nil {
				return ids, false, authConflict
			}
			continue
		}
		if errors.Is(err, io.EOF) {
			// Safely ignore any trailing partial line not terminated by '\n'.
			return ids, valid && authenticated, authConflict
		}
		if err != nil {
			return ids, false, authConflict
		}
		line = bytes.TrimRight(line, "\r\n")
		if bytes.Contains(line, []byte("applyAuthResult:")) {
			match := consumer.FindSubmatch(line)
			if match == nil || normalize(string(match[1])) != login {
				valid = false
				authConflict = true
			}
			authenticated = true
		} else if bytes.Contains(line, []byte(" ResponseID: ")) {
			if match := direct.FindSubmatch(line); match != nil {
				if len(ids) >= maxLogIDEntries {
					return ids, false, authConflict
				}
				valid = valid && authenticated
				ids = append(ids, string(match[1]))
			}
		}
	}
}

func isRegularDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func isRegularDirPath(base string, parts ...string) bool {
	if !isRegularDir(base) {
		return false
	}
	cur := base
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
		cur = filepath.Join(cur, part)
		if !isRegularDir(cur) {
			return false
		}
	}
	return true
}

func normalizedPathKey(path string) string {
	cleaned := filepath.Clean(path)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.ToLower(cleaned)
	}
	return cleaned
}

func cliSlotActivityMod(slot string, dirMod time.Time) time.Time {
	latest := dirMod
	logDir := filepath.Join(slot, "log")
	if isRegularDir(logDir) {
		entries, _ := os.ReadDir(logDir)
		for _, entry := range entries {
			if !entry.Type().IsRegular() || !processName.MatchString(entry.Name()) {
				continue
			}
			info, err := os.Lstat(filepath.Join(logDir, entry.Name()))
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			if info.ModTime().After(latest) {
				latest = info.ModTime()
			}
		}
	}
	convDir := filepath.Join(slot, "conversations")
	if isRegularDir(convDir) {
		entries, _ := os.ReadDir(convDir)
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				continue
			}
			name := entry.Name()
			if !strings.HasSuffix(name, ".db") && !strings.HasSuffix(name, "-wal") {
				continue
			}
			info, err := os.Lstat(filepath.Join(convDir, name))
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			if info.ModTime().After(latest) {
				latest = info.ModTime()
			}
		}
	}
	return latest
}

func (dirs paths) cliDirs() []string {
	found, _ := dirs.cliDirsWithDiag(time.Time{})
	return found
}

func (dirs paths) cliDirsWithDiag(since time.Time) ([]string, int) {
	gemini := filepath.Join(dirs.home, ".gemini")
	fixed := []string{filepath.Join(gemini, "antigravity-cli"), filepath.Join(gemini, "antigravity-acp")}
	addFixed := func(slot string) {
		if !slices.ContainsFunc(fixed, func(other string) bool { return pathEqual(slot, other) }) {
			fixed = append(fixed, slot)
		}
	}
	roots := []string{filepath.Join(gemini, "sessions")}
	addRoot := func(root string) {
		if !slices.ContainsFunc(roots, func(other string) bool { return pathEqual(root, other) }) {
			roots = append(roots, root)
		}
	}
	var orcaBases []string
	for _, raw := range []string{
		filepath.Join(dirs.roaming, "orca"),
		filepath.Join(dirs.roaming, "orca-dev"),
		filepath.Join(dirs.home, ".orca"),
		filepath.Join(dirs.home, ".orca-dev"),
		os.Getenv("ORCA_USER_DATA"),
		os.Getenv("ORCA_USER_DATA_PATH"),
		os.Getenv("ORCA_DEV_USER_DATA_PATH"),
	} {
		if !localPath(raw) {
			continue
		}
		base := filepath.Clean(raw)
		if !slices.ContainsFunc(orcaBases, func(other string) bool { return pathEqual(base, other) }) {
			orcaBases = append(orcaBases, base)
		}
	}
	for _, base := range orcaBases {
		if !isRegularDir(base) {
			continue
		}
		if sessionsRoot := filepath.Join(base, "agy-sessions"); isRegularDir(sessionsRoot) {
			addRoot(sessionsRoot)
		}
		for _, parent := range []string{"antigravity-agy-chat", "antigravity-chat"} {
			parentDir := filepath.Join(base, parent)
			if !isRegularDir(parentDir) {
				continue
			}
			acpDir := filepath.Join(parentDir, "antigravity-acp")
			if !isRegularDir(acpDir) {
				continue
			}
			addFixed(acpDir)
		}
		if profilesRoot := filepath.Join(base, "antigravity-profiles"); isRegularDir(profilesRoot) {
			entries, _ := os.ReadDir(profilesRoot)
			for _, entry := range entries {
				name := entry.Name()
				if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || strings.HasPrefix(name, ".login-") {
					continue
				}
				profileDir := filepath.Join(profilesRoot, name)
				if !isRegularDir(profileDir) {
					continue
				}
				if cliDir := filepath.Join(profileDir, "antigravity-cli"); isRegularDir(cliDir) {
					addFixed(cliDir)
				}
				if profileSessions := filepath.Join(profileDir, "sessions"); isRegularDir(profileSessions) {
					addRoot(profileSessions)
				}
			}
		}
	}
	for _, t3Base := range []string{os.Getenv("T3CODE_HOME"), filepath.Join(dirs.home, ".t3")} {
		if !localPath(t3Base) {
			continue
		}
		t3Base = filepath.Clean(t3Base)
		if !isRegularDir(t3Base) {
			continue
		}
		for _, sub := range []string{"userdata", "dev"} {
			if !isRegularDirPath(t3Base, sub, "providers", "antigravity") {
				continue
			}
			provRoot := filepath.Join(t3Base, sub, "providers", "antigravity")
			entries, _ := os.ReadDir(provRoot)
			for _, entry := range entries {
				if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
					continue
				}
				if !isRegularDirPath(provRoot, entry.Name(), "antigravity-acp") {
					continue
				}
				slot := filepath.Join(provRoot, entry.Name(), "antigravity-acp")
				addFixed(slot)
			}
		}
	}

	type cliSlotCandidate struct {
		path        string
		activityMod time.Time
	}
	var dynamic []cliSlotCandidate
	for index, root := range roots {
		entries, _ := os.ReadDir(root)
		for _, entry := range entries {
			if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			slot := filepath.Join(root, entry.Name())
			info, err := os.Lstat(slot)
			if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if index == 0 &&
				!isRegularDir(filepath.Join(slot, "brain")) &&
				!isRegularDir(filepath.Join(slot, "conversations")) &&
				!isRegularDir(filepath.Join(slot, "log")) {
				continue
			}
			if slices.ContainsFunc(fixed, func(other string) bool { return pathEqual(slot, other) }) {
				continue
			}
			if slices.ContainsFunc(dynamic, func(other cliSlotCandidate) bool { return pathEqual(slot, other.path) }) {
				continue
			}
			dynamic = append(dynamic, cliSlotCandidate{
				path:        slot,
				activityMod: cliSlotActivityMod(slot, info.ModTime()),
			})
		}
	}

	slices.SortFunc(dynamic, func(a, b cliSlotCandidate) int {
		if !since.IsZero() {
			aRecent := !a.activityMod.Before(since)
			bRecent := !b.activityMod.Before(since)
			if aRecent != bRecent {
				if aRecent {
					return -1
				}
				return 1
			}
		}
		if !a.activityMod.Equal(b.activityMod) {
			if a.activityMod.After(b.activityMod) {
				return -1
			}
			return 1
		}
		return cmp.Compare(normalizedPathKey(a.path), normalizedPathKey(b.path))
	})

	all := make([]string, 0, len(fixed)+len(dynamic))
	all = append(all, fixed...)
	for _, cand := range dynamic {
		all = append(all, cand.path)
	}
	limit := maxCLISessionDirs
	if limit < 0 {
		limit = 0
	}
	if len(all) > limit {
		truncated := len(all) - limit
		return all[:limit], truncated
	}
	return all, 0
}

func walk(raw []byte, visit func(int, uint64, []byte)) bool {
	for len(raw) > 0 {
		tag, count := binary.Uvarint(raw)
		if count <= 0 || tag>>3 == 0 {
			return false
		}
		field := int(tag >> 3)
		raw = raw[count:]
		switch tag & 7 {
		case 0, 2:
			value, size := binary.Uvarint(raw)
			if size <= 0 {
				return false
			}
			raw = raw[size:]
			if tag&7 == 0 {
				visit(field, value, nil)
			} else {
				if value > uint64(len(raw)) {
					return false
				}
				visit(field, 0, raw[:value])
				raw = raw[value:]
			}
		case 1, 5:
			size := 8
			if tag&7 == 5 {
				size = 4
			}
			if len(raw) < size {
				return false
			}
			raw = raw[size:]
		default:
			return false
		}
	}
	return true
}

func timestamp(raw []byte) time.Time {
	var seconds, nanos uint64
	ok := walk(raw, func(field int, value uint64, data []byte) {
		if field == 1 {
			seconds = value
		}
		if field == 2 {
			nanos = value
		}
	})
	if !ok || seconds == 0 || seconds > 1<<40 || nanos >= 1e9 {
		return time.Time{}
	}
	return time.Unix(int64(seconds), int64(nanos))
}

func step(raw []byte) (call, int64, bool) {
	var row call
	generator := int64(-1)
	valid := true
	ok := walk(raw, func(field int, value uint64, data []byte) {
		switch field {
		case 1:
			row.At = timestamp(data)
			row.Began = row.At
		case 8:
			row.End = timestamp(data)
		case 9:
			valid = valid && walk(data, func(key int, num uint64, part []byte) {
				switch key {
				case 2:
					row.Input = int64(num)
				case 3:
					row.Output = int64(num)
				case 4:
					row.Write = int64(num)
				case 5:
					row.Read = int64(num)
				case 11:
					row.ID = string(part)
				}
			})
		case 20:
			if data == nil {
				valid = false
				return
			}
			if generator < 0 {
				generator = 0
			}
			valid = valid && walk(data, func(key int, num uint64, part []byte) {
				if key == 3 && part == nil {
					generator = int64(num)
				}
			})
		}
	})
	return row, generator, ok && valid && !row.At.IsZero() && row.ID != "" && row.tokens.valid()
}

func servedModel(raw []byte) string {
	var names [23]string
	valid := true
	ok := walk(raw, func(field int, value uint64, data []byte) {
		if field != 1 {
			return
		}
		valid = valid && walk(data, func(key int, num uint64, part []byte) {
			if (key == 19 || key == 21 || key == 22) && len(part) <= 200 {
				names[key] = normalize(string(part))
			}
		})
	})
	if !ok || !valid {
		return ""
	}
	for _, id := range names {
		if id != "" {
			return deployment.ReplaceAllString(id, "$1")
		}
	}
	return ""
}

type stepFileFingerprint struct {
	exists bool
	size   int64
	mod    int64
}

type stepDBFingerprint struct {
	db  stepFileFingerprint
	wal stepFileFingerprint
}

type cachedStepRecord struct {
	row         call
	model       string
	missingMeta bool
}

type stepReadDiag struct {
	missingMeta          int
	stepsTruncated       bool
	genBudgetTruncated   bool
	snapshotInconsistent bool
}

type stepDBCacheEntry struct {
	fp                 stepDBFingerprint
	records            []cachedStepRecord
	stepsTruncated     bool
	genBudgetTruncated bool
	lastUsed           time.Time
}

type stepDBCache struct {
	mu      sync.Mutex
	entries map[string]stepDBCacheEntry
}

var (
	globalStepDBCache   stepDBCache
	stepSnapshotCopies  atomic.Int64
	stepTempCleanupMu   sync.Mutex
	lastStepTempCleanup time.Time
	stepCopyBufPool     = sync.Pool{
		New: func() any {
			buf := make([]byte, stepCopyChunkBytes)
			return &buf
		},
	}
)

func stepCacheKey(path string) string {
	clean := filepath.Clean(path)
	if runtime.GOOS == "windows" {
		return strings.ToLower(clean)
	}
	return clean
}

func (c *stepDBCache) get(key string, fp stepDBFingerprint) ([]cachedStepRecord, stepReadDiag, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		return nil, stepReadDiag{}, false
	}
	entry, ok := c.entries[key]
	if !ok || entry.fp != fp {
		return nil, stepReadDiag{}, false
	}
	entry.lastUsed = time.Now()
	c.entries[key] = entry
	return entry.records, stepReadDiag{
		stepsTruncated:     entry.stepsTruncated,
		genBudgetTruncated: entry.genBudgetTruncated,
	}, true
}

func (c *stepDBCache) put(key string, fp stepDBFingerprint, records []cachedStepRecord, diag stepReadDiag) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]stepDBCacheEntry)
	}
	now := time.Now()
	c.entries[key] = stepDBCacheEntry{
		fp:                 fp,
		records:            records,
		stepsTruncated:     diag.stepsTruncated,
		genBudgetTruncated: diag.genBudgetTruncated,
		lastUsed:           now,
	}
	if len(c.entries) <= maxStepDBCacheEntries {
		return
	}
	var oldestKey string
	var oldestAt time.Time
	for k, v := range c.entries {
		if k == key {
			continue
		}
		if oldestKey == "" || v.lastUsed.Before(oldestAt) {
			oldestKey = k
			oldestAt = v.lastUsed
		}
	}
	if oldestKey != "" {
		delete(c.entries, oldestKey)
	}
}

func (c *stepDBCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = nil
}

func statStepDB(path string) (stepDBFingerprint, time.Time, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return stepDBFingerprint{}, time.Time{}, err
	}
	if !info.Mode().IsRegular() {
		return stepDBFingerprint{}, time.Time{}, errStepDBNotRegular
	}
	fp := stepDBFingerprint{
		db: stepFileFingerprint{
			exists: true,
			size:   info.Size(),
			mod:    info.ModTime().UnixNano(),
		},
	}
	latestMod := info.ModTime()
	if walInfo, walErr := os.Lstat(path + "-wal"); walErr != nil {
		if !errors.Is(walErr, os.ErrNotExist) {
			return stepDBFingerprint{}, time.Time{}, walErr
		}
	} else {
		if !walInfo.Mode().IsRegular() {
			return stepDBFingerprint{}, time.Time{}, errStepDBNotRegular
		}
		fp.wal = stepFileFingerprint{
			exists: true,
			size:   walInfo.Size(),
			mod:    walInfo.ModTime().UnixNano(),
		}
		if walInfo.ModTime().After(latestMod) {
			latestMod = walInfo.ModTime()
		}
	}
	// Check -shm to reject symlinks/non-regular files and preserve latestMod
	// discovery for checkpointed WAL DBs whose .db mtime lags on NTFS, while
	// excluding -shm from stepDBFingerprint so read-only mtime jitter never
	// invalidates cached databases or triggers snapshot inconsistency retries.
	if shmInfo, shmErr := os.Lstat(path + "-shm"); shmErr != nil {
		if !errors.Is(shmErr, os.ErrNotExist) {
			return stepDBFingerprint{}, time.Time{}, shmErr
		}
	} else {
		if !shmInfo.Mode().IsRegular() {
			return stepDBFingerprint{}, time.Time{}, errStepDBNotRegular
		}
		if shmInfo.ModTime().After(latestMod) {
			latestMod = shmInfo.ModTime()
		}
	}
	return fp, latestMod, nil
}

func removeDirWithRetry(dir string, removeFn func(string) error, sleepFn func(time.Duration), maxAttempts int) error {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	var lastErr error
	backoff := 20 * time.Millisecond
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 && sleepFn != nil {
			sleepFn(backoff)
			backoff *= 2
		}
		err := removeFn(dir)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		lastErr = err
	}
	return lastErr
}

func removeStepTempDir(dir string) error {
	return removeDirWithRetry(dir, os.RemoveAll, time.Sleep, stepTempRemoveMaxAttempts)
}

func cleanupStaleStepTempDirs(baseDir string, now time.Time, maxAge time.Duration) int {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, stepTempDirPrefix) {
			continue
		}
		fullPath := filepath.Join(baseDir, name)
		info, statErr := os.Lstat(fullPath)
		if statErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if now.Sub(info.ModTime()) < maxAge {
			continue
		}
		if removeStepTempDir(fullPath) == nil {
			removed++
		}
	}
	return removed
}

func maybeCleanupStaleStepTempDirs(now time.Time) {
	stepTempCleanupMu.Lock()
	if !lastStepTempCleanup.IsZero() && now.Sub(lastStepTempCleanup) < stepTempCleanupInterval {
		stepTempCleanupMu.Unlock()
		return
	}
	lastStepTempCleanup = now
	stepTempCleanupMu.Unlock()
	cleanupStaleStepTempDirs(os.TempDir(), now, stepTempDirMaxAge)
}

func copyStepFile(ctx context.Context, src, dst string, remaining *int64, optional bool) (retryable bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	info, err := os.Lstat(src)
	if err != nil {
		if optional && errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return !errors.Is(err, os.ErrNotExist), err
	}
	if !info.Mode().IsRegular() {
		return false, errStepDBNotRegular
	}
	if info.Size() > *remaining {
		return false, errStepDBTooLarge
	}
	in, err := os.Open(src)
	if err != nil {
		if optional && errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return true, err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return false, err
	}
	bufPtr := stepCopyBufPool.Get().(*[]byte)
	defer stepCopyBufPool.Put(bufPtr)
	buf := *bufPtr

	limit := *remaining + 1
	var written int64
	for {
		if err := ctx.Err(); err != nil {
			_ = out.Close()
			return false, err
		}
		toRead := int64(len(buf))
		if limit-written < toRead {
			toRead = limit - written
		}
		if toRead <= 0 {
			break
		}
		n, readErr := in.Read(buf[:toRead])
		if n > 0 {
			if err := ctx.Err(); err != nil {
				_ = out.Close()
				return false, err
			}
			w, writeErr := out.Write(buf[:n])
			written += int64(w)
			if writeErr != nil {
				_ = out.Close()
				return true, writeErr
			}
			if w != n {
				_ = out.Close()
				return true, io.ErrShortWrite
			}
			if written > *remaining {
				_ = out.Close()
				return false, errStepDBTooLarge
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			_ = out.Close()
			return true, readErr
		}
	}
	if closeErr := out.Close(); closeErr != nil {
		return false, closeErr
	}
	*remaining -= written
	return false, nil
}

func canDirectReadStaticStepDB(path string, fp stepDBFingerprint, now time.Time) (bool, error) {
	if fp.wal.exists && fp.wal.size > 0 {
		return false, nil
	}
	if fp.db.mod <= 0 || now.Sub(time.Unix(0, fp.db.mod)) < stepStaticQuiesceWindow {
		return false, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return false, nil
	}
	if !info.Mode().IsRegular() {
		return false, errStepDBNotRegular
	}
	shmInfo, shmErr := os.Lstat(path + "-shm")
	if shmErr == nil {
		if !shmInfo.Mode().IsRegular() {
			return false, errStepDBNotRegular
		}
		return false, nil
	}
	if !errors.Is(shmErr, os.ErrNotExist) {
		return false, nil
	}
	return true, nil
}

func queryStepRecords(dbCtx context.Context, dsn string) ([]cachedStepRecord, stepReadDiag, bool, error) {
	if err := dbCtx.Err(); err != nil {
		return nil, stepReadDiag{}, false, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, stepReadDiag{}, true, err
	}
	defer db.Close()

	tx, err := db.BeginTx(dbCtx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, stepReadDiag{}, dbCtx.Err() == nil, err
	}
	defer tx.Rollback()

	var diag stepReadDiag
	rowLimit := maxConversationStepsRows
	if rowLimit <= 0 {
		diag.stepsTruncated = true
		return nil, diag, false, nil
	}
	// Query newest rows first (DESC) with rowLimit+1 so we preserve the latest
	// calls and detect truncation explicitly when the table exceeds rowLimit.
	rows, err := tx.QueryContext(dbCtx, "SELECT metadata FROM steps WHERE length(metadata) BETWEEN 1 AND 1048576 ORDER BY idx DESC LIMIT ?", rowLimit+1)
	if err != nil {
		return nil, stepReadDiag{}, dbCtx.Err() == nil, err
	}
	defer rows.Close()

	type record struct {
		row call
		gen int64
	}
	final := map[string]record{}
	scannedRows := 0
	for rows.Next() {
		if dbCtx.Err() != nil {
			return nil, stepReadDiag{}, false, dbCtx.Err()
		}
		if scannedRows >= rowLimit {
			diag.stepsTruncated = true
			break
		}
		scannedRows++
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, stepReadDiag{}, dbCtx.Err() == nil, err
		}
		row, gen, ok := step(raw)
		if !ok {
			continue
		}
		// Because we iterate newest-to-oldest, the first seen row for a given
		// response ID holds the final tokens/End/gen, while earlier rows only
		// move Began backwards to the earliest step timestamp.
		if prior, exists := final[row.ID]; exists {
			if row.Began.Before(prior.row.Began) {
				prior.row.Began = row.Began
				final[row.ID] = prior
			}
			continue
		}
		final[row.ID] = record{row, gen}
	}
	if err := rows.Err(); err != nil {
		return nil, stepReadDiag{}, dbCtx.Err() == nil, err
	}
	if dbCtx.Err() != nil {
		return nil, stepReadDiag{}, false, dbCtx.Err()
	}

	ordered := make([]record, 0, len(final))
	for _, last := range final {
		row := last.row
		if last.gen < 0 || row.At.Before(row.Began) || row.End.Before(row.At) {
			continue
		}
		ordered = append(ordered, last)
	}
	// Process newest generations first so hitting the gen_metadata byte budget
	// retains the most recent calls rather than dropping them.
	slices.SortFunc(ordered, func(a, b record) int {
		if c := cmp.Compare(b.gen, a.gen); c != 0 {
			return c
		}
		if !a.row.At.Equal(b.row.At) {
			if b.row.At.Before(a.row.At) {
				return -1
			}
			return 1
		}
		return cmp.Compare(b.row.ID, a.row.ID)
	})

	type genMetaEntry struct {
		model string
		size  int64
	}
	records := make([]cachedStepRecord, 0, len(ordered))
	var genBytes int64
	budgetExhausted := false
	for start := 0; start < len(ordered) && !budgetExhausted; start += genMetadataBatchSize {
		if dbCtx.Err() != nil {
			return nil, stepReadDiag{}, false, dbCtx.Err()
		}
		remaining := maxGenMetadataTotalBytes - genBytes
		if remaining <= 0 {
			diag.genBudgetTruncated = true
			break
		}
		end := min(start+genMetadataBatchSize, len(ordered))
		batch := ordered[start:end]
		batchRowCap := min(int64(maxGenMetadataRow), remaining)

		uniqueIDs := make([]int64, 0, len(batch))
		seenIDs := make(map[int64]struct{}, len(batch))
		for _, item := range batch {
			if _, ok := seenIDs[item.gen]; !ok {
				seenIDs[item.gen] = struct{}{}
				uniqueIDs = append(uniqueIDs, item.gen)
			}
		}

		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(uniqueIDs)), ",")
		args := make([]any, 0, len(uniqueIDs)+1)
		for _, id := range uniqueIDs {
			args = append(args, id)
		}
		args = append(args, batchRowCap)

		query := "SELECT idx, data FROM gen_metadata WHERE idx IN (" + placeholders + ") AND length(data) <= ?"
		metaRows, err := tx.QueryContext(dbCtx, query, args...)
		if err != nil {
			if dbCtx.Err() != nil {
				return nil, stepReadDiag{}, false, dbCtx.Err()
			}
			return nil, stepReadDiag{}, true, err
		}
		batchData := make(map[int64]genMetaEntry, len(uniqueIDs))
		for metaRows.Next() {
			if dbCtx.Err() != nil {
				metaRows.Close()
				return nil, stepReadDiag{}, false, dbCtx.Err()
			}
			var idx int64
			var raw []byte
			if err := metaRows.Scan(&idx, &raw); err != nil {
				metaRows.Close()
				return nil, stepReadDiag{}, dbCtx.Err() == nil, err
			}
			batchData[idx] = genMetaEntry{
				model: servedModel(raw),
				size:  int64(len(raw)),
			}
		}
		if err := metaRows.Err(); err != nil {
			metaRows.Close()
			return nil, stepReadDiag{}, dbCtx.Err() == nil, err
		}
		metaRows.Close()

		for _, last := range batch {
			if dbCtx.Err() != nil {
				return nil, stepReadDiag{}, false, dbCtx.Err()
			}
			rem := maxGenMetadataTotalBytes - genBytes
			if rem <= 0 {
				diag.genBudgetTruncated = true
				budgetExhausted = true
				break
			}
			rowCap := min(int64(maxGenMetadataRow), rem)
			entry, ok := batchData[last.gen]
			if !ok {
				if batchRowCap < int64(maxGenMetadataRow) || rowCap < int64(maxGenMetadataRow) {
					diag.genBudgetTruncated = true
				} else {
					records = append(records, cachedStepRecord{row: last.row, missingMeta: true})
				}
				continue
			}
			if entry.size > rowCap || genBytes+entry.size > maxGenMetadataTotalBytes {
				diag.genBudgetTruncated = true
				budgetExhausted = true
				break
			}
			genBytes += entry.size
			records = append(records, cachedStepRecord{
				row:   last.row,
				model: entry.model,
			})
		}
	}
	if err := dbCtx.Err(); err != nil {
		return nil, stepReadDiag{}, false, err
	}
	return records, diag, false, nil
}

func readStepRecordsOnce(ctx context.Context, path string) ([]cachedStepRecord, stepDBFingerprint, stepReadDiag, bool, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, stepDBFingerprint{}, stepReadDiag{}, false, false, err
	}
	dbCtx, cancel := newConversationDBContext(ctx)
	defer cancel()
	if err := dbCtx.Err(); err != nil {
		return nil, stepDBFingerprint{}, stepReadDiag{}, false, false, err
	}
	now := time.Now()
	maybeCleanupStaleStepTempDirs(now)

	beforeFP, _, err := statStepDBFn(path)
	if err != nil {
		retryable := !errors.Is(err, os.ErrNotExist) && !errors.Is(err, errStepDBNotRegular)
		return nil, stepDBFingerprint{}, stepReadDiag{}, false, retryable, err
	}
	if beforeFP.db.size > maxConversationDBBytes {
		return nil, stepDBFingerprint{}, stepReadDiag{}, false, false, errStepDBTooLarge
	}

	// Fast path: zero-copy read-only immutable open for quiescent static DBs
	// without active -wal or -shm sidecars. Falls back to isolated snapshot
	// copy on any open/query failure or concurrent write (afterFP != beforeFP).
	canDirect, directCheckErr := canDirectReadStaticStepDB(path, beforeFP, now)
	if directCheckErr != nil {
		return nil, stepDBFingerprint{}, stepReadDiag{}, false, false, directCheckErr
	}
	if canDirect {
		directDSN := url.URL{
			Scheme:   "file",
			Path:     "/" + strings.TrimPrefix(filepath.ToSlash(path), "/"),
			RawQuery: "mode=ro&immutable=1&_pragma=trusted_schema(0)&_pragma=query_only(1)",
		}
		records, diag, _, directErr := queryStepRecords(dbCtx, directDSN.String())
		if dbCtx.Err() != nil {
			return nil, stepDBFingerprint{}, stepReadDiag{}, false, false, dbCtx.Err()
		}
		if directErr == nil {
			afterFP, _, afterErr := statStepDBFn(path)
			_, shmErr := os.Lstat(path + "-shm")
			if afterErr == nil && afterFP == beforeFP && errors.Is(shmErr, os.ErrNotExist) {
				return records, afterFP, diag, true, false, nil
			}
		}
		// Direct read failed or detected concurrent modification; re-stat before
		// falling back to isolated temp-dir snapshot copy.
		if dbCtx.Err() != nil {
			return nil, stepDBFingerprint{}, stepReadDiag{}, false, false, dbCtx.Err()
		}
		beforeFP, _, err = statStepDBFn(path)
		if err != nil {
			retryable := !errors.Is(err, os.ErrNotExist) && !errors.Is(err, errStepDBNotRegular)
			return nil, stepDBFingerprint{}, stepReadDiag{}, false, retryable, err
		}
		if beforeFP.db.size > maxConversationDBBytes {
			return nil, stepDBFingerprint{}, stepReadDiag{}, false, false, errStepDBTooLarge
		}
	}

	tmpDir, err := os.MkdirTemp("", stepTempDirPrefix)
	if err != nil {
		return nil, stepDBFingerprint{}, stepReadDiag{}, false, false, err
	}
	defer func() {
		_ = removeStepTempDir(tmpDir)
	}()

	stepSnapshotCopies.Add(1)
	remaining := maxConversationDBBytes
	snapDB := filepath.Join(tmpDir, "conv.db")
	if retryable, err := copyStepFile(dbCtx, path, snapDB, &remaining, false); err != nil {
		return nil, stepDBFingerprint{}, stepReadDiag{}, false, retryable, err
	}
	// Skip copying the WAL-index sidecar ("-shm"): on Windows, SQLite holds
	// mandatory byte-range locks (ERROR_LOCK_VIOLATION) on -shm during active
	// writes, while opening the isolated .db + -wal snapshot automatically
	// rebuilds a fresh -shm index inside tmpDir.
	if err := dbCtx.Err(); err != nil {
		return nil, stepDBFingerprint{}, stepReadDiag{}, false, false, err
	}
	if retryable, err := copyStepFile(dbCtx, path+"-wal", snapDB+"-wal", &remaining, true); err != nil {
		return nil, stepDBFingerprint{}, stepReadDiag{}, false, retryable, err
	}
	if err := dbCtx.Err(); err != nil {
		return nil, stepDBFingerprint{}, stepReadDiag{}, false, false, err
	}

	afterFP, _, afterErr := statStepDBFn(path)
	consistent := afterErr == nil && afterFP == beforeFP

	snapDSN := url.URL{
		Scheme:   "file",
		Path:     "/" + strings.TrimPrefix(filepath.ToSlash(snapDB), "/"),
		RawQuery: "mode=rw&_pragma=busy_timeout(5000)&_pragma=trusted_schema(0)&_pragma=query_only(1)",
	}
	records, diag, retryable, err := queryStepRecords(dbCtx, snapDSN.String())
	if err != nil {
		return nil, stepDBFingerprint{}, stepReadDiag{}, false, retryable, err
	}
	return records, afterFP, diag, consistent, false, nil
}

func filterStepRecords(records []cachedStepRecord, since, now time.Time, accept func(call) bool) ([]call, int) {
	var calls []call
	var missingMeta int
	for _, rec := range records {
		row := rec.row
		if row.Began.Before(since) || row.At.Before(row.Began) || row.End.Before(row.At) || row.End.After(now) || !accept(row) {
			continue
		}
		if rec.missingMeta {
			missingMeta++
			continue
		}
		if rec.model != "" {
			row.Model = rec.model
			calls = append(calls, row)
		}
	}
	return calls, missingMeta
}

func steps(ctx context.Context, path string, since, now time.Time, accept func(call) bool) ([]call, int, error) {
	calls, diag, err := stepsWithDiag(ctx, path, since, now, accept)
	return calls, diag.missingMeta, err
}

func stepsWithDiag(ctx context.Context, path string, since, now time.Time, accept func(call) bool) ([]call, stepReadDiag, error) {
	if err := ctx.Err(); err != nil {
		return nil, stepReadDiag{}, err
	}
	fp, latestMod, err := statStepDBFn(path)
	if err != nil {
		return nil, stepReadDiag{}, err
	}
	if latestMod.Before(since) {
		return nil, stepReadDiag{}, nil
	}

	type acceptKey struct {
		id         string
		began, end int64
	}
	acceptMemo := make(map[acceptKey]bool)
	checkAccept := func(row call) bool {
		key := acceptKey{id: row.ID, began: row.Began.UnixNano(), end: row.End.UnixNano()}
		if ok, seen := acceptMemo[key]; seen {
			return ok
		}
		ok := accept(row)
		acceptMemo[key] = ok
		return ok
	}

	cacheKey := stepCacheKey(path)
	if cached, cachedDiag, ok := globalStepDBCache.get(cacheKey, fp); ok {
		calls, missingMeta := filterStepRecords(cached, since, now, checkAccept)
		if missingMeta == 0 {
			cachedDiag.missingMeta = 0
			return calls, cachedDiag, nil
		}
	}

	var lastErr error
	backoff := 50 * time.Millisecond
	for attempt := 0; attempt < stepsMaxAttempts; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, stepReadDiag{}, ctx.Err()
			case <-timer.C:
			}
			backoff *= 3
		}
		records, snapFP, diag, consistent, retryable, err := readStepRecordsOnce(ctx, path)
		if err != nil {
			lastErr = err
			if !retryable || ctx.Err() != nil {
				return nil, stepReadDiag{}, lastErr
			}
			continue
		}
		if !consistent && attempt < stepsMaxAttempts-1 && ctx.Err() == nil {
			continue
		}
		if !consistent {
			diag.snapshotInconsistent = true
		}
		calls, missingMeta := filterStepRecords(records, since, now, checkAccept)
		diag.missingMeta = missingMeta
		if missingMeta > 0 && attempt < stepsMaxAttempts-1 && ctx.Err() == nil {
			continue
		}
		if consistent && missingMeta == 0 {
			globalStepDBCache.put(cacheKey, snapFP, records, diag)
		}
		return calls, diag, nil
	}
	return nil, stepReadDiag{}, lastErr
}

type desktopProof struct {
	Owner           string
	From, At, Until int64
	LogEvent        bool `json:"LogEvent,omitempty"`
}

func (record desktopProof) accepts(response, login string, row call) bool {
	if record.Owner != digest(response+login) || record.From <= 0 {
		return false
	}
	if record.LogEvent {
		return record.At > 0 && desktopLogEventAccepts(time.Unix(0, record.At), row)
	}
	return record.From <= row.Began.UnixNano() && row.Began.UnixNano() <= record.At &&
		record.At <= row.End.UnixNano() && row.End.UnixNano() <= record.Until
}

type desktopInvocation struct {
	Started int64
	Bytes   int64
	Prefix  string
}

type anchorAccount struct {
	Pending map[string]desktopInvocation `json:"pending,omitempty"`
	Proofs  map[string]desktopProof      `json:"proofs,omitempty"`
}

type anchorBook struct {
	// Legacy single-account fields kept for transparent migration on read and
	// in-memory compatibility view for the current login.
	Login    string                       `json:"login,omitempty"`
	Pending  map[string]desktopInvocation `json:"pending,omitempty"`
	Proofs   map[string]desktopProof      `json:"proofs,omitempty"`
	Accounts map[string]anchorAccount     `json:"accounts,omitempty"`
}

func anchorBinding(login string) string {
	return digest("agy-anchor\x00" + normalize(login))
}

func normalizeAnchorBook(book *anchorBook) bool {
	changed := false
	if book.Accounts == nil {
		book.Accounts = map[string]anchorAccount{}
	}
	if book.Login != "" || len(book.Pending) > 0 || len(book.Proofs) > 0 {
		if book.Login != "" && (len(book.Pending) > 0 || len(book.Proofs) > 0) {
			dst := book.Accounts[book.Login]
			if dst.Pending == nil && len(book.Pending) > 0 {
				dst.Pending = make(map[string]desktopInvocation, len(book.Pending))
			}
			for k, v := range book.Pending {
				if _, exists := dst.Pending[k]; !exists {
					dst.Pending[k] = v
				}
			}
			if dst.Proofs == nil && len(book.Proofs) > 0 {
				dst.Proofs = make(map[string]desktopProof, len(book.Proofs))
			}
			for k, v := range book.Proofs {
				if _, exists := dst.Proofs[k]; !exists {
					dst.Proofs[k] = v
				}
			}
			book.Accounts[book.Login] = dst
		}
		book.Login = ""
		book.Pending = nil
		book.Proofs = nil
		changed = true
	}
	return changed
}

func (book anchorBook) proofsFor(login string) map[string]desktopProof {
	binding := anchorBinding(login)
	if acct, ok := book.Accounts[binding]; ok && len(acct.Proofs) > 0 {
		return acct.Proofs
	}
	if book.Login != "" && book.Login == binding && len(book.Proofs) > 0 {
		return book.Proofs
	}
	return nil
}

func (book anchorBook) withLoginView(login string) anchorBook {
	n := normalize(login)
	if n == "" {
		return book
	}
	binding := anchorBinding(n)
	if acct, ok := book.Accounts[binding]; ok {
		book.Login = binding
		book.Pending = acct.Pending
		book.Proofs = acct.Proofs
	}
	return book
}

func (dirs paths) saveAnchorsUnlocked(book anchorBook) error {
	return dirs.persistAnchorsUnlocked(book, false)
}

func (dirs paths) persistAnchorsUnlocked(book anchorBook, plaintextMigrated bool) error {
	if err := dirs.guardWrite(anchorFile); err != nil {
		return err
	}
	normalizeAnchorBook(&book)
	for k, acct := range book.Accounts {
		if k == "" || (len(acct.Pending) == 0 && len(acct.Proofs) == 0) {
			delete(book.Accounts, k)
		}
	}
	if len(book.Accounts) == 0 {
		_ = removeFileWithRetry(filepath.Join(dirs.data, anchorFile))
		return nil
	}
	out := anchorBook{Accounts: book.Accounts}
	if plaintextMigrated {
		return dirs.migrateLegacyStorage(anchorFile, out)
	}
	return dirs.save(anchorFile, out)
}

func (dirs paths) deleteAnchorAccountUnlocked(binding string) {
	if binding == "" {
		return
	}
	book, _, _, err := dirs.loadAnchorsUnlocked()
	if err != nil {
		return
	}
	normalizeAnchorBook(&book)
	if _, ok := book.Accounts[binding]; !ok {
		return
	}
	delete(book.Accounts, binding)
	_ = dirs.saveAnchorsUnlocked(book)
}

type desktopSource struct {
	dir       string
	root      string
	vscodeHub bool
}

func (dirs paths) desktopSources() []desktopSource {
	return []desktopSource{
		{
			dir:       filepath.Join(dirs.home, ".gemini", "antigravity"),
			root:      filepath.Join(dirs.roaming, "Antigravity"),
			vscodeHub: true,
		},
		{
			dir:  filepath.Join(dirs.home, ".gemini", "antigravity-insiders"),
			root: filepath.Join(dirs.roaming, "Antigravity - Insiders"),
		},
	}
}

func (dirs paths) loadAnchorsUnlocked() (anchorBook, bool, bool, error) {
	var book anchorBook
	plaintextMigrated, err := dirs.loadMigrating(anchorFile, &book)
	if err != nil {
		return anchorBook{}, false, false, err
	}
	if plaintextMigrated && book.Login == "" && len(book.Accounts) == 0 {
		return anchorBook{}, false, false, invalidStorage
	}
	schemaMigrated := normalizeAnchorBook(&book)
	return book, plaintextMigrated, schemaMigrated, nil
}

func (dirs paths) loadAnchorsContext(ctx context.Context) anchorBook {
	unlock, err := dirs.lockShared(ctx, desktopEvidenceLockFile, stateLockTimeout)
	if err != nil {
		return anchorBook{}
	}
	book, plaintextMigrated, schemaMigrated, loadErr := dirs.loadAnchorsUnlocked()
	unlock()
	if loadErr != nil {
		return anchorBook{}
	}
	if plaintextMigrated || schemaMigrated {
		if exUnlock, exErr := dirs.lockExclusive(ctx, desktopEvidenceLockFile, stateLockTimeout); exErr == nil {
			aDirs := dirs.withHeldLock(desktopEvidenceLockFile)
			if fresh, stillPlaintext, stillSchema, freshErr := aDirs.loadAnchorsUnlocked(); freshErr == nil && (stillPlaintext || stillSchema) {
				_ = aDirs.persistAnchorsUnlocked(fresh, stillPlaintext)
				book = fresh
			} else if freshErr == nil && (len(fresh.Accounts) > 0 || fresh.Login != "") {
				book = fresh
			}
			exUnlock()
		}
	}
	return book.withLoginView(dirs.login())
}

func (dirs paths) loadAnchors() anchorBook {
	return dirs.loadAnchorsContext(context.Background())
}

func evictOldestProofs(proofs map[string]desktopProof, limit int) bool {
	if len(proofs) <= limit {
		return false
	}
	type entry struct {
		id    string
		at    int64
		until int64
	}
	items := make([]entry, 0, len(proofs))
	for id, p := range proofs {
		items = append(items, entry{id: id, at: p.At, until: p.Until})
	}
	slices.SortFunc(items, func(a, b entry) int {
		if c := cmp.Compare(a.at, b.at); c != 0 {
			return c
		}
		if c := cmp.Compare(a.until, b.until); c != 0 {
			return c
		}
		return cmp.Compare(a.id, b.id)
	})
	for _, item := range items[:len(items)-limit] {
		delete(proofs, item.id)
	}
	return true
}

func openRegularLogFile(path string) (*os.File, error) {
	var info os.FileInfo
	err := retryIOConflict(func() error {
		var statErr error
		info, statErr = lstatFile(path)
		return statErr
	})
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, invalidStorage
	}
	var file *os.File
	err = retryIOGone(func() error {
		var openErr error
		file, openErr = openFile(path)
		return openErr
	})
	if err != nil {
		return nil, err
	}
	return file, nil
}

// hashDesktopLogCompletePrefix streams path and returns the byte offset,
// SHA-256 hex digest, and resulting desktop auth state of the prefix ending at
// the last complete '\n', ignoring any trailing partial line.
func hashDesktopLogCompletePrefix(path, login string) (int64, string, desktopAuthState, error) {
	login = normalize(login)
	if login == "" {
		return 0, "", desktopAuthForeignBlocked, noEvidence
	}
	file, err := openRegularLogFile(path)
	if err != nil {
		return 0, "", desktopAuthForeignBlocked, err
	}
	defer file.Close()

	reader := bufio.NewReaderSize(file, desktopLogBufBytes)
	hasher := sha256.New()
	authState := desktopAuthDefaultTrusted
	var completeBytes int64
	var scanned int64
	for {
		line, readErr := reader.ReadSlice('\n')
		scanned += int64(len(line))
		if scanned > maxDesktopLogBytes {
			return 0, "", desktopAuthForeignBlocked, noEvidence
		}
		if errors.Is(readErr, bufio.ErrBufferFull) {
			lineHasher, cloneErr := hasher.(hash.Cloner).Clone()
			if cloneErr != nil {
				return 0, "", desktopAuthForeignBlocked, cloneErr
			}
			_, _ = lineHasher.Write(line)
			lineBytes := int64(len(line))
			overlongForeign, overlongBoundary, overErr := scanOverlongDesktopLine(reader, line, &scanned, maxDesktopLogBytes, func(chunk []byte) {
				_, _ = lineHasher.Write(chunk)
				lineBytes += int64(len(chunk))
			})
			if errors.Is(overErr, io.EOF) {
				break
			}
			if overErr != nil {
				return 0, "", desktopAuthForeignBlocked, noEvidence
			}
			hasher = lineHasher
			completeBytes += lineBytes
			if overlongForeign {
				authState = advanceDesktopAuthState(authState, desktopAuthForeign)
			} else if overlongBoundary {
				authState = advanceDesktopAuthState(authState, desktopAuthBoundary)
			}
			continue
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return 0, "", desktopAuthForeignBlocked, readErr
		}
		_, _ = hasher.Write(line)
		completeBytes += int64(len(line))
		if trimmed := trimDesktopLogLine(line); len(trimmed) > 0 {
			authState = advanceDesktopAuthState(authState, classifyDesktopAuth(trimmed, login))
		}
	}
	if completeBytes == 0 {
		return 0, "", desktopAuthForeignBlocked, noEvidence
	}
	return completeBytes, hex.EncodeToString(hasher.Sum(nil)), authState, nil
}

// readDesktopLogDelta verifies that the first priorBytes bytes of path still
// match priorPrefix (streaming SHA-256), replays the desktop auth state machine
// across that prefix, and returns the newly appended complete lines (ending at
// the last '\n'), bounded by maxDelta.
func readDesktopLogDelta(path, login string, priorBytes int64, priorPrefix string, maxDelta int64) ([]byte, desktopAuthState, bool, error) {
	login = normalize(login)
	if login == "" {
		return nil, desktopAuthForeignBlocked, false, nil
	}
	file, err := openRegularLogFile(path)
	if err != nil {
		return nil, desktopAuthForeignBlocked, false, err
	}
	defer file.Close()
	if priorBytes <= 0 || priorBytes > maxDesktopLogBytes {
		return nil, desktopAuthForeignBlocked, false, nil
	}
	hasher := sha256.New()
	prefixReader := bufio.NewReaderSize(io.TeeReader(io.LimitReader(file, priorBytes), hasher), desktopLogBufBytes)
	priorState := desktopAuthDefaultTrusted
	var written int64
	for {
		line, readErr := prefixReader.ReadSlice('\n')
		written += int64(len(line))
		if errors.Is(readErr, bufio.ErrBufferFull) {
			overlongForeign, overlongBoundary, overErr := scanOverlongDesktopLine(prefixReader, line, &written, priorBytes, nil)
			if overErr != nil && !errors.Is(overErr, io.EOF) {
				return nil, desktopAuthForeignBlocked, false, nil
			}
			if overlongForeign {
				priorState = advanceDesktopAuthState(priorState, desktopAuthForeign)
			} else if overlongBoundary {
				priorState = advanceDesktopAuthState(priorState, desktopAuthBoundary)
			}
			if errors.Is(overErr, io.EOF) {
				break
			}
			continue
		}
		if len(line) > 0 {
			if trimmed := trimDesktopLogLine(line); len(trimmed) > 0 {
				priorState = advanceDesktopAuthState(priorState, classifyDesktopAuth(trimmed, login))
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, desktopAuthForeignBlocked, false, nil
		}
	}
	if written != priorBytes || hex.EncodeToString(hasher.Sum(nil)) != priorPrefix {
		return nil, desktopAuthForeignBlocked, false, nil
	}
	delta, err := io.ReadAll(io.LimitReader(file, maxDelta+1))
	if err != nil || int64(len(delta)) > maxDelta {
		return nil, desktopAuthForeignBlocked, false, nil
	}
	lastNL := bytes.LastIndexByte(delta, '\n')
	if lastNL < 0 {
		return nil, priorState, true, nil
	}
	return delta[:lastNL+1], priorState, true, nil
}

func (dirs paths) recordDesktop(login, conversation string, invocation, steps int, event string, at time.Time) error {
	return dirs.recordDesktopAt(filepath.Join(dirs.roaming, "Antigravity"), login, conversation, invocation, steps, event, at)
}

func (dirs paths) recordDesktopAt(root, login, conversation string, invocation, steps int, event string, at time.Time) error {
	return dirs.recordDesktopAtGuarded(context.Background(), root, nil, login, conversation, invocation, steps, event, at)
}

func (dirs paths) recordDesktopAtGuarded(ctx context.Context, root string, guard func(paths) error, login, conversation string, invocation, steps int, event string, at time.Time) error {
	logPath := filepath.Join(root, "logs", "language_server.log")
	return dirs.recordDesktopLogAtGuarded(ctx, root, logPath, func() bool {
		return desktopProfileEmail(root) == normalize(login)
	}, guard, login, conversation, invocation, steps, event, at)
}

func (dirs paths) recordVSCodeHubAtGuarded(ctx context.Context, appDir string, guard func(paths) error, login, conversation string, invocation, steps int, event string, at time.Time) error {
	if detectEnvSignInOverride(environSource()) != "" {
		return envSignInOverride
	}
	login = normalize(login)
	if login == "" {
		return noEvidence
	}
	logPath, pid, startTime, ok := uniqueLiveVSCodeHubLog(appDir, at)
	if !ok {
		return noEvidence
	}
	return dirs.recordDesktopLogAtGuarded(ctx, "vscode-hub\x00"+logPath, logPath, func() bool {
		if detectEnvSignInOverride(environSource()) != "" {
			return false
		}
		profileEmail, stateDBMod := dirs.vscodeProfileInfo(ctx)
		if profileEmail != login {
			return false
		}
		live := liveHubPIDs(appDir)
		if len(live) != 1 || !live[pid] {
			return false
		}
		watermark, wmOK := dirs.observeVSCodeAccountWatermark(login, stateDBMod, at)
		if !wmOK {
			return false
		}
		if !watermark.IsZero() && (startTime.IsZero() || startTime.Before(watermark)) {
			return false
		}
		return true
	}, guard, login, conversation, invocation, steps, event, at)
}

func (dirs paths) recordDesktopLogAtGuarded(ctx context.Context, scopeKey, logPath string, profileCheck func() bool, guard func(paths) error, login, conversation string, invocation, steps int, event string, at time.Time) error {
	if runEnvAudit().Blocked {
		return proxyEnvBlocked
	}
	login = normalize(login)
	if login == "" || conversation == "" || len(conversation) > 128 || invocation < 0 || steps < 0 {
		return noEvidence
	}
	if guard != nil && !dirs.hasHeldLock(desktopEvidenceLockFile) && !dirs.isStorageEncrypted() {
		if err := guard(dirs); err != nil {
			return err
		}
	}
	unlock, err := dirs.lockExclusive(ctx, desktopEvidenceLockFile, desktopLockTimeout)
	if err != nil {
		return err
	}
	defer unlock()
	dirs = dirs.withHeldLock(desktopEvidenceLockFile)
	if profileCheck == nil || !profileCheck() {
		return identityMissing
	}
	if dirs.login() != login {
		return noEvidence
	}
	book, plaintextMigrated, _, err := dirs.loadAnchorsUnlocked()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		book = anchorBook{Accounts: map[string]anchorAccount{}}
	}
	normalizeAnchorBook(&book)
	binding := anchorBinding(login)
	acct := book.Accounts[binding]
	if acct.Pending == nil {
		acct.Pending = map[string]desktopInvocation{}
	}
	if acct.Proofs == nil {
		acct.Proofs = map[string]desktopProof{}
	}
	for key, item := range acct.Pending {
		if at.Sub(time.Unix(0, item.Started)) > time.Hour {
			delete(acct.Pending, key)
		}
	}
	for key, item := range acct.Proofs {
		if at.Sub(time.Unix(0, item.At)) > desktopProofMaxAge {
			delete(acct.Proofs, key)
		}
	}
	key := digest(scopeKey + "\x00" + conversation + "\x00" + strconv.Itoa(invocation) + "\x00" + strconv.Itoa(steps))
	if event == "PreInvocation" {
		completeBytes, prefixDigest, prefixState, err := hashDesktopLogCompletePrefix(logPath, login)
		if err != nil || completeBytes == 0 || dirs.login() != login || !profileCheck() {
			return noEvidence
		}
		if prefixState == desktopAuthForeignBlocked {
			delete(acct.Pending, key)
		} else if len(acct.Pending) < 256 {
			acct.Pending[key] = desktopInvocation{Started: at.UnixNano(), Bytes: completeBytes, Prefix: prefixDigest}
		}
	} else if prior, found := acct.Pending[key]; event == "PostInvocation" && found {
		delete(acct.Pending, key)
		delta, priorState, matched, err := readDesktopLogDelta(logPath, login, prior.Bytes, prior.Prefix, maxDesktopLogDelta)
		if err != nil || dirs.login() != login || !profileCheck() {
			return noEvidence
		}
		if matched && len(delta) > 0 {
			acct.addDesktop(delta, login, priorState, prior.Started, at)
		}
	}
	book.Accounts[binding] = acct
	if guard != nil {
		if err := guard(dirs); err != nil {
			return err
		}
	}
	if os.MkdirAll(dirs.data, 0700) != nil {
		return invalidStorage
	}
	return dirs.persistAnchorsUnlocked(book, plaintextMigrated)
}

func (dirs paths) persistDesktopProofs(login string, calls map[string]call, at time.Time) error {
	return dirs.persistDesktopProofsContext(context.Background(), login, calls, at)
}

func (dirs paths) persistDesktopProofsContext(ctx context.Context, login string, calls map[string]call, at time.Time) error {
	if runEnvAudit().Blocked {
		return proxyEnvBlocked
	}
	login = normalize(login)
	if login == "" || len(calls) == 0 {
		return nil
	}
	var desktopCalls []call
	for _, row := range calls {
		if (row.DesktopRoot != "" || row.VSCodeHub) && row.ID != "" && !row.Began.IsZero() && !row.At.IsZero() && !row.End.IsZero() {
			desktopCalls = append(desktopCalls, row)
		}
	}
	if len(desktopCalls) == 0 {
		return nil
	}
	unlock, err := dirs.lockExclusive(ctx, desktopEvidenceLockFile, stateLockTimeout)
	if err != nil {
		return err
	}
	defer unlock()
	dirs = dirs.withHeldLock(desktopEvidenceLockFile)
	if dirs.login() != login {
		return identityMissing
	}
	verifiedRoots := map[string]bool{}
	vscodeChecked := false
	vscodeOK := false
	var allowed []call
	for _, row := range desktopCalls {
		if row.ConfirmedSelf {
			allowed = append(allowed, row)
			continue
		}
		if row.VSCodeHub {
			if detectEnvSignInOverride(environSource()) != "" {
				continue
			}
			if !vscodeChecked {
				vscodeOK = dirs.vscodeProfileEmail(ctx) == login
				vscodeChecked = true
			}
			if vscodeOK {
				allowed = append(allowed, row)
			}
			continue
		}
		ok, checked := verifiedRoots[row.DesktopRoot]
		if !checked {
			ok = desktopProfileEmail(row.DesktopRoot) == login
			verifiedRoots[row.DesktopRoot] = ok
		}
		if ok {
			allowed = append(allowed, row)
		}
	}
	if len(allowed) == 0 {
		return identityMissing
	}
	book, plaintextMigrated, schemaMigrated, err := dirs.loadAnchorsUnlocked()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		book = anchorBook{Accounts: map[string]anchorAccount{}}
	}
	binding := anchorBinding(login)
	dirty := plaintextMigrated || schemaMigrated
	if normalizeAnchorBook(&book) {
		dirty = true
	}
	acct := book.Accounts[binding]
	if acct.Pending == nil {
		acct.Pending = map[string]desktopInvocation{}
	}
	if acct.Proofs == nil {
		acct.Proofs = map[string]desktopProof{}
	}
	for key, item := range acct.Pending {
		if at.Sub(time.Unix(0, item.Started)) > time.Hour {
			delete(acct.Pending, key)
			dirty = true
		}
	}
	for key, item := range acct.Proofs {
		if at.Sub(time.Unix(0, item.At)) > desktopProofMaxAge {
			delete(acct.Proofs, key)
			dirty = true
		}
	}
	for _, row := range allowed {
		if at.Sub(row.At) > desktopProofMaxAge {
			continue
		}
		beganNano := row.Began.UnixNano()
		atNano := row.At.UnixNano()
		endNano := row.End.UnixNano()
		if beganNano <= 0 || atNano < beganNano || endNano < atNano {
			continue
		}
		id := digest(row.ID)
		owner := digest(id + login)
		if existing, exists := acct.Proofs[id]; exists && existing.Owner == owner {
			if existing.accepts(id, login, row) && endNano <= existing.Until {
				continue
			}
			from := beganNano
			if existing.From > 0 && existing.From < from {
				from = existing.From
			}
			until := endNano
			if existing.Until > until {
				until = existing.Until
			}
			acct.Proofs[id] = desktopProof{
				Owner: owner,
				From:  from,
				At:    atNano,
				Until: until,
			}
			dirty = true
			continue
		}
		acct.Proofs[id] = desktopProof{
			Owner: owner,
			From:  beganNano,
			At:    atNano,
			Until: endNano,
		}
		dirty = true
	}
	if evictOldestProofs(acct.Proofs, maxDesktopProofs) {
		dirty = true
	}
	book.Accounts[binding] = acct
	if !dirty {
		return nil
	}
	if dirs.login() != login {
		return identityMissing
	}
	return dirs.persistAnchorsUnlocked(book, plaintextMigrated)
}

type desktopLogStamp struct {
	login   string
	size    int64
	modTime int64
	sig     string
}

// persistDesktopLogProofs performs a lightweight scan of active desktop
// language_server.log files and VS Code hub cli-*.log files, anchoring newly
// observed direct ResponseIDs into anchors.json so legitimate calls survive
// unexpected restarts or log rotation.
func (dirs paths) persistDesktopLogProofs(now time.Time, seenLogs map[string]desktopLogStamp) error {
	if runEnvAudit().Blocked {
		return proxyEnvBlocked
	}
	store, _, err := dirs.loadMemberships()
	if err != nil {
		return err
	}
	login := dirs.login()
	_, slot, ok := store.slotForLogin(login)
	if !ok {
		return identityMissing
	}
	member := slot.Member
	viewOnly := member.Scope == (scope{})
	if (!member.Scope.Desktop && !viewOnly) || now.UnixMilli() >= member.Permit.Until {
		return nil
	}
	if login == "" || !member.Permit.matches(login, now.UnixMilli()) {
		return identityMissing
	}
	since := time.UnixMilli(member.Permit.usageFrom())
	if viewOnly {
		if viewSince := now.Add(-time.Duration(week) * time.Millisecond); viewSince.Before(since) {
			since = viewSince
		}
	}
	binding := anchorBinding(login)
	guard := func(d paths) error { return d.guard(member, login, now) }
	vscodeEnvBlocked := false
	for _, src := range dirs.desktopSources() {
		logPath := filepath.Join(src.root, "logs", "language_server.log")
		if info, err := os.Lstat(logPath); err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= maxDesktopLogBytes {
			stamp := desktopLogStamp{
				login:   login,
				size:    info.Size(),
				modTime: info.ModTime().UnixNano(),
			}
			if seenLogs == nil || seenLogs[src.root] != stamp {
				res := desktopLogOwnership(src.root, login, since, now)
				if len(res.verified) == 0 {
					if seenLogs != nil && desktopProfileEmail(src.root) == login {
						seenLogs[src.root] = stamp
					}
				} else if err := dirs.persistDesktopLogEntries(context.Background(), src.root, guard, login, binding, res.verified, now); err != nil {
					if errors.Is(err, proxyEnvBlocked) {
						return proxyEnvBlocked
					}
				} else if seenLogs != nil {
					seenLogs[src.root] = stamp
				}
			}
		}
		if src.vscodeHub {
			hubKey := "vscode-hub:" + src.dir
			if stamp, hasLogs := vscodeHubLogDirStamp(src.dir, login, since); hasLogs {
				if detectEnvSignInOverride(environSource()) != "" {
					vscodeEnvBlocked = true
					continue
				}
				if seenLogs == nil || seenLogs[hubKey] != stamp {
					ctx := context.Background()
					res, _ := dirs.vscodeHubLogOwnership(ctx, src.dir, login, since, now)
					if len(res.verified) == 0 {
						if seenLogs != nil && dirs.vscodeProfileEmail(ctx) == login {
							seenLogs[hubKey] = stamp
						}
					} else {
						needsProfile := res.usedDefaultTrust
						profileCheck := func() bool {
							if detectEnvSignInOverride(environSource()) != "" {
								return false
							}
							return !needsProfile || dirs.vscodeProfileEmail(ctx) == login
						}
						if err := dirs.persistDesktopLogEntriesChecked(ctx, profileCheck, guard, login, binding, res.verified, now); err != nil {
							if errors.Is(err, proxyEnvBlocked) {
								return proxyEnvBlocked
							}
						} else if seenLogs != nil {
							seenLogs[hubKey] = stamp
						}
					}
				}
			}
		}
	}
	if vscodeEnvBlocked {
		return envSignInOverride
	}
	return nil
}

func (dirs paths) persistDesktopLogEntries(ctx context.Context, root string, guard func(paths) error, login, binding string, verified map[string]time.Time, now time.Time) error {
	return dirs.persistDesktopLogEntriesChecked(ctx, func() bool {
		return desktopProfileEmail(root) == login
	}, guard, login, binding, verified, now)
}

func (dirs paths) persistDesktopLogEntriesChecked(ctx context.Context, profileCheck func() bool, guard func(paths) error, login, binding string, verified map[string]time.Time, now time.Time) error {
	if runEnvAudit().Blocked {
		return proxyEnvBlocked
	}
	if guard != nil && !dirs.hasHeldLock(desktopEvidenceLockFile) && !dirs.isStorageEncrypted() {
		if err := guard(dirs); err != nil {
			return err
		}
	}
	unlock, err := dirs.lockExclusive(ctx, desktopEvidenceLockFile, stateLockTimeout)
	if err != nil {
		return err
	}
	defer unlock()
	dirs = dirs.withHeldLock(desktopEvidenceLockFile)
	if runEnvAudit().Blocked {
		return proxyEnvBlocked
	}
	if dirs.login() != login || profileCheck == nil || !profileCheck() {
		return identityMissing
	}
	if guard != nil {
		if err := guard(dirs); err != nil {
			return err
		}
	}
	book, plaintextMigrated, schemaMigrated, err := dirs.loadAnchorsUnlocked()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		book = anchorBook{Accounts: map[string]anchorAccount{}}
	}
	dirty := plaintextMigrated || schemaMigrated
	if normalizeAnchorBook(&book) {
		dirty = true
	}
	acct := book.Accounts[binding]
	if acct.Pending == nil {
		acct.Pending = map[string]desktopInvocation{}
	}
	if acct.Proofs == nil {
		acct.Proofs = map[string]desktopProof{}
	}
	for key, item := range acct.Pending {
		if now.Sub(time.Unix(0, item.Started)) > time.Hour {
			delete(acct.Pending, key)
			dirty = true
		}
	}
	for key, item := range acct.Proofs {
		if now.Sub(time.Unix(0, item.At)) > desktopProofMaxAge {
			delete(acct.Proofs, key)
			dirty = true
		}
	}
	for rawID, event := range verified {
		if rawID == "" || event.IsZero() || now.Sub(event) > desktopProofMaxAge {
			continue
		}
		id := digest(rawID)
		if _, exists := acct.Proofs[id]; exists {
			continue
		}
		from := event.Add(-desktopLogSkew).UnixNano()
		at := event.UnixNano()
		until := event.Add(desktopLogSkew).UnixNano()
		if from <= 0 || at < from || until < at {
			continue
		}
		acct.Proofs[id] = desktopProof{
			Owner:    digest(id + login),
			From:     from,
			At:       at,
			Until:    until,
			LogEvent: true,
		}
		dirty = true
	}
	if evictOldestProofs(acct.Proofs, maxDesktopProofs) {
		dirty = true
	}
	book.Accounts[binding] = acct
	if !dirty {
		return nil
	}
	if runEnvAudit().Blocked {
		return proxyEnvBlocked
	}
	if dirs.login() != login || !profileCheck() {
		return identityMissing
	}
	if guard != nil {
		if err := guard(dirs); err != nil {
			return err
		}
	}
	return dirs.persistAnchorsUnlocked(book, plaintextMigrated)
}

type desktopAuthEvent int

const (
	desktopAuthNone desktopAuthEvent = iota
	desktopAuthSame
	desktopAuthBoundary
	desktopAuthForeign
)

// desktopAuthState models desktop log ownership as a 3-state machine:
//   - desktopAuthDefaultTrusted: no foreign auth observed yet (default trusted)
//   - desktopAuthConfirmedSelf: explicitly confirmed current login via applyAuthResult
//   - desktopAuthForeignBlocked: sticky foreign-account block until desktopAuthSame
type desktopAuthState int

const (
	desktopAuthDefaultTrusted desktopAuthState = iota
	desktopAuthConfirmedSelf
	desktopAuthForeignBlocked
	desktopAuthUnconfirmed
)

func advanceDesktopAuthState(state desktopAuthState, ev desktopAuthEvent) desktopAuthState {
	return advanceDesktopAuthStateStrict(state, ev, true)
}

func advanceDesktopAuthStateStrict(state desktopAuthState, ev desktopAuthEvent, allowDefaultTrust bool) desktopAuthState {
	switch ev {
	case desktopAuthForeign:
		return desktopAuthForeignBlocked
	case desktopAuthSame:
		return desktopAuthConfirmedSelf
	case desktopAuthBoundary:
		if state == desktopAuthForeignBlocked {
			return desktopAuthForeignBlocked
		}
		if allowDefaultTrust {
			return desktopAuthDefaultTrusted
		}
		return desktopAuthUnconfirmed
	default:
		return state
	}
}

// scanDesktopAuthState replays the shared desktop auth state machine across raw
// log bytes (bounded by maxDesktopLogBytes) and returns the resulting state.
func scanDesktopAuthState(raw []byte, login string) desktopAuthState {
	login = normalize(login)
	if login == "" || int64(len(raw)) > maxDesktopLogBytes {
		return desktopAuthForeignBlocked
	}
	state := desktopAuthDefaultTrusted
	for line := range bytes.Lines(raw) {
		trimmed := trimDesktopLogLine(line)
		if len(trimmed) == 0 {
			continue
		}
		state = advanceDesktopAuthState(state, classifyDesktopAuth(trimmed, login))
	}
	return state
}

func trimDesktopLogLine(line []byte) []byte {
	line = bytes.TrimRight(line, "\r\n")
	line = bytes.TrimPrefix(line, desktopLogPrefix)
	return bytes.TrimSpace(line)
}

func parseDesktopTime(stamp []byte, ref time.Time) (time.Time, bool) {
	event, err := time.ParseInLocation("20060102 15:04:05.999999999", ref.Format("2006")+string(stamp), ref.Location())
	if err != nil {
		return time.Time{}, false
	}
	if event.After(ref.AddDate(0, 6, 0)) {
		event = event.AddDate(-1, 0, 0)
	}
	return event, true
}

func isTransientDesktopAuthStatus(trimmed []byte) bool {
	return bytes.Contains(trimmed, []byte("reason=transient")) ||
		bytes.Contains(trimmed, []byte("net_error=")) ||
		bytes.Contains(trimmed, []byte("reason=other"))
}

func isDesktopAuthModuleLine(trimmed []byte) bool {
	if bytes.Contains(trimmed, []byte("[auth-")) {
		return true
	}
	if idx := bytes.IndexByte(trimmed, ']'); idx >= 0 && idx < 256 {
		return desktopAuthModulePattern.Match(trimmed[:idx+1])
	}
	return false
}

func classifyDesktopAuth(trimmed []byte, login string) desktopAuthEvent {
	if bytes.Contains(trimmed, []byte("[auth-login]")) || bytes.Contains(trimmed, []byte("has_token=false")) {
		return desktopAuthBoundary
	}
	if bytes.Contains(trimmed, []byte("applyAuthResult:")) {
		if match := consumer.FindSubmatch(trimmed); match != nil && login != "" && normalize(string(match[1])) == login {
			return desktopAuthSame
		}
		return desktopAuthForeign
	}
	if bytes.Contains(trimmed, []byte("valid=false")) {
		if isTransientDesktopAuthStatus(trimmed) {
			return desktopAuthNone
		}
		return desktopAuthBoundary
	}
	if bytes.Contains(trimmed, []byte("[auth-status]")) {
		if bytes.Contains(trimmed, []byte("has_token=true")) || bytes.Contains(trimmed, []byte("valid=true")) ||
			isTransientDesktopAuthStatus(trimmed) {
			return desktopAuthNone
		}
		return desktopAuthBoundary
	}
	if isDesktopAuthModuleLine(trimmed) && desktopSignOutPattern.Match(trimmed) {
		return desktopAuthBoundary
	}
	return desktopAuthNone
}

func desktopProfileEmail(root string) string {
	var profile struct {
		Email string `json:"agy.onboarding.lastLoginUsername"`
	}
	if !readJSON(filepath.Join(root, "app_storage.json"), 16<<20, &profile) {
		return ""
	}
	return normalize(profile.Email)
}

func desktopLogEventAccepts(event time.Time, row call) bool {
	if event.IsZero() {
		return false
	}
	return !event.Before(row.Began.Add(-desktopLogSkew)) && !event.After(row.End.Add(desktopLogSkew))
}

type desktopLogResult struct {
	verified         map[string]time.Time
	rejected         map[string]bool
	vscodeIDs        map[string]bool
	confirmedSelfIDs map[string]bool
	usedDefaultTrust bool
}

type desktopLogFileScan struct {
	defaultTrusted map[string]time.Time
	confirmedSelf  map[string]time.Time
	rejected       map[string]bool
	sawBoundary    bool
	sawForeign     bool
	aborted        bool
}

func recordLogEventTime(dst map[string]time.Time, id string, event time.Time, minEvent, maxEvent time.Time) {
	if prev, exists := dst[id]; exists {
		if !prev.Equal(event) {
			dst[id] = time.Time{}
		}
		return
	}
	if !event.Before(minEvent) && !event.After(maxEvent) && len(dst) < maxDesktopLogEntries {
		dst[id] = event
	}
}

func mergeLogEventTimes(dst, src map[string]time.Time) {
	for id, event := range src {
		if prev, exists := dst[id]; exists {
			if prev.IsZero() || event.IsZero() || !prev.Equal(event) {
				dst[id] = time.Time{}
			}
			continue
		}
		if len(dst) < maxDesktopLogEntries {
			dst[id] = event
		}
	}
}

func scanDesktopLogFile(logPath, login string, since, now time.Time, allowDefaultTrust bool) desktopLogFileScan {
	res := desktopLogFileScan{
		defaultTrusted: map[string]time.Time{},
		confirmedSelf:  map[string]time.Time{},
		rejected:       map[string]bool{},
	}
	login = normalize(login)
	if login == "" {
		res.aborted = true
		return res
	}
	info, err := lstatFile(logPath)
	if err != nil || !info.Mode().IsRegular() {
		res.aborted = true
		return res
	}
	file, err := openFile(logPath)
	if err != nil {
		res.aborted = true
		return res
	}
	defer file.Close()
	liveInfo, statErr := file.Stat()
	if statErr != nil || !liveInfo.Mode().IsRegular() || liveInfo.Size() == 0 || liveInfo.Size() > maxDesktopLogBytes {
		res.aborted = true
		return res
	}

	reader := bufio.NewReaderSize(file, desktopLogBufBytes)
	authState := desktopAuthUnconfirmed
	if allowDefaultTrust {
		authState = desktopAuthDefaultTrusted
	}
	minEvent := since.Add(-desktopLogSkew)
	maxEvent := now.Add(desktopLogSkew)
	var scanned int64

	for {
		line, readErr := reader.ReadSlice('\n')
		scanned += int64(len(line))
		if scanned > maxDesktopLogBytes {
			clear(res.defaultTrusted)
			clear(res.confirmedSelf)
			res.aborted = true
			return res
		}
		if errors.Is(readErr, bufio.ErrBufferFull) {
			overlongForeign, overlongBoundary, overErr := scanOverlongDesktopLine(reader, line, &scanned, maxDesktopLogBytes, nil)
			if overlongForeign {
				authState = advanceDesktopAuthStateStrict(authState, desktopAuthForeign, allowDefaultTrust)
				clear(res.defaultTrusted)
				clear(res.confirmedSelf)
				res.sawForeign = true
			} else if overlongBoundary {
				authState = advanceDesktopAuthStateStrict(authState, desktopAuthBoundary, allowDefaultTrust)
				clear(res.defaultTrusted)
				clear(res.confirmedSelf)
				res.sawBoundary = true
			}
			if errors.Is(overErr, io.EOF) {
				break
			}
			if overErr != nil {
				clear(res.defaultTrusted)
				clear(res.confirmedSelf)
				res.aborted = true
				return res
			}
			continue
		}
		if errors.Is(readErr, io.EOF) {
			// Safely ignore any trailing partial line not terminated by '\n'.
			break
		}
		if readErr != nil {
			clear(res.defaultTrusted)
			clear(res.confirmedSelf)
			res.aborted = true
			return res
		}
		trimmed := trimDesktopLogLine(line)
		if len(trimmed) == 0 {
			continue
		}
		ev := classifyDesktopAuth(trimmed, login)
		authState = advanceDesktopAuthStateStrict(authState, ev, allowDefaultTrust)
		switch ev {
		case desktopAuthBoundary:
			clear(res.defaultTrusted)
			clear(res.confirmedSelf)
			res.sawBoundary = true
		case desktopAuthForeign:
			clear(res.defaultTrusted)
			clear(res.confirmedSelf)
			res.sawForeign = true
		case desktopAuthSame:
		case desktopAuthNone:
			if bytes.Contains(trimmed, []byte(" ResponseID: ")) {
				response := direct.FindSubmatch(trimmed)
				stamp := desktopTime.FindSubmatch(trimmed)
				if response != nil && stamp != nil {
					if event, ok := parseDesktopTime(stamp[1], now); ok {
						id := string(response[1])
						switch authState {
						case desktopAuthConfirmedSelf:
							recordLogEventTime(res.confirmedSelf, id, event, minEvent, maxEvent)
						case desktopAuthDefaultTrusted:
							recordLogEventTime(res.defaultTrusted, id, event, minEvent, maxEvent)
						case desktopAuthForeignBlocked:
							if !event.Before(minEvent) && !event.After(maxEvent) && len(res.rejected) < maxDesktopLogEntries {
								res.rejected[id] = true
							}
						}
					}
				}
			}
		}
	}
	return res
}

func (dirs paths) vscodeStateDBPaths() []string {
	if strings.TrimSpace(dirs.roaming) == "" {
		return nil
	}
	return []string{
		filepath.Join(dirs.roaming, "Code", "User", "globalStorage", "state.vscdb"),
		filepath.Join(dirs.roaming, "Code - Insiders", "User", "globalStorage", "state.vscdb"),
	}
}

func queryVSCodeExtensionEmail(dbCtx context.Context, dsn string) (string, bool, error) {
	if err := dbCtx.Err(); err != nil {
		return "", false, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return "", false, err
	}
	defer db.Close()

	tx, err := db.BeginTx(dbCtx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()

	var raw []byte
	err = tx.QueryRowContext(
		dbCtx,
		"SELECT value FROM ItemTable WHERE key = ? AND length(value) <= ? LIMIT 1",
		vscodeExtensionStateKey,
		maxVSCodeStateValueBytes,
	).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if int64(len(raw)) > maxVSCodeStateValueBytes {
		return "", false, invalidStorage
	}
	var payload struct {
		Storage struct {
			Email string `json:"agy.onboarding.lastLoginUsername"`
		} `json:"antigravity-storage"`
	}
	if json.Unmarshal(raw, &payload) != nil {
		return "", false, invalidStorage
	}
	email := normalize(payload.Storage.Email)
	if email == "" {
		return "", false, nil
	}
	if proof("validate", email) == "" {
		return "", false, invalidStorage
	}
	return email, true, nil
}

func readVSCodeExtensionEmail(ctx context.Context, dbPath string) (string, bool, error) {
	email, _, found, err := readVSCodeExtensionEmailWithMod(ctx, dbPath)
	return email, found, err
}

func readVSCodeExtensionEmailWithMod(ctx context.Context, dbPath string) (string, time.Time, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", time.Time{}, false, err
	}
	dbCtx := ctx
	var cancel context.CancelFunc = func() {}
	if maxVSCodeStateDBTimeout > 0 {
		dbCtx, cancel = context.WithTimeout(ctx, maxVSCodeStateDBTimeout)
	}
	defer cancel()

	beforeFP, latestMod, err := statStepDBFn(dbPath)
	if err != nil {
		return "", time.Time{}, false, err
	}
	if beforeFP.db.size > maxVSCodeStateDBBytes {
		return "", time.Time{}, false, errStepDBTooLarge
	}

	now := time.Now()
	canDirect, directCheckErr := canDirectReadStaticStepDB(dbPath, beforeFP, now)
	if directCheckErr != nil {
		return "", time.Time{}, false, directCheckErr
	}
	if canDirect {
		directDSN := url.URL{
			Scheme:   "file",
			Path:     "/" + strings.TrimPrefix(filepath.ToSlash(dbPath), "/"),
			RawQuery: "mode=ro&immutable=1&_pragma=trusted_schema(0)&_pragma=query_only(1)",
		}
		email, found, directErr := queryVSCodeExtensionEmail(dbCtx, directDSN.String())
		if dbCtx.Err() != nil {
			return "", time.Time{}, false, dbCtx.Err()
		}
		if directErr == nil {
			afterFP, afterMod, afterErr := statStepDBFn(dbPath)
			_, shmErr := os.Lstat(dbPath + "-shm")
			if afterErr == nil && afterFP == beforeFP && errors.Is(shmErr, os.ErrNotExist) {
				if afterMod.After(latestMod) {
					latestMod = afterMod
				}
				return email, latestMod, found, nil
			}
		}
		beforeFP, latestMod, err = statStepDBFn(dbPath)
		if err != nil {
			return "", time.Time{}, false, err
		}
		if beforeFP.db.size > maxVSCodeStateDBBytes {
			return "", time.Time{}, false, errStepDBTooLarge
		}
	}

	maybeCleanupStaleStepTempDirs(now)
	tmpDir, err := os.MkdirTemp("", stepTempDirPrefix)
	if err != nil {
		return "", time.Time{}, false, err
	}
	defer func() {
		_ = removeStepTempDir(tmpDir)
	}()

	remaining := maxVSCodeStateDBBytes
	snapDB := filepath.Join(tmpDir, "state.vscdb")
	if _, err := copyStepFile(dbCtx, dbPath, snapDB, &remaining, false); err != nil {
		return "", time.Time{}, false, err
	}
	if _, err := copyStepFile(dbCtx, dbPath+"-wal", snapDB+"-wal", &remaining, true); err != nil {
		return "", time.Time{}, false, err
	}
	snapDSN := url.URL{
		Scheme:   "file",
		Path:     "/" + strings.TrimPrefix(filepath.ToSlash(snapDB), "/"),
		RawQuery: "mode=rw&_pragma=busy_timeout(2000)&_pragma=trusted_schema(0)&_pragma=query_only(1)",
	}
	email, found, err := queryVSCodeExtensionEmail(dbCtx, snapDSN.String())
	return email, latestMod, found, err
}

// vscodeProfileEmail reads the Antigravity extension's active account email
// from VS Code's state.vscdb (Code / Code - Insiders). Fails closed on any
// unreadable/corrupt/symlink state DB or disagreement across VS Code editions.
func (dirs paths) vscodeProfileEmail(ctx context.Context) string {
	email, _ := dirs.vscodeProfileInfo(ctx)
	return email
}

func (dirs paths) vscodeProfileInfo(ctx context.Context) (string, time.Time) {
	var matched string
	var latestMod time.Time
	for _, dbPath := range dirs.vscodeStateDBPaths() {
		email, modTime, found, err := readVSCodeExtensionEmailWithMod(ctx, dbPath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", time.Time{}
		}
		if !found || email == "" {
			continue
		}
		if matched == "" {
			matched = email
		} else if matched != email {
			return "", time.Time{}
		}
		if modTime.After(latestMod) {
			latestMod = modTime
		}
	}
	return matched, latestMod
}

type vscodeHubLogEntry struct {
	path    string
	name    string
	size    int64
	modTime time.Time
}

// statLiveRegularFile validates via lstatFile that path is a regular
// non-symlink file, then stats the opened handle so Windows NTFS hardlinks
// (such as cli.log <-> log/cli-*.log held open by `agy --hub`) return the
// live MFT byte length and modification time rather than stale directory-entry
// metadata.
func statLiveRegularFile(path string) (os.FileInfo, error) {
	info, err := lstatFile(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, invalidStorage
	}
	file, err := openFile(path)
	if err != nil {
		return nil, err
	}
	liveInfo, statErr := file.Stat()
	_ = file.Close()
	if statErr != nil || !liveInfo.Mode().IsRegular() {
		return nil, invalidStorage
	}
	return liveInfo, nil
}

func listVSCodeHubLogs(appDir string, since time.Time) []vscodeHubLogEntry {
	logDir := filepath.Join(appDir, "log")
	if !isRegularDir(logDir) {
		return nil
	}
	entries, err := os.ReadDir(logDir)
	if err != nil {
		return nil
	}
	var livePIDs map[int]bool
	livePIDsLoaded := false
	var found []vscodeHubLogEntry
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !processName.MatchString(entry.Name()) {
			continue
		}
		fullPath := filepath.Join(logDir, entry.Name())
		info, statErr := statLiveRegularFile(fullPath)
		if statErr != nil || info.Size() <= 0 {
			continue
		}
		if !since.IsZero() && info.ModTime().Before(since) {
			if !livePIDsLoaded {
				livePIDs = liveHubPIDs(appDir)
				livePIDsLoaded = true
			}
			if !livePIDs[extractHubLogPID(fullPath)] {
				continue
			}
		}
		found = append(found, vscodeHubLogEntry{
			path:    fullPath,
			name:    entry.Name(),
			size:    info.Size(),
			modTime: info.ModTime(),
		})
	}
	if len(found) == 0 {
		return nil
	}
	slices.SortFunc(found, func(a, b vscodeHubLogEntry) int {
		if !a.modTime.Equal(b.modTime) {
			if a.modTime.Before(b.modTime) {
				return -1
			}
			return 1
		}
		return cmp.Compare(normalizedPathKey(a.path), normalizedPathKey(b.path))
	})
	if maxVSCodeHubLogFiles > 0 && len(found) > maxVSCodeHubLogFiles {
		found = found[len(found)-maxVSCodeHubLogFiles:]
	}
	return found
}

func latestVSCodeHubLogPath(appDir string) string {
	logs := listVSCodeHubLogs(appDir, time.Time{})
	if len(logs) == 0 {
		return ""
	}
	return logs[len(logs)-1].path
}

func vscodeHubLogDirStamp(appDir, login string, since time.Time) (desktopLogStamp, bool) {
	logs := listVSCodeHubLogs(appDir, since)
	if len(logs) == 0 {
		return desktopLogStamp{}, false
	}
	h := sha256.New()
	var totalSize int64
	var latestMod int64
	for _, item := range logs {
		totalSize += item.size
		if mod := item.modTime.UnixNano(); mod > latestMod {
			latestMod = mod
		}
		_, _ = h.Write([]byte(item.name))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(strconv.FormatInt(item.size, 10)))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(strconv.FormatInt(item.modTime.UnixNano(), 10)))
		_, _ = h.Write([]byte{'\n'})
	}
	return desktopLogStamp{
		login:   login,
		size:    totalSize,
		modTime: latestMod,
		sig:     hex.EncodeToString(h.Sum(nil)),
	}, true
}

func liveHubPIDs(appDir string) map[int]bool {
	daemonDir := filepath.Join(appDir, "daemon")
	if !isRegularDir(daemonDir) {
		return nil
	}
	entries, err := os.ReadDir(daemonDir)
	if err != nil {
		return nil
	}
	var live map[int]bool
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !hubDiscoveryName.MatchString(entry.Name()) {
			continue
		}
		var info struct {
			PID int `json:"pid"`
		}
		if !readJSON(filepath.Join(daemonDir, entry.Name()), maxHubDiscoveryFileBytes, &info) {
			continue
		}
		if info.PID > 0 && processAlive(info.PID) {
			if live == nil {
				live = map[int]bool{}
			}
			live[info.PID] = true
		}
	}
	return live
}

func extractHubLogPID(logPath string) int {
	pid, _ := extractHubLogMeta(logPath, time.Now())
	return pid
}

func extractHubLogMeta(logPath string, ref time.Time) (int, time.Time) {
	file, err := openRegularLogFile(logPath)
	if err != nil {
		return 0, time.Time{}
	}
	defer file.Close()
	buf := make([]byte, 8<<10)
	n, _ := io.ReadFull(file, buf)
	if n <= 0 {
		return 0, time.Time{}
	}
	if ref.IsZero() {
		ref = time.Now()
	}
	var pid int
	var startTime time.Time
	var firstTime time.Time
	for line := range bytes.Lines(buf[:n]) {
		trimmed := trimDesktopLogLine(line)
		if len(trimmed) == 0 {
			continue
		}
		var lineTime time.Time
		if stamp := desktopTime.FindSubmatch(trimmed); stamp != nil {
			if parsed, ok := parseDesktopTime(stamp[1], ref); ok {
				lineTime = parsed
				if firstTime.IsZero() {
					firstTime = parsed
				}
			}
		}
		if match := vscodeHubPIDPattern.FindSubmatch(trimmed); match != nil {
			if parsedPID, convErr := strconv.Atoi(string(match[1])); convErr == nil && parsedPID > 0 {
				pid = parsedPID
				if !lineTime.IsZero() {
					startTime = lineTime
				}
				break
			}
		}
	}
	if startTime.IsZero() {
		startTime = firstTime
	}
	return pid, startTime
}

func uniqueLiveVSCodeHubLog(appDir string, now time.Time) (string, int, time.Time, bool) {
	livePIDs := liveHubPIDs(appDir)
	if len(livePIDs) != 1 {
		return "", 0, time.Time{}, false
	}
	var singleLivePID int
	for pid := range livePIDs {
		singleLivePID = pid
	}
	logs := listVSCodeHubLogs(appDir, time.Time{})
	if len(logs) == 0 {
		return "", 0, time.Time{}, false
	}
	latest := logs[len(logs)-1]
	pid, startTime := extractHubLogMeta(latest.path, now)
	if pid != singleLivePID {
		return "", 0, time.Time{}, false
	}
	return latest.path, pid, startTime, true
}

type vscodeAccountSwitchState struct {
	ActiveBinding string `json:"active_binding,omitempty"`
	SwitchedAt    int64  `json:"switched_at,omitempty"`
	LastSeenAt    int64  `json:"last_seen_at,omitempty"`
}

func (dirs paths) loadVSCodeAccountSwitchState() (vscodeAccountSwitchState, error) {
	if dirs.data == "" {
		return vscodeAccountSwitchState{}, invalidStorage
	}
	target := filepath.Join(dirs.data, vscodeAccountSwitchFile)
	info, err := lstatFile(target)
	if err != nil {
		return vscodeAccountSwitchState{}, err
	}
	if !info.Mode().IsRegular() {
		return vscodeAccountSwitchState{}, invalidStorage
	}
	raw, err := readFile(target, 4096)
	if err != nil {
		return vscodeAccountSwitchState{}, err
	}
	var state vscodeAccountSwitchState
	if !decodeLocalJSON(raw, &state) {
		return vscodeAccountSwitchState{}, invalidStorage
	}
	return state, nil
}

func (dirs paths) saveVSCodeAccountSwitchState(state vscodeAccountSwitchState) error {
	if dirs.data == "" {
		return invalidStorage
	}
	if err := dirs.guardWrite(vscodeAccountSwitchFile); err != nil {
		return err
	}
	if err := ensureDataDir(dirs.data); err != nil {
		return invalidStorage
	}
	target := filepath.Join(dirs.data, vscodeAccountSwitchFile)
	if info, err := lstatFile(target); err == nil {
		if !info.Mode().IsRegular() {
			return invalidStorage
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return invalidStorage
	}
	data, err := json.Marshal(state)
	if err != nil {
		return invalidStorage
	}
	return writeAtomicMode(target, data, 0600)
}

// observeVSCodeAccountWatermark tracks the active VS Code account binding and
// records a switch watermark whenever the observed login changes. Returns
// (watermark, true) on success (zero watermark when no account switch has been
// observed yet) or (zero, false) on storage corruption/failure (fail-closed).
func (dirs paths) observeVSCodeAccountWatermark(login string, stateDBMod, now time.Time) (time.Time, bool) {
	login = normalize(login)
	if login == "" || dirs.data == "" {
		return time.Time{}, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	binding := anchorBinding(login)
	state, err := dirs.loadVSCodeAccountSwitchState()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return time.Time{}, false
		}
		initial := vscodeAccountSwitchState{
			ActiveBinding: binding,
			LastSeenAt:    now.UnixNano(),
		}
		if saveErr := dirs.saveVSCodeAccountSwitchState(initial); saveErr != nil {
			return time.Time{}, false
		}
		return time.Time{}, true
	}
	if state.ActiveBinding == "" {
		state.ActiveBinding = binding
		state.SwitchedAt = 0
		state.LastSeenAt = now.UnixNano()
		if saveErr := dirs.saveVSCodeAccountSwitchState(state); saveErr != nil {
			return time.Time{}, false
		}
		return time.Time{}, true
	}
	if state.ActiveBinding == binding {
		if now.UnixNano() > state.LastSeenAt {
			state.LastSeenAt = now.UnixNano()
			_ = dirs.saveVSCodeAccountSwitchState(state)
		}
		if state.SwitchedAt > 0 {
			return time.Unix(0, state.SwitchedAt), true
		}
		return time.Time{}, true
	}
	// Account switch detected: anchor watermark to state.vscdb modification time
	// (bounded by now) and never earlier than the previous account's last seen time.
	switchedAt := now
	if !stateDBMod.IsZero() && !stateDBMod.After(now) {
		switchedAt = stateDBMod
	}
	if state.LastSeenAt > 0 {
		if lastSeen := time.Unix(0, state.LastSeenAt); lastSeen.After(switchedAt) {
			switchedAt = lastSeen
		}
	}
	updated := vscodeAccountSwitchState{
		ActiveBinding: binding,
		SwitchedAt:    switchedAt.UnixNano(),
		LastSeenAt:    now.UnixNano(),
	}
	if saveErr := dirs.saveVSCodeAccountSwitchState(updated); saveErr != nil {
		return time.Time{}, false
	}
	return switchedAt, true
}

// vscodeHubLogOwnership verifies direct ResponseIDs written by VS Code's
// Antigravity extension (`agy --hub --app_data_dir=antigravity`) under
// `<appDir>/log/cli-*.log`.
//
// Security invariants:
//   - Older or exited session logs without explicit `applyAuthResult:` are never
//     default-trusted; only explicit `applyAuthResult: email=<login>,
//     authMethod=consumer, quotaProject=` segments are accepted from them.
//   - Default-trust (for hub sessions started with an existing keyring token)
//     is strictly limited to a single live hub PID in liveHubPIDs whose startup
//     timestamp is at or after the active account's switch watermark, gated by
//     pre- and post-scan checks that dirs.login(), VS Code's state.vscdb, and
//     the unique live hub PID all still match, with no env sign-in override.
//   - When multiple live hub PIDs are present, default-trust is disabled for
//     all logs (fail-closed) and only explicit `applyAuthResult:` segments are
//     accepted.
//   - Any auth boundary, foreign applyAuthResult, or oversized/unreadable newer
//     log clears earlier default-trusted entries.
func (dirs paths) vscodeHubLogOwnership(ctx context.Context, appDir, login string, since, now time.Time) (desktopLogResult, map[string]bool) {
	login = normalize(login)
	if login == "" || detectEnvSignInOverride(environSource()) != "" {
		return desktopLogResult{}, nil
	}
	logs := listVSCodeHubLogs(appDir, since)
	if len(logs) == 0 {
		return desktopLogResult{}, nil
	}
	profileEmail, stateDBMod := dirs.vscodeProfileInfo(ctx)
	profileOK := dirs.login() == login && profileEmail == login
	var watermark time.Time
	var livePIDs map[int]bool
	if profileOK {
		var wmOK bool
		watermark, wmOK = dirs.observeVSCodeAccountWatermark(login, stateDBMod, now)
		if !wmOK {
			profileOK = false
		} else {
			livePIDs = liveHubPIDs(appDir)
		}
	}
	singleLivePID := 0
	liveLogIdx := -1
	var liveStartTime time.Time
	if profileOK && len(livePIDs) == 1 {
		for pid := range livePIDs {
			singleLivePID = pid
		}
		for i, item := range logs {
			pid, startTime := extractHubLogMeta(item.path, now)
			if pid == singleLivePID {
				liveLogIdx = i
				liveStartTime = startTime
			}
		}
	}

	allDefault := map[string]time.Time{}
	allConfirmed := map[string]time.Time{}
	allRejected := map[string]bool{}

	for i, item := range logs {
		if ctx != nil && ctx.Err() != nil {
			return desktopLogResult{}, nil
		}
		allowDefault := false
		if profileOK && singleLivePID > 0 && i == liveLogIdx {
			if watermark.IsZero() || (!liveStartTime.IsZero() && !liveStartTime.Before(watermark)) {
				allowDefault = true
			}
		}
		scan := scanDesktopLogFile(item.path, login, since, now, allowDefault)
		if scan.sawBoundary || scan.sawForeign || scan.aborted {
			clear(allDefault)
		}
		if !watermark.IsZero() && len(scan.defaultTrusted) > 0 {
			for id, ev := range scan.defaultTrusted {
				if ev.Before(watermark) {
					delete(scan.defaultTrusted, id)
				}
			}
		}
		mergeLogEventTimes(allDefault, scan.defaultTrusted)
		mergeLogEventTimes(allConfirmed, scan.confirmedSelf)
		for id := range scan.rejected {
			allRejected[id] = true
		}
	}

	if len(allDefault) > 0 {
		if detectEnvSignInOverride(environSource()) != "" || dirs.login() != login || dirs.vscodeProfileEmail(ctx) != login {
			clear(allDefault)
		} else {
			postLive := liveHubPIDs(appDir)
			if len(postLive) != 1 || !postLive[singleLivePID] {
				clear(allDefault)
			}
		}
	}

	verified := map[string]time.Time{}
	confirmedIDs := map[string]bool{}
	vscodeIDs := map[string]bool{}
	mergeLogEventTimes(verified, allConfirmed)
	for id, ev := range allConfirmed {
		if !ev.IsZero() && !allRejected[id] {
			confirmedIDs[id] = true
			vscodeIDs[id] = true
		}
	}
	usedDefault := false
	if len(allDefault) > 0 {
		mergeLogEventTimes(verified, allDefault)
		for id, ev := range allDefault {
			if !ev.IsZero() && !allRejected[id] {
				vscodeIDs[id] = true
				if !confirmedIDs[id] {
					usedDefault = true
				}
			}
		}
	}
	for id := range allRejected {
		delete(verified, id)
		delete(confirmedIDs, id)
		delete(vscodeIDs, id)
	}
	return desktopLogResult{
		verified:         verified,
		vscodeIDs:        vscodeIDs,
		confirmedSelfIDs: confirmedIDs,
		usedDefaultTrust: usedDefault,
	}, allRejected
}

func checkDesktopOverlongChunk(data []byte, overlongForeign, overlongBoundary, isAuthModule, hasSignOut *bool) {
	if bytes.Contains(data, []byte("applyAuthResult:")) {
		*overlongForeign = true
	}
	if bytes.Contains(data, []byte("[auth-login]")) ||
		bytes.Contains(data, []byte("has_token=false")) ||
		bytes.Contains(data, []byte("valid=false")) ||
		bytes.Contains(data, []byte("[auth-status]")) {
		*overlongBoundary = true
	}
	if bytes.Contains(data, []byte("[auth-")) {
		*isAuthModule = true
	}
	if desktopSignOutPattern.Match(data) {
		*hasSignOut = true
	}
}

func scanOverlongDesktopLine(reader *bufio.Reader, firstChunk []byte, scanned *int64, maxBytes int64, onChunk func([]byte)) (overlongForeign, overlongBoundary bool, readErr error) {
	isAuthModule := false
	hasSignOut := false
	if trimmed := trimDesktopLogLine(firstChunk); len(trimmed) > 0 {
		if isDesktopAuthModuleLine(trimmed) {
			isAuthModule = true
		}
		checkDesktopOverlongChunk(trimmed, &overlongForeign, &overlongBoundary, &isAuthModule, &hasSignOut)
	}
	var overlap [desktopLogOverlap]byte
	var bridge [desktopLogOverlap * 2]byte
	overlapLen := min(len(firstChunk), desktopLogOverlap)
	copy(overlap[:overlapLen], firstChunk[len(firstChunk)-overlapLen:])
	readErr = bufio.ErrBufferFull
	for errors.Is(readErr, bufio.ErrBufferFull) {
		var chunk []byte
		chunk, readErr = reader.ReadSlice('\n')
		*scanned += int64(len(chunk))
		if *scanned > maxBytes {
			return false, false, noEvidence
		}
		if len(chunk) > 0 {
			if onChunk != nil {
				onChunk(chunk)
			}
			headLen := min(len(chunk), desktopLogOverlap)
			n := copy(bridge[:], overlap[:overlapLen])
			n += copy(bridge[n:], chunk[:headLen])
			checkDesktopOverlongChunk(bridge[:n], &overlongForeign, &overlongBoundary, &isAuthModule, &hasSignOut)
			checkDesktopOverlongChunk(chunk, &overlongForeign, &overlongBoundary, &isAuthModule, &hasSignOut)
			if len(chunk) >= desktopLogOverlap {
				overlapLen = desktopLogOverlap
				copy(overlap[:overlapLen], chunk[len(chunk)-desktopLogOverlap:])
			} else {
				tailStart := max(0, n-desktopLogOverlap)
				overlapLen = copy(overlap[:], bridge[tailStart:n])
			}
		}
	}
	if isAuthModule && hasSignOut {
		overlongBoundary = true
	}
	return overlongForeign, overlongBoundary, readErr
}

// desktopLogOwnership returns desktop ResponseIDs recorded in language_server.log
// after the most recent account-continuity boundary (login/logout/switch) while
// app_storage.json stays bound to login. Fail-closed on missing or mismatched
// profile, symlink/oversized log, or conflicting duplicate entries.
func desktopLogOwnership(root, login string, since, now time.Time) desktopLogResult {
	login = normalize(login)
	if login == "" || desktopProfileEmail(root) != login {
		return desktopLogResult{}
	}
	logPath := filepath.Join(root, "logs", "language_server.log")
	scan := scanDesktopLogFile(logPath, login, since, now, true)
	if scan.aborted {
		return desktopLogResult{}
	}
	if desktopProfileEmail(root) != login {
		return desktopLogResult{}
	}
	seen := map[string]time.Time{}
	mergeLogEventTimes(seen, scan.defaultTrusted)
	mergeLogEventTimes(seen, scan.confirmedSelf)
	var rejected map[string]bool
	if len(scan.rejected) > 0 {
		rejected = scan.rejected
		for id := range rejected {
			delete(seen, id)
		}
	}
	return desktopLogResult{
		verified: seen,
		rejected: rejected,
	}
}

func (book anchorBook) addDesktop(raw []byte, login string, priorState desktopAuthState, from int64, until time.Time) {
	anchorAccount{Pending: book.Pending, Proofs: book.Proofs}.addDesktop(raw, login, priorState, from, until)
}

func (acct anchorAccount) addDesktop(raw []byte, login string, priorState desktopAuthState, from int64, until time.Time) {
	login = normalize(login)
	if login == "" || priorState == desktopAuthForeignBlocked {
		return
	}
	for line := range bytes.Lines(raw) {
		trimmed := trimDesktopLogLine(line)
		if len(trimmed) == 0 {
			continue
		}
		if bytes.Contains(trimmed, []byte("applyAuthResult:")) {
			return
		}
		if classifyDesktopAuth(trimmed, login) != desktopAuthNone {
			return
		}
	}
	for line := range bytes.Lines(raw) {
		trimmed := trimDesktopLogLine(line)
		response := direct.FindSubmatch(trimmed)
		stamp := desktopTime.FindSubmatch(trimmed)
		if response == nil || stamp == nil {
			continue
		}
		event, ok := parseDesktopTime(stamp[1], until)
		if !ok || event.UnixNano() < from || event.After(until) {
			continue
		}
		id := digest(string(response[1]))
		owner := digest(id + login)
		if previous, exists := acct.Proofs[id]; exists {
			if previous.Owner == owner && previous.From > 0 &&
				!event.Before(time.Unix(0, previous.From).Add(-desktopLogSkew)) &&
				!event.After(time.Unix(0, previous.Until).Add(desktopLogSkew)) {
				mergedFrom := previous.From
				if from > 0 && from < mergedFrom {
					mergedFrom = from
				}
				mergedUntil := previous.Until
				if until.UnixNano() > mergedUntil {
					mergedUntil = until.UnixNano()
				}
				acct.Proofs[id] = desktopProof{
					Owner:    owner,
					From:     mergedFrom,
					At:       previous.At,
					Until:    mergedUntil,
					LogEvent: previous.LogEvent,
				}
				continue
			}
			if previous.At != event.UnixNano() {
				acct.Proofs[id] = desktopProof{At: until.UnixNano()}
			}
			continue
		}
		acct.Proofs[id] = desktopProof{Owner: owner, From: from, At: event.UnixNano(), Until: until.UnixNano()}
	}
	evictOldestProofs(acct.Proofs, maxDesktopProofs)
}

// appDataDir derives <app_data_dir> from a hook transcriptPath of the form
// <app_data_dir>/brain/<conversationId>/.system_generated/logs/transcript.jsonl.
func appDataDir(raw, home string) string {
	text := strings.TrimSpace(raw)
	if text == "" {
		return ""
	}
	if text == "~" {
		text = home
	} else if strings.HasPrefix(text, "~/") || strings.HasPrefix(text, "~\\") {
		text = filepath.Join(home, text[2:])
	}
	dir := filepath.Dir(text)
	if !strings.EqualFold(filepath.Base(dir), "logs") {
		return ""
	}
	dir = filepath.Dir(dir)
	if !strings.EqualFold(filepath.Base(dir), ".system_generated") {
		return ""
	}
	dir = filepath.Dir(filepath.Dir(dir))
	if !strings.EqualFold(filepath.Base(dir), "brain") {
		return ""
	}
	app := filepath.Dir(dir)
	rel, err := filepath.Rel(home, app)
	if err != nil || strings.HasPrefix(rel, "..") {
		return ""
	}
	if !strings.HasPrefix(strings.ToLower(filepath.Base(app)), "antigravity") {
		return ""
	}
	return app
}

func (dirs paths) evidence(ctx context.Context, selected scope, login string, book anchorBook, since, now time.Time) (map[string]call, map[string]int) {
	found, skips, _ := dirs.evidenceWithConflicts(ctx, selected, login, book, since, now)
	return found, skips
}

func (dirs paths) evidenceWithConflicts(ctx context.Context, selected scope, login string, book anchorBook, since, now time.Time) (map[string]call, map[string]int, map[string]bool) {
	skips := map[string]int{}
	if audit := runEnvAudit(); audit.Blocked {
		skips[proxyEnvBlocked.Error()]++
		return map[string]call{}, skips, nil
	}
	rejectedIDs := map[string]bool{}
	owners := map[string]string{}
	var sources []string
	if selected.CLI {
		if detectEnvSignInOverride(environSource()) != "" {
			skips["env-signin-override"]++
		} else {
			var truncated int
			sources, truncated = dirs.cliDirsWithDiag(since)
			if truncated > 0 {
				skips["cli-dir-limit"] += truncated
			}
		}
	}
	for _, dir := range sources {
		if !isRegularDirPath(dir, "log") {
			continue
		}
		folder := filepath.Join(dir, "log")
		logs, _ := os.ReadDir(folder)
		for _, file := range logs {
			if ctx.Err() != nil {
				skips["scan-timeout"]++
				return nil, skips, nil
			}
			if !file.Type().IsRegular() || !processName.MatchString(file.Name()) {
				continue
			}
			info, err := file.Info()
			if err != nil || info.ModTime().Before(since) {
				continue
			}
			ids, valid, authConflict := scanCLILog(filepath.Join(folder, file.Name()), login)
			for _, id := range ids {
				if authConflict {
					owners[id] = ""
					if id != "" {
						rejectedIDs[id] = true
					}
					continue
				}
				if !valid {
					owners[id] = ""
					continue
				}
				if owner, exists := owners[id]; exists && owner != dir {
					owners[id] = ""
					if owner != "" && id != "" {
						rejectedIDs[id] = true
					}
				} else {
					owners[id] = dir
				}
			}
		}
	}
	desktopRoots := map[string]string{}
	desktopLogs := map[string]desktopLogResult{}
	if selected.Desktop {
		for _, src := range dirs.desktopSources() {
			if ctx.Err() != nil {
				skips["scan-timeout"]++
				return nil, skips, nil
			}
			srcDir := filepath.Clean(src.dir)
			if !isRegularDirPath(filepath.Dir(srcDir), filepath.Base(srcDir)) {
				continue
			}
			sources = append(sources, src.dir)
			desktopRoots[src.dir] = src.root
			if dirs.login() == login {
				combined := desktopLogResult{
					verified:         map[string]time.Time{},
					vscodeIDs:        map[string]bool{},
					confirmedSelfIDs: map[string]bool{},
				}
				res := desktopLogOwnership(src.root, login, since, now)
				for id := range res.rejected {
					if id != "" {
						rejectedIDs[id] = true
					}
				}
				mergeLogEventTimes(combined.verified, res.verified)
				if src.vscodeHub {
					if detectEnvSignInOverride(environSource()) != "" {
						if skips[envSignInOverride.Error()] == 0 {
							skips[envSignInOverride.Error()]++
						}
					} else {
						hubRes, hubRejected := dirs.vscodeHubLogOwnership(ctx, src.dir, login, since, now)
						for id := range hubRejected {
							rejectedIDs[id] = true
						}
						mergeLogEventTimes(combined.verified, hubRes.verified)
						for id := range hubRes.vscodeIDs {
							if !combined.verified[id].IsZero() && !rejectedIDs[id] {
								combined.vscodeIDs[id] = true
							}
						}
						for id := range hubRes.confirmedSelfIDs {
							if !combined.verified[id].IsZero() && !rejectedIDs[id] {
								combined.confirmedSelfIDs[id] = true
							}
						}
					}
				}
				for id := range rejectedIDs {
					delete(combined.verified, id)
					delete(combined.vscodeIDs, id)
					delete(combined.confirmedSelfIDs, id)
				}
				if dirs.login() == login {
					desktopLogs[src.dir] = combined
				}
			}
		}
	}
	anchorProofs := book.proofsFor(login)
	ownedDirs := make(map[string]bool)
	for _, ownerDir := range owners {
		if ownerDir != "" {
			ownedDirs[ownerDir] = true
		}
	}

	type stepDBCandidate struct {
		dir         string
		path        string
		isDesktop   bool
		desktopRoot string
		desktopLog  desktopLogResult
		owned       bool
		latestMod   time.Time
	}
	var candidates []stepDBCandidate
	for _, dir := range sources {
		desktopRoot, isDesktop := desktopRoots[dir]
		dl := desktopLogs[dir]
		isOwned := ownedDirs[dir] || (isDesktop && (len(anchorProofs) > 0 || len(dl.verified) > 0))
		folder := filepath.Join(dir, "conversations")
		if !isRegularDir(folder) {
			continue
		}
		files, _ := os.ReadDir(folder)
		for _, file := range files {
			if ctx.Err() != nil {
				skips["scan-timeout"]++
				return nil, skips, nil
			}
			if !file.Type().IsRegular() || !strings.HasSuffix(file.Name(), ".db") {
				continue
			}
			fullPath := filepath.Join(folder, file.Name())
			_, latestMod, statErr := statStepDBFn(fullPath)
			if statErr != nil {
				skips["db-read-error"]++
				continue
			}
			if latestMod.Before(since) {
				// Safe prune: strictly outside the [since, now] scan window.
				continue
			}
			candidates = append(candidates, stepDBCandidate{
				dir:         dir,
				path:        fullPath,
				isDesktop:   isDesktop,
				desktopRoot: desktopRoot,
				desktopLog:  dl,
				owned:       isOwned,
				latestMod:   latestMod,
			})
		}
	}

	// Prioritize directories with active ownership for this account, then
	// remaining audit directories (never skipped so foreign-owner,
	// unverified-conversation, and conflicting-duplicate gates stay intact).
	// Within each group, scan newest .db files first.
	slices.SortFunc(candidates, func(a, b stepDBCandidate) int {
		if a.owned != b.owned {
			if a.owned {
				return -1
			}
			return 1
		}
		if !a.latestMod.Equal(b.latestMod) {
			if a.latestMod.After(b.latestMod) {
				return -1
			}
			return 1
		}
		return cmp.Compare(normalizedPathKey(a.path), normalizedPathKey(b.path))
	})

	limit := max(0, maxConversationDBFiles)
	if len(candidates) > limit {
		skips["db-limit"] += len(candidates) - limit
		candidates = candidates[:limit]
	}

	type stepScanResult struct {
		path        string
		isDesktop   bool
		desktopRoot string
		desktopLog  desktopLogResult
		rows        []call
		diag        stepReadDiag
		err         error
		skips       map[string]int
		rejectedIDs map[string]bool
	}
	results := make([]stepScanResult, len(candidates))
	if len(candidates) > 0 {
		workerCount := min(maxStepScanWorkers, max(1, runtime.NumCPU()))
		if len(candidates) < workerCount {
			workerCount = len(candidates)
		}
		var nextIdx atomic.Int64
		var wg sync.WaitGroup
		wg.Add(workerCount)
		for range workerCount {
			go func() {
				defer wg.Done()
				for {
					if ctx.Err() != nil {
						return
					}
					idx := int(nextIdx.Add(1) - 1)
					if idx >= len(candidates) {
						return
					}
					cand := candidates[idx]
					localSkips := map[string]int{}
					localRejected := map[string]bool{}
					accept := func(row call) bool {
						if rejectedIDs[row.ID] {
							localSkips["foreign-owner"]++
							return false
						}
						if owner, exists := owners[row.ID]; exists {
							if owner == cand.dir {
								return true
							}
							localSkips["foreign-owner"]++
							if owner != "" && row.ID != "" {
								localRejected[row.ID] = true
							}
							return false
						}
						if cand.isDesktop {
							response := digest(row.ID)
							if anchorProofs[response].accepts(response, login, row) {
								return true
							}
							if event, inLog := cand.desktopLog.verified[row.ID]; inLog && desktopLogEventAccepts(event, row) {
								return true
							}
						}
						localSkips["unverified-conversation"]++
						return false
					}
					rows, diag, err := stepsWithDiag(ctx, cand.path, since, now, accept)
					results[idx] = stepScanResult{
						path:        cand.path,
						isDesktop:   cand.isDesktop,
						desktopRoot: cand.desktopRoot,
						desktopLog:  cand.desktopLog,
						rows:        rows,
						diag:        diag,
						err:         err,
						skips:       localSkips,
						rejectedIDs: localRejected,
					}
				}
			}()
		}
		wg.Wait()
	}

	if ctx.Err() != nil {
		skips["scan-timeout"]++
		return nil, skips, nil
	}

	// Merge worker results on the main goroutine in deterministic path order.
	slices.SortFunc(results, func(a, b stepScanResult) int {
		return cmp.Compare(normalizedPathKey(a.path), normalizedPathKey(b.path))
	})

	found := map[string]call{}
	for _, res := range results {
		for k, v := range res.skips {
			skips[k] += v
		}
		for id := range res.rejectedIDs {
			rejectedIDs[id] = true
		}
		if res.err != nil {
			if errors.Is(res.err, context.DeadlineExceeded) {
				skips["db-timeout"]++
			} else {
				skips["db-read-error"]++
			}
			continue
		}
		if res.diag.missingMeta > 0 {
			skips["gen-metadata-missing"] += res.diag.missingMeta
		}
		if res.diag.stepsTruncated {
			skips["steps-row-limit"]++
		}
		if res.diag.genBudgetTruncated {
			skips["gen-metadata-budget"]++
		}
		if res.diag.snapshotInconsistent {
			skips["db-snapshot-inconsistent"]++
		}
		for _, row := range res.rows {
			if res.isDesktop {
				row.DesktopRoot = res.desktopRoot
				if res.desktopLog.vscodeIDs[row.ID] {
					row.VSCodeHub = true
				}
				if res.desktopLog.confirmedSelfIDs[row.ID] {
					row.ConfirmedSelf = true
				}
			}
			if prior, ok := found[row.ID]; ok && (prior.Model != row.Model || prior.tokens != row.tokens || !prior.At.Equal(row.At)) {
				row.Model = ""
				skips["conflicting-duplicate"]++
				if row.ID != "" {
					rejectedIDs[row.ID] = true
				}
			}
			found[row.ID] = row
		}
	}
	for id, row := range found {
		if row.Model == "" || rejectedIDs[id] {
			delete(found, id)
		}
	}
	return found, skips, rejectedIDs
}

type verifiedCallBook struct {
	// Legacy single-account fields kept for transparent migration on read and
	// in-memory compatibility view for the current login.
	Login    string                     `json:"login,omitempty"`
	Calls    map[string]call            `json:"calls,omitempty"`
	Accounts map[string]map[string]call `json:"accounts,omitempty"`
}

func verifiedCallsBinding(login string) string {
	return digest("agy-verified-calls\x00" + normalize(login))
}

func normalizeVerifiedCallBook(book *verifiedCallBook) bool {
	changed := false
	if book.Accounts == nil {
		book.Accounts = map[string]map[string]call{}
	}
	if book.Login != "" || len(book.Calls) > 0 {
		if book.Login != "" && len(book.Calls) > 0 {
			dst := book.Accounts[book.Login]
			if dst == nil {
				dst = make(map[string]call, len(book.Calls))
			}
			for id, rec := range book.Calls {
				if _, exists := dst[id]; !exists {
					dst[id] = rec
				}
			}
			book.Accounts[book.Login] = dst
		}
		book.Login = ""
		book.Calls = nil
		changed = true
	}
	return changed
}

func (book verifiedCallBook) callsFor(login string) map[string]call {
	binding := verifiedCallsBinding(login)
	if calls := book.Accounts[binding]; len(calls) > 0 {
		return calls
	}
	if book.Login != "" && book.Login == binding && len(book.Calls) > 0 {
		return book.Calls
	}
	return nil
}

func (book verifiedCallBook) withLoginView(login string) verifiedCallBook {
	n := normalize(login)
	if n == "" {
		return book
	}
	binding := verifiedCallsBinding(n)
	if calls, ok := book.Accounts[binding]; ok {
		book.Login = binding
		book.Calls = calls
	}
	return book
}

func (dirs paths) saveVerifiedCallsUnlocked(book verifiedCallBook) error {
	return dirs.persistVerifiedCallsUnlocked(book, false)
}

func (dirs paths) persistVerifiedCallsUnlocked(book verifiedCallBook, plaintextMigrated bool) error {
	if err := dirs.guardWrite(verifiedCallsFile); err != nil {
		return err
	}
	normalizeVerifiedCallBook(&book)
	for acctKey, calls := range book.Accounts {
		if acctKey == "" || len(calls) == 0 {
			delete(book.Accounts, acctKey)
		}
	}
	out := verifiedCallBook{Accounts: book.Accounts}
	if plaintextMigrated {
		return dirs.migrateLegacyStorage(verifiedCallsFile, out)
	}
	return dirs.save(verifiedCallsFile, out)
}

func (dirs paths) deleteVerifiedCallsAccountUnlocked(binding string) {
	if binding == "" {
		return
	}
	book, _, _, err := dirs.loadVerifiedCallsUnlocked()
	if err != nil {
		return
	}
	normalizeVerifiedCallBook(&book)
	if _, ok := book.Accounts[binding]; !ok {
		return
	}
	delete(book.Accounts, binding)
	if len(book.Accounts) == 0 {
		if err := dirs.guardWrite(verifiedCallsFile); err != nil {
			return
		}
		_ = removeFileWithRetry(filepath.Join(dirs.data, verifiedCallsFile))
		return
	}
	_ = dirs.saveVerifiedCallsUnlocked(book)
}

// loadVerifiedCallsUnlocked reads verified-calls.json without performing any
// disk writes. Callers holding a shared lock must release it and acquire an
// exclusive verified-calls.lock before persisting a legacy migration.
func (dirs paths) loadVerifiedCallsUnlocked() (verifiedCallBook, bool, bool, error) {
	var book verifiedCallBook
	plaintextMigrated, err := dirs.loadMigrating(verifiedCallsFile, &book)
	if err != nil {
		return verifiedCallBook{}, false, false, err
	}
	if plaintextMigrated && book.Login == "" && len(book.Accounts) == 0 {
		return verifiedCallBook{}, false, false, invalidStorage
	}
	schemaMigrated := normalizeVerifiedCallBook(&book)
	return book, plaintextMigrated, schemaMigrated, nil
}

func (dirs paths) loadVerifiedCalls() (verifiedCallBook, bool) {
	return dirs.loadVerifiedCallsContext(context.Background())
}

func (dirs paths) loadVerifiedCallsContext(ctx context.Context) (verifiedCallBook, bool) {
	unlock, err := dirs.lockShared(ctx, verifiedCallsLockFile, stateLockTimeout)
	if err != nil {
		return verifiedCallBook{}, false
	}
	book, plaintextMigrated, schemaMigrated, loadErr := dirs.loadVerifiedCallsUnlocked()
	unlock()
	if loadErr != nil {
		return verifiedCallBook{}, false
	}
	if plaintextMigrated || schemaMigrated {
		if exUnlock, exErr := dirs.lockExclusive(ctx, verifiedCallsLockFile, stateLockTimeout); exErr == nil {
			vDirs := dirs.withHeldLock(verifiedCallsLockFile)
			if fresh, stillPlaintext, stillSchema, freshErr := vDirs.loadVerifiedCallsUnlocked(); freshErr == nil {
				if stillPlaintext || stillSchema {
					_ = vDirs.persistVerifiedCallsUnlocked(fresh, stillPlaintext)
				}
				book = fresh
			}
			exUnlock()
		}
	}
	return book.withLoginView(dirs.login()), true
}

func evictOldestVerifiedCalls(calls map[string]call, limit int) bool {
	if len(calls) <= limit {
		return false
	}
	type entry struct {
		id string
		at time.Time
	}
	items := make([]entry, 0, len(calls))
	for id, row := range calls {
		items = append(items, entry{id: id, at: row.At})
	}
	slices.SortFunc(items, func(a, b entry) int {
		if !a.at.Equal(b.at) {
			if a.at.Before(b.at) {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.id, b.id)
	})
	for _, item := range items[:len(items)-limit] {
		delete(calls, item.id)
	}
	return true
}

func sanitizeVerifiedCall(id string, row call) (call, bool) {
	if id == "" {
		id = row.ID
	}
	if id == "" || row.Model == "" || row.At.IsZero() || !row.tokens.valid() {
		return call{}, false
	}
	return call{
		tokens: row.tokens,
		ID:     id,
		Model:  row.Model,
		At:     row.At.UTC(),
	}, true
}

func filterRejectedLiveCalls(live map[string]call, rejectedIDs map[string]bool) map[string]call {
	if len(rejectedIDs) == 0 || len(live) == 0 {
		return live
	}
	filtered := make(map[string]call, len(live))
	for id, row := range live {
		if rejectedIDs[id] {
			continue
		}
		filtered[id] = row
	}
	return filtered
}

func (dirs paths) mergeAndPersistVerifiedCalls(login string, live map[string]call, rejectedIDs map[string]bool, since, now time.Time) map[string]call {
	merged, err := dirs.mergeAndPersistVerifiedCallsWithErr(context.Background(), login, live, rejectedIDs, since, now)
	if err != nil {
		return nil
	}
	return merged
}

func (dirs paths) mergeAndPersistVerifiedCallsWithErr(ctx context.Context, login string, live map[string]call, rejectedIDs map[string]bool, since, now time.Time) (map[string]call, error) {
	login = normalize(login)
	if login == "" {
		return filterRejectedLiveCalls(live, rejectedIDs), nil
	}
	unlock, err := dirs.lockExclusive(ctx, verifiedCallsLockFile, stateLockTimeout)
	if err != nil {
		return nil, err
	}
	defer unlock()
	dirs = dirs.withHeldLock(verifiedCallsLockFile)
	if dirs.login() != login {
		return filterRejectedLiveCalls(live, rejectedIDs), nil
	}
	binding := verifiedCallsBinding(login)
	book, plaintextMigrated, schemaMigrated, err := dirs.loadVerifiedCallsUnlocked()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		book = verifiedCallBook{Accounts: map[string]map[string]call{}}
	}
	dirty := plaintextMigrated || schemaMigrated
	if normalizeVerifiedCallBook(&book) {
		dirty = true
	}
	acctCalls := book.Accounts[binding]

	merged := make(map[string]call, len(live))
	for id, row := range acctCalls {
		if rejectedIDs[id] {
			delete(acctCalls, id)
			dirty = true
			continue
		}
		clean, ok := sanitizeVerifiedCall(id, row)
		if !ok || (row.ID != "" && row.ID != id) {
			delete(acctCalls, id)
			dirty = true
			continue
		}
		if !clean.At.Before(since) && !clean.At.After(now) {
			merged[id] = clean
		}
	}
	for id, row := range live {
		if rejectedIDs[id] || id == "" || row.Model == "" || row.At.IsZero() || !row.tokens.valid() {
			continue
		}
		if row.ID == "" {
			row.ID = id
		}
		merged[id] = row
	}

	cutoff := now.Add(-verifiedCallMaxAge)
	for acctKey, callsMap := range book.Accounts {
		if acctKey == "" {
			delete(book.Accounts, acctKey)
			dirty = true
			continue
		}
		for id, row := range callsMap {
			if (acctKey == binding && rejectedIDs[id]) || row.At.Before(cutoff) {
				delete(callsMap, id)
				dirty = true
			}
		}
		if len(callsMap) == 0 {
			delete(book.Accounts, acctKey)
			dirty = true
		}
	}
	acctCalls = book.Accounts[binding]
	for id, row := range live {
		if rejectedIDs[id] {
			continue
		}
		clean, ok := sanitizeVerifiedCall(id, row)
		if !ok || clean.At.Before(cutoff) {
			continue
		}
		if acctCalls == nil {
			acctCalls = map[string]call{}
			book.Accounts[binding] = acctCalls
		}
		if existing, exists := acctCalls[id]; !exists ||
			existing.ID != clean.ID ||
			existing.Model != clean.Model ||
			existing.tokens != clean.tokens ||
			!existing.At.Equal(clean.At) {
			acctCalls[id] = clean
			dirty = true
		}
	}
	if len(acctCalls) > 0 && evictOldestVerifiedCalls(acctCalls, maxVerifiedCalls) {
		dirty = true
	}
	if dirty && dirs.login() == login {
		_ = dirs.persistVerifiedCallsUnlocked(book, plaintextMigrated)
	}
	return merged, nil
}

func (dirs paths) mergeVerifiedCallsReadOnly(login string, live map[string]call, rejectedIDs map[string]bool, since, now time.Time) map[string]call {
	return dirs.mergeVerifiedCallsReadOnlyContext(context.Background(), login, live, rejectedIDs, since, now)
}

func (dirs paths) mergeVerifiedCallsReadOnlyContext(ctx context.Context, login string, live map[string]call, rejectedIDs map[string]bool, since, now time.Time) map[string]call {
	login = normalize(login)
	if login == "" || dirs.login() != login {
		return filterRejectedLiveCalls(live, rejectedIDs)
	}
	unlock, err := dirs.lockShared(ctx, verifiedCallsLockFile, stateLockTimeout)
	if err != nil {
		return filterRejectedLiveCalls(live, rejectedIDs)
	}
	book, plaintextMigrated, schemaMigrated, loadErr := dirs.loadVerifiedCallsUnlocked()
	unlock()
	if loadErr != nil {
		return filterRejectedLiveCalls(live, rejectedIDs)
	}
	if plaintextMigrated || schemaMigrated {
		if exUnlock, exErr := dirs.lockExclusive(ctx, verifiedCallsLockFile, stateLockTimeout); exErr == nil {
			vDirs := dirs.withHeldLock(verifiedCallsLockFile)
			if vDirs.login() == login {
				if fresh, stillPlaintext, stillSchema, freshErr := vDirs.loadVerifiedCallsUnlocked(); freshErr == nil && (stillPlaintext || stillSchema) {
					_ = vDirs.persistVerifiedCallsUnlocked(fresh, stillPlaintext)
					book = fresh
				} else if freshErr == nil {
					book = fresh
				}
			}
			exUnlock()
		}
	}
	acctCalls := book.callsFor(login)
	if len(acctCalls) == 0 {
		return filterRejectedLiveCalls(live, rejectedIDs)
	}
	merged := make(map[string]call, len(live))
	for id, row := range acctCalls {
		if rejectedIDs[id] {
			continue
		}
		clean, ok := sanitizeVerifiedCall(id, row)
		if !ok || (row.ID != "" && row.ID != id) {
			continue
		}
		if !clean.At.Before(since) && !clean.At.After(now) {
			merged[id] = clean
		}
	}
	for id, row := range live {
		if rejectedIDs[id] || id == "" || row.Model == "" || row.At.IsZero() || !row.tokens.valid() {
			continue
		}
		if row.ID == "" {
			row.ID = id
		}
		merged[id] = row
	}
	return merged
}

func (dirs paths) pruneForeignVerifiedCallsUnlocked(login string) error {
	login = normalize(login)
	path := filepath.Join(dirs.data, verifiedCallsFile)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	book, plaintextMigrated, schemaMigrated, err := dirs.loadVerifiedCallsUnlocked()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if login == "" || len(book.callsFor(login)) == 0 {
		return removeFileWithRetry(path)
	}
	if plaintextMigrated || schemaMigrated {
		_ = dirs.persistVerifiedCallsUnlocked(book, plaintextMigrated)
	}
	return nil
}

func (dirs paths) pruneForeignVerifiedCalls(login string) error {
	path := filepath.Join(dirs.data, verifiedCallsFile)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	unlock, err := dirs.lockExclusive(context.Background(), verifiedCallsLockFile, stateLockTimeout)
	if err != nil {
		return err
	}
	defer unlock()
	dirs = dirs.withHeldLock(verifiedCallsLockFile)
	return dirs.pruneForeignVerifiedCallsUnlocked(login)
}

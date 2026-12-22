package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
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
	ID         string    `json:"response_id"`
	Model      string    `json:"model"`
	At         time.Time `json:"t"`
	Began, End time.Time `json:"-"`
	Overlap    bool      `json:"-"`
}

const (
	maxDesktopLogBytes   = 64 << 20
	maxDesktopLogEntries = 100000
	desktopLogSkew       = 2 * time.Minute
)

var (
	processName           = regexp.MustCompile(`^(?:acp-server-\d{8}_\d{6}-\d+|cli-\d{8}_\d{6})\.log$`)
	consumer              = regexp.MustCompile(`^I\d{4} \d\d:\d\d:\d\d\.\d+\s+\d+ server_oauth\.go:\d+\] applyAuthResult: email=([^,\s]+), authMethod=consumer, quotaProject=$`)
	direct                = regexp.MustCompile(`^I\d{4} \d\d:\d\d:\d\d\.\d+\s+\d+ http_helpers\.go:\d+\] URL: https://(?:daily-)?cloudcode-pa\.googleapis\.com/v1internal:(?:streamGenerateContent\?alt=sse|generateContent) Trace: [\w-]+ ResponseID: ([\w-]{12,128})$`)
	desktopTime           = regexp.MustCompile(`^I(\d{4} \d\d:\d\d:\d\d\.\d+)`)
	desktopLogPrefix      = []byte("ERROR: logging before google.Init: ")
	desktopSignOutPattern = regexp.MustCompile(`(?i)\b(?:logout|signout|sign_out|sign-out)\b`)
	deployment            = regexp.MustCompile(`^(gemini-.+)-[a-z]$`)
	effort                = regexp.MustCompile(`-(?:low|medium|high|xhigh|minimal|none|thinking)$`)
)

func familyID(model string) string {
	id := effort.ReplaceAllString(deployment.ReplaceAllString(normalize(model), "$1"), "")
	if id == "gemini-helium" {
		return "gemini-4-helium"
	}
	return id
}

func logIDs(path, login string) ([]string, bool) {
	file, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 128<<10)
	var ids []string
	authenticated, valid := false, true
	for {
		line, err := reader.ReadSlice('\n')
		if err == io.EOF {
			return ids, valid && authenticated && len(line) == 0
		}
		if err != nil {
			return ids, false
		}
		line = bytes.TrimRight(line, "\r\n")
		if bytes.Contains(line, []byte("applyAuthResult:")) {
			match := consumer.FindSubmatch(line)
			valid = valid && !authenticated && match != nil && normalize(string(match[1])) == login
			authenticated = true
		} else if bytes.Contains(line, []byte(" ResponseID: ")) {
			if match := direct.FindSubmatch(line); match != nil {
				valid = valid && authenticated
				ids = append(ids, string(match[1]))
			}
		}
	}
}

func (dirs paths) cliDirs() []string {
	gemini := filepath.Join(dirs.home, ".gemini")
	all := []string{filepath.Join(gemini, "antigravity-cli"), filepath.Join(gemini, "antigravity-acp")}
	roots := []string{filepath.Join(gemini, "sessions")}
	for _, base := range []string{filepath.Join(dirs.roaming, "orca"), filepath.Join(dirs.roaming, "orca-dev"), os.Getenv("ORCA_USER_DATA_PATH"), os.Getenv("ORCA_DEV_USER_DATA_PATH")} {
		if localPath(base) {
			roots = append(roots, filepath.Join(base, "agy-sessions"))
		}
	}
	for index, root := range roots {
		entries, _ := os.ReadDir(root)
		for _, entry := range entries {
			if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			slot := filepath.Join(root, entry.Name())
			if index == 0 {
				info, err := os.Stat(filepath.Join(slot, "brain"))
				if err != nil || !info.IsDir() {
					continue
				}
			}
			if !slices.ContainsFunc(all, func(other string) bool { return strings.EqualFold(slot, other) }) {
				all = append(all, slot)
			}
		}
	}
	return all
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

func steps(ctx context.Context, path string, since, now time.Time, accept func(call) bool) []call {
	flags := "mode=ro&immutable=1"
	if wal, err := os.Lstat(path + "-wal"); err == nil && wal.Size() > 0 {
		shared, err := os.Lstat(path + "-shm")
		if err != nil || !wal.Mode().IsRegular() || !shared.Mode().IsRegular() {
			return nil
		}
		flags = "mode=ro"
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil
	} else if info, err := os.Stat(path); err != nil || info.ModTime().Before(since) {
		return nil
	}
	dsn := url.URL{Scheme: "file", Path: "/" + filepath.ToSlash(path), RawQuery: flags + "&_pragma=query_only(1)&_pragma=trusted_schema(0)"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, "SELECT metadata FROM steps WHERE length(metadata) BETWEEN 1 AND 1048576 ORDER BY idx")
	if err != nil {
		return nil
	}
	defer rows.Close()
	type record struct {
		row call
		gen int64
	}
	final := map[string]record{}
	for rows.Next() {
		var raw []byte
		if rows.Scan(&raw) != nil {
			return nil
		}
		row, gen, ok := step(raw)
		if !ok {
			continue
		}
		if prior, exists := final[row.ID]; exists {
			row.Began = prior.row.Began
		}
		final[row.ID] = record{row, gen}
	}
	if rows.Err() != nil {
		return nil
	}
	var calls []call
	for _, last := range final {
		row := last.row
		if last.gen < 0 || row.Began.Before(since) || row.At.Before(row.Began) || row.End.Before(row.At) || row.End.After(now) || !accept(row) {
			continue
		}
		var raw []byte
		if tx.QueryRowContext(ctx, "SELECT data FROM gen_metadata WHERE idx = ? AND length(data) <= 33554432", last.gen).Scan(&raw) != nil {
			continue
		}
		if row.Model = servedModel(raw); row.Model != "" {
			calls = append(calls, row)
		}
	}
	return calls
}

type desktopProof struct {
	Owner           string
	From, At, Until int64
}

func (record desktopProof) accepts(response, login string, row call) bool {
	return record.Owner == digest(response+login) && record.From > 0 &&
		record.From <= row.Began.UnixNano() && row.Began.UnixNano() <= record.At &&
		record.At <= row.End.UnixNano() && row.End.UnixNano() <= record.Until
}

type desktopInvocation struct {
	Started int64
	Bytes   int
	Prefix  string
}

type anchorBook struct {
	Login   string                       `json:"login,omitempty"`
	Pending map[string]desktopInvocation `json:"pending,omitempty"`
	Proofs  map[string]desktopProof      `json:"proofs,omitempty"`
}

func anchorBinding(login string) string {
	return digest("agy-anchor\x00" + normalize(login))
}

func (dirs paths) loadAnchors() anchorBook {
	var book anchorBook
	if !readJSON(filepath.Join(dirs.data, "anchors.json"), 4<<20, &book) {
		return anchorBook{}
	}
	return book
}

func (dirs paths) recordDesktop(login, conversation string, invocation, steps int, event string, at time.Time) error {
	if login == "" || conversation == "" || len(conversation) > 128 || invocation < 0 || steps < 0 {
		return noEvidence
	}
	handle, err := dirs.lockNamed("desktop-evidence.lock")
	if err != nil {
		return err
	}
	defer closeLock(handle)
	root := filepath.Join(dirs.roaming, "Antigravity")
	if desktopProfileEmail(root) != login {
		return identityMissing
	}
	log, err := readFile(filepath.Join(root, "logs", "language_server.log"), maxDesktopLogBytes)
	if err != nil || len(log) == 0 || log[len(log)-1] != '\n' || dirs.login() != login {
		return noEvidence
	}
	book := dirs.loadAnchors()
	binding := anchorBinding(login)
	if book.Login != binding {
		book = anchorBook{Login: binding}
	}
	if book.Pending == nil {
		book.Pending = map[string]desktopInvocation{}
	}
	if book.Proofs == nil {
		book.Proofs = map[string]desktopProof{}
	}
	for key, item := range book.Pending {
		if at.Sub(time.Unix(0, item.Started)) > time.Hour {
			delete(book.Pending, key)
		}
	}
	for key, item := range book.Proofs {
		if at.Sub(time.Unix(0, item.At)) > 7*24*time.Hour {
			delete(book.Proofs, key)
		}
	}
	key := digest(conversation + "\x00" + strconv.Itoa(invocation) + "\x00" + strconv.Itoa(steps))
	if event == "PreInvocation" {
		if len(book.Pending) < 256 {
			book.Pending[key] = desktopInvocation{Started: at.UnixNano(), Bytes: len(log), Prefix: digest(string(log))}
		}
	} else if prior, found := book.Pending[key]; event == "PostInvocation" && found {
		delete(book.Pending, key)
		if prior.Bytes > 0 && prior.Bytes <= len(log) && digest(string(log[:prior.Bytes])) == prior.Prefix {
			book.addDesktop(log[prior.Bytes:], login, prior.Started, at)
		}
	}
	return writeJSON(filepath.Join(dirs.data, anchorFile), book)
}

type desktopAuthEvent int

const (
	desktopAuthNone desktopAuthEvent = iota
	desktopAuthSame
	desktopAuthBoundary
	desktopAuthForeign
)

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
	if desktopSignOutPattern.Match(trimmed) {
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

// desktopLogOwnership returns desktop ResponseIDs recorded in language_server.log
// after the most recent account-continuity boundary (login/logout/switch),
// causally bound to login via app_storage.json. Fail-closed on missing or
// mismatched profile, symlink/oversized log, or conflicting duplicate entries.
func desktopLogOwnership(root, login string, since, now time.Time) map[string]time.Time {
	login = normalize(login)
	if login == "" || desktopProfileEmail(root) != login {
		return nil
	}
	logPath := filepath.Join(root, "logs", "language_server.log")
	info, err := os.Lstat(logPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxDesktopLogBytes {
		return nil
	}
	file, err := os.Open(logPath)
	if err != nil {
		return nil
	}
	defer file.Close()

	reader := bufio.NewReaderSize(io.LimitReader(file, maxDesktopLogBytes+1), 128<<10)
	seen := map[string]time.Time{}
	foreignAuth := false
	minEvent := since.Add(-desktopLogSkew)
	maxEvent := now.Add(desktopLogSkew)
	var total int64

	for {
		line, readErr := reader.ReadBytes('\n')
		total += int64(len(line))
		if total > maxDesktopLogBytes {
			return nil
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil
		}
		complete := len(line) > 0 && line[len(line)-1] == '\n'
		trimmed := trimDesktopLogLine(line)
		if len(trimmed) > 0 {
			switch classifyDesktopAuth(trimmed, login) {
			case desktopAuthBoundary:
				clear(seen)
				foreignAuth = false
			case desktopAuthForeign:
				clear(seen)
				foreignAuth = true
			case desktopAuthSame:
				foreignAuth = false
			case desktopAuthNone:
				if complete && !foreignAuth && bytes.Contains(trimmed, []byte(" ResponseID: ")) {
					response := direct.FindSubmatch(trimmed)
					stamp := desktopTime.FindSubmatch(trimmed)
					if response != nil && stamp != nil {
						if event, ok := parseDesktopTime(stamp[1], now); ok {
							id := string(response[1])
							if prev, exists := seen[id]; exists {
								if !prev.Equal(event) {
									seen[id] = time.Time{}
								}
							} else if !event.Before(minEvent) && !event.After(maxEvent) && len(seen) < maxDesktopLogEntries {
								seen[id] = event
							}
						}
					}
				}
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
	}

	if desktopProfileEmail(root) != login {
		return nil
	}
	for id, event := range seen {
		if event.IsZero() {
			delete(seen, id)
		}
	}
	if len(seen) == 0 {
		return nil
	}
	return seen
}

func (book anchorBook) addDesktop(raw []byte, login string, from int64, until time.Time) {
	for line := range bytes.Lines(raw) {
		trimmed := trimDesktopLogLine(line)
		if len(trimmed) == 0 {
			continue
		}
		if bytes.Contains(trimmed, []byte("applyAuthResult:")) {
			return
		}
		if ev := classifyDesktopAuth(trimmed, login); ev == desktopAuthBoundary || ev == desktopAuthForeign {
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
		if previous, exists := book.Proofs[id]; exists {
			if previous.At != event.UnixNano() {
				book.Proofs[id] = desktopProof{At: until.UnixNano()}
			}
			continue
		}
		if len(book.Proofs) < 20000 {
			book.Proofs[id] = desktopProof{Owner: digest(id + login), From: from, At: event.UnixNano(), Until: until.UnixNano()}
		}
	}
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
	skips := map[string]int{}
	owners := map[string]string{}
	var sources []string
	if selected.CLI {
		sources = dirs.cliDirs()
	}
	for _, dir := range sources {
		folder := filepath.Join(dir, "log")
		logs, _ := os.ReadDir(folder)
		for _, file := range logs {
			if ctx.Err() != nil {
				return nil, skips
			}
			if !file.Type().IsRegular() || !processName.MatchString(file.Name()) {
				continue
			}
			info, err := file.Info()
			if err != nil || info.ModTime().Before(since) {
				continue
			}
			ids, valid := logIDs(filepath.Join(folder, file.Name()), login)
			for _, id := range ids {
				if owner, exists := owners[id]; !valid || exists && owner != dir {
					owners[id] = ""
				} else {
					owners[id] = dir
				}
			}
		}
	}
	desktop := filepath.Join(dirs.home, ".gemini", "antigravity")
	var saved map[string]desktopProof
	var desktopLog map[string]time.Time
	if selected.Desktop {
		if info, err := os.Stat(desktop); err == nil && info.IsDir() {
			sources = append(sources, desktop)
			readJSON(filepath.Join(dirs.config, "family-desktop.json"), 16<<20, &saved)
			if dirs.login() == login {
				desktopLog = desktopLogOwnership(filepath.Join(dirs.roaming, "Antigravity"), login, since, now)
			}
		}
	}
	bound := book.Login != "" && book.Login == anchorBinding(login)
	found := map[string]call{}
	for _, dir := range sources {
		folder := filepath.Join(dir, "conversations")
		files, _ := os.ReadDir(folder)
		for _, file := range files {
			if ctx.Err() != nil {
				return nil, skips
			}
			if !file.Type().IsRegular() || !strings.HasSuffix(file.Name(), ".db") {
				continue
			}
			accept := func(row call) bool {
				if owner, exists := owners[row.ID]; exists {
					if owner == dir {
						return true
					}
					skips["foreign-owner"]++
					return false
				}
				if dir == desktop {
					response := digest(row.ID)
					if record, observed := book.Proofs[response]; bound && observed {
						return record.accepts(response, login, row)
					}
					if saved[response].accepts(response, login, row) {
						return true
					}
					if event, ok := desktopLog[row.ID]; ok && desktopLogEventAccepts(event, row) {
						return true
					}
				}
				skips["unverified-conversation"]++
				return false
			}
			for _, row := range steps(ctx, filepath.Join(folder, file.Name()), since, now, accept) {
				if prior, ok := found[row.ID]; ok && (prior.Model != row.Model || prior.tokens != row.tokens || !prior.At.Equal(row.At)) {
					row.Model = ""
					skips["conflicting-duplicate"]++
				}
				found[row.ID] = row
			}
		}
	}
	for id, row := range found {
		if row.Model == "" {
			delete(found, id)
		}
	}
	return found, skips
}

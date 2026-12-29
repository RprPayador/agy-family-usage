package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	familyupdate "github.com/RprPayador/agy-family-usage/internal/update"
)

const clientKind = "agy"

var version = "0.4.22"
var releasePublicKey string

func (dirs paths) engine() familyupdate.Engine {
	return familyupdate.Engine{Data: dirs.data, Client: clientKind, Version: version, Key: releasePublicKey}
}

const maxInviteStdinBytes = 4 << 10

func usage() {
	fmt.Fprintln(os.Stderr, `agy-usage - family usage reporter for Antigravity (agy-bound-week-usd-v3)

  agy-usage hook                                  (used by hooks.json)
  agy-usage join --invite-stdin [--scope cli,desktop] [--history=false]
  agy-usage join --invite "<server>#<token>" [--scope cli,desktop] [--history=false]
  agy-usage sync [--force]
  agy-usage status
  agy-usage report
  agy-usage stop --consent [--all | --slot <slot-hash>]
  agy-usage version`)
}

func hasFlag(args []string, name string) bool {
	for _, arg := range args {
		if arg == name {
			return true
		}
	}
	return false
}

func printStatusTo(w io.Writer, st reportStatus) {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_, _ = w.Write(append(data, '\n'))
}

func printStatus(st reportStatus) {
	printStatusTo(os.Stdout, st)
}

func parseScope(text string) scope {
	var selected scope
	for _, part := range strings.Split(text, ",") {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "cli":
			selected.CLI = true
		case "desktop", "app":
			selected.Desktop = true
		case "gateway":
			selected.Gateway = true
		}
	}
	return selected
}

func readInviteFromStdin(r io.Reader) (string, error) {
	if r == nil {
		return "", fmt.Errorf("missing stdin")
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxInviteStdinBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxInviteStdinBytes {
		return "", fmt.Errorf("invite input exceeds %d bytes", maxInviteStdinBytes)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return "", fmt.Errorf("empty invite input")
	}
	if strings.ContainsAny(trimmed, "\r\n") {
		return "", fmt.Errorf("invite input must be a single line")
	}
	return trimmed, nil
}

func resolveJoinArgs(args []string, stdin io.Reader) (string, scope, bool, error) {
	set := flag.NewFlagSet("join", flag.ContinueOnError)
	set.SetOutput(io.Discard)
	invite := set.String("invite", "", "invitation text")
	inviteStdin := set.Bool("invite-stdin", false, "read invitation text from standard input")
	scopeText := set.String("scope", "cli,desktop", "cli,desktop")
	_ = set.Bool("consent", false, "")
	history := set.Bool("history", true, "include eligible history in the last seven days if the invitation allows it")
	if err := set.Parse(args); err != nil {
		return "", scope{}, false, err
	}
	inviteFlagSet := false
	set.Visit(func(f *flag.Flag) {
		if f.Name == "invite" {
			inviteFlagSet = true
		}
	})
	if *inviteStdin && inviteFlagSet {
		return "", scope{}, false, fmt.Errorf("--invite and --invite-stdin are mutually exclusive")
	}
	var inviteText string
	if *inviteStdin {
		var err error
		inviteText, err = readInviteFromStdin(stdin)
		if err != nil {
			return "", scope{}, false, err
		}
	} else {
		inviteText = strings.TrimSpace(*invite)
		if inviteText == "" {
			return "", scope{}, false, fmt.Errorf("missing invite")
		}
	}
	return inviteText, parseScope(*scopeText), *history, nil
}

func executeJoin(dirs paths, args []string, stdin io.Reader, stdout io.Writer, joinFn func(string, scope, bool) (reportStatus, error), watchFn func()) int {
	inviteText, selected, history, err := resolveJoinArgs(args, stdin)
	if err != nil {
		printStatusTo(stdout, reportStatus{State: "invite"})
		return 2
	}
	st, err := joinFn(inviteText, selected, history)
	if err != nil {
		st.State = err.Error()
	}
	printStatusTo(stdout, st)
	if err != nil {
		return 1
	}
	if watchFn != nil {
		watchFn()
	}
	return 0
}

func runJoin(dirs paths, args []string) {
	code := executeJoin(dirs, args, os.Stdin, os.Stdout, dirs.joinHistory, dirs.startWatch)
	if code != 0 {
		os.Exit(code)
	}
}

func (dirs paths) handleHookPayload(raw []byte, now time.Time) {
	var payload struct {
		ConversationID string `json:"conversationId"`
		TranscriptPath string `json:"transcriptPath"`
		Event          string `json:"hookEventName"`
		Invocation     *int   `json:"invocationNum"`
		Steps          *int   `json:"initialNumSteps"`
	}
	_ = json.Unmarshal(raw, &payload)
	if payload.Invocation != nil && payload.Steps != nil && (payload.Event == "PreInvocation" || payload.Event == "PostInvocation") {
		appDir := appDataDir(payload.TranscriptPath, dirs.home)
		var matched desktopSource
		for _, src := range dirs.desktopSources() {
			if pathEqual(appDir, src.dir) {
				matched = src
				break
			}
		}
		if matched.root != "" {
			login := dirs.login()
			if store, _, err := dirs.loadMemberships(); err == nil {
				if slotKey, slot, ok := store.slotForLogin(login); ok {
					member := slot.Member
					if (member.Scope.Desktop || member.Scope == (scope{})) &&
						member.Permit.matches(login, now.UnixMilli()) {
						// View-only members (scope == {}) still record strictly local desktop
						// anchors so personal breakdown covers Antigravity Desktop and VS Code
						// extension calls; view-only mode never uploads to /v1/usage.
						if member.Scope == (scope{}) || dirs.slotStatus(slotKey, slot, slot.Legacy || len(store.Slots) == 1).State != readOnly.Error() {
							guard := func(d paths) error { return d.guard(member, login, now) }
							_ = dirs.recordDesktopAtGuarded(context.Background(), matched.root, guard, login, payload.ConversationID, *payload.Invocation, *payload.Steps, payload.Event, now)
							if matched.vscodeHub {
								_ = dirs.recordVSCodeHubAtGuarded(context.Background(), matched.dir, guard, login, payload.ConversationID, *payload.Invocation, *payload.Steps, payload.Event, now)
							}
						}
					}
				}
			}
		}
	}
}

func runHook(dirs paths) {
	raw, _ := io.ReadAll(io.LimitReader(os.Stdin, 256<<10))
	dirs.handleHookPayload(raw, time.Now())
	dirs.startWatch()
	os.Stdout.WriteString("{}\n")
}

func main() {
	args := os.Args[1:]
	if len(args) == 1 && args[0] == "--update-version" {
		fmt.Println(version)
		return
	}
	dirs, err := layout()
	if err != nil {
		fmt.Fprintln(os.Stderr, "agy-usage: unsupported environment")
		os.Exit(1)
	}
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	launch := dirs.engine().Launch(args)
	if launch.Ran {
		os.Exit(launch.Code)
	}
	switch args[0] {
	case "hook":
		runHook(dirs)
	case "sync":
		printStatus(dirs.syncRun(hasFlag(args[1:], "--force")))
	case "join":
		runJoin(dirs, args[1:])
	case "status":
		printStatus(dirs.currentStatus())
	case "report":
		_ = json.NewEncoder(os.Stdout).Encode(dirs.readReport(false).commandReport)
	case "mcp":
		dirs.startWatch()
		servePanel(dirs, os.Stdin, os.Stdout)
	case "watch":
		skipVersion := ""
		if launch.Err != nil {
			skipVersion = launch.Version
		}
		dirs.watchWithSkipVersion(skipVersion)
	case "stop":
		set := flag.NewFlagSet("stop", flag.ContinueOnError)
		set.SetOutput(io.Discard)
		consent := set.Bool("consent", false, "")
		all := set.Bool("all", false, "")
		slotTarget := set.String("slot", "", "")
		if err := set.Parse(args[1:]); err != nil {
			printStatus(reportStatus{State: "invite"})
			os.Exit(2)
		}
		printStatus(dirs.stopTargetWithConsent(*consent, *slotTarget, *all))
	case "version", "--version":
		fmt.Println(version)
	default:
		usage()
		os.Exit(2)
	}
}

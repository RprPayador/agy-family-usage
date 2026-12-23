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

var version = "0.4.15"
var releasePublicKey string

func (dirs paths) engine() familyupdate.Engine {
	return familyupdate.Engine{Data: dirs.data, Client: clientKind, Version: version, Key: releasePublicKey}
}

func usage() {
	fmt.Fprintln(os.Stderr, `agy-usage - family usage reporter for Antigravity (agy-bound-week-usd-v3)

  agy-usage hook                                  (used by hooks.json)
  agy-usage join --invite "<server>#<token>" [--scope cli,desktop] [--history=false]
  agy-usage sync [--force]
  agy-usage status
  agy-usage report
  agy-usage stop --consent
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

func printStatus(st reportStatus) {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	os.Stdout.Write(append(data, '\n'))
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

func runJoin(dirs paths, args []string) {
	set := flag.NewFlagSet("join", flag.ContinueOnError)
	set.SetOutput(io.Discard)
	invite := set.String("invite", "", "invitation text")
	scopeText := set.String("scope", "cli,desktop", "cli,desktop")
	_ = set.Bool("consent", false, "")
	history := set.Bool("history", true, "include eligible history in the last seven days if the invitation allows it")
	if err := set.Parse(args); err != nil || strings.TrimSpace(*invite) == "" {
		printStatus(reportStatus{State: "invite"})
		os.Exit(2)
	}
	st, err := dirs.joinHistory(*invite, parseScope(*scopeText), *history)
	if err != nil {
		st.State = err.Error()
	}
	printStatus(st)
	if err != nil {
		os.Exit(1)
	}
	dirs.startWatch()
}

func runHook(dirs paths) {
	raw, _ := io.ReadAll(io.LimitReader(os.Stdin, 256<<10))
	var payload struct {
		ConversationID string `json:"conversationId"`
		TranscriptPath string `json:"transcriptPath"`
		Event          string `json:"hookEventName"`
		Invocation     *int   `json:"invocationNum"`
		Steps          *int   `json:"initialNumSteps"`
	}
	_ = json.Unmarshal(raw, &payload)
	now := time.Now()
	if payload.Invocation != nil && payload.Steps != nil && (payload.Event == "PreInvocation" || payload.Event == "PostInvocation") {
		appDir := appDataDir(payload.TranscriptPath, dirs.home)
		var desktopRoot string
		for _, src := range dirs.desktopSources() {
			if strings.EqualFold(appDir, src.dir) {
				desktopRoot = src.root
				break
			}
		}
		if desktopRoot != "" {
			var member membership
			login := dirs.login()
			if dirs.load(authorizationFile, &member) == nil && member.Scope.Desktop &&
				member.Permit.matches(login, now.UnixMilli()) && dirs.currentStatus().State != readOnly.Error() {
				guard := func() error { return dirs.guard(member, login, time.Now()) }
				_ = dirs.recordDesktopAtGuarded(context.Background(), desktopRoot, guard, login, payload.ConversationID, *payload.Invocation, *payload.Steps, payload.Event, now)
			}
		}
	}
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
	if code, running := dirs.engine().Run(args); running {
		os.Exit(code)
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
		dirs.watch()
	case "stop":
		printStatus(dirs.stopWithConsent(hasFlag(args[1:], "--consent")))
	case "version", "--version":
		fmt.Println(version)
	default:
		usage()
		os.Exit(2)
	}
}

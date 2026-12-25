package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestJoinInviteStdinSuccess(t *testing.T) {
	const sampleInvite = "https://example.invalid/#0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	var gotInvite string
	var gotScope scope
	var gotHistory bool
	watched := false
	var stdout bytes.Buffer

	code := executeJoin(
		paths{},
		[]string{"--invite-stdin", "--scope", "cli,desktop", "--history=false"},
		strings.NewReader("  "+sampleInvite+"\r\n"),
		&stdout,
		func(invite string, selected scope, history bool) (reportStatus, error) {
			gotInvite = invite
			gotScope = selected
			gotHistory = history
			return reportStatus{State: "sent"}, nil
		},
		func() { watched = true },
	)

	if code != 0 {
		t.Fatalf("expected exit code 0, got %d (stdout=%s)", code, stdout.String())
	}
	if gotInvite != sampleInvite {
		t.Fatalf("expected invite %q, got %q", sampleInvite, gotInvite)
	}
	if !gotScope.CLI || !gotScope.Desktop || gotScope.Gateway {
		t.Fatalf("unexpected scope: %+v", gotScope)
	}
	if gotHistory {
		t.Fatalf("expected history=false")
	}
	if !watched {
		t.Fatalf("expected watchFn to be called on success")
	}
	var st reportStatus
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil {
		t.Fatalf("invalid JSON status output: %v", err)
	}
	if st.State != "sent" {
		t.Fatalf("expected state=sent, got %q", st.State)
	}
}

func TestJoinInviteStdinRejectsEmpty(t *testing.T) {
	for _, input := range []string{"", "   ", "\n", "\r\n\t  \n"} {
		var stdout bytes.Buffer
		called := false
		code := executeJoin(
			paths{},
			[]string{"--invite-stdin"},
			strings.NewReader(input),
			&stdout,
			func(string, scope, bool) (reportStatus, error) {
				called = true
				return reportStatus{State: "sent"}, nil
			},
			nil,
		)
		if code != 2 {
			t.Fatalf("input %q: expected exit code 2, got %d", input, code)
		}
		if called {
			t.Fatalf("input %q: joinFn should not be called", input)
		}
		var st reportStatus
		if err := json.Unmarshal(stdout.Bytes(), &st); err != nil || st.State != "invite" {
			t.Fatalf("input %q: expected state=invite JSON, got %q", input, stdout.String())
		}
	}
}

func TestJoinInviteStdinRejectsOversized(t *testing.T) {
	oversized := strings.Repeat("a", maxInviteStdinBytes+1)
	var stdout bytes.Buffer
	called := false
	code := executeJoin(
		paths{},
		[]string{"--invite-stdin"},
		strings.NewReader(oversized),
		&stdout,
		func(string, scope, bool) (reportStatus, error) {
			called = true
			return reportStatus{State: "sent"}, nil
		},
		nil,
	)
	if code != 2 {
		t.Fatalf("expected exit code 2 for oversized stdin, got %d", code)
	}
	if called {
		t.Fatalf("joinFn should not be called for oversized stdin")
	}
	var st reportStatus
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil || st.State != "invite" {
		t.Fatalf("expected state=invite JSON, got %q", stdout.String())
	}
}

func TestJoinInviteStdinRejectsMultiline(t *testing.T) {
	var stdout bytes.Buffer
	called := false
	code := executeJoin(
		paths{},
		[]string{"--invite-stdin"},
		strings.NewReader("https://example.invalid/#line1\nhttps://example.invalid/#line2\n"),
		&stdout,
		func(string, scope, bool) (reportStatus, error) {
			called = true
			return reportStatus{State: "sent"}, nil
		},
		nil,
	)
	if code != 2 {
		t.Fatalf("expected exit code 2 for multiline stdin, got %d", code)
	}
	if called {
		t.Fatalf("joinFn should not be called for multiline stdin")
	}
}

func TestJoinInviteAndInviteStdinMutuallyExclusive(t *testing.T) {
	cases := [][]string{
		{"--invite", "https://example.invalid/#abc", "--invite-stdin"},
		{"--invite", "", "--invite-stdin"},
	}
	for _, args := range cases {
		var stdout bytes.Buffer
		called := false
		code := executeJoin(
			paths{},
			args,
			strings.NewReader("https://example.invalid/#def\n"),
			&stdout,
			func(string, scope, bool) (reportStatus, error) {
				called = true
				return reportStatus{State: "sent"}, nil
			},
			nil,
		)
		if code != 2 {
			t.Fatalf("args %v: expected exit code 2, got %d", args, code)
		}
		if called {
			t.Fatalf("args %v: joinFn should not be called", args)
		}
		var st reportStatus
		if err := json.Unmarshal(stdout.Bytes(), &st); err != nil || st.State != "invite" {
			t.Fatalf("args %v: expected state=invite JSON, got %q", args, stdout.String())
		}
	}
}

func TestJoinLegacyInviteFlagStillWorks(t *testing.T) {
	const sampleInvite = "https://example.invalid/#legacytoken"
	var gotInvite string
	var stdout bytes.Buffer
	code := executeJoin(
		paths{},
		[]string{"--invite", " " + sampleInvite + " ", "--scope", "cli"},
		strings.NewReader(""),
		&stdout,
		func(invite string, selected scope, history bool) (reportStatus, error) {
			gotInvite = invite
			if !selected.CLI || selected.Desktop {
				t.Errorf("unexpected scope: %+v", selected)
			}
			if !history {
				t.Errorf("expected default history=true")
			}
			return reportStatus{State: "sent"}, nil
		},
		nil,
	)
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d", code)
	}
	if gotInvite != sampleInvite {
		t.Fatalf("expected invite %q, got %q", sampleInvite, gotInvite)
	}
}

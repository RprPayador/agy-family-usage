package main

import (
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRemoveFileWithRetryAndCleanupPropagation(t *testing.T) {
	origRemove := removeFile
	origSleep := sleepRetry
	t.Cleanup(func() {
		removeFile = origRemove
		sleepRetry = origSleep
	})
	sleepRetry = func(time.Duration) {}

	t.Run("ignores os.ErrNotExist and propagates persistent error", func(t *testing.T) {
		dir := t.TempDir()
		missing := filepath.Join(dir, "missing.dat")
		removeFile = os.Remove
		if err := removeFileWithRetry(missing); err != nil {
			t.Fatalf("expected nil for missing file, got %v", err)
		}

		permErr := errors.New("remove blocked")
		removeFile = func(string) error { return permErr }
		if err := removeFileWithRetry(filepath.Join(dir, "locked.dat")); !errors.Is(err, permErr) {
			t.Fatalf("expected %v, got %v", permErr, err)
		}
	})

	const foreignAccount = "other@example.com"

	t.Run("pruneForeignVerifiedCallsUnlocked propagates remove error", func(t *testing.T) {
		dirs := testPaths(t)
		foreignBook := verifiedCallBook{
			Login: verifiedCallsBinding(foreignAccount),
			Calls: map[string]call{},
		}
		if err := dirs.save(verifiedCallsFile, foreignBook); err != nil {
			t.Fatal(err)
		}
		removeErr := errors.New("cannot remove verified-calls")
		removeFile = func(path string) error {
			if filepath.Base(path) == verifiedCallsFile {
				return removeErr
			}
			return os.Remove(path)
		}
		if err := dirs.pruneForeignVerifiedCallsUnlocked(account); !errors.Is(err, removeErr) {
			t.Fatalf("expected %v, got %v", removeErr, err)
		}
	})

	t.Run("joinHistory attempts all cleanups and returns storage on remove error", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{stateFile, personalFile, personalViewFile} {
			if err := os.WriteFile(filepath.Join(dirs.data, name), []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		foreignBook := verifiedCallBook{
			Login: verifiedCallsBinding(foreignAccount),
			Calls: map[string]call{},
		}
		if err := dirs.save(verifiedCallsFile, foreignBook); err != nil {
			t.Fatal(err)
		}

		family := newFakeFamily(now)
		server := httptest.NewServer(family)
		t.Cleanup(server.Close)
		invite := server.URL + "#" + family.secret + family.permit.Code

		removeFile = func(path string) error {
			if filepath.Base(path) == personalFile {
				return errors.New("busy personal.dat")
			}
			return os.Remove(path)
		}

		st, err := dirs.joinHistory(invite, scope{CLI: true, Desktop: true}, true)
		if st.State != "storage" || !errors.Is(err, invalidStorage) {
			t.Fatalf("expected storage/invalidStorage, got st=%+v err=%v", st, err)
		}
		for _, name := range []string{stateFile, verifiedCallsFile, personalViewFile} {
			if _, statErr := os.Stat(filepath.Join(dirs.data, name)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("expected %s to be cleaned up despite personal.dat error, statErr=%v", name, statErr)
			}
		}
	})

	t.Run("joinHistory returns storage when pruneForeignVerifiedCallsUnlocked fails", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		dirs := testPaths(t)
		stubIdentity(t, account)
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dirs.data, personalViewFile), []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
		foreignBook := verifiedCallBook{
			Login: verifiedCallsBinding(foreignAccount),
			Calls: map[string]call{},
		}
		if err := dirs.save(verifiedCallsFile, foreignBook); err != nil {
			t.Fatal(err)
		}

		family := newFakeFamily(now)
		server := httptest.NewServer(family)
		t.Cleanup(server.Close)
		invite := server.URL + "#" + family.secret + family.permit.Code

		removeFile = func(path string) error {
			if filepath.Base(path) == verifiedCallsFile {
				return errors.New("busy verified-calls.json")
			}
			return os.Remove(path)
		}

		st, err := dirs.joinHistory(invite, scope{CLI: true}, true)
		if st.State != "storage" || !errors.Is(err, invalidStorage) {
			t.Fatalf("expected storage/invalidStorage, got st=%+v err=%v", st, err)
		}
		if _, statErr := os.Stat(filepath.Join(dirs.data, personalViewFile)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected %s to still be cleaned up, statErr=%v", personalViewFile, statErr)
		}
	})

	t.Run("stop attempts all files and returns storage on persistent remove failure", func(t *testing.T) {
		dirs := testPaths(t)
		if err := os.MkdirAll(dirs.data, 0700); err != nil {
			t.Fatal(err)
		}
		stateFiles := []string{authorizationFile, stateFile, anchorFile, verifiedCallsFile, historyFile, quotaCacheFile, personalFile, personalViewFile}
		for _, name := range stateFiles {
			if err := os.WriteFile(filepath.Join(dirs.data, name), []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
		}

		removeFile = func(path string) error {
			if filepath.Base(path) == personalFile {
				return errors.New("busy personal.dat")
			}
			return os.Remove(path)
		}

		st := dirs.stop("off")
		if st.State != invalidStorage.Error() {
			t.Fatalf("expected %q, got %+v", invalidStorage.Error(), st)
		}
		for _, name := range stateFiles {
			_, statErr := os.Stat(filepath.Join(dirs.data, name))
			if name == personalFile {
				if statErr != nil {
					t.Fatalf("expected %s to remain on simulated failure, got %v", name, statErr)
				}
				continue
			}
			if !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("expected %s to be removed despite personal.dat failure, statErr=%v", name, statErr)
			}
		}
	})
}

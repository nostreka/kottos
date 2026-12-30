package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIImageCommands(t *testing.T) {
	stateDir := t.TempDir()
	add := func(description string) string {
		dir := t.TempDir()
		profile := `{"version":1,"name":"demo","description":"` + description + `","command":["sleep","60"]}`
		if err := os.WriteFile(filepath.Join(dir, "kottos.profile.json"), []byte(profile), 0o644); err != nil {
			t.Fatal(err)
		}
		return runJSON(t, "image", "add", dir, "--state-dir", stateDir).Image.ID
	}
	a, b := add("a"), add("b")
	runJSON(t, "image", "promote", "demo@"+a, "--if-latest", "none", "--state-dir", stateDir)

	sess := runJSON(t, "open", "demo@latest", "--state-dir", stateDir).Session
	t.Cleanup(func() { runCLI("close", sess.ID, "--state-dir", stateDir) })
	if sess.ImageID != a || sess.ProfileChannel != "latest" {
		t.Fatalf("unexpected session: %+v", sess)
	}
	images := *runJSON(t, "image", "list", "demo", "--state-dir", stateDir).Images
	if len(images) != 2 || len(images[0].Sessions) != 1 || images[0].Channels[0] != "latest" {
		t.Fatalf("unexpected images: %+v", images)
	}
	gc := runJSON(t, "image", "gc", "--max-bytes", "1", "--state-dir", stateDir).GC
	if len(gc.Removed) != 1 || gc.Removed[0].ID != b || !gc.OverBudget {
		t.Fatalf("unexpected cleanup: %+v", gc)
	}
	if code, out, _ := runCLI("image", "list", "--state-dir", stateDir); code != 0 || !strings.Contains(out, "latest, "+sess.ID) {
		t.Fatalf("unexpected list: %s", out)
	}

	for want, args := range map[string][]string{
		"image_not_found":   {"open", "demo@" + b},
		"channel_changed":   {"image", "promote", "demo@" + add("c"), "--if-latest", "none"},
		"invalid_arguments": {"image", "gc", "--max-bytes", "-1"},
		"profile_not_found": {"image", "add", t.TempDir()},
	} {
		_, out, _ := runCLI(append(args, "--state-dir", stateDir, "--json")...)
		var resp jsonEnvelope
		if err := json.Unmarshal([]byte(out), &resp); err != nil || resp.Error == nil || resp.Error.Code != want {
			t.Errorf("%v: expected %s, got %s", args, want, out)
		}
	}
}

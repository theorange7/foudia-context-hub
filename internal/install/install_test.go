package install

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallUpgradeAndRollBack(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	target := Target{Instance: "demo", ConfigDir: filepath.Join(dir, "config & more"), Root: filepath.Join(dir, "root"), UnitDir: filepath.Join(dir, "units"), OS: "darwin"}
	put := func(text string) string {
		t.Helper()
		path := filepath.Join(dir, "download")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		sum, err := Sum(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := target.Install(ctx, path, sum, false); err != nil {
			t.Fatal(err)
		}
		return sum
	}
	current := func() string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(target.Root, "current", "hub"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	if _, err := target.PlanRollback(false); err == nil {
		t.Error("a rollback was planned with nothing installed")
	}
	put("one")
	if _, err := target.PlanRollback(false); err == nil {
		t.Error("a rollback was planned after one install")
	}
	put("two")
	put("two") // installing the same binary again keeps the previous one
	if got := current(); got != "two" {
		t.Fatalf("current = %q", got)
	}
	if err := target.Rollback(ctx, false); err != nil {
		t.Fatal(err)
	}
	if got := current(); got != "one" {
		t.Fatalf("after a rollback current = %q, want one", got)
	}
	unit, err := os.ReadFile(target.UnitPath())
	if err != nil || !strings.Contains(string(unit), "config &amp; more") {
		t.Errorf("unit = %s, %v, want the config path escaped", unit, err)
	}
}

func TestInstallRefusesAChangedBinary(t *testing.T) {
	dir := t.TempDir()
	target := Target{Instance: "demo", Root: filepath.Join(dir, "root"), UnitDir: filepath.Join(dir, "units"), OS: "linux"}
	path := filepath.Join(dir, "hub")
	if err := os.WriteFile(path, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := target.Install(context.Background(), path, strings.Repeat("0", 64), false); err == nil {
		t.Fatal("installed a binary that does not match its checksum")
	}
	if _, err := os.Lstat(filepath.Join(target.Root, "current")); !os.IsNotExist(err) {
		t.Error("current points at something after a refused install")
	}
}

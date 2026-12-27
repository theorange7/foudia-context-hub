package ctl_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/theorange7/foudia-context-hub/internal/config"
	"github.com/theorange7/foudia-context-hub/internal/ctl"
	"github.com/theorange7/foudia-context-hub/internal/fakecloud"
)

func TestCloudflareWritesTheSecretsFile(t *testing.T) {
	m := newMachine(t)
	m.ctl(ctl.ExitOK, append(m.init(), "--public-url", "https://hub.example.com")...)
	contains(t, m.ctl(ctl.ExitRefused, "cloudflare"), "hubctl provision")
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	m.ctl(ctl.ExitOK, "provision")

	path := filepath.Join(m.dir, ctl.CloudflareFile)
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := m.ctl(ctl.ExitOK, "cloudflare")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", info.Mode(), err)
	}
	data, _ := os.ReadFile(path)
	vars := map[string]string{}
	if err := json.Unmarshal(data, &vars); err != nil || len(vars) != 2 {
		t.Fatalf("%d variables, %v", len(vars), err)
	}
	_, keys, err := config.FromContainer(func(k string) string { return vars[k] })
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys.Storage {
		if k.SecretAccessKey == "" || strings.Contains(out, k.SecretAccessKey) {
			t.Error("a key is missing or was printed")
		}
	}
	if strings.Contains(string(data), fakecloud.AdminToken) {
		t.Error("the file holds the admin token")
	}
}

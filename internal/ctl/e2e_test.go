package ctl_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/theorange7/foudia-context-hub/internal/ctl"
	"github.com/theorange7/foudia-context-hub/internal/fakecloud"
	"github.com/theorange7/foudia-context-hub/internal/install"
)

// machine is a clean host: an empty home, the two programs and a fake cloud
// account.
type machine struct {
	t     *testing.T
	home  string
	dir   string
	hub   string
	addr  string
	cloud *fakecloud.Cloud
	env   map[string]string
	stdin string
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	// t.TempDir is too long for a Unix socket on macOS.
	home, err := os.MkdirTemp("/tmp", "hub")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return &machine{
		t: t, home: home, dir: filepath.Join(home, "config"), addr: addr, cloud: fakecloud.New(t),
		env: map[string]string{"HOME": home, "HUB_CONFIG": filepath.Join(home, "config")},
	}
}

func (m *machine) buildHub() {
	m.t.Helper()
	m.hub = filepath.Join(m.home, "hub")
	out, err := exec.Command("go", "build", "-o", m.hub, "../../cmd/hub").CombinedOutput()
	if err != nil {
		m.t.Fatalf("build hub: %v\n%s", err, out)
	}
}

// ctl runs hubctl and checks its exit code.
func (m *machine) ctl(want int, args ...string) string {
	m.t.Helper()
	var out, errOut bytes.Buffer
	got := ctl.Main(context.Background(), args, ctl.Env{
		Stdin: strings.NewReader(m.stdin), Stdout: &out, Stderr: &errOut, Version: "test",
		Getenv: func(k string) string { return m.env[k] }, CloudflareAPI: m.cloud.URL + "/client/v4",
	})
	if got != want {
		m.t.Fatalf("hubctl %s: exit %d, want %d\n%s%s", strings.Join(args, " "), got, want, &out, &errOut)
	}
	return out.String() + errOut.String()
}

func (m *machine) init() []string {
	return []string{"init", "--instance", "demo", "--adapter", "r2", "--account-id", fakecloud.Account,
		"--endpoint", m.cloud.URL, "--path-style", "--space", "home", "--space", "work", "--listen", m.addr}
}

// start runs the hub until stop is called.
func (m *machine) start() (stop func()) {
	m.t.Helper()
	cmd := exec.Command(m.hub, "-config", m.dir)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		m.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		m.t.Fatal(err)
	}
	ready := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		var seen strings.Builder
		for sc.Scan() {
			seen.WriteString(sc.Text() + "\n")
			if strings.HasPrefix(sc.Text(), "listening on") {
				ready <- ""
				return
			}
		}
		ready <- "the hub stopped: " + seen.String()
	}()
	select {
	case msg := <-ready:
		if msg != "" {
			m.t.Fatal(msg)
		}
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		m.t.Fatal("the hub did not start")
	}
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		_ = cmd.Process.Signal(syscall.SIGTERM)
		if err := cmd.Wait(); err != nil {
			m.t.Errorf("the hub's exit: %v", err)
		}
	}
	m.t.Cleanup(stop)
	return stop
}

type enrolled struct {
	Token      string
	Credential struct{ ID string }
}

func (m *machine) enrol(args ...string) enrolled {
	m.t.Helper()
	var e enrolled
	out := m.ctl(ctl.ExitOK, append([]string{"enrol", "--json"}, args...)...)
	if err := json.Unmarshal([]byte(out), &e); err != nil || e.Token == "" {
		m.t.Fatalf("enrol printed %q: %v", out, err)
	}
	return e
}

type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	r.Header.Set("User-Agent", "example-client/1.0")
	return http.DefaultTransport.RoundTrip(r)
}

// call runs one tool as an agent and returns the result's JSON.
func (m *machine) call(token, tool string, args map[string]any) (map[string]any, string) {
	m.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "test"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: "http://" + m.addr + "/mcp", HTTPClient: &http.Client{Transport: bearer{token}},
	}, nil)
	if err != nil {
		m.t.Fatalf("connect: %v", err)
	}
	defer cs.Close()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		m.t.Fatalf("%s: %v", tool, err)
	}
	raw, _ := json.Marshal(res)
	out := map[string]any{}
	if !res.IsError {
		sc, _ := json.Marshal(res.StructuredContent)
		_ = json.Unmarshal(sc, &out)
	}
	return out, string(raw)
}

func (m *machine) status(token string) int {
	m.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "http://"+m.addr+"/mcp", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		m.t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func contains(t *testing.T, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Fatalf("got:\n%s\nwant it to contain %q", got, w)
		}
	}
}

// A fresh instance comes up from hubctl alone, and its state outlives the
// process.
func TestFreshInstanceFromHubctlAlone(t *testing.T) {
	m := newMachine(t)
	m.buildHub()

	m.ctl(ctl.ExitRefused, "provision", "--dry-run") // no instance yet
	m.ctl(ctl.ExitOK, m.init()...)
	m.ctl(ctl.ExitRefused, m.init()...) // one instance per directory
	m.ctl(ctl.ExitUsage, "provision")   // no admin token
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	m.ctl(ctl.ExitOK, "provision")
	if got := fmt.Sprint(m.cloud.Buckets()); got != "[context-hub-demo-instance context-hub-demo-space-home context-hub-demo-space-work]" {
		t.Fatalf("buckets = %s", got)
	}
	before := len(m.cloud.Changes())
	contains(t, m.ctl(ctl.ExitOK, "provision"), "bucket context-hub-demo-instance: kept", "key space-home: kept")
	for _, c := range m.cloud.Changes()[before:] {
		if !strings.HasSuffix(c, "/lock") {
			t.Errorf("a second provision run made the change %q", c)
		}
	}
	for _, name := range []string{"hub.json", "secrets.json"} {
		data, err := os.ReadFile(filepath.Join(m.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(fakecloud.AdminToken)) {
			t.Errorf("%s holds the admin token", name)
		}
	}
	m.ctl(ctl.ExitNoHub, "status")
	contains(t, m.ctl(ctl.ExitOK, "check-store"), "a create-only write lands once", "audit/ unproven")

	stop := m.start()
	agent := m.enrol("--alias", "writer-one", "--grant", "write:home", "--device", "test-laptop")
	other := m.enrol("--alias", "reader-one", "--grant", "read:home")
	in, body := m.call(agent.Token, "check_in", map[string]any{"space": "home", "intent": "try the hub"})
	contains(t, body, "writer-one")
	page := map[string]any{"session": in["session"], "write_id": "write-0001", "path": "plan.md", "text": "first text"}
	first, _ := m.call(agent.Token, "edit_page", page)
	fp, _ := first["fingerprint"].(string)
	if fp == "" {
		t.Fatal("the page was not written")
	}

	// A made-up cursor is the caller's mistake, not a storage failure.
	_, body = m.call(agent.Token, "list", map[string]any{"space": "home", "cursor": "made-up"})
	contains(t, body, "that cursor did not come from this listing")

	// The locks are now provable, with objects behind them.
	contains(t, m.ctl(ctl.ExitOK, "check-store", "--space", "home"), "audit/ enforced", "copies/ enforced")

	// Pause refuses a write, keeps reads, and outlives a restart.
	m.ctl(ctl.ExitOK, "pause")
	page["write_id"], page["base_fingerprint"], page["text"] = "write-0002", fp, "second text"
	_, body = m.call(agent.Token, "edit_page", page)
	contains(t, body, "paused")
	stop()
	stop = m.start()
	contains(t, m.ctl(ctl.ExitOK, "status"), "true")
	_, body = m.call(agent.Token, "read", map[string]any{"space": "home", "path": "plan.md"})
	contains(t, body, "first text")
	_, body = m.call(agent.Token, "edit_page", page)
	contains(t, body, "paused")
	m.ctl(ctl.ExitOK, "resume")
	_, body = m.call(agent.Token, "edit_page", page)
	if strings.Contains(body, "isError") {
		t.Fatalf("a write after resume: %s", body)
	}

	// The owner restores the first text.
	contains(t, m.ctl(ctl.ExitOK, "history", "--space", "home", "--path", "plan.md"), fp)
	m.ctl(ctl.ExitRefused, "restore", "--space", "home", "--path", "plan.md", "--fingerprint", strings.Repeat("0", 64))
	m.ctl(ctl.ExitOK, "restore", "--space", "home", "--path", "plan.md", "--fingerprint", fp)
	_, body = m.call(agent.Token, "read", map[string]any{"space": "home", "path": "plan.md"})
	contains(t, body, "first text", `"edited_by":"owner"`)

	// A grant and its removal apply to the next request.
	garden := map[string]any{"space": "work", "path": "plan.md"}
	m.ctl(ctl.ExitRefused, "grant", "--credential", "reader-one", "--set", "write:nowhere")
	m.ctl(ctl.ExitOK, "grant", "--credential", "reader-one", "--set", "none:home")
	_, body = m.call(other.Token, "read", map[string]any{"space": "home", "path": "plan.md"})
	contains(t, body, "not found")
	m.ctl(ctl.ExitOK, "grant", "--credential", "reader-one", "--remove", "home")
	_, body = m.call(other.Token, "read", garden)
	contains(t, body, "not found")

	// Revoking one credential leaves the other alone.
	contains(t, m.ctl(ctl.ExitOK, "connections"), "writer-one", "127.0.0.1", "example-client/1.0")
	m.ctl(ctl.ExitOK, "revoke", "--credential", "writer-one")
	if got := m.status(agent.Token); got != http.StatusUnauthorized {
		t.Errorf("a revoked token got %d, want 401", got)
	}
	if got := m.status(other.Token); got == http.StatusUnauthorized {
		t.Error("revoking one credential broke another")
	}
	stop()
	stop = m.start()
	if got := m.status(agent.Token); got != http.StatusUnauthorized {
		t.Errorf("after a restart a revoked token got %d, want 401", got)
	}
	contains(t, m.ctl(ctl.ExitOK, "connections"), "reader-one")
	stop()

	contains(t, m.ctl(ctl.ExitOK, "verify-log"), "instance: ", "home: ", "unbroken")
	m.cloud.Overwrite("context-hub-demo-space-home", "audit/0000000000000002.json", []byte(`{"seq":2}`))
	contains(t, m.ctl(ctl.ExitGap, "verify-log"), "home: BROKEN after 1 good records")
}

// Every command's dry run prints a plan and changes nothing, on disk or in
// the cloud.
func TestEveryDryRunPrintsAPlanAndChangesNothing(t *testing.T) {
	m := newMachine(t)
	m.buildHub()
	contains(t, m.ctl(ctl.ExitOK, append(m.init(), "--dry-run")...), "write the config")
	if _, err := os.Stat(m.dir); !os.IsNotExist(err) {
		t.Fatalf("init --dry-run made the config directory: %v", err)
	}
	m.ctl(ctl.ExitOK, append(m.init(), "--public-url", "https://hub.example.com")...)
	contains(t, m.ctl(ctl.ExitOK, "provision", "--dry-run"), "create the R2 bucket")
	contains(t, m.ctl(ctl.ExitOK, "provision", "--terraform"), `resource "cloudflare_r2_bucket_lock" "space_home"`)
	if calls := m.cloud.Changes(); len(calls) != 0 {
		t.Fatalf("a dry run called %v", calls)
	}
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	m.ctl(ctl.ExitOK, "provision")

	m.start()
	agent := m.enrol("--alias", "writer-one", "--grant", "write:home")
	in, _ := m.call(agent.Token, "check_in", map[string]any{"space": "home", "intent": "set the scene"})
	first, _ := m.call(agent.Token, "edit_page", map[string]any{"session": in["session"], "write_id": "write-0001", "path": "plan.md", "text": "one"})
	fp := first["fingerprint"].(string)
	m.call(agent.Token, "edit_page", map[string]any{"session": in["session"], "write_id": "write-0002", "path": "old.md", "text": "two"})
	old, _ := m.call(agent.Token, "read", map[string]any{"space": "home", "path": "old.md"})
	m.call(agent.Token, "edit_page", map[string]any{"session": in["session"], "write_id": "write-0003", "path": "old.md", "delete": true, "base_fingerprint": old["fingerprint"]})

	root, units := filepath.Join(m.home, "root"), filepath.Join(m.home, "units")
	target := install.Target{Instance: "demo", ConfigDir: m.dir, Root: root, UnitDir: units, OS: "linux"}
	second := filepath.Join(m.home, "hub2")
	if err := os.WriteFile(second, []byte("another binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{m.hub, second} {
		sum, err := install.Sum(b)
		if err != nil {
			t.Fatal(err)
		}
		if err := target.Install(context.Background(), b, sum, false); err != nil {
			t.Fatal(err)
		}
	}

	dry := map[string][]string{
		"init":           nil, // checked above, before the instance existed
		"provision":      {},
		"storage-key":    {"--ref", "instance"},
		"sign-in":        {"--public-url", "https://hub.example.org", "--github-client-id", "gh-app", "--github-user-id", "4242"},
		"alerts":         {"--chat-id", "42"},
		"cloudflare":     {},
		"check-store":    {},
		"verify-log":     {},
		"install":        {"--binary", m.hub, "--root", root, "--unit-dir", units, "--start"},
		"rollback":       {"--root", root, "--unit-dir", units, "--start"},
		"status":         {},
		"enrol":          {"--alias", "writer-two", "--grant", "write:home:projects/garden"},
		"credentials":    {},
		"grant":          {"--credential", "writer-one", "--set", "read:work"},
		"revoke":         {"--credential", "writer-one"},
		"spaces":         {},
		"ui":             {},
		"call":           {"--command", "status", "--request", "e30"},
		"access":         {"--credential", "scribe", "--space", "home"},
		"space add":      {"--name", "garden"},
		"space spares":   {"--add", "2"},
		"space use":      nil, // checked in TestOwnerUsesASpare, where there is one
		"space close":    {"--name", "work"},
		"space reopen":   nil, // checked there too
		"space describe": {"--name", "work", "--text", "for work"},
		"rename":         {"--agent", "writer-one", "--to", "writer-two"},
		"device":         {"--credential", "writer-one", "--set", "laptop"},
		"apps":           {},
		"disconnect":     nil, // checked in TestOwnerChangesAnAgent, where an app is signed in
		"connections":    {},
		"logs":           {"--file", "hub.log"},
		"pause":          {},
		"resume":         {},
		"history":        {"--space", "home", "--path", "plan.md"},
		"restore":        {"--space", "home", "--path", "plan.md", "--fingerprint", fp},
		"purge":          {"--space", "home", "--path", "trash/old.md"},
		"alert-test":     {},
	}
	disk, cloud := m.files(), m.cloud.Snapshot()
	for _, name := range ctl.Commands() {
		args, ok := dry[name]
		if !ok {
			t.Errorf("%s has no dry-run case in this test", name)
			continue
		}
		if args == nil {
			continue
		}
		t.Run(name, func(t *testing.T) {
			m := *m
			m.t = t
			contains(t, m.ctl(ctl.ExitOK, append(append(strings.Fields(name), "--dry-run"), args...)...), "plan for "+name, "dry run: nothing was changed")
			var out struct {
				DryRun bool `json:"dry_run"`
				Plan   *struct{ Command string }
			}
			if err := json.Unmarshal([]byte(m.ctl(ctl.ExitOK, append(append(strings.Fields(name), "--dry-run", "--json"), args...)...)), &out); err != nil || !out.DryRun || out.Plan == nil || out.Plan.Command != name {
				t.Errorf("JSON plan = %+v, %v", out, err)
			}
			if got := m.files(); got != disk {
				t.Errorf("the dry run changed the disk:\n%s\nwas\n%s", got, disk)
			}
			if got := m.cloud.Snapshot(); got != cloud {
				t.Errorf("the dry run changed the store:\n%s\nwas\n%s", got, cloud)
			}
		})
	}
	contains(t, m.ctl(ctl.ExitOK, "enrol", "--dry-run", "--alias", "x-1", "--grant", "write:home:projects/garden"), "write on home:projects/garden/")
}

// files fingerprints every file under the machine's home.
func (m *machine) files() string {
	m.t.Helper()
	var b strings.Builder
	err := filepath.Walk(m.home, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		line := p + " " + info.Mode().String()
		switch {
		case info.Mode().IsRegular():
			sum, err := install.Sum(p)
			if err != nil {
				return err
			}
			line += " " + sum
		case info.Mode()&os.ModeSymlink != 0:
			to, _ := os.Readlink(p)
			line += " -> " + to
		}
		b.WriteString(line + "\n")
		return nil
	})
	if err != nil {
		m.t.Fatal(err)
	}
	return b.String()
}

func TestProvisionLeavesAStrangersBucketAlone(t *testing.T) {
	m := newMachine(t)
	m.cloud.AddBucket("context-hub-demo-space-work")
	m.ctl(ctl.ExitOK, m.init()...)
	m.stdin = fakecloud.AdminToken + "\n"
	contains(t, m.ctl(ctl.ExitFailed, "provision", "--admin-token-stdin"), "context-hub-demo-space-work exists already", "--adopt")
	if calls := m.cloud.Changes(); len(calls) != 0 {
		t.Fatalf("a refused run made changes: %v", calls)
	}
	m.ctl(ctl.ExitOK, "provision", "--admin-token-stdin", "--adopt")
}

func TestCheckStoreFindsAMissingLock(t *testing.T) {
	m := newMachine(t)
	m.ctl(ctl.ExitOK, m.init()...)
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	m.ctl(ctl.ExitOK, "provision")
	m.cloud.Unlock("context-hub-demo-space-home")
	m.cloud.Overwrite("context-hub-demo-space-home", "copies/x", []byte("x"))
	contains(t, m.ctl(ctl.ExitGap, "check-store"), "says copies/ is locked, and the store does not enforce it")
}

func TestStorageKeyTakesNoSecretOnTheCommandLine(t *testing.T) {
	m := newMachine(t)
	m.ctl(ctl.ExitOK, m.init()...)
	m.stdin = `{"access_key_id":"example-id","secret_access_key":"example-secret"}`
	out := m.ctl(ctl.ExitOK, "storage-key", "--ref", "space-home")
	if strings.Contains(out, "example-secret") {
		t.Error("the output repeats the secret")
	}
	m.ctl(ctl.ExitRefused, "storage-key", "--ref", "nobody")
	m.stdin = "not json example-secret"
	if out := m.ctl(ctl.ExitRefused, "storage-key", "--ref", "space-home"); strings.Contains(out, "example-secret") {
		t.Error("the error repeats the input")
	}
}

func TestSignInSettings(t *testing.T) {
	m := newMachine(t)
	m.ctl(ctl.ExitOK, m.init()...)
	const secret = "made-up-app-secret"
	m.stdin = secret + "\n"
	on := []string{"sign-in", "--public-url", "https://hub.example.org", "--github-client-id", "gh-app", "--github-user-id", "4242"}
	m.ctl(ctl.ExitRefused, "sign-in", "--github-client-id", "gh-app")
	m.ctl(ctl.ExitUsage, "sign-in")
	m.ctl(ctl.ExitRefused, append(on, "--client", "acme=http://app.example.com/")...)
	before := m.files()
	m.stdin = "\n"
	m.ctl(ctl.ExitRefused, on...)
	if m.files() != before {
		t.Error("a refused run changed the config")
	}
	m.stdin = secret
	out := m.ctl(ctl.ExitOK, append(on, "--client", "acme=https://app.example.com/callback", "--registration", "on")...)
	contains(t, out, "https://hub.example.org/oauth/callback")
	if strings.Contains(out, secret) {
		t.Error("the output repeats the secret")
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(m.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	contains(t, read("secrets.json"), secret)
	contains(t, read("hub.json"), `"gh-app"`, "4242", "https://app.example.com/callback", `"dcr_enabled": true`)
	if strings.Contains(read("hub.json"), secret) {
		t.Error("hub.json holds the secret")
	}
	// Turning registration off asks for no secret and keeps the one there is.
	m.stdin = ""
	m.ctl(ctl.ExitOK, "sign-in", "--registration", "off")
	contains(t, read("hub.json"), `"dcr_enabled": false`)
	contains(t, read("secrets.json"), secret)
	m.ctl(ctl.ExitOK, "sign-in", "--off")
	if strings.Contains(read("secrets.json"), secret) || strings.Contains(read("hub.json"), "gh-app") {
		t.Error("--off left the GitHub app behind")
	}
}

// The owner adds a space to an instance that has data. Only the new bucket
// is touched, and nobody can use the space until it is granted.
func TestOwnerAddsASpace(t *testing.T) {
	m := newMachine(t)
	m.buildHub()
	m.ctl(ctl.ExitOK, m.init()...)
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	m.ctl(ctl.ExitOK, "provision")
	m.ctl(ctl.ExitUsage, "space")
	m.ctl(ctl.ExitUsage, "space", "add")
	m.ctl(ctl.ExitRefused, "space", "add", "--name", "work")
	m.ctl(ctl.ExitRefused, "space", "add", "--name", "Not a slug")
	before := len(m.cloud.Changes())
	delete(m.env, "CLOUDFLARE_API_TOKEN")
	m.ctl(ctl.ExitUsage, "space", "add", "--name", "garden")
	m.env["CLOUDFLARE_API_TOKEN"] = "a-made-up-wrong-token"
	if out := m.ctl(ctl.ExitFailed, "space", "add", "--name", "garden"); strings.Contains(out, "half made") {
		t.Errorf("nothing was made: %s", out)
	}
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	contains(t, m.ctl(ctl.ExitOK, "space", "add", "--name", "garden"), "context-hub-demo-space-garden: created", "next: hubctl check-store --space garden")
	for _, c := range m.cloud.Changes()[before:] {
		if strings.Contains(c, "instance") || strings.Contains(c, "space-home") || strings.Contains(c, "space-work") {
			t.Errorf("adding a space made the change %q", c)
		}
	}
	m.ctl(ctl.ExitRefused, "space", "add", "--name", "garden")
	for _, name := range []string{"hub.json", "secrets.json"} {
		if data, err := os.ReadFile(filepath.Join(m.dir, name)); err != nil || bytes.Contains(data, []byte(fakecloud.AdminToken)) {
			t.Errorf("%s holds the admin token, or cannot be read: %v", name, err)
		}
	}

	// A run that stopped before the key was saved is picked up again.
	path := filepath.Join(m.dir, "secrets.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var secrets map[string]map[string]json.RawMessage
	if err := json.Unmarshal(data, &secrets); err != nil {
		t.Fatal(err)
	}
	delete(secrets["storage"], "space-garden")
	if data, err = json.Marshal(secrets); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	contains(t, m.ctl(ctl.ExitFailed, "space", "add", "--name", "garden"), "half made", "--adopt")
	m.ctl(ctl.ExitOK, "space", "add", "--name", "garden", "--adopt")
	contains(t, m.ctl(ctl.ExitOK, "check-store", "--space", "garden"), "a create-only write lands once")

	m.start()
	agent := m.enrol("--alias", "scribe", "--grant", "write:home")
	if _, body := m.call(agent.Token, "spaces", map[string]any{}); strings.Contains(body, "garden") {
		t.Errorf("an agent without access hears of the new space: %s", body)
	}
	m.ctl(ctl.ExitUsage, "space", "describe", "--name", "garden")
	m.ctl(ctl.ExitRefused, "space", "describe", "--name", "nowhere", "--text", "x")
	m.ctl(ctl.ExitOK, "space", "describe", "--name", "garden", "--text", "Beds and seeds")
	contains(t, m.ctl(ctl.ExitOK, "spaces"), "garden", "Beds and seeds", "home", "work")
	m.ctl(ctl.ExitOK, "grant", "--credential", "scribe", "--set", "read:garden")
	_, body := m.call(agent.Token, "spaces", map[string]any{})
	contains(t, body, `"name":"garden"`, "Beds and seeds", `"access":"read"`)
}

// The owner makes spares once. The running hub turns one into a space, and
// closes and reopens it, with no admin token.
func TestOwnerUsesASpare(t *testing.T) {
	m := newMachine(t)
	m.buildHub()
	m.ctl(ctl.ExitOK, m.init()...)
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	m.ctl(ctl.ExitOK, "provision")
	m.ctl(ctl.ExitUsage, "space", "spares")
	m.ctl(ctl.ExitUsage, "space", "spares", "--add", "11")
	before := len(m.cloud.Changes())
	contains(t, m.ctl(ctl.ExitOK, "space", "spares", "--add", "1"), "context-hub-demo-spare-1: created")
	contains(t, m.ctl(ctl.ExitOK, "space", "spares", "--add", "1"), "context-hub-demo-spare-2: created")
	for _, c := range m.cloud.Changes()[before:] {
		if strings.Contains(c, "instance") || strings.Contains(c, "space-") {
			t.Errorf("making spares made the change %q", c)
		}
	}

	// A spare without its key does not stop the hub, and is finished later.
	path := filepath.Join(m.dir, "secrets.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var secrets map[string]map[string]json.RawMessage
	if err := json.Unmarshal(data, &secrets); err != nil {
		t.Fatal(err)
	}
	delete(secrets["storage"], "spare-2")
	if data, err = json.Marshal(secrets); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	contains(t, m.ctl(ctl.ExitFailed, "space", "spares", "--add", "1"), "--adopt")
	delete(m.env, "CLOUDFLARE_API_TOKEN")
	stop := m.start()
	b := m.openPage(nil)
	contains(t, b.api(200, "overview", "", nil), `"spares":1`)
	stop()
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	contains(t, m.ctl(ctl.ExitOK, "space", "spares", "--add", "1", "--adopt"), "spare-2")
	delete(m.env, "CLOUDFLARE_API_TOKEN")
	contains(t, m.ctl(ctl.ExitOK, "check-store", "--space", "spare-1"), "a create-only write lands once")
	stop = m.start()
	defer func() { stop() }()

	garden := map[string]any{"space": "garden", "description": "Beds and seeds"}
	cloud := m.cloud.Snapshot()
	contains(t, m.ctl(ctl.ExitOK, "space", "use", "--dry-run", "--name", "garden"), "plan for space use", "with 1 left", "dry run: nothing was changed")
	contains(t, b.api(200, "plan", "space-use", garden), "add the space")
	if m.cloud.Snapshot() != cloud {
		t.Error("the plan changed the store")
	}
	b.api(200, "do", "space-use", garden)
	b.api(422, "do", "space-use", garden)
	b.api(422, "do", "space-use", map[string]any{"space": "../home"})
	contains(t, b.api(200, "overview", "", nil), `"spares":1`, "Beds and seeds")

	agent := m.enrol("--alias", "scribe", "--grant", "write:garden", "--grant", "none:garden:projects/tax/", "--grant", "read:home")
	in, _ := m.call(agent.Token, "check_in", map[string]any{"space": "garden", "intent": "try the new space"})
	_, body := m.call(agent.Token, "edit_page", map[string]any{"session": in["session"], "write_id": "write-0001", "path": "plan.md", "text": "sow in March"})
	contains(t, body, "plan.md")
	read := map[string]any{"space": "garden", "path": "plan.md"}

	contains(t, b.api(200, "plan", "space-close", map[string]any{"space": "garden"}), "close the space", "1 credential")
	b.api(200, "do", "space-close", map[string]any{"space": "garden"})
	_, body = m.call(agent.Token, "read", read)
	contains(t, body, "not found")
	if out := m.ctl(ctl.ExitOK, "credentials"); strings.Contains(out, "garden") || !strings.Contains(out, "read:home") {
		t.Errorf("the close took the wrong access away: %s", out)
	}
	contains(t, m.ctl(ctl.ExitOK, "spaces"), "garden  closed")
	contains(t, b.api(200, "overview", "", nil), `"container":"context-hub-demo-spare-1","spare":true`)
	contains(t, b.api(200, "do", "space-close", map[string]any{"space": "garden"}), `"steps":[]`)
	m.ctl(ctl.ExitRefused, "grant", "--credential", "scribe", "--set", "read:garden")
	m.ctl(ctl.ExitRefused, "space", "use", "--name", "garden")

	stop()
	stop = m.start()
	contains(t, m.ctl(ctl.ExitOK, "space", "reopen", "--dry-run", "--name", "garden"), "plan for space reopen", "dry run: nothing was changed")
	m.ctl(ctl.ExitOK, "space", "reopen", "--name", "garden")
	_, body = m.call(agent.Token, "read", read)
	contains(t, body, "not found") // reopened, and nobody is let back in
	m.ctl(ctl.ExitOK, "grant", "--credential", "scribe", "--set", "read:garden")
	_, body = m.call(agent.Token, "read", read)
	contains(t, body, "sow in March")

	m.ctl(ctl.ExitOK, "space", "close", "--name", "garden")
	m.ctl(ctl.ExitOK, "space", "close", "--name", "work")
	m.ctl(ctl.ExitRefused, "space", "close", "--name", "home")
	contains(t, b.api(200, "overview", "", nil), `"container":"context-hub-demo-space-work"`)
	contains(t, m.ctl(ctl.ExitOK, "verify-log"), "instance: ", "spare-1: ", "unbroken")
}

// The owner renames agents, moves them, changes their access and disconnects
// an app. Each change applies to the next request and is on record.
func TestOwnerChangesAnAgent(t *testing.T) {
	m := newMachine(t)
	m.buildHub()
	m.ctl(ctl.ExitOK, m.init()...)
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	m.ctl(ctl.ExitOK, "provision")
	m.stdin = "made-up-app-secret"
	m.ctl(ctl.ExitOK, "sign-in", "--public-url", "https://hub.example.org", "--github-client-id", "gh-app", "--github-user-id", "4242")
	stop := m.start()
	agent := m.enrol("--alias", "scribe", "--grant", "read:home", "--device", "test-laptop")
	var chat enrolled
	if err := json.Unmarshal([]byte(m.ctl(ctl.ExitOK, "enrol", "--json", "--alias", "chat", "--grant", "write:home", "--sign-in")), &chat); err != nil {
		t.Fatal(err)
	}
	stop()
	const appID = "0123456789abcdef"
	m.cloud.Overwrite("context-hub-demo-instance", "oauth/bindings/"+appID+".json", fmt.Appendf(nil,
		`{"id":%q,"credential":%q,"client_id":"acme-app","client_name":"Acme app","endpoint":"/mcp","issued":%q,"expires":%q,"access":[]}`,
		appID, chat.Credential.ID, time.Now().UTC().Format(time.RFC3339), time.Now().Add(time.Hour).UTC().Format(time.RFC3339)))
	stop = m.start()
	defer func() { stop() }()

	in, _ := m.call(agent.Token, "check_in", map[string]any{"space": "home", "intent": "try the hub"})
	page := map[string]any{"session": in["session"], "write_id": "write-0001", "path": "plan.md", "text": "first text"}
	_, body := m.call(agent.Token, "edit_page", page)
	contains(t, body, "not found")
	contains(t, m.ctl(ctl.ExitOK, "grant", "--dry-run", "--credential", "scribe", "--set", "write:home"), "write on the whole space home", "it has read there now")
	m.ctl(ctl.ExitOK, "grant", "--credential", "scribe", "--set", "write:home")
	first, body := m.call(agent.Token, "edit_page", page)
	contains(t, body, "plan.md")

	// The two join under one name, because their devices differ.
	contains(t, m.ctl(ctl.ExitOK, "rename", "--dry-run", "--agent", "scribe", "--to", "chat"), "this joins it")
	m.ctl(ctl.ExitRefused, "device", "--credential", "scribe", "--set", " laptop")
	m.ctl(ctl.ExitUsage, "device", "--credential", "scribe")
	m.ctl(ctl.ExitOK, "rename", "--agent", "scribe", "--to", "chat")
	m.ctl(ctl.ExitRefused, "device", "--credential", agent.Credential.ID, "--remove")
	m.ctl(ctl.ExitOK, "device", "--credential", agent.Credential.ID, "--set", "test-tower")
	m.ctl(ctl.ExitOK, "rename", "--agent", "chat", "--to", "helper")
	m.ctl(ctl.ExitRefused, "rename", "--agent", "chat", "--to", "other")
	contains(t, m.ctl(ctl.ExitOK, "credentials"), "helper", "test-tower", "scribe chat", "write:home")

	page["write_id"], page["base_fingerprint"], page["text"] = "write-0002", first["fingerprint"], "second text"
	_, body = m.call(agent.Token, "edit_page", page)
	if strings.Contains(body, "isError") {
		t.Fatalf("a write after the rename: %s", body)
	}
	_, body = m.call(agent.Token, "read", map[string]any{"space": "home", "path": "plan.md"})
	contains(t, body, `"created_by":"scribe"`, `"edited_by":"helper"`)
	for _, hidden := range []string{"test-laptop", "test-tower", "example-client"} {
		if strings.Contains(body, hidden) {
			t.Errorf("an agent sees %q", hidden)
		}
	}

	contains(t, m.ctl(ctl.ExitOK, "apps"), appID, "Acme app", "helper")
	m.ctl(ctl.ExitRefused, "disconnect", "--dry-run", "--app", "fedcba9876543210")
	cloud := m.cloud.Snapshot()
	contains(t, m.ctl(ctl.ExitOK, "disconnect", "--dry-run", "--app", appID), "plan for disconnect", "Acme app, which acts as helper", "dry run: nothing was changed")
	if m.cloud.Snapshot() != cloud {
		t.Error("the dry run changed the store")
	}
	m.ctl(ctl.ExitOK, "disconnect", "--app", appID)
	if out := m.ctl(ctl.ExitOK, "apps"); strings.Contains(out, appID) {
		t.Errorf("a disconnected app is still listed: %s", out)
	}
	contains(t, m.ctl(ctl.ExitOK, "verify-log"), "instance: ", "home: ", "unbroken")
}

// The real hub starts with sign-in on and offers what hubctl enrols.
func TestHubStartsWithSignIn(t *testing.T) {
	m := newMachine(t)
	m.buildHub()
	m.ctl(ctl.ExitOK, m.init()...)
	m.env["CLOUDFLARE_API_TOKEN"] = fakecloud.AdminToken
	m.ctl(ctl.ExitOK, "provision")
	m.stdin = "made-up-app-secret"
	m.ctl(ctl.ExitOK, "sign-in", "--public-url", "https://hub.example.org", "--github-client-id", "gh-app", "--github-user-id", "4242")
	m.start()
	out := m.ctl(ctl.ExitOK, "enrol", "--alias", "scribe", "--grant", "write:home", "--sign-in")
	contains(t, out, "no bearer token")
	contains(t, m.ctl(ctl.ExitOK, "credentials"), "sign-in")
	// A tunnel delivers a public request on loopback with the public host.
	send := func(method, path, host, token, body string) *http.Response {
		req, err := http.NewRequest(method, "http://"+m.addr+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
	agent := m.enrol("--alias", "headless", "--grant", "write:home")
	const hello = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}`
	for host, want := range map[string]int{"hub.example.org": http.StatusOK, "evil.example.com": http.StatusForbidden} {
		if resp := send("POST", "/mcp", host, agent.Token, hello); resp.StatusCode != want {
			t.Errorf("host %s: %d, want %d", host, resp.StatusCode, want)
		}
	}
	resp := send("GET", "/.well-known/oauth-authorization-server", "hub.example.org", "", "")
	var doc struct{ Issuer string }
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil || doc.Issuer != "https://hub.example.org" {
		t.Errorf("metadata = %+v, %v", doc, err)
	}
}

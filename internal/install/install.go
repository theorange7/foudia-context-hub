// Package install puts a hub binary in place, writes the unit that keeps it
// running, and can go back to the binary before it.
package install

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/plan"
)

// Target is where one instance's hub lives on this host.
type Target struct {
	Instance  string
	ConfigDir string
	// Root holds versions/, and the links current and previous.
	Root string
	// UnitDir holds the launchd or systemd unit.
	UnitDir string
	// OS is darwin or linux.
	OS string
}

// Default returns the usual target for an instance under a home directory.
func Default(home, instance, configDir string) Target {
	t := Target{
		Instance: instance, ConfigDir: configDir, OS: runtime.GOOS,
		Root: filepath.Join(home, ".local", "share", "context-hub", instance),
	}
	t.UnitDir = filepath.Join(home, ".config", "systemd", "user")
	if t.OS == "darwin" {
		t.UnitDir = filepath.Join(home, "Library", "LaunchAgents")
	}
	return t
}

func (t Target) label() string { return "context-hub." + t.Instance }

// UnitPath is the unit file's path.
func (t Target) UnitPath() string {
	if t.OS == "darwin" {
		return filepath.Join(t.UnitDir, t.label()+".plist")
	}
	return filepath.Join(t.UnitDir, "context-hub-"+t.Instance+".service")
}

func (t Target) link(name string) string { return filepath.Join(t.Root, name) }

func (t Target) versionDir(sum string) string { return filepath.Join(t.Root, "versions", sum[:16]) }

// Sum returns a file's SHA-256 in hex.
func Sum(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// Unit returns the unit file's text.
func (t Target) Unit() string {
	bin, log := filepath.Join(t.link("current"), "hub"), filepath.Join(t.Root, "hub.log")
	if t.OS == "darwin" {
		return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>%s</string>
  <key>ProgramArguments</key>
  <array><string>%s</string><string>-config</string><string>%s</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>Umask</key><integer>63</integer>
  <key>StandardOutPath</key><string>%s</string>
  <key>StandardErrorPath</key><string>%s</string>
</dict>
</plist>
`, xmlText(t.label()), xmlText(bin), xmlText(t.ConfigDir), xmlText(log), xmlText(log))
	}
	quote := func(s string) string {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(s) + `"`
	}
	return fmt.Sprintf(`[Unit]
Description=Context hub, instance %s
After=network-online.target

[Service]
ExecStart=%s -config %s
Restart=always
RestartSec=30
UMask=0077
NoNewPrivileges=true

[Install]
WantedBy=default.target
`, t.Instance, quote(bin), quote(t.ConfigDir))
}

// startCommands are what loads the unit and restarts the hub.
func (t Target) startCommands() [][]string {
	if t.OS == "darwin" {
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		return [][]string{
			{"-", "launchctl", "bootout", domain + "/" + t.label()},
			{"launchctl", "bootstrap", domain, t.UnitPath()},
		}
	}
	unit := filepath.Base(t.UnitPath())
	return [][]string{
		{"systemctl", "--user", "daemon-reload"},
		{"systemctl", "--user", "enable", unit},
		{"systemctl", "--user", "restart", unit},
		// Without this, systemd stops the hub when its user logs out and
		// does not start it at boot.
		{"loginctl", "enable-linger"},
	}
}

func shellQuote(s string) string {
	if strings.ContainsAny(s, " '\"$&()") {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	return s
}

// StartText is the start commands as a person would type them.
func (t Target) StartText() []string {
	var out []string
	for _, c := range t.startCommands() {
		if c[0] == "-" {
			continue
		}
		var words []string
		for _, w := range c {
			words = append(words, shellQuote(w))
		}
		out = append(out, strings.Join(words, " "))
	}
	return out
}

func (t Target) planStart(p *plan.Plan, start bool) {
	if start {
		p.Add("start or restart the hub", filepath.Base(t.UnitPath()), strings.Join(t.StartText(), " && "))
	}
}

// PlanInstall says what Install will do with the binary whose checksum is
// sum.
func (t Target) PlanInstall(binary, sum string, start bool) *plan.Plan {
	p := plan.New("install")
	p.Add("copy the binary", filepath.Join(t.versionDir(sum), "hub"), "from "+binary+", SHA-256 "+sum)
	p.Add("point current at it", t.link("current"), "the binary in use now becomes previous")
	p.Add("write the unit", t.UnitPath(), "")
	t.planStart(p, start)
	return p
}

// Install carries out PlanInstall. It copies the binary and checks the copy
// against sum before anything points at it.
func (t Target) Install(ctx context.Context, binary, sum string, start bool) error {
	dir := t.versionDir(sum)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := copyChecked(binary, filepath.Join(dir, "hub"), sum); err != nil {
		return err
	}
	if cur, err := os.Readlink(t.link("current")); err == nil && cur != dir {
		if err := relink(cur, t.link("previous")); err != nil {
			return err
		}
	}
	if err := relink(dir, t.link("current")); err != nil {
		return err
	}
	if err := os.MkdirAll(t.UnitDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(t.UnitPath(), []byte(t.Unit()), 0o644); err != nil {
		return err
	}
	if start {
		return t.start(ctx)
	}
	return nil
}

func copyChecked(from, to, sum string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(to), ".hub.*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(tmp, h), in)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sum {
		return fmt.Errorf("install: the binary changed while it was being copied: SHA-256 is now %s", got)
	}
	if err := os.Chmod(tmp.Name(), 0o700); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), to)
}

// relink points a link at a target in one step.
func relink(target, link string) error {
	tmp := link + ".new"
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	return os.Rename(tmp, link)
}

// PlanRollback says what Rollback will do.
func (t Target) PlanRollback(start bool) (*plan.Plan, error) {
	prev, err := os.Readlink(t.link("previous"))
	if err != nil {
		return nil, errors.New("there is no previous binary to go back to")
	}
	if _, err := os.Stat(filepath.Join(prev, "hub")); err != nil {
		return nil, fmt.Errorf("the previous binary is gone: %w", err)
	}
	p := plan.New("rollback")
	p.Add("point current back at the previous binary", prev, "the binary in use now becomes previous, so a second rollback undoes this one")
	t.planStart(p, start)
	return p, nil
}

// Rollback swaps current and previous.
func (t Target) Rollback(ctx context.Context, start bool) error {
	prev, err := os.Readlink(t.link("previous"))
	if err != nil {
		return err
	}
	cur, err := os.Readlink(t.link("current"))
	if err != nil {
		return err
	}
	if err := relink(prev, t.link("current")); err != nil {
		return err
	}
	if err := relink(cur, t.link("previous")); err != nil {
		return err
	}
	if start {
		return t.start(ctx)
	}
	return nil
}

func (t Target) start(ctx context.Context) error {
	for _, c := range t.startCommands() {
		optional := c[0] == "-"
		if optional {
			c = c[1:]
		}
		var out []byte
		var err error
		// launchd needs a moment after bootout before it takes the unit
		// again.
		for attempt := 0; attempt < 5; attempt++ {
			if out, err = exec.CommandContext(ctx, c[0], c[1:]...).CombinedOutput(); err == nil || optional {
				break
			}
			time.Sleep(time.Second)
		}
		if err != nil && !optional {
			return fmt.Errorf("%s: %w: %s", strings.Join(c, " "), err, bytes.TrimSpace(out))
		}
	}
	return nil
}

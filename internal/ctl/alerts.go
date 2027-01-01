package ctl

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/theorange7/foudia-context-hub/internal/alert"
	"github.com/theorange7/foudia-context-hub/internal/config"
	"github.com/theorange7/foudia-context-hub/internal/plan"
)

// alerts sets the alert channel up. A webhook takes one step, and Telegram
// takes two. The first stores the bot's
// token and lists the chats that wrote to the bot. The second names a chat.
// Anyone can write to a bot, so the owner picks the chat, not hubctl.
func (r *run) alerts() func(context.Context) error {
	chat := r.fs.Int64("chat-id", 0, "the chat to send alerts to. Leave it out to list the chats that wrote to the bot")
	fresh := r.fs.Bool("new-token", false, "replace the stored bot token or webhook key with one from standard input")
	api := r.fs.String("api", "", "the address of your own Bot API server. Empty uses Telegram's")
	hook := r.fs.String("webhook-url", "", "post alerts to this address instead, with a key from standard input as the bearer token")
	onHost := r.fs.Bool("key-on-host", false, "with --webhook-url: you keep the webhook's key in the host's secret store as "+config.WebhookKeyEnv+", so do not ask for it")
	off := r.fs.Bool("off", false, "stop sending alerts and forget the bot token or webhook key")
	return func(ctx context.Context) error {
		c, err := r.loadConfig()
		if err != nil {
			return err
		}
		if *off && (*chat != 0 || *fresh || *api != "" || *hook != "" || *onHost) {
			return usage("--off goes with no other setting")
		}
		if *hook != "" && (*chat != 0 || *api != "") {
			return usage("--webhook-url goes with no Telegram setting")
		}
		if *onHost && (*hook == "" || *fresh) {
			return usage("--key-on-host goes with --webhook-url, and not with --new-token")
		}
		s, err := config.LoadSecrets(r.dir)
		if err != nil {
			return err
		}
		if *onHost {
			return r.webhookOnHost(c, s, *hook)
		}
		if *hook != "" {
			return r.webhook(ctx, c, s, *hook, *fresh)
		}
		if *api != "" {
			c.Alerts.TelegramAPI = *api
		}
		if *chat != 0 {
			c.Alerts.TelegramChatID = *chat
			c.Alerts.WebhookURL, c.Alerts.WebhookKeyOnHost, s.WebhookKey = "", false, ""
		}
		if *off {
			c.Alerts, s.TelegramToken, s.WebhookKey = config.Alerts{InfoAfter: c.Alerts.InfoAfter}, "", ""
		}
		if err := c.Validate(); err != nil {
			return coded{ExitRefused, err}
		}
		ask := !*off && (*fresh || s.TelegramToken == "")
		hub, secrets := filepath.Join(r.dir, config.HubFile), filepath.Join(r.dir, config.SecretsFile)
		p := plan.New("alerts")
		if ask {
			p.Add("read the bot's token from standard input and store it", secrets, "")
		}
		switch {
		case *off:
			p.Add("stop sending alerts", hub, "they still go to the log")
			p.Add("forget the bot's token or the webhook's key", secrets, "")
		case *chat != 0:
			p.Add("send alerts to the chat", strconv.FormatInt(*chat, 10), "the hub reads this when it next starts")
		default:
			p.Add("list the chats that wrote to the bot", "Telegram", "changes nothing there")
		}
		if r.dryRun {
			return r.showPlan(p)
		}
		if ask {
			var line string
			err := r.readSecret(ctx, "Telegram bot token (hidden): ", func() (err error) {
				line, err = bufio.NewReader(io.LimitReader(r.Stdin, 4096)).ReadString('\n')
				return err
			})
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			s.TelegramToken = strings.TrimSpace(line)
			if err := alert.CheckTelegramToken(s.TelegramToken); err != nil {
				return coded{ExitRefused, fmt.Errorf("%w. Nothing was changed", err)}
			}
		}
		bot := &alert.Telegram{Token: s.TelegramToken, API: c.Alerts.TelegramAPI, ChatID: *chat}
		chats := []alert.Chat{}
		switch {
		case *off:
		case *chat != 0:
			if err := bot.Send(ctx, alert.Message{Text: "This chat now gets alerts from the context hub " + c.Instance + "."}); err != nil {
				return fmt.Errorf("the chat cannot be reached, and nothing was changed: %w", err)
			}
		default:
			if chats, err = bot.Chats(ctx); err != nil {
				return fmt.Errorf("nothing was changed: %w", err)
			}
		}
		if err := config.SaveSecrets(r.dir, s); err != nil {
			return err
		}
		if err := config.SaveConfig(r.dir, c); err != nil {
			return err
		}
		return r.out(map[string]any{"on": c.Alerts.TelegramChatID != 0 || c.Alerts.WebhookURL != "", "chats": chats}, func(w io.Writer) {
			switch {
			case *off:
				fmt.Fprintln(w, "alerts go to the log only from the hub's next start")
			case *chat != 0:
				fmt.Fprintln(w, "a first message is in the chat, and alerts follow from the hub's next start\nnext: restart the hub, then hubctl alert-test")
			case len(chats) == 0:
				fmt.Fprintln(w, "no chat has written to the bot lately. Open the bot in Telegram, send it any message, and run hubctl alerts again")
			default:
				rows := [][]string{{"CHAT ID", "TYPE", "NAME"}}
				for _, c := range chats {
					rows = append(rows, []string{strconv.FormatInt(c.ID, 10), c.Type, dash(c.Name)})
				}
				table(w, rows...)
				fmt.Fprintln(w, "anyone can write to a bot, so check that the chat is yours\nnext: hubctl alerts --chat-id <chat ID>")
			}
		})
	}
}

// webhook sends alerts to an address from now on, once a first message has
// arrived there.
func (r *run) webhook(ctx context.Context, c *config.Config, s *config.Secrets, address string, fresh bool) error {
	// A stored key belongs to the address it was given for.
	ask := fresh || s.WebhookKey == "" || address != c.Alerts.WebhookURL
	c.Alerts, s.TelegramToken = config.Alerts{WebhookURL: address, InfoAfter: c.Alerts.InfoAfter}, ""
	if err := c.Validate(); err != nil {
		return coded{ExitRefused, err}
	}
	p := plan.New("alerts")
	if ask {
		p.Add("read the webhook's key from standard input and store it", filepath.Join(r.dir, config.SecretsFile), "")
	}
	p.Add("post a first message", address, "nothing is saved unless it arrives")
	p.Add("send alerts to the webhook", filepath.Join(r.dir, config.HubFile), "in place of Telegram, if that was on. The hub reads this when it next starts")
	if r.dryRun {
		return r.showPlan(p)
	}
	if ask {
		var line string
		err := r.readSecret(ctx, "webhook key (hidden): ", func() (err error) {
			line, err = bufio.NewReader(io.LimitReader(r.Stdin, 4096)).ReadString('\n')
			return err
		})
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		s.WebhookKey = strings.TrimSpace(line)
		if err := alert.CheckWebhookKey(s.WebhookKey); err != nil {
			return coded{ExitRefused, fmt.Errorf("%w. Nothing was changed", err)}
		}
	}
	first := alert.Message{Severity: alert.Info, Test: true, Text: "TEST, nothing is wrong\nThis webhook now gets alerts from the context hub " + c.Instance + "."}
	if err := (&alert.Webhook{URL: address, Key: s.WebhookKey}).Send(ctx, first); err != nil {
		return fmt.Errorf("the first message did not arrive, and nothing was changed: %w", err)
	}
	if err := config.SaveSecrets(r.dir, s); err != nil {
		return err
	}
	if err := config.SaveConfig(r.dir, c); err != nil {
		return err
	}
	return r.out(map[string]any{"on": true}, func(w io.Writer) {
		fmt.Fprintln(w, "the webhook took a first message, and alerts follow from the hub's next start\nnext: restart the hub, or run hubctl cloudflare and deploy, then hubctl alert-test")
	})
}

// webhookOnHost sends alerts to an address whose key hubctl never sees. So it
// cannot post a first message, and alert-test is the check.
func (r *run) webhookOnHost(c *config.Config, s *config.Secrets, address string) error {
	c.Alerts, s.TelegramToken, s.WebhookKey = config.Alerts{WebhookURL: address, WebhookKeyOnHost: true, InfoAfter: c.Alerts.InfoAfter}, "", ""
	if err := c.Validate(); err != nil {
		return coded{ExitRefused, err}
	}
	if r.dryRun {
		p := plan.New("alerts")
		p.Add("send alerts to the webhook", filepath.Join(r.dir, config.HubFile), "with the key in the host's "+config.WebhookKeyEnv)
		p.Add("forget any stored bot token or webhook key", filepath.Join(r.dir, config.SecretsFile), "")
		return r.showPlan(p)
	}
	if err := config.SaveSecrets(r.dir, s); err != nil {
		return err
	}
	if err := config.SaveConfig(r.dir, c); err != nil {
		return err
	}
	return r.out(map[string]any{"on": true}, func(w io.Writer) {
		fmt.Fprintf(w, "saved, and no message was sent, because the key is not here\nnext: set %s at the host, run hubctl cloudflare and deploy, then hubctl alert-test\n", config.WebhookKeyEnv)
	})
}

// reportBreak sends an alert for a broken chain. The hub may be down, so
// hubctl sends it itself.
func (r *run) reportBreak(ctx context.Context, all []verified) {
	c, err := r.loadConfig()
	if err != nil {
		return
	}
	s, err := config.LoadSecrets(r.dir)
	if err != nil {
		return
	}
	sender, err := c.AlertSender(s)
	if err != nil || sender == nil {
		return
	}
	for _, v := range all {
		if v.Break == "" {
			continue
		}
		a := alert.Alert{Kind: alert.ChainBreak, Time: time.Now(), Detail: map[string]string{
			"container": v.Chain, "detail": fmt.Sprintf("hubctl verify-log found a break after %d good records", v.Records)}}
		if err := sender.Send(ctx, alert.NewMessage(c.Instance, a)); err != nil {
			fmt.Fprintf(r.Stderr, "the alert about %s was not delivered: %v\n", v.Chain, err)
		}
	}
}

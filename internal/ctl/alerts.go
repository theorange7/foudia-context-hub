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

// alerts sets the alert channel up in two steps. The first stores the bot's
// token and lists the chats that wrote to the bot. The second names a chat.
// Anyone can write to a bot, so the owner picks the chat, not hubctl.
func (r *run) alerts() func(context.Context) error {
	chat := r.fs.Int64("chat-id", 0, "the chat to send alerts to. Leave it out to list the chats that wrote to the bot")
	fresh := r.fs.Bool("new-token", false, "replace the stored bot token with one from standard input")
	api := r.fs.String("api", "", "the address of your own Bot API server. Empty uses Telegram's")
	off := r.fs.Bool("off", false, "stop sending alerts and forget the bot token")
	return func(ctx context.Context) error {
		c, err := r.loadConfig()
		if err != nil {
			return err
		}
		if *off && (*chat != 0 || *fresh || *api != "") {
			return usage("--off goes with no other setting")
		}
		s, err := config.LoadSecrets(r.dir)
		if err != nil {
			return err
		}
		if *api != "" {
			c.Alerts.TelegramAPI = *api
		}
		if *chat != 0 {
			c.Alerts.TelegramChatID = *chat
		}
		if *off {
			c.Alerts, s.TelegramToken = config.Alerts{}, ""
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
			p.Add("forget the bot's token", secrets, "")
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
			if err := bot.Send(ctx, "This chat now gets alerts from the context hub "+c.Instance+"."); err != nil {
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
		return r.out(map[string]any{"on": c.Alerts.TelegramChatID != 0, "chats": chats}, func(w io.Writer) {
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
		if err := sender.Send(ctx, alert.Text(c.Instance, a)); err != nil {
			fmt.Fprintf(r.Stderr, "the alert about %s was not delivered: %v\n", v.Chain, err)
		}
	}
}

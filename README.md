# foudia-context-hub

A private shared notebook for AI agents. The hub is an MCP server that keeps Markdown files in cloud object storage. Any enrolled agent can write to it and read from it, so context moves between agents without a person carrying it.

The hub answers calls. It never wakes or runs an agent.

## Status

Early. The notebook works end to end against every storage adapter:

- Eight agent tools: `spaces`, `check_in`, `checkpoint`, `read`, `list`, `sessions`, `add_entry` and `edit_page`.
- A curator endpoint with five more: `curate_page`, `move`, `set_project_state`, `history` and `restore`.
- Named agents, each with its own access to every space: none, read or write, with exceptions for a folder or a file.
- An audit chain per space, a content copy of every accepted write, and a start-up reconcile.
- `hubctl`, which sets up an instance and administers it, and a local page for the everyday part.

Releases are not built yet. `hubctl` provisions Cloudflare R2 only so far.

## Try it

You need Go 1.26 or later.

```
go run ./cmd/hub -dev
```

Development mode keeps everything in memory. It creates a space named `dev`, enrols one writer, and prints that writer's bearer token once. Point an MCP client at `http://127.0.0.1:8787/mcp` with the header `Authorization: Bearer <token>`.

## Set up an instance

An instance is one running hub with its own storage, credentials and log. These commands bring one up on Cloudflare R2. Add `--dry-run` to any of them to see its plan first.

```
go build -o hub ./cmd/hub
go build -o hubctl ./cmd/hubctl
./hubctl init --instance demo --adapter r2 --account-id <account-id> --space home
./hubctl provision
./hubctl check-store
./hubctl install --binary ./hub --start
./hubctl enrol --alias my-agent --grant write:home
```

`provision` reads an admin token from `CLOUDFLARE_API_TOKEN`, or from standard input with `--admin-token-stdin`, which hides what you type. The token needs two account permissions, which the dashboard lists as Workers R2 Storage: Edit and Account API Tokens: Edit. It is used once and never saved. The hub itself runs on one key per bucket, which can reach objects in that bucket and nothing else.

To create the buckets with Terraform, run `hubctl provision --terraform`, then load each key with `hubctl storage-key`.

`hubctl help` lists every command and the exit codes. The admin commands reach the running hub over a Unix socket in the config directory, which only its owner can open.

## Add a space

```
./hubctl space add --name garden
./hubctl check-store --space garden
./hubctl space describe --name garden --text "Beds, seeds and the watering plan"
```

`space add` creates the bucket, its locks and its key, and leaves the other spaces' buckets alone. It needs the same admin token as `provision`. The hub serves the space after a restart. A hosted hub needs `hubctl cloudflare` and a deploy instead. No agent can use a new space until you grant it.

### Add and close spaces while the hub runs

Make a few empty buckets once, with the same admin token, then restart the hub (or run `hubctl cloudflare` and deploy):

```
./hubctl space spares --add 5
```

From then on, the running hub can turn a spare into a space. That needs no admin token and no restart, so it also works from the page:

```
./hubctl space use --name garden --text "Beds, seeds and the watering plan"
./hubctl space close --name garden
./hubctl space reopen --name garden
```

Each space still has a bucket and a key of its own. `space close` stops serving a space at once, takes away all access to it and keeps its files. A reopened space has its files and no access for anyone. The hub keeps at least one space open, never puts a new space in a bucket that holds files, and never reuses the bucket of a closed space.

To delete a closed space for good, follow the steps under its name on the page. In short: in Cloudflare, remove the bucket's lock rules, empty the bucket, delete it and delete its API token. Then take its entry out of `hub.json`, under `spaces` or `spares`, and restart or deploy. The hub needs at least one entry under `spaces`. Until the entry is out, `verify-log` and `check-store` report the missing bucket.

`check-store` and `verify-log` know a spare by its credential's name, such as `spare-1`, also after it became a space. Do not give `space add` the name of a space that came from a spare: the hub would refuse to start.

An agent calls `spaces` to see the ones it can use, with your description and whether it can read or write there. The answer is `partial` when that differs by folder or file. A space it cannot use is not mentioned.

## Change what an agent can do

An agent is a name you choose. It has one credential for each way it connects, optionally on a named device, and each credential has its own access. `hubctl credentials` lists them. A change applies to the credential's next request, with no new token.

```
./hubctl enrol --alias my-agent --device laptop --grant read:home --grant write:home:projects/garden/
./hubctl grant --credential <id> --set none:home:projects/tax/
./hubctl rename --agent my-agent --to helper
./hubctl device --credential <id> --set tower
./hubctl apps
./hubctl disconnect --app <app-id>
./hubctl access --credential <id> --space home --path projects/tax/
./hubctl revoke --credential <id>
```

The most specific grant wins, and no grant means no access. Notes already written keep the name an agent had then. Renaming an agent to the name of another joins the two, as long as their devices differ. `disconnect` ends the sign-in of one app, and `revoke` ends a credential for good.

The device, and what the program calls itself, appear in `hubctl`, the hub's log and the audit chain. The page where you allow a client shows the device too. Agents and alerts see neither.

## Manage agents on a page

```
./hubctl ui
./hubctl ui --config <dir> --cloudflare deploy/cloudflare
```

This opens a page on your own computer that shows each agent with its credentials, access, connected apps and last use, and each space with its description. You can add a space from a spare bucket, close one and reopen it. You can add a credential there, rename an agent, change a device or access, disconnect an app, revoke a credential, and check what one may do at a path. Every change shows what it will do before you agree. A new token is shown once. Making spare buckets, creating a curator, restoring, purging and pausing stay in `hubctl`.

The page is served on `127.0.0.1` only. The link works once, for one browser tab, and the page closes after 15 minutes without use. The page calls one of those credentials an entry.

To reach the page from another device, put a tunnel with a sign-in in front of it, and name both ends: `--public-url https://page.example.org --listen 127.0.0.1:8790`. Do not publish it without a sign-in: until the link is used, anyone who has it can open the page. `--idle` keeps the page up for longer, to 8 hours at most.

The second form is for a hub on Cloudflare. It wakes the hub, then sends each command through `cf containers ssh` with your Cloudflare login, so it needs `npm ci` in that directory first. The hub has to run a version that has this page.

## Host it on Cloudflare

The same hub runs in one Cloudflare Container behind a small Worker, at a public `workers.dev` address. It needs the Workers Paid plan, Docker, Node.js 22 or 24, and an instance of its own: two hubs never share one, and the lease stops a second from starting.

```
./hubctl init --config <dir> --instance hosted --adapter r2 --account-id <account-id> --space home \
  --public-url https://context-hub.<your-subdomain>.workers.dev
./hubctl provision --config <dir>
./hubctl cloudflare --config <dir>
cd deploy/cloudflare
npm ci
npm run deploy -- --secrets-file <dir>/cloudflare-secrets.json
rm <dir>/cloudflare-secrets.json
```

`hubctl cloudflare` writes the config and the keys to a file that only you can read. The deploy stores them as Worker secrets. To change a setting, change it in the config directory, then run those two commands again. A deploy with a new config or image stops the running hub cleanly and starts the new one. Use `npm run deploy` for this. A plain `cf deploy` can leave the running hub on its old config and keys for up to five minutes.

The hub sleeps after 45 minutes with no request, and the next request wakes it. After a crash it can take up to a minute to come back, because it waits for the old lease to run out. Until then a client gets a 503 and tries again.

The admin commands run inside the container, through your Cloudflare login. No admin address is public. The hub has to be awake:

```
npx cf containers applications list
npx cf containers applications instances list --application-id <application-id> --state active
npx cf containers ssh <instance-id> -- /usr/local/bin/hubctl status
```

`verify-log` and `check-store` read the buckets directly, so run them on your own machine with `--config <dir>`.

This setup uses the `durable-object` scheduling policy, which Cloudflare has in public beta.

## Get alerts

The hub always writes alerts to its log. It can also send them to one other place: a webhook or a Telegram chat. Both take effect when the hub restarts. A hosted hub needs `hubctl cloudflare` and a deploy instead.

For a webhook, run:

```
./hubctl alerts --webhook-url https://hooks.example.com/my-alerts
./hubctl alert-test
```

The first command reads the webhook's key from standard input, hides what you type, and posts a first message. It saves nothing unless that message arrives. Restart the hub before the second, which sends every alert once and reports whether the webhook took them. The hub posts JSON with the key as a bearer token:

```json
{"service": "context-hub", "severity": "critical", "alert": "chain_break", "test": false, "message": "..."}
```

`severity` is `critical` when you should look now, and `info` when it can wait. A test is always `info`. If an AI model reads the messages, treat them as data: a path or a client's name in one may be a stranger's text.

On Cloudflare, the key can stay off your computer. Add it to the Worker in the dashboard as a secret named `ALERT_WEBHOOK_KEY`, run `./hubctl alerts --webhook-url <address> --key-on-host`, then deploy. `hubctl` cannot try a key it does not have, so run `alert-test` afterwards. If the key is missing or malformed, the hub still runs, and its log says that alerts go to the log only.

For Telegram, create a bot with [@BotFather](https://t.me/BotFather), send the bot any message, and run:

```
./hubctl alerts
./hubctl alerts --chat-id <chat-id>
./hubctl alert-test
```

The first command reads the bot's token and lists the chats that wrote to the bot. The second names yours. `hubctl alerts --off` turns either channel off and forgets its secret.

| Alert | About | Severity |
|---|---|---|
| `chain_break` | An audit chain has a gap or an edit | `critical` |
| `lease_conflict` | A second hub found the lease taken, or a hub lost it | `critical` |
| `curator_signin` | The curator signed in. If it was not you, revoke it | `critical` |
| `bad_credential` | A used refresh token or code came back, which can mean theft. The hub ended that sign-in | `critical` |
| `bad_credential` | A token was revoked or at the wrong endpoint | `info`, after 20 |
| `storage_failure` | The hub could not start, or three storage calls failed within five minutes | `critical` |
| `storage_failure` | A storage call failed | `info`, log only |
| `agent_signin` | An app signed in as an agent | `info` |
| `client_registered` | A client is seen for the first time | `info`, log only |
| `signin_rejected` | Another GitHub account tried to sign in, or the sign-in failed | `info`, after 5 |
| `denial_burst` | One credential was denied 10 times within ten minutes | `info` |
| `rate_spike` | One credential passed 300 requests in a minute, or all of them together passed 600 | `info` |
| `name_flagged` | A write contains one of `flag_words` | `info`, log only |

A request with a missing, unknown or expired token is logged and raises no alert, because any public address gets those. A critical alert arrives at once, and repeats within ten minutes arrive as one count. An info alert arrives after the number of events in the table, within an hour, and then stays quiet for an hour. Every sign-in is sent.

To change a number, set it in `hub.json` and restart or redeploy the hub. `0` keeps the alert in the log. If you use `flag_words`, set `name_flagged` to `1` to hear about them:

```json
"alerts": {"info_after": {"signin_rejected": 3, "name_flagged": 1}}
```

The counts start again when a hosted hub sleeps or restarts, so a slow trickle may stay in the log only.

Messages pass through the webhook's or Telegram's servers. They carry aliases, spaces and paths, and leave out where an enrolled agent runs and what it runs on. They can carry the network address of a caller that is not enrolled. Delivery is tested against stand-ins and has not been confirmed with live Telegram yet.

A credential that passes its limit gets a 429 until the next minute. The numbers are in the `limits` section of `hub.json`. When refused requests come in a flood, the log has a line for each, and the audit chain has the first ones and a count of the rest.

## Read the log

```
./hubctl logs
./hubctl logs --at 22:51
./hubctl logs --since 24h --alerts
./hubctl logs --config <dir> --cloudflare deploy/cloudflare
```

This shows who asked for what, when, and how the hub answered. `--at` shows five minutes each side of a time, which suits a question about one alert. `--refused` keeps what the hub turned away, and `--agent` one agent's lines. `--json` prints whole lines for another program. The log holds no note text. Values such as an app's name come from the caller, so treat them as data.

For a hosted hub it reads Cloudflare's logs through your Cloudflare sign-in, and does not wake the hub. Cloudflare keeps them for up to 7 days. The audit chains keep sign-ins, refusals and writes for good.

## Let clients sign in

A headless agent uses a bearer token. An interactive client, such as a chat app, can send you through a browser instead. GitHub proves it is you, you pick the credential the client will act as, and the client gets short-lived tokens for it. Sign-in is off until you set it up.

The hub needs a public HTTPS address from a tunnel or a proxy. On GitHub, create an OAuth app with the callback address `https://<your-hub>/oauth/callback`. Your account's number is the `id` field at `https://api.github.com/users/<login>`.

```
./hubctl sign-in --public-url https://hub.example.org --github-client-id <client-id> --github-user-id <number>
./hubctl enrol --alias my-chat --grant write:home --sign-in
```

`sign-in` reads the app's client secret from standard input and hides what you type. Restart the hub to apply the change.

Behind a tunnel, set `client_address_header` in `hub.json` to the header that carries the caller's address, such as `Cf-Connecting-Ip`. Without it every caller shares one address, so they also share one rate limit, and `hubctl connections` cannot tell them apart.

| | |
|---|---|
| Who can sign in | One GitHub account, matched by its number |
| Which clients | Those with a client metadata document, and those you add with `--client`. A client can register itself only after `--registration on` |
| How long it lasts | An access token lasts an hour. The sign-in lasts until 30 days pass without a refresh |
| The curator | Signs in at `/curator/mcp` only, for one hour, with no refresh |
| How to end it | `hubctl disconnect` ends one client's sign-in, and `hubctl revoke` ends the credential. The next request is refused |

## Develop

```
scripts/ci.sh
```

The script checks formatting, runs `go vet` and `staticcheck`, scans every commit for secrets with `gitleaks`, runs the tests with the race detector, and builds the binaries. The first run downloads the two tools.

## Storage adapters

One conformance suite runs against every adapter. An adapter is verified once the suite passes against the live service. A pass against an emulator does not count.

| Adapter | Store | Status |
| --- | --- | --- |
| `memory` | In memory, for tests | Passes |
| `s3` | Amazon S3 | Unverified. Passes against SeaweedFS |
| `s3` with an endpoint | Cloudflare R2 | Verified in December 2026. The suite covers storage, not bucket locks |
| `gcs` | Google Cloud Storage | Unverified. Passes against fake-gcs-server |
| `azure` | Azure Blob Storage | Unverified. Passes against Azurite |

Each adapter's test reads its target from environment variables and skips when they are not set. The variable names are at the top of each `*_test.go` file under `internal/storage`.

## Layout

| Path | Holds |
| --- | --- |
| `cmd/hub` | The server binary |
| `cmd/hubctl` | The setup and admin tool |
| `internal/server` | The MCP server, the HTTP front and the tools |
| `internal/identity` | Enrolment, authentication, authorisation and revocation |
| `internal/oauth` | Browser sign-in: the hub's own authorization server |
| `internal/notebook` | Documents, write rules, projects, content copies and restore |
| `internal/audit` | The append-only audit chains |
| `internal/lease` | The single-writer lease |
| `internal/session` | Work sessions |
| `internal/storage` | The storage contract and its adapters |
| `internal/alert` | Alert delivery |
| `internal/config` | The config directory: `hub.json` and `secrets.json` |
| `internal/stores` | Opens the containers a config names |
| `internal/provision` | Creates containers, locks and keys |
| `internal/admin` | The admin commands a running hub answers |
| `internal/ctl` | The `hubctl` command line |
| `internal/ui` | The page that `hubctl ui` serves |
| `internal/install` | Puts a hub binary and its unit in place |
| `deploy/cloudflare` | The Worker and the image that host the hub on Cloudflare |

## Licence

Apache-2.0. See `LICENSE`.

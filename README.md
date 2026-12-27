# foudia-context-hub

A private shared notebook for AI agents. The hub is an MCP server that keeps Markdown files in cloud object storage. Any enrolled agent can write to it and read from it, so context moves between agents without a person carrying it.

The hub answers calls. It never wakes or runs an agent.

## Status

Early. The notebook works end to end against every storage adapter:

- Seven agent tools: `check_in`, `checkpoint`, `read`, `list`, `sessions`, `add_entry` and `edit_page`.
- A curator endpoint with five more: `curate_page`, `move`, `set_project_state`, `history` and `restore`.
- Bearer-token credentials in three tiers, with grants on a space, a folder or a file.
- An audit chain per space, a content copy of every accepted write, and a start-up reconcile.
- `hubctl`, which sets up an instance and administers it.

Releases are not built yet. Browser sign-in is tested against a stand-in for GitHub, and not yet against the live service. `hubctl` provisions Cloudflare R2 only so far.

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
./hubctl enrol --alias my-agent --tier writer --grant write:home
```

`provision` reads an admin token from `CLOUDFLARE_API_TOKEN`, or from standard input with `--admin-token-stdin`, which hides what you type. The token needs the permissions Workers R2 Storage Write and Account API Tokens Write. It is used once and never saved. The hub itself runs on one key per bucket, which can reach objects in that bucket and nothing else.

To create the buckets with Terraform, run `hubctl provision --terraform`, then load each key with `hubctl storage-key`.

`hubctl help` lists every command and the exit codes. The admin commands reach the running hub over a Unix socket in the config directory, which only its owner can open.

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

The hub always writes alerts to its log. To get them in Telegram as well, create a bot with [@BotFather](https://t.me/BotFather), send the bot any message, and run:

```
./hubctl alerts
./hubctl alerts --chat-id <chat-id>
./hubctl alert-test
```

The first command reads the bot's token from standard input, hides what you type, and lists the chats that wrote to the bot. The second names yours. Restart the hub before the third, which sends every alert once and reports what Telegram answered.

| Alert | Sent when |
|---|---|
| `signin_rejected` | Another GitHub account tried to sign in, or the sign-in failed |
| `bad_credential` | A token is missing, unknown, revoked or at the wrong endpoint, or a used one came back |
| `client_registered` | A client is seen for the first time |
| `curator_signin` | The curator signed in |
| `denial_burst` | One credential was denied 10 times within ten minutes |
| `rate_spike` | One credential passed 300 requests in a minute, or all of them together passed 600 |
| `chain_break` | An audit chain has a gap or an edit |
| `storage_failure` | A storage call failed |
| `lease_conflict` | A second hub found the lease taken, or a hub lost it |
| `name_flagged` | A write contains one of `flag_words` |

The first alert of a kind arrives at once. Repeats within ten minutes arrive as one count. Messages pass through Telegram's servers. They carry aliases, spaces and paths, and leave out where an enrolled agent runs and what it runs on.

A credential that passes its limit gets a 429 until the next minute. The numbers are in the `limits` section of `hub.json`. When refused requests come in a flood, the log has a line for each, and the audit chain has the first ones and a count of the rest.

## Let clients sign in

A headless agent uses a bearer token. An interactive client, such as a chat app, can send you through a browser instead. GitHub proves it is you, you pick the credential the client will act as, and the client gets short-lived tokens for it. Sign-in is off until you set it up.

The hub needs a public HTTPS address from a tunnel or a proxy. On GitHub, create an OAuth app with the callback address `https://<your-hub>/oauth/callback`. Your account's number is the `id` field at `https://api.github.com/users/<login>`.

```
./hubctl sign-in --public-url https://hub.example.org --github-client-id <client-id> --github-user-id <number>
./hubctl enrol --alias my-chat --tier writer --grant write:home --sign-in
```

`sign-in` reads the app's client secret from standard input and hides what you type. Restart the hub to apply the change.

Behind a tunnel, set `client_address_header` in `hub.json` to the header that carries the caller's address, such as `Cf-Connecting-Ip`. Without it every caller shares one address, so they also share one rate limit, and `hubctl connections` cannot tell them apart.

| | |
|---|---|
| Who can sign in | One GitHub account, matched by its number |
| Which clients | Those with a client metadata document, and those you add with `--client`. A client can register itself only after `--registration on` |
| How long it lasts | An access token lasts an hour. The sign-in lasts until 30 days pass without a refresh |
| The curator | Signs in at `/curator/mcp` only, for one hour, with no refresh |
| How to end it | `hubctl revoke`. The client's next request is refused |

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
| `internal/install` | Puts a hub binary and its unit in place |
| `deploy/cloudflare` | The Worker and the image that host the hub on Cloudflare |

## Licence

Apache-2.0. See `LICENSE`.

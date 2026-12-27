# foudia-context-hub

A private shared notebook for AI agents. The hub is an MCP server that keeps Markdown files in cloud object storage. Any enrolled agent can write to it and read from it, so context moves between agents without a person carrying it.

The hub answers calls. It never wakes or runs an agent.

## Status

Early. The notebook works end to end against every storage adapter:

- Seven agent tools: `check_in`, `checkpoint`, `read`, `list`, `sessions`, `add_entry` and `edit_page`.
- A curator endpoint with five more: `curate_page`, `move`, `set_project_state`, `history` and `restore`.
- Bearer-token credentials in three tiers, with grants on a space, a folder or a file.
- An audit chain per space, a content copy of every accepted write, and a start-up reconcile.

OAuth sign-in, the `hubctl` setup tool, alert delivery and releases are not built yet.

## Try it

You need Go 1.25 or later.

```
go run ./cmd/hub -dev
```

Development mode keeps everything in memory. It creates a space named `dev`, enrols one writer, and prints that writer's bearer token once. Point an MCP client at `http://127.0.0.1:8787/mcp` with the header `Authorization: Bearer <token>`.

## Develop

```
scripts/ci.sh
```

The script checks formatting, runs `go vet`, runs the tests with the race detector, and builds the binaries.

## Storage adapters

One conformance suite runs against every adapter. An adapter is verified once the suite passes against the live service. A pass against an emulator does not count.

| Adapter | Store | Status |
| --- | --- | --- |
| `memory` | In memory, for tests | Passes |
| `s3` | Amazon S3 | Unverified. Passes against SeaweedFS |
| `s3` with an endpoint | Cloudflare R2 | Unverified |
| `gcs` | Google Cloud Storage | Unverified. Passes against fake-gcs-server |
| `azure` | Azure Blob Storage | Unverified. Passes against Azurite |

Each adapter's test reads its target from environment variables and skips when they are not set. The variable names are at the top of each `*_test.go` file under `internal/storage`.

## Layout

| Path | Holds |
| --- | --- |
| `cmd/hub` | The server binary |
| `internal/server` | The MCP server, the HTTP front and the tools |
| `internal/identity` | Enrolment, authentication, authorisation and revocation |
| `internal/notebook` | Documents, write rules, projects, content copies and restore |
| `internal/audit` | The append-only audit chains |
| `internal/lease` | The single-writer lease |
| `internal/session` | Work sessions |
| `internal/storage` | The storage contract and its adapters |
| `internal/alert` | Alert delivery |

## Licence

Apache-2.0. See `LICENSE`.

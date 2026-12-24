# TrustGuard for Gemini CLI

AI firewall for [Gemini CLI](https://geminicli.com). One org collector,
MDM-deployed — every developer is protected without a NeuralTrust account.

Same model as the [Claude Code](https://github.com/NeuralTrust/trustguard-claude-code-plugin)
and [Codex](https://github.com/NeuralTrust/trustguard-codex-plugin) plugins:
Gemini CLI lifecycle hooks call `trustguard-gemini-cli`, which maps each event
to TrustGuard `POST /v1/evaluate` and returns allow / ask / deny.

## Install

### Local / BYO

```bash
gemini extensions install https://github.com/NeuralTrust/trustguard-gemini-cli-plugin --auto-update
```

Gemini CLI asks for consent because the extension ships hooks. On the first
event the bootstrap downloads the pinned release binary into `~/.trustguard/bin`
(SHA-256 verified) and waits up to 12 seconds for it, so the first prompt is
evaluated too. If it is not ready by then, `fail_mode` applies. Then write
`~/.trustguard/gemini-cli.json`:

```json
{
  "data_url": "https://<trustguard-data-plane>",
  "api_key": "tgk_…",
  "fail_mode": "closed"
}
```

From a clone, `make install-local` links the extension and installs the local
build instead.

### Enterprise (MDM)

1. Deploy `trustguard-gemini-cli` onto developer machines (PATH or
   `~/.trustguard/bin`) together with `hooks/trustguard-hook.js`.
2. Drop a managed config with the org Gemini CLI collector key. Where Antigravity
   runs, add `antigravity.json` next to it with its own key (see
   [Integration key](#integration-key)):
   - macOS: `/Library/Application Support/TrustGuard/gemini-cli.json`
   - Linux: `/etc/trustguard/gemini-cli.json`
   - Windows: `%ProgramData%\TrustGuard\gemini-cli.json`
3. Declare the hooks in the Gemini CLI **system settings** file (see
   [`docs/enterprise-settings.json`](./docs/enterprise-settings.json)):
   - macOS: `/Library/Application Support/GeminiCli/settings.json`
   - Linux: `/etc/gemini-cli/settings.json`
   - Windows: `C:\ProgramData\gemini-cli\settings.json`

System settings override user and workspace settings. With a managed `api_key`
(or `broker`) present, the managed file decides everything about how a rule is
applied: the user file and the environment can only set `report_notice` and
`consumer_id`.

### With the TrustSensor endpoint agent

Where the TrustSensor endpoint agent runs, the hook evaluates through its
local broker (`/var/run/trustsensor/broker.sock` on macOS,
`/run/trustsensor/broker.sock` on Linux, `\\.\pipe\TrustSensor.Broker` on
Windows) before anything else, as hook `gemini_cli` (`antigravity` for
Antigravity's hooks). The agent authenticates the device to TrustGuard and
states who ran the hook (the MDM email of the OS account), so the device needs
no `tgk_…` key.

| The broker | The hook |
| --- | --- |
| Serves the hook | Uses TrustGuard's answer; a TrustGuard error applies `fail_mode` |
| Is absent, or answers `not_configured` | Evaluates with `api_key` as before; without one, `fail_mode` applies (Antigravity allows) |
| Answers `unavailable` | Applies `fail_mode` (it does not fall back to the key) |

The hook uses the socket only if root owns it and its directory; on Windows,
only a pipe the system owns. `"broker": "off"` (or `TRUSTGUARD_BROKER=off`)
always uses the key. A `broker` setting in the managed file locks it, as
`api_key` does, so a fleet where every device runs the agent can ship
`{"broker": "auto", "fail_mode": "closed"}` without a key. Agent side:
TrustSensor `docs/broker.md`.

## Event → evaluation mapping

| Gemini CLI event | TrustGuard protocol | Direction | Notes |
|---|---|---|---|
| `BeforeAgent` | `llm` | input | Block with `decision: "deny"`; report-only findings are appended to the prompt as context |
| `BeforeTool` (`run_shell_command`) | `mcp` tools/call | input | `params.name` is `run_shell_command`, `params.arguments.command` the command. Deny with `decision: "deny"` |
| `BeforeTool` (MCP and other built-in tools) | `mcp` tools/call | input | `params.name` is the server's tool name from `mcp_context`; `attributes.mcp.server` names the server, and `attributes.tool.server_url` is its address without user, password, query or fragment (`server_transport: "stdio"` for a local one) |
| `AfterTool` | `mcp` result | output | Detector `block` replaces the tool result with the reason; gate `ask` is ignored |
| `AfterTool` (a PDF, an image or another file the model reads as such) | `llm` with `attachments` | input | A second evaluation, with the file's name and content. A block withholds the result |

Shell commands go as `tools/call` like every other tool, as in the Claude Code
plugin: sent as plain `all` input, TrustGuard would score them as user prompts
(jailbreak, toxicity, moderation) instead of tool arguments.

### Messages

A block or a confirmation shows TrustGuard's reason, kept to one printable line of
at most 1 KiB. This is the same in both hosts:

| Verdict | With a reason | Without one |
|---|---|---|
| Block | `TrustGuard blocked this action: <reason>` | `TrustGuard blocked this action` |
| Block of a tool result | `TrustGuard blocked this tool result: <reason>`, and that the call was already made | The same without the reason |
| Ask | `TrustGuard needs your approval: <reason>` | A generic text |
| Mask that denies | `TrustGuard detected sensitive data: <detector>` | The same |

The reason is TrustGuard's `evidence.public_reason`. A TrustGuard that does not send
it yet gets the texts without a reason.

### Masking rules

A mask is never forwarded as the original text. It is applied where the host can
rewrite the content and denied otherwise. `transform_action` is accepted in config
files and ignored for masks.

| Surface | Gemini CLI | Antigravity |
|---|---|---|
| Prompt | Denied: no host hook can rewrite a prompt | Denied (the turn ends before the model is called) |
| Tool call | `BeforeTool`: MCP and file tools: the masked arguments are merged over `tool_input`; shell commands (`run_shell_command`): denied. Denied too if the answer has no arguments | `PreToolUse`: denied, shell commands (`run_command`) included |
| Tool result | `AfterTool` cannot rewrite a result: it is withheld and marked untrusted | `PostToolUse`: the masked text replaces the result through `overwriteResult`; withheld if the masked text cannot be read |

### Files

A tool result that holds a file (`read_file` on a PDF or an image) is evaluated
twice: its text, and then the file, up to 6 MB and with at least 15 seconds to
answer. A larger file follows `fail_mode`.

### Failed tools

The result of a tool that failed carries `"isError": true` next to its `content`,
in every chunk of a large one. Controls that look for an agent without progress
read the failure from there, not from the text.

- Gemini CLI: `tool_response` has an `error`. A shell command that exits with a
  code other than 0 has none, so it is not marked.
- Antigravity: `error` has text, or the `result` of `run_command` starts with
  `Command exited with code N` and N is not 0. A call denied by a permission or a
  hook did not run, so `PostToolUse` does not send it. If its message is in the
  transcript, the next `PreInvocation` checks it like any other tool error,
  without `isError`.

A failure is sent even without text; an empty result is not. Only `AfterTool` and
`PostToolUse` mark it: with `PostToolUse` turned off, Antigravity's failures are
still evaluated on `PreInvocation`, but do not count as failures.

Gemini CLI gives its hooks no id for a tool call, so TrustGuard cannot tell which
call a failure belongs to. There, a call that fails every time is stopped as any
other repeated call, not earlier.

### Large tool outputs

A tool output over `max_content_bytes` is checked whole, in up to 16 overlapping
chunks, four at a time:

- A blocked chunk blocks the whole output.
- In Antigravity, masked chunks are joined back into one text. When a masked value
  falls where two chunks overlap and they cannot be joined safely, the output is
  withheld.
- If a chunk fails, time runs out (25 seconds for each hook run) or the output needs
  more than 16 chunks (about 4 MB by default), `fail_mode` applies. `open` lets the
  unchecked part through, logs it, and still applies what the other chunks found.
- The error that Gemini CLI gives next to an output takes no room from it. It has the
  chunks that the output leaves unused and one more, so there can be 17 chunks, five
  at a time.
- Each chunk is one evaluation in TrustGuard: it counts toward the rate limit and
  has its own activity entry. The chunks share `session_id` and carry their position
  in `attributes.gemini_cli.chunk` or `attributes.antigravity.chunk`.

## Antigravity

### Integration key

Use the `tgk_…` key of a **Google Antigravity** integration (type
`antigravity`), in `antigravity.json` next to `gemini-cli.json`:

```json
{ "api_key": "tgk_…" }
```

TrustGuard recognises Antigravity's own tools (`run_command`, `edit_file`…) only
under that type. Without this file Antigravity uses the key in `gemini-cli.json`.
If that key is of a Gemini CLI integration, controls that tell an agent's own tools
from MCP tools do not work as expected.

Outside managed mode, `TRUSTGUARD_API_KEY` replaces the key of both hosts, and
with `TRUSTGUARD_GEMINI_CLI_CONFIG` set `antigravity.json` is not read. Unset them
where both hosts run.

> **Already using a Gemini CLI key for Antigravity?** Before you change it:
>
> 1. Create a Google Antigravity integration and assign it the same policy.
> 2. Link again any MCP server you had linked to a connection of the old
>    integration, and review the rules that name that integration or its type.
>    Those links belong to one integration and do not move to the new one.
> 3. Create `antigravity.json` with the new key (in the managed folder under
>    MDM). The hooks need no reinstall.

The TrustSensor broker needs no key and keeps the two hosts apart.

### Events

The same binary covers Antigravity (IDE, CLI and `agy`). Antigravity does not
send the event name, so the installer passes it as `hook PreToolUse` and the
other four events. Only `PreToolUse` can deny a tool call. A policy `ask`
becomes `force_ask`, so Antigravity's "Always Allow" cache cannot skip it.
A clean verdict, and fail-open, answer `{"decision":"allow"}`: Antigravity
denies the tool on an empty decision, and it still applies the developer's own
permission settings after an allow.

The hook answers with what the TrustGuard rule says, on every step Antigravity
lets it act on. This needs CLI 1.5.22 or App 2.38 (1.5.30 recommended):

- **Prompt** (`PreInvocation`): a blocked prompt stops the turn before the model
  is called. Antigravity keeps the message in the conversation, so the hook
  checks every message the model has not answered yet, and the developer is told
  to start a new conversation. A prompt cannot be rewritten or confirmed, so a
  rule that masks or asks blocks it too.
- **Tool result** (`PostToolUse`): a blocked result is replaced with a notice
  and a masked one with the masked text, before the model reads it. This covers
  commands that finish in the background. Antigravity does not replace the error of a tool that failed, such as an MCP
  error, so when a rule blocks or masks it the turn stops before the model
  reads it.
- **Reply** (`PostInvocation`): a blocked reply ends the turn and the developer is
  told why. They have already seen it.
- **Subagents**: a subagent has no user prompt. Its task is checked as the
  arguments of the tool call that starts it (`PreToolUse`).

The prompt and the reply come from `transcriptPath`; without it the prompt comes
from `lastUserInput`. Older versions send no tool result: the hook reads every
output from the transcript on the next `PreInvocation` and stops the turn there.
The hook does the same when `events` turns `PostToolUse` off.

`prompt_enforcement` weakens this on purpose: `inject` only tells the model the
request was blocked, `inject_terminate` also ends the turn on a blocked reply,
`off` only records.

A finding of a control in Monitor (`report`) tells Antigravity nothing: the answer
is the one a clean event gets.

A tool call, and a result it withholds, use the [common messages](#messages). A
blocked prompt, tool error or reply says which of them was blocked, and the
reason if there is one. A DLP `transform` on a tool call is
denied; see [Masking rules](#masking-rules).

| Antigravity event | TrustGuard protocol | Direction | Host output |
|---|---|---|---|
| `PreToolUse` (`run_command`) | `mcp` tools/call | input | `deny`, `force_ask` or `allow` |
| `PreToolUse` (other tools) | `mcp` tools/call | input | same |
| `PostToolUse` | `mcp` result (the tool's output or error) | output | `overwriteResult` when the result is blocked or masked |
| `PreInvocation` | `llm` user prompt, or `mcp` result with a failed tool's error | input / output | `errorMessage` and `terminationBehavior: terminate` when either is blocked |
| `PostInvocation` | `llm` | output | `errorMessage` and `terminationBehavior: terminate` when the reply is blocked |
| `Stop` | `llm` | output | `{}` |

### Attributes

`source.application` is `antigravity-plugin` and the event's metadata is
`attributes.antigravity`. Shell input is `toolCall.args.CommandLine`. The plugin
adds two fields:

| Field | Value |
|---|---|
| `plugin_version` | Version of the `trustguard-gemini-cli` binary |
| `ci` | `"true"` when the `CI` environment variable is true (`true`, `1`); omitted otherwise |

### Install

Install downloads the pinned binary when it is missing, runs `PreToolUse`
through the bootstrap against an unreachable guard in closed mode, and only
then merges a `trustguard` entry into `~/.gemini/config/hooks.json`. If the
answer is not `deny`, nothing is written. `make build` alone does not install
a binary.

```bash
python3 scripts/install-antigravity-hooks.py --user
```

To cover a single project, install in its `.agents/hooks.json` **instead**
(some CLI versions ignore that file):

```bash
python3 scripts/install-antigravity-hooks.py --workspace /path/to/project
```

Do not install in both. Antigravity 2.42.0 runs the hooks of the two files, so
every event is evaluated and recorded twice and each tool call waits for both.
The installer warns when it sees both: the user file, and the workspace it
installs in or the current directory. To fix it, delete the `trustguard` entry of
`.agents/hooks.json`.

To run a checkout instead of the pinned release, copy it where the bootstrap
looks first. That copy wins over the downloaded binary:

```bash
make build
cp bin/trustguard-gemini-cli ~/.trustguard/bin/trustguard-gemini-cli
```

Fail-open is the default. When TrustGuard is unreachable, fail-closed stops the
prompt, denies the tool call and withholds the tool result; `PostInvocation` and
`Stop` still go through. It does the same with a hook event over 16 MB or a prompt
the hook cannot read. It stops prompts only with `prompt_enforcement: block`:
`inject` only tells the model, and `off` lets the prompt through.

Antigravity reads `gemini-cli.json` and then `antigravity.json` from the same
folder, managed or user, so `antigravity.json` needs only what differs, such as
the key of its own integration. When it sets another `data_url`, it needs its own
`api_key` too: the key in `gemini-cli.json` is not sent to a different address, and
without a key nothing is evaluated.
In managed mode a developer can change only `report_notice` and `consumer_id` for
Antigravity.

`attributes.user.email` is the signed-in Google account from
`~/.gemini/google_accounts.json` (`GEMINI_CLI_HOME` honoured). `consumer_id` is
only sent when set via `TRUSTGUARD_CONSUMER_ID` or `consumer_id` in config;
otherwise it is omitted. The Gemini CLI event's metadata travels in
`attributes.gemini_cli`, with the same `plugin_version` and `ci` fields.

Model traffic is not inspected by these hooks. To govern it, point Gemini CLI
at a TrustGate LLM application with `GOOGLE_GEMINI_BASE_URL`.

## Configuration

`~/.trustguard/gemini-cli.json` (or `TRUSTGUARD_GEMINI_CLI_CONFIG`), with
environment variables winning unless MDM managed mode locks the field:

| Field | Env | Default | Meaning |
|---|---|---|---|
| `data_url` | `TRUSTGUARD_DATA_URL` | `http://localhost:8081` | TrustGuard data-plane base URL |
| `api_key` | `TRUSTGUARD_API_KEY` | — | Collector API key (`tgk_…`). Without it, and without a TrustSensor broker serving the hook, `fail_mode` applies (Antigravity allows) |
| `fail_mode` | `TRUSTGUARD_FAIL_MODE` | `open` | `open` allows, `closed` denies when an event cannot be evaluated |
| `transform_action` | `TRUSTGUARD_TRANSFORM_ACTION` | — (ignored) | Accepted so existing config files load; ignored for masks. See [Masking rules](#masking-rules) and [Antigravity](#antigravity) |
| `report_notice` | — | `true` | Show report-only findings to the developer |
| `timeout_ms` | `TRUSTGUARD_TIMEOUT_MS` | `5000` | Per-call evaluate timeout |
| `max_content_bytes` | — | `262144` | Tool result bytes sent to the guard in one request. Larger outputs go in [chunks](#large-tool-outputs) |
| `consumer_id` | `TRUSTGUARD_CONSUMER_ID` | — | Sent as `consumer_id` when set |
| `prompt_enforcement` | `TRUSTGUARD_PROMPT_ENFORCEMENT` | `block` | Antigravity only: `block`, `inject`, `inject_terminate` or `off` |
| `events` | — | all on | Disable events, e.g. `{"AfterTool": false}` |
| `broker` | `TRUSTGUARD_BROKER` | `auto` | `auto` evaluates through the TrustSensor agent's broker where it serves the hook; `off` always uses `api_key` |
| `broker_endpoint` | `TRUSTGUARD_BROKER_ENDPOINT` | the agent's socket or pipe | Replaces the broker's endpoint (tests) |

## Repository layout

| Path | Role |
|---|---|
| [`gemini-extension.json`](./gemini-extension.json), [`hooks/`](./hooks/), [`skills/`](./skills/), [`assets/`](./assets/) | Gemini CLI extension (manifest, hooks, Node bootstrap, skill, logo). It lives at the repository root because `gemini extensions install <repo URL>` only reads a root manifest |
| [`trustguard/hooks/`](./trustguard/hooks/) | Shims for Antigravity hooks written by installers before the move; re-run the installer to drop them |
| [`cli/`](./cli/) | `trustguard-gemini-cli` binary (Go, stdlib-only) |
| [`.github/workflows/`](./.github/workflows/) | CI + the release state machine that pins and publishes the platform binaries |
| [`scripts/`](./scripts/) | Release plumbing (`release.py`, `build-dist.sh`) |
| [`docs/`](./docs/) | Enterprise system settings example |

```bash
make build          # ./bin/trustguard-gemini-cli
make test           # go test -race ./cli/ + bootstrap tests
make lint           # go vet + node --check
make install-local  # link the extension + install the local binary
make dist VERSION=0.1.0
```

## Why a Node bootstrap

Gemini CLI runs hook commands through `bash -c` on macOS and Linux and through
PowerShell on Windows, and a hook has one `command` for every platform. Node is
the one launcher both shells can run, and Gemini CLI itself needs it, so
`hooks/hooks.json` runs `node "${extensionPath}/hooks/trustguard-hook.js"`.
The bootstrap prefers a binary on the PATH, then `~/.trustguard/bin`, and only
then downloads the pinned release. When it cannot run the binary it follows
`fail_mode`: `open`, the default, answers `{}` with exit code 0, which Gemini CLI
reads as allow, and `closed` denies with the reason. Antigravity's events are
always allowed.

## Branching strategy

Branch from `main` and open pull requests against `main`. The
[Dev release workflow](.github/workflows/dev-release.yml) updates `dev`
after verifying a pilot build. Never target `dev` with a pull request or
merge it back into `main`. To ship a stable build, review the changes
since the pilot and merge the separate `release/vX.Y.Z` PR into `main`.

## Releasing the binary

`main` requires a pull request, so the **Release** workflow never writes to it.
On every push it compares the version pinned in the repo with the `v*` tags and
picks one of two actions:

| State of `main` | Action |
|---|---|
| Pinned version is already tagged | **prepare** — bump the patch, build, pin the new checksums and push the `release/vX.Y.Z` branch |
| Pinned version has no tag | **publish** — rebuild, verify the pins still match, tag and publish the GitHub Release |

Shipping is therefore: merge your work, open the release pull request from the
link the run summary leaves, then approve and merge it. The publish job rebuilds
rather than trusting what the pull request measured, and fails if any hash
moved. That reproducibility relies on the exact `GO_VERSION` pinned in the
workflow; raise it together with the `go` directive in `go.mod`.

The first push to `main` finds `0.1.0` pinned with empty checksums and no tag,
so the publish job fails verification and pushes `release/v0.1.0` with the
real checksums. Merging that pull request publishes `v0.1.0`.

## Signed Dev builds

Each eligible push to `main` builds `vX.Y.Z-dev.N` for Gemini CLI and
Antigravity. Stable release merges and changes confined to Markdown,
`docs/` or `.github/` are skipped. Packaged skills under `skills/` still
trigger builds. To rebuild, select **Actions → Dev release → Run workflow**
on `main` after any pending stable release has been tagged.

The workflow signs `SHA256SUMS`, publishes a prerelease with Latest disabled
and compares the uploaded files with the originals. It advances `dev` only
if the files match and `main` still points to the tested commit. Stable
release planning ignores Dev tags. Keep `GO_VERSION` identical in both
release workflows and run `make test-dev-release` to check the pins,
release planning and packaging.

### Verify a pilot build

1. Select the `vX.Y.Z-dev.N` tag pointing at the current `dev` commit.
   A more recent prerelease may have failed verification.
2. Download all release assets into an empty directory. Verify the signature
   with an independently pinned copy of the [Dev public key](docs/dev-signing.pub),
   then check the files.

   ```sh
   openssl dgst -sha256 -verify /path/to/dev-signing.pub -signature SHA256SUMS.sig SHA256SUMS &&
     shasum -a 256 -c SHA256SUMS
   ```

3. Confirm the signed list covers six binaries, `*_plugin.tar.gz` and
   `*_build.json`. The archive contains the Gemini CLI extension, Antigravity
   installer, managed macOS launcher and both clients' hook definitions.
   Match `version` and `commit` in the build metadata to the selected tag and
   `dev` commit. The `source` field identifies the original commit on `main`.

### Key rotation and rollback

Restrict the `dev-release` environment to `main` and store the matching
private key as `DEV_SIGNING_KEY` there. To rotate it, pause the workflow,
distribute the new public key, update the checked-in key and environment
secret, then run a manual build. Keep the previous public key for rollback.

If publication fails, rerun from current `main`. Each pushed tag reserves
its number. To roll back, pause updates and pin the hook definitions,
launcher and binary together to a previously verified tag and commit.

## Verify

```bash
echo '{"hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"echo hi"},"session_id":"sess_1"}' \
  | ./bin/trustguard-gemini-cli hook
```

## License

Apache-2.0 — see [`LICENSE`](./LICENSE).

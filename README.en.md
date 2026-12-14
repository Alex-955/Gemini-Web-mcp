[中文](README.md) · [**English (Current)**](README.en.md)

# Gemini Web MCP

Connect Gemini Web and the Gemini mobile app to local directories you explicitly approve. Gemini Apps runs the model against your account's Gemini Apps limits, so you can use it independently of your IDE. File, Git, and command operations run on your host. File excerpts and command output returned by tools become part of the Gemini conversation context. Connector availability depends on your account, region, and client. [Gemini Apps limits](https://support.google.com/gemini/answer/16275805) · [Custom connectors](https://support.google.com/gemini/answer/17209137)

[Deploy with your AI agent](AGENT_GUIDE.en.md) · [Remote deployment reference (Chinese)](docs/REMOTE_SETUP.md) · [Mac setup and migration (Chinese)](docs/MACBOOK.md)

## Platform support

| Scenario | Current support |
| --- | --- |
| macOS host + Linux VPS reverse proxy | Supported out of the box. Nginx on the VPS serves HTTPS and the Mac dials out over reverse SSH. HTTP file, Git, and terminal operations use macOS Seatbelt (`sandbox-exec`) |
| Local macOS stdio | File tools for a client that supports stdio MCP and a directory-scoped sandbox |
| Windows or Linux as the local host | Sandbox and daemon support is on the roadmap. PRs are welcome |

## Architecture

```text
Gemini Web / Mobile ── HTTPS + OAuth /mcp ──▶ Linux VPS (Nginx)
                                                    │
                                             VPS loopback port
                                                    │
                                           Reverse SSH from Mac
                                                    │
                                             macOS loopback MCP
                                                    │
                                         Seatbelt → approved directory

Local MCP client ── stdio ──▶ file tools (inherited sandbox) ──▶ approved directory
```

HTTPS uses the VPS's existing public ports. The forwarding and MCP ports bind to `127.0.0.1` on the VPS and Mac respectively. Your home router needs no inbound port mapping.

## Getting started

Prepare `uv`, a macOS host, and a test directory containing synthetic files. Follow the [Agent Guide](AGENT_GUIDE.en.md) or the [remote deployment reference](docs/REMOTE_SETUP.md). Run `python3 scripts/install_local.py --check-sandbox` before preparing DNS, the VPS, and OAuth. The example endpoint is `https://mcp.example.invalid/mcp`. Substitute a domain you control.

To install local stdio, use an existing canonical absolute directory path.

```sh
python3 scripts/install_local.py \
  --workspace /absolute/path/to/approved-project \
  --workspace-id demo-project --access read_only
```

Use the receipt's `command` in the client's stdio MCP settings and name the connection **Gemini Web MCP**. Grant access to that directory in the client's outer sandbox. The installer uses cached locked dependencies by default. For a cold cache, explicitly allow downloads with `--allow-download`.

## MCP tools

Authorized accounts can discover 16 HTTP tools. Stdio registers the 12 file tools. Workspace grants govern each invocation.

| Tool | HTTP | Stdio | Operation |
| --- | --- | --- | --- |
| `list_workspaces` | ✓ | ✓ | List workspace IDs and permissions |
| `list_directory` | ✓ | ✓ | List a relative directory |
| `read_file` | ✓ | ✓ | Read a line range and return the whole-file SHA-256 |
| `find_files` | ✓ | ✓ | Find files by name or glob |
| `search_text` | ✓ | ✓ | Search literal text or bounded regexes with line numbers |
| `inspect_notes` | ✓ | ✓ | Page through Markdown frontmatter and headings |
| `read_files_batch` | ✓ | ✓ | Read up to 20 files at a time |
| `create_directory` | ✓ | ✓ | Create a directory under an existing parent |
| `write_file` | ✓ | ✓ | Create text or overwrite using a known SHA-256 |
| `preview_edit_file` | ✓ | ✓ | Preview exact replacements without writing and return the original and resulting SHA-256 |
| `edit_file` | ✓ | ✓ | Commit one or multiple exact replacements in one file atomically after verifying SHA-256 |
| `delete_file` | ✓ | ✓ | Delete a matching regular file after verifying SHA-256 |
| `git_status` | ✓ | — | Show branch and changes in a supported repository |
| `git_diff` | ✓ | — | Show staged or unstaged changes |
| `git_log` | ✓ | — | Show recent commits |
| `run_terminal` | ✓ | — | Run a bounded command in an explicitly enabled writable directory |

You can submit up to 32 replacements in one file. Call `preview_edit_file` to review the changes, then pass the same `replacements` and the original `sha256` as `expected_sha256` to `edit_file`. Each match must be unique and non-overlapping in the original file. Applying the edit requires workspace write access and follows the client's write confirmation policy.

## Manage workspaces locally

```sh
workspace="$HOME/.local/share/gemini-web-mcp/remote/workspace"
"$workspace" list
"$workspace" status
"$workspace" add /absolute/path/to/another-project --id reference
"$workspace" update reference --access read_write --terminal
"$workspace" update reference --access read_only --no-terminal
"$workspace" remove reference
"$workspace" reload
```

`list` shows grants. `status` shows the loopback listener and tunnel status. New grants are read-only by default. Apply changes with `reload` or pass `--reload` to `add`, `update`, or `remove` to reload a verified HTTP service. All authorized accounts share the workspace list, which must retain at least one grant.

For a JavaScript workspace with terminal access disabled, run `"$workspace" update reference --exclude-node-modules` to exclude `node_modules` at every depth. Preflight skips those subtrees, and the HTTP file and Git tools block access there. Use `--no-exclude-node-modules` to restore the default behavior.

Within one MCP process, file, Git, and terminal calls targeting the same workspace run in arrival order. Calls for different workspaces can run concurrently. Each workspace allows up to 16 waiting calls, with a separate 30-second limit on waiting for a turn.

## Security design

- Home roots, system and credential directories, symbolic-link roots, overlapping grants, and either direction of control-plane overlap are rejected. The runtime, configuration, credentials, and OAuth state stay outside all grants.
- HTTP requires OAuth, PKCE, and a locally approved Google account. DCR accepts only individually confirmed redirect URIs. Encrypted OAuth state stays on the host.
- HTTP file, Git, and terminal operations run in Seatbelt. Git is read-only. The terminal is disabled by default. Enabled terminals have no network and retain process and filesystem restrictions. Some tools that depend on `posix_spawn` fail. Stdio inherits the client's sandbox.
- File tools reject traversal, symbolic-link escapes, hard links, and cross-volume access. Overwrites and deletes verify SHA-256. The local operating system and user are trusted.

## Test and package

```sh
uv run --frozen pytest
uv build
python3 scripts/export_bundle.py
```

The full integration suite requires macOS and Seatbelt. It uses temporary directories, loopback networking, and synthetic identities. The source archive at `dist/gemini-web-mcp-source.tar.gz` includes a SHA-256 manifest. Licensed under the [MIT License](LICENSE).

## Copy this to your AI agent

> Read AGENT_GUIDE.en.md in this repository and help me deploy Gemini Web MCP. Check the host platform, uv, Seatbelt, and available ingress first. Run isolated acceptance tests with synthetic files. List the absolute workspace path and access, DNS, and VPS or Cloudflare changes I need to approve. Start with read-only access and the terminal disabled. I'll handle logins and consent. Record test results and sanitized errors only. Verify Gemini Web and Mobile separately, then give me the deployment inventory and rollback steps.

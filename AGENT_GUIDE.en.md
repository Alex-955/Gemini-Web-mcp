[中文](AGENT_GUIDE.md) · [**English (Current)**](AGENT_GUIDE.en.md)

# Deploy Gemini Web MCP with an AI agent

Give your agent this guide and the repository. Verify the setup with synthetic files before granting access to any real project. The operator approves the public endpoint and accounts. Replace `mcp.example.invalid`, `192.0.2.10`, and the absolute paths with your own values.

[Project and tool list](README.en.md) · [Remote setup reference (Chinese)](docs/REMOTE_SETUP.md) · [Local installs and migration (Chinese)](docs/MACBOOK.md)

## Platform support

| Role | Current support |
| --- | --- |
| macOS host + Linux VPS reverse proxy | Supported out of the box. The host uses Seatbelt (`sandbox-exec`). The VPS runs Nginx and SSH forwarding |
| Local macOS stdio | Clients need stdio MCP and a directory-scoped sandbox |
| Windows or Linux as the local host | Sandbox and daemon support is on the roadmap. PRs are welcome |

## Security boundaries

- Start with one canonical absolute workspace path, `read_only` access, and the terminal disabled. Ask the operator to approve any extra workspace, write access, or terminal access. All allowed accounts share the grants.
- Keep the runtime, configuration, OAuth download and state, SSH material, and Cloudflare credentials outside every grant. Verify account IDs, precise redirect URIs, authorization codes, and secrets only in private local files. Record sanitized status in Git, logs, and chats.
- Keep MCP and reverse SSH listeners on loopback. Use a dedicated public name, HTTPS, and MCP OAuth. Preserve SSH host-key verification, the Google account allowlist, PKCE, exact redirects, and Seatbelt. Account enrollment starts with the local operator.
- Tool results enter the Gemini context. Use synthetic data until the operator has approved the account and file scope. Inventory the exact changes and rollback for DNS, shared infrastructure, background services, and removal.

## What the agent and operator do

| Stage | Agent can | Operator handles or approves |
| --- | --- | --- |
| Host and isolation tests | Check macOS, Python, `uv`, and Seatbelt. Run tests against temporary fixtures | Confirm the eventual directory, grant, and available Gemini client |
| DNS | Draft the record and rollback. Verify resolution and TLS | Approve the dedicated hostname and record. Sign in to the DNS console when needed |
| VPS Nginx / HTTPS | Stage and validate the site, certificate, and restricted SSH configuration. Apply and reload only after approval | Confirm the server, host key fingerprint, admin access, and reload window |
| Cloudflare Tunnel (optional ingress) | Stage a dedicated route and check the hostname, loopback target, and connectivity | Sign in to Cloudflare, select and authorize the zone, then approve the tunnel and DNS changes |
| Google Cloud OAuth | Check the upstream redirect and private credential file permissions. Start local enrollment | Create the dedicated Web OAuth client and download its credentials privately. Select an account and consent |
| Gemini Web / Mobile | Review redirect proposals and verify DCR, PKCE, and tool responses | Enter the HTTPS MCP URL in an eligible connector UI and complete login and consent. Test Web and Mobile separately |
| Background services and uninstall | Verify process identity, ports, and rollback commands. Apply the approved changes | Decide whether to enable login startup and whether to delete private state and dedicated public resources |

## From isolated validation to remote setup

1. Run these checks from the checkout. The complete suite uses loopback, synthetic identities, temporary directories, and locked dependencies. Have Python 3.14 and `uv` available. Explicitly allow downloads if you need to populate a cold cache.

   ```sh
   python3 scripts/install_local.py --check-sandbox
   uv run --frozen pytest
   python3 scripts/local_validate.py
   ```

   Verify that anonymous requests and unapproved accounts are denied. Check OAuth metadata, DCR, PKCE, refresh, and revocation. Exercise the 15 HTTP tools and 11 stdio tools with synthetic files. Confirm least-privilege grants, credential and path denial, and hash checks for writes.

2. Choose the public ingress. For the packaged VPS route, use the [remote technical reference](docs/REMOTE_SETUP.md) to prepare the macOS runtime and the Linux VPS's Nginx, ACME, and restricted SSH files. Verify the host key and proposed sites, install the temporary HTTP-01 site, obtain the HTTPS certificate, and switch to the final site. Run `nginx -t` and `sshd -t` before reloading. Start the tunnel before OAuth setup.

3. For optional Cloudflare Tunnel ingress with an already prepared local HTTP runtime, the operator runs `cloudflared tunnel login` and authorizes the zone in the browser. After approval, create a dedicated named tunnel and its CNAME. Route the hostname to `http://127.0.0.1:18792` or the configured loopback port. Preserve the public hostname as the HTTP Host and check OAuth and MCP streaming routes. Store the Cloudflare account certificate and tunnel credentials privately. The included preparation script generates VPS files. Configure and verify the Cloudflare route separately. [Cloudflare Tunnel setup](https://developers.cloudflare.com/tunnel/features/locally-managed-tunnels/create-local-tunnel/)

4. Create a dedicated Google Cloud Web OAuth client for the **MCP server's Google sign-in**. Register `https://mcp.example.invalid/auth/callback` with your actual hostname. Store the downloaded credentials on the host outside all grants. Run `setup owner` locally and have the operator sign in. The server validates the account before saving its identifier.

## Gemini Web and Mobile OAuth

Treat Web and Mobile/App as separate client acceptance cases. If each surface initiates its own OAuth registration, let each use Dynamic Client Registration (DCR) and PKCE. Leave **Client ID and Client Secret blank** in both connector forms. The Google Cloud Web client credentials belong to the MCP server. Google's current instructions describe adding a custom connector in Gemini Web and using the resulting connection in the mobile app with the same account. If the app reuses that authorization, record it as a shared account connection. If it offers a separate binding, follow the append flow below. [Google OAuth](https://developers.google.com/connected-apps/mcp/oauth) · [Gemini custom connector instructions](https://support.google.com/gemini/answer/17209137)

```sh
runtime="$HOME/.local/share/gemini-web-mcp/remote"
"$runtime/setup" owner
"$runtime/setup" capture --timeout 300
"$runtime/setup" confirm-redirects --sha256 EXACT_CAPTURE_DIGEST
"$runtime/launch-http"
```

While `capture` runs, the operator enters the actual HTTPS `/mcp` URL on Gemini Web with advanced credentials left blank. The temporary service declines registration and tool calls and writes a private proposal. Verify that it matches the connection you just initiated and contains the complete redirect URI on an official Google redirect host, with no wildcard. Confirm with the printed SHA-256. Start the regular HTTP service, retry in Gemini, and complete consent.

If a separate client or another account presents a new URI, keep the tunnel running and pause the verified HTTP process. For a new Google account, run `setup add-owner` and have that operator authorize it. Run `setup capture-additional --timeout 300` and initiate a fresh connection from the relevant client. Review the exact URI, run `setup add-redirects --sha256 EXACT_CAPTURE_DIGEST`, and use `setup status` to verify the previous and new counts before restarting HTTP. Preserve existing approved URIs and append only exact new ones. Reuse an existing confirmed entry when the URI is identical. Verify each connection that remains in use.

## Acceptance

- After isolated tests pass, use `@Gemini Web MCP` on Web to list a synthetic directory and read test text. Repeat in the mobile app under the same account. If the app offers a new authorization path, validate it using the append flow first.
- Check that read-only grants deny writes and terminal use, out-of-scope paths are denied, and unapproved accounts cannot call tools. In an explicitly approved synthetic writable grant, exercise creation, hash-checked updates, and readback. Try `/bin/pwd` only with an explicitly enabled terminal.
- Verify restart recovery and token invalidation after revocation. Record automated tests, Web, mobile, and background startup individually. Add real projects only after operator approval.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| No add form in the app | Check account and client eligibility. Add from an eligible Gemini Web session, then verify mobile under the same account |
| Public 404, 502, or browser challenge | Check DNS, TLS, discovery and MCP routes, Nginx Host, loopback ports, and the tunnel. Inspect the dedicated hostname policy if challenged |
| Metadata works but registration fails | Check `registration_endpoint`, blank advanced fields, exact redirect, and capture mode. A registration refusal is expected during capture |
| `redirect_uri_mismatch` | Check Google's upstream `/auth/callback` and the Gemini downstream redirect independently. Preserve prior entries when appending |
| Expired consent or upstream 503 | Start a fresh consent flow from Gemini and check the service's connection to Google. Consent forms and authorization codes are single-use |
| Tools listed but files inaccessible | Verify the grant, access level, and Seatbelt. Recheck macOS privacy permissions under the background identity |
| Files work but terminal is unavailable | Confirm both `read_write` and explicit terminal approval. Stdio provides file operations only |

## Uninstall

Disconnect or remove the matching connections in Gemini Web's Connected Apps and confirm the mobile state. Remove the local stdio entry. Stop dedicated foreground HTTP, SSH, or `cloudflared` processes with Ctrl+C. If you installed the optional launch agents, verify their contents and paths before using these commands. Removing the runtimes destroys local registration, keys, and state.

```sh
runtime="$HOME/.local/share/gemini-web-mcp/remote"
local_runtime="$HOME/.local/share/gemini-web-mcp/local"
agents="$HOME/Library/LaunchAgents"
# Run bootout and rm only for the plists installed for this instance.
launchctl bootout "gui/$(id -u)" "$agents/local.gemini-web-mcp.http.plist"
launchctl bootout "gui/$(id -u)" "$agents/local.gemini-web-mcp.tunnel.plist"
rm -f -- "$agents/local.gemini-web-mcp.http.plist" "$agents/local.gemini-web-mcp.tunnel.plist"
# Check both paths against the install receipts before deleting.
rm -rf -- "$runtime" "$local_runtime"
```

Back up the VPS configuration first. Use the [VPS rollback commands](docs/REMOTE_SETUP.md#vps-回滚) for the dedicated site, renewal job, SSH drop-in, certificate, and relay user. Remove the DNS record you added. With Cloudflare, stop the dedicated connector, remove its DNS route, run `cloudflared tunnel delete gemini-web-mcp` with its actual dedicated name, and delete its private credential file. Revoke the dedicated Google OAuth client and remove its download. Verify that the public endpoint and local listener are down.

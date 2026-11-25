[**中文（当前）**](AGENT_GUIDE.md) · [English](AGENT_GUIDE.en.md)

# 用 AI Agent 部署 Gemini Web MCP

把这份指南和仓库交给你的 Agent。先用合成文件验证，再把通过验收的权限应用到实际工作区。入口和账号由人确认。本指南中的 `mcp.example.invalid`、`192.0.2.10` 和绝对路径均为占位值。

[项目与工具表](README.md) · [远程配置参考](docs/REMOTE_SETUP.md) · [本机安装与迁移](docs/MACBOOK.md)

## 平台支持

| 角色 | 当前支持 |
| --- | --- |
| macOS 本机宿主 + Linux VPS 反向代理 | 开箱支持。宿主使用 Seatbelt（`sandbox-exec`），VPS 运行 Nginx 与 SSH 转发 |
| macOS 本机 stdio | 支持具备 stdio MCP 和目录级沙盒的客户端 |
| Windows / Linux 本机宿主 | 沙箱与守护进程适配已列入路线图，欢迎贡献 PR |

## 安全红线

- 初始授权只给一个规范绝对路径，设为 `read_only`，关闭终端。变更写权限、终端或加入工作区前，由人确认范围。所有获准账号共用白名单。
- 将运行目录、配置、OAuth 下载和状态、SSH 与 Cloudflare 凭据放在所有工作区之外。账号标识、精确回调、授权码和密钥只在操作者本机的私密文件里核对。聊天、日志和 Git 只记脱敏状态。
- MCP 和 SSH 转发只监听回环。公网使用专用域名、HTTPS 和 MCP 自身的 OAuth。保留 SSH 主机密钥检查、Google 账号白名单、PKCE、精确回调和 Seatbelt。公网首次请求不能认领账号。
- 文件与命令输出会进入 Gemini 上下文。未确认账号和数据范围前，始终使用合成数据。涉及 DNS、现有基础设施、后台自启及卸载的改动都要给出精确清单和回退范围。

## 人与 Agent 的分工

| 阶段 | Agent 可执行 | 人手动完成或批准 |
| --- | --- | --- |
| 本机与隔离测试 | 查 macOS、Python、`uv`、Seatbelt。创建临时目录并运行测试 | 确认最终工作区、权限和可用客户端 |
| DNS | 提供拟新增记录与回滚，核验解析和证书 | 批准专用子域名和记录。需要登录时由人操作 DNS 控制台 |
| VPS Nginx / HTTPS | 生成并检查站点、证书与受限 SSH 配置。在明确获准后应用专用文件、验证并重载 | 确认服务器、主机密钥指纹、管理权限和重载窗口 |
| Cloudflare Tunnel（可选入口） | 准备单独的 tunnel 路由，核对回环目的地、域名和连通性 | 自己完成 Cloudflare 登录、选 zone 和授权，再批准 tunnel 和 DNS 变更 |
| Google Cloud OAuth | 检查服务端回调和客户端文件权限，启动绑定流程 | 创建专用 Web OAuth 客户端、下载到私密目录，选账号完成登录及同意 |
| Gemini Web / Mobile | 审核候选回调、核对 DCR 与 PKCE 流程和工具返回 | 在可用的连接器界面粘贴 HTTPS MCP URL，登录并同意。分别对网页和手机发起验收 |
| 后台运行与卸载 | 检查运行身份、端口和回退命令，执行已批准的范围 | 确认是否安装自启，是否删除状态和专用公网资源 |

## 从隔离验证到远程接入

1. 在源码目录运行以下检查。完整测试使用本机回环监听、合成身份、临时目录和锁定依赖。环境需要可用的 Python 3.14 和 `uv`，缓存不足时才显式允许下载。

   ```sh
   python3 scripts/install_local.py --check-sandbox
   uv run --frozen pytest
   python3 scripts/local_validate.py
   ```

   检查匿名 HTTP 拒绝、非白名单账号拒绝、OAuth 元数据、DCR、PKCE、令牌刷新和撤销。用合成文件检查 HTTP 15 个和 stdio 11 个工具、最小授权、越界拒绝、凭证路径拒绝和哈希写入保护。

2. 选择公网入口。默认路径按 [远程参考](docs/REMOTE_SETUP.md) 准备 macOS 运行目录以及 Linux VPS 的 Nginx、ACME 和受限 SSH 配置。先核对指纹和站点文件，再部署临时的 HTTP-01 站点、签发 HTTPS 证书、替换为正式站点，并检查 `nginx -t` 和 `sshd -t`。先启动隧道，再处理 OAuth。

3. 可选 Cloudflare Tunnel。已有本机 HTTP 运行目录时，可由人运行 `cloudflared tunnel login` 并在浏览器授权自己的 zone。明确批准后创建专用 named tunnel 和该域名的 CNAME，把入口指向 `http://127.0.0.1:18792`（以配置端口为准），使用公网域名作为 HTTP Host。保持 OAuth 路由与流式 MCP 请求可达。账户证书和 tunnel 凭据留在私密目录。当前准备脚本生成的是 VPS 方案，Cloudflare 路由需人工配置与独立验收。 [Cloudflare Tunnel 配置](https://developers.cloudflare.com/tunnel/features/locally-managed-tunnels/create-local-tunnel/)

4. 用户先创建一个供 **MCP 服务验证 Google 登录**的 Google Cloud Web OAuth 客户端，注册 `https://mcp.example.invalid/auth/callback`，域名换成实际入口。凭据文件存于宿主私密目录。安装后在本机运行 `setup owner`，用户亲自登录，程序核验后保存账号标识。

## Gemini Web 与 Mobile 的 OAuth

Web 和 Mobile/App 各有独立的客户端验收项。若两个端分别发起 OAuth 注册，则分别由 Gemini 走动态客户端注册（DCR）与 PKCE，两个连接器表单的 **Client ID 和 Client Secret 都留空**。Google Cloud Web 客户端的凭据供本机 MCP 服务使用。Google 当前文档描述的是在 Gemini 网页端添加自定义连接器，同账号手机 App 可使用该连接。手机若沿用网页的授权，记录为「复用账号连接」，无需人为创建第二组凭据。若手机界面提供独立绑定，则按下面的追加流程完成。 [Google OAuth](https://developers.google.com/connected-apps/mcp/oauth) · [Gemini 添加自定义连接器](https://support.google.com/gemini/answer/17209137)

```sh
runtime="$HOME/.local/share/gemini-web-mcp/remote"
"$runtime/setup" owner
"$runtime/setup" capture --timeout 300
"$runtime/setup" confirm-redirects --sha256 EXACT_CAPTURE_DIGEST
"$runtime/launch-http"
```

运行 `capture` 时，由人在 Gemini Web 填写实际的 HTTPS `/mcp` URL，保持高级字段空白。临时捕获服务会拒绝注册和工具调用，并写一份本机候选记录。核对候选来自刚才发起的连接、回调域为 Google 官方域、路径完整且无通配符。使用打印的 SHA-256 确认后，启动正式服务，在 Gemini 重试并完成授权。

第二个独立客户端或另一个账号有新回调时，保留隧道，暂停已确认的 HTTP 进程。新增 Google 账号先运行 `setup add-owner`，由对应用户登录。运行 `setup capture-additional --timeout 300`，在相应客户端重新发起注册链接。核对精确回调后运行 `setup add-redirects --sha256 EXACT_CAPTURE_DIGEST`，使用 `setup status` 确认原有回调数和新增变化，再恢复 HTTP。已批准的回调必须保留，新增只做精确追加。回调相同则继续使用已确认的值。重新验收所有仍在使用的连接。

## 验收并记录

- 隔离测试通过后，先在网页用 `@Gemini Web MCP` 列出合成目录并读回测试文本。用同账号在手机再做一次。若界面提供新的授权路径，按上一节追加回调后再验收。
- 核对只读目录拒绝写入和终端、越界路径被拒绝、未批准账号无法调用。只有在已明确批准的合成可写目录中，才测试创建、按哈希更新和读回。仅在明确授权终端时试 `/bin/pwd`。
- 重启服务后验证恢复，测试连接器撤销后旧授权失效。自动化测试与真实 Web、手机、后台启动分别记结果。用户确认后才加入真实项目。

## 故障排查

| 现象 | 检查 |
| --- | --- |
| App 找不到添加表单 | 核对账号资格和客户端。先在受支持的 Gemini 网页端添加，再在同账号手机验收 |
| 公网 404、502 或浏览器挑战 | 核对 DNS、TLS、MCP 与发现路由、Nginx Host、回环端口和隧道状态。遇到挑战时先检查专用主机策略 |
| 元数据正常但无法注册 | 核对 `registration_endpoint`、高级字段留空、精确回调与抓取模式。捕获模式的注册拒绝是预期行为 |
| `redirect_uri_mismatch` | 分别核对 Google Cloud 的 `/auth/callback` 和 Gemini 下游回调。追加流程保留已有值 |
| 授权提示过期，或上游返回 503 | 从 Gemini 重新发起授权，检查服务到 Google 的连接。授权码和同意表单均为一次性 |
| 工具看得到但读写失败 | 先查白名单、读写权限及 Seatbelt。登录自启后重新检查 macOS 隐私授权 |
| 读文件成功而终端不可用 | 核对工作区是否 `read_write` 且显式授予 terminal。stdio 只提供文件工具 |

## 彻底卸载

先在 Gemini 网页的 Connected Apps 中断开或移除所有对应连接，确认手机状态，并移除本机 stdio 连接。将启动中的手动 HTTP、SSH 或 `cloudflared` 前台进程用 Ctrl+C 停止。若安装过本项目的自启项，核实路径和内容后在 macOS 运行以下命令。删除运行目录会一并撤销本地注册、密钥和状态。

```sh
runtime="$HOME/.local/share/gemini-web-mcp/remote"
local_runtime="$HOME/.local/share/gemini-web-mcp/local"
agents="$HOME/Library/LaunchAgents"
# 只对本次确实安装的 plist 执行以下 bootout / rm。
launchctl bootout "gui/$(id -u)" "$agents/local.gemini-web-mcp.http.plist"
launchctl bootout "gui/$(id -u)" "$agents/local.gemini-web-mcp.tunnel.plist"
rm -f -- "$agents/local.gemini-web-mcp.http.plist" "$agents/local.gemini-web-mcp.tunnel.plist"
# 对照安装回执确认这两个路径后再删除。
rm -rf -- "$runtime" "$local_runtime"
```

VPS 先备份配置，按 [远程参考的回滚命令](docs/REMOTE_SETUP.md#vps-回滚) 移除本次独立站点、续期任务、SSH drop-in、证书及 relay 账号。删掉本次新增的 DNS 记录。使用 Cloudflare 时，在停止专用连接器、删除其 DNS 路由后可运行 `cloudflared tunnel delete gemini-web-mcp`（以实际专用 tunnel 名称为准），并删除对应私密凭据文件。最后撤销仅供本实例使用的 Google OAuth 客户端，清除下载副本，核验公网入口和本机监听均已关闭。

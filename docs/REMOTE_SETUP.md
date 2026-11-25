# 远程部署技术参考

[中文 README](../README.md) · [English README](../README.en.md) · [中文 Agent 指南](../AGENT_GUIDE.md) · [English Agent Guide](../AGENT_GUIDE.en.md)

Gemini Web / Mobile 经专用 HTTPS 域名进入 Linux VPS 的 Nginx。VPS 把请求转到回环端口，macOS 宿主主动建立的 SSH 隧道将流量转到宿主回环上的 MCP 服务。宿主执行文件、Git 和终端工具并保存 OAuth 状态。VPS 负责 HTTPS 和转发。部署示例使用保留域名 `mcp.example.invalid` 和文档 IP `192.0.2.10`，执行前请替换。

## 1. 准备宿主和部署文件

在 Google Cloud 里创建专用 Web OAuth 客户端，服务端回调填实际域名的 `https://mcp.example.invalid/auth/callback`。按 Google 控制台要求完成同意屏幕和测试用户设置。下载文件存进所有授权目录之外的私密位置。VPS SSH 主机密钥必须通过管理控制台或其他可信渠道核对，然后将对应的 `known_hosts` 记录放到专用文件里。不要把未验证的 `ssh-keyscan` 输出直接作为信任来源。

```sh
python3 scripts/install_local.py --check-sandbox
runtime="$HOME/.local/share/gemini-web-mcp/remote"
python3 scripts/prepare_remote.py \
  --destination "$runtime" \
  --google-client /absolute/path/to/private/google-client.json \
  --known-hosts /absolute/path/to/private/verified-hosts \
  --workspace /absolute/path/to/approved-project \
  --workspace-id demo-project --access read_only \
  --public-url https://mcp.example.invalid --relay-host 192.0.2.10
```

脚本只创建私密本机运行目录，生成专用 SSH 密钥和待审模板。`deployment-plan.json` 记录实际目标路径。保持 `deploy/`、回执和凭据在私密运行目录内。首次依赖缓存未填充时可加 `--allow-download`。终端必须同时指定 `--access read_write --terminal`。新增工作区由 [本机管理命令](../README.md#在本机管理工作区) 处理。

| Linux 部署参数 | 默认值 |
| --- | --- |
| `--nginx-bin` | `/usr/sbin/nginx` |
| `--nginx-site-dir` | `/etc/nginx/conf.d` |
| `--certbot-bin` | `/usr/bin/certbot` |
| `--acme-dir` | `/var/lib/gemini-mcp-acme` |
| `--relay-user` | `gemini-relay` |
| `--remote-port` | `28792`，VPS 回环 |

路径必须是可嵌入配置的绝对 Linux 路径。先检查 VPS 实际二进制路径、Nginx include 以及 SSH drop-in 配置。macOS 回环端口由运行目录的 `config.json` 指定，样例为 `18792`。

## 2. 经批准部署 Linux 入口

1. 确认 VPS 的 22、80、443 现有监听和管理方式，备份需要改动的配置，检查站点名、账号和回环端口是否占用。为独立子域名添加 A 或 AAAA 记录，解析到 VPS。保留现有公共端口和其他站点。
2. 建立专用、无交互 shell 的 relay 账号。只将 `deploy/authorized_keys` 安装到该账号的 `authorized_keys`，确保目录和文件归该账号所有，权限分别为 `0700`、`0600`。按部署清单放置 `90-gemini-relay.conf`，确认 OpenSSH 实际加载该 drop-in。运行 `sudo sshd -t` 后按发行版的服务管理方式重载 SSH。保留现有管理会话并用另一个会话确认管理登录仍正常。该账号只允许指定的回环反向转发。
3. 仅将 `nginx-acme.conf` 安装到部署清单中的新站点路径，按下文签发专用证书。取得证书后，将同一个站点文件替换为 `nginx-https.conf`，检查配置后重载。经核对可安装 `gemini-mcp-certbot.cron` 到本实例的独立续期路径。只把所需的公开 SSH key 和模板交给 VPS 管理员。
4. 在宿主运行 `"$runtime/launch-tunnel"`。在 VPS 确认转发绑定 `127.0.0.1:28792`，然后从外部验证 TLS 和发现元数据。引导与正式 HTTP 服务使用同一个回环端口，启动其中之一。

若使用自定义参数，请将这些命令中的路径换成部署清单里的值。在 VPS 使用自己的域名及 ACME 联系邮箱，先完成第 3 步的临时站点安装。

```sh
host=mcp.example.invalid
acme=/var/lib/gemini-mcp-acme
nginx=/usr/sbin/nginx
certbot=/usr/bin/certbot
contact=ops@example.invalid

sudo install -d -m 0755 "$acme/webroot"
sudo "$nginx" -t && sudo "$nginx" -s reload
sudo "$certbot" certonly --webroot -w "$acme/webroot" \
  --config-dir "$acme/config" --work-dir "$acme/work" --logs-dir "$acme/logs" \
  --cert-name "$host" -d "$host" --email "$contact" --agree-tos
# 将同一文件换为 nginx-https.conf 后再次检查并重载。
sudo "$nginx" -t && sudo "$nginx" -s reload
```

## 3. 绑定账号和精确回调

隧道保持运行，正式 HTTP 先停用。运行 `"$runtime/setup" owner` 并由人亲自完成 Google 登录。该操作核验签名、issuer、audience、state、PKCE 和 nonce。

运行 `"$runtime/setup" capture --timeout 300`，在 Gemini Web 填写实际的 HTTPS `/mcp` 地址，Client ID 和 Client Secret 留空。临时监听只捕获回调提案，工具请求始终拒绝。核对候选确实来自刚才发起的操作，使用程序输出的摘要执行 `"$runtime/setup" confirm-redirects --sha256 EXACT_CAPTURE_DIGEST`。

启动 `"$runtime/launch-http"`，回到 Gemini 完成新的授权流程。分别完成 Web、Mobile 工具验收和必要的回调追加。使用 `add-owner`、`capture-additional`、`add-redirects` 追加账号及新回调时保留既有条目。可选结构化排查参数 `--auth-audit-file` 仅写入工作区外的私密目录。操作细节见 [中文 Agent 指南](../AGENT_GUIDE.md) 或 [English Agent Guide](../AGENT_GUIDE.en.md)。

## 4. 可选登录自启

手动 HTTP 和隧道都通过真实授权验收后，才安装本实例生成的 `deploy/local.gemini-web-mcp.http.plist` 和 `deploy/local.gemini-web-mcp.tunnel.plist`。先停手动进程，核对两个目标路径未被占用。将经批准的文件放入当前用户的 `~/Library/LaunchAgents`，以 `launchctl bootstrap "gui/$(id -u)" /absolute/path/to/approved-agent.plist` 依次加载。运行 `"$runtime/workspace" status`。检查该启动身份的 macOS 文件访问、监听地址、公开元数据和工具边界。

宿主必须保持开机和联网。SSH 监督程序会退避重连，运行时阻止空闲睡眠。MacBook 合盖仍可能休眠。

## VPS 回滚

在撤销 Gemini 授权、停止本机 HTTP 与隧道后执行。先确认和备份本站点专用的文件、证书目录和账号。以下命令是默认参数示例。SSH 由主管理员按当前发行版的服务名重载。

```sh
host=mcp.example.invalid
acme=/var/lib/gemini-mcp-acme
relay=gemini-relay
sudo rm -f -- "/etc/nginx/conf.d/$host.conf" /etc/cron.d/gemini-mcp-certbot
sudo /usr/sbin/nginx -t && sudo /usr/sbin/nginx -s reload
sudo /usr/bin/certbot delete --cert-name "$host" \
  --config-dir "$acme/config" --work-dir "$acme/work" --logs-dir "$acme/logs"
sudo rm -f -- /etc/ssh/sshd_config.d/90-gemini-relay.conf
sudo sshd -t
# 验证并重载 SSH 后，确认是本次独立创建的 relay 账号再删除。
sudo userdel -r "$relay"
```

删除本次新增的 DNS 记录。若 ACME 目录只属于本实例，确认无引用并清理其残留文件。最后核验公共域名与本机服务均已停用。

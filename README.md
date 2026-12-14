[**中文（当前）**](README.md) · [English](README.en.md)

# Gemini Web MCP

让 Gemini 网页端和移动 App 通过 MCP 访问你明确授权的本地目录。模型在 Gemini Apps 中运行，使用该账号的 Gemini Apps 额度，可以独立于 IDE 使用。文件、Git 和终端操作在宿主机执行。工具返回的文件片段和命令输出会进入 Gemini 对话上下文。连接器是否可用取决于账号、地区和客户端。 [Gemini Apps 用量](https://support.google.com/gemini/answer/16275805) · [自定义连接器说明](https://support.google.com/gemini/answer/17209137)

[交给 AI Agent 配置](AGENT_GUIDE.md) · [远程接入技术参考](docs/REMOTE_SETUP.md) · [新 Mac 安装与迁移](docs/MACBOOK.md)

## 平台支持

| 场景 | 当前支持 |
| --- | --- |
| macOS 本机宿主 + Linux VPS 反向代理 | 开箱支持。VPS 提供 Nginx HTTPS 入口，Mac 通过 SSH 反向转发。HTTP 侧的文件、Git 和终端使用 macOS Seatbelt（`sandbox-exec`） |
| macOS 本机 stdio | 需要支持 stdio MCP 及目录级沙盒的客户端。提供文件工具 |
| Windows / Linux 本机宿主 | 沙箱与守护进程适配已列入路线图，欢迎贡献 PR |

## 架构

```text
Gemini Web / Mobile ── HTTPS + OAuth /mcp ──▶ Linux VPS（Nginx）
                                                    │
                                             VPS 回环转发端口
                                                    │
                                         SSH 反向隧道（Mac 发起）
                                                    │
                                             macOS 回环 MCP
                                                    │
                                          Seatbelt → 已授权目录

本机 MCP 客户端 ── stdio ──▶ 文件工具（继承客户端沙盒） ──▶ 已授权目录
```

HTTPS 入口复用 VPS 已有的公开端口。Mac 和 VPS 上的 MCP 转发端口均绑定 `127.0.0.1`，家庭路由器无需开入站端口。

## 部署入口

先准备 `uv`、macOS 宿主和一个只含合成文件的测试目录。远程接入按 [Agent 指南](AGENT_GUIDE.md) 或 [远程技术参考](docs/REMOTE_SETUP.md) 操作。先运行 `python3 scripts/install_local.py --check-sandbox` 验证 Seatbelt，再准备 DNS、VPS 和 OAuth。发布地址形如 `https://mcp.example.invalid/mcp`，实际部署时换成你有权管理的域名。

本机 stdio 可以直接安装。示例路径须换成已存在的规范绝对路径。

```sh
python3 scripts/install_local.py \
  --workspace /absolute/path/to/approved-project \
  --workspace-id demo-project --access read_only
```

将安装回执中的 `command` 填入本机客户端的 stdio MCP 设置，显示名用 **Gemini Web MCP**。在客户端的外层沙盒中仅授权这个工作区。安装器默认使用已缓存的锁定依赖，首次安装缺少缓存时可显式加 `--allow-download`。

## MCP 工具

有权限的账号可以发现 HTTP 的 16 个工具。stdio 注册其中 12 个文件工具。具体调用须满足工作区权限。

| 工具 | HTTP | stdio | 用途 |
| --- | --- | --- | --- |
| `list_workspaces` | ✓ | ✓ | 查看工作区 ID 与权限 |
| `list_directory` | ✓ | ✓ | 列出相对目录 |
| `read_file` | ✓ | ✓ | 按行读取文本，返回全文件 SHA-256 |
| `find_files` | ✓ | ✓ | 按文件名或通配符查找 |
| `search_text` | ✓ | ✓ | 字面或受限正则搜索，返回行号 |
| `inspect_notes` | ✓ | ✓ | 分页读取 Markdown frontmatter 和标题 |
| `read_files_batch` | ✓ | ✓ | 批量读取，最多 20 个文件 |
| `create_directory` | ✓ | ✓ | 在已存在的父目录下新建目录 |
| `write_file` | ✓ | ✓ | 创建文本或按已知 SHA-256 覆盖 |
| `preview_edit_file` | ✓ | ✓ | 只读预览精确替换，返回原文件和预期结果的 SHA-256 |
| `edit_file` | ✓ | ✓ | 校验 SHA-256 后，一次原子写入单处或同一文件的多处精确替换 |
| `delete_file` | ✓ | ✓ | 校验 SHA-256 后删除匹配的普通文件 |
| `git_status` | ✓ | — | 查看受支持仓库的分支和变更 |
| `git_diff` | ✓ | — | 查看暂存或未暂存的差异 |
| `git_log` | ✓ | — | 查看近期提交 |
| `run_terminal` | ✓ | — | 在显式授权的可写目录运行受限命令 |

同一文件可以提交最多 32 处替换。先调用 `preview_edit_file` 查看改动，再把同一组 `replacements` 和原文件 `sha256` 作为 `expected_sha256` 交给 `edit_file`。每处原文必须在原文件中唯一匹配且互不重叠。提交须有目录写权限，并遵循客户端的写入确认。

## 在本机管理工作区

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

`list` 查看白名单，`status` 查看回环监听及隧道状态。新增默认只读。改动后运行 `reload`，也可给 `add`、`update`、`remove` 加 `--reload`，以重载已核验的 HTTP 服务。所有已授权账号共用同一份工作区白名单，配置必须至少保留一个工作区。

关闭终端的 JavaScript 工作区可用 `"$workspace" update reference --exclude-node-modules` 排除各层的 `node_modules`。预检会跳过这些子树，HTTP 文件和 Git 工具也会阻止访问。`--no-exclude-node-modules` 恢复原行为。

同一 MCP 进程内，对同一工作区的文件、Git 和终端调用按到达顺序执行。不同工作区可以并行。每个工作区最多允许 16 个请求分别等待 30 秒。排队时间与工具执行时限分别计算。

## 安全设计

- 拒绝整个主目录、系统和凭证目录、符号链接根、重叠工作区，以及与控制面双向重叠的目录。运行副本、配置、凭据和 OAuth 状态在工作区之外。
- HTTP 需要 OAuth、PKCE 和本机预绑的 Google 账号，动态注册只接受精确确认的回调。OAuth 状态加密保存在宿主机。
- HTTP 文件、Git 和终端在 Seatbelt 中执行。Git 工具只读。终端默认关闭，开启后仍禁止网络，隔离进程与文件权限。部分依赖 `posix_spawn` 的工具链会失败。stdio 继承客户端沙盒。
- 文件工具拒绝越界路径、符号链接跳转、硬链接和跨卷访问，为覆盖和删除校验 SHA-256。宿主系统与本机用户属于信任边界。

## 测试与分发

```sh
uv run --frozen pytest
uv build
python3 scripts/export_bundle.py
```

完整集成测试需 macOS 和 Seatbelt，以临时目录、回环网络和合成身份进行。源文件包写入 `dist/gemini-web-mcp-source.tar.gz`，包含 SHA-256 清单。许可证为 [MIT](LICENSE)。

## 复制给你的 AI Agent

> 请阅读本仓库的 AGENT_GUIDE.md，和我一起部署 Gemini Web MCP。先检查宿主平台、uv、Seatbelt 与可用入口，用合成目录跑隔离验收。列出你需要我确认的工作区绝对路径及权限、DNS、VPS 或 Cloudflare 改动。先保留只读和终端关闭。我自己处理登录和授权，你只记录测试结果与脱敏错误。分别验收 Gemini 网页端和手机端，最后给我部署清单和回滚步骤。

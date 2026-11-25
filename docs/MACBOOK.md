# 新 Mac 安装与迁移

[中文 README](../README.md) · [English README](../README.en.md) · [中文 Agent 指南](../AGENT_GUIDE.md) · [English Agent Guide](../AGENT_GUIDE.en.md)

在新 Mac 上使用干净的源码包和新建的私密运行目录。为这台电脑选择单独批准的实际项目。建议先在合成目录上验收。

## 获取源码

在信任的源码目录生成可移植包，或直接获取正式发布的源码。

```sh
python3 scripts/export_bundle.py
```

导出文件为 `dist/gemini-web-mcp-source.tar.gz`。它包含源码、锁文件、说明和 `MANIFEST.sha256`。在新 Mac 上解压到空目录并验证清单。

```sh
mkdir extracted
tar -xzf gemini-web-mcp-source.tar.gz -C extracted
cd extracted
shasum -a 256 -c MANIFEST.sha256
```

保持实际配置、OAuth 状态、SSH 私钥和虚拟环境留在各自的宿主上。若需要同时访问两台电脑，分别分配工作区、私密运行目录、HTTPS 域名、SSH 身份和 VPS 回环端口。

## 本机 stdio

安装 `uv` 后，在源码目录执行。用该机器上的工作区绝对路径替换占位路径。缓存为空时可显式添加 `--allow-download`。

```sh
python3 scripts/install_local.py \
  --destination "$HOME/.local/share/gemini-web-mcp/local" \
  --workspace /absolute/path/to/approved-project \
  --workspace-id demo-project \
  --access read_only
```

在支持 stdio MCP 的本机客户端新建 **Gemini Web MCP**，启动命令用安装回执的 `command`。客户端外层沙盒仅开放这个项目。验证合成文件列目录、读取和越界拒绝。若实际需要写入，在下一次安装前由人确认 `read_write` 授权。stdio 提供文件工具，远程 HTTP 提供 Git 和可选终端。

## 远程访问

运行 `python3 scripts/install_local.py --check-sandbox`，确认这台 Mac 可启动 Seatbelt。按 [远程部署技术参考](REMOTE_SETUP.md) 准备一个新的 HTTP 运行目录、入口和 OAuth 连接。使用 [Agent 指南](../AGENT_GUIDE.md) 的合成数据和真实客户端测试逐项验收。合盖和睡眠会影响远程可用性，启用登录自启后需用实际启动身份再检查权限。

停用流程见 [中文 Agent 指南](../AGENT_GUIDE.md#彻底卸载) 或 [English Agent Guide](../AGENT_GUIDE.en.md#uninstall)。

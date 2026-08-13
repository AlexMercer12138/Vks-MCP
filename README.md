# VksMcpServer

基于 vks 的 Verilog 开发与调试 MCP 服务器，提供语法检查、编译、仿真及第三方仿真器交叉验证功能。

## 安装依赖

```bash
pip install -r requirements.txt
```

## 托管 vks CLI

VksMcpServer 目前仅在 Windows x64 上自动托管 vks CLI。第一次启动 MCP
服务器时会下载并安装 `tools/vks.exe`，后续启动会自动检查更新。VeriSim
源码仓库虽然是私有仓库，但发布后的 CLI 文件由公开的 Vks-MCP Release
提供，使用者不需要访问 VeriSim 仓库。

更新器通过公开的 GitHub Releases API 枚举发布记录，并按三段数字版本选择最高的
`cli-vMAJOR.MINOR.PATCH`。候选 Release 必须不是草稿或预发布、已启用 immutable，
并且只包含 `manifest.json` 和 `vks-win-x64.exe` 两个约定资产。更新检查不依赖仓库的
GitHub `latest` 指针；任何名称看似 CLI Release 但不满足上述契约的记录都会使本次
更新失败，而不会静默回退到更旧版本。

需要禁用网络检查时，将 `VKS_AUTO_UPDATE` 设置为 `0`。如果 `VKS_PATH`
指向不同于项目内 `tools/vks.exe` 的自定义可执行文件，则该文件视为外部安装，
不会由 VksMcpServer 更新。更新失败或离线时，只要已有 CLI 仍然可用，MCP
服务器就会继续使用旧版本；所有更新警告仅写入 stderr，不会干扰 MCP 的 stdio
通信。

下方客户端配置继续将 `VKS_PATH` 指向项目内的 `tools/vks.exe`，因此会使用上述
自动托管流程。

## 生成配置

运行以下命令自动生成当前路径的 MCP 配置（vks 路径指向 `tools/vks.exe`）：

```bash
python generate_config.py
```

也可将配置写入文件：

```bash
python generate_config.py -o mcp_config.json
```

## 一键安装到各 Agent

> 以下命令中的路径基于当前项目位置 `d:/Development/skills/VksMcpServer`，如项目路径不同请自行替换。

### Claude Code

```bash
claude mcp add -s user -e VKS_PATH=d:/Development/skills/VksMcpServer/tools/vks.exe vks -- python d:/Development/skills/VksMcpServer/server.py
```

### Codex

Codex 使用 TOML 配置文件 `~/.codex/config.toml`，添加以下内容：

```toml
[mcp_servers.vks]
command = "python"
args = ["d:/Development/skills/VksMcpServer/server.py"]
env = { "VKS_PATH" = "d:/Development/skills/VksMcpServer/tools/vks.exe" }
```

### OpenClaw

```bash
openclaw mcp set vks '{"command":"python","args":["d:/Development/skills/VksMcpServer/server.py"],"env":{"VKS_PATH":"d:/Development/skills/VksMcpServer/tools/vks.exe"}}'
```

### Cline

通过 Cline 面板 → MCP Servers → Configure 打开配置文件，添加：

```json
{
  "mcpServers": {
    "vks": {
      "command": "python",
      "args": ["d:/Development/skills/VksMcpServer/server.py"],
      "env": {
        "VKS_PATH": "d:/Development/skills/VksMcpServer/tools/vks.exe"
      },
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

### Cursor

将以下内容写入 `~/.cursor/mcp.json`（或项目根目录 `.cursor/mcp.json`）：

```json
{
  "mcpServers": {
    "vks": {
      "command": "python",
      "args": ["d:/Development/skills/VksMcpServer/server.py"],
      "env": {
        "VKS_PATH": "d:/Development/skills/VksMcpServer/tools/vks.exe"
      }
    }
  }
}
```

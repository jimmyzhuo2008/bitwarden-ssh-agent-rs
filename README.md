# Bitwarden SSH Agent (Rust)

轻量级、跨平台的 Bitwarden SSH Agent 桌面客户端，使用 Rust 编写，支持 Windows、macOS 与 Linux。直接从 Bitwarden 官方云端或自建服务（如 Vaultwarden）零知识同步 SSH 密钥，并通过原生 OpenSSH Agent 协议向 `ssh`、`git`、`scp`、`sftp` 等客户端提供签名服务。

## 核心特性

- **零知识本地解密**：支持 PBKDF2-SHA256 与 Argon2id 主密钥派生，本地完成 HKDF 密钥扩展、AES-256-CBC + HMAC-SHA256（type-2）及组织密钥 RSA-OAEP 解密。
- **完整登录方式**：支持主密码登录（含 TOTP / 邮箱两步验证及新设备邮箱 OTP 验证）与 Personal API Key 登录（适用于开启 Passkey / WebAuthn / SSO 的账号）。
- **无头后台守护进程 + 按需 UI**：常驻进程仅运行系统托盘、本地 IPC 与 SSH Agent 监听，主控制面板与签名确认弹窗按需启动独立子进程渲染，关闭窗口即释放 GPU/UI 内存。
- **响应式双语界面**：内置简体中文与 English 界面切换，支持浅色 / 深色与跟随系统主题，采用窄窗口自适应布局与一键复制公钥、内联编辑路由规则、路由匹配测试等交互工具。
- **目标主机密钥路由**：自动探测发起请求的 `ssh` / `scp` / `sftp` 进程的活跃 TCP 目标 IP/端口与命令行主机名，按规则返回唯一匹配的密钥，无需修改 `~/.ssh/config` 即可避免多台服务器之间的密钥轮询。
- **精细化审批与访问控制**：支持「每次询问」「本次会话记住」「自动批准」「默认拒绝」四种审批模式，以及基于密钥指纹/名称、客户端进程名、目标主机的通配符黑白名单与签名审计日志。
- **只读 MCP 服务（AI Agent 集成）**：通过 `stdio` 提供 Model Context Protocol 服务，允许 AI Agent 查询代理状态、列出可用 SSH 公钥，私钥永不暴露，签名仍受本地审批策略控制。

## 安全设计

1. **零知识与内存清零**：所有主密钥、对称密钥、API 凭据、访问令牌、2FA/OTP 缓冲、密码输入以及解密出的 PKCS#8 DER / 明文私钥均使用 `zeroize` / `Zeroizing` 托管；锁定保险库、登出、退出或 UI 窗口关闭时自动清零敏感内存。
2. **强制认证加密**：仅接受带 HMAC-SHA256 校验的 type-2 对称密文与无未校验附加段的 RSA-OAEP 密文，并使用恒定时间比较校验 MAC；对 KDF 迭代次数与内存参数设置安全上限，防止恶意服务端参数导致拒绝服务。
3. **HTTP 与传输安全校验**：非本地环回地址（`localhost` / `127.0.0.1` / `[::1]`）强制要求 HTTPS；禁用 HTTP 自动重定向（`max_redirects(0)`）以防止凭据或 `Bearer` 令牌泄露；禁止服务端 URL 中出现空白、控制字符、反斜杠 `\`、用户信息 `@`、查询参数 `?` 与片段 `#`；对 Token `expires_in` 有效期进行 `[30s, 30d]` 边界钳位，串行化 Vault 同步以避免并发会话竞态。
4. **本地端点与配置隔离**：
   - **Windows**：Named Pipe 显式配置仅限当前用户 SID 访问的 DACL（`OwnerOnlySecurity`）并启用 `PIPE_REJECT_REMOTE_CLIENTS`，拒绝其他用户与远程网络访问。
   - **macOS / Linux**：在 `0700` 私有目录中创建 `0600` 权限的 Unix Domain Socket，通过 `SO_PEERCRED` / `getpeereid` 校验对端 UID 与当前用户一致，并为 IPC 连接设置读写超时以防客户端阻塞。
   - **配置原子持久化**：全平台采用「临时文件写入 + `sync_all` 落盘 + 原子重命名替换」写入 `config.json`（Unix 下强制目录 `0700` 与文件 `0600`），避免崩溃损坏配置文件。
5. **只读代理与边界防护**：SSH Agent 拒绝任何添加、删除或外部锁定等变更请求；所有本地 IPC、HTTP 响应与 MCP 行读取均设置严格的长度上限与并发连接数限制；对来自服务端错误提示、远端名称或进程信息的展示文本过滤控制字符与双向文本控制符（BiDi）。
6. **公钥真实性**：同步密钥时始终从本地解密后的私钥直接推导公钥与 SHA256 指纹，不信任服务端附带的明文或未校验元数据。

## 安装与编译

### 方式一：下载预编译版本（GitHub Releases / GitHub Actions Artifacts）

仓库内置两条自动化构建流水线，产物均按平台与架构分类提供：

| 平台 | Rust Target | 发布包文件名 | Actions Artifact 名称 |
| --- | --- | --- | --- |
| Windows (x86_64) | `x86_64-pc-windows-msvc` | `bw-ssh-agent-windows-x86_64.zip` | `bw-ssh-agent-windows-x86_64` |
| macOS (Apple Silicon) | `aarch64-apple-darwin` | `bw-ssh-agent-macos-aarch64.tar.gz` | `bw-ssh-agent-macos-aarch64` |
| macOS (Intel) | `x86_64-apple-darwin` | `bw-ssh-agent-macos-x86_64.tar.gz` | `bw-ssh-agent-macos-x86_64` |
| Linux (x86_64) | `x86_64-unknown-linux-gnu` | `bw-ssh-agent-linux-x86_64.tar.gz` | `bw-ssh-agent-linux-x86_64` |

- **正式发布版（GitHub Releases）**：推送 `v*` 标签或手动触发 `Release` 工作流后，可在项目的 **Releases** 页面下载对应平台压缩包与统一的 `SHA256SUMS.txt`。
- **最新构建产物（GitHub Actions Artifacts）**：每次向 `main` 分支 `push`、提交 PR 或手动触发 `CI` 工作流后，构建完成后会在对应工作流运行详情页的 **Artifacts** 区域按平台自动上传以上 4 个构建产物（内含对应平台压缩包及 `SHA256SUMS.txt`）。

校验并解压示例（以 Linux / macOS 为例）：

```bash
sha256sum -c SHA256SUMS.txt        # macOS 可使用 shasum -a 256 -c SHA256SUMS.txt
tar -xzf bw-ssh-agent-*.tar.gz
chmod +x bw-ssh-agent
# macOS 若提示“无法验证开发者”，可执行：
# xattr -d com.apple.quarantine ./bw-ssh-agent
```

### 方式二：从源码编译

确保已安装 Rust 稳定版工具链（1.85+，支持 Edition 2024）。

- **Linux（Ubuntu / Debian）额外系统依赖**：

```bash
sudo apt-get update
sudo apt-get install -y \
  pkg-config libgtk-3-dev libxcb-render0-dev libxcb-shape0-dev \
  libxcb-xfixes0-dev libxkbcommon-dev libwayland-dev \
  libgl1-mesa-dev libfontconfig1-dev
```

- **编译发布版本**：

```bash
cargo build --release --locked
```

编译产物位于 `target/release/bw-ssh-agent`（Windows 为 `target\release\bw-ssh-agent.exe`）。

## 快速开始

### 1. 启动后台代理并打开控制面板

```bash
bw-ssh-agent --open
```

直接运行 `bw-ssh-agent`（不带参数）则会静默启动后台守护进程与系统托盘图标；如果守护进程已在运行，再次运行会直接唤起或聚焦主控制面板。

### 2. 登录 Bitwarden

在主控制面板中选择以下任一方式登录：

- **邮箱 + 主密码**：支持官方云端（`vault.bitwarden.com` / `vault.bitwarden.eu`）及自建 Bitwarden / Vaultwarden 服务；若账号开启了两步验证或触发新设备邮箱验证，界面会自动弹出对应输入框。
- **Personal API Key**：在 Bitwarden Web 端「账号设置 -> 安全 -> 密钥」获取 `Client ID` 与 `Client Secret`，配合本地解密用的主密码登录。

### 3. 配置 OpenSSH 客户端

- **Windows**：
  - 默认监听命名管道 `\\.\pipe\openssh-ssh-agent`，Windows 原生 OpenSSH 客户端可自动识别，无需额外环境变量。
  - 若系统自带的 `OpenSSH Authentication Agent`（`ssh-agent`）服务占用了默认管道，可停止该系统服务，或在控制面板「设置」中切换为独立管道 `bw-ssh-agent` 并设置环境变量：

```powershell
$env:SSH_AUTH_SOCK = "\\.\pipe\bw-ssh-agent"
```

- **macOS / Linux**：
  - 默认在私有运行时目录创建 `agent.sock`，可在主控制面板概览页点击「复制环境变量」并在 shell 中导出：

```bash
export SSH_AUTH_SOCK="<界面显示的 socket 路径>"
```

验证代理可用性：

```bash
ssh-add -L
```

## 目标主机密钥路由

开启「主机路由」后，当 `ssh`、`scp` 或 `sftp` 向 Agent 请求公钥列表时，程序会自动读取对端进程的活跃 TCP 连接与命令行目标参数，并按以下优先级匹配规则（数字越小优先级越高）：

`IP:端口 > IP > CIDR 网段 > 主机名:端口 > 主机名 / SSH 别名 > 通配符 (*)`

- 支持多目标分隔（逗号、分号或空格）、IPv4 / IPv6、IPv4 映射的 IPv6 地址以及 CIDR 子网（如 `10.0.1.0/24`）。
- 同一最高优先级命中多条规则时，返回所有匹配密钥（自动去重）。
- `ssh-add -L` 或同时存在多个不同远端 IP 连接的进程（如多标签 GUI 客户端）会自动返回全部密钥。
- 未命中任何规则时，可在「策略与路由 -> 主机路由」中配置回退策略为「返回全部密钥」或「排除已绑定密钥」。

## 审批策略与黑白名单

每次 SSH 签名请求均严格按以下顺序评估：

`保险库锁定或代理暂停（直接拒绝） > 黑名单（直接拒绝） > 白名单（直接放行） > 审批模式`

审批模式支持：

1. **每次询问**：弹出右下角确认卡片（支持 `Enter` 批准、`Esc` 拒绝，以及一键加入白名单或拉黑主机）。
2. **本次会话记住**：在设定的 TTL 有效期内对相同密钥指纹与客户端进程自动放行。
3. **自动批准**：除黑名单外全部放行。
4. **默认拒绝**：仅放行白名单内的请求。

## MCP 服务集成

在 AI Agent 客户端（如支持 `mcpServers` stdio 配置的编辑器或助手）中添加如下配置（将路径替换为实际可执行文件路径）：

```json
{
  "mcpServers": {
    "bw-ssh-agent": {
      "command": "/path/to/bw-ssh-agent",
      "args": ["mcp"]
    }
  }
}
```

也可以直接在控制面板「设置 -> MCP 服务」中一键复制 JSON 配置或启动命令。

提供的只读工具：

- `get_agent_status`：查询后台守护进程、MCP 开关、保险库锁定状态、代理暂停状态、监听端点与密钥数量。
- `list_ssh_keys`：按关键词或密钥类型过滤并列出所有可用 SSH 密钥及其 OpenSSH 公钥。
- `get_ssh_public_key`：按 `id`、`name` 或 `fingerprint` 查询单个 SSH 公钥详情。

## 命令行参数

- `bw-ssh-agent`：启动后台守护进程与系统托盘（若已运行则聚焦主窗口）。
- `bw-ssh-agent --open`：启动守护进程后立即打开主控制面板。
- `bw-ssh-agent mcp` / `bw-ssh-agent --mcp`：以 stdio 模式运行只读 MCP 服务器。
- `bw-ssh-agent --ui main`：内部子进程模式，启动主控制面板。
- `bw-ssh-agent --ui approve --request-id <ID>`：内部子进程模式，启动指定请求的签名确认弹窗。

## 项目结构

项目采用严格的前后端分层 Cargo Workspace 架构，确保后端安全、密码学与代理核心代码可独立审计（后端 crate 不包含任何 GUI / 托盘 / 窗口系统依赖，前端 crate 不包含任何私钥、解密或 Bitwarden API 依赖）：

```text
src/
└── main.rs                  程序入口、CLI 解析与前后端依赖注入装配

crates/shared/src/           共享契约层（数据模型、策略/路由纯引擎、IPC 协议、局部传输）
├── lib.rs
├── models.rs                核心数据模型、快照结构与端点格式化
├── config.rs                本地配置持久化与安全边界校验
├── policy.rs                签名请求策略评估引擎
├── routing.rs               目标主机密钥路由匹配引擎
├── transport.rs             跨平台私有本地传输（Owner-only Named Pipe / 0600 Unix Socket）
├── ports.rs                 前后端解耦端口 trait（DaemonUiPort / DaemonControlPort）
├── mcp_config.rs            MCP 客户端配置 JSON 与命令生成辅助
└── ipc/                     本地 IPC 地址解析、协议定义与客户端

crates/backend/src/            可独立审计的无头后端层（零 GUI/托盘依赖）
├── lib.rs
├── bitwarden/
│   ├── mod.rs               服务端点解析与 HTTPS 安全校验
│   ├── crypto.rs            PBKDF2 / Argon2id / HKDF / AES-CBC-HMAC / RSA-OAEP 解密
│   └── api.rs               Bitwarden Identity & Vault API 客户端
├── agent/
│   ├── mod.rs               SSH Agent 端点类型导出
│   ├── protocol.rs          OpenSSH Agent 二进制协议编解码
│   ├── server.rs            只读 SSH Agent 服务端
│   ├── signer.rs            RSA / Ed25519 / ECDSA OpenSSH 签名器
│   └── peer_context.rs      跨平台对端进程 TCP 端点与命令行目标探测
├── daemon/
│   ├── mod.rs               守护进程核心状态机与审批队列（通过 DaemonUiPort 通知前端）
│   └── sync.rs              后台定时同步调度器
├── ipc_server.rs            有界 IPC 服务端
└── mcp.rs                   只读 JSON-RPC 2.0 MCP stdio 服务端

crates/frontend/src/           桌面前端层（仅通过 IPC 与端口 trait 与后端通信）
├── lib.rs
├── i18n.rs                  中英文界面文案
├── tray/
│   ├── mod.rs               系统托盘图标与菜单渲染
│   ├── event_loop.rs        无头系统托盘事件循环
│   └── host.rs              UI 子进程启动与窗口管理（实现 DaemonUiPort）
└── ui/
    ├── mod.rs               通用 UI 组件与图标渲染
    ├── layout.rs            响应式 Flexible 布局原语
    ├── theme.rs             浅色/深色主题配置
    ├── positioning.rs       右下角弹窗工作区定位
    ├── approve_popup.rs     签名确认弹窗
    └── main_window/         主控制面板各标签页模块
```

## 开发与测试

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test -p bw-ssh-agent-backend
cargo build --release --locked
```

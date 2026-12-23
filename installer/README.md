# agy-usage-installer

Windows x64 一键安装 Antigravity 家庭组用量插件 (`agy-usage`) 的零依赖安装器，默认从 GitHub Releases 下载并强制进行 SHA-256 校验，可选配置自定义镜像源。

- 开源仓库：<https://github.com/RprPayador/agy-family-usage>
- 官方发布页：<https://github.com/RprPayador/agy-family-usage/releases>

## 快速安装（Windows PowerShell）

### 方式一：npx 一键安装（需要 Node.js >= 18）

```powershell
npx --yes agy-usage-installer
```

带邀请串直接加入：

```powershell
npx --yes agy-usage-installer --invite "https://server/#<邀请码>"
```

### 方式二：PowerShell 一行脚本（免 Node.js）

```powershell
irm https://github.com/RprPayador/agy-family-usage/releases/latest/download/install.ps1 | iex
```

带邀请串一步完成安装与加入：

```powershell
& ([scriptblock]::Create((irm https://github.com/RprPayador/agy-family-usage/releases/latest/download/install.ps1))) -Invite "https://server/#<邀请码>"
```

### 方式三：使用可选自定义镜像（例如管理员提供的加速地址）

```powershell
npx --yes agy-usage-installer --mirror "https://mirror.example.com/agy-usage" --invite "https://server/#<邀请码>"
```

或通过环境变量指定：

```powershell
$env:AGY_USAGE_MIRROR_URL = "https://mirror.example.com/agy-usage"
npx --yes agy-usage-installer
```

## 常用参数

| 参数（Node CLI） | PowerShell 参数 | 说明 |
| --- | --- | --- |
| `--invite "<完整邀请串>"` | `-Invite "<完整邀请串>"` | 安装完成后自动调用 `agy-usage.exe join` 加入家庭组 |
| `--source auto\|github\|mirror` | `-Source auto\|github\|mirror` | 下载源策略，默认 `auto`（默认 GitHub Release；若配置 `--mirror` 则优先镜像并自动回退 GitHub） |
| `--version 0.4.15` | `-Version 0.4.15` | 指定插件版本，默认 `0.4.15` |
| `--mirror <URL>` | `-Mirror <URL>` | 可选自定义镜像基地址（也可通过环境变量 `AGY_USAGE_MIRROR_URL` 指定） |
| `--dir <目标目录>` | `-Dir <目标目录>` | 插件解压目录，默认 `%LOCALAPPDATA%\agy-usage-plugin\agy-usage` |
| `--scope cli,desktop` | `-Scope cli,desktop` | 上报范围，默认 `cli,desktop` |
| `--no-history` | `-NoHistory` | 关闭 7 天历史回填（默认开启，由邀请策略控制是否允许） |
| `--no-join` | `-NoJoin` | 仅安装插件，不询问也不执行加入 |
| `--dry-run` | `-DryRun` | 仅实测下载、SHA-256 校验与环境检测，不修改本机插件与授权 |

> PowerShell 脚本同时兼容 GNU 风格参数（如 `--dry-run`、`--invite`、`--mirror`）。

## 安全与校验说明

- **仅支持 Windows x64**：在非 Windows x64 环境运行会直接提示并退出。
- **强制 SHA-256 校验**：所有下载的压缩包在解压前都会比对受信任 SHA-256 摘要，校验不符将立即删除临时文件并拒绝安装。
- **官方签名完整性验证**：`0.4.6+` 插件内置 Ed25519 签名的 `manifest.json` 并在运行期上报二进制与清单完整性。请勿手动修改插件文件；如有需求或问题欢迎到 [GitHub Issues / PR](https://github.com/RprPayador/agy-family-usage) 反馈。
- **零第三方依赖**：Node.js CLI 仅使用 Node 18+ 内置模块。

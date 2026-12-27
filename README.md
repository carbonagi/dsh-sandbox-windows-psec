# dsh-sandbox-windows-psec

**简体中文** | [English](./README.en.md)

面向 [DeepSeek Harness (`dsh`)](https://github.com/deepseek-ai/deepseek-harness) 的 Windows 11 原生 **Process Security Environment（PSEC）** 沙箱插件。

## 核心特性

- **不改文件权限**：直接依托 Windows 11 原生沙箱在内核层做隔离，不会修改工作区或系统上任何目录的 NTFS 权限，也不会留下残留权限记录。
- **防写入与防逃逸**：在内核层拦住越界写入、删除、跨目录移动，以及通过目录联接点绕过工作区边界的逃逸行为，同时支持额外可写目录配置。
- **默认收紧文件读取**：默认只允许访问工作区、系统目录和运行工具所需路径，挡住对用户目录下 `.ssh`、凭据和其他项目的越权读取；如需放宽也可按配置切回。
- **开箱兼容 `dsh` 行为**：默认保持联网、不限制常见桌面与终端组件，日常运行 PowerShell、Node 等工具无额外门槛；需要断网或进一步收紧时可通过配置一键开启。

## 环境要求

- Windows 11（需系统支持原生 PSEC）
- Node.js >= 22.13.0
- DeepSeek Harness (`dsh`) >= `0.4.0-alpha.1`
- 从源码编译：Visual Studio Build Tools（支持 MSVC C++23）、CMake >= 3.20

## 在 DeepSeek Harness 中安装

将本插件添加到目标 `dsh` profile：

```powershell
dsh plugin --profile <profile-name> add <dsh-sandbox-windows-psec 路径>
```

检查当前 profile 生效配置（应可见 `id: sandbox` 为 `disabled: true`，且 `id: sandbox-windows-psec` 已启用）：

```powershell
dsh --profile <profile-name> --dump-config
```

卸载插件并自动恢复官方 `@deepseek-ai/dsh-sandbox-local`：

```powershell
dsh plugin --profile <profile-name> remove dsh-sandbox-windows-psec
```

## 配置项

| 配置项 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `readIsolation` | `'strict' \| 'host-read'` | `'strict'` | `'strict'` 仅允许读取系统、工具链、DeepSeek Harness 主运行时与工作区目录；`'host-read'` 额外授予 `%USERPROFILE%` 只读权限。 |
| `networkAccess` | `'allow' \| 'deny'` | `'allow'` | 控制沙箱内是否允许访问网络。 |
| `extraReadOnlyPaths` | `string[]` | `[]` | 额外授予只读权限的宿主机路径列表。 |
| `deniedPaths` | `string[]` | `[]` | 显式禁止读写访问的路径列表。 |
| `uiRestrictions` | `number` | `0` | 可选的 `JOB_OBJECT_UILIMIT_*` 限制位掩码。 |
| `disallowWin32kSystemCalls` | `boolean` | `false` | 可选的 Win32k 系统调用禁用开关。 |

## 实现说明

- **沙箱内核接口**：通过 C++23 原生扩展调用 `processmodel.dll` 的 `CreateProcessSecurityEnvironment` 与 `PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT`，向 `dsh` 报告 `enforcement: 'full'`，不做旧版受限令牌或 ACL 回退。
- **只读白名单推导**：`readIsolation: 'strict'` 模式下自动收集 `%SystemRoot%`、`%ProgramFiles%`、`%ProgramFiles(x86)%`、`%ProgramData%`、`argv[0]` 与 `PATH` 中的工具链目录，以及已存在的 DeepSeek Harness 主运行时目录（`<DSH_HOME>\dsh-runtimes\dsh-primary-runtime` 与 `DSH_PRIMARY_RUNTIME`，不放开 `<DSH_HOME>` 本身），并解析符号链接/联接点真实目标，同时在 `workspace-write` 模式下剔除与可写列表重复的路径，避免 PSEC 降级为只读。
- **插件替换机制**：通过 `dsh.bundle` 中的 `cordis.patch.yml` 禁用官方的 `id: sandbox`（`@deepseek-ai/dsh-sandbox-local`）并挂载 `id: sandbox-windows-psec`。
- **控制管道透传**：兼容 `DSH_SUBPROCESS_CONTROL=pipe` 协议，在隔离进程内重建 FD 7 双工控制管道并保持子进程退出时的干净 EOF。

## 开发与测试

```powershell
pnpm install
pnpm run build
pnpm run typecheck
pnpm test
```

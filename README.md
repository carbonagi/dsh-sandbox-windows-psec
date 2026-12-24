# dsh-sandbox-windows-psec

**简体中文** | [English](./README.en.md)

面向 [DeepSeek Harness (`dsh`)](https://github.com/deepseek-ai/deepseek-harness) 的 Windows 11 原生 **Process Security Environment（PSEC）** 沙箱插件。

通过 `dsh.bundle`（`cordis.patch.yml`）无缝替换官方沙箱插件 `@deepseek-ai/dsh-sandbox-local`，全程无需修改任何 `dsh` 源码。禁用或卸载本插件后，官方内置沙箱自动恢复。

## 核心特性

- **Windows 11 原生 PSEC（`processmodel.dll`）**：基于 `CreateProcessSecurityEnvironment` 与 `PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT` 实现内核级文件系统隔离，**全程不修改任何 NTFS DACL**，不做旧版受限令牌/ACL 回退。
- **完整隔离级别（`enforcement: 'full'`）**：在内核层拦截未授权写入、重解析点/联接点（Junction）逃逸及跨边界移动/删除，完整支持 `additionalWritableRoots`。
- **默认严格读取隔离（`readIsolation: 'strict'`）**：默认仅向只读白名单授予系统目录（`%SystemRoot%`、`%ProgramFiles%`、`%ProgramFiles(x86)%`、`%ProgramData%`）、`argv[0]` 与 `PATH` 工具链目录（自动解析符号链接/联接点真实目标）、`workspaceRoot` 及用户显式配置的 `extraReadOnlyPaths`，拦截对 `%USERPROFILE%` 下敏感文件（如 `.ssh`、凭据、其他项目）的读取。如需开放用户目录只读，可切换为 `readIsolation: 'host-read'`。
- **与 `dsh` 一致的网络与 GUI 默认策略**：默认 `networkAccess: 'allow'` 且不限制 Win32k/UI（`disallowWin32kSystemCalls: false`、`uiRestrictions: 0`），与 `dsh` 官方沙箱行为保持一致，同时保留配置项按需收紧（例如断网 `networkAccess: 'deny'`）。
- **FD 7 控制管道透传**：完整支持 `DSH_SUBPROCESS_CONTROL=pipe`，可在 PSEC 隔离环境下双向透传控制管道并保持子进程退出后的干净 EOF。

## 环境要求

- Windows 11（需系统内置支持 PSEC 的 `processmodel.dll`）
- Node.js >= 22.0.0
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
| `readIsolation` | `'strict' \| 'host-read'` | `'strict'` | `'strict'` 仅允许读取系统、工具链与工作区目录；`'host-read'` 额外授予 `%USERPROFILE%` 只读权限。 |
| `networkAccess` | `'allow' \| 'deny'` | `'allow'` | 控制 PSEC 网络出站策略与网络能力。 |
| `extraReadOnlyPaths` | `string[]` | `[]` | 额外授予只读权限的宿主机路径列表。 |
| `deniedPaths` | `string[]` | `[]` | 显式禁止读写访问的路径列表（映射到 PSEC `fs_deny`）。 |
| `uiRestrictions` | `number` | `0` | 可选的 `JOB_OBJECT_UILIMIT_*` 位掩码（映射到 PSEC `ui_restrictions`）。 |
| `disallowWin32kSystemCalls` | `boolean` | `false` | 可选的 PSEC `disallow_win32k_system_calls` 开关。 |

## 开发与测试

```powershell
pnpm install
pnpm run build
pnpm run typecheck
pnpm test
```

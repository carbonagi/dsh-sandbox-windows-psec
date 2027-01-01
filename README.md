# dsh-sandbox-windows-psec

**简体中文** | [English](./README.en.md)

面向 [DeepSeek Harness (`dsh`)](https://github.com/deepseek-ai/deepseek-harness) 的 Windows 11 原生 **Process Security Environment（PSEC）** 沙箱插件。

## 核心特性

- **不改文件权限**：直接依托 Windows 11 原生沙箱在内核层做隔离，不会修改工作区或系统上任何目录的 NTFS 权限，也不会留下残留权限记录。
- **默认权限对齐官方 `dsh`**：默认授予所有已就绪本地磁盘的宿主机级只读权限、将写入严格限制在工作区（及 `additionalWritableRoots` 与私有临时目录）内、保持网络可用，PowerShell、Node 与各类本地工具开箱即用。
- **防写入与防逃逸**：在内核层拦住 `read-only` 模式下的全部写入，以及 `workspace-write` 模式下的越界写入、删除、跨目录移动与通过目录联接点向工作区外写入的逃逸行为。
- **按需收紧访问**：随时可通过 `deniedPaths` 显式禁止敏感目录（如 `.ssh`、凭据目录）的读写访问，或通过 `networkAccess: 'deny'` 关闭联网。

## 环境要求

- Windows 11（需系统支持原生 PSEC）
- Node.js >= 22.13.0
- DeepSeek Harness (`dsh`) >= `0.4.0-rc.1`
- 从源码编译：Visual Studio Build Tools（支持 MSVC C++23）、CMake >= 3.20

## 在 DeepSeek Harness 中安装

将本插件添加到目标 `dsh` profile：

```powershell
dsh plugin --profile <profile-name> add github:carbonagi/dsh-sandbox-windows-psec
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
| `networkAccess` | `'allow' \| 'deny'` | `'allow'` | 控制沙箱内是否允许访问网络（默认对齐官方 `dsh` 允许联网）。 |
| `extraReadOnlyPaths` | `string[]` | `[]` | 额外授予只读权限的宿主机路径列表。所有已就绪本地磁盘默认已可读，该选项主要用于未自动枚举的 UNC 共享路径或映射网络驱动器。 |
| `deniedPaths` | `string[]` | `[]` | 通过 PSEC `fs_deny` 显式禁止读写访问的路径列表，优先级高于默认宿主机只读权限与工作区可写权限。 |
| `uiRestrictions` | `number` | `0` | 可选的 `JOB_OBJECT_UILIMIT_*` 限制位掩码。 |
| `disallowWin32kSystemCalls` | `boolean` | `false` | 可选的 Win32k 系统调用禁用开关。 |

## 实现说明

- **沙箱内核接口**：通过 C++23 原生扩展调用 `processmodel.dll` 的 `CreateProcessSecurityEnvironment` 与 `PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT`，向 `dsh` 报告 `enforcement: 'full'`，不做旧版受限令牌或 ACL 回退。
- **宿主机只读与写隔离策略**：默认通过原生扩展枚举所有已就绪的本地卷根目录（跳过未就绪介质、未格式化/锁定卷及网络驱动器）加入 PSEC `fs_read_only`（在 PSEC `minorVersion < 2` 环境下自动回退展开各卷顶层普通目录并结合 `fs_enumerate`）；`workspace-write` 模式下仅将 `workspaceRoot`、`additionalWritableRoots` 与私有临时目录加入 `fs_read_write`（并精确从 `fs_read_only` 中剔除重复项以避免降级为只读）；`deniedPaths` 按目录树覆盖 `fs_read_only` 与 `fs_read_write`。
- **插件替换机制**：通过 `dsh.bundle` 中的 `cordis.patch.yml` 禁用官方的 `id: sandbox`（`@deepseek-ai/dsh-sandbox-local`）并挂载 `id: sandbox-windows-psec`。
- **控制管道透传**：兼容 `DSH_SUBPROCESS_CONTROL=pipe` 协议，在隔离进程内重建 FD 7 双工控制管道并保持子进程退出时的干净 EOF。

## 开发与测试

```powershell
pnpm install
pnpm run build
pnpm run typecheck
pnpm test
```

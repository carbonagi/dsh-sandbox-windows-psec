# dsh-sandbox-windows-psec

[简体中文](./README.md) | **English**

Windows 11 native **Process Security Environment (PSEC)** sandbox plugin for [DeepSeek Harness (`dsh`)](https://github.com/deepseek-ai/deepseek-harness).

## Features

- **No File Permission Changes**: Isolates processes directly in the kernel using Windows 11 native sandboxing without modifying NTFS permissions on your workspace or host directories, leaving no permission residue behind.
- **Write & Escape Protection**: Blocks unauthorized writes, deletions, cross-directory moves, and junction-based workspace escapes at the kernel level, while supporting additional writable directories.
- **Strict Read Isolation by Default**: Limits reads to the workspace, system directories, and required tool paths by default, blocking access to sensitive user-profile files such as `.ssh`, credentials, and sibling projects. Can be relaxed via configuration if needed.
- **Drop-In `dsh` Compatibility**: Keeps networking enabled and leaves desktop/terminal components unrestricted by default so tools like PowerShell and Node run smoothly out of the box, with configuration options to block network access or tighten restrictions on demand.

## Requirements

- Windows 11 (with native PSEC support)
- Node.js >= 22.13.0
- DeepSeek Harness (`dsh`) >= `0.4.0-alpha.1`
- Building from source: Visual Studio Build Tools (MSVC C++23), CMake >= 3.20

## Installation in DeepSeek Harness

Add this plugin to your target `dsh` profile:

```powershell
dsh plugin --profile <profile-name> add <path-to-dsh-sandbox-windows-psec>
```

Inspect active composition (`id: sandbox` should show `disabled: true`, with `id: sandbox-windows-psec` active):

```powershell
dsh --profile <profile-name> --dump-config
```

Remove the plugin to restore the built-in `@deepseek-ai/dsh-sandbox-local`:

```powershell
dsh plugin --profile <profile-name> remove dsh-sandbox-windows-psec
```

## Configuration

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `readIsolation` | `'strict' \| 'host-read'` | `'strict'` | `'strict'` restricts reads to system, toolchain, DeepSeek Harness primary runtime, and workspace paths; `'host-read'` also grants read-only access to `%USERPROFILE%`. |
| `networkAccess` | `'allow' \| 'deny'` | `'allow'` | Controls whether sandboxed processes can access the network. |
| `extraReadOnlyPaths` | `string[]` | `[]` | Additional host paths granted read-only access. |
| `deniedPaths` | `string[]` | `[]` | Paths explicitly denied both read and write access. |
| `uiRestrictions` | `number` | `0` | Optional `JOB_OBJECT_UILIMIT_*` restriction bitmask. |
| `disallowWin32kSystemCalls` | `boolean` | `false` | Optional toggle to block Win32k system calls. |

## Implementation Notes

- **Kernel Sandbox API**: A C++23 native addon calls `CreateProcessSecurityEnvironment` in `processmodel.dll` and attaches `PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT`, reporting `enforcement: 'full'` to `dsh` with no legacy restricted-token or ACL fallback.
- **Read-Only Allowlist Resolution**: Under `readIsolation: 'strict'`, collects `%SystemRoot%`, `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramData%`, toolchain directories from `argv[0]` and `PATH`, and existing DeepSeek Harness primary runtime directories (`<DSH_HOME>\dsh-runtimes\dsh-primary-runtime` and `DSH_PRIMARY_RUNTIME`, without exposing `<DSH_HOME>` itself), resolving symlink/junction real targets and subtracting any paths present in the writable list under `workspace-write` so PSEC does not downgrade them to read-only.
- **Plugin Replacement**: Uses `cordis.patch.yml` via `dsh.bundle` to disable the built-in `id: sandbox` (`@deepseek-ai/dsh-sandbox-local`) and mount `id: sandbox-windows-psec`.
- **Control Pipe Forwarding**: Supports `DSH_SUBPROCESS_CONTROL=pipe` by reconstructing the FD 7 duplex control pipe inside the confined process with clean EOF propagation on child exit.

## Development

```powershell
pnpm install
pnpm run build
pnpm run typecheck
pnpm test
```

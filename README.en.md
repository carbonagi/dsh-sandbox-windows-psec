# dsh-sandbox-windows-psec

[简体中文](./README.md) | **English**

Windows 11 native **Process Security Environment (PSEC)** sandbox provider plugin for [DeepSeek Harness (`dsh`)](https://github.com/deepseek-ai/deepseek-harness).

Seamlessly replaces `@deepseek-ai/dsh-sandbox-local` via `dsh.bundle` (`cordis.patch.yml`) without modifying any `dsh` source code. Disabling or removing this plugin automatically restores the built-in sandbox provider.

## Features

- **Windows 11 Native PSEC (`processmodel.dll`)**: Uses `CreateProcessSecurityEnvironment` + `PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT` for kernel-level filesystem isolation with **zero NTFS DACL mutations**.
- **Full Enforcement (`enforcement: 'full'`)**: Blocks unauthorized writes, reparse-point/junction escapes, and cross-boundary moves/deletes at the kernel level, and supports `additionalWritableRoots`.
- **Strict Read Isolation by Default (`readIsolation: 'strict'`)**: Only grants read-only access to Windows system directories, `argv[0]` & `PATH` toolchain directories (with symlink/junction target resolution), `workspaceRoot`, and user-configured `extraReadOnlyPaths`. Blocks reads to sensitive user profile files (e.g., `.ssh`, credentials, sibling projects). Set `readIsolation: 'host-read'` if user profile reads are needed.
- **Compatible Network & UI Defaults**: Defaults to `networkAccess: 'allow'` and unrestricted Win32k/UI (`disallowWin32kSystemCalls: false`, `uiRestrictions: 0`), matching official `dsh` sandbox behavior while exposing config options to tighten either.
- **FD 7 Control Pipe Forwarding**: Supports `DSH_SUBPROCESS_CONTROL=pipe` via MSVC CRT `STARTUPINFOW.cbReserved2 / lpReserved2` and `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.

## Requirements

- Windows 11 (with `processmodel.dll` PSEC support)
- Node.js >= 22.0.0
- DeepSeek Harness (`dsh`) >= `0.4.0-alpha.1`
- Building from source: Visual Studio Build Tools (MSVC C++23), CMake >= 3.20

## Installation in DeepSeek Harness

```powershell
dsh plugin --profile <profile-name> add <path-to-dsh-sandbox-windows-psec>
```

Inspect active composition:

```powershell
dsh --profile <profile-name> --dump-config
```

Remove the plugin to restore `@deepseek-ai/dsh-sandbox-local`:

```powershell
dsh plugin --profile <profile-name> remove dsh-sandbox-windows-psec
```

## Configuration

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `readIsolation` | `'strict' \| 'host-read'` | `'strict'` | `'strict'` restricts reads to system/toolchain/workspace paths; `'host-read'` also grants read-only access to `%USERPROFILE%`. |
| `networkAccess` | `'allow' \| 'deny'` | `'allow'` | Controls PSEC network egress and capabilities. |
| `extraReadOnlyPaths` | `string[]` | `[]` | Additional host directories granted read-only access. |
| `deniedPaths` | `string[]` | `[]` | Paths explicitly denied read and write access (`fs_deny`). |
| `uiRestrictions` | `number` | `0` | Optional `JOB_OBJECT_UILIMIT_*` bitmask passed to PSEC `ui_restrictions`. |
| `disallowWin32kSystemCalls` | `boolean` | `false` | Optional PSEC `disallow_win32k_system_calls` flag. |

## Development

```powershell
pnpm install
pnpm run build
pnpm run typecheck
pnpm test
```

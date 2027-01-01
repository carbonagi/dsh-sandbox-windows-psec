# dsh-sandbox-windows-psec

[简体中文](./README.md) | **English**

Windows 11 native **Process Security Environment (PSEC)** sandbox plugin for [DeepSeek Harness (`dsh`)](https://github.com/deepseek-ai/deepseek-harness).

## Features

- **No File Permission Changes**: Isolates processes directly in the kernel using Windows 11 native sandboxing without modifying NTFS permissions on your workspace or host directories, leaving no permission residue behind.
- **Default Permissions Aligned with Official `dsh`**: Grants host-wide read-only access across all ready local drives by default, confines writes strictly to the workspace (plus `additionalWritableRoots` and a private temporary directory), and keeps networking enabled so PowerShell, Node, and local toolchains work out of the box.
- **Write & Escape Protection**: Blocks all writes in `read-only` mode and blocks unauthorized writes, deletions, cross-directory moves, and junction-based out-of-workspace write escapes in `workspace-write` mode at the kernel level.
- **Tighten on Demand**: Use `deniedPaths` (`fs_deny`) to explicitly block both reading and writing sensitive directories (such as `.ssh` or credential stores), or set `networkAccess: 'deny'` to disable networking.

## Requirements

- Windows 11 (with native PSEC support)
- Node.js >= 22.13.0
- DeepSeek Harness (`dsh`) >= `0.4.0-rc.1`
- Building from source: Visual Studio Build Tools (MSVC C++23), CMake >= 3.20

## Installation in DeepSeek Harness

Add this plugin to your target `dsh` profile:

```powershell
dsh plugin --profile <profile-name> add github:carbonagi/dsh-sandbox-windows-psec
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
| `networkAccess` | `'allow' \| 'deny'` | `'allow'` | Controls whether sandboxed processes can access the network (defaults to `'allow'` to match official `dsh`). |
| `extraReadOnlyPaths` | `string[]` | `[]` | Additional host paths granted read-only access. Ready local drives are readable by default; use this for UNC shares or mapped network drives not auto-enumerated. |
| `deniedPaths` | `string[]` | `[]` | Paths explicitly denied both read and write access via PSEC `fs_deny`. Overrides default host-wide read access and workspace write access. |
| `uiRestrictions` | `number` | `0` | Optional `JOB_OBJECT_UILIMIT_*` restriction bitmask. |
| `disallowWin32kSystemCalls` | `boolean` | `false` | Optional toggle to block Win32k system calls. |

## Implementation Notes

- **Kernel Sandbox API**: A C++23 native addon calls `CreateProcessSecurityEnvironment` in `processmodel.dll` and attaches `PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT`, reporting `enforcement: 'full'` to `dsh` with no legacy restricted-token or ACL fallback.
- **Host-Wide Read & Confined Write Policy**: Enumerates all ready local volume roots natively (skipping unready media, unformatted/locked volumes, and remote network drives) into PSEC `fs_read_only` (on PSEC `minorVersion < 2`, falls back to expanding accessible top-level ordinary directories alongside `fs_enumerate`); under `workspace-write`, grants `fs_read_write` only to `workspaceRoot`, `additionalWritableRoots`, and a private temp directory (exact-subtracting writable paths from `fs_read_only` so PSEC does not downgrade them to read-only); `deniedPaths` overrides both `fs_read_only` and `fs_read_write` across matching subtrees.
- **Plugin Replacement**: Uses `cordis.patch.yml` via `dsh.bundle` to disable the built-in `id: sandbox` (`@deepseek-ai/dsh-sandbox-local`) and mount `id: sandbox-windows-psec`.
- **Control Pipe Forwarding**: Supports `DSH_SUBPROCESS_CONTROL=pipe` by reconstructing the FD 7 duplex control pipe inside the confined process with clean EOF propagation on child exit.

## Development

```powershell
pnpm install
pnpm run build
pnpm run typecheck
pnpm test
```

import { existsSync } from 'node:fs'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

export type FilterAction = 'allow' | 'deny'

export interface PsecCapabilities {
  readonly v1Supported: boolean
  readonly majorVersion: number
  readonly minorVersion: number
  readonly supportFlags: number
  readonly fsDeny: boolean
  readonly fsEnumerate: boolean
  readonly networkIngress: boolean
}

export interface PsecSpecInput {
  readonly versionMinor?: number
  readonly capabilities?: readonly string[]
  readonly disallowWin32kSystemCalls?: boolean
  readonly uiRestrictions?: number | bigint
  readonly fsReadWrite?: readonly string[]
  readonly fsReadOnly?: readonly string[]
  readonly fsDeny?: readonly string[]
  readonly fsEnumerate?: readonly string[]
  readonly includeNetworkPolicy?: boolean
  readonly egressDefault?: FilterAction
  readonly allowedAppContainerPeer?: string
  readonly ingressDefault?: FilterAction
  readonly ingressHostLoopback?: FilterAction
}

export interface SpawnOptions {
  readonly command: string
  readonly args?: readonly string[]
  readonly cwd?: string
  readonly envOverrides?: Readonly<Record<string, string>>
  readonly controlFd?: number
  readonly spec?: PsecSpecInput
  readonly specBuffer?: Buffer
}

export interface WaitResult {
  readonly exitCode: number
}

export interface PsecProcessHandle {
  readonly pid: number
  wait(): Promise<WaitResult>
  terminate(exitCode?: number): void
  close(): void
}

export interface TrampolineOptions {
  readonly command: string
  readonly args?: readonly string[]
  readonly cwd?: string
  readonly controlFd?: number
}

export interface PsecNativeAddon {
  probePsec(): PsecCapabilities
  buildPsecSpec(input: PsecSpecInput): Buffer
  ignoreConsoleCtrlC(): void
  getDefaultHostDirs(): Record<string, string>
  spawnInSecurityEnvironment(options: SpawnOptions): PsecProcessHandle
  runFd7Trampoline(options: TrampolineOptions): number
}

const require = createRequire(import.meta.url)

let cachedAddon: PsecNativeAddon | undefined

export function resolveNativeAddonPath(): string {
  const candidates = [
    fileURLToPath(new URL('../build/Release/psec_native.node', import.meta.url)),
    fileURLToPath(new URL('../build/Debug/psec_native.node', import.meta.url)),
  ]
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate
  }
  return candidates[0]!
}

export function getNativeAddon(): PsecNativeAddon {
  if (cachedAddon !== undefined) return cachedAddon
  const addonPath = resolveNativeAddonPath()
  if (!existsSync(addonPath)) {
    throw new Error(
      `psec_native.node not found at ${addonPath}; run "pnpm run build:native" to compile the Windows 11 PSEC addon`,
    )
  }
  cachedAddon = require(addonPath) as PsecNativeAddon
  return cachedAddon
}

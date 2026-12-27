import type { PsecCapabilities, PsecSpecInput } from './native.js'
import {
  collectDefaultReadOnlyPaths,
  dedupePathsCaseInsensitive,
  normalizeWinPath,
  subtractPathsCaseInsensitive,
  type ReadIsolation,
} from './paths.js'

export type NetworkAccess = 'allow' | 'deny'
export type ConfinedMode = 'read-only' | 'workspace-write'

export interface WindowsPsecPolicyConfig {
  readonly readIsolation: ReadIsolation
  readonly networkAccess: NetworkAccess
  readonly extraReadOnlyPaths: readonly string[]
  readonly deniedPaths: readonly string[]
  readonly uiRestrictions: number
  readonly disallowWin32kSystemCalls: boolean
}

export interface RunnerSpec extends WindowsPsecPolicyConfig {
  readonly mode: ConfinedMode
  readonly workspaceRoot: string
  readonly additionalWritableRoots: readonly string[]
  readonly sessionTempDir?: string
  readonly runtimeReadOnlyPaths?: readonly string[]
}

export const DEFAULT_NETWORK_CAPABILITIES = [
  'internetClient',
  'privateNetworkClientServer',
  'networkLoopback',
] as const

export const LOOPBACK_APPCONTAINER_PEER = 'DSH-Loopback'

export function encodeRunnerSpec(spec: RunnerSpec): string {
  return Buffer.from(JSON.stringify(spec), 'utf8').toString('base64')
}

export function decodeRunnerSpec(encoded: string): RunnerSpec {
  let parsed: unknown
  try {
    const json = Buffer.from(encoded, 'base64').toString('utf8')
    parsed = JSON.parse(json)
  } catch (error) {
    throw new Error(`invalid --spec-b64 payload: ${error instanceof Error ? error.message : String(error)}`)
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('invalid --spec-b64 payload: expected JSON object')
  }
  const record = parsed as Record<string, unknown>
  const mode = record.mode
  if (mode !== 'read-only' && mode !== 'workspace-write') {
    throw new Error(`unknown sandbox mode: ${String(mode)}`)
  }
  if (typeof record.workspaceRoot !== 'string' || record.workspaceRoot.trim().length === 0) {
    throw new Error('missing workspaceRoot in runner spec')
  }
  const readIsolation = record.readIsolation
  if (readIsolation !== 'strict' && readIsolation !== 'host-read') {
    throw new Error(`unknown readIsolation: ${String(readIsolation)}`)
  }
  const networkAccess = record.networkAccess
  if (networkAccess !== 'allow' && networkAccess !== 'deny') {
    throw new Error(`unknown networkAccess: ${String(networkAccess)}`)
  }
  const toStringArray = (val: unknown, name: string): string[] => {
    if (!Array.isArray(val) || val.some(item => typeof item !== 'string')) {
      throw new Error(`expected string array for ${name} in runner spec`)
    }
    return val as string[]
  }
  const additionalWritableRoots = toStringArray(record.additionalWritableRoots ?? [], 'additionalWritableRoots')
  const extraReadOnlyPaths = toStringArray(record.extraReadOnlyPaths ?? [], 'extraReadOnlyPaths')
  const deniedPaths = toStringArray(record.deniedPaths ?? [], 'deniedPaths')
  const runtimeReadOnlyPaths =
    record.runtimeReadOnlyPaths === undefined
      ? undefined
      : toStringArray(record.runtimeReadOnlyPaths, 'runtimeReadOnlyPaths')

  if (typeof record.uiRestrictions !== 'number' || !Number.isInteger(record.uiRestrictions) || record.uiRestrictions < 0) {
    throw new Error(`invalid uiRestrictions: ${String(record.uiRestrictions)}`)
  }
  if (typeof record.disallowWin32kSystemCalls !== 'boolean') {
    throw new Error(`invalid disallowWin32kSystemCalls: ${String(record.disallowWin32kSystemCalls)}`)
  }
  if (record.sessionTempDir !== undefined && typeof record.sessionTempDir !== 'string') {
    throw new Error('invalid sessionTempDir in runner spec')
  }

  return {
    mode,
    workspaceRoot: record.workspaceRoot,
    additionalWritableRoots,
    ...(record.sessionTempDir === undefined ? {} : { sessionTempDir: record.sessionTempDir }),
    ...(runtimeReadOnlyPaths === undefined ? {} : { runtimeReadOnlyPaths }),
    readIsolation,
    networkAccess,
    extraReadOnlyPaths,
    deniedPaths,
    uiRestrictions: record.uiRestrictions,
    disallowWin32kSystemCalls: record.disallowWin32kSystemCalls,
  }
}

export function buildPsecSpecInput(
  spec: RunnerSpec,
  argv0: string,
  effectiveTempDir: string | undefined,
  hostCaps: PsecCapabilities,
  env?: NodeJS.ProcessEnv,
  fallbackEnv?: NodeJS.ProcessEnv,
): PsecSpecInput {
  const normalizedWorkspace = normalizeWinPath(spec.workspaceRoot)
  const defaultReadOnly = collectDefaultReadOnlyPaths(argv0, {
    readIsolation: spec.readIsolation,
    extraReadOnlyPaths: spec.extraReadOnlyPaths,
    runtimeReadOnlyPaths: spec.runtimeReadOnlyPaths,
    env,
    fallbackEnv,
  })

  let fsReadWrite: string[] = []
  let fsReadOnly: string[] = []

  if (spec.mode === 'read-only') {
    fsReadWrite = []
    fsReadOnly = dedupePathsCaseInsensitive([normalizedWorkspace, ...defaultReadOnly])
  } else {
    const writableCandidates = [
      normalizedWorkspace,
      ...spec.additionalWritableRoots,
      ...(effectiveTempDir === undefined ? [] : [effectiveTempDir]),
    ]
    fsReadWrite = dedupePathsCaseInsensitive(writableCandidates)
    // PSEC downgrades a path present in BOTH fs_read_write and fs_read_only to read-only.
    fsReadOnly = subtractPathsCaseInsensitive(defaultReadOnly, fsReadWrite)
  }

  const fsDeny = dedupePathsCaseInsensitive(spec.deniedPaths)
  if (fsDeny.length > 0 && !hostCaps.fsDeny) {
    throw new Error('deniedPaths configured, but host PSEC does not advertise fs_deny support')
  }
  if (fsDeny.length > 0) {
    fsReadWrite = subtractPathsCaseInsensitive(fsReadWrite, fsDeny)
    fsReadOnly = subtractPathsCaseInsensitive(fsReadOnly, fsDeny)
  }

  const allowNetwork = spec.networkAccess === 'allow'
  const enableIngressLoopback = allowNetwork && hostCaps.networkIngress

  return {
    capabilities: allowNetwork ? [...DEFAULT_NETWORK_CAPABILITIES] : [],
    disallowWin32kSystemCalls: spec.disallowWin32kSystemCalls,
    uiRestrictions: spec.uiRestrictions,
    fsReadWrite,
    fsReadOnly,
    fsDeny,
    includeNetworkPolicy: true,
    egressDefault: allowNetwork ? 'allow' : 'deny',
    ...(allowNetwork ? { allowedAppContainerPeer: LOOPBACK_APPCONTAINER_PEER } : {}),
    ...(enableIngressLoopback
      ? {
          ingressDefault: 'allow' as const,
          ingressHostLoopback: 'allow' as const,
        }
      : {}),
  }
}

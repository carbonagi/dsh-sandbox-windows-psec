import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Context } from '@deepseek-ai/cordis'
import {
  SandboxPreparationError,
  SandboxProvider,
  canonicalPath,
  workspaceWritableRoots,
  type ConfinedArgv,
  type RunnerFailureRule,
  type SandboxPolicy,
} from '@deepseek-ai/dsh-sandbox'
import type { SessionId } from '@deepseek-ai/dsh-session'
import z from '@deepseek-ai/schemastery'
import {
  DSH_PRIMARY_RUNTIME_DIR,
  DSH_RUNTIMES_DIR,
  collectDshRuntimeReadOnlyPaths,
  isTempRootInsideWorkspace,
  type ReadIsolation,
} from './paths.js'
import { encodeRunnerSpec, type NetworkAccess, type RunnerSpec } from './policy.js'

export const RUNNER_SIGNATURE = 'windows-psec-run'
export const RUNNER_FAILURE_EXIT = 127

export const DENIAL_SIGNATURES: readonly string[] = [
  'access is denied',
  'access to the path',
  'permission denied',
  'operation not permitted',
  'unauthorizedaccessexception',
]

export const RUNNER_FAILURE_RULES: readonly RunnerFailureRule[] = [
  {
    allowedExitCodes: [RUNNER_FAILURE_EXIT],
    fatalSignatures: [`${RUNNER_SIGNATURE}: `],
  },
]

export interface Config {
  /**
   * Filesystem read isolation policy.
   * - `strict` (default): only system directories, `argv[0]` & `PATH` toolchain directories,
   *   DeepSeek Harness primary runtime directories, `workspaceRoot`, and `extraReadOnlyPaths`
   *   are readable. Blocks sensitive `%USERPROFILE%` paths.
   * - `host-read`: additionally grants read-only access to `%USERPROFILE%`.
   */
  readIsolation?: ReadIsolation
  /**
   * Network access policy inside the PSEC environment.
   * - `allow` (default): matches official `dsh` sandbox behavior.
   * - `deny`: blocks network egress and omits network capabilities.
   */
  networkAccess?: NetworkAccess
  /** Additional host paths granted read-only access inside PSEC. */
  extraReadOnlyPaths?: string[]
  /** Host paths explicitly denied read and write access via PSEC `fs_deny`. */
  deniedPaths?: string[]
  /** Optional `JOB_OBJECT_UILIMIT_*` bitmask passed to PSEC `ui_restrictions` (default `0`). */
  uiRestrictions?: number
  /** Optional PSEC `disallow_win32k_system_calls` flag (default `false`). */
  disallowWin32kSystemCalls?: boolean
}

export interface WindowsPsecInternals {
  /** Override the resolved runner script path (primarily for testing). */
  runnerEntry?: string
  /** Override host temp root lookup (primarily for testing). */
  getTempRoot?: () => string
  /** Override temp directory removal during provider dispose (primarily for testing). */
  rmTempDir?: (dirPath: string) => void
}

function preparationFailure(step: string, error: unknown): SandboxPreparationError {
  return new SandboxPreparationError(
    `sandbox-windows-psec: ${step} failed: ${String(error)}. The command did not run.`,
    'SANDBOX_PREPARATION_FAILED',
    { cause: error },
  )
}

export class WindowsPsecSandboxProvider extends SandboxProvider {
  static Config: z<Config> = z.object({
    readIsolation: z.union([z.const('strict'), z.const('host-read')]).default('strict'),
    networkAccess: z.union([z.const('allow'), z.const('deny')]).default('allow'),
    extraReadOnlyPaths: z.array(z.string()).default([]),
    deniedPaths: z.array(z.string()).default([]),
    uiRestrictions: z.natural().default(0),
    disallowWin32kSystemCalls: z.boolean().default(false),
  })

  internals: WindowsPsecInternals = {}

  private readonly readIsolation: ReadIsolation
  private readonly networkAccess: NetworkAccess
  private readonly extraReadOnlyPaths: readonly string[]
  private readonly deniedPaths: readonly string[]
  private readonly uiRestrictions: number
  private readonly disallowWin32kSystemCalls: boolean
  private readonly sessionTempDirs = new Map<string, string>()

  constructor(ctx: Context, config: Config = {}) {
    super(ctx)
    this.readIsolation = config.readIsolation ?? 'strict'
    this.networkAccess = config.networkAccess ?? 'allow'
    this.extraReadOnlyPaths = [...(config.extraReadOnlyPaths ?? [])]
    this.deniedPaths = [...(config.deniedPaths ?? [])]
    this.uiRestrictions = config.uiRestrictions ?? 0
    this.disallowWin32kSystemCalls = config.disallowWin32kSystemCalls ?? false

    ctx.effect(() => () => {
      this.cleanupSessionTempDirs()
    })
  }

  async confine(
    argv: readonly string[],
    policy: SandboxPolicy,
    signal?: AbortSignal,
  ): Promise<ConfinedArgv> {
    signal?.throwIfAborted()

    const canonicalWorkspace = canonicalPath(policy.workspaceRoot)
    const normalizedPolicy: SandboxPolicy = {
      ...policy,
      workspaceRoot: canonicalWorkspace,
    }

    // Validates every additionalWritableRoots entry (throws SandboxInvalidRootError on missing/non-dir/symlink).
    const writableRoots = workspaceWritableRoots(normalizedPolicy)
    const additionalWritableRoots =
      normalizedPolicy.mode === 'workspace-write' ? writableRoots.slice(1) : []

    let sessionTempDir: string | undefined
    if (normalizedPolicy.mode === 'workspace-write') {
      const hostTempRoot = this.hostTempRoot()
      let tempInsideWorkspace: boolean
      try {
        tempInsideWorkspace = isTempRootInsideWorkspace(canonicalWorkspace, hostTempRoot)
      } catch (error) {
        throw preparationFailure('workspace and temp directory resolution', error)
      }
      if (tempInsideWorkspace) {
        throw new SandboxPreparationError(
          `sandbox-windows-psec: temp root must be outside the workspace: workspace=${canonicalWorkspace}; temp=${hostTempRoot}. `
            + 'Set TEMP and TMP to a directory outside the workspace, or open a workspace that does not contain the temp directory.',
          'SANDBOX_INVALID_TEMP_ROOT',
        )
      }
      if (normalizedPolicy.sessionId !== undefined) {
        sessionTempDir = this.ensureSessionTempDir(normalizedPolicy.sessionId, canonicalWorkspace, hostTempRoot)
      }
    }

    const runtimeReadOnlyPaths = this.resolveHostRuntimeReadOnlyPaths()

    const runnerSpec: RunnerSpec = {
      mode: normalizedPolicy.mode,
      workspaceRoot: canonicalWorkspace,
      additionalWritableRoots,
      ...(sessionTempDir === undefined ? {} : { sessionTempDir }),
      ...(runtimeReadOnlyPaths.length === 0 ? {} : { runtimeReadOnlyPaths }),
      readIsolation: this.readIsolation,
      networkAccess: this.networkAccess,
      extraReadOnlyPaths: this.extraReadOnlyPaths,
      deniedPaths: this.deniedPaths,
      uiRestrictions: this.uiRestrictions,
      disallowWin32kSystemCalls: this.disallowWin32kSystemCalls,
    }

    const encodedSpec = encodeRunnerSpec(runnerSpec)
    const runnerEntry = this.resolveRunnerEntry()

    return {
      argv: [process.execPath, runnerEntry, '--spec-b64', encodedSpec, '--', ...argv],
      enforcement: 'full',
      denialSignatures: DENIAL_SIGNATURES,
      runnerFailureRules: RUNNER_FAILURE_RULES,
    }
  }

  private resolveHostRuntimeReadOnlyPaths(): string[] {
    let installedRuntimePath: string | undefined
    const dshHomePath: unknown = this.ctx.get?.('dshHomePath')
    if (typeof dshHomePath === 'function') {
      try {
        const candidate: unknown = (dshHomePath as (...segments: string[]) => unknown)(
          DSH_RUNTIMES_DIR,
          DSH_PRIMARY_RUNTIME_DIR,
        )
        if (typeof candidate === 'string' && candidate.trim().length > 0) {
          installedRuntimePath = candidate
        }
      } catch {
        // Fall back to resolveDshHome() via collectDshRuntimeReadOnlyPaths.
      }
    }

    return collectDshRuntimeReadOnlyPaths({
      readIsolation: this.readIsolation,
      installedRuntimePath,
    })
  }

  private hostTempRoot(): string {
    return this.internals.getTempRoot ? this.internals.getTempRoot() : tmpdir()
  }

  private ensureSessionTempDir(
    sessionId: SessionId,
    canonicalWorkspace: string,
    hostTempRoot: string,
  ): string {
    const key = JSON.stringify([String(sessionId), canonicalWorkspace.toLowerCase()])
    const existing = this.sessionTempDirs.get(key)
    if (existing !== undefined && existsSync(existing)) {
      return existing
    }
    try {
      const created = mkdtempSync(join(hostTempRoot, 'dsh-psec-'))
      this.sessionTempDirs.set(key, created)
      return created
    } catch (error) {
      throw preparationFailure('private session temp directory creation', error)
    }
  }

  private cleanupSessionTempDirs(): void {
    if (this.sessionTempDirs.size === 0) return
    const remove =
      this.internals.rmTempDir ?? ((dir: string) => rmSync(dir, { recursive: true, force: true }))
    const failures: unknown[] = []
    for (const dir of this.sessionTempDirs.values()) {
      try {
        remove(dir)
      } catch (error) {
        failures.push(error)
      }
    }
    this.sessionTempDirs.clear()
    if (failures.length > 0) {
      this.ctx.logger?.warn?.(
        `sandbox-windows-psec: session temp cleanup completed with ${failures.length} failure(s)`,
      )
      for (const error of failures) {
        this.ctx.logger?.warn?.(error)
      }
    }
  }

  private resolveRunnerEntry(): string {
    if (this.internals.runnerEntry !== undefined) {
      return this.internals.runnerEntry
    }
    const sibling = fileURLToPath(new URL('./runner.js', import.meta.url))
    if (existsSync(sibling)) return sibling
    const built = fileURLToPath(new URL('../lib/runner.js', import.meta.url))
    if (existsSync(built)) return built
    return sibling
  }
}

export default WindowsPsecSandboxProvider

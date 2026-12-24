import { closeSync, existsSync, mkdtempSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { getNativeAddon } from './native.js'
import {
  collectControlBootstrapReadOnlyPaths,
  isTempRootInsideWorkspace,
  normalizeWinPath,
} from './paths.js'
import { buildPsecSpecInput, decodeRunnerSpec, type RunnerSpec } from './policy.js'

export const RUNNER_SIGNATURE = 'windows-psec-run'
export const RUNNER_FAILURE_EXIT = 127

const SUBPROCESS_CONTROL_ENV = 'DSH_SUBPROCESS_CONTROL'
const SUBPROCESS_CONTROL_FD = 7
const TRAMPOLINE_FLAG = '--psec-fd7-trampoline'

class RunnerFailure extends Error {}

function fail(detail: string): never {
  process.stderr.write(`${RUNNER_SIGNATURE}: ${detail}\n`)
  throw new RunnerFailure(detail)
}

interface ParsedCli {
  readonly spec: RunnerSpec
  readonly command: string
  readonly args: string[]
}

function parseCli(rawArgs: readonly string[]): ParsedCli {
  let encodedSpec: string | undefined
  let index = 0
  for (; index < rawArgs.length; index++) {
    const token = rawArgs[index]
    if (token === '--') {
      index++
      break
    }
    if (token === '--spec-b64') {
      index++
      const value = rawArgs[index]
      if (value === undefined) fail('missing value after --spec-b64')
      encodedSpec = value
    } else {
      fail(`unknown argument: ${String(token)}`)
    }
  }

  if (encodedSpec === undefined) fail('missing --spec-b64')

  let spec: RunnerSpec
  try {
    spec = decodeRunnerSpec(encodedSpec)
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error))
  }

  const commandArgv = rawArgs.slice(index)
  const command = commandArgv[0]
  if (command === undefined || command.length === 0) {
    fail('missing command after --')
  }

  return {
    spec,
    command,
    args: commandArgv.slice(1),
  }
}

function requireDirectory(label: string, targetPath: string): void {
  if (!existsSync(targetPath) || !statSync(targetPath).isDirectory()) {
    fail(`${label} is not an existing directory: ${targetPath}`)
  }
}

async function run(): Promise<number> {
  const rawArgs = process.argv.slice(2)
  if (rawArgs[0] === TRAMPOLINE_FLAG) {
    const sepIndex = rawArgs.indexOf('--')
    if (sepIndex === -1 || rawArgs[sepIndex + 1] === undefined) {
      fail('invalid fd7 trampoline invocation')
    }
    const targetCommand = rawArgs[sepIndex + 1]!
    const targetArgs = rawArgs.slice(sepIndex + 2)
    const native = getNativeAddon()
    native.ignoreConsoleCtrlC()
    return (
      native.runFd7Trampoline({
        command: targetCommand,
        args: targetArgs,
        cwd: process.cwd(),
        controlFd: SUBPROCESS_CONTROL_FD,
      }) >>> 0
    )
  }

  const { spec, command, args } = parseCli(rawArgs)

  requireDirectory('workspaceRoot', spec.workspaceRoot)
  for (const extraRoot of spec.additionalWritableRoots) {
    requireDirectory('additionalWritableRoot', extraRoot)
  }

  let effectiveTempDir: string | undefined
  let ownedTempDir: string | undefined

  if (spec.mode === 'workspace-write') {
    if (spec.sessionTempDir !== undefined) {
      requireDirectory('sessionTempDir', spec.sessionTempDir)
      if (isTempRootInsideWorkspace(spec.workspaceRoot, spec.sessionTempDir)) {
        fail(
          `session temp directory must be outside workspace: workspace=${spec.workspaceRoot}; temp=${spec.sessionTempDir}`,
        )
      }
      effectiveTempDir = spec.sessionTempDir
    } else {
      const hostTempRoot = tmpdir()
      requireDirectory('host temp root', hostTempRoot)
      if (isTempRootInsideWorkspace(spec.workspaceRoot, hostTempRoot)) {
        fail(
          `host temp root must be outside workspace: workspace=${spec.workspaceRoot}; temp=${hostTempRoot}`,
        )
      }
      ownedTempDir = mkdtempSync(join(hostTempRoot, 'dsh-psec-'))
      effectiveTempDir = ownedTempDir
    }
  } else if (spec.sessionTempDir !== undefined) {
    fail('read-only mode does not accept sessionTempDir')
  }

  try {
    const native = getNativeAddon()
    native.ignoreConsoleCtrlC()

    const hostCaps = native.probePsec()
    if (!hostCaps.v1Supported) {
      fail('Windows 11 PSEC v1 is not supported on this host')
    }

    const hasControlPipe = process.env[SUBPROCESS_CONTROL_ENV] === 'pipe'
    const defaultHostDirs = native.getDefaultHostDirs()
    const runnerScript = normalizeWinPath(fileURLToPath(import.meta.url))
    const effectiveSpec: RunnerSpec = hasControlPipe
      ? {
          ...spec,
          extraReadOnlyPaths: [
            ...spec.extraReadOnlyPaths,
            dirname(process.execPath),
            resolve(dirname(runnerScript), '..'),
            ...collectControlBootstrapReadOnlyPaths(args, defaultHostDirs),
          ],
        }
      : spec

    const psecSpec = buildPsecSpecInput(
      effectiveSpec,
      command,
      effectiveTempDir,
      hostCaps,
      undefined,
      defaultHostDirs,
    )
    const envOverrides: Record<string, string> = {}
    if (effectiveTempDir !== undefined) {
      envOverrides.TEMP = effectiveTempDir
      envOverrides.TMP = effectiveTempDir
    }

    const spawnCommand = hasControlPipe ? process.execPath : command
    const spawnArgs = hasControlPipe
      ? [runnerScript, TRAMPOLINE_FLAG, '--', command, ...args]
      : args

    const handle = native.spawnInSecurityEnvironment({
      command: spawnCommand,
      args: spawnArgs,
      cwd: process.cwd(),
      envOverrides,
      ...(hasControlPipe ? { controlFd: SUBPROCESS_CONTROL_FD } : {}),
      spec: psecSpec,
    })

    if (hasControlPipe) {
      closeSync(SUBPROCESS_CONTROL_FD)
    }

    const result = await handle.wait()
    return result.exitCode >>> 0
  } finally {
    if (ownedTempDir !== undefined) {
      try {
        rmSync(ownedTempDir, { recursive: true, force: true })
      } catch (error) {
        process.stderr.write(
          `${RUNNER_SIGNATURE}: cleanup: ${error instanceof Error ? error.message : String(error)}\n`,
        )
      }
    }
  }
}

run().then(
  (exitCode) => {
    process.exitCode = exitCode
  },
  (error: unknown) => {
    if (!(error instanceof RunnerFailure)) {
      process.stderr.write(
        `${RUNNER_SIGNATURE}: ${error instanceof Error ? error.message : String(error)}\n`,
      )
    }
    process.exitCode = RUNNER_FAILURE_EXIT
  },
)

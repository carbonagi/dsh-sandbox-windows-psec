import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Context, Service } from '@deepseek-ai/cordis'
import SandboxPwshExecutor from '@deepseek-ai/dsh-pwsh-sandbox'
import {
  SandboxInvalidRootError,
  SandboxPreparationError,
  SandboxUnavailableError,
} from '@deepseek-ai/dsh-sandbox'
import SandboxPolicyService from '@deepseek-ai/dsh-sandbox-policy'
import type { SessionId } from '@deepseek-ai/dsh-session'
import LocalSubprocessRuntime from '@deepseek-ai/dsh-subprocess-local'
import yaml from 'js-yaml'
import { afterAll, describe, expect, it } from 'vitest'
import WindowsPsecSandboxProvider, {
  RUNNER_FAILURE_EXIT,
  RUNNER_SIGNATURE,
} from '../src/index.js'
import type { PsecCapabilities } from '../src/native.js'
import { DSH_PRIMARY_RUNTIME_DIR, DSH_RUNTIMES_DIR, normalizeWinPath } from '../src/paths.js'
import { buildPsecSpecInput, decodeRunnerSpec } from '../src/policy.js'

const cleanupPaths: string[] = []

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  cleanupPaths.push(dir)
  return dir
}

afterAll(() => {
  for (const target of cleanupPaths.reverse()) {
    try {
      rmSync(target, { recursive: true, force: true })
    } catch {
      // Best-effort cleanup.
    }
  }
})

class StubSessionProjections extends Service {
  constructor(ctx: Context) {
    super(ctx, 'sessionProjections' as never)
  }

  async register() {
    return {
      read: () => null,
      dispose: () => {},
    }
  }
}

async function createHarnessContext(
  workspaceRoot: string,
  mode: 'read-only' | 'workspace-write',
  providerConfig: ConstructorParameters<typeof WindowsPsecSandboxProvider>[1] = {},
) {
  const ctx = new Context()
  await ctx.plugin(StubSessionProjections)
  await ctx.plugin(LocalSubprocessRuntime)
  await ctx.plugin(WindowsPsecSandboxProvider, providerConfig)
  await ctx.plugin(SandboxPolicyService, { mode, workspaceRoot })
  await ctx.plugin(SandboxPwshExecutor, {})
  return ctx
}

describe('WindowsPsecSandboxProvider DSH integration', () => {
  it('integrates with Cordis, SandboxPolicyService, LocalSubprocessRuntime, and SandboxPwshExecutor', async () => {
    const workspace = makeTempDir('psec-integ-ws-')
    const outside = makeTempDir('psec-integ-out-')
    const ctx = await createHarnessContext(workspace, 'workspace-write')

    try {
      const shell = (ctx as unknown as { shell: SandboxPwshExecutor }).shell
      expect(shell).toBeDefined()

      // 1. Allowed command inside workspace-write reports enforcement: 'full', denied: false
      const writePath = join(workspace, 'ok.txt')
      const okSpec = shell.resolve({
        command: `Set-Content -LiteralPath '${writePath.replace(/'/g, "''")}' -Value 'hello-dsh'; Get-Content -LiteralPath '${writePath.replace(/'/g, "''")}'`,
        workdir: workspace,
      })
      const okExec = await shell.execute(okSpec)
      const okResult = await okExec.result()
      expect(okResult.exitCode).toBe(0)
      expect(okResult.stdout.text.trim()).toBe('hello-dsh')
      expect(okResult.sandbox).toEqual({
        mode: 'workspace-write',
        denied: false,
        enforcement: 'full',
      })

      // 2. Denied write outside workspace reports denied: true, enforcement: 'full'
      const deniedPath = join(outside, 'blocked.txt')
      const denySpec = shell.resolve({
        command: `$ErrorActionPreference = 'Stop'; Set-Content -LiteralPath '${deniedPath.replace(/'/g, "''")}' -Value 'nope'`,
        workdir: workspace,
      })
      const denyExec = await shell.execute(denySpec)
      const denyResult = await denyExec.result()
      expect(denyResult.exitCode).not.toBe(0)
      expect(existsSync(deniedPath)).toBe(false)
      expect(denyResult.sandbox).toEqual({
        mode: 'workspace-write',
        denied: true,
        enforcement: 'full',
      })
    } finally {
      await ctx.fiber.dispose()
    }
  })

  it('classifies runner infrastructure failure (exit 127 + windows-psec-run:) as SandboxUnavailableError', async () => {
    const workspace = makeTempDir('psec-integ-fail-ws-')
    const fakeRunnerDir = makeTempDir('psec-integ-fakerunner-')
    const fakeRunner = join(fakeRunnerDir, 'failing-runner.mjs')
    writeFileSync(
      fakeRunner,
      `process.stderr.write(${JSON.stringify(`${RUNNER_SIGNATURE}: simulated PSEC launch failure\n`)}); process.exit(${RUNNER_FAILURE_EXIT});\n`,
      'utf8',
    )

    const ctx = await createHarnessContext(workspace, 'read-only')
    try {
      const provider = ctx.sandbox as WindowsPsecSandboxProvider
      provider.internals.runnerEntry = fakeRunner

      const shell = (ctx as unknown as { shell: SandboxPwshExecutor }).shell
      const spec = shell.resolve({ command: 'Write-Output hi', workdir: workspace })
      const exec = await shell.execute(spec)
      await expect(exec.result()).rejects.toBeInstanceOf(SandboxUnavailableError)
    } finally {
      await ctx.fiber.dispose()
    }
  })

  it('validates additionalWritableRoots (missing, non-directory, symlink) with SandboxInvalidRootError', async () => {
    const workspace = makeTempDir('psec-integ-roots-ws-')
    const helperDir = makeTempDir('psec-integ-roots-helper-')
    const regularFile = join(helperDir, 'file.txt')
    writeFileSync(regularFile, 'x', 'utf8')

    const realTarget = join(helperDir, 'real-dir')
    mkdirSync(realTarget)
    const junctionAlias = join(helperDir, 'junction-dir')
    symlinkSync(realTarget, junctionAlias, 'junction')

    const ctx = new Context()
    await ctx.plugin(WindowsPsecSandboxProvider)
    try {
      await expect(
        ctx.sandbox.confine(['pwsh.exe'], {
          mode: 'workspace-write',
          workspaceRoot: workspace,
          additionalWritableRoots: [join(helperDir, 'does-not-exist')],
        }),
      ).rejects.toBeInstanceOf(SandboxInvalidRootError)

      await expect(
        ctx.sandbox.confine(['pwsh.exe'], {
          mode: 'workspace-write',
          workspaceRoot: workspace,
          additionalWritableRoots: [regularFile],
        }),
      ).rejects.toBeInstanceOf(SandboxInvalidRootError)

      await expect(
        ctx.sandbox.confine(['pwsh.exe'], {
          mode: 'workspace-write',
          workspaceRoot: workspace,
          additionalWritableRoots: [junctionAlias],
        }),
      ).rejects.toBeInstanceOf(SandboxInvalidRootError)

      // Valid physical directory succeeds
      const ok = await ctx.sandbox.confine(['pwsh.exe'], {
        mode: 'workspace-write',
        workspaceRoot: workspace,
        additionalWritableRoots: [realTarget],
      })
      expect(ok.enforcement).toBe('full')
      const specIdx = ok.argv.indexOf('--spec-b64')
      const decoded = decodeRunnerSpec(ok.argv[specIdx + 1]!)
      expect(decoded.additionalWritableRoots).toContain(realTarget)
    } finally {
      await ctx.fiber.dispose()
    }
  })

  it('rejects host temp root inside workspace with SANDBOX_INVALID_TEMP_ROOT', async () => {
    const workspace = makeTempDir('psec-integ-temp-ws-')
    const innerTemp = join(workspace, 'tmp')
    mkdirSync(innerTemp)

    const ctx = new Context()
    await ctx.plugin(WindowsPsecSandboxProvider)
    try {
      const provider = ctx.sandbox as WindowsPsecSandboxProvider
      provider.internals.getTempRoot = () => innerTemp

      let caught: unknown
      try {
        await provider.confine(['pwsh.exe'], {
          mode: 'workspace-write',
          workspaceRoot: workspace,
        })
      } catch (err) {
        caught = err
      }
      expect(caught).toBeInstanceOf(SandboxPreparationError)
      expect((caught as SandboxPreparationError).code).toBe('SANDBOX_INVALID_TEMP_ROOT')
    } finally {
      await ctx.fiber.dispose()
    }
  })

  it('reuses per-session private temp directories and removes them on provider dispose', async () => {
    const workspace = makeTempDir('psec-integ-sess-ws-')
    const ctx = new Context()
    await ctx.plugin(WindowsPsecSandboxProvider)

    const sessionA = 'session-alpha' as SessionId
    const sessionB = 'session-beta' as SessionId

    const extractSessionTemp = (argv: readonly string[]): string | undefined => {
      const idx = argv.indexOf('--spec-b64')
      return decodeRunnerSpec(argv[idx + 1]!).sessionTempDir
    }

    const wrapA1 = await ctx.sandbox.confine(['pwsh.exe'], {
      mode: 'workspace-write',
      workspaceRoot: workspace,
      sessionId: sessionA,
    })
    const wrapA2 = await ctx.sandbox.confine(['pwsh.exe'], {
      mode: 'workspace-write',
      workspaceRoot: workspace,
      sessionId: sessionA,
    })
    const wrapB = await ctx.sandbox.confine(['pwsh.exe'], {
      mode: 'workspace-write',
      workspaceRoot: workspace,
      sessionId: sessionB,
    })

    const tempA1 = extractSessionTemp(wrapA1.argv)
    const tempA2 = extractSessionTemp(wrapA2.argv)
    const tempB = extractSessionTemp(wrapB.argv)

    expect(tempA1).toBeDefined()
    expect(tempA1).toBe(tempA2)
    expect(tempB).toBeDefined()
    expect(tempB).not.toBe(tempA1)
    expect(existsSync(tempA1!)).toBe(true)
    expect(existsSync(tempB!)).toBe(true)

    // describe() inherits SandboxProvider default (undefined)
    expect(await ctx.sandbox.describe()).toBeUndefined()

    await ctx.fiber.dispose()
    expect(existsSync(tempA1!)).toBe(false)
    expect(existsSync(tempB!)).toBe(false)
  })

  it('cordis.patch.yml cleanly disables official id:sandbox and inserts sandbox-windows-psec over dsh-base', () => {
    interface PatchEntry {
      id?: string
      name?: string
      disabled?: boolean | string
      insert?: PatchEntry[]
      [key: string]: unknown
    }

    // Minimal yaml schema supporting dsh's !!js custom tag in base cordis.patch.yml
    const jsTag = new yaml.Type('!js', {
      kind: 'scalar',
      construct: (data: string) => `!!js:${data}`,
    })
    const jsTagFull = new yaml.Type('tag:yaml.org,2002:js', {
      kind: 'scalar',
      construct: (data: string) => `!!js:${data}`,
    })
    const schema = yaml.DEFAULT_SCHEMA.extend([jsTag, jsTagFull])

    const projectRoot = fileURLToPath(new URL('..', import.meta.url))
    const basePatchPath = resolve(
      projectRoot,
      '..',
      'external',
      'deepseek-harness',
      'packages',
      'bundle',
      'base',
      'cordis.patch.yml',
    )
    const pluginPatchPath = resolve(projectRoot, 'cordis.patch.yml')

    const basePatches = yaml.load(readFileSync(basePatchPath, 'utf8'), { schema }) as PatchEntry[]
    const pluginPatches = yaml.load(readFileSync(pluginPatchPath, 'utf8'), { schema }) as PatchEntry[]

    // Apply patch semantics matching vendor/include/src/patch.ts
    const rows: PatchEntry[] = []
    const byId = new Map<string, PatchEntry>()
    const applyList = (patches: PatchEntry[]) => {
      for (const patch of patches) {
        if (patch.insert) {
          for (const item of patch.insert) {
            const copy = { ...item }
            rows.push(copy)
            if (copy.id) byId.set(copy.id, copy)
          }
          continue
        }
        expect(patch.id).toBeTruthy()
        const target = byId.get(patch.id!)
        expect(target).toBeDefined()
        if (patch.name) {
          expect(target!.name).toBe(patch.name)
        }
        for (const [k, v] of Object.entries(patch)) {
          if (k === 'id' || k === 'name') continue
          target![k] = v
        }
      }
    }

    applyList(basePatches)
    expect(byId.get('sandbox')?.name).toBe('@deepseek-ai/dsh-sandbox-local')
    expect(byId.get('sandbox')?.disabled).toBeUndefined()

    applyList(pluginPatches)
    expect(byId.get('sandbox')?.name).toBe('@deepseek-ai/dsh-sandbox-local')
    expect(byId.get('sandbox')?.disabled).toBe(true)
    expect(byId.get('sandbox-windows-psec')?.name).toBe('dsh-sandbox-windows-psec')
    expect(byId.get('sandbox-windows-psec')?.disabled).toBeUndefined()
  })

  it('dynamically picks up lazily created DSH primary runtime directories on subsequent confine() calls', async () => {
    const workspace = makeTempDir('psec-integ-lazy-ws-')
    const customDshHome = makeTempDir('psec-integ-lazy-dsh-')
    const runtimeDir = join(customDshHome, DSH_RUNTIMES_DIR, DSH_PRIMARY_RUNTIME_DIR)
    const normalizedRuntime = normalizeWinPath(runtimeDir)

    const prevPrimaryRuntime = process.env.DSH_PRIMARY_RUNTIME
    delete process.env.DSH_PRIMARY_RUNTIME

    const ctx = new Context()
    ctx.provide('dshHomePath', (...segments: string[]) => join(customDshHome, ...segments))
    await ctx.plugin(WindowsPsecSandboxProvider)

    try {
      // First confine(): runtime directory does not exist yet
      const first = await ctx.sandbox.confine(['pwsh.exe'], {
        mode: 'read-only',
        workspaceRoot: workspace,
      })
      const firstSpec = decodeRunnerSpec(first.argv[first.argv.indexOf('--spec-b64') + 1]!)
      expect(firstSpec.runtimeReadOnlyPaths ?? []).not.toContain(normalizedRuntime)

      // Simulate lazy installation by load_workspace_dependencies
      mkdirSync(runtimeDir, { recursive: true })

      // Second confine(): runtime directory is now automatically included
      const second = await ctx.sandbox.confine(['pwsh.exe'], {
        mode: 'read-only',
        workspaceRoot: workspace,
      })
      const secondSpec = decodeRunnerSpec(second.argv[second.argv.indexOf('--spec-b64') + 1]!)
      expect(
        (secondSpec.runtimeReadOnlyPaths ?? []).map(p => p.toLowerCase()),
      ).toContain(normalizedRuntime.toLowerCase())
      expect(
        (secondSpec.runtimeReadOnlyPaths ?? []).map(p => p.toLowerCase()),
      ).not.toContain(normalizeWinPath(customDshHome).toLowerCase())
    } finally {
      if (prevPrimaryRuntime === undefined) {
        delete process.env.DSH_PRIMARY_RUNTIME
      } else {
        process.env.DSH_PRIMARY_RUNTIME = prevPrimaryRuntime
      }
      await ctx.fiber.dispose()
    }
  })

  it('propagates host dshHomePath and DSH_PRIMARY_RUNTIME through confine() even when child env is stripped, while respecting deniedPaths', async () => {
    const workspace = makeTempDir('psec-integ-host-rt-ws-')
    const customDshHome = makeTempDir('psec-integ-host-rt-dsh-')
    const installedRuntime = join(customDshHome, DSH_RUNTIMES_DIR, DSH_PRIMARY_RUNTIME_DIR)
    mkdirSync(installedRuntime, { recursive: true })
    writeFileSync(join(customDshHome, '.credentials.yaml'), 'secret-token', 'utf8')

    const inPlaceRuntime = makeTempDir('psec-integ-host-rt-inplace-')

    const prevPrimaryRuntime = process.env.DSH_PRIMARY_RUNTIME
    const prevDshHome = process.env.DSH_HOME
    process.env.DSH_PRIMARY_RUNTIME = inPlaceRuntime
    delete process.env.DSH_HOME

    const fullCaps: PsecCapabilities = {
      v1Supported: true,
      majorVersion: 1,
      minorVersion: 1,
      supportFlags: 0xf,
      fsDeny: true,
      fsEnumerate: true,
      networkIngress: true,
    }

    const ctx = new Context()
    ctx.provide('dshHomePath', (...segments: string[]) => join(customDshHome, ...segments))
    await ctx.plugin(WindowsPsecSandboxProvider)

    try {
      const confined = await ctx.sandbox.confine(['pwsh.exe'], {
        mode: 'workspace-write',
        workspaceRoot: workspace,
      })
      const decoded = decodeRunnerSpec(confined.argv[confined.argv.indexOf('--spec-b64') + 1]!)

      // Child env stripped of DSH_HOME and DSH_PRIMARY_RUNTIME (e.g. PTC mode)
      const strippedChildEnv: NodeJS.ProcessEnv = { PATH: '' }
      const psecSpec = buildPsecSpecInput(decoded, 'pwsh.exe', undefined, fullCaps, strippedChildEnv)
      const roLower = (psecSpec.fsReadOnly ?? []).map(p => p.toLowerCase())

      expect(roLower).toContain(normalizeWinPath(installedRuntime).toLowerCase())
      expect(roLower).toContain(normalizeWinPath(inPlaceRuntime).toLowerCase())
      expect(roLower).not.toContain(normalizeWinPath(customDshHome).toLowerCase())

      // deniedPaths configured on provider overrides the auto-allowed runtime directory
      const denyCtx = new Context()
      denyCtx.provide('dshHomePath', (...segments: string[]) => join(customDshHome, ...segments))
      await denyCtx.plugin(WindowsPsecSandboxProvider, {
        deniedPaths: [installedRuntime],
      })
      try {
        const denyConfined = await denyCtx.sandbox.confine(['pwsh.exe'], {
          mode: 'read-only',
          workspaceRoot: workspace,
        })
        const denyDecoded = decodeRunnerSpec(
          denyConfined.argv[denyConfined.argv.indexOf('--spec-b64') + 1]!,
        )
        const denyPsecSpec = buildPsecSpecInput(
          denyDecoded,
          'pwsh.exe',
          undefined,
          fullCaps,
          strippedChildEnv,
        )
        const denyRoLower = (denyPsecSpec.fsReadOnly ?? []).map(p => p.toLowerCase())
        const denyListLower = (denyPsecSpec.fsDeny ?? []).map(p => p.toLowerCase())

        expect(denyRoLower).not.toContain(normalizeWinPath(installedRuntime).toLowerCase())
        expect(denyListLower).toContain(normalizeWinPath(installedRuntime).toLowerCase())
      } finally {
        await denyCtx.fiber.dispose()
      }

      // Throwing dshHomePath falls back cleanly to host DSH_HOME
      const fallbackHome = makeTempDir('psec-integ-host-rt-fallback-')
      const fallbackRuntime = join(fallbackHome, DSH_RUNTIMES_DIR, DSH_PRIMARY_RUNTIME_DIR)
      mkdirSync(fallbackRuntime, { recursive: true })
      process.env.DSH_HOME = fallbackHome

      const throwCtx = new Context()
      throwCtx.provide('dshHomePath', () => {
        throw new Error('simulated dshHomePath failure')
      })
      await throwCtx.plugin(WindowsPsecSandboxProvider)
      try {
        const fbConfined = await throwCtx.sandbox.confine(['pwsh.exe'], {
          mode: 'read-only',
          workspaceRoot: workspace,
        })
        const fbDecoded = decodeRunnerSpec(
          fbConfined.argv[fbConfined.argv.indexOf('--spec-b64') + 1]!,
        )
        expect(
          (fbDecoded.runtimeReadOnlyPaths ?? []).map(p => p.toLowerCase()),
        ).toContain(normalizeWinPath(fallbackRuntime).toLowerCase())
      } finally {
        await throwCtx.fiber.dispose()
      }
    } finally {
      if (prevPrimaryRuntime === undefined) {
        delete process.env.DSH_PRIMARY_RUNTIME
      } else {
        process.env.DSH_PRIMARY_RUNTIME = prevPrimaryRuntime
      }
      if (prevDshHome === undefined) {
        delete process.env.DSH_HOME
      } else {
        process.env.DSH_HOME = prevDshHome
      }
      await ctx.fiber.dispose()
    }
  })
})

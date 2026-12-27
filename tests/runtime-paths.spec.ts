import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'
import type { PsecCapabilities } from '../src/native.js'
import {
  DSH_PRIMARY_RUNTIME_DIR,
  DSH_RUNTIMES_DIR,
  collectDefaultReadOnlyPaths,
  collectDshRuntimeReadOnlyPaths,
  normalizeWinPath,
  resolveDshHome,
} from '../src/paths.js'
import {
  buildPsecSpecInput,
  decodeRunnerSpec,
  encodeRunnerSpec,
  type RunnerSpec,
} from '../src/policy.js'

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

function hasPathCaseInsensitive(paths: readonly string[], target: string): boolean {
  const expected = normalizeWinPath(target).toLowerCase()
  return paths.some(item => normalizeWinPath(item).toLowerCase() === expected)
}

const fullCaps: PsecCapabilities = {
  v1Supported: true,
  majorVersion: 1,
  minorVersion: 1,
  supportFlags: 0xf,
  fsDeny: true,
  fsEnumerate: true,
  networkIngress: true,
}

describe('resolveDshHome', () => {
  it('defaults to <USERPROFILE>\\.dsh when DSH_HOME is unset, empty, or whitespace-only', () => {
    const fakeProfile = makeTempDir('psec-dsh-profile-')
    const expected = resolve(join(fakeProfile, '.dsh'))

    expect(resolveDshHome({ env: { USERPROFILE: fakeProfile } })).toBe(expected)
    expect(resolveDshHome({ env: { USERPROFILE: fakeProfile, DSH_HOME: '' } })).toBe(expected)
    expect(resolveDshHome({ env: { USERPROFILE: fakeProfile, DSH_HOME: '   \t  ' } })).toBe(expected)
  })

  it('uses fallbackEnv USERPROFILE when child env omits USERPROFILE and avoids os.homedir when env is explicit', () => {
    const fallbackProfile = makeTempDir('psec-dsh-fallback-profile-')
    expect(
      resolveDshHome({
        env: {},
        fallbackEnv: { USERPROFILE: fallbackProfile },
      }),
    ).toBe(resolve(join(fallbackProfile, '.dsh')))

    expect(resolveDshHome({ env: {} })).toBeUndefined()
  })

  it('resolves explicit DSH_HOME for absolute, relative, and tilde-prefixed paths', () => {
    const fakeProfile = makeTempDir('psec-dsh-tilde-profile-')
    const absoluteTarget = makeTempDir('psec-dsh-abs-')

    // Absolute path (case-insensitive env key)
    expect(
      resolveDshHome({ env: { USERPROFILE: fakeProfile, dsh_home: absoluteTarget } }),
    ).toBe(resolve(absoluteTarget))

    // Relative path resolved against cwd
    const rel = relative(process.cwd(), absoluteTarget)
    expect(
      resolveDshHome({ env: { USERPROFILE: fakeProfile, DSH_HOME: rel } }),
    ).toBe(resolve(rel))

    // Leading ~, ~/..., and ~\...
    expect(resolveDshHome({ env: { USERPROFILE: fakeProfile, DSH_HOME: '~' } })).toBe(
      resolve(fakeProfile),
    )
    expect(resolveDshHome({ env: { USERPROFILE: fakeProfile, DSH_HOME: '~/custom-dsh' } })).toBe(
      resolve(join(fakeProfile, 'custom-dsh')),
    )
    expect(resolveDshHome({ env: { USERPROFILE: fakeProfile, DSH_HOME: '~\\custom-dsh' } })).toBe(
      resolve(join(fakeProfile, 'custom-dsh')),
    )
  })
})

describe('collectDshRuntimeReadOnlyPaths & collectDefaultReadOnlyPaths', () => {
  it('collects default <USERPROFILE>\\.dsh\\dsh-runtimes\\dsh-primary-runtime without exposing <DSH_HOME>', () => {
    const fakeProfile = makeTempDir('psec-rt-default-profile-')
    const dshHome = join(fakeProfile, '.dsh')
    const runtimeDir = join(dshHome, DSH_RUNTIMES_DIR, DSH_PRIMARY_RUNTIME_DIR)
    mkdirSync(runtimeDir, { recursive: true })
    writeFileSync(join(dshHome, '.credentials.yaml'), 'secret: 1', 'utf8')

    for (const dshHomeValue of [undefined, '', '   ']) {
      const env: NodeJS.ProcessEnv = {
        USERPROFILE: fakeProfile,
        ...(dshHomeValue === undefined ? {} : { DSH_HOME: dshHomeValue }),
      }
      const runtimePaths = collectDshRuntimeReadOnlyPaths({ readIsolation: 'strict', env })
      expect(hasPathCaseInsensitive(runtimePaths, runtimeDir)).toBe(true)
      expect(hasPathCaseInsensitive(runtimePaths, dshHome)).toBe(false)
      expect(hasPathCaseInsensitive(runtimePaths, fakeProfile)).toBe(false)

      const defaultPaths = collectDefaultReadOnlyPaths('pwsh.exe', { readIsolation: 'strict', env })
      expect(hasPathCaseInsensitive(defaultPaths, runtimeDir)).toBe(true)
      expect(hasPathCaseInsensitive(defaultPaths, dshHome)).toBe(false)
      expect(hasPathCaseInsensitive(defaultPaths, fakeProfile)).toBe(false)
    }
  })

  it('collects explicit DSH_HOME runtime dir for absolute, relative, ~/ and ~\\ paths', () => {
    const fakeProfile = makeTempDir('psec-rt-explicit-profile-')
    const customUnderProfile = join(fakeProfile, 'alt-dsh')
    const profileRuntimeDir = join(customUnderProfile, DSH_RUNTIMES_DIR, DSH_PRIMARY_RUNTIME_DIR)
    mkdirSync(profileRuntimeDir, { recursive: true })

    const absHome = makeTempDir('psec-rt-explicit-abs-')
    const absRuntimeDir = join(absHome, DSH_RUNTIMES_DIR, DSH_PRIMARY_RUNTIME_DIR)
    mkdirSync(absRuntimeDir, { recursive: true })

    // Absolute
    expect(
      hasPathCaseInsensitive(
        collectDshRuntimeReadOnlyPaths({
          readIsolation: 'strict',
          env: { USERPROFILE: fakeProfile, DSH_HOME: absHome },
        }),
        absRuntimeDir,
      ),
    ).toBe(true)

    // Relative
    const relHome = relative(process.cwd(), absHome)
    expect(
      hasPathCaseInsensitive(
        collectDshRuntimeReadOnlyPaths({
          readIsolation: 'strict',
          env: { USERPROFILE: fakeProfile, DSH_HOME: relHome },
        }),
        absRuntimeDir,
      ),
    ).toBe(true)

    // ~/... and ~\...
    for (const tildePath of ['~/alt-dsh', '~\\alt-dsh']) {
      const paths = collectDshRuntimeReadOnlyPaths({
        readIsolation: 'strict',
        env: { USERPROFILE: fakeProfile, DSH_HOME: tildePath },
      })
      expect(hasPathCaseInsensitive(paths, profileRuntimeDir)).toBe(true)
      expect(hasPathCaseInsensitive(paths, customUnderProfile)).toBe(false)
    }
  })

  it('includes DSH_PRIMARY_RUNTIME in-place dir and resolves junction real targets', () => {
    const fakeProfile = makeTempDir('psec-rt-inplace-profile-')
    const realRuntime = makeTempDir('psec-rt-inplace-real-')
    const junctionParent = makeTempDir('psec-rt-inplace-junc-parent-')
    const junctionRuntime = join(junctionParent, 'linked-runtime')
    symlinkSync(realRuntime, junctionRuntime, 'junction')

    const paths = collectDshRuntimeReadOnlyPaths({
      readIsolation: 'strict',
      env: {
        USERPROFILE: fakeProfile,
        DSH_PRIMARY_RUNTIME: junctionRuntime,
      },
    })
    expect(hasPathCaseInsensitive(paths, realRuntime)).toBe(true)
  })

  it('filters out non-existent paths, files, volume roots, <DSH_HOME>, and %USERPROFILE% in strict mode', () => {
    const fakeProfile = makeTempDir('psec-rt-safety-profile-')
    const dshHome = join(fakeProfile, '.dsh')
    mkdirSync(dshHome, { recursive: true })
    const regularFile = join(fakeProfile, 'not-a-dir.txt')
    writeFileSync(regularFile, 'x', 'utf8')

    const profileJunction = join(makeTempDir('psec-rt-safety-junc-'), 'link-to-profile')
    symlinkSync(fakeProfile, profileJunction, 'junction')

    // Missing directory
    expect(
      collectDshRuntimeReadOnlyPaths({
        readIsolation: 'strict',
        env: { USERPROFILE: fakeProfile, DSH_PRIMARY_RUNTIME: join(fakeProfile, 'missing') },
      }),
    ).toEqual([])

    // Regular file
    expect(
      collectDshRuntimeReadOnlyPaths({
        readIsolation: 'strict',
        env: { USERPROFILE: fakeProfile, DSH_PRIMARY_RUNTIME: regularFile },
      }),
    ).toEqual([])

    // Volume root (e.g. C:\)
    expect(
      collectDshRuntimeReadOnlyPaths({
        readIsolation: 'strict',
        env: { USERPROFILE: fakeProfile, DSH_PRIMARY_RUNTIME: 'C:\\' },
      }),
    ).toEqual([])

    // %USERPROFILE% directly, via ~, or via junction in strict mode
    for (const unsafeTarget of [fakeProfile, '~', profileJunction]) {
      expect(
        collectDshRuntimeReadOnlyPaths({
          readIsolation: 'strict',
          env: { USERPROFILE: fakeProfile, DSH_PRIMARY_RUNTIME: unsafeTarget },
        }),
      ).toEqual([])
    }

    // <DSH_HOME> itself is never granted
    expect(
      collectDshRuntimeReadOnlyPaths({
        readIsolation: 'strict',
        env: { USERPROFILE: fakeProfile, DSH_PRIMARY_RUNTIME: dshHome },
      }),
    ).toEqual([])
  })

  it('discovers runtime via fallbackEnv when child env strips USERPROFILE and DSH_HOME', () => {
    const hostProfile = makeTempDir('psec-rt-fallback-profile-')
    const runtimeDir = join(hostProfile, '.dsh', DSH_RUNTIMES_DIR, DSH_PRIMARY_RUNTIME_DIR)
    mkdirSync(runtimeDir, { recursive: true })

    const paths = collectDefaultReadOnlyPaths('pwsh.exe', {
      readIsolation: 'strict',
      env: {},
      fallbackEnv: { USERPROFILE: hostProfile },
    })
    expect(hasPathCaseInsensitive(paths, runtimeDir)).toBe(true)
    expect(hasPathCaseInsensitive(paths, join(hostProfile, '.dsh'))).toBe(false)
    expect(hasPathCaseInsensitive(paths, hostProfile)).toBe(false)
  })
})

describe('RunnerSpec & buildPsecSpecInput runtime precedence', () => {
  it('decodes legacy RunnerSpec payloads without runtimeReadOnlyPaths and round-trips runtimeReadOnlyPaths', () => {
    const workspace = makeTempDir('psec-policy-ws-')
    const runtimeDir = makeTempDir('psec-policy-rt-')

    const legacyPayload = Buffer.from(
      JSON.stringify({
        mode: 'read-only',
        workspaceRoot: workspace,
        additionalWritableRoots: [],
        readIsolation: 'strict',
        networkAccess: 'allow',
        extraReadOnlyPaths: [],
        deniedPaths: [],
        uiRestrictions: 0,
        disallowWin32kSystemCalls: false,
      }),
      'utf8',
    ).toString('base64')

    const decodedLegacy = decodeRunnerSpec(legacyPayload)
    expect(decodedLegacy.runtimeReadOnlyPaths).toBeUndefined()

    const withRuntime: RunnerSpec = {
      ...decodedLegacy,
      runtimeReadOnlyPaths: [runtimeDir],
    }
    const roundTripped = decodeRunnerSpec(encodeRunnerSpec(withRuntime))
    expect(roundTripped.runtimeReadOnlyPaths).toEqual([runtimeDir])
  })

  it('ensures deniedPaths and workspace-write roots take precedence over auto-allowed runtime paths', () => {
    const workspace = makeTempDir('psec-policy-prec-ws-')
    const fakeProfile = makeTempDir('psec-policy-prec-profile-')
    const runtimeDir = join(fakeProfile, '.dsh', DSH_RUNTIMES_DIR, DSH_PRIMARY_RUNTIME_DIR)
    mkdirSync(runtimeDir, { recursive: true })

    const env: NodeJS.ProcessEnv = { USERPROFILE: fakeProfile }

    // 1. Auto-included in fsReadOnly by default
    const baseSpec: RunnerSpec = {
      mode: 'workspace-write',
      workspaceRoot: workspace,
      additionalWritableRoots: [],
      readIsolation: 'strict',
      networkAccess: 'allow',
      extraReadOnlyPaths: [],
      deniedPaths: [],
      uiRestrictions: 0,
      disallowWin32kSystemCalls: false,
    }
    const psecDefault = buildPsecSpecInput(baseSpec, 'pwsh.exe', undefined, fullCaps, env)
    expect(hasPathCaseInsensitive(psecDefault.fsReadOnly ?? [], runtimeDir)).toBe(true)

    // 2. deniedPaths overrides the auto-allowed runtime directory
    const psecDenied = buildPsecSpecInput(
      { ...baseSpec, deniedPaths: [runtimeDir], runtimeReadOnlyPaths: [runtimeDir] },
      'pwsh.exe',
      undefined,
      fullCaps,
      env,
    )
    expect(hasPathCaseInsensitive(psecDenied.fsReadOnly ?? [], runtimeDir)).toBe(false)
    expect(hasPathCaseInsensitive(psecDenied.fsDeny ?? [], runtimeDir)).toBe(true)

    // 3. workspace-write writable root takes precedence so PSEC does not downgrade to read-only
    const psecWritable = buildPsecSpecInput(
      { ...baseSpec, additionalWritableRoots: [runtimeDir], runtimeReadOnlyPaths: [runtimeDir] },
      'pwsh.exe',
      undefined,
      fullCaps,
      env,
    )
    expect(hasPathCaseInsensitive(psecWritable.fsReadWrite ?? [], runtimeDir)).toBe(true)
    expect(hasPathCaseInsensitive(psecWritable.fsReadOnly ?? [], runtimeDir)).toBe(false)
  })
})

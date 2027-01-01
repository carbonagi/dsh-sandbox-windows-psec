import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'
import type { PsecCapabilities } from '../src/native.js'
import {
  collectHostReadOnlyPaths,
  dedupePathsCaseInsensitive,
  isSameOrDescendantPath,
  isVolumeRoot,
  normalizeWinPath,
  subtractPathTreesCaseInsensitive,
  subtractPathsCaseInsensitive,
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

const capsV1_2: PsecCapabilities = {
  v1Supported: true,
  majorVersion: 1,
  minorVersion: 2,
  supportFlags: 0xf,
  fsDeny: true,
  fsEnumerate: true,
  networkIngress: true,
}

const capsV1_1: PsecCapabilities = {
  v1Supported: true,
  majorVersion: 1,
  minorVersion: 1,
  supportFlags: 0xf,
  fsDeny: true,
  fsEnumerate: true,
  networkIngress: true,
}

const capsV1_0: PsecCapabilities = {
  v1Supported: true,
  majorVersion: 1,
  minorVersion: 0,
  supportFlags: 0x0,
  fsDeny: false,
  fsEnumerate: false,
  networkIngress: false,
}

describe('path normalization, deduplication, and subtraction', () => {
  it('preserves volume roots in dedupePathsCaseInsensitive and deduplicates case-insensitively', () => {
    expect(isVolumeRoot('C:\\')).toBe(true)
    expect(isVolumeRoot('c:/')).toBe(true)
    expect(isVolumeRoot('C:\\Windows')).toBe(false)

    const deduped = dedupePathsCaseInsensitive(['C:\\', 'c:/', 'D:\\', 'd:\\', '  ', 'C:\\Windows', 'c:\\windows\\'])
    expect(deduped.map(p => p.toLowerCase())).toEqual(['c:\\', 'd:\\', 'c:\\windows'])
  })

  it('performs exact subtraction via subtractPathsCaseInsensitive without removing ancestors', () => {
    const remaining = subtractPathsCaseInsensitive(
      ['C:\\', 'C:\\Workspace', 'D:\\Data'],
      ['c:\\workspace\\'],
    )
    expect(remaining.map(p => p.toLowerCase())).toEqual(['c:\\', 'd:\\data'])
  })

  it('performs tree/prefix-aware subtraction via subtractPathTreesCaseInsensitive', () => {
    expect(isSameOrDescendantPath('C:\\foo\\bar', 'C:\\foo')).toBe(true)
    expect(isSameOrDescendantPath('C:\\foobar', 'C:\\foo')).toBe(false)
    expect(isSameOrDescendantPath('C:\\Users\\alice', 'C:\\')).toBe(true)
    expect(isSameOrDescendantPath('C:\\', 'C:\\Users\\alice')).toBe(false)

    const subDenied = subtractPathTreesCaseInsensitive(
      ['C:\\', 'C:\\foo', 'C:\\foo\\bar', 'C:\\foobar', 'D:\\'],
      ['c:\\foo\\'],
    )
    expect(subDenied.map(p => p.toLowerCase())).toEqual(['c:\\', 'c:\\foobar', 'd:\\'])

    const driveDenied = subtractPathTreesCaseInsensitive(
      ['C:\\', 'C:\\Windows', 'C:\\Users\\alice', 'D:\\', 'D:\\Work'],
      ['c:\\'],
    )
    expect(driveDenied.map(p => p.toLowerCase())).toEqual(['d:\\', 'd:\\work'])

    const uncDenied = subtractPathTreesCaseInsensitive(
      ['\\\\fileserver\\share', '\\\\fileserver\\share\\sub', '\\\\fileserver\\share2'],
      ['\\\\fileserver\\share'],
    )
    expect(uncDenied.map(p => p.toLowerCase())).toEqual(['\\\\fileserver\\share2'])
  })
})

describe('collectHostReadOnlyPaths', () => {
  it('combines ready drive roots and extraReadOnlyPaths', () => {
    const paths = collectHostReadOnlyPaths({
      readyDriveRoots: ['C:\\', 'D:\\'],
      extraReadOnlyPaths: ['\\\\fileserver\\docs', 'Y:\\shared'],
    })

    const lower = paths.map(p => p.toLowerCase())
    expect(lower).toEqual(['c:\\', 'd:\\', '\\\\fileserver\\docs\\', 'y:\\shared'])
  })

  it('expands accessible top-level ordinary directories when expandDriveTopLevelDirs is true, skipping files and junctions', () => {
    const fakeDrive = makeTempDir('psec-fake-drive-')
    const ordinaryDir = join(fakeDrive, 'Projects')
    const junctionTarget = makeTempDir('psec-fake-drive-target-')
    const junctionDir = join(fakeDrive, 'LinkedDir')
    const rootFile = join(fakeDrive, 'pagefile.sys')

    mkdirSync(ordinaryDir)
    symlinkSync(junctionTarget, junctionDir, 'junction')
    writeFileSync(rootFile, 'root-file', 'utf8')

    const paths = collectHostReadOnlyPaths({
      readyDriveRoots: [fakeDrive],
      expandDriveTopLevelDirs: true,
    })

    expect(hasPathCaseInsensitive(paths, fakeDrive)).toBe(true)
    expect(hasPathCaseInsensitive(paths, ordinaryDir)).toBe(true)
    expect(hasPathCaseInsensitive(paths, junctionDir)).toBe(false)
    expect(hasPathCaseInsensitive(paths, junctionTarget)).toBe(false)
    expect(hasPathCaseInsensitive(paths, rootFile)).toBe(false)
  })
})

describe('RunnerSpec & buildPsecSpecInput', () => {
  it('round-trips RunnerSpec via encodeRunnerSpec/decodeRunnerSpec and validates required fields', () => {
    const workspace = makeTempDir('psec-spec-ws-')
    const extra = makeTempDir('psec-spec-extra-')
    const spec: RunnerSpec = {
      mode: 'workspace-write',
      workspaceRoot: workspace,
      additionalWritableRoots: [extra],
      sessionTempDir: tmpdir(),
      networkAccess: 'deny',
      extraReadOnlyPaths: ['\\\\server\\share'],
      deniedPaths: [join(workspace, 'secret')],
      uiRestrictions: 0x10,
      disallowWin32kSystemCalls: true,
    }

    const decoded = decodeRunnerSpec(encodeRunnerSpec(spec))
    expect(decoded).toEqual(spec)
    expect('readIsolation' in decoded).toBe(false)
    expect('runtimeReadOnlyPaths' in decoded).toBe(false)

    expect(() => decodeRunnerSpec('not-valid-base64!!!')).toThrow()
    expect(() =>
      decodeRunnerSpec(
        Buffer.from(JSON.stringify({ ...spec, mode: 'invalid' }), 'utf8').toString('base64'),
      ),
    ).toThrow(/unknown sandbox mode/u)
  })

  it('builds host-wide read-only PSEC v1.2 spec with exact fsReadWrite subtraction and tree fsDeny subtraction', () => {
    const workspace = makeTempDir('psec-policy-v12-ws-')
    const writableChild = join(workspace, 'sub')
    mkdirSync(writableChild)
    const deniedDir = join(workspace, 'secret')
    mkdirSync(deniedDir)
    const deniedUserDir = 'C:\\Users\\demo\\.ssh'

    const spec: RunnerSpec = {
      mode: 'workspace-write',
      workspaceRoot: workspace,
      additionalWritableRoots: [writableChild],
      networkAccess: 'allow',
      extraReadOnlyPaths: [workspace, '\\\\server\\share'],
      deniedPaths: [deniedDir, deniedUserDir],
      uiRestrictions: 0,
      disallowWin32kSystemCalls: false,
    }

    const psec = buildPsecSpecInput(spec, undefined, capsV1_2, ['C:\\', 'D:\\'])

    expect(psec.fsEnumerate).toBeUndefined()
    expect(hasPathCaseInsensitive(psec.fsReadOnly ?? [], 'C:\\')).toBe(true)
    expect(hasPathCaseInsensitive(psec.fsReadOnly ?? [], 'D:\\')).toBe(true)
    expect(hasPathCaseInsensitive(psec.fsReadOnly ?? [], '\\\\server\\share')).toBe(true)

    expect(hasPathCaseInsensitive(psec.fsReadWrite ?? [], workspace)).toBe(true)
    expect(hasPathCaseInsensitive(psec.fsReadOnly ?? [], workspace)).toBe(false)

    expect(hasPathCaseInsensitive(psec.fsDeny ?? [], deniedDir)).toBe(true)
    expect(hasPathCaseInsensitive(psec.fsDeny ?? [], deniedUserDir)).toBe(true)

    const psecDenyAncestor = buildPsecSpecInput(
      { ...spec, deniedPaths: [workspace] },
      undefined,
      capsV1_2,
      ['C:\\'],
    )
    expect(hasPathCaseInsensitive(psecDenyAncestor.fsReadWrite ?? [], workspace)).toBe(false)
    expect(hasPathCaseInsensitive(psecDenyAncestor.fsReadWrite ?? [], writableChild)).toBe(false)
    expect(hasPathCaseInsensitive(psecDenyAncestor.fsReadOnly ?? [], 'C:\\')).toBe(true)
  })

  it('enables top-level drive expansion and fsEnumerate on PSEC minorVersion < 2', () => {
    const fakeDrive = makeTempDir('psec-policy-v11-drive-')
    const subDir = join(fakeDrive, 'Tools')
    const deniedDrive = makeTempDir('psec-policy-v11-denied-drive-')
    mkdirSync(subDir)
    const workspace = makeTempDir('psec-policy-v11-ws-')

    const spec: RunnerSpec = {
      mode: 'read-only',
      workspaceRoot: workspace,
      additionalWritableRoots: [],
      networkAccess: 'allow',
      extraReadOnlyPaths: [],
      deniedPaths: [deniedDrive],
      uiRestrictions: 0,
      disallowWin32kSystemCalls: false,
    }

    const psecV11 = buildPsecSpecInput(spec, undefined, capsV1_1, [fakeDrive, deniedDrive])
    expect(hasPathCaseInsensitive(psecV11.fsReadOnly ?? [], subDir)).toBe(true)
    expect(hasPathCaseInsensitive(psecV11.fsReadOnly ?? [], deniedDrive)).toBe(false)
    expect(hasPathCaseInsensitive(psecV11.fsEnumerate ?? [], fakeDrive)).toBe(true)
    expect(hasPathCaseInsensitive(psecV11.fsEnumerate ?? [], deniedDrive)).toBe(false)

    expect(() => buildPsecSpecInput(spec, undefined, capsV1_0, [fakeDrive])).toThrow(/fs_deny/u)

    const psecV10 = buildPsecSpecInput({ ...spec, deniedPaths: [] }, undefined, capsV1_0, [fakeDrive])
    expect(hasPathCaseInsensitive(psecV10.fsReadOnly ?? [], subDir)).toBe(true)
    expect(psecV10.fsEnumerate).toBeUndefined()
  })
})

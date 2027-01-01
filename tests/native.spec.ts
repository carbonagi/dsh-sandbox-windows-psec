import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'
import { getNativeAddon } from '../src/native.js'
import { collectHostReadOnlyPaths } from '../src/paths.js'

const tempDirs: string[] = []

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  tempDirs.push(dir)
  return dir
}

afterAll(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true })
  }
})

function readVtableFieldOffset(buf: Buffer, tablePos: number, vtableSlot: number): number {
  const soff = buf.readInt32LE(tablePos)
  const vtablePos = tablePos - soff
  const vtableLen = buf.readUInt16LE(vtablePos)
  if (vtableSlot >= vtableLen) return 0
  return buf.readUInt16LE(vtablePos + vtableSlot)
}

function readFbString(buf: Buffer, fieldPos: number): string {
  const uoff = buf.readUInt32LE(fieldPos)
  const strPos = fieldPos + uoff
  const len = buf.readUInt32LE(strPos)
  return buf.subarray(strPos + 4, strPos + 4 + len).toString('utf8')
}

function readFbStringVector(buf: Buffer, fieldPos: number): string[] {
  const uoff = buf.readUInt32LE(fieldPos)
  const vecPos = fieldPos + uoff
  const count = buf.readUInt32LE(vecPos)
  const out: string[] = []
  for (let i = 0; i < count; i++) {
    out.push(readFbString(buf, vecPos + 4 + i * 4))
  }
  return out
}

describe('psec_native addon', () => {
  const native = getNativeAddon()

  it('probes Windows 11 PSEC v1 capabilities', () => {
    const caps = native.probePsec()
    expect(caps.v1Supported).toBe(true)
    expect(caps.majorVersion).toBe(1)
    expect(caps.minorVersion).toBeGreaterThanOrEqual(0)
    expect(typeof caps.supportFlags).toBe('number')
    expect(caps.fsDeny).toBe((caps.supportFlags & 0x1) !== 0)
    expect(caps.fsEnumerate).toBe((caps.supportFlags & 0x4) !== 0)
    expect(caps.networkIngress).toBe((caps.supportFlags & 0x8) !== 0)
  })

  it('enumerates ready local drive roots including the system drive', () => {
    const roots = native.getReadyDriveRoots()
    expect(roots.length).toBeGreaterThan(0)
    const seen = new Set<string>()
    for (const root of roots) {
      expect(root).toMatch(/^[A-Za-z]:\\$/u)
      const key = root.toLowerCase()
      expect(seen.has(key)).toBe(false)
      seen.add(key)
    }
    const systemDrive = `${(process.env.SystemDrive ?? 'C:').replace(/[\\/]+$/u, '')}\\`.toLowerCase()
    expect(roots.map(r => r.toLowerCase())).toContain(systemDrive)
  })

  it('encodes PSEC v1.0 FlatBuffer with exact identifier, vtable slots, and fields', () => {
    const buf = native.buildPsecSpec({
      capabilities: ['internetClient', 'networkLoopback'],
      disallowWin32kSystemCalls: true,
      uiRestrictions: 0x3f,
      fsReadWrite: ['C:\\Work\\rw'],
      fsReadOnly: ['C:\\Windows', 'C:\\Program Files'],
      fsDeny: ['C:\\Work\\rw\\secret'],
      egressDefault: 'allow',
      allowedAppContainerPeer: 'DSH-Loopback',
    })

    expect(buf.subarray(4, 8).toString('ascii')).toBe('PSEC')
    const rootPos = buf.readUInt32LE(0)

    // slot 4: SchemaVersion (1.0)
    const verOff = readVtableFieldOffset(buf, rootPos, 4)
    expect(verOff).toBeGreaterThan(0)
    expect(buf.readUInt16LE(rootPos + verOff)).toBe(1)
    expect(buf.readUInt16LE(rootPos + verOff + 2)).toBe(0)

    // slot 6: capabilities
    const capsOff = readVtableFieldOffset(buf, rootPos, 6)
    expect(capsOff).toBeGreaterThan(0)
    expect(readFbString(buf, rootPos + capsOff)).toBe('internetClient,networkLoopback')

    // slot 8: disallow_win32k_system_calls
    const win32kOff = readVtableFieldOffset(buf, rootPos, 8)
    expect(win32kOff).toBeGreaterThan(0)
    expect(buf.readUInt8(rootPos + win32kOff)).toBe(1)

    // slot 10: ui_restrictions
    const uiOff = readVtableFieldOffset(buf, rootPos, 10)
    expect(uiOff).toBeGreaterThan(0)
    expect(buf.readBigUInt64LE(rootPos + uiOff)).toBe(0x3fn)

    // slot 12, 14, 16: fs_read_write, fs_read_only, fs_deny
    const rwOff = readVtableFieldOffset(buf, rootPos, 12)
    const roOff = readVtableFieldOffset(buf, rootPos, 14)
    const denyOff = readVtableFieldOffset(buf, rootPos, 16)
    expect(readFbStringVector(buf, rootPos + rwOff)).toEqual(['C:\\Work\\rw'])
    expect(readFbStringVector(buf, rootPos + roOff)).toEqual(['C:\\Windows', 'C:\\Program Files'])
    expect(readFbStringVector(buf, rootPos + denyOff)).toEqual(['C:\\Work\\rw\\secret'])

    // slot 18: network_policy -> egress (slot 6) & allowed_appcontainer_peer (slot 8)
    const netOff = readVtableFieldOffset(buf, rootPos, 18)
    expect(netOff).toBeGreaterThan(0)
    const netPos = rootPos + netOff + buf.readUInt32LE(rootPos + netOff)
    const egressOff = readVtableFieldOffset(buf, netPos, 6)
    expect(egressOff).toBeGreaterThan(0)
    const egressPos = netPos + egressOff + buf.readUInt32LE(netPos + egressOff)
    const egressDefaultOff = readVtableFieldOffset(buf, egressPos, 4)
    expect(egressDefaultOff).toBeGreaterThan(0)
    expect(buf.readInt8(egressPos + egressDefaultOff)).toBe(1) // allow

    const peerOff = readVtableFieldOffset(buf, netPos, 8)
    expect(peerOff).toBeGreaterThan(0)
    expect(readFbString(buf, netPos + peerOff)).toBe('DSH-Loopback')
  })

  it('auto-upgrades PSEC FlatBuffer to v1.1 when fsEnumerate or ingress is set', () => {
    const buf = native.buildPsecSpec({
      fsReadOnly: ['C:\\Windows'],
      fsEnumerate: ['C:\\Users'],
      egressDefault: 'allow',
      ingressDefault: 'deny',
      ingressHostLoopback: 'allow',
    })

    expect(buf.subarray(4, 8).toString('ascii')).toBe('PSEC')
    const rootPos = buf.readUInt32LE(0)
    const verOff = readVtableFieldOffset(buf, rootPos, 4)
    expect(buf.readUInt16LE(rootPos + verOff)).toBe(1)
    expect(buf.readUInt16LE(rootPos + verOff + 2)).toBe(1)

    // slot 20: fs_enumerate
    const enumOff = readVtableFieldOffset(buf, rootPos, 20)
    expect(enumOff).toBeGreaterThan(0)
    expect(readFbStringVector(buf, rootPos + enumOff)).toEqual(['C:\\Users'])

    // network_policy.ingress (slot 10) -> host_loopback (slot 6)
    const netOff = readVtableFieldOffset(buf, rootPos, 18)
    const netPos = rootPos + netOff + buf.readUInt32LE(rootPos + netOff)
    const ingressOff = readVtableFieldOffset(buf, netPos, 10)
    expect(ingressOff).toBeGreaterThan(0)
    const ingressPos = netPos + ingressOff + buf.readUInt32LE(netPos + ingressOff)
    const hostLoopbackOff = readVtableFieldOffset(buf, ingressPos, 6)
    expect(hostLoopbackOff).toBeGreaterThan(0)
    expect(buf.readInt8(ingressPos + hostLoopbackOff)).toBe(1) // allow
  })

  it('spawns cmd.exe, pwsh.exe, and node.exe in PSEC and preserves 0, nonzero, and 32-bit exit codes', async () => {
    const workspace = makeTempDir('psec-native-ws-')
    const roPaths = collectHostReadOnlyPaths({
      readyDriveRoots: native.getReadyDriveRoots(),
    })
    const spec = {
      capabilities: ['internetClient', 'privateNetworkClientServer', 'networkLoopback'],
      disallowWin32kSystemCalls: false,
      uiRestrictions: 0,
      fsReadOnly: roPaths,
      egressDefault: 'allow' as const,
      allowedAppContainerPeer: 'DSH-Loopback',
    }

    // 1. cmd.exe exit 0
    const hCmd0 = native.spawnInSecurityEnvironment({
      command: 'cmd.exe',
      args: ['/c', 'exit', '0'],
      cwd: workspace,
      spec,
    })
    expect(hCmd0.pid).toBeGreaterThan(0)
    expect((await hCmd0.wait()).exitCode).toBe(0)
    hCmd0.close() // idempotent close after wait

    // 2. node.exe nonzero exit 42
    const hNode42 = native.spawnInSecurityEnvironment({
      command: process.execPath,
      args: ['-e', 'process.exit(42)'],
      cwd: workspace,
      spec,
    })
    expect((await hNode42.wait()).exitCode).toBe(42)

    // 3. pwsh.exe 32-bit unsigned exit code (0xC000013A = 3221225786)
    const hPwsh32 = native.spawnInSecurityEnvironment({
      command: 'pwsh.exe',
      args: ['-NoProfile', '-NonInteractive', '-Command', '[Environment]::Exit(-1073741510)'],
      cwd: workspace,
      spec,
    })
    expect((await hPwsh32.wait()).exitCode).toBe(0xc000013a)
  })
})

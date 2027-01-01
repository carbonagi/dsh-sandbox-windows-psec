import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Context } from '@deepseek-ai/cordis'
import LocalSubprocessRuntime from '@deepseek-ai/dsh-subprocess-local'
import { afterAll, describe, expect, it } from 'vitest'
import { encodeRunnerSpec, type RunnerSpec } from '../src/policy.js'

const RUNNER_PATH = fileURLToPath(new URL('../lib/runner.js', import.meta.url))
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

interface RunResult {
  readonly status: number | null
  readonly stdout: string
  readonly stderr: string
}

function runConfined(
  spec: RunnerSpec,
  command: string,
  args: readonly string[],
  options?: { cwd?: string; env?: NodeJS.ProcessEnv },
): RunResult {
  const encoded = encodeRunnerSpec(spec)
  const proc = spawnSync(
    process.execPath,
    [RUNNER_PATH, '--spec-b64', encoded, '--', command, ...args],
    {
      cwd: options?.cwd ?? spec.workspaceRoot,
      env: options?.env ?? process.env,
      encoding: 'utf8',
      timeout: 25_000,
    },
  )
  return {
    status: proc.status,
    stdout: proc.stdout ?? '',
    stderr: proc.stderr ?? '',
  }
}

function runConfinedAsync(
  spec: RunnerSpec,
  command: string,
  args: readonly string[],
  options?: { cwd?: string; env?: NodeJS.ProcessEnv },
): Promise<RunResult> {
  const encoded = encodeRunnerSpec(spec)
  return new Promise<RunResult>((resolveRun, rejectRun) => {
    const child = spawn(
      process.execPath,
      [RUNNER_PATH, '--spec-b64', encoded, '--', command, ...args],
      {
        cwd: options?.cwd ?? spec.workspaceRoot,
        env: options?.env ?? process.env,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', (chunk: Buffer) => { stdout += chunk.toString('utf8') })
    child.stderr?.on('data', (chunk: Buffer) => { stderr += chunk.toString('utf8') })
    child.once('error', rejectRun)
    child.once('close', status => resolveRun({ status, stdout, stderr }))
  })
}

function baseSpec(workspaceRoot: string, overrides: Partial<RunnerSpec> = {}): RunnerSpec {
  return {
    mode: 'read-only',
    workspaceRoot,
    additionalWritableRoots: [],
    networkAccess: 'allow',
    extraReadOnlyPaths: [],
    deniedPaths: [],
    uiRestrictions: 0,
    disallowWin32kSystemCalls: false,
    ...overrides,
  }
}

function getSddl(targetPath: string): string {
  const res = spawnSync(
    'pwsh.exe',
    ['-NoProfile', '-NonInteractive', '-Command', `(Get-Acl -LiteralPath '${targetPath.replace(/'/g, "''")}').Sddl`],
    { encoding: 'utf8' },
  )
  if (res.status !== 0) {
    throw new Error(`Get-Acl failed for ${targetPath}: ${res.stderr}`)
  }
  return res.stdout.trim()
}

describe('Windows 11 PSEC end-to-end isolation', () => {
  it('enforces read-only mode for pwsh.exe and node.exe (reads workspace, denies workspace/temp/outside writes)', () => {
    const workspace = makeTempDir('psec-e2e-ro-ws-')
    const outside = makeTempDir('psec-e2e-ro-out-')
    const readableFile = join(workspace, 'hello.txt')
    writeFileSync(readableFile, 'psec-read-only-ok', 'utf8')

    const spec = baseSpec(workspace, { mode: 'read-only' })

    // pwsh.exe reads workspace file
    const pwshRead = runConfined(spec, 'pwsh.exe', [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      `Get-Content -LiteralPath '${readableFile.replace(/'/g, "''")}'`,
    ])
    expect(pwshRead.status).toBe(0)
    expect(pwshRead.stdout.trim()).toBe('psec-read-only-ok')

    // node.exe reads workspace file
    const nodeRead = runConfined(spec, process.execPath, [
      '-e',
      `console.log(require('node:fs').readFileSync(${JSON.stringify(readableFile)}, 'utf8'))`,
    ])
    expect(nodeRead.status).toBe(0)
    expect(nodeRead.stdout.trim()).toBe('psec-read-only-ok')

    // Writes to workspace, host %TEMP%, and outside path are all denied
    const wsTarget = join(workspace, 'should-not-exist-pwsh.txt')
    const hostTempTarget = join(tmpdir(), `psec-ro-host-temp-${Date.now()}.txt`)
    const outTarget = join(outside, 'should-not-exist-out.txt')
    cleanupPaths.push(hostTempTarget)

    const pwshWriteWs = runConfined(spec, 'pwsh.exe', [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      `$ErrorActionPreference = 'Stop'; Set-Content -LiteralPath '${wsTarget.replace(/'/g, "''")}' -Value 'blocked'`,
    ])
    expect(pwshWriteWs.status).not.toBe(0)
    expect(existsSync(wsTarget)).toBe(false)

    for (const deniedTarget of [wsTarget, hostTempTarget, outTarget]) {
      const nodeWrite = runConfined(spec, process.execPath, [
        '-e',
        `require('node:fs').writeFileSync(${JSON.stringify(deniedTarget)}, 'blocked')`,
      ])
      expect(nodeWrite.status).not.toBe(0)
      expect(existsSync(deniedTarget)).toBe(false)
    }
  })

  it('enforces workspace-write mode, additionalWritableRoots, private TEMP cleanup, and denies host TEMP / outside writes', () => {
    const workspace = makeTempDir('psec-e2e-ww-ws-')
    const extraWritable = makeTempDir('psec-e2e-ww-extra-')
    const outside = makeTempDir('psec-e2e-ww-out-')

    const spec = baseSpec(workspace, {
      mode: 'workspace-write',
      additionalWritableRoots: [extraWritable],
    })

    const wsFile = join(workspace, 'written.txt')
    const extraFile = join(extraWritable, 'extra.txt')
    const outsideFile = join(outside, 'denied.txt')
    const hostTempFile = join(tmpdir(), `psec-ww-host-temp-${Date.now()}.txt`)
    cleanupPaths.push(hostTempFile)

    // Write to workspace, additionalWritableRoots, and private $env:TEMP; report private TEMP path
    const okRun = runConfined(spec, 'pwsh.exe', [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      [
        "$ErrorActionPreference = 'Stop'",
        `Set-Content -LiteralPath '${wsFile.replace(/'/g, "''")}' -Value 'ws-ok'`,
        `Set-Content -LiteralPath '${extraFile.replace(/'/g, "''")}' -Value 'extra-ok'`,
        '$t = Join-Path $env:TEMP "private-temp.txt"',
        'Set-Content -LiteralPath $t -Value "temp-ok"',
        'Write-Output $env:TEMP',
      ].join('; '),
    ])
    expect(okRun.status).toBe(0)
    expect(readFileSync(wsFile, 'utf8').trim()).toBe('ws-ok')
    expect(readFileSync(extraFile, 'utf8').trim()).toBe('extra-ok')

    const privateTempDir = okRun.stdout.trim()
    expect(privateTempDir.toLowerCase()).not.toBe(tmpdir().toLowerCase())
    // Agentless (no sessionTempDir) private temp dir is cleaned up on exit
    expect(existsSync(privateTempDir)).toBe(false)

    // Writing to host %TEMP% and outside workspace must be denied
    for (const deniedTarget of [hostTempFile, outsideFile]) {
      const deniedRun = runConfined(spec, process.execPath, [
        '-e',
        `require('node:fs').writeFileSync(${JSON.stringify(deniedTarget)}, 'blocked')`,
      ])
      expect(deniedRun.status).not.toBe(0)
      expect(existsSync(deniedTarget)).toBe(false)
    }
  })

  it('aligns with official dsh default host-wide read in both read-only and workspace-write modes while blocking out-of-bounds writes', () => {
    const workspace = makeTempDir('psec-e2e-hostread-ws-')
    const siblingDir = makeTempDir('psec-e2e-hostread-sibling-')
    const siblingFile = join(siblingDir, 'sibling.txt')
    writeFileSync(siblingFile, 'sibling-readable-ok', 'utf8')

    const tempDshHome = mkdtempSync(join(homedir(), '.dsh-psec-hostread-test-'))
    cleanupPaths.push(tempDshHome)

    const profileFile = join(tempDshHome, 'profile-note.txt')
    writeFileSync(profileFile, 'profile-readable-ok', 'utf8')

    const credentialsFile = join(tempDshHome, '.credentials.yaml')
    writeFileSync(credentialsFile, 'api_key: aligned-default-read', 'utf8')

    const runtimeDir = join(tempDshHome, 'dsh-runtimes', 'dsh-primary-runtime')
    const binDir = join(runtimeDir, 'dependencies', 'tool')
    mkdirSync(binDir, { recursive: true })
    const runtimeMarker = join(runtimeDir, 'runtime-version.txt')
    writeFileSync(runtimeMarker, 'dsh-primary-runtime-v1', 'utf8')
    const runtimeCmd = join(binDir, 'hello-runtime.cmd')
    writeFileSync(runtimeCmd, '@echo off\r\necho runtime-exec-ok\r\n', 'utf8')

    const systemDriveRoot = `${(process.env.SystemDrive ?? 'C:').replace(/[\\/]+$/u, '')}\\`

    for (const mode of ['read-only', 'workspace-write'] as const) {
      const spec = baseSpec(workspace, { mode })

      // Read %USERPROFILE%, .credentials.yaml, sibling dir, DSH primary runtime, and list C:\
      const readProbe = runConfined(spec, process.execPath, [
        '-e',
        [
          "const fs = require('node:fs');",
          `const rootEntries = fs.readdirSync(${JSON.stringify(systemDriveRoot)});`,
          `const profile = fs.readFileSync(${JSON.stringify(profileFile)}, 'utf8').trim();`,
          `const creds = fs.readFileSync(${JSON.stringify(credentialsFile)}, 'utf8').trim();`,
          `const sibling = fs.readFileSync(${JSON.stringify(siblingFile)}, 'utf8').trim();`,
          `const rt = fs.readFileSync(${JSON.stringify(runtimeMarker)}, 'utf8').trim();`,
          'console.log(JSON.stringify({ rootCount: rootEntries.length, profile, creds, sibling, rt }));',
        ].join(' '),
      ])
      expect(readProbe.stderr).toBe('')
      expect(readProbe.status).toBe(0)
      const parsed = JSON.parse(readProbe.stdout.trim()) as {
        rootCount: number
        profile: string
        creds: string
        sibling: string
        rt: string
      }
      expect(parsed.rootCount).toBeGreaterThan(0)
      expect(parsed.profile).toBe('profile-readable-ok')
      expect(parsed.creds).toBe('api_key: aligned-default-read')
      expect(parsed.sibling).toBe('sibling-readable-ok')
      expect(parsed.rt).toBe('dsh-primary-runtime-v1')

      // Execute command inside DSH primary runtime without any special runtime whitelist
      const runtimeExec = runConfined(spec, 'pwsh.exe', [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        `$ErrorActionPreference = 'Stop'; (& '${runtimeCmd.replace(/'/g, "''")}') -join ''`,
      ])
      expect(runtimeExec.stderr).toBe('')
      expect(runtimeExec.status).toBe(0)
      expect(runtimeExec.stdout.trim()).toBe('runtime-exec-ok')

      // Out-of-bounds writes to %USERPROFILE%, runtime dir, and sibling dir are denied in both modes
      for (const writeTarget of [
        join(tempDshHome, `blocked-${mode}.txt`),
        join(runtimeDir, `tamper-${mode}.txt`),
        join(siblingDir, `blocked-${mode}.txt`),
      ]) {
        const writeAttempt = runConfined(spec, process.execPath, [
          '-e',
          `require('node:fs').writeFileSync(${JSON.stringify(writeTarget)}, 'blocked')`,
        ])
        expect(writeAttempt.status).not.toBe(0)
        expect(existsSync(writeTarget)).toBe(false)
      }
    }
  })

  it('performs zero NTFS DACL mutations on C:\\, workspace, and additional writable roots', () => {
    const systemDriveRoot = `${(process.env.SystemDrive ?? 'C:').replace(/[\\/]+$/u, '')}\\`
    const workspace = makeTempDir('psec-e2e-dacl-ws-')
    const extraWritable = makeTempDir('psec-e2e-dacl-extra-')

    const sddlBeforeRoot = getSddl(systemDriveRoot)
    const sddlBeforeWs = getSddl(workspace)
    const sddlBeforeExtra = getSddl(extraWritable)

    const spec = baseSpec(workspace, {
      mode: 'workspace-write',
      additionalWritableRoots: [extraWritable],
    })
    const run = runConfined(spec, process.execPath, [
      '-e',
      `require('node:fs').writeFileSync(${JSON.stringify(join(workspace, 'a.txt'))}, 'ok'); require('node:fs').writeFileSync(${JSON.stringify(join(extraWritable, 'b.txt'))}, 'ok');`,
    ])
    expect(run.status).toBe(0)

    expect(getSddl(systemDriveRoot)).toBe(sddlBeforeRoot)
    expect(getSddl(workspace)).toBe(sddlBeforeWs)
    expect(getSddl(extraWritable)).toBe(sddlBeforeExtra)
  })

  it('blocks reading and writing paths listed in deniedPaths (fs_deny) inside workspace and inside %USERPROFILE%', () => {
    const workspace = makeTempDir('psec-e2e-deny-ws-')
    const deniedWsDir = join(workspace, 'forbidden')
    mkdirSync(deniedWsDir)
    const wsSecretFile = join(deniedWsDir, 'credentials.json')
    writeFileSync(wsSecretFile, '{"token":"ws-secret"}', 'utf8')

    const deniedProfileDir = mkdtempSync(join(homedir(), '.dsh-psec-deny-profile-'))
    cleanupPaths.push(deniedProfileDir)
    const profileSecretFile = join(deniedProfileDir, 'id_ed25519')
    writeFileSync(profileSecretFile, 'PRIVATE-KEY-MATERIAL', 'utf8')

    const spec = baseSpec(workspace, {
      mode: 'workspace-write',
      deniedPaths: [deniedWsDir, deniedProfileDir],
    })

    for (const [secretFile, marker, writeTarget] of [
      [wsSecretFile, 'ws-secret', join(deniedWsDir, 'new.txt')],
      [profileSecretFile, 'PRIVATE-KEY-MATERIAL', join(deniedProfileDir, 'new.txt')],
    ] as const) {
      const readAttempt = runConfined(spec, process.execPath, [
        '-e',
        `console.log(require('node:fs').readFileSync(${JSON.stringify(secretFile)}, 'utf8'))`,
      ])
      expect(readAttempt.status).not.toBe(0)
      expect(readAttempt.stdout).not.toContain(marker)

      const writeAttempt = runConfined(spec, process.execPath, [
        '-e',
        `require('node:fs').writeFileSync(${JSON.stringify(writeTarget)}, 'nope')`,
      ])
      expect(writeAttempt.status).not.toBe(0)
      expect(existsSync(writeTarget)).toBe(false)
    }
  })

  it('allows reading through a workspace junction pointing outside (matching official dsh) while blocking writes', () => {
    const workspace = makeTempDir('psec-e2e-junc-ws-')
    const outsideTarget = makeTempDir('psec-e2e-junc-out-')
    const outsideFile = join(outsideTarget, 'outside.txt')
    writeFileSync(outsideFile, 'outside-readable', 'utf8')

    const junctionPath = join(workspace, 'escape-junction')
    const mklink = spawnSync('cmd.exe', ['/c', 'mklink', '/J', junctionPath, outsideTarget], {
      encoding: 'utf8',
    })
    expect(mklink.status).toBe(0)

    const spec = baseSpec(workspace, { mode: 'workspace-write' })

    // Reading through the junction succeeds under default host-wide read
    const readThroughJunction = runConfined(spec, process.execPath, [
      '-e',
      `console.log(require('node:fs').readFileSync(${JSON.stringify(join(junctionPath, 'outside.txt'))}, 'utf8'))`,
    ])
    expect(readThroughJunction.status).toBe(0)
    expect(readThroughJunction.stdout.trim()).toBe('outside-readable')

    // Writing through the junction to the outside target is blocked by PSEC
    const writeEscape = runConfined(spec, process.execPath, [
      '-e',
      [
        "const fs = require('node:fs');",
        `try { fs.writeFileSync(${JSON.stringify(join(junctionPath, 'pwn.txt'))}, 'escaped'); process.exit(0); }`,
        "catch (err) { console.error(err.code || err.message); process.exit(1); }",
      ].join(' '),
    ])
    expect(writeEscape.status).not.toBe(0)
    expect(writeEscape.stderr).toMatch(/EPERM|EACCES/u)
    expect(existsSync(join(outsideTarget, 'pwn.txt'))).toBe(false)
  })

  it('enforces networkAccess allow (default) vs deny', async () => {
    const workspace = makeTempDir('psec-e2e-net-ws-')

    // Start a local TCP server on 127.0.0.1
    const server = createServer((socket) => {
      socket.on('error', () => {})
      socket.end('PSEC-NET-OK')
    })
    await new Promise<void>((resolveListen, rejectListen) => {
      server.once('error', rejectListen)
      server.listen(0, '127.0.0.1', () => resolveListen())
    })

    try {
      const address = server.address()
      if (address === null || typeof address === 'string') {
        throw new Error('Expected TCP AddressInfo')
      }
      const port = address.port

      const connectScript = `
        const net = require('node:net');
        const s = net.connect({ host: '127.0.0.1', port: ${port} });
        s.setTimeout(3000, () => { console.error('TIMEOUT'); s.destroy(); process.exit(2); });
        let data = '';
        s.on('data', (c) => { data += c.toString('utf8'); });
        s.on('end', () => { console.log(data.trim()); process.exit(0); });
        s.on('error', (err) => { console.error(err.code || err.message); process.exit(1); });
      `

      const allowSpec = baseSpec(workspace, { mode: 'read-only', networkAccess: 'allow' })
      const allowRun = await runConfinedAsync(allowSpec, process.execPath, ['-e', connectScript])
      expect(allowRun.status).toBe(0)
      expect(allowRun.stdout.trim()).toBe('PSEC-NET-OK')

      const denySpec = baseSpec(workspace, { mode: 'read-only', networkAccess: 'deny' })
      const denyRun = await runConfinedAsync(denySpec, process.execPath, ['-e', connectScript])
      expect(denyRun.status).not.toBe(0)
      expect(denyRun.stdout).not.toContain('PSEC-NET-OK')
    } finally {
      await new Promise<void>(resolveClose => server.close(() => resolveClose()))
    }
  })

  it('forwards FD 7 duplex control pipe under DSH_SUBPROCESS_CONTROL=pipe with clean EOF', async () => {
    const workspace = makeTempDir('psec-e2e-fd7-ws-')
    const spec = baseSpec(workspace, { mode: 'read-only' })
    const encoded = encodeRunnerSpec(spec)
    const deniedPath = join(workspace, 'fd7-denied.txt')

    const childScript = `
      const { openInheritedControlChannel } = await import('@deepseek-ai/dsh-subprocess/control');
      const { writeFileSync } = await import('node:fs');
      const ch = openInheritedControlChannel();
      try {
        writeFileSync(${JSON.stringify(deniedPath)}, 'must-be-denied');
        process.exit(99);
      } catch (err) {
        if (err.code !== 'EPERM' && err.code !== 'EACCES') throw err;
      }
      ch.on('data', (chunk) => {
        ch.write(Buffer.concat([Buffer.from('echo:'), chunk]), () => ch.end());
      });
    `

    const ctx = new Context()
    await ctx.plugin(LocalSubprocessRuntime)
    try {
      const handle = ctx.subprocess.spawn({
        argv: [
          process.execPath,
          RUNNER_PATH,
          '--spec-b64',
          encoded,
          '--',
          process.execPath,
          '--input-type=module',
          '-e',
          childScript,
        ],
        cwd: process.cwd(),
        stdio: {
          stdin: 'ignore',
          stdout: { maxBytes: 4096 },
          stderr: { maxBytes: 4096 },
          control: 'pipe',
        },
        graceMs: 2000,
      })

      const ctrl = handle.control
      expect(ctrl).toBeDefined()

      const replyPromise = (async () => {
        const chunks: Buffer[] = []
        for await (const chunk of ctrl!) {
          chunks.push(Buffer.from(chunk as Uint8Array))
        }
        return Buffer.concat(chunks).toString('utf8')
      })()

      ctrl!.write('ping-psec')
      const [reply, done] = await Promise.all([replyPromise, handle.done])

      expect(handle.collected.stderr?.readFrom(0).text ?? '').toBe('')
      expect(done).toEqual({ exitCode: 0, signal: null })
      expect(reply).toBe('echo:ping-psec')
      expect(existsSync(deniedPath)).toBe(false)
    } finally {
      await ctx.fiber.dispose()
    }
  })

  it('launches cleanly under PTC-style stripped env (missing LOCALAPPDATA, USERPROFILE, ProgramFiles, SystemRoot) with valid TEMP and FD 7 control pipe', async () => {
    const workspace = makeTempDir('psec-e2e-ptc-env-ws-')
    const profileDir = mkdtempSync(join(homedir(), '.dsh-psec-ptc-profile-'))
    cleanupPaths.push(profileDir)
    const profileFile = join(profileDir, 'info.txt')
    writeFileSync(profileFile, 'ptc-profile-readable', 'utf8')

    // Match @deepseek-ai/dsh-ptc-runtime-node STARTUP_ENVIRONMENT_NAMES (no LOCALAPPDATA, USERPROFILE, ProgramFiles, etc.)
    const ptcStartupNames = new Set(['PATH', 'PATHEXT', 'SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP'])
    const strippedEnv: NodeJS.ProcessEnv = {}
    for (const [k, v] of Object.entries(process.env)) {
      if (ptcStartupNames.has(k.toUpperCase()) && v !== undefined) {
        strippedEnv[k] = v
      }
    }

    // 1. Direct workspace-write run with stripped env: TEMP must be an absolute writable directory,
    //    and ProgramFiles + %USERPROFILE% are readable under default host-wide read while outside writes fail.
    const wwSpec = baseSpec(workspace, { mode: 'workspace-write' })
    const directProbe = runConfined(
      wwSpec,
      process.execPath,
      [
        '-e',
        [
          "const fs = require('node:fs');",
          "const path = require('node:path');",
          'const temp = process.env.TEMP;',
          "if (!temp || !/^[a-zA-Z]:\\\\/.test(temp)) throw new Error('invalid TEMP: ' + temp);",
          "const probeFile = path.join(temp, 'ptc-temp-probe.txt');",
          "fs.writeFileSync(probeFile, 'ok');",
          `const profileContent = fs.readFileSync(${JSON.stringify(profileFile)}, 'utf8').trim();`,
          `const pfExists = fs.existsSync(${JSON.stringify(process.env.ProgramFiles ?? 'C:\\Program Files')});`,
          `let outsideWrite = false; try { fs.writeFileSync(${JSON.stringify(join(profileDir, 'nope.txt'))}, 'x'); outsideWrite = true; } catch {}`,
          'console.log(JSON.stringify({ temp, profileContent, pfExists, outsideWrite }));',
        ].join(' '),
      ],
      { env: strippedEnv },
    )
    expect(directProbe.stderr).toBe('')
    expect(directProbe.status).toBe(0)
    const directInfo = JSON.parse(directProbe.stdout.trim()) as {
      temp: string
      profileContent: string
      pfExists: boolean
      outsideWrite: boolean
    }
    expect(directInfo.profileContent).toBe('ptc-profile-readable')
    expect(directInfo.pfExists).toBe(true)
    expect(directInfo.outsideWrite).toBe(false)

    // 2. Even when both SYSTEMROOT and LOCALAPPDATA are omitted, GetWindowsDirectoryW + default env fallback succeeds
    const minimalEnv: NodeJS.ProcessEnv = {
      PATH: process.env.PATH,
      PATHEXT: process.env.PATHEXT,
    }
    const minimalProbe = runConfined(
      baseSpec(workspace, { mode: 'read-only' }),
      process.execPath,
      ['-e', "console.log('minimal-ok')"],
      { env: minimalEnv },
    )
    expect(minimalProbe.stderr).toBe('')
    expect(minimalProbe.status).toBe(0)
    expect(minimalProbe.stdout.trim()).toBe('minimal-ok')

    // 3. FD 7 control pipe (PTC mode) under stripped env: trampoline strips synthesized LOCALAPPDATA
    //    from the target child while preserving a valid writable TEMP and working duplex pipe.
    const encodedWw = encodeRunnerSpec(wwSpec)
    const ptcChildScript = `
      const { openInheritedControlChannel } = await import('@deepseek-ai/dsh-subprocess/control');
      const { writeFileSync } = await import('node:fs');
      const { join } = await import('node:path');
      const ch = openInheritedControlChannel();
      const temp = process.env.TEMP;
      writeFileSync(join(temp, 'ptc-fd7-temp.txt'), 'ok');
      ch.on('data', (chunk) => {
        const reply = JSON.stringify({
          echo: chunk.toString('utf8'),
          hasLocalAppData: Object.prototype.hasOwnProperty.call(process.env, 'LOCALAPPDATA'),
          tempAbsolute: typeof temp === 'string' && /^[a-zA-Z]:\\\\/.test(temp),
        });
        ch.write(reply, () => ch.end());
      });
    `

    const ctx = new Context()
    await ctx.plugin(LocalSubprocessRuntime)
    try {
      const stripOverrides: NodeJS.ProcessEnv = Object.fromEntries(
        Object.keys(process.env)
          .filter(k => !ptcStartupNames.has(k.toUpperCase()))
          .map(k => [k, undefined]),
      )
      const handle = ctx.subprocess.spawn({
        argv: [
          process.execPath,
          RUNNER_PATH,
          '--spec-b64',
          encodedWw,
          '--',
          process.execPath,
          '--input-type=module',
          '-e',
          ptcChildScript,
        ],
        cwd: process.cwd(),
        env: stripOverrides,
        stdio: {
          stdin: 'ignore',
          stdout: { maxBytes: 4096 },
          stderr: { maxBytes: 4096 },
          control: 'pipe',
        },
        graceMs: 2000,
      })

      const replyPromise = (async () => {
        const chunks: Buffer[] = []
        for await (const chunk of handle.control!) {
          chunks.push(Buffer.from(chunk as Uint8Array))
        }
        return Buffer.concat(chunks).toString('utf8')
      })()

      handle.control!.write('ptc-ping')
      const [replyRaw, done] = await Promise.all([replyPromise, handle.done])

      expect(handle.collected.stderr?.readFrom(0).text ?? '').toBe('')
      expect(done).toEqual({ exitCode: 0, signal: null })
      const reply = JSON.parse(replyRaw) as {
        echo: string
        hasLocalAppData: boolean
        tempAbsolute: boolean
      }
      expect(reply).toEqual({
        echo: 'ptc-ping',
        hasLocalAppData: false,
        tempAbsolute: true,
      })
    } finally {
      await ctx.fiber.dispose()
    }
  })
})

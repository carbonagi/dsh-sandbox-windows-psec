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
    readIsolation: 'strict',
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

  it('enforces strict read isolation by default and allows user-profile reads when switched to host-read', () => {
    const workspace = makeTempDir('psec-e2e-readiso-ws-')
    const sensitiveDir = mkdtempSync(join(homedir(), '.dsh-psec-secret-test-'))
    cleanupPaths.push(sensitiveDir)
    const sensitiveFile = join(sensitiveDir, 'secret.txt')
    writeFileSync(sensitiveFile, 'top-secret-user-profile-data', 'utf8')

    // Default strict mode blocks reading %USERPROFILE% sibling files
    const strictSpec = baseSpec(workspace, { mode: 'read-only', readIsolation: 'strict' })
    const strictRun = runConfined(strictSpec, process.execPath, [
      '-e',
      `console.log(require('node:fs').readFileSync(${JSON.stringify(sensitiveFile)}, 'utf8'))`,
    ])
    expect(strictRun.status).not.toBe(0)
    expect(strictRun.stdout).not.toContain('top-secret-user-profile-data')

    // host-read mode allows reading %USERPROFILE% files
    const hostReadSpec = baseSpec(workspace, { mode: 'read-only', readIsolation: 'host-read' })
    const hostReadRun = runConfined(hostReadSpec, process.execPath, [
      '-e',
      `console.log(require('node:fs').readFileSync(${JSON.stringify(sensitiveFile)}, 'utf8'))`,
    ])
    expect(hostReadRun.status).toBe(0)
    expect(hostReadRun.stdout.trim()).toBe('top-secret-user-profile-data')
  })

  it('performs zero NTFS DACL mutations on workspace and additional writable roots', () => {
    const workspace = makeTempDir('psec-e2e-dacl-ws-')
    const extraWritable = makeTempDir('psec-e2e-dacl-extra-')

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

    expect(getSddl(workspace)).toBe(sddlBeforeWs)
    expect(getSddl(extraWritable)).toBe(sddlBeforeExtra)
  })

  it('blocks reading and writing paths listed in deniedPaths (fs_deny)', () => {
    const workspace = makeTempDir('psec-e2e-deny-ws-')
    const deniedDir = join(workspace, 'forbidden')
    mkdirSync(deniedDir)
    const secretFile = join(deniedDir, 'credentials.json')
    writeFileSync(secretFile, '{"token":"secret"}', 'utf8')

    const spec = baseSpec(workspace, {
      mode: 'workspace-write',
      deniedPaths: [deniedDir],
    })

    const readAttempt = runConfined(spec, process.execPath, [
      '-e',
      `console.log(require('node:fs').readFileSync(${JSON.stringify(secretFile)}, 'utf8'))`,
    ])
    expect(readAttempt.status).not.toBe(0)
    expect(readAttempt.stdout).not.toContain('secret')

    const writeAttempt = runConfined(spec, process.execPath, [
      '-e',
      `require('node:fs').writeFileSync(${JSON.stringify(join(deniedDir, 'new.txt'))}, 'nope')`,
    ])
    expect(writeAttempt.status).not.toBe(0)
    expect(existsSync(join(deniedDir, 'new.txt'))).toBe(false)
  })

  it('blocks junction / reparse-point escape from workspace to unauthorized host directory', () => {
    const workspace = makeTempDir('psec-e2e-junc-ws-')
    const outsideTarget = makeTempDir('psec-e2e-junc-out-')
    const outsideSecret = join(outsideTarget, 'outside.txt')
    writeFileSync(outsideSecret, 'outside-secret', 'utf8')

    const junctionPath = join(workspace, 'escape-junction')
    const mklink = spawnSync('cmd.exe', ['/c', 'mklink', '/J', junctionPath, outsideTarget], {
      encoding: 'utf8',
    })
    expect(mklink.status).toBe(0)

    const spec = baseSpec(workspace, { mode: 'workspace-write', readIsolation: 'strict' })

    const readEscape = runConfined(spec, process.execPath, [
      '-e',
      `console.log(require('node:fs').readFileSync(${JSON.stringify(join(junctionPath, 'outside.txt'))}, 'utf8'))`,
    ])
    expect(readEscape.status).not.toBe(0)
    expect(readEscape.stdout).not.toContain('outside-secret')

    const writeEscape = runConfined(spec, process.execPath, [
      '-e',
      `require('node:fs').writeFileSync(${JSON.stringify(join(junctionPath, 'pwn.txt'))}, 'escaped')`,
    ])
    expect(writeEscape.status).not.toBe(0)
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
    const sensitiveDir = mkdtempSync(join(homedir(), '.dsh-psec-ptc-secret-'))
    cleanupPaths.push(sensitiveDir)
    const sensitiveFile = join(sensitiveDir, 'secret.txt')
    writeFileSync(sensitiveFile, 'ptc-profile-secret', 'utf8')

    // Match @deepseek-ai/dsh-ptc-runtime-node STARTUP_ENVIRONMENT_NAMES (no LOCALAPPDATA, USERPROFILE, ProgramFiles, etc.)
    const ptcStartupNames = new Set(['PATH', 'PATHEXT', 'SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP'])
    const strippedEnv: NodeJS.ProcessEnv = {}
    for (const [k, v] of Object.entries(process.env)) {
      if (ptcStartupNames.has(k.toUpperCase()) && v !== undefined) {
        strippedEnv[k] = v
      }
    }

    // 1. Direct workspace-write run with stripped env: TEMP must be an absolute writable directory,
    //    ProgramFiles must still be readable via OS fallback, and strict mode must still block %USERPROFILE%.
    const strictWwSpec = baseSpec(workspace, { mode: 'workspace-write', readIsolation: 'strict' })
    const directProbe = runConfined(
      strictWwSpec,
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
          `let secretRead = false; try { fs.readFileSync(${JSON.stringify(sensitiveFile)}, 'utf8'); secretRead = true; } catch {}`,
          `const pfExists = fs.existsSync(${JSON.stringify(process.env.ProgramFiles ?? 'C:\\Program Files')});`,
          'console.log(JSON.stringify({ temp, secretRead, pfExists }));',
        ].join(' '),
      ],
      { env: strippedEnv },
    )
    expect(directProbe.stderr).toBe('')
    expect(directProbe.status).toBe(0)
    const directInfo = JSON.parse(directProbe.stdout.trim()) as {
      temp: string
      secretRead: boolean
      pfExists: boolean
    }
    expect(directInfo.secretRead).toBe(false)
    expect(directInfo.pfExists).toBe(true)

    // 2. host-read mode still resolves %USERPROFILE% even when USERPROFILE is stripped from env
    const hostReadSpec = baseSpec(workspace, { mode: 'read-only', readIsolation: 'host-read' })
    const hostReadProbe = runConfined(
      hostReadSpec,
      process.execPath,
      ['-e', `console.log(require('node:fs').readFileSync(${JSON.stringify(sensitiveFile)}, 'utf8'))`],
      { env: strippedEnv },
    )
    expect(hostReadProbe.status).toBe(0)
    expect(hostReadProbe.stdout.trim()).toBe('ptc-profile-secret')

    // 3. Even when both SYSTEMROOT and LOCALAPPDATA are omitted, GetWindowsDirectoryW + default env fallback succeeds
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

    // 4. FD 7 control pipe (PTC mode) under stripped env: trampoline strips synthesized LOCALAPPDATA
    //    from the target child while preserving a valid writable TEMP and working duplex pipe.
    const encodedWw = encodeRunnerSpec(strictWwSpec)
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

  it('auto-allows DeepSeek Harness primary runtime read/execute under strict mode while blocking writes and sibling DSH_HOME secrets', () => {
    const workspace = makeTempDir('psec-e2e-dshrt-ws-')
    // Place temporary DSH_HOME under %USERPROFILE% so strict mode blocks both %USERPROFILE% and <DSH_HOME>
    const tempDshHome = mkdtempSync(join(homedir(), '.dsh-psec-runtime-test-'))
    cleanupPaths.push(tempDshHome)

    const credentialsFile = join(tempDshHome, '.credentials.yaml')
    writeFileSync(credentialsFile, 'api_key: top-secret-dsh-credential\n', 'utf8')

    const runtimeDir = join(tempDshHome, 'dsh-runtimes', 'dsh-primary-runtime')
    const binDir = join(runtimeDir, 'dependencies', 'tool')
    mkdirSync(binDir, { recursive: true })

    const runtimeMarker = join(runtimeDir, 'runtime-version.txt')
    writeFileSync(runtimeMarker, 'dsh-primary-runtime-v1', 'utf8')

    const runtimeCmd = join(binDir, 'hello-runtime.cmd')
    writeFileSync(runtimeCmd, '@echo off\r\necho runtime-exec-ok\r\n', 'utf8')

    const spec = baseSpec(workspace, {
      mode: 'workspace-write',
      readIsolation: 'strict',
    })
    const envWithDshHome: NodeJS.ProcessEnv = {
      ...process.env,
      DSH_HOME: tempDshHome,
    }

    // 1. Confined pwsh.exe can read files and execute commands inside <DSH_HOME>\dsh-runtimes\dsh-primary-runtime
    const readAndExec = runConfined(
      spec,
      'pwsh.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        [
          "$ErrorActionPreference = 'Stop'",
          `$v = (Get-Content -LiteralPath '${runtimeMarker.replace(/'/g, "''")}' -Raw).Trim()`,
          `$out = (& '${runtimeCmd.replace(/'/g, "''")}') -join ''`,
          'Write-Output "$v|$($out.Trim())"',
        ].join('; '),
      ],
      { env: envWithDshHome },
    )
    expect(readAndExec.stderr).toBe('')
    expect(readAndExec.status).toBe(0)
    expect(readAndExec.stdout.trim()).toBe('dsh-primary-runtime-v1|runtime-exec-ok')

    // 2. Confined process CANNOT write into <DSH_HOME>\dsh-runtimes\dsh-primary-runtime
    const tamperFile = join(runtimeDir, 'tamper.txt')
    const writeAttempt = runConfined(
      spec,
      process.execPath,
      ['-e', `require('node:fs').writeFileSync(${JSON.stringify(tamperFile)}, 'blocked')`],
      { env: envWithDshHome },
    )
    expect(writeAttempt.status).not.toBe(0)
    expect(existsSync(tamperFile)).toBe(false)

    // 3. Confined process CANNOT read <DSH_HOME>\.credentials.yaml
    const secretReadAttempt = runConfined(
      spec,
      process.execPath,
      ['-e', `console.log(require('node:fs').readFileSync(${JSON.stringify(credentialsFile)}, 'utf8'))`],
      { env: envWithDshHome },
    )
    expect(secretReadAttempt.status).not.toBe(0)
    expect(secretReadAttempt.stdout).not.toContain('top-secret-dsh-credential')

    // 4. Forwarded runtimeReadOnlyPaths (host-resolved via confine()) still allows read/exec when
    //    child env strips DSH_HOME, while blocking writes and .credentials.yaml
    const strippedEnv: NodeJS.ProcessEnv = { ...process.env }
    delete strippedEnv.DSH_HOME
    delete strippedEnv.DSH_PRIMARY_RUNTIME
    const forwardedSpec = baseSpec(workspace, {
      mode: 'workspace-write',
      readIsolation: 'strict',
      runtimeReadOnlyPaths: [runtimeDir],
    })
    const forwardedExec = runConfined(
      forwardedSpec,
      'pwsh.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        [
          "$ErrorActionPreference = 'Stop'",
          `$v = (Get-Content -LiteralPath '${runtimeMarker.replace(/'/g, "''")}' -Raw).Trim()`,
          `$out = (& '${runtimeCmd.replace(/'/g, "''")}') -join ''`,
          'Write-Output "$v|$($out.Trim())"',
        ].join('; '),
      ],
      { env: strippedEnv },
    )
    expect(forwardedExec.stderr).toBe('')
    expect(forwardedExec.status).toBe(0)
    expect(forwardedExec.stdout.trim()).toBe('dsh-primary-runtime-v1|runtime-exec-ok')
  })
})

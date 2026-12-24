import { existsSync, realpathSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, extname, isAbsolute, join, relative, resolve, sep, win32 } from 'node:path'
import { fileURLToPath } from 'node:url'

export type ReadIsolation = 'strict' | 'host-read'

export interface CollectReadOnlyOptions {
  readonly readIsolation: ReadIsolation
  readonly extraReadOnlyPaths?: readonly string[]
  readonly env?: NodeJS.ProcessEnv
  readonly fallbackEnv?: NodeJS.ProcessEnv
}

function getEnvCaseInsensitive(env: NodeJS.ProcessEnv | undefined, key: string): string | undefined {
  if (!env) return undefined
  const direct = env[key]
  if (direct !== undefined) return direct
  const lower = key.toLowerCase()
  for (const [k, v] of Object.entries(env)) {
    if (k.toLowerCase() === lower) return v
  }
  return undefined
}

function lookupEnv(
  env: NodeJS.ProcessEnv,
  fallbackEnv: NodeJS.ProcessEnv | undefined,
  key: string,
): string | undefined {
  const primary = getEnvCaseInsensitive(env, key)?.trim()
  if (primary && primary.length > 0) return primary
  const fallback = getEnvCaseInsensitive(fallbackEnv, key)?.trim()
  if (fallback && fallback.length > 0) return fallback
  return undefined
}

/**
 * Strip trailing separators except on drive/UNC roots, and resolve physical paths via
 * `realpathSync.native` whenever the target exists.
 */
export function normalizeWinPath(inputPath: string): string {
  const resolved = resolve(inputPath)
  let physical = resolved
  try {
    physical = realpathSync.native(resolved)
  } catch {
    physical = resolved
  }
  return stripTrailingSeparators(physical)
}

function stripTrailingSeparators(pathValue: string): string {
  const parsed = win32.parse(pathValue)
  if (parsed.root.length > 0 && pathValue.toLowerCase() === parsed.root.toLowerCase()) {
    return parsed.root
  }
  const stripped = pathValue.replace(/[\\/]+$/u, '')
  if (/^[a-zA-Z]:$/u.test(stripped)) {
    return `${stripped}\\`
  }
  return stripped
}

/**
 * PSEC does not cascade volume root grants (e.g. `C:\`) to subdirectories; filter them out.
 */
export function isVolumeRoot(inputPath: string): boolean {
  const trimmed = inputPath.trim()
  if (trimmed.length === 0) return true
  if (/^[a-zA-Z]:[\\/]*$/u.test(trimmed)) return true
  const parsed = win32.parse(trimmed)
  if (parsed.root.length === 0) return false
  return trimmed.replace(/[\\/]+$/u, '').toLowerCase() === parsed.root.replace(/[\\/]+$/u, '').toLowerCase()
}

export function dedupePathsCaseInsensitive(paths: readonly string[]): string[] {
  const seen = new Set<string>()
  const result: string[] = []
  for (const raw of paths) {
    if (raw.trim().length === 0) continue
    const normalized = normalizeWinPath(raw)
    if (isVolumeRoot(normalized)) continue
    const key = normalized.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    result.push(normalized)
  }
  return result
}

export function subtractPathsCaseInsensitive(
  paths: readonly string[],
  excluded: readonly string[],
): string[] {
  const excludedSet = new Set(excluded.map(item => normalizeWinPath(item).toLowerCase()))
  return paths.filter(item => !excludedSet.has(normalizeWinPath(item).toLowerCase()))
}

export function isTempRootInsideWorkspace(workspaceRoot: string, tempRoot: string): boolean {
  const realWorkspace = realpathSync.native(workspaceRoot)
  const realTemp = realpathSync.native(tempRoot)
  const relation = relative(realWorkspace, realTemp)
  return relation === '' || (!isAbsolute(relation) && relation !== '..' && !relation.startsWith(`..${sep}`))
}

function isExistingDirectory(pathValue: string): boolean {
  try {
    return statSync(pathValue).isDirectory()
  } catch {
    return false
  }
}

function isExistingFile(pathValue: string): boolean {
  try {
    return statSync(pathValue).isFile()
  } catch {
    return false
  }
}

function resolveExecutableCandidates(argv0: string, env: NodeJS.ProcessEnv): string[] {
  const trimmed = argv0.trim()
  if (trimmed.length === 0) return []

  const pathextRaw = getEnvCaseInsensitive(env, 'PATHEXT') ?? '.COM;.EXE;.BAT;.CMD'
  const extensions = pathextRaw
    .split(';')
    .map(ext => ext.trim())
    .filter(ext => ext.length > 0)

  const hasExt = extname(trimmed).length > 0
  const expandWithExts = (base: string): string[] => {
    const list: string[] = []
    if (hasExt) {
      list.push(base)
    } else {
      list.push(base)
      for (const ext of extensions) {
        list.push(`${base}${ext}`)
      }
    }
    return list
  }

  const found: string[] = []
  if (trimmed.includes('\\') || trimmed.includes('/') || /^[a-zA-Z]:/u.test(trimmed)) {
    for (const candidate of expandWithExts(resolve(trimmed))) {
      if (isExistingFile(candidate)) {
        found.push(candidate)
        break
      }
    }
    return found
  }

  const pathEnv = getEnvCaseInsensitive(env, 'PATH') ?? ''
  for (const rawDir of pathEnv.split(';')) {
    const dir = rawDir.trim().replace(/^"(.*)"$/u, '$1')
    if (dir.length === 0) continue
    for (const candidate of expandWithExts(join(dir, trimmed))) {
      if (isExistingFile(candidate)) {
        found.push(candidate)
        return found
      }
    }
  }
  return found
}

function addDirectoryWithRealTarget(target: string[], dirPath: string): void {
  if (dirPath.trim().length === 0) return
  const resolved = stripTrailingSeparators(resolve(dirPath))
  if (!isVolumeRoot(resolved) && isExistingDirectory(resolved)) {
    target.push(resolved)
  }
  try {
    const physical = stripTrailingSeparators(realpathSync.native(resolved))
    if (!isVolumeRoot(physical) && isExistingDirectory(physical)) {
      target.push(physical)
    }
  } catch {
    // Ignore unresolvable symlinks/junctions.
  }
}

/**
 * Collect default read-only host paths for PSEC confinement:
 * - Windows system directories (`SystemRoot`, `ProgramFiles`, `ProgramFiles(x86)`, `ProgramData`)
 * - `argv0` executable directory and its symlink/junction real target directory
 * - Existing directories in `PATH` (and their symlink/junction real targets), excluding volume roots
 *   and (under `strict` mode) `%USERPROFILE%` itself
 * - `%USERPROFILE%` only when `readIsolation === 'host-read'`
 * - User-configured `extraReadOnlyPaths`
 */
export function collectDefaultReadOnlyPaths(
  argv0: string,
  options: CollectReadOnlyOptions,
): string[] {
  const env = options.env ?? process.env
  const fallbackEnv = options.fallbackEnv
  const collected: string[] = []

  let userProfileRaw = lookupEnv(env, fallbackEnv, 'USERPROFILE')
  if (!userProfileRaw && options.env === undefined) {
    try {
      const home = homedir().trim()
      if (home.length > 0) userProfileRaw = home
    } catch {
      // Ignore if homedir cannot be resolved.
    }
  }
  const userProfileNormalized =
    userProfileRaw && userProfileRaw.length > 0 && existsSync(userProfileRaw)
      ? normalizeWinPath(userProfileRaw).toLowerCase()
      : undefined

  // 1. Windows system directories (falls back to OS defaults when caller strips env, e.g. PTC mode)
  const systemRoot = lookupEnv(env, fallbackEnv, 'SystemRoot') ?? lookupEnv(env, fallbackEnv, 'WINDIR')
  if (systemRoot) {
    addDirectoryWithRealTarget(collected, systemRoot)
  }
  for (const key of ['ProgramFiles', 'ProgramFiles(x86)', 'ProgramData'] as const) {
    const val = lookupEnv(env, fallbackEnv, key)
    if (val) {
      addDirectoryWithRealTarget(collected, val)
    }
  }

  // 2. argv[0] executable directory + resolved symlink/junction real target directory
  for (const exePath of resolveExecutableCandidates(argv0, env)) {
    addDirectoryWithRealTarget(collected, dirname(exePath))
    try {
      const realExe = realpathSync.native(exePath)
      addDirectoryWithRealTarget(collected, dirname(realExe))
    } catch {
      // Ignore if realpath fails.
    }
  }

  // 3. PATH directories (and their real targets), skipping volume roots and %USERPROFILE% in strict mode
  const pathEnv = getEnvCaseInsensitive(env, 'PATH') ?? ''
  for (const rawEntry of pathEnv.split(';')) {
    const entry = rawEntry.trim().replace(/^"(.*)"$/u, '$1')
    if (entry.length === 0) continue
    const resolved = stripTrailingSeparators(resolve(entry))
    if (isVolumeRoot(resolved) || !isExistingDirectory(resolved)) continue

    if (options.readIsolation === 'strict' && userProfileNormalized !== undefined) {
      const normalizedKey = normalizeWinPath(resolved).toLowerCase()
      if (normalizedKey === userProfileNormalized) continue
    }
    addDirectoryWithRealTarget(collected, resolved)
  }

  // 4. Optional %USERPROFILE% in host-read mode
  if (options.readIsolation === 'host-read' && userProfileRaw && userProfileRaw.length > 0) {
    addDirectoryWithRealTarget(collected, userProfileRaw)
  }

  // 5. User-configured extraReadOnlyPaths
  for (const extra of options.extraReadOnlyPaths ?? []) {
    if (extra.trim().length === 0) continue
    const normalized = normalizeWinPath(extra)
    if (!isVolumeRoot(normalized)) {
      collected.push(normalized)
    }
  }

  return dedupePathsCaseInsensitive(collected)
}

function findNodeModulesRoot(filePath: string): string | undefined {
  const normalized = normalizeWinPath(filePath)
  const lower = normalized.toLowerCase()
  const marker = '\\node_modules\\'
  const idx = lower.indexOf(marker)
  if (idx === -1) return undefined
  const root = normalized.slice(0, idx + '\\node_modules'.length)
  return isExistingDirectory(root) ? root : undefined
}

/**
 * Collect read-only directories required to load a control-pipe runtime bootstrap script
 * (such as `@deepseek-ai/dsh-ptc-runtime-node/lib/process.js` when installed outside
 * `dirname(process.execPath)`). Skips volume roots and `%USERPROFILE%`.
 */
export function collectControlBootstrapReadOnlyPaths(
  args: readonly string[],
  fallbackEnv?: NodeJS.ProcessEnv,
): string[] {
  let userProfileRaw = lookupEnv(process.env, fallbackEnv, 'USERPROFILE')
  if (!userProfileRaw) {
    try {
      const home = homedir().trim()
      if (home.length > 0) userProfileRaw = home
    } catch {
      // Ignore.
    }
  }
  const userProfileLower =
    userProfileRaw && existsSync(userProfileRaw)
      ? normalizeWinPath(userProfileRaw).toLowerCase()
      : undefined

  const collected: string[] = []
  const addCandidateDir = (dirPath: string): void => {
    if (!isExistingDirectory(dirPath)) return
    const normalized = normalizeWinPath(dirPath)
    if (isVolumeRoot(normalized)) return
    if (userProfileLower !== undefined && normalized.toLowerCase() === userProfileLower) return
    collected.push(normalized)
  }

  const addFileRoot = (filePath: string): void => {
    if (!isExistingFile(filePath)) return
    const nmRoot = findNodeModulesRoot(filePath)
    if (nmRoot) {
      addCandidateDir(nmRoot)
      return
    }
    addCandidateDir(dirname(filePath))
  }

  for (let i = 0; i < args.length; i++) {
    const token = args[i] ?? ''
    if (token === '--eval' || token === '-e') {
      const source = args[i + 1]
      if (source !== undefined) {
        for (const match of source.matchAll(/import\(\s*["'](file:\/\/\/[^"']+)["']\s*\)/gu)) {
          try {
            addFileRoot(fileURLToPath(match[1]!))
          } catch {
            // Ignore malformed URLs.
          }
        }
      }
      i++
      continue
    }
    if (token.startsWith('-')) continue
    if (isAbsolute(token) && /\.(?:[cm]?js|[cm]?ts)$/iu.test(token)) {
      addFileRoot(token)
    }
  }

  return dedupePathsCaseInsensitive(collected)
}

import { existsSync, realpathSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, extname, isAbsolute, join, relative, resolve, sep, win32 } from 'node:path'
import { fileURLToPath } from 'node:url'

export type ReadIsolation = 'strict' | 'host-read'

export const DSH_RUNTIMES_DIR = 'dsh-runtimes'
export const DSH_PRIMARY_RUNTIME_DIR = 'dsh-primary-runtime'

export interface CollectReadOnlyOptions {
  readonly readIsolation: ReadIsolation
  readonly extraReadOnlyPaths?: readonly string[]
  readonly runtimeReadOnlyPaths?: readonly string[]
  readonly env?: NodeJS.ProcessEnv
  readonly fallbackEnv?: NodeJS.ProcessEnv
}

export interface ResolveDshHomeOptions {
  readonly env?: NodeJS.ProcessEnv
  readonly fallbackEnv?: NodeJS.ProcessEnv
}

export interface CollectDshRuntimeOptions {
  readonly readIsolation: ReadIsolation
  readonly env?: NodeJS.ProcessEnv
  readonly fallbackEnv?: NodeJS.ProcessEnv
  readonly installedRuntimePath?: string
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

function resolveUserProfile(
  env: NodeJS.ProcessEnv,
  fallbackEnv: NodeJS.ProcessEnv | undefined,
  allowOsHomedirFallback: boolean,
): string | undefined {
  const fromEnv = lookupEnv(env, fallbackEnv, 'USERPROFILE')
  if (fromEnv) return fromEnv
  if (allowOsHomedirFallback) {
    try {
      const home = homedir().trim()
      if (home.length > 0) return home
    } catch {
      // Ignore if homedir cannot be resolved.
    }
  }
  return undefined
}

function expandHomePath(rawPath: string, homeDir: string | undefined): string | undefined {
  const trimmed = rawPath.trim()
  if (trimmed.length === 0) return undefined
  if (trimmed === '~') {
    return homeDir ? stripTrailingSeparators(resolve(homeDir)) : undefined
  }
  if (trimmed.startsWith('~/') || trimmed.startsWith('~\\')) {
    return homeDir ? stripTrailingSeparators(resolve(join(homeDir, trimmed.slice(2)))) : undefined
  }
  return stripTrailingSeparators(resolve(trimmed))
}

/**
 * Resolve the DeepSeek Harness home directory matching `@deepseek-ai/dsh-home-paths` semantics:
 * - If `DSH_HOME` is set and non-empty after trimming, expand leading `~`, `~/`, or `~\`
 *   against resolved `USERPROFILE` (falling back to `os.homedir()` only when `options.env === undefined`)
 *   and resolve it to an absolute path.
 * - Otherwise default to `<USERPROFILE>\.dsh`.
 */
export function resolveDshHome(options: ResolveDshHomeOptions = {}): string | undefined {
  const env = options.env ?? process.env
  const fallbackEnv = options.fallbackEnv
  const userProfileRaw = resolveUserProfile(env, fallbackEnv, options.env === undefined)

  const dshHomeRaw = lookupEnv(env, fallbackEnv, 'DSH_HOME')
  if (dshHomeRaw !== undefined) {
    return expandHomePath(dshHomeRaw, userProfileRaw)
  }

  if (userProfileRaw !== undefined) {
    return stripTrailingSeparators(resolve(join(userProfileRaw, '.dsh')))
  }

  return undefined
}

interface SafeRuntimeFilter {
  readonly readIsolation: ReadIsolation
  readonly userProfileNormalized: string | undefined
  readonly dshHomeNormalized: string | undefined
}

function addSafeRuntimeDirectory(
  target: string[],
  candidate: string | undefined,
  filter: SafeRuntimeFilter,
): void {
  if (!candidate || candidate.trim().length === 0) return
  const resolved = stripTrailingSeparators(resolve(candidate))
  if (isVolumeRoot(resolved) || !isExistingDirectory(resolved)) return

  let physical: string | undefined
  try {
    physical = stripTrailingSeparators(realpathSync.native(resolved))
  } catch {
    physical = undefined
  }
  if (physical !== undefined && (isVolumeRoot(physical) || !isExistingDirectory(physical))) {
    return
  }

  const resolvedLower = resolved.toLowerCase()
  const physicalLower = physical?.toLowerCase()

  if (filter.readIsolation === 'strict' && filter.userProfileNormalized !== undefined) {
    if (
      resolvedLower === filter.userProfileNormalized
      || physicalLower === filter.userProfileNormalized
    ) {
      return
    }
  }

  if (filter.dshHomeNormalized !== undefined) {
    if (
      resolvedLower === filter.dshHomeNormalized
      || physicalLower === filter.dshHomeNormalized
    ) {
      return
    }
  }

  addDirectoryWithRealTarget(target, resolved)
}

/**
 * Collect existing, safe DeepSeek Harness primary runtime directories for read-only access:
 * - Installed runtime directory: `<DSH_HOME>\dsh-runtimes\dsh-primary-runtime` (or `installedRuntimePath`)
 * - In-place SDK runtime directory: `DSH_PRIMARY_RUNTIME`
 *
 * Filters out non-existent paths, non-directories, volume roots, `<DSH_HOME>` itself,
 * and (under `strict` mode) `%USERPROFILE%`.
 */
export function collectDshRuntimeReadOnlyPaths(options: CollectDshRuntimeOptions): string[] {
  const env = options.env ?? process.env
  const fallbackEnv = options.fallbackEnv
  const userProfileRaw = resolveUserProfile(env, fallbackEnv, options.env === undefined)
  const userProfileNormalized =
    userProfileRaw && existsSync(userProfileRaw)
      ? normalizeWinPath(userProfileRaw).toLowerCase()
      : undefined

  const dshHomeResolved = resolveDshHome({
    env: options.env,
    fallbackEnv: options.fallbackEnv,
  })
  const dshHomeNormalized = dshHomeResolved
    ? normalizeWinPath(dshHomeResolved).toLowerCase()
    : undefined

  const filter: SafeRuntimeFilter = {
    readIsolation: options.readIsolation,
    userProfileNormalized,
    dshHomeNormalized,
  }

  const collected: string[] = []

  const installedCandidate =
    options.installedRuntimePath !== undefined && options.installedRuntimePath.trim().length > 0
      ? expandHomePath(options.installedRuntimePath, userProfileRaw)
      : dshHomeResolved !== undefined
        ? join(dshHomeResolved, DSH_RUNTIMES_DIR, DSH_PRIMARY_RUNTIME_DIR)
        : undefined
  addSafeRuntimeDirectory(collected, installedCandidate, filter)

  const inPlaceRaw = lookupEnv(env, fallbackEnv, 'DSH_PRIMARY_RUNTIME')
  if (inPlaceRaw !== undefined) {
    const inPlaceCandidate = expandHomePath(inPlaceRaw, userProfileRaw)
    addSafeRuntimeDirectory(collected, inPlaceCandidate, filter)
  }

  return dedupePathsCaseInsensitive(collected)
}

/**
 * Collect default read-only host paths for PSEC confinement:
 * - Windows system directories (`SystemRoot`, `ProgramFiles`, `ProgramFiles(x86)`, `ProgramData`)
 * - `argv0` executable directory and its symlink/junction real target directory
 * - Existing directories in `PATH` (and their symlink/junction real targets), excluding volume roots
 *   and (under `strict` mode) `%USERPROFILE%` itself
 * - Existing DeepSeek Harness primary runtime directories (`<DSH_HOME>\dsh-runtimes\dsh-primary-runtime`
 *   and `DSH_PRIMARY_RUNTIME`, plus any host-resolved `runtimeReadOnlyPaths`), excluding volume roots,
 *   `<DSH_HOME>` itself, and (under `strict` mode) `%USERPROFILE%`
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

  const userProfileRaw = resolveUserProfile(env, fallbackEnv, options.env === undefined)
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

  // 4. DeepSeek Harness primary runtime directories (installed under <DSH_HOME> or DSH_PRIMARY_RUNTIME,
  //    plus any host-resolved runtimeReadOnlyPaths forwarded via RunnerSpec)
  for (const runtimeDir of collectDshRuntimeReadOnlyPaths({
    readIsolation: options.readIsolation,
    env: options.env,
    fallbackEnv: options.fallbackEnv,
  })) {
    collected.push(runtimeDir)
  }
  if (options.runtimeReadOnlyPaths && options.runtimeReadOnlyPaths.length > 0) {
    const dshHomeResolved = resolveDshHome({
      env: options.env,
      fallbackEnv: options.fallbackEnv,
    })
    const runtimeFilter: SafeRuntimeFilter = {
      readIsolation: options.readIsolation,
      userProfileNormalized,
      dshHomeNormalized: dshHomeResolved
        ? normalizeWinPath(dshHomeResolved).toLowerCase()
        : undefined,
    }
    for (const runtimePath of options.runtimeReadOnlyPaths) {
      addSafeRuntimeDirectory(collected, runtimePath, runtimeFilter)
    }
  }

  // 5. Optional %USERPROFILE% in host-read mode
  if (options.readIsolation === 'host-read' && userProfileRaw && userProfileRaw.length > 0) {
    addDirectoryWithRealTarget(collected, userProfileRaw)
  }

  // 6. User-configured extraReadOnlyPaths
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

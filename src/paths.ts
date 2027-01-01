import { readdirSync, realpathSync } from 'node:fs'
import { isAbsolute, join, relative, resolve, sep, win32 } from 'node:path'

export interface CollectHostReadOnlyOptions {
  readonly readyDriveRoots?: readonly string[]
  readonly expandDriveTopLevelDirs?: boolean
  readonly extraReadOnlyPaths?: readonly string[]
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
 * Return true if `inputPath` is empty or refers to a Windows volume / UNC share root
 * (e.g. `C:\`, `C:`, `\\server\share`).
 */
export function isVolumeRoot(inputPath: string): boolean {
  const trimmed = inputPath.trim()
  if (trimmed.length === 0) return true
  if (/^[a-zA-Z]:[\\/]*$/u.test(trimmed)) return true
  const parsed = win32.parse(trimmed)
  if (parsed.root.length === 0) return false
  return trimmed.replace(/[\\/]+$/u, '').toLowerCase() === parsed.root.replace(/[\\/]+$/u, '').toLowerCase()
}

function normalizeComparisonKey(pathValue: string): string {
  return normalizeWinPath(pathValue).toLowerCase().replace(/[\\/]+$/u, '')
}

/**
 * Return true if `candidate` is the same path as `ancestor` or a descendant inside `ancestor`
 * (case-insensitive, handling both drive roots like `C:\` and regular directories).
 */
export function isSameOrDescendantPath(candidate: string, ancestor: string): boolean {
  const candKey = normalizeComparisonKey(candidate)
  const ancKey = normalizeComparisonKey(ancestor)
  if (candKey.length === 0 || ancKey.length === 0) return false
  return candKey === ancKey || candKey.startsWith(`${ancKey}\\`)
}

/**
 * Normalize and deduplicate paths case-insensitively while preserving volume roots (e.g. `C:\`).
 */
export function dedupePathsCaseInsensitive(paths: readonly string[]): string[] {
  const seen = new Set<string>()
  const result: string[] = []
  for (const raw of paths) {
    if (raw.trim().length === 0) continue
    const normalized = normalizeWinPath(raw)
    const key = normalized.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    result.push(normalized)
  }
  return result
}

/**
 * Remove paths whose normalized form matches an entry in `excluded` (exact case-insensitive match).
 * Used to subtract `fsReadWrite` entries from `fsReadOnly` so PSEC does not downgrade them to read-only.
 */
export function subtractPathsCaseInsensitive(
  paths: readonly string[],
  excluded: readonly string[],
): string[] {
  const excludedSet = new Set(
    excluded
      .filter(item => item.trim().length > 0)
      .map(item => normalizeWinPath(item).toLowerCase()),
  )
  return paths.filter(item => !excludedSet.has(normalizeWinPath(item).toLowerCase()))
}

/**
 * Remove paths that are equal to OR inside any path in `denied` (prefix/tree-aware,
 * case-insensitive, handling both normal directories and volume roots like `C:\`).
 */
export function subtractPathTreesCaseInsensitive(
  paths: readonly string[],
  denied: readonly string[],
): string[] {
  const deniedKeys = denied
    .filter(item => item.trim().length > 0)
    .map(item => normalizeComparisonKey(item))
    .filter(key => key.length > 0)
  if (deniedKeys.length === 0) return [...paths]
  return paths.filter((item) => {
    const candKey = normalizeComparisonKey(item)
    return !deniedKeys.some(ancKey => candKey === ancKey || candKey.startsWith(`${ancKey}\\`))
  })
}

export function isTempRootInsideWorkspace(workspaceRoot: string, tempRoot: string): boolean {
  const realWorkspace = realpathSync.native(workspaceRoot)
  const realTemp = realpathSync.native(tempRoot)
  const relation = relative(realWorkspace, realTemp)
  return relation === '' || (!isAbsolute(relation) && relation !== '..' && !relation.startsWith(`..${sep}`))
}

/**
 * Collect default host-wide read-only paths for PSEC confinement, aligned with official `dsh`:
 * - All ready local drive roots (e.g. `C:\`, `D:\`)
 * - When `expandDriveTopLevelDirs` is true (PSEC `minorVersion < 2`), also enumerates
 *   accessible top-level ordinary directories (`entry.isDirectory()` only, skipping files
 *   and symlinks/junctions) of each ready drive root
 * - User-configured `extraReadOnlyPaths` (e.g. UNC shares or mapped network drives)
 */
export function collectHostReadOnlyPaths(options: CollectHostReadOnlyOptions = {}): string[] {
  const driveRoots = dedupePathsCaseInsensitive(options.readyDriveRoots ?? [])
  const collected: string[] = [...driveRoots]

  if (options.expandDriveTopLevelDirs) {
    for (const root of driveRoots) {
      try {
        for (const entry of readdirSync(root, { withFileTypes: true })) {
          if (entry.isDirectory()) {
            collected.push(join(root, entry.name))
          }
        }
      } catch {
        // Skip inaccessible drive roots.
      }
    }
  }

  for (const extra of options.extraReadOnlyPaths ?? []) {
    if (extra.trim().length > 0) {
      collected.push(extra)
    }
  }

  return dedupePathsCaseInsensitive(collected)
}

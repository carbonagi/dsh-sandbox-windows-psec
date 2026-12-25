import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import * as nodeModule from 'node:module'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { buildNative } from './build-native.mjs'

const require = nodeModule.createRequire(import.meta.url)

function collectTypeScriptFiles(dir, result = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = join(dir, entry.name)
    if (entry.isDirectory()) {
      collectTypeScriptFiles(fullPath, result)
    } else if (entry.isFile() && entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) {
      result.push(fullPath)
    }
  }
  return result
}

function loadFallbackTypeScript() {
  try {
    return require('typescript')
  } catch {
    return undefined
  }
}

function transpileTypeScript(source, filePath) {
  if (typeof nodeModule.stripTypeScriptTypes === 'function') {
    return nodeModule.stripTypeScriptTypes(source, { mode: 'strip' })
  }

  const ts = loadFallbackTypeScript()
  if (ts !== undefined) {
    const output = ts.transpileModule(source, {
      fileName: filePath,
      compilerOptions: {
        target: ts.ScriptTarget.ES2023,
        module: ts.ModuleKind.NodeNext,
        verbatimModuleSyntax: true,
      },
    })
    return output.outputText
  }

  throw new Error(
    `Node.js >= 22.13.0 is required to transpile TypeScript during installation (current: ${process.versions.node}). ` +
      'Upgrade Node.js or run "pnpm run build:ts" with TypeScript installed.',
  )
}

function hasFreshTscBuild(rootDir, srcDir, libDir, sourceFiles) {
  if (!existsSync(join(libDir, 'index.d.ts'))) {
    return false
  }
  for (const srcFile of sourceFiles) {
    const rel = relative(srcDir, srcFile)
    const outFile = join(libDir, rel.replace(/\.ts$/u, '.js'))
    if (!existsSync(outFile)) {
      return false
    }
    if (statSync(outFile).mtimeMs < statSync(srcFile).mtimeMs) {
      return false
    }
  }
  return existsSync(join(rootDir, 'lib', 'index.js'))
}

export function transpileSourceDir(options = {}) {
  const rootDir = resolve(options.rootDir ?? fileURLToPath(new URL('..', import.meta.url)))
  const srcDir = resolve(rootDir, 'src')
  const libDir = resolve(rootDir, 'lib')
  const force = options.force ?? false

  if (!existsSync(srcDir)) {
    if (existsSync(join(libDir, 'index.js'))) {
      return { transpiled: 0, skipped: true }
    }
    throw new Error(`Neither src/ nor lib/index.js was found in ${rootDir}`)
  }

  const sourceFiles = collectTypeScriptFiles(srcDir)
  if (!force && hasFreshTscBuild(rootDir, srcDir, libDir, sourceFiles)) {
    return { transpiled: 0, skipped: true }
  }

  for (const srcFile of sourceFiles) {
    const rel = relative(srcDir, srcFile)
    const outFile = join(libDir, rel.replace(/\.ts$/u, '.js'))
    const source = readFileSync(srcFile, 'utf8')
    const output = transpileTypeScript(source, srcFile)
    mkdirSync(dirname(outFile), { recursive: true })
    writeFileSync(outFile, output, 'utf8')
  }

  return { transpiled: sourceFiles.length, skipped: false }
}

export async function runInstall(options = {}) {
  transpileSourceDir(options)
  await buildNative(options)
}

const isDirectRun =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)

if (isDirectRun) {
  runInstall().catch((error) => {
    console.error(error instanceof Error ? error.stack ?? error.message : String(error))
    process.exit(1)
  })
}

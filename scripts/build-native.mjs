import { createRequire } from 'node:module'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const require = createRequire(import.meta.url)

function resolveNodeAddonApiDir(rootDir) {
  const pkgJsonPath = require.resolve('node-addon-api/package.json', { paths: [rootDir] })
  return dirname(pkgJsonPath)
}

export async function buildNative(options = {}) {
  const rootDir = resolve(options.rootDir ?? fileURLToPath(new URL('..', import.meta.url)))
  const nativeDir = resolve(rootDir, options.directory ?? 'native')
  const outDir = resolve(rootDir, options.out ?? 'build')
  const nodeAddonApiDir = resolveNodeAddonApiDir(rootDir)

  const { BuildSystem } = require('cmake-js')
  const buildSystem = new BuildSystem({
    directory: nativeDir,
    out: outDir,
    cMakeOptions: {
      NODE_ADDON_API_DIR: nodeAddonApiDir,
      ...(options.cMakeOptions ?? {}),
    },
    ...(options.debug ? { debug: true } : {}),
    ...(options.config ? { config: options.config } : {}),
  })

  // Use cmake-js's bundled node-api-headers + node_api.def offline instead of downloading
  // Node source headers (cmake-js only auto-detects N-API if native/package.json declares it).
  buildSystem.options.isNodeApi = true

  await buildSystem.compile()
}

const isDirectRun =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)

if (isDirectRun) {
  buildNative().catch((error) => {
    console.error(error instanceof Error ? error.stack ?? error.message : String(error))
    process.exit(1)
  })
}

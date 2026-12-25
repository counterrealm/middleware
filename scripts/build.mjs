// Emits dist/esm and dist/cjs with declarations using nothing but tsc.
import { execFileSync } from 'node:child_process'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const require = createRequire(import.meta.url)
const tsc = join(dirname(require.resolve('typescript/package.json')), 'bin', 'tsc')

const base = {
  extends: '../tsconfig.json',
  include: ['../src'],
  compilerOptions: { noEmit: false, declaration: true, rootDir: '../src' },
}
const targets = {
  esm: {},
  cjs: { module: 'CommonJS', moduleResolution: 'Node10' },
}

rmSync(join(root, 'dist'), { recursive: true, force: true })
for (const [name, options] of Object.entries(targets)) {
  const outDir = join(root, 'dist', name)
  mkdirSync(outDir, { recursive: true })
  const config = join(root, 'dist', `tsconfig.${name}.json`)
  writeFileSync(config, JSON.stringify({ ...base, compilerOptions: { ...base.compilerOptions, ...options, outDir } }))
  execFileSync(process.execPath, [tsc, '-p', config], { stdio: 'inherit' })
  rmSync(config)
  writeFileSync(join(outDir, 'package.json'), JSON.stringify({ type: name === 'esm' ? 'module' : 'commonjs' }) + '\n')
}

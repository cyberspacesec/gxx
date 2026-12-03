/**
 * 把 src/ 下的 TypeScript 模块转译为 ESM 后加载，供 node:test 直接测试纯逻辑模块。
 *
 * `@/` 开头的值导入一并转译并改写为相对路径；类型导入在转译时删除。输出放在
 * node_modules/.cache 下，使模块中的 npm 依赖（如 yaml）按正常规则解析，且不进入版本控制。
 */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

const root = fileURLToPath(new URL('../..', import.meta.url))
const cacheDir = path.join(root, 'node_modules/.cache/gxx-tests')

function outputName(modulePath) {
  return `${modulePath.replace(/[/\\]/g, '__')}.mjs`
}

function compile(modulePath, seen) {
  if (seen.has(modulePath)) return
  seen.add(modulePath)
  const source = fs.readFileSync(path.join(root, 'src', `${modulePath}.ts`), 'utf8')
  let output = ts.transpileModule(source, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
  }).outputText
  output = output.replace(/from\s+['"]@\/([^'"]+)['"]/g, (_, dependency) => {
    compile(dependency, seen)
    return `from './${outputName(dependency)}'`
  })
  fs.writeFileSync(path.join(cacheDir, outputName(modulePath)), output)
}

/** 加载 src/<modulePath>.ts，如 loadModule('utils/fingerForm')。 */
export async function loadModule(modulePath) {
  fs.mkdirSync(cacheDir, { recursive: true })
  compile(modulePath, new Set())
  return import(pathToFileURL(path.join(cacheDir, outputName(modulePath))).href)
}

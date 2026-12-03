// 指纹管理视图的文件切换：从单文件组件中取出 selectFile，以替身绑定执行，
// 锁定“读取失败不改变当前文件”“过期响应不覆盖后续选择”两条行为。
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import ts from 'typescript'

const root = fileURLToPath(new URL('../src', import.meta.url))

function extractFunctions(file, names) {
  const source = fs.readFileSync(path.join(root, file), 'utf8').split('<script setup lang="ts">')[1].split('</script>')[0]
  const ast = ts.createSourceFile('view.ts', source, ts.ScriptTarget.ESNext, true)
  const code = ast.statements
    .filter((s) => ts.isFunctionDeclaration(s) && names.includes(s.name.text))
    .map((s) => s.getText(ast))
    .join('\n')
  assert.equal(code.match(/async function/g)?.length, names.length)
  return ts.transpileModule(code, { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText
}

function libraryView(loadYAML) {
  const ref = (value) => ({ value })
  const state = {
    selectedPath: ref('/library/a.yaml'),
    loadedContent: ref('id: a'),
    editingContent: ref('id: a'),
    editorBusy: ref(false),
    liveValidation: ref(null),
  }
  const errors = []
  const bindings = {
    ...state,
    loadYAML,
    confirmDiscard: async () => true,
    isCanceledError: () => false,
    toast: { show: (text) => errors.push(text) },
  }
  const factory = new Function(...Object.keys(bindings), `let openController = null;${extractFunctions('views/LibraryView.vue', ['selectFile'])};return { selectFile }`)
  return { ...factory(...Object.values(bindings)), state, errors }
}

const file = (name) => ({ path: `/library/${name}.yaml`, errors: [], warnings: [] })

test('读取失败时保持当前文件与内容', async () => {
  const view = libraryView(async () => {
    throw new Error('无法读取')
  })
  await view.selectFile(file('b'))
  assert.equal(view.state.selectedPath.value, '/library/a.yaml')
  assert.equal(view.state.editingContent.value, 'id: a')
  assert.equal(view.errors.length, 1)
})

test('过期的文件响应不覆盖后续选择', async () => {
  const pending = []
  const view = libraryView(() => new Promise((resolve) => pending.push(resolve)))
  const first = view.selectFile(file('b'))
  const second = view.selectFile(file('c'))
  // selectFile 先等待未保存修改的确认，读取在下一轮微任务中开始。
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal(pending.length, 2)
  pending[0]({ path: '/library/b.yaml', content: 'id: b' })
  await first
  assert.equal(view.state.selectedPath.value, '/library/a.yaml')
  pending[1]({ path: '/library/c.yaml', content: 'id: c' })
  await second
  assert.equal(view.state.selectedPath.value, '/library/c.yaml')
  assert.equal(view.state.editingContent.value, 'id: c')
  assert.equal(view.state.loadedContent.value, 'id: c')
})

<script setup lang="ts">
/**
 * 指纹编辑视图（IDE 的核心工作台）。
 *
 * 三栏布局（表单与 YAML 之间可拖拽调整宽度）：
 * 1. **表单编辑器** —— FingerFormEditor 提供可视化字段，校验诊断显示在对应字段下方。
 * 2. **YAML 预览** —— 由表单实时生成，只读；可一键复制、从剪贴板导入，诊断以波浪线标出。
 * 3. **运行结果** —— RunResultPanel 展示 SDK DebugRule 的子规则结论、请求记录与 CEL 调试。
 *
 * 文件：桌面窗口用系统对话框打开、保存与另存为；浏览器开发模式用文件选择框读取本地文件。
 * 路由参数 `?path=` 指定要打开的文件（从指纹管理跳转过来）。
 */
import { computed, defineAsyncComponent, onActivated, onBeforeUnmount, onDeactivated, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { isCanceledError, isConflictError, runFingerprint, validateYAML } from '@/api'
import { defaultLibraryDir, listLibrary, loadYAML, openLibraryRoot, saveYAML } from '@/api/library'
import { buildSavePath, defaultFingerForm, formToYaml, importRule, ruleFileName, type FingerFormModel } from '@/utils/fingerForm'
import { useHorizontalSplit } from '@/composables/useHorizontalSplit'
import { useToast } from '@/composables/useToast'
import type { Diagnostic, RuleFile, RunFingerprintOutput, ValidateYAMLOutput } from '@/types/api'
import FingerFormEditor from '@/components/FingerFormEditor.vue'
import TargetConfigBar from '@/components/TargetConfigBar.vue'
import DiagnosticList from '@/components/DiagnosticList.vue'
import RunResultPanel from '@/components/RunResultPanel.vue'
import { useSharedStore, type RunTargetConfig } from '@/stores/shared'
import { confirmAction, copyText, isDesktop, pickRuleFile, pickSavePath, readClipboardText, readLocalFile } from '@/utils/desktop'
import { describeDiagnostic, diagnosticMarkers } from '@/utils/diagnostics'
import { displayName, filterFiles } from '@/utils/ruleCatalog'

const CodeEditor = defineAsyncComponent(() => import('@/components/CodeEditor.vue'))

const route = useRoute()
const router = useRouter()
const shared = useSharedStore()
const toast = useToast()

const form = ref<FingerFormModel>(defaultFingerForm())
const generatedYaml = ref(formToYaml(form.value))
/** 最近一次载入或保存时的 YAML，用于判断是否有未保存的修改。 */
const savedYaml = ref(generatedYaml.value)
const currentPath = ref('')
const libraryRoot = ref('')
const dirty = computed(() => generatedYaml.value !== savedYaml.value)

const validation = ref<ValidateYAMLOutput | null>(null)
const showDiagnostics = ref(false)
const markers = computed(() => (validation.value ? diagnosticMarkers(validation.value.errors, validation.value.warnings) : []))
const allDiagnostics = computed<Diagnostic[]>(() => (validation.value ? [...validation.value.errors, ...validation.value.warnings] : []))

/** 目标 / TLS / 代理 / 超时绑定 store；TargetConfigBar 通过 v-model 双向同步。 */
const targetConfig = computed<RunTargetConfig>({
  get: () => ({
    target: shared.target,
    proxy: shared.proxy,
    timeoutSeconds: shared.timeoutSeconds,
    useTls: shared.useTls,
    verifyTls: shared.verifyTls,
    followRedirects: shared.followRedirects,
  }),
  set: (v) => shared.updateTargetConfig(v),
})

const runLoading = ref(false)
const runResult = ref<RunFingerprintOutput | null>(null)
const runError = ref('')

const yamlEditor = ref<{ revealLine(line: number, column?: number): void } | null>(null)
const fileInput = ref<HTMLInputElement | null>(null)

const workspaceRef = ref<HTMLElement | null>(null)
// 结果面板基准 340px，窗口较窄时可缩到 280px；表单宽度按 结果面板最小宽度 + 间距(10) + 分隔条(8) 预留。
const RESULT_PANEL_MIN_WIDTH = 280
const { leftWidth, dragging, onResizeStart } = useHorizontalSplit(workspaceRef, {
  storageKey: 'gxx-ide-finger-form-width',
  defaultWidth: 520,
  minWidth: 340,
  reservedRight: RESULT_PANEL_MIN_WIDTH + 18,
  minFlexWidth: 260,
})

watch(form, () => (generatedYaml.value = formToYaml(form.value)), { deep: true })

// 校验随 YAML 变化去抖执行；新的校验开始时取消未完成的旧请求。
let validateTimer: ReturnType<typeof setTimeout> | null = null
let validateController: AbortController | null = null
watch(
  generatedYaml,
  () => {
    if (validateTimer) clearTimeout(validateTimer)
    validateController?.abort()
    validateTimer = setTimeout(async () => {
      const controller = new AbortController()
      validateController = controller
      try {
        const out = await validateYAML(generatedYaml.value, { signal: controller.signal })
        if (validateController === controller) validation.value = out
      } catch (err) {
        if (isCanceledError(err) || validateController !== controller) return
        validation.value = {
          valid: false,
          standard: false,
          errors: [{ code: 'request', message: (err as Error).message, line: 0, column: 0 }],
          warnings: [],
        }
      }
    }, 400)
  },
  { immediate: true },
)

const validationBanner = computed(() => {
  const v = validation.value
  if (!v) return { level: '', text: '校验中…' }
  if (!v.valid) {
    const first = v.errors[0]
    const where = first?.line ? `第 ${first.line} 行：` : ''
    return { level: 'err', text: `${v.errors.length} 个错误 · ${where}${first ? describeDiagnostic(first).split('\n')[0] : ''}` }
  }
  if (v.warnings.length) return { level: 'warn', text: `可以运行 · ${v.warnings.length} 条标准格式提示（不能入库）` }
  return { level: 'ok', text: '符合指纹标准格式' }
})

function locateDiagnostic(d: Diagnostic) {
  yamlEditor.value?.revealLine(d.line, d.column)
}

onMounted(async () => {
  // 与指纹管理使用同一个目录：最近打开的目录（重新登记，后端只在进程内存中保存目录），
  // 目录已不存在时退回默认指纹库。
  try {
    libraryRoot.value = (await openLibraryRoot(shared.libraryRoot)).path
  } catch {
    try {
      libraryRoot.value = (await defaultLibraryDir()).path
      shared.setLibraryRoot('')
    } catch (err) {
      toast.show(`读取默认指纹库失败：${(err as Error).message}`, 'err')
    }
  }
  const path = typeof route.query.path === 'string' ? route.query.path : ''
  if (path) await openPath(path)
})

// 已在本视图时，从指纹管理再次跳转打开其他文件。视图被缓存，其他路由的 ?path= 不处理。
watch(
  () => route.query.path,
  (path) => {
    if (route.name !== 'finger') return
    if (typeof path === 'string' && path && path !== currentPath.value) void openPath(path)
  },
)

// 地址栏的 ?path= 始终对应当前文件：新建后清除，另存为后更新。这样刷新页面不会打开别的文件，
// 从指纹管理再次打开同一文件时也能触发上面的跳转。
watch(currentPath, (path) => {
  if (route.name !== 'finger') return
  const current = typeof route.query.path === 'string' ? route.query.path : ''
  if (current === path) return
  const query = { ...route.query }
  if (path) query.path = path
  else delete query.path
  void router.replace({ query })
})

/** 有未保存的修改时请用户确认放弃。 */
async function confirmDiscard(): Promise<boolean> {
  return !dirty.value || confirmAction('放弃未保存的修改？', '当前规则有未保存的修改，继续操作将丢失这些修改。')
}

/** 用导入的内容替换表单。path 为空表示内容不来自指纹目录中的文件。 */
function applyImport(content: string, path: string, source: string): boolean {
  try {
    const { form: imported, notices } = importRule(content)
    form.value = imported
    // 换了一条规则：清除上一条规则的校验结果，避免在新规则上显示旧诊断。
    validation.value = null
    generatedYaml.value = formToYaml(imported)
    // 迁移了旧写法时编辑器内容已与文件不同，标记为未保存，提示保存迁移后的规则。
    savedYaml.value = path && !notices.length ? generatedYaml.value : ''
    currentPath.value = path
    runResult.value = null
    runError.value = ''
    toast.show(notices.length ? `已从${source}导入\n${notices.join('\n')}` : `已从${source}导入`, notices.length ? 'warn' : 'ok')
    return true
  } catch (err) {
    toast.show(`${source}的内容无法导入：${(err as Error).message}`, 'err')
    return false
  }
}

async function openPath(path: string) {
  if (!(await confirmDiscard())) return
  try {
    const loaded = await loadYAML(path)
    applyImport(loaded.content, loaded.path, '文件')
  } catch (err) {
    toast.show(`打开失败：${(err as Error).message}`, 'err')
  }
}

async function onNew() {
  if (!(await confirmDiscard())) return
  form.value = defaultFingerForm()
  validation.value = null
  generatedYaml.value = formToYaml(form.value)
  savedYaml.value = generatedYaml.value
  currentPath.value = ''
  runResult.value = null
  runError.value = ''
}

/** 打开本地 YAML：桌面窗口用系统对话框，浏览器开发模式用文件选择框。 */
async function onOpenLocal() {
  if (!isDesktop()) {
    fileInput.value?.click()
    return
  }
  try {
    const path = await pickRuleFile(currentPath.value ? currentPath.value.replace(/[/\\][^/\\]*$/, '') : libraryRoot.value)
    if (path) await openPath(path)
  } catch (err) {
    toast.show(`打开失败：${(err as Error).message}`, 'err')
  }
}

async function onFileSelected(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file || !(await confirmDiscard())) return
  try {
    applyImport(await readLocalFile(file), '', `本地文件 ${file.name} `)
  } catch (err) {
    toast.show(`读取 ${file.name} 失败：${(err as Error).message}`, 'err')
  }
}

async function onPaste() {
  let text: string
  try {
    text = await readClipboardText()
  } catch (err) {
    toast.show(`读取剪贴板失败：${(err as Error).message}`, 'err')
    return
  }
  if (!(await confirmDiscard())) return
  applyImport(text, '', '剪贴板')
}

async function onCopy() {
  try {
    await copyText(generatedYaml.value)
    toast.show('已复制 YAML')
  } catch (err) {
    toast.show(`复制失败：${(err as Error).message}`, 'err')
  }
}

/**
 * 保存到 path。createOnly 用于保存到用户没有确认过的位置（新规则的默认位置、浏览器中输入的路径）：
 * 同名文件已存在时先确认再覆盖。
 */
async function saveTo(path: string, createOnly = false) {
  try {
    const saved = await saveYAML(path, generatedYaml.value, createOnly)
    currentPath.value = saved.path
    savedYaml.value = generatedYaml.value
    toast.show(`已保存到 ${saved.path}`)
  } catch (err) {
    if (createOnly && isConflictError(err)) {
      if (await confirmAction('替换已有文件？', `${path} 已存在，保存会替换它的内容。`)) await saveTo(path)
      return
    }
    toast.show(`保存失败：${(err as Error).message}`, 'err')
  }
}

/** 新规则的默认保存位置：默认指纹库下的 <产品分类>/<规则标识>.yaml。 */
function defaultSavePath(): string {
  const category = form.value.info.product.declared || form.value.info.product.id ? form.value.info.product.category : ''
  return buildSavePath(libraryRoot.value, form.value.id, category)
}

async function onSaveAs() {
  if (isDesktop()) {
    const target = defaultSavePath()
    const dir = currentPath.value ? currentPath.value.replace(/[/\\][^/\\]*$/, '') : target.replace(/\/[^/]*$/, '')
    try {
      const path = await pickSavePath(dir, ruleFileName(form.value.id))
      if (path) await saveTo(path)
    } catch (err) {
      toast.show(`保存失败：${(err as Error).message}`, 'err')
    }
    return
  }
  const path = window.prompt('保存到（须位于已打开的指纹目录内）', currentPath.value || defaultSavePath())
  if (path?.trim()) await saveTo(path.trim(), path.trim() !== currentPath.value)
}

async function onSave() {
  if (currentPath.value) await saveTo(currentPath.value)
  else if (isDesktop()) await onSaveAs()
  else await saveTo(defaultSavePath(), true)
}

// ---- 从指纹库打开 ----
const libraryDialog = ref(false)
const libraryFiles = ref<RuleFile[]>([])
const libraryQuery = ref('')
const libraryLoading = ref(false)
const libraryMatches = computed(() => filterFiles(libraryFiles.value, libraryQuery.value, 'all').slice(0, 300))

async function onOpenLibrary() {
  libraryDialog.value = true
  libraryLoading.value = true
  try {
    libraryFiles.value = (await listLibrary(libraryRoot.value)).files
  } catch (err) {
    toast.show(`读取指纹库失败：${(err as Error).message}`, 'err')
  } finally {
    libraryLoading.value = false
  }
}

async function openLibraryFile(file: RuleFile) {
  libraryDialog.value = false
  await openPath(file.path)
}

function openInManager() {
  void router.push({ name: 'library', query: currentPath.value ? { path: currentPath.value } : {} })
}

// ---- 运行 ----
let runController: AbortController | null = null

async function onRun() {
  runController?.abort()
  const controller = new AbortController()
  runController = controller
  runError.value = ''
  runLoading.value = true
  try {
    const result = await runFingerprint({ yaml: generatedYaml.value, ...targetConfig.value }, { signal: controller.signal })
    if (runController === controller) runResult.value = result
  } catch (err) {
    if (isCanceledError(err) || runController !== controller) return
    runError.value = (err as Error).message
  } finally {
    if (runController === controller) runLoading.value = false
  }
}

function onKeydown(e: KeyboardEvent) {
  if (e.key === 'Escape' && libraryDialog.value) {
    libraryDialog.value = false
    return
  }
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') {
    e.preventDefault()
    void (e.shiftKey ? onSaveAs() : onSave())
  }
}

// 视图被缓存：快捷键只在当前显示时生效（onActivated 在首次挂载时也会调用）。
onActivated(() => window.addEventListener('keydown', onKeydown))
onDeactivated(() => window.removeEventListener('keydown', onKeydown))

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKeydown)
  if (validateTimer) clearTimeout(validateTimer)
  validateController?.abort()
  runController?.abort()
})

const fileLabel = computed(() => currentPath.value || '未保存的新规则')
</script>

<template>
  <div class="finger-view">
    <div class="top-bar panel">
      <div class="top-bar-main">
        <div class="actions">
          <button type="button" class="btn" @click="onNew">新建</button>
          <button type="button" class="btn" title="打开本地 YAML 指纹文件" @click="onOpenLocal">打开文件</button>
          <button type="button" class="btn" @click="onOpenLibrary">从指纹库打开</button>
          <button type="button" class="btn btn-primary" title="保存（⌘/Ctrl+S）" @click="onSave">保存</button>
          <button type="button" class="btn" title="另存为（⌘/Ctrl+Shift+S）" @click="onSaveAs">另存为</button>
        </div>
        <div class="file-label" :title="fileLabel">
          <bdi><span v-if="dirty" class="dirty-dot" title="有未保存的修改">●</span>{{ fileLabel }}</bdi>
        </div>
        <button type="button" class="validation" :class="validationBanner.level" :title="validationBanner.text" @click="showDiagnostics = !showDiagnostics">
          {{ validationBanner.text }}
        </button>
        <div class="spacer" />
        <button type="button" class="btn btn-primary btn-run" :disabled="runLoading" @click="onRun">
          {{ runLoading ? '运行中…' : '运行指纹' }}
        </button>
      </div>
      <div v-if="showDiagnostics && validation" class="diagnostics-row">
        <DiagnosticList v-if="allDiagnostics.length" :errors="validation.errors" :warnings="validation.warnings" @locate="locateDiagnostic" />
        <div v-else class="muted">没有问题：规则符合指纹标准格式。</div>
      </div>
      <div class="target-row">
        <TargetConfigBar v-model="targetConfig" />
      </div>
    </div>

    <input ref="fileInput" type="file" accept=".yaml,.yml" class="hidden-input" @change="onFileSelected" />

    <div ref="workspaceRef" class="workspace" :class="{ 'is-resizing': dragging }">
      <section class="form-panel panel" :style="{ width: `${leftWidth}px` }">
        <div class="panel-title panel-header-form">
          <span class="panel-badge form">表单</span>
          规则编辑器
        </div>
        <FingerFormEditor v-model="form" :diagnostics="allDiagnostics" />
      </section>

      <div class="split-gutter" :class="{ 'is-dragging': dragging }" title="拖动调整宽度" @mousedown.prevent="onResizeStart" />

      <section class="yaml-panel panel">
        <div class="panel-title panel-header-yaml">
          <span class="panel-badge yaml">YAML</span>
          <span class="panel-title-text">预览（由表单生成）</span>
          <div class="panel-actions">
            <button type="button" class="btn btn-small" title="从剪贴板导入指纹 YAML" @click="onPaste">从剪贴板导入</button>
            <button type="button" class="btn btn-small" title="复制 YAML 到剪贴板" @click="onCopy">复制</button>
            <button type="button" class="btn btn-small" title="在指纹管理中查看" @click="openInManager">指纹管理</button>
          </div>
        </div>
        <div class="editor-body">
          <CodeEditor ref="yamlEditor" v-model="generatedYaml" language="yaml" :min-height="420" :readonly="true" :markers="markers" />
        </div>
      </section>

      <aside class="result-panel panel">
        <div v-if="runError" class="run-error">{{ runError }}</div>
        <RunResultPanel :result="runResult" />
      </aside>
    </div>

    <Teleport to="body">
      <Transition name="dialog-fade">
        <div v-if="libraryDialog" class="open-dialog-mask" role="presentation" @click.self="libraryDialog = false">
          <div class="dialog-panel panel" role="dialog" aria-modal="true" aria-label="从指纹库打开">
            <header>
              <strong>从指纹库打开</strong>
              <span class="muted dialog-root" :title="libraryRoot">{{ libraryRoot }}</span>
              <button type="button" class="btn btn-small" @click="libraryDialog = false">关闭</button>
            </header>
            <div class="dialog-search">
              <input v-model="libraryQuery" class="field-input" placeholder="搜索规则标识、名称、产品、厂商、标签或路径" autofocus />
            </div>
            <div v-if="libraryLoading" class="empty">读取中…</div>
            <ul v-else class="file-list">
              <li
                v-for="f in libraryMatches"
                :key="f.path"
                class="file-item"
                tabindex="0"
                @click="openLibraryFile(f)"
                @keydown.enter="openLibraryFile(f)"
              >
                <div class="name">{{ displayName(f) }}<span v-if="f.rule?.product?.vendor" class="muted"> · {{ f.rule.product.vendor }}</span></div>
                <div class="sub">{{ f.relPath }}</div>
              </li>
              <li v-if="!libraryMatches.length" class="empty">没有匹配的规则</li>
            </ul>
          </div>
        </div>
      </Transition>
    </Teleport>
  </div>
</template>

<style scoped>
.finger-view {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 16px 16px;
  height: 100%;
  overflow: hidden;
}
.top-bar {
  display: flex;
  flex-direction: column;
  overflow: hidden;
  flex-shrink: 0;
}
.top-bar-main {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px 16px;
  min-width: 0;
}
.target-row {
  border-top: 1px solid var(--color-border-light);
}
.target-row :deep(.target-config-bar) {
  border: none;
  box-shadow: none;
  border-radius: 0;
  padding: 8px 16px;
  gap: 12px;
}
.diagnostics-row {
  border-top: 1px solid var(--color-border-light);
  padding: 8px 16px;
  max-height: 180px;
  overflow: auto;
}
.actions {
  display: flex;
  gap: 6px;
  flex-shrink: 0;
}
.file-label {
  min-width: 0;
  max-width: 320px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  direction: rtl;
  text-align: left;
  font-size: 12px;
  font-family: var(--font-mono);
  color: var(--color-text-secondary);
}
.dirty-dot {
  color: var(--color-warning);
  margin-right: 4px;
}
.btn-run {
  padding: 6px 20px;
  font-weight: 600;
  flex-shrink: 0;
}
.validation {
  min-width: 0;
  max-width: 460px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  padding: 4px 10px;
  border-radius: var(--radius-sm);
  font-size: 12px;
  background: var(--color-bg);
  border: 1px solid var(--color-border-light);
  color: var(--color-text-secondary);
  cursor: pointer;
}
.validation.ok {
  background: var(--color-success-bg);
  color: var(--color-success);
  border-color: var(--color-success-border);
}
.validation.err {
  background: var(--color-error-bg);
  color: var(--color-error);
  border-color: var(--color-error-border);
}
.validation.warn {
  background: var(--color-warning-bg);
  color: var(--color-warning);
  border-color: var(--color-warning-border);
}
.spacer {
  flex: 1;
}
.hidden-input {
  display: none;
}
.workspace {
  display: flex;
  flex: 1;
  min-height: 0;
  align-items: stretch;
  gap: 0;
}
.workspace.is-resizing {
  cursor: col-resize;
  user-select: none;
}
.form-panel {
  flex-shrink: 0;
  min-width: 340px;
}
.yaml-panel {
  flex: 1;
  min-width: 260px;
}
/* 最小窗口（1024px）下三栏放得下：结果面板从 340px 缩到 280px，YAML 不小于 260px。 */
.result-panel {
  flex: 0 1 340px;
  min-width: 280px;
  margin-left: 10px;
}
.form-panel,
.yaml-panel,
.result-panel {
  display: flex;
  flex-direction: column;
  min-height: 0;
  overflow: hidden;
}
.panel-header-yaml {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.panel-title-text {
  flex: 1 1 auto;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
/* 面板较窄时按钮整体换到下一行，不逐字折行。 */
.panel-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}
.editor-body {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  padding: 8px;
}
.panel-badge {
  display: inline-block;
  padding: 1px 6px;
  margin-right: 8px;
  border-radius: 10px;
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.02em;
}
.panel-badge.form {
  background: var(--color-panel-form);
  color: var(--color-primary-active);
  border: 1px solid var(--color-panel-form-border);
}
.panel-badge.yaml {
  background: var(--color-panel-yaml);
  color: var(--color-success);
  border: 1px solid var(--color-panel-yaml-border);
}
.run-error {
  padding: 8px 12px;
  color: var(--color-error);
  background: var(--color-error-bg);
  border-bottom: 1px solid var(--color-error-border);
  font-size: 12px;
  word-break: break-word;
}
.muted {
  color: var(--color-text-muted);
  font-size: 12px;
}
.empty {
  color: var(--color-text-muted);
  font-size: 12px;
  text-align: center;
  padding: 24px 12px;
  list-style: none;
}
/* 与 PacketDetailDialog 一致的轻量蒙层：避免 native <dialog> 默认黑色 ::backdrop。 */
.open-dialog-mask {
  position: fixed;
  inset: 0;
  background: rgba(15, 23, 42, 0.18);
  backdrop-filter: blur(2px);
  -webkit-backdrop-filter: blur(2px);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 100;
  padding: 16px;
}
.dialog-panel {
  width: 620px;
  max-height: 76vh;
  display: flex;
  flex-direction: column;
  box-shadow:
    0 24px 48px rgba(15, 23, 42, 0.18),
    0 4px 12px rgba(15, 23, 42, 0.08);
}
.dialog-panel header {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 14px;
  border-bottom: 1px solid var(--color-border-light);
  background: linear-gradient(180deg, var(--color-surface-muted) 0%, var(--color-surface) 100%);
}
.dialog-root {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.dialog-search {
  padding: 8px 14px 0;
}
.file-list {
  list-style: none;
  margin: 0;
  padding: 8px;
  overflow: auto;
}
.file-item {
  padding: 8px 10px;
  border-radius: var(--radius-sm);
  cursor: pointer;
  border: 1px solid transparent;
  outline: none;
}
.file-item:hover,
.file-item:focus-visible {
  background: var(--color-primary-soft);
  border-color: var(--color-panel-form-border);
}
.file-list .name {
  font-size: 13px;
  color: var(--color-text);
}
.file-list .sub {
  font-size: 11px;
  font-family: var(--font-mono);
  color: var(--color-text-muted);
}
.dialog-fade-enter-active,
.dialog-fade-leave-active {
  transition: opacity 0.15s ease-out;
}
.dialog-fade-enter-from,
.dialog-fade-leave-to {
  opacity: 0;
}
.btn-small {
  padding: 2px 10px;
  font-size: 12px;
}
</style>

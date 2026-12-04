<script setup lang="ts">
/**
 * 指纹管理视图：读取本地指纹目录，按厂商、产品、分类等维度分类浏览与编辑规则。
 *
 * - 目录由 SDK 逐个文件校验并读取元数据（/api/v1/library/list），跨文件的规则标识重复与
 *   产品声明冲突单独列出；
 * - 左侧按所选维度分组，支持关键字搜索与校验状态筛选；
 * - 右侧显示选中规则的元数据与诊断，源码编辑器实时校验并以波浪线标出问题；
 * - 桌面窗口可用系统对话框选择目录，确认框走 Go 端（macOS WebView 不显示 window.confirm）。
 */
import { computed, defineAsyncComponent, onActivated, onBeforeUnmount, onDeactivated, onMounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { defaultLibraryDir, deleteYAML, isCanceledError, isConflictError, listLibrary, loadYAML, saveYAML, validateYAML } from '@/api'
import type { Diagnostic, LibraryCatalog, RuleFile, ValidateYAMLOutput } from '@/types/api'
import DiagnosticList from '@/components/DiagnosticList.vue'
import { useToast } from '@/composables/useToast'
import { useSharedStore } from '@/stores/shared'
import { confirmAction, copyText, isDesktop, openExternal, pickRuleDirectory, readClipboardText } from '@/utils/desktop'
import { diagnosticMarkers } from '@/utils/diagnostics'
import { PRODUCT_ASSURANCES, PRODUCT_CATEGORIES, PRODUCT_IDENTITIES } from '@/utils/fingerHints'
import { todayString } from '@/utils/fingerForm'
import {
  GROUP_BY_OPTIONS,
  catalogStats,
  displayName,
  fileStatus,
  filterFiles,
  groupFiles,
  type GroupBy,
  type StatusFilter,
} from '@/utils/ruleCatalog'

const CodeEditor = defineAsyncComponent(() => import('@/components/CodeEditor.vue'))

const route = useRoute()
const router = useRouter()
const shared = useSharedStore()
const toast = useToast()
const desktop = isDesktop()

const rootDir = ref('')
const catalog = ref<LibraryCatalog | null>(null)
const loading = ref(false)
const loadError = ref('')

const groupBy = ref<GroupBy>((localStorage.getItem('gxx-ide-library-group') as GroupBy) || 'vendor')
const query = ref('')
const statusFilter = ref<StatusFilter>('all')
const collapsed = reactive<Record<string, boolean>>({})
const showIssues = ref(false)

watch(groupBy, (by) => {
  localStorage.setItem('gxx-ide-library-group', by)
  for (const key of Object.keys(collapsed)) delete collapsed[key]
})

const files = computed(() => catalog.value?.files ?? [])
const stats = computed(() => catalogStats(files.value))
const visibleFiles = computed(() => filterFiles(files.value, query.value, statusFilter.value))
const groups = computed(() => groupFiles(visibleFiles.value, groupBy.value))
/**
 * 分组较多时默认折叠；搜索结果不超过 AUTO_EXPAND_LIMIT 条时全部展开。结果更多时（如只输入一个字母）
 * 展开既看不过来，也要一次渲染上千行，保持折叠并显示每组数量，继续输入缩小范围后再展开。
 */
const AUTO_EXPAND_LIMIT = 300
const defaultCollapsed = computed(
  () => (!query.value.trim() || visibleFiles.value.length > AUTO_EXPAND_LIMIT) && groups.value.length > 12,
)

function isCollapsed(key: string): boolean {
  return collapsed[key] ?? defaultCollapsed.value
}

function setAllCollapsed(value: boolean) {
  for (const group of groups.value) collapsed[group.key] = value
}

const issuePaths = computed(() => new Set((catalog.value?.issues ?? []).flatMap((issue) => issue.paths)))

const STATUS_FILTERS: { value: StatusFilter; label: string }[] = [
  { value: 'all', label: '全部' },
  { value: 'error', label: '错误' },
  { value: 'warning', label: '格式提示' },
  { value: 'ok', label: '符合标准' },
]

// ---- 目录 ----
let listController: AbortController | null = null

async function refresh(keepSelection = true) {
  listController?.abort()
  const controller = new AbortController()
  listController = controller
  loading.value = true
  loadError.value = ''
  try {
    const result = await listLibrary(rootDir.value, { signal: controller.signal })
    if (listController !== controller) return
    catalog.value = result
    rootDir.value = result.root
    shared.setLibraryRoot(result.root)
    if (!keepSelection || !result.files.some((f) => f.path === selectedPath.value)) clearSelection()
  } catch (err) {
    if (isCanceledError(err) || listController !== controller) return
    loadError.value = (err as Error).message
  } finally {
    if (listController === controller) loading.value = false
  }
}

async function onPickDirectory() {
  if (!(await confirmDiscard())) return
  try {
    const dir = await pickRuleDirectory(rootDir.value)
    if (!dir) return
    rootDir.value = dir
    await refresh(false)
  } catch (err) {
    toast.show(`选择目录失败：${(err as Error).message}`, 'err')
  }
}

async function onDefaultDirectory() {
  if (!(await confirmDiscard())) return
  try {
    rootDir.value = (await defaultLibraryDir()).path
    await refresh(false)
  } catch (err) {
    toast.show((err as Error).message, 'err')
  }
}

async function onSubmitDirectory() {
  if (!(await confirmDiscard())) return
  await refresh(false)
}

// ---- 选中的规则 ----
const selectedPath = ref('')
const loadedContent = ref('')
const editingContent = ref('')
const editorBusy = ref(false)
const dirty = computed(() => Boolean(selectedPath.value) && editingContent.value !== loadedContent.value)
const selectedFile = computed(() => files.value.find((f) => f.path === selectedPath.value) ?? null)
const editor = ref<{ revealLine(line: number, column?: number): void } | null>(null)

function clearSelection() {
  selectedPath.value = ''
  loadedContent.value = ''
  editingContent.value = ''
  liveValidation.value = null
}

async function confirmDiscard(): Promise<boolean> {
  return !dirty.value || confirmAction('放弃未保存的修改？', `${selectedPath.value} 有未保存的修改，继续操作将丢失这些修改。`)
}

let openController: AbortController | null = null

async function selectFile(file: RuleFile) {
  if (file.path === selectedPath.value || editorBusy.value) return
  if (!(await confirmDiscard())) return
  openController?.abort()
  const controller = new AbortController()
  openController = controller
  try {
    const loaded = await loadYAML(file.path, { signal: controller.signal })
    if (openController !== controller) return
    selectedPath.value = loaded.path
    loadedContent.value = loaded.content
    editingContent.value = loaded.content
    liveValidation.value = { valid: file.errors.length === 0, standard: !file.errors.length && !file.warnings.length, errors: file.errors, warnings: file.warnings }
  } catch (err) {
    if (isCanceledError(err) || openController !== controller) return
    toast.show(`打开失败：${(err as Error).message}`, 'err')
  }
}

// 编辑时实时校验，诊断显示在编辑器与下方列表中。
const liveValidation = ref<ValidateYAMLOutput | null>(null)
let validateTimer: ReturnType<typeof setTimeout> | null = null
let validateController: AbortController | null = null

watch(editingContent, (content) => {
  if (validateTimer) clearTimeout(validateTimer)
  validateController?.abort()
  if (!selectedPath.value || content === loadedContent.value) return
  validateTimer = setTimeout(async () => {
    const controller = new AbortController()
    validateController = controller
    try {
      const out = await validateYAML(content, { signal: controller.signal })
      if (validateController === controller) liveValidation.value = out
    } catch (err) {
      if (!isCanceledError(err) && validateController === controller) liveValidation.value = null
    }
  }, 400)
})

const markers = computed(() => (liveValidation.value ? diagnosticMarkers(liveValidation.value.errors, liveValidation.value.warnings) : []))

function locate(d: Diagnostic) {
  editor.value?.revealLine(d.line, d.column)
}

async function save() {
  if (!selectedPath.value || editorBusy.value) return
  editorBusy.value = true
  try {
    await saveYAML(selectedPath.value, editingContent.value)
    loadedContent.value = editingContent.value
    toast.show('已保存')
    await refresh()
    const file = selectedFile.value
    if (file) liveValidation.value = { valid: !file.errors.length, standard: !file.errors.length && !file.warnings.length, errors: file.errors, warnings: file.warnings }
  } catch (err) {
    toast.show(`保存失败：${(err as Error).message}`, 'err')
  } finally {
    editorBusy.value = false
  }
}

function revert() {
  editingContent.value = loadedContent.value
  const file = selectedFile.value
  if (file) liveValidation.value = { valid: !file.errors.length, standard: !file.errors.length && !file.warnings.length, errors: file.errors, warnings: file.warnings }
}

async function remove() {
  const path = selectedPath.value
  if (!path || editorBusy.value) return
  if (!(await confirmAction('删除指纹文件', `确定删除 ${path}？此操作无法撤销。`))) return
  editorBusy.value = true
  try {
    await deleteYAML(path)
    clearSelection()
    toast.show('已删除')
    await refresh()
  } catch (err) {
    toast.show(`删除失败：${(err as Error).message}`, 'err')
  } finally {
    editorBusy.value = false
  }
}

async function copySource() {
  try {
    await copyText(editingContent.value)
    toast.show('已复制 YAML')
  } catch (err) {
    toast.show(`复制失败：${(err as Error).message}`, 'err')
  }
}

async function pasteSource() {
  try {
    const text = await readClipboardText()
    if (!text.trim()) {
      toast.show('剪贴板为空', 'warn')
      return
    }
    editingContent.value = text
    toast.show('已用剪贴板内容替换，保存后生效', 'warn')
  } catch (err) {
    toast.show(`读取剪贴板失败：${(err as Error).message}`, 'err')
  }
}

async function copyPath() {
  try {
    await copyText(selectedPath.value)
    toast.show('已复制路径')
  } catch (err) {
    toast.show(`复制失败：${(err as Error).message}`, 'err')
  }
}

async function openInEditor() {
  if (!(await confirmDiscard())) return
  loadedContent.value = editingContent.value
  void router.push({ name: 'finger', query: { path: selectedPath.value } })
}

// ---- 新建 ----
const createOpen = ref(false)
const newFileName = ref('')
/** 新建文件的相对路径，统一用 / 分隔（Windows 上也可以输入 \）。 */
const newRelativePath = computed(() => newFileName.value.trim().replace(/\\/g, '/').replace(/^\/+/, ''))
const canCreate = computed(() => /^[\w./-]+$/.test(newRelativePath.value) && !newRelativePath.value.includes('..'))

async function createRule() {
  if (!canCreate.value) return
  const name = newRelativePath.value
  const relative = /\.ya?ml$/i.test(name) ? name : `${name}.yaml`
  const path = `${rootDir.value.replace(/[/\\]+$/, '')}/${relative}`
  const id = relative.replace(/^.*\//, '').replace(/\.ya?ml$/i, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'new-rule'
  // 放在产品分类目录下（如 web-server/）时按该目录填写产品分类，否则为 application。
  const folder = relative.includes('/') ? relative.slice(0, relative.indexOf('/')) : ''
  const category = PRODUCT_CATEGORIES.some((option) => option.value === folder) ? folder : 'application'
  const template = `id: ${id}

info:
  name: ${id}
  author: ''
  description: ''
  created: ${todayString()}
  product:
    id: vendor.product
    name: 产品名称
    category: ${category}
    identity: product
    assurance: inferred

rules:
  r0:
    request:
      method: GET
      path: /
    expression: response.status == 200

expression: r0()
`
  if (!(await confirmDiscard())) return
  try {
    // 只创建新文件：同名文件（含大小写不同的同名文件）已存在时服务端返回 409，不覆盖。
    await saveYAML(path, template, true)
    newFileName.value = ''
    createOpen.value = false
    await refresh()
    const created = files.value.find((f) => f.relPath === relative)
    if (created) await selectFile(created)
  } catch (err) {
    toast.show(isConflictError(err) ? `${relative} 已存在，请换一个文件名` : `新建失败：${(err as Error).message}`, 'err')
  }
}

// ---- 展示 ----
/** 源码校验结果的摘要：错误与格式提示分别计数。 */
function validationSummary(v: { valid: boolean; standard: boolean; errors: unknown[]; warnings: unknown[] }): string {
  if (v.standard) return '符合标准格式'
  const parts: string[] = []
  if (v.errors.length) parts.push(`${v.errors.length} 个错误`)
  if (v.warnings.length) parts.push(`${v.warnings.length} 条格式提示`)
  return parts.join(' · ')
}

function optionLabel(options: { value: string; label: string }[], value?: string): string {
  return options.find((o) => o.value === value)?.label ?? value ?? ''
}

function verifiedLabel(verified: boolean | null): string {
  if (verified === null) return '未声明'
  return verified ? '已验证' : '未验证'
}

const MISSING_LABELS: Record<string, string> = {
  product: '产品声明',
  vendor: '厂商',
  'product-assurance': '已确认的产品信息',
  tags: '标签',
  references: '参考链接',
  services: '服务声明',
  'sample-validation': '样本验证记录',
  'version-extractor': '版本提取（output.product_version）',
}

function onKeydown(e: KeyboardEvent) {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's' && selectedPath.value) {
    e.preventDefault()
    void save()
  }
}

let initialized = false

onMounted(async () => {
  const target = typeof route.query.path === 'string' ? route.query.path : ''
  rootDir.value = shared.libraryRoot
  if (target && rootDir.value && !isInside(target, rootDir.value)) {
    rootDir.value = target.replace(/[/\\][^/\\]*$/, '')
  }
  if (!rootDir.value) {
    try {
      rootDir.value = (await defaultLibraryDir()).path
    } catch (err) {
      loadError.value = (err as Error).message
      return
    }
  }
  await refresh(false)
  initialized = true
  await selectRouteTarget(target)
})

/** path 是否位于 root 目录内；Windows 路径的分隔符可以是 \\ 或 /。 */
function isInside(path: string, root: string): boolean {
  const normalize = (value: string) => value.replace(/\\/g, '/').replace(/\/+$/, '')
  return normalize(path).startsWith(normalize(root) + '/')
}

/** 选中地址栏 ?path= 指向的文件（从指纹编辑跳转过来）。 */
async function selectRouteTarget(target: string) {
  const file = target ? files.value.find((f) => f.path === target) : undefined
  if (file && file.path !== selectedPath.value) {
    query.value = file.rule?.id ?? ''
    await selectFile(file)
  }
}

// 视图被缓存：再次显示时重新读取目录（规则可能已在指纹编辑中修改），并选中跳转指定的文件。
// 快捷键只在当前显示时生效（onActivated 在首次挂载时也会调用）。
onActivated(async () => {
  window.addEventListener('keydown', onKeydown)
  if (!initialized) return
  const target = typeof route.query.path === 'string' ? route.query.path : ''
  if (target && !isInside(target, rootDir.value)) {
    if (!(await confirmDiscard())) return
    rootDir.value = target.replace(/[/\\][^/\\]*$/, '')
    await refresh(false)
  } else {
    await refresh()
  }
  await selectRouteTarget(target)
})
onDeactivated(() => window.removeEventListener('keydown', onKeydown))

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKeydown)
  listController?.abort()
  openController?.abort()
  validateController?.abort()
  if (validateTimer) clearTimeout(validateTimer)
})
</script>

<template>
  <div class="library-view">
    <header class="toolbar panel">
      <form class="dir-row" @submit.prevent="onSubmitDirectory">
        <input v-model="rootDir" class="field-input dir-input" placeholder="指纹目录（绝对路径）" spellcheck="false" />
        <button v-if="desktop" type="button" class="btn" @click="onPickDirectory">选择目录…</button>
        <button type="button" class="btn" @click="onDefaultDirectory">默认指纹库</button>
        <button type="submit" class="btn" :disabled="loading">{{ loading ? '读取中…' : '刷新' }}</button>
        <button type="button" class="btn btn-primary" @click="createOpen = !createOpen">新建规则</button>
      </form>
      <form v-if="createOpen" class="create-row" @submit.prevent="createRule">
        <input v-model="newFileName" class="field-input" placeholder="相对路径，如 application/acme-portal.yaml" spellcheck="false" autofocus @keydown.esc="createOpen = false" />
        <button type="submit" class="btn btn-primary" :disabled="!canCreate">创建</button>
        <button type="button" class="btn" @click="createOpen = false">取消</button>
      </form>
      <div v-if="catalog" class="stats">
        <span>共 <b>{{ stats.total }}</b> 个文件</span>
        <span>厂商 <b>{{ stats.vendors }}</b></span>
        <span>产品 <b>{{ stats.products }}</b></span>
        <button type="button" class="stat-chip ok" @click="statusFilter = 'ok'">符合标准 {{ stats.ok }}</button>
        <button type="button" class="stat-chip warn" @click="statusFilter = 'warning'">格式提示 {{ stats.warning }}</button>
        <button type="button" class="stat-chip err" @click="statusFilter = 'error'">错误 {{ stats.error }}</button>
        <button v-if="catalog.issues.length" type="button" class="stat-chip err" @click="showIssues = !showIssues">
          跨文件问题 {{ catalog.issues.length }}
        </button>
      </div>
      <ul v-if="showIssues && catalog?.issues.length" class="issues">
        <li v-for="(issue, i) in catalog.issues" :key="i">
          <b>{{ issue.code === 'duplicate-id' ? '标识重复' : '产品冲突' }}</b> {{ issue.message }}
          <span v-for="p in issue.paths" :key="p" class="issue-path" @click="selectFile(files.find((f) => f.path === p)!)">{{ p.replace(catalog.root + '/', '') }}</span>
        </li>
      </ul>
    </header>

    <div v-if="loadError" class="load-error panel">{{ loadError }}</div>

    <div class="body">
      <aside class="tree-pane panel">
        <div class="filters">
          <div class="filter-row">
            <label class="group-label">分类</label>
            <select v-model="groupBy" class="field-input">
              <option v-for="o in GROUP_BY_OPTIONS" :key="o.value" :value="o.value">{{ o.label }}</option>
            </select>
          </div>
          <input v-model="query" class="field-input" placeholder="搜索标识、名称、产品、厂商、标签或路径" spellcheck="false" />
          <div class="status-row">
            <button
              v-for="o in STATUS_FILTERS"
              :key="o.value"
              type="button"
              class="logic-btn"
              :class="{ active: statusFilter === o.value }"
              @click="statusFilter = o.value"
            >
              {{ o.label }}
            </button>
          </div>
          <div class="tree-meta">
            <span>{{ visibleFiles.length }} 条 · {{ groups.length }} 组</span>
            <button type="button" class="link-btn" @click="setAllCollapsed(false)">全部展开</button>
            <button type="button" class="link-btn" @click="setAllCollapsed(true)">全部折叠</button>
          </div>
        </div>
        <div class="tree-scroll">
          <div v-if="loading && !catalog" class="empty">读取中…</div>
          <div v-else-if="catalog && !files.length" class="empty">该目录下没有 .yaml / .yml 文件</div>
          <div v-else-if="catalog && !visibleFiles.length" class="empty">没有匹配的规则</div>
          <section v-for="group in groups" :key="group.key" class="group">
            <button type="button" class="group-head" @click="collapsed[group.key] = !isCollapsed(group.key)">
              <span class="caret">{{ isCollapsed(group.key) ? '▸' : '▾' }}</span>
              <span class="group-name" :title="group.label">{{ group.label }}</span>
              <span class="group-count">{{ group.files.length }}</span>
            </button>
            <ul v-if="!isCollapsed(group.key)" class="rule-list">
              <li
                v-for="file in group.files"
                :key="file.path"
                class="rule-item"
                :class="{ active: file.path === selectedPath }"
                tabindex="0"
                :title="file.relPath"
                @click="selectFile(file)"
                @keydown.enter="selectFile(file)"
              >
                <span class="status-dot" :class="fileStatus(file)" />
                <span class="rule-text">
                  <span class="rule-name">{{ displayName(file) }}</span>
                  <span class="rule-id">{{ file.rule?.id || file.relPath }}</span>
                </span>
                <span v-if="issuePaths.has(file.path)" class="issue-mark" title="存在跨文件问题">!</span>
              </li>
            </ul>
          </section>
        </div>
      </aside>

      <main class="detail-pane panel">
        <div v-if="!selectedFile" class="placeholder">
          <p>在左侧选择一条规则查看元数据与源码。</p>
          <p class="muted">规则由 SDK 逐个文件严格校验：错误表示无法加载或求值，格式提示表示不符合指纹标准格式、不能进入内置库。</p>
        </div>
        <template v-else>
          <section class="meta-card">
            <div class="meta-head">
              <div class="meta-title">
                <h2>{{ displayName(selectedFile) }}</h2>
                <code>{{ selectedFile.rule?.id || '（规则无法加载）' }}</code>
                <span class="path" :title="selectedFile.path">{{ selectedFile.relPath }}</span>
              </div>
              <div class="meta-actions">
                <button type="button" class="btn btn-primary" @click="openInEditor">在可视化编辑器中打开</button>
                <button type="button" class="btn" @click="copyPath">复制路径</button>
                <button type="button" class="btn btn-danger" :disabled="editorBusy" @click="remove">删除</button>
              </div>
            </div>
            <dl v-if="selectedFile.rule" class="meta-grid">
              <template v-if="selectedFile.rule.product">
                <dt>产品</dt>
                <dd>{{ selectedFile.rule.product.name }} <code>{{ selectedFile.rule.product.id }}</code></dd>
                <dt>厂商</dt>
                <dd>{{ selectedFile.rule.product.vendor || '未填写' }}</dd>
                <dt>分类</dt>
                <dd>{{ optionLabel(PRODUCT_CATEGORIES, selectedFile.rule.product.category) }}</dd>
                <dt>身份 / 可信度</dt>
                <dd>
                  {{ optionLabel(PRODUCT_IDENTITIES, selectedFile.rule.product.identity) }} ·
                  {{ optionLabel(PRODUCT_ASSURANCES, selectedFile.rule.product.assurance) }}
                </dd>
                <template v-if="selectedFile.rule.product.aliases?.length">
                  <dt>别名</dt>
                  <dd>{{ selectedFile.rule.product.aliases.join('、') }}</dd>
                </template>
              </template>
              <template v-else>
                <dt>产品</dt>
                <dd class="warn-text">未声明产品（info.product）</dd>
              </template>
              <dt>请求类型</dt>
              <dd>{{ selectedFile.rule.transport.toUpperCase() }} · 子规则 {{ selectedFile.rule.subRules.join('、') || '无' }}</dd>
              <template v-if="selectedFile.rule.services?.length">
                <dt>服务</dt>
                <dd>
                  <span v-for="s in selectedFile.rule.services" :key="s.protocol + s.transport" class="chip">{{ s.protocol }}/{{ s.transport }} {{ s.ports?.join(',') }}</span>
                </dd>
              </template>
              <dt>标签</dt>
              <dd>
                <span v-for="t in selectedFile.rule.tags" :key="t" class="chip">{{ t }}</span>
                <span v-if="!selectedFile.rule.tags?.length" class="muted">无</span>
              </dd>
              <dt>作者 / 创建</dt>
              <dd>{{ selectedFile.rule.author || '未填写' }} · {{ selectedFile.rule.created || '未填写' }} · 验证声明：{{ verifiedLabel(selectedFile.rule.verified) }}</dd>
              <template v-if="selectedFile.rule.references?.length">
                <dt>参考链接</dt>
                <dd class="links">
                  <a v-for="r in selectedFile.rule.references" :key="r" href="#" @click.prevent="openExternal(r)">{{ r }}</a>
                </dd>
              </template>
              <template v-if="selectedFile.rule.missing?.length">
                <dt>待补充</dt>
                <dd>
                  <span v-for="m in selectedFile.rule.missing" :key="m" class="chip muted-chip">{{ MISSING_LABELS[m] ?? m }}</span>
                </dd>
              </template>
            </dl>
          </section>

          <section class="source">
            <div class="source-bar">
              <strong>源码</strong>
              <span v-if="dirty" class="dirty">● 未保存</span>
              <span v-if="liveValidation" class="source-state" :class="liveValidation.valid ? (liveValidation.standard ? 'ok' : 'warn') : 'err'">
                {{ validationSummary(liveValidation) }}
              </span>
              <span class="spacer" />
              <button type="button" class="btn btn-small" @click="pasteSource">从剪贴板粘贴</button>
              <button type="button" class="btn btn-small" @click="copySource">复制</button>
              <button type="button" class="btn btn-small" :disabled="!dirty" @click="revert">还原</button>
              <button type="button" class="btn btn-small btn-primary" :disabled="!dirty || editorBusy" @click="save">保存</button>
            </div>
            <div class="source-editor">
              <CodeEditor ref="editor" v-model="editingContent" language="yaml" :min-height="260" :markers="markers" />
            </div>
            <div v-if="liveValidation && (liveValidation.errors.length || liveValidation.warnings.length)" class="source-diags">
              <DiagnosticList :errors="liveValidation.errors" :warnings="liveValidation.warnings" @locate="locate" />
            </div>
          </section>
        </template>
      </main>
    </div>
  </div>
</template>

<style scoped>
.library-view {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 16px 16px;
  height: 100%;
  overflow: hidden;
}
.toolbar {
  padding: 10px 14px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  flex-shrink: 0;
}
.dir-row,
.create-row {
  display: flex;
  gap: 8px;
  align-items: center;
}
.dir-input {
  flex: 1;
  font-family: var(--font-mono);
  font-size: 12px;
}
.create-row .field-input {
  flex: 1;
  font-family: var(--font-mono);
  font-size: 12px;
}
.stats {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  align-items: center;
  font-size: 12px;
  color: var(--color-text-secondary);
}
.stat-chip {
  border: 1px solid var(--color-border-light);
  background: var(--color-surface);
  border-radius: 999px;
  padding: 1px 10px;
  font-size: 12px;
  cursor: pointer;
}
.stat-chip.ok {
  color: var(--color-success);
  border-color: var(--color-success-border);
}
.stat-chip.warn {
  color: var(--color-warning);
  border-color: var(--color-warning-border);
}
.stat-chip.err {
  color: var(--color-error);
  border-color: var(--color-error-border);
}
.issues {
  margin: 0;
  padding: 8px 12px;
  list-style: none;
  font-size: 12px;
  background: var(--color-error-bg);
  border-radius: var(--radius-sm);
  max-height: 140px;
  overflow: auto;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.issue-path {
  margin-left: 8px;
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--color-primary);
  cursor: pointer;
}
.load-error {
  padding: 8px 12px;
  color: var(--color-error);
  background: var(--color-error-bg);
  font-size: 12px;
}
.body {
  flex: 1;
  min-height: 0;
  display: flex;
  gap: 10px;
}
.tree-pane {
  width: 340px;
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  min-height: 0;
  overflow: hidden;
}
.filters {
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  border-bottom: 1px solid var(--color-border-light);
}
.filter-row {
  display: flex;
  align-items: center;
  gap: 8px;
}
.group-label {
  font-size: 12px;
  color: var(--color-text-secondary);
  white-space: nowrap;
}
.status-row {
  display: flex;
  gap: 4px;
  flex-wrap: wrap;
}
.status-row .logic-btn {
  padding: 2px 10px;
}
.tree-meta {
  display: flex;
  gap: 10px;
  align-items: center;
  font-size: 11px;
  color: var(--color-text-muted);
}
.tree-meta span {
  flex: 1;
}
.link-btn {
  border: none;
  background: none;
  padding: 0;
  font-size: 11px;
  color: var(--color-primary);
  cursor: pointer;
}
.tree-scroll {
  flex: 1;
  overflow: auto;
  padding: 6px 6px 12px;
}
.empty {
  color: var(--color-text-muted);
  font-size: 12px;
  text-align: center;
  padding: 24px 12px;
}
.group-head {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 5px 6px;
  border: none;
  background: transparent;
  border-radius: var(--radius-sm);
  cursor: pointer;
  font-size: 12px;
  font-weight: 600;
  color: var(--color-text);
  text-align: left;
}
.group-head:hover {
  background: var(--color-surface-muted);
}
.caret {
  width: 10px;
  color: var(--color-text-muted);
}
.group-name {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.group-count {
  font-weight: 400;
  font-size: 11px;
  color: var(--color-text-muted);
}
.rule-list {
  list-style: none;
  margin: 0 0 4px;
  padding: 0 0 0 16px;
}
.rule-item {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 8px;
  border-radius: var(--radius-sm);
  cursor: pointer;
  outline: none;
}
.rule-item:hover,
.rule-item:focus-visible {
  background: var(--color-surface-muted);
}
.rule-item.active {
  background: var(--color-primary-soft);
}
.status-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
  background: var(--color-success);
}
.status-dot.warning {
  background: var(--color-warning);
}
.status-dot.error {
  background: var(--color-error);
}
.rule-text {
  display: flex;
  flex-direction: column;
  min-width: 0;
  flex: 1;
}
.rule-name {
  font-size: 12px;
  color: var(--color-text);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.rule-id {
  font-size: 10px;
  font-family: var(--font-mono);
  color: var(--color-text-muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.issue-mark {
  color: var(--color-error);
  font-weight: 700;
  font-size: 12px;
}
.detail-pane {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  min-height: 0;
  overflow: auto;
}
.placeholder {
  padding: 40px 32px;
  font-size: 13px;
  color: var(--color-text-secondary);
}
.muted {
  color: var(--color-text-muted);
}
.meta-card {
  padding: 12px 16px;
  border-bottom: 1px solid var(--color-border-light);
}
.meta-head {
  display: flex;
  gap: 12px;
  align-items: flex-start;
}
.meta-title {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 4px 10px;
}
.meta-title h2 {
  margin: 0;
  font-size: 16px;
}
.meta-title code {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--color-primary);
}
.path {
  flex-basis: 100%;
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--color-text-muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.meta-actions {
  display: flex;
  gap: 6px;
  flex-shrink: 0;
}
.meta-grid {
  display: grid;
  grid-template-columns: 96px 1fr;
  gap: 4px 12px;
  margin: 10px 0 0;
  font-size: 12px;
}
.meta-grid dt {
  color: var(--color-text-muted);
}
.meta-grid dd {
  margin: 0;
  color: var(--color-text);
  word-break: break-word;
}
.meta-grid code {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--color-text-secondary);
}
.links {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.links a {
  color: var(--color-primary);
  text-decoration: none;
  word-break: break-all;
}
.warn-text {
  color: var(--color-warning);
}
.chip {
  display: inline-block;
  margin: 0 4px 2px 0;
  padding: 0 8px;
  border-radius: 999px;
  border: 1px solid var(--color-border-light);
  background: var(--color-surface-muted);
  font-size: 11px;
}
.muted-chip {
  color: var(--color-text-secondary);
}
.source {
  flex: 1;
  min-height: 360px;
  display: flex;
  flex-direction: column;
  padding: 10px 16px 12px;
  gap: 8px;
}
.source-bar {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
}
.dirty {
  color: var(--color-warning);
}
.source-state.ok {
  color: var(--color-success);
}
.source-state.warn {
  color: var(--color-warning);
}
.source-state.err {
  color: var(--color-error);
}
.spacer {
  flex: 1;
}
.source-editor {
  flex: 1;
  min-height: 260px;
  display: flex;
  flex-direction: column;
}
.source-diags {
  max-height: 200px;
  overflow: auto;
}
.btn-small {
  padding: 2px 10px;
  font-size: 12px;
}
</style>

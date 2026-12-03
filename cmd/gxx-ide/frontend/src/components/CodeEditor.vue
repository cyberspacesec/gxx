<script setup lang="ts">
/**
 * Monaco 编辑器封装，承载全部代码编辑与展示场景（YAML / CEL / HTTP 报文等）。
 *
 * - `language` 切换语言，HTTP 报文使用 Shiki 的 TextMate 高亮；
 * - `markers` 把校验诊断显示为行内波浪线（错误为红色，格式提示为黄色）；
 * - 通过 ref 调用 `revealLine` 跳转到诊断所在行。
 */
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import * as monaco from 'monaco-editor/editor/editor.api'
import { setupMonaco } from '@/utils/monaco'
import { isDark } from '@/composables/useTheme'
import type { EditorMarker } from '@/types/editor'

/** 支持的编辑器语言。`http` 用于 HTTP 报文高亮（请求 / 响应均适用）。 */
export type SupportedLanguage = 'yaml' | 'cel' | 'plaintext' | 'html' | 'json' | 'xml' | 'http'

const props = withDefaults(
  defineProps<{
    modelValue: string
    language?: SupportedLanguage
    readonly?: boolean
    minHeight?: number
    wordWrap?: 'on' | 'off'
    /** Tab 切换时传入新 key，仅此时滚到顶部 */
    resetScrollKey?: string | number
    markers?: EditorMarker[]
  }>(),
  {
    language: 'yaml',
    readonly: false,
    minHeight: 240,
    wordWrap: 'on',
    resetScrollKey: undefined,
    markers: () => [],
  },
)

const emit = defineEmits<{
  (e: 'update:modelValue', value: string): void
}>()

const container = ref<HTMLDivElement | null>(null)
let editor: monaco.editor.IStandaloneCodeEditor | null = null
let resizeObserver: ResizeObserver | null = null

function revealTop() {
  if (!editor) return
  editor.setScrollTop(0)
  editor.setScrollLeft(0)
  editor.revealLineNearTop(1, monaco.editor.ScrollType.Immediate)
}

/** 跳转到 line 行并把光标放到 column 列。 */
function revealLine(line: number, column = 1) {
  if (!editor || line < 1) return
  editor.revealLineInCenter(line)
  editor.setPosition({ lineNumber: line, column: Math.max(column, 1) })
  editor.focus()
}

defineExpose({ revealLine })

function applyMarkers() {
  const model = editor?.getModel()
  if (!model) return
  const lineCount = model.getLineCount()
  monaco.editor.setModelMarkers(
    model,
    'gxx-validate',
    props.markers.map((m) => {
      const line = Math.min(Math.max(m.line, 1), lineCount)
      const startColumn = Math.max(m.column, 1)
      return {
        startLineNumber: line,
        startColumn,
        endLineNumber: line,
        endColumn: Math.max(model.getLineMaxColumn(line), startColumn + 1),
        message: m.message,
        severity: m.severity === 'error' ? monaco.MarkerSeverity.Error : monaco.MarkerSeverity.Warning,
      }
    }),
  )
}

function createEditor() {
  if (!container.value) return
  editor?.dispose()
  editor = monaco.editor.create(container.value, {
    value: props.modelValue,
    language: props.language ?? 'yaml',
    theme: isDark.value ? 'github-dark' : 'github-light',
    automaticLayout: true,
    minimap: { enabled: false },
    fontSize: 13,
    lineHeight: 20,
    fontFamily: 'JetBrains Mono, SF Mono, Menlo, Consolas, monospace',
    tabSize: 2,
    insertSpaces: true,
    wordWrap: props.wordWrap,
    scrollBeyondLastLine: true,
    padding: { top: 8, bottom: 12 },
    scrollbar: {
      useShadows: false,
      vertical: 'visible',
      horizontal: 'visible',
      verticalScrollbarSize: 12,
      horizontalScrollbarSize: 12,
    },
    readOnly: props.readonly ?? false,
    smoothScrolling: true,
    bracketPairColorization: { enabled: true },
  })
  editor.onDidChangeModelContent(() => {
    if (!editor) return
    const v = editor.getValue()
    if (v !== props.modelValue) emit('update:modelValue', v)
  })
  applyMarkers()
  requestAnimationFrame(revealTop)
}

onMounted(async () => {
  await setupMonaco()
  createEditor()
  if (container.value && typeof ResizeObserver !== 'undefined') {
    resizeObserver = new ResizeObserver(() => editor?.layout())
    resizeObserver.observe(container.value)
  }
})

watch(
  () => props.modelValue,
  (v) => {
    if (editor && editor.getValue() !== v) {
      editor.setValue(v)
      applyMarkers()
    }
  },
)

watch(
  () => props.language,
  (lang) => {
    const model = editor?.getModel()
    if (model) monaco.editor.setModelLanguage(model, lang ?? 'yaml')
  },
)

watch(
  () => props.wordWrap,
  (wrap) => editor?.updateOptions({ wordWrap: wrap }),
)

watch(
  () => props.readonly,
  (readOnly) => editor?.updateOptions({ readOnly }),
)

watch(() => props.markers, applyMarkers, { deep: true })

watch(
  () => props.resetScrollKey,
  () => requestAnimationFrame(revealTop),
)

onBeforeUnmount(() => {
  resizeObserver?.disconnect()
  resizeObserver = null
  editor?.dispose()
  editor = null
})
</script>

<template>
  <div ref="container" class="monaco-host" :style="{ minHeight: `${minHeight ?? 240}px` }" />
</template>

<style scoped>
.monaco-host {
  flex: 1 1 auto;
  width: 100%;
  min-height: inherit;
  height: 0;
  border: 1px solid var(--color-border-light);
  border-radius: var(--radius-sm);
  overflow: hidden;
}
</style>

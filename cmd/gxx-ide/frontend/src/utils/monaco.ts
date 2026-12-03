/**
 * Monaco 编辑器初始化辅助。
 *
 * 职责：
 * 1. 配置 Monaco worker 路径（通过 Vite 的 `?worker` 后缀加载分包 worker）。
 * 2. 注册自定义语言：
 *    - `cel` —— CEL 表达式（Monarch tokenizer）。
 *    - `http` —— HTTP 报文（通过 Shiki/TextMate grammar，与 VS Code 一致的精确高亮）。
 * 3. 为 YAML / CEL 编辑器提供 CEL 函数与变量字段自动补全；YAML 编辑器另提供
 *    info.product、info.services、info.metadata 的标准格式片段。
 *
 * HTTP 高亮使用 `@shikijs/monaco` 集成 Shiki 的 TextMate grammar（来自 VS Code REST Client），
 * 支持 body 内嵌 JSON/XML/HTML 子语言高亮。
 */

// monaco-editor 0.57 起通过 package exports 暴露子路径（映射到 esm/vs/ 下）。
import * as monaco from 'monaco-editor/editor/editor.api'
import 'monaco-editor/languages/definitions/yaml/register'
import 'monaco-editor/languages/features/json/register'
import jsonWorker from 'monaco-editor/languages/features/json/json.worker?worker'
import editorWorker from 'monaco-editor/editor/editor.worker?worker'

let initialization: Promise<void> | undefined

/**
 * CEL 函数补全，与引擎实际提供的函数一致（pkg/cel，见《指纹规则格式说明》的“辅助函数”）。
 * 接收者写法（如 bcontains）在 `.` 之后补全；全局写法带完整参数占位。
 */
const CEL_FUNCTIONS = [
  { label: 'bcontains', detail: 'bytes.bcontains(bytes) -> bool 字节包含，区分大小写', insertText: 'bcontains(b"$1")' },
  { label: 'ibcontains', detail: 'bytes.ibcontains(bytes) -> bool 字节包含，不区分大小写（推荐）', insertText: 'ibcontains(b"$1")' },
  { label: 'bstartsWith', detail: 'bytes.bstartsWith(bytes) -> bool 字节前缀', insertText: 'bstartsWith(b"$1")' },
  { label: 'bmatches', detail: 'bytes.bmatches("正则") / "正则".bmatches(bytes) -> bool', insertText: 'bmatches("$1")' },
  { label: 'submatch', detail: 'submatch("正则", string) -> map 命名捕获', insertText: 'submatch("${1:(?<v>[0-9.]+)}", ${2:string})["${3:v}"]' },
  { label: 'bsubmatch', detail: 'bsubmatch("正则", bytes) -> map 命名捕获', insertText: 'bsubmatch("${1:(?<v>[0-9.]+)}", ${2:response.body})["${3:v}"]' },
  { label: 'contains', detail: 'string.contains(string) -> bool', insertText: 'contains("$1")' },
  { label: 'matches', detail: 'string.matches("正则") -> bool（RE2）', insertText: 'matches("$1")' },
  { label: 'startsWith', detail: 'string.startsWith(string) -> bool', insertText: 'startsWith("$1")' },
  { label: 'endsWith', detail: 'string.endsWith(string) -> bool', insertText: 'endsWith("$1")' },
  { label: 'icontains', detail: 'string.icontains(string) -> bool 不区分大小写', insertText: 'icontains("$1")' },
  { label: 'substr', detail: 'substr(s, start, length) -> string', insertText: 'substr(${1:s}, ${2:0}, ${3:1})' },
  { label: 'replaceAll', detail: 'replaceAll(s, old, new) -> string', insertText: 'replaceAll(${1:s}, "${2:old}", "${3:new}")' },
  { label: 'printable', detail: 'printable(s) -> string 只保留可打印字符', insertText: 'printable($1)' },
  { label: 'toUintString', detail: 'toUintString(s, direction) -> string', insertText: 'toUintString(${1:s}, "${2:>}")' },
  { label: 'md5', detail: 'md5(string) -> string', insertText: 'md5($1)' },
  { label: 'base64', detail: 'base64(string|bytes) -> string', insertText: 'base64($1)' },
  { label: 'base64Decode', detail: 'base64Decode(string|bytes) -> string', insertText: 'base64Decode($1)' },
  { label: 'urlencode', detail: 'urlencode(string|bytes) -> string', insertText: 'urlencode($1)' },
  { label: 'urldecode', detail: 'urldecode(string|bytes) -> string', insertText: 'urldecode($1)' },
  { label: 'hexdecode', detail: 'hexdecode(string) -> string', insertText: 'hexdecode($1)' },
  { label: 'faviconHash', detail: 'faviconHash(string|bytes) -> int', insertText: 'faviconHash($1)' },
  { label: 'randomInt', detail: 'randomInt(min, max) -> int（set 中使用）', insertText: 'randomInt(${1:800000000}, ${2:1000000000})' },
  { label: 'randomLowercase', detail: 'randomLowercase(length) -> string（set 中使用）', insertText: 'randomLowercase(${1:8})' },
  { label: 'year', detail: 'year(0) -> string 4 位年份', insertText: 'year(0)' },
  { label: 'shortyear', detail: 'shortyear(0) -> string 2 位年份', insertText: 'shortyear(0)' },
  { label: 'month', detail: 'month(0) -> string', insertText: 'month(0)' },
  { label: 'day', detail: 'day(0) -> string', insertText: 'day(0)' },
  { label: 'timestamp_second', detail: 'timestamp_second(0) -> string Unix 秒', insertText: 'timestamp_second(0)' },
  { label: 'sleep', detail: 'sleep(seconds) 阻塞，谨慎使用', insertText: 'sleep(${1:1})' },
]

const REQUEST_FIELDS = [
  'request.url.scheme', 'request.url.domain', 'request.url.host', 'request.url.port',
  'request.url.path', 'request.url.query', 'request.url.fragment',
  'request.method', 'request.headers', 'request.content_type',
  'request.body', 'request.raw', 'request.raw_header',
]

const RESPONSE_FIELDS = [
  'response.status', 'response.url.scheme', 'response.url.domain', 'response.url.host',
  'response.url.port', 'response.url.path', 'response.url.query',
  'response.headers', 'response.content_type', 'response.body',
  'response.raw', 'response.raw_header', 'response.icon_hash', 'response.latency',
  'response.tls_version', 'response.cipher_suite', 'response.ja3s', 'response.jarm',
]

// 指纹标准格式的 info 子字段片段，插入位置为 info 下一级（两个空格缩进）。
const INFO_SNIPPETS = [
  {
    label: 'product',
    detail: '产品声明：标识、名称、分类、身份与可信度',
    insertText: [
      'product:',
      '  id: ${1:vendor}.${2:product}',
      '  name: ${3:产品名称}',
      '  category: ${4|application,middleware,framework,operating-system,cms,database,web-server,security,library,hosting-panel,device,network-device,iot,other|}',
      '  identity: ${5|product,signal|}',
      '  assurance: ${6|inferred,verified|}',
    ].join('\n'),
  },
  {
    label: 'services',
    detail: 'TCP/UDP 规则识别的服务',
    insertText: ['services:', '  - protocol: ${1:ssh}', '    transport: ${2|tcp,udp|}', '    ports: [${3:22}]'].join('\n'),
  },
  { label: 'metadata', detail: '任意附加信息，引擎只透传', insertText: 'metadata:\n  ${1:key}: ${2:value}' },
]

/**
 * 初始化 Monaco（idempotent）。
 *
 * HTTP 高亮通过 Shiki TextMate grammar 实现（与 VS Code REST Client 一致），
 * 支持 body 中嵌入 JSON/XML/HTML 等子语言高亮。
 * CEL 仍用 Monarch tokenizer（Shiki 无 CEL grammar）。
 */
export function setupMonaco(): Promise<void> {
  initialization ??= initializeMonaco()
  return initialization
}

async function initializeMonaco() {

  ;(globalThis as typeof globalThis & {
    MonacoEnvironment?: { getWorker(workerId: string, label: string): Worker }
  }).MonacoEnvironment = {
    getWorker(_workerId: string, label: string): Worker {
      if (label === 'json') return new jsonWorker()
      return new editorWorker()
    },
  }

  // ── CEL 自定义语言（Monarch）──
  monaco.languages.register({ id: 'cel' })
  monaco.languages.setMonarchTokensProvider('cel', {
    keywords: ['true', 'false', 'null', 'in', 'has'],
    operators: ['==', '!=', '<=', '>=', '&&', '||', '!', '+', '-', '*', '/', '%'],
    symbols: /[=><!~?:&|+\-*/^%]+/,
    tokenizer: {
      root: [
        [/b"([^"\\]|\\.)*"/, 'string.bytes'],
        [/"([^"\\]|\\.)*"/, 'string'],
        [/'([^'\\]|\\.)*'/, 'string'],
        [/\b\d+(\.\d+)?\b/, 'number'],
        [/\b(true|false|null)\b/, 'keyword'],
        [/\b(in|has)\b/, 'keyword'],
        [/\b[a-zA-Z_][a-zA-Z0-9_]*\b/, {
          cases: {
            '@keywords': 'keyword',
            '@default': 'identifier',
          },
        }],
        [/@symbols/, 'operator'],
        [/\s+/, ''],
      ],
    },
  })

  // ── HTTP 语言通过 Shiki TextMate grammar 高亮 ──
  try {
    const { createHighlighterCore } = await import('shiki/core')
    const { createOnigurumaEngine } = await import('shiki/engine/oniguruma')
    const { shikiToMonaco } = await import('@shikijs/monaco')

    const highlighter = await createHighlighterCore({
      engine: createOnigurumaEngine(import('shiki/wasm')),
      themes: [import('shiki/themes/github-light.mjs'), import('shiki/themes/github-dark.mjs')],
      langs: [import('shiki/langs/http.mjs'), import('shiki/langs/json.mjs'), import('shiki/langs/xml.mjs'), import('shiki/langs/html.mjs'), import('shiki/langs/shellscript.mjs'), import('shiki/langs/css.mjs'), import('shiki/langs/javascript.mjs')],
    })

    monaco.languages.register({ id: 'http' })
    shikiToMonaco(highlighter, monaco)
  } catch {
    // Shiki 加载失败时回退到 Monarch tokenizer
    monaco.languages.register({ id: 'http' })
    monaco.languages.setMonarchTokensProvider('http', {
      defaultToken: '',
      tokenPostfix: '.http',
      tokenizer: {
        root: [
          [/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)(\s+)(\S+)(\s+)(HTTP\/[0-9.]+)\s*$/,
            ['keyword', '', 'string', '', 'type']],
          [/^(HTTP\/[0-9.]+)(\s+)(\d{3})(\s+)(.*)$/,
            ['type', '', 'number', '', 'string']],
          [/^([A-Za-z][A-Za-z0-9_-]*)(\s*:\s*)(.*)$/,
            ['variable', 'delimiter', 'string']],
          [/^\s*$/, { token: 'delimiter', next: '@body' }],
          [/.+/, ''],
        ],
        body: [[/.*/, 'string']],
      },
    })
  }

  const { isDark } = await import('@/composables/useTheme')
  monaco.editor.setTheme(isDark.value ? 'github-dark' : 'github-light')

  const { watch } = await import('vue')
  watch(isDark, (dark) => {
    monaco.editor.setTheme(dark ? 'github-dark' : 'github-light')
  })

  // ── CEL 自动补全 ──
  monaco.languages.registerCompletionItemProvider(['yaml', 'cel'], {
    triggerCharacters: ['.', 'r', 'b', 'i', '('],
    provideCompletionItems(model, position) {
      const word = model.getWordUntilPosition(position)
      const range = new monaco.Range(
        position.lineNumber, word.startColumn,
        position.lineNumber, word.endColumn,
      )

      const suggestions: monaco.languages.CompletionItem[] = []

      for (const fn of CEL_FUNCTIONS) {
        suggestions.push({
          label: fn.label,
          kind: monaco.languages.CompletionItemKind.Function,
          insertText: fn.insertText,
          insertTextRules: monaco.languages.CompletionItemInsertTextRule.InsertAsSnippet,
          detail: fn.detail,
          range,
        })
      }
      for (const field of [...REQUEST_FIELDS, ...RESPONSE_FIELDS]) {
        suggestions.push({
          label: field,
          kind: monaco.languages.CompletionItemKind.Field,
          insertText: field,
          detail: 'CEL 变量',
          range,
        })
      }
      if (model.getLanguageId() === 'yaml') {
        for (const snippet of INFO_SNIPPETS) {
          suggestions.push({
            label: snippet.label,
            kind: monaco.languages.CompletionItemKind.Snippet,
            insertText: snippet.insertText,
            insertTextRules: monaco.languages.CompletionItemInsertTextRule.InsertAsSnippet,
            detail: snippet.detail,
            range,
          })
        }
      }
      for (let i = 0; i < 10; i++) {
        suggestions.push({
          label: `r${i}()`,
          kind: monaco.languages.CompletionItemKind.Function,
          insertText: `r${i}()`,
          detail: `子规则 r${i} 的结果`,
          range,
        })
      }

      return { suggestions }
    },
  })
}

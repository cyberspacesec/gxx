<script setup lang="ts">
/**
 * 指纹运行结果（SDK DebugRule）：
 * - **子规则**：每条子规则的结论、表达式、匹配证据、输出、失败原因与使用的请求；
 * - **请求记录**：本次运行的全部交换（入口跳转链、子规则请求、图标与附属资源）；
 * - **CEL 调试**：用 SDK 在任一响应上求值表达式，不重新发请求；request / response 的派生字段与扫描一致。
 */
import { computed, reactive, ref, watch } from 'vue'
import PacketDetailDialog from '@/components/PacketDetailDialog.vue'
import { evaluateCEL } from '@/api'
import type { EvaluateCELInput, EvaluateCELOutput, Exchange, RunFingerprintOutput, SubRuleRun } from '@/types/api'
import { VAR_TEMPLATES } from '@/utils/fingerHints'
import { KIND_LABELS, STAGE_LABELS, celInput, evidenceActual, evidenceText, exchangeSummary, exchangeVariables, iconHashNote, usesIconHash } from '@/utils/exchange'

const props = defineProps<{ result: RunFingerprintOutput | null }>()

type Tab = 'rules' | 'exchanges' | 'cel'
const tab = ref<Tab>('rules')

const exchangeBySequence = computed(() => new Map((props.result?.exchanges ?? []).map((ex) => [ex.sequence, ex])))

/** 本次运行的图标请求：response.icon_hash 来自它们（同一图标在一次运行中只请求一次）。 */
const iconExchanges = computed(() => (props.result?.exchanges ?? []).filter((ex) => ex.kind === 'icon'))

function subRuleExchanges(sub: SubRuleRun): Exchange[] {
  return sub.exchanges.map((seq) => exchangeBySequence.value.get(seq)).filter((ex): ex is Exchange => Boolean(ex))
}

/** 子规则求值时的 response.icon_hash：取子规则最后一条带有 responseFields 的记录。 */
function subRuleIconHash(sub: SubRuleRun): string | undefined {
  return subRuleExchanges(sub).filter((ex) => ex.responseFields).at(-1)?.responseFields?.icon_hash
}

/** 正文大小说明：截断表示只记录了前 64 KiB，0 字节且截断表示请求方没有读取正文（如图标 404）。 */
function bodyLabel(ex: Exchange): string {
  if (!ex.bodyTruncated) return `${ex.bodyBytes} 字节`
  return ex.bodyBytes > 0 ? `${ex.bodyBytes} 字节（记录已截断）` : '正文未读取'
}

function resultLabel(sub: SubRuleRun): string {
  if (sub.result === null) return '无结论'
  return sub.result ? '成立' : '不成立'
}

const packetDialog = reactive({
  open: false,
  title: '',
  subtitle: '',
  raw: '',
  packetKind: undefined as 'request' | 'response' | undefined,
  fields: [] as { name: string; type: string; desc: string }[],
  celExamples: [] as string[],
})

function openExchange(ex: Exchange, kind: 'request' | 'response') {
  const tpl = VAR_TEMPLATES.find((t) => t.id === kind)
  const truncated = kind === 'request' ? ex.requestBodyTruncated : ex.bodyTruncated && ex.bodyBytes > 0
  Object.assign(packetDialog, {
    open: true,
    title: `#${ex.sequence}${ex.subRule ? ` · ${ex.subRule}` : ''} · ${kind === 'request' ? '请求' : '响应'}`,
    subtitle: truncated ? `${ex.url} · 记录的正文不完整，只显示开头部分` : ex.url,
    raw: kind === 'request' ? ex.requestRaw : ex.responseRaw || ex.error || '',
    packetKind: kind,
    fields: tpl?.fields ?? [],
    celExamples: tpl?.celExamples ?? [],
  })
}

const celForm = reactive({
  expression: 'response.status == 200',
  variablesJSON: '{\n  "response": { "status": 200, "headers": {}, "body": "" }\n}',
  source: '' as '' | number,
})
const celResult = ref<EvaluateCELOutput | null>(null)
const celError = ref('')
const celRunning = ref(false)

/** 可以作为 CEL 调试变量来源的响应。 */
const celSources = computed(() => (props.result?.exchanges ?? []).filter((ex) => ex.responseRaw))

/** 选中的响应正文超过记录上限：变量中只有前 64 KiB，结论可能与扫描不同。 */
const celSourceTruncated = computed(() => {
  const ex = celForm.source === '' ? undefined : exchangeBySequence.value.get(celForm.source)
  return Boolean(ex?.bodyTruncated && ex.bodyBytes > 0)
})

/** 选中的 HTTP 响应没有被规则求值过：变量中没有 icon_hash、TLS 信息等由引擎计算的字段。 */
const celSourceWithoutFields = computed(() => {
  const ex = celForm.source === '' ? undefined : exchangeBySequence.value.get(celForm.source)
  return Boolean(ex && !ex.responseFields && (ex.kind === 'http' || ex.kind === 'raw'))
})

function fillFromExchange(sequence: number | '') {
  const ex = sequence === '' ? undefined : exchangeBySequence.value.get(sequence)
  if (!ex) return
  celForm.variablesJSON = JSON.stringify(exchangeVariables(ex), null, 2)
}

// 新的运行结果：默认用最后一条子规则使用的响应填充变量。
watch(
  () => props.result,
  (result) => {
    const last = result?.subRules.flatMap((sub) => sub.exchanges).at(-1)
    celForm.source = last ?? ''
    if (last !== undefined) fillFromExchange(last)
  },
  { immediate: true },
)

async function runCEL() {
  celError.value = ''
  celResult.value = null
  let input: EvaluateCELInput
  try {
    const variables: unknown = celForm.variablesJSON.trim() ? JSON.parse(celForm.variablesJSON) : {}
    if (typeof variables !== 'object' || variables === null || Array.isArray(variables)) throw new Error('须为对象')
    input = celInput(celForm.expression, variables as Record<string, unknown>)
  } catch (err) {
    celError.value = `变量 JSON 无效：${(err as Error).message}`
    return
  }
  celRunning.value = true
  try {
    celResult.value = await evaluateCEL(input)
  } catch (err) {
    celError.value = (err as Error).message
  } finally {
    celRunning.value = false
  }
}
</script>

<template>
  <div class="run-result">
    <nav class="side-tabs">
      <button type="button" :class="{ active: tab === 'rules' }" @click="tab = 'rules'">子规则</button>
      <button type="button" :class="{ active: tab === 'exchanges' }" @click="tab = 'exchanges'">
        请求记录<span v-if="result" class="count">{{ result.exchanges.length }}</span>
      </button>
      <button type="button" :class="{ active: tab === 'cel' }" @click="tab = 'cel'">CEL 调试</button>
    </nav>

    <section v-if="tab === 'rules'" class="side-content">
      <div v-if="!result" class="empty">运行指纹后查看每条子规则的结论、证据与请求</div>
      <template v-else>
        <div class="overall" :class="{ ok: result.matched }">
          <div class="overall-head">
            <b>{{ result.matched ? '命中' : '未命中' }}</b>
            <span class="tag mono">{{ result.ruleId || '（无标识）' }}</span>
            <span v-if="!result.completed" class="tag warn" title="有子规则没有取得响应或没有正常求值">结论不完整</span>
          </div>
          <div v-if="result.product" class="product-line">
            产品：{{ result.product.name }}<template v-if="result.product.vendor"> · {{ result.product.vendor }}</template>
            <template v-if="result.productVersion"> · 版本 <b>{{ result.productVersion }}</b></template>
          </div>
          <div v-if="result.versionConflict" class="err-text">
            子规则提取出不同版本：{{ result.productVersions?.join('、') }}
          </div>
          <div class="expr">总表达式：<code>{{ result.expression || '（空）' }}</code></div>
        </div>

        <article v-for="sub in result.subRules" :key="sub.key" class="rule-card" :class="{ ok: sub.result === true, none: sub.result === null }">
          <header>
            <strong>{{ sub.key }}</strong>
            <span class="pill" :class="{ ok: sub.result === true, none: sub.result === null }">{{ resultLabel(sub) }}</span>
            <span v-if="sub.failure" class="tag warn">{{ STAGE_LABELS[sub.failure.stage] ?? sub.failure.stage }}</span>
          </header>
          <div class="expr"><code>{{ sub.expression }}</code></div>
          <div v-if="sub.failure" class="err-text">{{ sub.failure.message }}</div>
          <ul v-if="sub.evidence?.length" class="evidence">
            <li v-for="(ev, i) in sub.evidence" :key="i" :class="{ ok: ev.matched }">
              <span class="mark">{{ ev.matched ? '✓' : '✗' }}</span>
              <div class="ev-body">
                <code>{{ ev.expression }}</code>
                <span v-if="ev.snippet" class="snippet" :title="ev.field">{{ evidenceText(ev) }}{{ ev.truncated ? '…' : '' }}</span>
                <span v-if="evidenceActual(ev)" class="actual" :title="ev.field">{{ evidenceActual(ev) }}</span>
              </div>
            </li>
          </ul>
          <dl v-if="sub.outputs && Object.keys(sub.outputs).length" class="outputs">
            <template v-for="(value, key) in sub.outputs" :key="key">
              <dt>{{ key }}</dt>
              <dd>{{ value }}</dd>
            </template>
          </dl>
          <div v-for="ex in subRuleExchanges(sub)" :key="ex.sequence" class="packet-actions">
            <span class="ex-summary" :title="ex.url">#{{ ex.sequence }} {{ exchangeSummary(ex) }}</span>
            <button type="button" class="btn btn-small" :disabled="!ex.requestRaw" :title="ex.requestRaw ? '' : '没有发送数据'" @click="openExchange(ex, 'request')">请求</button>
            <button type="button" class="btn btn-small" :disabled="!ex.responseRaw && !ex.error" @click="openExchange(ex, 'response')">响应</button>
          </div>
          <template v-if="usesIconHash(sub.expression)">
            <div v-for="ex in iconExchanges" :key="`icon-${ex.sequence}`" class="packet-actions">
              <span class="ex-summary" :title="ex.url">#{{ ex.sequence }} {{ exchangeSummary(ex) }}</span>
              <button type="button" class="btn btn-small" :disabled="!ex.requestRaw" @click="openExchange(ex, 'request')">请求</button>
              <button type="button" class="btn btn-small" :disabled="!ex.responseRaw && !ex.error" @click="openExchange(ex, 'response')">响应</button>
            </div>
            <div class="icon-note">{{ iconHashNote(subRuleIconHash(sub)) }}</div>
          </template>
        </article>
      </template>
    </section>

    <section v-else-if="tab === 'exchanges'" class="side-content">
      <div v-if="!result" class="empty">运行指纹后查看全部请求</div>
      <template v-else>
        <div v-if="result.exchangesTruncated" class="tip-box">请求记录超过上限，只显示前 {{ result.exchanges.length }} 条。</div>
        <ul class="exchange-list">
          <li v-for="ex in result.exchanges" :key="ex.sequence" class="exchange-item" :class="{ failed: ex.error }">
            <div class="ex-head">
              <span class="seq">#{{ ex.sequence }}</span>
              <span class="tag">{{ KIND_LABELS[ex.kind] ?? ex.kind }}</span>
              <span v-if="ex.subRule" class="tag mono">{{ ex.subRule }}</span>
              <span v-if="ex.redirect" class="tag">跳转</span>
              <span v-if="ex.statusCode" class="tag">{{ ex.statusCode }}</span>
            </div>
            <div class="ex-url" :title="ex.url">{{ ex.method }} {{ ex.url }}</div>
            <div v-if="ex.error" class="err-text">{{ ex.error }}</div>
            <div class="packet-actions">
              <span class="muted">{{ ex.cached ? '复用已有响应' : `${ex.latencyMs} ms` }} · {{ bodyLabel(ex) }}</span>
              <button type="button" class="btn btn-small" :disabled="!ex.requestRaw" :title="ex.requestRaw ? '' : '没有发送数据'" @click="openExchange(ex, 'request')">请求</button>
              <button type="button" class="btn btn-small" :disabled="!ex.responseRaw && !ex.error" @click="openExchange(ex, 'response')">响应</button>
            </div>
          </li>
        </ul>
      </template>
    </section>

    <section v-else class="side-content cel-panel">
      <label>CEL 表达式</label>
      <textarea v-model="celForm.expression" class="field-input textarea" rows="3" spellcheck="false"></textarea>
      <label>变量来源</label>
      <select v-model="celForm.source" class="field-input" :disabled="!celSources.length" @change="fillFromExchange(celForm.source)">
        <option value="">手动填写</option>
        <option v-for="ex in celSources" :key="ex.sequence" :value="ex.sequence">#{{ ex.sequence }} {{ exchangeSummary(ex) }}</option>
      </select>
      <div v-if="celSourceTruncated" class="tip-box">该响应正文超过 64 KiB，变量中只有前 64 KiB，结论可能与扫描不同。</div>
      <div v-if="celSourceWithoutFields" class="tip-box">本次运行没有规则在这个响应上求值，变量中没有 icon_hash、tls_version 等由引擎计算的字段；需要时选择子规则使用的记录。</div>
      <label title="response / request 给出地址、状态码、响应头与正文，以及规则求值时引擎计算的 icon_hash、tls_version 等字段；小写的 headers、raw_header、raw 由引擎生成；其他键是 set 变量">变量 JSON</label>
      <textarea v-model="celForm.variablesJSON" class="field-input textarea" rows="8" spellcheck="false"></textarea>
      <button type="button" class="btn btn-primary" :disabled="celRunning" @click="runCEL">{{ celRunning ? '求值中…' : '求值' }}</button>
      <pre v-if="celError" class="err-text cel-error">{{ celError }}</pre>
      <div v-if="celResult" class="cel-result">
        <div>类型：<code>{{ celResult.type }}</code></div>
        <pre>{{ celResult.result }}</pre>
        <ul v-if="celResult.evidence?.length" class="evidence">
          <li v-for="(ev, i) in celResult.evidence" :key="i" :class="{ ok: ev.matched }">
            <span class="mark">{{ ev.matched ? '✓' : '✗' }}</span>
            <div class="ev-body">
              <code>{{ ev.expression }}</code>
              <span v-if="ev.snippet" class="snippet" :title="ev.field">{{ evidenceText(ev) }}{{ ev.truncated ? '…' : '' }}</span>
              <span v-if="evidenceActual(ev)" class="actual" :title="ev.field">{{ evidenceActual(ev) }}</span>
            </div>
          </li>
        </ul>
      </div>
    </section>

    <PacketDetailDialog
      :open="packetDialog.open"
      :title="packetDialog.title"
      :subtitle="packetDialog.subtitle"
      :raw="packetDialog.raw"
      :packet-kind="packetDialog.packetKind"
      :fields="packetDialog.fields"
      :cel-examples="packetDialog.celExamples"
      @close="packetDialog.open = false"
    />
  </div>
</template>

<style scoped>
.run-result {
  display: flex;
  flex-direction: column;
  min-height: 0;
  flex: 1;
}
.side-tabs {
  display: flex;
  border-bottom: 1px solid var(--color-panel-result-border);
  background: linear-gradient(180deg, var(--color-panel-result) 0%, var(--color-surface) 100%);
}
.side-tabs button {
  flex: 1;
  padding: 8px 4px;
  border: none;
  background: transparent;
  color: var(--color-text-secondary);
  cursor: pointer;
  font-size: 12px;
  border-bottom: 2px solid transparent;
}
.side-tabs button.active {
  color: var(--color-primary);
  border-bottom-color: var(--color-primary);
}
.count {
  margin-left: 4px;
  font-size: 10px;
  color: var(--color-text-muted);
}
.side-content {
  padding: 10px 12px;
  overflow: auto;
  flex: 1;
  font-size: 12px;
}
.empty {
  color: var(--color-text-muted);
  text-align: center;
  padding: 24px 12px;
}
.overall {
  background: var(--color-bg);
  padding: 8px 10px;
  border-radius: var(--radius-sm);
  margin-bottom: 10px;
  border: 1px solid var(--color-border-light);
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.overall.ok {
  background: var(--color-success-bg);
  border-color: var(--color-success-border);
}
.overall-head {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.product-line {
  color: var(--color-text-secondary);
}
code,
.mono {
  font-family: var(--font-mono);
  font-size: 11px;
}
.expr code {
  color: var(--color-primary);
  word-break: break-all;
}
.rule-card {
  background: var(--color-bg);
  border: 1px solid var(--color-border-light);
  border-radius: var(--radius-sm);
  padding: 8px 10px;
  margin-bottom: 8px;
}
.rule-card.ok {
  border-color: var(--color-success-border);
}
.rule-card header {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.pill {
  padding: 0 6px;
  border-radius: 10px;
  font-size: 11px;
  background: var(--color-error-bg);
  color: var(--color-error);
}
.pill.ok {
  background: var(--color-success-bg);
  color: var(--color-success);
}
.pill.none {
  background: var(--color-warning-bg);
  color: var(--color-warning);
}
.tag {
  background: var(--color-surface);
  border: 1px solid var(--color-border-light);
  padding: 0 6px;
  border-radius: 8px;
  font-size: 11px;
}
.tag.warn {
  color: var(--color-warning);
  border-color: var(--color-warning-border);
}
.expr {
  margin-top: 4px;
  color: var(--color-text-secondary);
}
.evidence {
  list-style: none;
  margin: 6px 0 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 3px;
}
.evidence li {
  display: grid;
  grid-template-columns: auto 1fr;
  gap: 6px;
  align-items: baseline;
  color: var(--color-text-secondary);
}
.ev-body {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 6px;
  align-items: baseline;
  min-width: 0;
}
.ev-body code {
  word-break: break-all;
}
.evidence .mark {
  color: var(--color-error);
}
.evidence li.ok .mark {
  color: var(--color-success);
}
.snippet {
  font-family: var(--font-mono);
  font-size: 11px;
  background: var(--color-surface);
  border: 1px dashed var(--color-border);
  border-radius: 4px;
  padding: 0 4px;
  word-break: break-all;
}
.actual {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--color-text-muted);
  word-break: break-all;
}
.outputs {
  display: grid;
  grid-template-columns: auto 1fr;
  gap: 2px 8px;
  margin: 6px 0 0;
}
.outputs dt {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--color-text-secondary);
}
.outputs dd {
  margin: 0;
  word-break: break-all;
}
.packet-actions {
  display: flex;
  gap: 6px;
  margin-top: 6px;
  align-items: center;
  flex-wrap: wrap;
}
.ex-summary {
  flex: 1;
  min-width: 0;
  color: var(--color-text-secondary);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.icon-note {
  margin-top: 6px;
  font-size: 12px;
  color: var(--color-text-muted);
}
.exchange-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.exchange-item {
  border: 1px solid var(--color-border-light);
  border-radius: var(--radius-sm);
  padding: 6px 8px;
  background: var(--color-bg);
}
.exchange-item.failed {
  border-color: var(--color-error-border);
}
.ex-head {
  display: flex;
  gap: 4px;
  align-items: center;
  flex-wrap: wrap;
}
.seq {
  font-family: var(--font-mono);
  color: var(--color-text-muted);
}
.ex-url {
  margin-top: 4px;
  font-family: var(--font-mono);
  font-size: 11px;
  word-break: break-all;
}
.muted {
  color: var(--color-text-muted);
  flex: 1;
}
.err-text {
  color: var(--color-error);
  margin-top: 4px;
  word-break: break-word;
}
.cel-error {
  white-space: pre-wrap;
  font-family: var(--font-mono);
  font-size: 11px;
}
.cel-panel label {
  display: block;
  margin: 8px 0 4px;
  color: var(--color-text-secondary);
}
.cel-panel .btn {
  margin-top: 8px;
}
.textarea {
  font-family: var(--font-mono);
  font-size: 12px;
  resize: vertical;
}
.cel-result {
  margin-top: 10px;
  padding: 8px;
  background: var(--color-success-bg);
  border: 1px solid var(--color-success-border);
  border-radius: var(--radius-sm);
}
.cel-result pre {
  margin: 4px 0 0;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>

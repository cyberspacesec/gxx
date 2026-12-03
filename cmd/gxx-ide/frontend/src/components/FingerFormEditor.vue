<script setup lang="ts">
/**
 * 指纹规则的可视化表单。校验结果由父组件传入（SDK 严格校验的诊断），按字段路径显示在
 * 对应的输入项下方：规则标识、名称、产品与服务声明、各子规则与总表达式。
 */
import { reactive } from 'vue'
import type { FingerFormModel, MatchPart, MatchType, RuleFormItem } from '@/utils/fingerForm'
import {
  MATCH_PART_LABELS,
  MATCH_TYPE_LABELS,
  buildFinalExpression,
  defaultMatcher,
  ruleExpression,
  defaultRule,
  defaultService,
  nextRuleKey,
  type FinalLogic,
} from '@/utils/fingerForm'
import CollapsiblePanel from '@/components/CollapsiblePanel.vue'
import {
  CEL_SNIPPETS,
  PRODUCT_ASSURANCES,
  PRODUCT_CATEGORIES,
  PRODUCT_IDENTITIES,
  PRODUCT_TIP,
  SERVICE_TIP,
  SET_VAR_PRESETS,
  VAR_TEMPLATES,
  VAR_USAGE_TIP,
  type VarTemplate,
} from '@/utils/fingerHints'
import HintChipList from '@/components/HintChipList.vue'
import PacketDetailDialog from '@/components/PacketDetailDialog.vue'
import type { Diagnostic } from '@/types/api'

const form = defineModel<FingerFormModel>({ required: true })

const props = withDefaults(defineProps<{ diagnostics?: Diagnostic[] }>(), { diagnostics: () => [] })

/** 字段路径为 field 或以 field. 开头的诊断。 */
function diagnosticsFor(...fields: string[]): Diagnostic[] {
  return props.diagnostics.filter((d) => d.field && fields.some((f) => d.field === f || d.field!.startsWith(`${f}.`)))
}

/** 诊断的单行说明：表达式编译错误只保留第一行，去掉 CEL 的 <input> 位置前缀。 */
function diagnosticText(d: Diagnostic): string {
  return d.message.split('\n')[0].replace(/ERROR: <input>:\d+:\d+: /, '')
}

/** 下拉框与 verified 三态的对应：未声明（null）与明确的 false 不同。 */
const verifiedValue = {
  get(): string {
    const v = form.value.info.verified
    return v === null ? '' : String(v)
  },
  set(value: string) {
    form.value.info.verified = value === '' ? null : value === 'true'
  },
}

const templateDialog = reactive<{ open: boolean; tpl: VarTemplate | null }>({ open: false, tpl: null })

const sectionOpen = reactive({
  basic: true,
  meta: false,
  product: true,
  services: false,
  set: true,
  templates: false,
  rules: true,
})

/**
 * 规则展开/折叠状态。
 *
 * 键为 `rule.key`（而非数组下标）。这样删除中间规则后，
 * 其它规则的折叠状态不会因索引位移被误覆盖。
 */
const ruleOpen = reactive<Record<string, boolean>>({})

function setRuleOpen(key: string, value: boolean) {
  ruleOpen[key] = value
}

/** 默认展开规则；首次访问且未显式设置时返回 true。 */
function isRuleOpen(key: string): boolean {
  return ruleOpen[key] ?? true
}

/**
 * 为可变数组项分配稳定的虚拟 uid，用作 v-for 的 :key。
 *
 * 通过 WeakMap 关联每个对象 → 唯一字符串，对象首次被访问时分配；
 * 这样删除中间项后，相邻项的 key 不会跟随索引偏移，
 * 避免 Vue 复用错误 DOM 导致输入框光标 / 选区错位。
 */
let uidCounter = 0
const itemUid = new WeakMap<object, string>()
function uidFor(obj: object): string {
  let u = itemUid.get(obj)
  if (!u) {
    u = `u${++uidCounter}`
    itemUid.set(obj, u)
  }
  return u
}

function ruleSummary(rule: RuleFormItem): string {
  const req =
    rule.requestType === 'http'
      ? `${rule.method} ${rule.path || '/'}`
      : `${rule.requestType.toUpperCase()} ${rule.host || rule.data.slice(0, 20)}`
  const match =
    rule.expressionMode === 'advanced'
      ? rule.expression
      : `${rule.matcherLogic.toUpperCase()} · ${previewExpression(rule)}`
  return `${req} · ${match}`
}

function openTemplate(tpl: VarTemplate) {
  templateDialog.open = true
  templateDialog.tpl = tpl
}

function closeTemplate() {
  templateDialog.open = false
}

function addSetVar() {
  form.value.setVars.push({ key: '', value: '' })
}

function applySetPreset(preset: { key: string; value: string }) {
  const existing = form.value.setVars.find((v) => v.key === preset.key)
  if (existing) {
    existing.value = preset.value
    return
  }
  form.value.setVars.push({ key: preset.key, value: preset.value })
}

function insertPathVar(rule: RuleFormItem, varName: string) {
  const token = `{{${varName}}}`
  if (rule.path.includes(token)) return
  rule.path = rule.path ? `${rule.path}${token}` : token
}

function appendCelSnippet(rule: RuleFormItem, snippet: string) {
  if (rule.expressionMode === 'advanced') {
    rule.expression = rule.expression ? `${rule.expression} && ${snippet}` : snippet
  } else {
    rule.expressionMode = 'advanced'
    rule.expression = snippet
  }
}

function removeSetVar(index: number) {
  form.value.setVars.splice(index, 1)
}

function addService() {
  form.value.info.services.push(defaultService())
  sectionOpen.services = true
}

function removeService(index: number) {
  form.value.info.services.splice(index, 1)
}

function addRule() {
  const key = nextRuleKey(form.value.rules)
  form.value.rules.push(defaultRule(key))
  ruleOpen[key] = true
  syncFinalExpression()
}

function removeRule(index: number) {
  const removed = form.value.rules[index]
  form.value.rules.splice(index, 1)
  if (removed?.key) delete ruleOpen[removed.key]
  if (form.value.rules.length === 0) addRule()
  syncFinalExpression()
}

function addMatcher(rule: RuleFormItem) {
  rule.matchers.push(defaultMatcher())
}

function removeMatcher(rule: RuleFormItem, index: number) {
  rule.matchers.splice(index, 1)
  if (rule.matchers.length === 0) rule.matchers.push(defaultMatcher())
}

function addHeader(rule: RuleFormItem) {
  rule.headers.push({ key: '', value: '' })
}

function syncFinalExpression() {
  if (form.value.finalLogic === 'custom') return
  form.value.expression = buildFinalExpression(form.value.rules, form.value.finalLogic)
}

function onFinalLogicChange(logic: FinalLogic) {
  form.value.finalLogic = logic
  syncFinalExpression()
}

function onRuleKeyChange() {
  syncFinalExpression()
}

function onPartChange(matcher: { part: MatchPart; type: MatchType }) {
  if (matcher.part === 'status') matcher.type = 'status_eq'
  else if (matcher.type === 'status_eq') matcher.type = 'contains'
}

/** 切换到高级模式时带上当前匹配器对应的表达式，避免显示载入时的旧表达式。 */
function onModeChange(rule: RuleFormItem, mode: string) {
  if (mode === 'advanced' && rule.expressionMode === 'matchers') rule.expression = ruleExpression(rule)
  rule.expressionMode = mode === 'advanced' ? 'advanced' : 'matchers'
}

function previewExpression(rule: RuleFormItem): string {
  return ruleExpression(rule)
}

</script>

<template>
  <div class="finger-form">
    <CollapsiblePanel v-model:open="sectionOpen.basic" title="基本信息">
      <label class="field">
        <span class="field-label-required">规则标识</span>
        <input v-model="form.id" class="field-input mono-input" placeholder="小写字母、数字与连字符，如 acme-portal" />
        <span v-for="d in diagnosticsFor('id')" :key="d.code + d.message" class="field-diag">{{ diagnosticText(d) }}</span>
      </label>
      <label class="field">
        <span>规则组合逻辑</span>
        <div class="logic-row">
          <button
            type="button"
            class="logic-btn"
            :class="{ active: form.finalLogic === 'and' }"
            @click="onFinalLogicChange('and')"
          >
            全部满足 (AND)
          </button>
          <button
            type="button"
            class="logic-btn"
            :class="{ active: form.finalLogic === 'or' }"
            @click="onFinalLogicChange('or')"
          >
            任一满足 (OR)
          </button>
          <button
            type="button"
            class="logic-btn"
            :class="{ active: form.finalLogic === 'custom' }"
            @click="onFinalLogicChange('custom')"
          >
            自定义
          </button>
        </div>
      </label>
      <label class="field">
        <span>总表达式</span>
        <input
          v-model="form.expression"
          class="field-input mono-input"
          placeholder="r0() && r1()"
          :readonly="form.finalLogic !== 'custom'"
        />
        <span v-if="form.finalLogic !== 'custom'" class="field-hint">根据上方组合逻辑自动生成</span>
        <span v-for="d in diagnosticsFor('expression')" :key="d.code + d.message" class="field-diag err">{{ diagnosticText(d) }}</span>
      </label>
    </CollapsiblePanel>

    <CollapsiblePanel v-model:open="sectionOpen.meta" title="元数据信息 info">
      <label class="field">
        <span class="field-label-required">名称</span><input v-model="form.info.name" class="field-input" />
        <span v-for="d in diagnosticsFor('info.name')" :key="d.code + d.message" class="field-diag">{{ diagnosticText(d) }}</span>
      </label>
      <label class="field"><span>作者</span><input v-model="form.info.author" class="field-input" placeholder="规则作者，不是产品厂商" /></label>
      <label class="field">
        <span>验证声明 verified</span>
        <select class="field-input" :value="verifiedValue.get()" @change="verifiedValue.set(($event.target as HTMLSelectElement).value)">
          <option value="">未声明（状态未知）</option>
          <option value="true">true · 规则来源已验证</option>
          <option value="false">false · 未验证</option>
        </select>
      </label>
      <label class="field">
        <span>描述</span><textarea v-model="form.info.description" class="field-input textarea" rows="2"></textarea>
      </label>
      <label class="field">
        <span>参考链接</span>
        <textarea v-model="form.info.reference" class="field-input textarea" rows="2" placeholder="每行一个"></textarea>
      </label>
      <div class="field-row">
        <label class="field"><span>标签</span><input v-model="form.info.tags" class="field-input" placeholder="逗号分隔，如 web,oa" /></label>
        <label class="field"><span>创建日期</span><input v-model="form.info.created" class="field-input" placeholder="YYYY/MM/DD" /></label>
      </div>
      <span v-for="d in diagnosticsFor('info.description', 'info.reference', 'info.tags', 'info.created', 'info.metadata')" :key="d.field + d.message" class="field-diag">{{ diagnosticText(d) }}</span>
    </CollapsiblePanel>

    <CollapsiblePanel v-model:open="sectionOpen.product" title="产品声明 product">
      <div class="tip-box">{{ PRODUCT_TIP }}</div>
      <span v-for="d in diagnosticsFor('info.product')" :key="d.field + d.message" class="field-diag">
        <code v-if="d.field && d.field !== 'info.product'">{{ d.field.replace('info.product.', '') }}</code>{{ diagnosticText(d) }}
      </span>
      <div class="field-row">
        <label class="field">
          <span class="field-label-required">产品标识</span>
          <input v-model="form.info.product.id" class="field-input mono-input" placeholder="厂商段.产品段，如 weaver.e-cology" />
        </label>
        <label class="field">
          <span class="field-label-required">产品名称</span>
          <input v-model="form.info.product.name" class="field-input" placeholder="规范产品名" />
        </label>
      </div>
      <label class="field">
        <span>厂商</span>
        <input v-model="form.info.product.vendor" class="field-input" placeholder="厂商规范名，不确定时留空" />
      </label>
      <label class="field">
        <span class="field-label-required">分类</span>
        <select v-model="form.info.product.category" class="field-input">
          <option v-for="option in PRODUCT_CATEGORIES" :key="option.value" :value="option.value">{{ option.label }}</option>
        </select>
      </label>
      <div class="field-row">
        <label class="field">
          <span class="field-label-required">身份</span>
          <select v-model="form.info.product.identity" class="field-input">
            <option v-for="option in PRODUCT_IDENTITIES" :key="option.value" :value="option.value">{{ option.label }}</option>
          </select>
        </label>
        <label class="field">
          <span class="field-label-required">可信度</span>
          <select v-model="form.info.product.assurance" class="field-input">
            <option v-for="option in PRODUCT_ASSURANCES" :key="option.value" :value="option.value">{{ option.label }}</option>
          </select>
        </label>
      </div>
      <label class="field">
        <span>用途标签</span>
        <input v-model="form.info.product.tags" class="field-input" placeholder="逗号分隔，最多 8 个，如 oa, vpn" />
      </label>
      <label class="field">
        <span>别名</span>
        <textarea v-model="form.info.product.aliases" class="field-input textarea" rows="2" placeholder="每行一个，最多 16 个"></textarea>
      </label>
      <label class="field">
        <span>参考链接</span>
        <textarea v-model="form.info.product.references" class="field-input textarea" rows="2" placeholder="官方主页、文档或仓库，每行一个；verified 时必填"></textarea>
      </label>
      <label class="field">
        <span>CPE</span>
        <textarea v-model="form.info.product.cpe" class="field-input textarea mono-input" rows="1" placeholder="CPE 2.3，每行一个；只在有依据时填写"></textarea>
      </label>
      <label class="field">
        <span>产品描述</span>
        <textarea v-model="form.info.product.description" class="field-input textarea" rows="2" placeholder="最多 500 个字符"></textarea>
      </label>
    </CollapsiblePanel>

    <CollapsiblePanel v-model:open="sectionOpen.services" title="服务声明 services">
      <template #actions>
        <button type="button" class="btn btn-small" @click="addService">+ 添加服务</button>
      </template>
      <div class="tip-box">{{ SERVICE_TIP }}</div>
      <span v-for="d in diagnosticsFor('info.services')" :key="d.field + d.message" class="field-diag">{{ diagnosticText(d) }}</span>
      <div v-for="(service, i) in form.info.services" :key="uidFor(service)" class="var-row">
        <label class="field compact grow">
          <span class="field-label-required">协议</span>
          <input v-model="service.protocol" class="field-input" placeholder="ssh / mysql / redis" />
        </label>
        <label class="field compact">
          <span class="field-label-required">传输层</span>
          <select v-model="service.transport" class="field-input">
            <option value="tcp">tcp</option>
            <option value="udp">udp</option>
          </select>
        </label>
        <label class="field compact grow">
          <span class="field-label-required">端口</span>
          <input v-model="service.ports" class="field-input" placeholder="22, 2222" />
        </label>
        <button type="button" class="btn btn-small btn-danger" @click="removeService(i)">删</button>
      </div>
    </CollapsiblePanel>

    <CollapsiblePanel v-model:open="sectionOpen.set" title="全局变量 set">
      <div class="tip-box">{{ VAR_USAGE_TIP }}</div>
      <HintChipList
        title="点击快速添加常用变量："
        :items="SET_VAR_PRESETS.map((p) => ({ label: p.key, value: p.key, desc: `${p.desc} → ${p.value}` }))"
        @pick="(key) => applySetPreset(SET_VAR_PRESETS.find((p) => p.key === key) || { key, value: '' })"
      />
      <div v-for="(v, i) in form.setVars" :key="uidFor(v)" class="var-row">
        <label class="field compact">
          <span class="field-label-required">变量名</span>
          <input v-model="v.key" class="field-input" placeholder="num / hostname" list="set-var-keys" />
        </label>
        <label class="field compact grow">
          <span class="field-label-required">CEL 表达式</span>
          <input v-model="v.value" class="field-input" placeholder="randomInt(1,100) 或 request.url.host" />
        </label>
        <button type="button" class="btn btn-small btn-danger" @click="removeSetVar(i)">删</button>
      </div>
      <datalist id="set-var-keys">
        <option v-for="p in SET_VAR_PRESETS" :key="p.key" :value="p.key">{{ p.desc }}</option>
      </datalist>
      <button type="button" class="btn btn-small" @click="addSetVar">+ 添加自定义变量</button>
    </CollapsiblePanel>

    <CollapsiblePanel
      v-model:open="sectionOpen.templates"
      title="变量模板参考"
      subtitle="单击查看 request / response 数据包"
    >
      <div class="template-grid">
        <button
          v-for="tpl in VAR_TEMPLATES"
          :key="tpl.id"
          type="button"
          class="template-card"
          @click="openTemplate(tpl)"
        >
          <span class="tpl-badge" :class="tpl.category">{{ tpl.category }}</span>
          <strong>{{ tpl.title }}</strong>
          <span class="tpl-summary">{{ tpl.summary }}</span>
        </button>
      </div>
    </CollapsiblePanel>

    <CollapsiblePanel v-model:open="sectionOpen.rules" title="规则条件">
      <template #actions>
        <button type="button" class="btn btn-small btn-primary" @click="addRule">添加规则</button>
      </template>

      <CollapsiblePanel
        v-for="(rule, ri) in form.rules"
        :key="rule.key"
        :open="isRuleOpen(rule.key)"
        :title="`规则 ${rule.key}`"
        :subtitle="ruleSummary(rule)"
        @update:open="(v) => setRuleOpen(rule.key, v)"
      >
        <template #actions>
          <button
            v-if="form.rules.length > 1"
            type="button"
            class="btn btn-small btn-danger"
            @click.stop="removeRule(ri)"
          >
            删除
          </button>
        </template>
        <div class="field-row">
          <label class="field">
            <span>Key</span>
            <input v-model="rule.key" class="field-input" @change="onRuleKeyChange" />
          </label>
          <label class="field">
            <span>请求类型</span>
            <select v-model="rule.requestType" class="field-input">
              <option value="http">HTTP</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
          </label>
        </div>
        <span v-for="d in diagnosticsFor(`rules.${rule.key}`)" :key="d.field + d.message" class="field-diag" :class="{ err: d.code === 'expression-compile' || d.code === 'yaml' }">
          <code>{{ d.field?.replace(`rules.${rule.key}.`, '') }}</code>{{ diagnosticText(d) }}
        </span>

        <template v-if="rule.requestType === 'http'">
          <div class="field-row">
            <label class="field">
              <span>请求方法</span>
              <select v-model="rule.method" class="field-input">
                <option>GET</option><option>POST</option><option>PUT</option><option>DELETE</option>
                <option>HEAD</option><option>OPTIONS</option><option>PATCH</option>
              </select>
            </label>
            <label class="field">
              <span class="field-label-required">请求路径</span>
              <input v-model="rule.path" class="field-input" placeholder="/ 或 /{{ '{{num}}' }}.php" />
              <HintChipList
                v-if="form.setVars.length"
                title="插入 set 变量到路径："
                :items="form.setVars.filter((v) => v.key).map((v) => ({ label: v.key, value: v.key, desc: `{{${v.key}}}` }))"
                @pick="(key) => insertPathVar(rule, key)"
              />
            </label>
          </div>
          <label class="field">
            <span>请求体</span>
            <textarea v-model="rule.body" class="field-input textarea mono" rows="2"></textarea>
          </label>
          <div class="section-head">
            <span class="sub-label">请求头</span>
            <button type="button" class="btn btn-small" @click="addHeader(rule)">添加</button>
          </div>
          <div v-for="h in rule.headers" :key="uidFor(h)" class="inline-row">
            <input v-model="h.key" class="field-input" placeholder="User-Agent" />
            <input v-model="h.value" class="field-input grow" placeholder="Mozilla/5.0" />
          </div>
          <label class="check-field"><input v-model="rule.followRedirects" type="checkbox" /> 跟随重定向</label>
        </template>

        <template v-else>
          <label class="field">
            <span>Host</span>
            <input v-model="rule.host" class="field-input" placeholder="[{{ '{{domain}}' }}]:22" />
            <small class="field-hint">
              在变量中定义 domain = request.url.domain（不带端口），主机用方括号包裹以兼容 IPv6；
              TLS 连接写成 ssl://[主机]:端口。不带协议前缀时，未写端口或端口为 443 默认握手。
            </small>
          </label>
          <label class="field"><span>Data</span><textarea v-model="rule.data" class="field-input textarea mono" rows="2"></textarea></label>
        </template>

        <div class="section-head">
          <span class="sub-label">匹配器</span>
          <select :value="rule.expressionMode" class="field-input mode-select" @change="onModeChange(rule, ($event.target as HTMLSelectElement).value)">
            <option value="matchers">可视化匹配</option>
            <option value="advanced">高级 CEL 表达式</option>
          </select>
        </div>

        <template v-if="rule.expressionMode === 'matchers'">
          <div class="logic-toolbar">
            <span class="sub-label">匹配器组合</span>
            <div class="logic-row compact">
              <button
                type="button"
                class="logic-btn"
                :class="{ active: rule.matcherLogic === 'and' }"
                @click="rule.matcherLogic = 'and'"
              >
                AND
              </button>
              <button
                type="button"
                class="logic-btn"
                :class="{ active: rule.matcherLogic === 'or' }"
                @click="rule.matcherLogic = 'or'"
              >
                OR
              </button>
            </div>
          </div>
          <div v-for="(matcher, mi) in rule.matchers" :key="uidFor(matcher)" class="matcher-block">
            <div class="matcher-head">
              <strong>匹配器 {{ mi + 1 }}</strong>
              <button type="button" class="btn btn-small btn-danger" @click="removeMatcher(rule, mi)">删</button>
            </div>
            <div class="field-row">
              <label class="field">
                <span>匹配部分</span>
                <select v-model="matcher.part" class="field-input" @change="onPartChange(matcher)">
                  <option v-for="(label, key) in MATCH_PART_LABELS" :key="key" :value="key">{{ label }}</option>
                </select>
              </label>
              <label v-if="matcher.part !== 'status'" class="field">
                <span>匹配类型</span>
                <select v-model="matcher.type" class="field-input">
                  <option v-for="(label, key) in MATCH_TYPE_LABELS" :key="key" :value="key">{{ label }}</option>
                </select>
              </label>
            </div>
            <label v-if="matcher.part === 'header'" class="field">
              <span>响应头名称</span>
              <input v-model="matcher.headerName" class="field-input" placeholder="server" />
            </label>
            <label class="field">
              <span>{{ matcher.part === 'status' ? '状态码' : '匹配内容' }}</span>
              <input v-model="matcher.value" class="field-input" :placeholder="matcher.part === 'status' ? '200' : '关键字或正则'" />
            </label>
          </div>
          <button type="button" class="btn btn-small" @click="addMatcher(rule)">添加匹配器</button>
          <div class="preview-expr">生成表达式：<code>{{ previewExpression(rule) }}</code></div>
        </template>

        <template v-else>
          <label class="field">
            <span>CEL 表达式</span>
            <textarea v-model="rule.expression" class="field-input textarea mono" rows="3"></textarea>
            <HintChipList
              title="插入常用表达式片段："
              :items="CEL_SNIPPETS.map((s) => ({ label: s.label, value: s.value, desc: s.value }))"
              @pick="(v) => appendCelSnippet(rule, v)"
            />
          </label>
        </template>
      </CollapsiblePanel>
    </CollapsiblePanel>
  </div>

  <PacketDetailDialog
    :open="templateDialog.open"
    :title="templateDialog.tpl?.title ?? ''"
    :subtitle="templateDialog.tpl?.summary"
    :raw="templateDialog.tpl?.sampleRaw"
    :fields="templateDialog.tpl?.fields"
    :cel-examples="templateDialog.tpl?.celExamples"
    @close="closeTemplate"
  />
</template>

<style scoped>
.finger-form { overflow: auto; height: 100%; padding: 14px 16px; }
.field { display: flex; flex-direction: column; gap: 4px; margin-bottom: 8px; }
.field-row { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.field span, .sub-label { font-size: 12px; color: var(--color-text-secondary); font-weight: 500; }
.field-hint { font-size: 11px; color: var(--color-text-muted); margin-top: 2px; }
.mono-input { font-family: var(--font-mono); font-size: 12px; }
.check-field { flex-direction: row; align-items: center; gap: 6px; font-size: 12px; color: var(--color-text-secondary); }
.compact-check { margin: 0; font-size: 11px; }
.hint { font-size: 11px; color: var(--color-text-muted); margin: 0 0 8px; }
.textarea { resize: vertical; min-height: 48px; }
.textarea.mono, .preview-expr code { font-family: var(--font-mono); font-size: 11px; }
.inline-row { display: flex; gap: 6px; margin-bottom: 6px; align-items: center; }
.inline-row .grow { flex: 1; }
.var-row { display: flex; gap: 8px; align-items: flex-end; margin-bottom: 8px; }
.field.compact { margin-bottom: 0; flex: 1; min-width: 0; }
.field.compact.grow { flex: 2; }
.section-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px; }
.matcher-block, .sub-block {
  border: 1px solid var(--color-border-light);
  border-radius: var(--radius-sm);
  padding: 10px;
  margin-bottom: 8px;
  background: var(--color-surface-muted);
}
.logic-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 8px;
  padding: 6px 8px;
  background: var(--color-surface-muted);
  border-radius: var(--radius-sm);
}
.matcher-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
.matcher-head strong { font-size: 12px; }
.btn-small { padding: 3px 10px; font-size: 12px; }
.mode-select { max-width: 160px; }
.preview-expr { margin-top: 8px; padding: 8px 10px; background: var(--color-panel-form); border-radius: var(--radius-sm); font-size: 11px; color: var(--color-text-secondary); word-break: break-all; border: 1px solid var(--color-panel-form-border); }
.preview-expr code { color: var(--color-primary); }
.template-grid { display: grid; grid-template-columns: 1fr; gap: 8px; }
.template-card {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 4px;
  padding: 10px 12px;
  border: 1px solid var(--color-border-light);
  border-radius: var(--radius-sm);
  background: var(--color-surface-muted);
  cursor: pointer;
  text-align: left;
  transition: all 0.15s;
}
.template-card:hover {
  border-color: var(--color-primary);
  background: var(--color-primary-soft);
}
.template-card strong { font-size: 12px; color: var(--color-text); }
.tpl-summary { font-size: 11px; color: var(--color-text-muted); line-height: 1.4; }
.tpl-badge {
  padding: 1px 6px;
  border-radius: 8px;
  font-size: 10px;
  font-weight: 600;
  text-transform: uppercase;
}
.tpl-badge.request { background: var(--color-panel-form); color: var(--color-primary-active); }
.tpl-badge.response { background: var(--color-panel-yaml); color: var(--color-success); }
.tpl-badge.set { background: var(--color-warning-bg); color: var(--color-status-redirect); }
.field-diag {
  display: block;
  padding: 4px 8px;
  margin: 2px 0 6px;
  border-radius: var(--radius-sm);
  font-size: 11px;
  line-height: 1.5;
  color: var(--color-warning);
  background: var(--color-warning-bg);
  word-break: break-word;
}
.field-diag.err { color: var(--color-error); background: var(--color-error-bg); }
.field-diag code { font-family: var(--font-mono); margin-right: 6px; opacity: 0.85; }
.finger-form :deep(.collapse-panel .collapse-panel) {
  border-color: var(--color-border-light);
  box-shadow: none;
}
.finger-form :deep(.collapse-panel .collapse-panel .collapse-header) {
  background: var(--color-surface);
  padding: 8px 10px;
}
</style>

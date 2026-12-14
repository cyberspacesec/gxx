/**
 * 运行结果中交换记录的展示辅助：类型名称、失败阶段说明，以及 CEL 调试的变量与入参。
 */
import type { EvaluateCELInput, Evidence, Exchange, FailureStage } from '@/types/api'

export const KIND_LABELS: Record<string, string> = {
  http: 'HTTP',
  raw: 'Raw',
  tcp: 'TCP',
  udp: 'UDP',
  icon: '图标',
  resource: '附属资源',
  tls: 'TLS 探测',
}

/** 表达式是否用到 response.icon_hash：这类子规则在结果中列出本次运行的图标请求。 */
export function usesIconHash(expression: string): boolean {
  return /\bicon_hash\b/.test(expression)
}

export const STAGE_LABELS: Record<FailureStage, string> = {
  request: '请求失败',
  expression: '表达式运行出错',
  non_bool: '结果不是布尔值',
  extract: '输出提取失败',
  regex_timeout: '正则匹配超时',
  panic: '求值异常',
  budget: '超出资源预算',
}

/** 证据片段的显示文本：二进制片段以 Base64 保存，解码后不可打印的字节写成 \xNN。 */
export function evidenceText(ev: Evidence): string {
  if (ev.encoding !== 'base64' || !ev.snippet) return ev.snippet ?? ''
  let bytes: string
  try {
    bytes = atob(ev.snippet)
  } catch {
    return ev.snippet
  }
  let out = ''
  for (let i = 0; i < bytes.length; i++) {
    const code = bytes.charCodeAt(i)
    if ((code >= 0x20 && code < 0x7f) || code === 0x0a) out += bytes[i]
    else out += `\\x${code.toString(16).padStart(2, '0')}`
  }
  return out
}

/** 交换记录的一行摘要，如 `GET /login · 200 · 35ms`。 */
export function exchangeSummary(ex: Exchange): string {
  let target = ex.url
  try {
    const url = new URL(ex.url)
    if (ex.kind === 'tcp' || ex.kind === 'udp' || ex.kind === 'tls') {
      target = url.host
    } else if (ex.kind !== 'icon') {
      // 图标常在其他主机上（如 CDN），显示完整地址；其他请求只显示路径。
      target = `${url.pathname}${url.search}`
    }
  } catch {
    // 非标准 URL 原样显示。
  }
  const method = ex.kind === 'icon' ? `${KIND_LABELS.icon} ${ex.method || 'GET'}` : ex.method || KIND_LABELS[ex.kind] || ex.kind
  const parts = [`${method} ${target}`]
  if (ex.statusCode) parts.push(String(ex.statusCode))
  if (ex.error) parts.push('失败')
  parts.push(ex.cached ? '复用响应' : `${ex.latencyMs}ms`)
  return parts.join(' · ')
}

type HeaderValues = Record<string, string | string[]>

/** 解析报文头部（第一行之后每行一个头），保留顺序；同名的多行合并为数组。 */
function headerObject(head: string, skip: string[] = []): HeaderValues {
  const out: HeaderValues = {}
  for (const line of head.split('\r\n').slice(1)) {
    const colon = line.indexOf(':')
    if (colon <= 0) continue
    const name = line.slice(0, colon).trim()
    if (skip.includes(name.toLowerCase())) continue
    const value = line.slice(colon + 1).trim()
    const known = Object.keys(out).find((key) => key.toLowerCase() === name.toLowerCase())
    if (known === undefined) out[name] = value
    else out[known] = ([] as string[]).concat(out[known], value)
  }
  return out
}

function splitMessage(raw: string): [string, string] {
  const split = raw.indexOf('\r\n\r\n')
  return split >= 0 ? [raw.slice(0, split), raw.slice(split + 4)] : [raw, '']
}

/**
 * 把交换记录转为 CEL 调试的变量（可编辑的 JSON）：response 给出地址、状态码、响应头（按服务器顺序，
 * 多值为数组）、正文与延迟，HTTP 请求另给出 request；TCP/UDP 只有 raw。二进制正文以 Base64 给出并标明
 * encoding。小写的 headers、content_type、raw_header 与 raw 由 SDK 按扫描的方式生成。
 */
export function exchangeVariables(ex: Exchange): Record<string, unknown> {
  const binary = ex.responseBodyBase64
  if (ex.kind === 'tcp' || ex.kind === 'udp' || ex.kind === 'tls') {
    return { response: binary ? { raw: binary, encoding: 'base64' } : { raw: ex.responseRaw } }
  }
  const [head, body] = splitMessage(ex.responseRaw)
  const response: Record<string, unknown> = {
    url: ex.url,
    status: ex.statusCode ?? 0,
    headers: headerObject(head),
    body: binary ?? body,
    latency: ex.latencyMs,
  }
  if (binary) response.encoding = 'base64'
  const out: Record<string, unknown> = { response }
  if (ex.requestRaw) {
    const [requestHead, requestBody] = splitMessage(ex.requestRaw)
    const request: Record<string, unknown> = {
      url: ex.url,
      method: ex.method || requestHead.split(' ')[0] || 'GET',
      // Host 由地址给出，扫描时不在请求头中。
      headers: headerObject(requestHead, ['host']),
    }
    if (requestBody) request.body = requestBody
    out.request = request
  }
  return out
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function optionalString(record: Record<string, unknown>, key: string, prefix: string): string | undefined {
  const value = record[key]
  if (value === undefined || value === null) return undefined
  if (typeof value !== 'string') throw new Error(`${prefix}.${key} 须为字符串`)
  return value
}

function optionalNumber(record: Record<string, unknown>, key: string, prefix: string): number | undefined {
  const value = record[key]
  if (value === undefined || value === null) return undefined
  if (typeof value !== 'number' || !Number.isFinite(value)) throw new Error(`${prefix}.${key} 须为数字`)
  return value
}

/** 响应头对象转为 API 的多值形式，并按对象的键顺序给出每行一项的顺序。 */
function normalizeHeaders(value: unknown, prefix: string): { headers?: Record<string, string[]>; order?: string[] } {
  if (value === undefined || value === null) return {}
  if (!isRecord(value)) throw new Error(`${prefix}.headers 须为对象`)
  const headers: Record<string, string[]> = {}
  const order: string[] = []
  for (const [name, raw] of Object.entries(value)) {
    const values = Array.isArray(raw) ? raw : [raw]
    if (!values.every((item) => typeof item === 'string')) throw new Error(`${prefix}.headers.${name} 须为字符串或字符串数组`)
    headers[name] = values as string[]
    for (let i = 0; i < values.length; i++) order.push(name)
  }
  return { headers, order }
}

/** 把调试面板中的变量 JSON 转为 /cel/evaluate 的入参：request、response 之外的键是 set 变量。 */
export function celInput(expression: string, variables: Record<string, unknown>): EvaluateCELInput {
  const { request, response, ...rest } = variables
  const input: EvaluateCELInput = { expression }
  if (request !== undefined && request !== null) {
    if (!isRecord(request)) throw new Error('request 须为对象')
    const { headers } = normalizeHeaders(request.headers, 'request')
    input.request = {
      url: optionalString(request, 'url', 'request') ?? '',
      method: optionalString(request, 'method', 'request'),
      headers,
      body: optionalString(request, 'body', 'request'),
    }
  }
  if (response !== undefined && response !== null) {
    if (!isRecord(response)) throw new Error('response 须为对象')
    const { headers, order } = normalizeHeaders(response.headers, 'response')
    const encoding = optionalString(response, 'encoding', 'response')
    if (encoding !== undefined && encoding !== 'base64') throw new Error('response.encoding 只支持 base64')
    const explicitOrder = response.header_order
    if (explicitOrder !== undefined && !(Array.isArray(explicitOrder) && explicitOrder.every((item) => typeof item === 'string'))) {
      throw new Error('response.header_order 须为字符串数组')
    }
    input.response = {
      url: optionalString(response, 'url', 'response'),
      status: optionalNumber(response, 'status', 'response'),
      headers,
      header_order: (explicitOrder as string[] | undefined) ?? order,
      body: optionalString(response, 'body', 'response'),
      raw: optionalString(response, 'raw', 'response'),
      encoding: encoding as 'base64' | undefined,
      latency: optionalNumber(response, 'latency', 'response'),
      icon_hash: optionalString(response, 'icon_hash', 'response'),
      tls_version: optionalString(response, 'tls_version', 'response'),
      cipher_suite: optionalString(response, 'cipher_suite', 'response'),
      ja3s: optionalString(response, 'ja3s', 'response'),
      jarm: optionalString(response, 'jarm', 'response'),
    }
  }
  if (Object.keys(rest).length) input.variables = rest
  return input
}

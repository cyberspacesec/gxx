/**
 * 指纹管理的分类、筛选与统计。数据来自 /api/v1/library/list（SDK 读取的规则元数据），
 * 这里只做纯计算，便于单元测试。
 */
import type { RuleFile } from '@/types/api'
import { PRODUCT_ASSURANCES, PRODUCT_CATEGORIES, PRODUCT_IDENTITIES } from '@/utils/fingerHints'

export type GroupBy = 'vendor' | 'product' | 'category' | 'tag' | 'author' | 'transport' | 'identity' | 'assurance' | 'status' | 'folder'
export type FileStatus = 'error' | 'warning' | 'ok'
export type StatusFilter = 'all' | FileStatus

export const GROUP_BY_OPTIONS: { value: GroupBy; label: string }[] = [
  { value: 'vendor', label: '厂商' },
  { value: 'product', label: '产品' },
  { value: 'category', label: '产品分类' },
  { value: 'tag', label: '标签' },
  { value: 'author', label: '作者' },
  { value: 'transport', label: '请求类型' },
  { value: 'identity', label: '身份' },
  { value: 'assurance', label: '可信度' },
  { value: 'status', label: '校验状态' },
  { value: 'folder', label: '目录' },
]

export const STATUS_LABELS: Record<FileStatus, string> = {
  error: '无法加载或求值',
  warning: '不符合标准格式',
  ok: '符合标准格式',
}

/** 未填写某项时的分组，排在最后。 */
export const UNSET_GROUP = '__unset__'
/** 规则无法加载、没有元数据时的分组，排在最后。 */
export const BROKEN_GROUP = '__broken__'

const UNSET_LABELS: Partial<Record<GroupBy, string>> = {
  vendor: '未填写厂商',
  product: '未声明产品',
  category: '未声明产品',
  tag: '无标签',
  author: '未填写作者',
  identity: '未声明产品',
  assurance: '未声明产品',
}

export interface RuleGroup {
  key: string
  label: string
  files: RuleFile[]
}

/** 文件的校验状态：有错误为 error，只有格式提示为 warning，否则为 ok。 */
export function fileStatus(file: RuleFile): FileStatus {
  if (file.errors.length || !file.rule) return 'error'
  return file.warnings.length ? 'warning' : 'ok'
}

function optionLabel(options: { value: string; label: string }[], value: string): string {
  return options.find((o) => o.value === value)?.label ?? value
}

/** 返回文件在 by 维度下所属的分组键（标签可能有多个）。 */
export function groupKeys(file: RuleFile, by: GroupBy): string[] {
  if (by === 'status') return [fileStatus(file)]
  if (by === 'folder') {
    const index = file.relPath.lastIndexOf('/')
    return [index > 0 ? file.relPath.slice(0, index) : '.']
  }
  const rule = file.rule
  if (!rule) return [BROKEN_GROUP]
  const product = rule.product
  const value = (text: string | undefined) => [text?.trim() || UNSET_GROUP]
  switch (by) {
    case 'vendor':
      return value(product?.vendor)
    case 'product':
      return value(product?.id)
    case 'category':
      return value(product?.category)
    case 'tag':
      return rule.tags?.length ? [...new Set(rule.tags.map((t) => t.trim().toLowerCase()).filter(Boolean))] : [UNSET_GROUP]
    case 'author':
      return value(rule.author)
    case 'transport':
      return value(rule.transport)
    case 'identity':
      return value(product?.identity)
    case 'assurance':
      return value(product?.assurance)
  }
}

/** 分组的显示名称。 */
export function groupLabel(key: string, by: GroupBy, files: RuleFile[]): string {
  if (key === BROKEN_GROUP) return '无法加载的文件'
  if (key === UNSET_GROUP) return UNSET_LABELS[by] ?? '未填写'

  switch (by) {
    case 'status':
      return STATUS_LABELS[key as FileStatus]
    case 'folder':
      return key === '.' ? '根目录' : key
    case 'product': {
      const name = files.find((f) => f.rule?.product?.id === key)?.rule?.product?.name
      return name ? `${name} · ${key}` : key
    }
    case 'category':
      return optionLabel(PRODUCT_CATEGORIES, key)
    case 'identity':
      return optionLabel(PRODUCT_IDENTITIES, key)
    case 'assurance':
      return optionLabel(PRODUCT_ASSURANCES, key)
    case 'transport':
      return key === 'mixed' ? '混合（HTTP + TCP/UDP）' : key.toUpperCase()
    default:
      return key
  }
}

const STATUS_ORDER: Record<string, number> = { error: 0, warning: 1, ok: 2 }

/** 按 by 维度分组；组内按规则名称排序，未填写与无法加载的分组排在最后。 */
export function groupFiles(files: RuleFile[], by: GroupBy): RuleGroup[] {
  const groups = new Map<string, RuleFile[]>()
  for (const file of files) {
    for (const key of groupKeys(file, by)) {
      const list = groups.get(key)
      if (list) list.push(file)
      else groups.set(key, [file])
    }
  }
  const result = [...groups.entries()].map(([key, list]) => ({
    key,
    label: groupLabel(key, by, list),
    files: [...list].sort((a, b) => displayName(a).localeCompare(displayName(b), 'zh-CN')),
  }))
  return result.sort((a, b) => {
    if (by === 'status') return STATUS_ORDER[a.key] - STATUS_ORDER[b.key]
    // 目录按路径排序，根目录在前。
    if (by === 'folder') return Number(b.key === '.') - Number(a.key === '.') || a.key.localeCompare(b.key)
    const special = (key: string) => (key === UNSET_GROUP ? 1 : key === BROKEN_GROUP ? 2 : 0)
    return special(a.key) - special(b.key) || a.label.localeCompare(b.label, 'zh-CN')
  })
}

/** 列表中显示的规则名称：规则名称，没有时用文件名。 */
export function displayName(file: RuleFile): string {
  return file.rule?.name?.trim() || file.name
}

/** 按关键字与状态筛选：关键字匹配路径、规则标识与名称、产品、厂商、标签与作者，不区分大小写。 */
export function filterFiles(files: RuleFile[], query: string, status: StatusFilter): RuleFile[] {
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean)
  return files.filter((file) => {
    if (status !== 'all' && fileStatus(file) !== status) return false
    if (!words.length) return true
    const rule = file.rule
    const haystack = [
      file.relPath,
      rule?.id,
      rule?.name,
      rule?.author,
      rule?.product?.id,
      rule?.product?.name,
      rule?.product?.vendor,
      ...(rule?.product?.aliases ?? []),
      ...(rule?.tags ?? []),
    ]
      .filter(Boolean)
      .join('\n')
      .toLowerCase()
    return words.every((word) => haystack.includes(word))
  })
}

export interface CatalogStats {
  total: number
  error: number
  warning: number
  ok: number
  vendors: number
  products: number
}

/** 统计文件数、各状态数，以及不同厂商与产品的数量。 */
export function catalogStats(files: RuleFile[]): CatalogStats {
  const stats: CatalogStats = { total: files.length, error: 0, warning: 0, ok: 0, vendors: 0, products: 0 }
  const vendors = new Set<string>()
  const products = new Set<string>()
  for (const file of files) {
    stats[fileStatus(file)]++
    const product = file.rule?.product
    if (product?.vendor) vendors.add(product.vendor)
    if (product?.id) products.add(product.id)
  }
  stats.vendors = vendors.size
  stats.products = products.size
  return stats
}

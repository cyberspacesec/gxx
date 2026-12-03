import { postJSON, type RequestOptions } from './client'
import type { EvaluateCELInput, EvaluateCELOutput } from '@/types/api'

/** 在给定变量上求值 CEL 表达式（CEL 调试面板）。 */
export function evaluateCEL(input: EvaluateCELInput, options?: RequestOptions) {
  return postJSON<EvaluateCELInput, EvaluateCELOutput>('/api/v1/cel/evaluate', input, options)
}

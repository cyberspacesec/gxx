import { postJSON, type RequestOptions } from './client'
import type { ValidateYAMLInput, ValidateYAMLOutput } from '@/types/api'

/** 用 SDK 严格校验指纹规则，返回错误与标准格式提示（带字段路径与行列号）。 */
export function validateYAML(content: string, options?: RequestOptions) {
  return postJSON<ValidateYAMLInput, ValidateYAMLOutput>('/api/v1/yaml/validate', { content }, options)
}

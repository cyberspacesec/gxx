import { postJSON, type RequestOptions } from './client'
import type { RunFingerprintInput, RunFingerprintOutput } from '@/types/api'

/** 用 SDK 对目标运行一条指纹规则，返回每条子规则的结果、证据、输出与全部交换记录。 */
export function runFingerprint(input: RunFingerprintInput, options?: RequestOptions) {
  return postJSON<RunFingerprintInput, RunFingerprintOutput>('/api/v1/finger/run', input, options)
}

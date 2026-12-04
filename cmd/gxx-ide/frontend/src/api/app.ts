import { getJSON, type RequestOptions } from './client'
import type { HealthOutput } from '@/types/api'

/** 后端状态与当前运行的 GXX IDE 版本。 */
export function health(options?: RequestOptions) {
  return getJSON<HealthOutput>('/healthz', undefined, options)
}

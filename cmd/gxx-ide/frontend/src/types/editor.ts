/** 编辑器中的一处标记（校验诊断），行列从 1 开始，line 为 0 时标在第一行。 */
export interface EditorMarker {
  line: number
  column: number
  message: string
  severity: 'error' | 'warning'
}

import type { Diagnostic } from '@/types/api'
import type { EditorMarker } from '@/types/editor'

/**
 * 诊断的可读说明：CEL 编译错误去掉 `ERROR: <input>:行:列:` 前缀，保留错误位置的指示行。
 */
export function describeDiagnostic(d: Diagnostic): string {
  return d.message.replace(/ERROR: <input>:\d+:\d+: /g, '')
}

/** 把校验结果转为编辑器标记。 */
export function diagnosticMarkers(errors: Diagnostic[], warnings: Diagnostic[]): EditorMarker[] {
  return [
    ...errors.map((d) => ({ line: d.line, column: d.column, message: describeDiagnostic(d), severity: 'error' as const })),
    ...warnings.map((d) => ({ line: d.line, column: d.column, message: describeDiagnostic(d), severity: 'warning' as const })),
  ]
}

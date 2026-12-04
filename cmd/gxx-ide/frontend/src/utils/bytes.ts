/**
 * 响应正文的字节视图：请求测试的正文以文本（UTF-8）或 Base64（二进制）传输，十六进制与 Base64
 * 视图都按原始字节计算，不按 JavaScript 字符串的 UTF-16 码元。
 */

/** 正文的原始字节：Base64 正文解码，文本正文按 UTF-8 编码。Base64 无效时返回 null。 */
export function bodyBytes(body: string, isBase64: boolean): Uint8Array | null {
  if (!isBase64) return new TextEncoder().encode(body)
  let binary: string
  try {
    binary = atob(body)
  } catch {
    return null
  }
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

/** 每行 16 字节的十六进制转储：偏移、字节与可打印 ASCII。 */
export function hexDump(bytes: Uint8Array): string {
  const lines: string[] = []
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const chunk = bytes.subarray(offset, offset + 16)
    const hex = Array.from(chunk, (b) => b.toString(16).padStart(2, '0')).join(' ')
    const ascii = Array.from(chunk, (b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.')).join('')
    lines.push(`${offset.toString(16).padStart(8, '0')}  ${hex.padEnd(47)}  |${ascii}|`)
  }
  return lines.join('\n')
}

/** 字节的 Base64 编码。 */
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000))
  }
  return btoa(binary)
}

/** 按 UTF-8 解码，无效的字节显示为替换字符。 */
export function utf8Text(bytes: Uint8Array): string {
  return new TextDecoder('utf-8').decode(bytes)
}

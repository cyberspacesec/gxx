import { test } from 'node:test'
import assert from 'node:assert/strict'
import { loadModule } from './helpers/load-ts.mjs'

const { bodyBytes, bytesToBase64, hexDump, utf8Text } = await loadModule('utils/bytes')

test('文本正文按 UTF-8 字节显示十六进制，中文不按 UTF-16 码元', () => {
  const bytes = bodyBytes('<t>测试</t>', false)
  assert.deepEqual(Array.from(bytes.subarray(3, 9)), [0xe6, 0xb5, 0x8b, 0xe8, 0xaf, 0x95])
  const dump = hexDump(bytes)
  assert.equal(dump, '00000000  3c 74 3e e6 b5 8b e8 af 95 3c 2f 74 3e           |<t>......</t>|')
  assert.equal(bytesToBase64(bytes), Buffer.from('<t>测试</t>').toString('base64'))
  assert.equal(utf8Text(bytes), '<t>测试</t>')
})

test('Base64 正文还原为原始字节，无效时返回 null', () => {
  const bytes = bodyBytes(Buffer.from([0, 1, 0xff, 0x41]).toString('base64'), true)
  assert.deepEqual(Array.from(bytes), [0, 1, 0xff, 0x41])
  assert.equal(hexDump(bytes), `00000000  ${'00 01 ff 41'.padEnd(47)}  |...A|`)
  assert.equal(bodyBytes('!!', true), null)
  assert.equal(hexDump(new Uint8Array(0)), '')
})

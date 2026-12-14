import assert from 'node:assert/strict'
import { test } from 'node:test'
import { loadModule } from './helpers/load-ts.mjs'

const { groupFiles, filterFiles, catalogStats, fileStatus, groupKeys, UNSET_GROUP, BROKEN_GROUP } = await loadModule('utils/ruleCatalog')
const { celInput, evidenceText, exchangeVariables, exchangeSummary, usesIconHash, iconHashNote, redirectSummary, evidenceActual, techLabel, formatBytes } = await loadModule('utils/exchange')

function rule(relPath, { id, name, vendor, productId, productName, category = 'application', tags = [], author = 'tester', transport = 'http' } = {}, diagnostics = {}) {
  return {
    path: `/lib/${relPath}`,
    relPath,
    name: relPath.split('/').pop(),
    sizeBytes: 1,
    modifiedAt: '',
    rule: id === undefined ? null : {
      id,
      name,
      author,
      tags,
      verified: null,
      transport,
      subRules: ['r0'],
      expression: 'r0()',
      product: productId ? { id: productId, name: productName, vendor, category, identity: 'product', assurance: 'inferred' } : undefined,
    },
    errors: diagnostics.errors ?? [],
    warnings: diagnostics.warnings ?? [],
  }
}

const files = [
  rule('application/weaver-e-cology.yaml', { id: 'weaver-e-cology', name: '泛微 e-cology', vendor: '泛微网络', productId: 'weaver.e-cology', productName: 'e-cology', tags: ['oa'] }),
  rule('application/weaver-e-cology-login.yaml', { id: 'weaver-e-cology-login', name: '泛微 e-cology 登录页', vendor: '泛微网络', productId: 'weaver.e-cology', productName: 'e-cology', tags: ['oa', 'login'] }),
  rule('web-server/nginx.yaml', { id: 'nginx', name: 'Nginx', vendor: 'F5', productId: 'nginx.nginx', productName: 'nginx', category: 'web-server' }),
  rule('custom/no-product.yaml', { id: 'no-product', name: '未声明产品' }, { warnings: [{ code: 'missing-product', message: 'x', line: 1, column: 1 }] }),
  rule('broken.yaml', undefined, { errors: [{ code: 'yaml', message: 'bad', line: 1, column: 1 }] }),
]

test('按厂商分组，未填写与无法加载的分组排在最后', () => {
  const groups = groupFiles(files, 'vendor')
  const vendors = ['F5', '泛微网络'].sort((a, b) => a.localeCompare(b, 'zh-CN'))
  assert.deepEqual(groups.map((g) => g.key), [...vendors, UNSET_GROUP, BROKEN_GROUP])
  assert.deepEqual(groups.find((g) => g.key === '泛微网络').files.map((f) => f.rule.id), ['weaver-e-cology', 'weaver-e-cology-login'])
  assert.equal(groups[3].label, '无法加载的文件')
})

test('按产品分组显示产品名称与标识，按标签分组时一条规则可以属于多个组', () => {
  const products = groupFiles(files, 'product')
  assert.equal(products.find((g) => g.key === 'weaver.e-cology').label, 'e-cology · weaver.e-cology')
  assert.equal(products.find((g) => g.key === UNSET_GROUP).label, '未声明产品')
  const tags = groupFiles(files, 'tag')
  assert.equal(tags.find((g) => g.key === 'oa').files.length, 2)
  assert.equal(tags.find((g) => g.key === 'login').files.length, 1)
  assert.deepEqual(groupKeys(files[2], 'category'), ['web-server'])
  assert.equal(groupFiles(files, 'category').find((g) => g.key === 'web-server').label, 'web-server Web 服务器')
})

test('按目录与校验状态分组', () => {
  assert.deepEqual(groupFiles(files, 'folder').map((g) => g.label), ['根目录', 'application', 'custom', 'web-server'])
  assert.deepEqual(groupFiles(files, 'status').map((g) => g.key), ['error', 'warning', 'ok'])
  assert.equal(fileStatus(files[4]), 'error')
  assert.equal(fileStatus(files[3]), 'warning')
  assert.equal(fileStatus(files[0]), 'ok')
})

test('搜索匹配标识、名称、厂商与标签，多个关键字同时满足', () => {
  assert.equal(filterFiles(files, '泛微', 'all').length, 2)
  assert.equal(filterFiles(files, 'LOGIN', 'all').length, 1)
  assert.equal(filterFiles(files, 'weaver oa', 'all').length, 2)
  assert.equal(filterFiles(files, 'nginx f5', 'all').length, 1)
  assert.equal(filterFiles(files, '', 'warning').length, 1)
  assert.equal(filterFiles(files, 'weaver', 'error').length, 0)
})

test('统计各状态与不同厂商、产品的数量', () => {
  assert.deepEqual(catalogStats(files), { total: 5, error: 1, warning: 1, ok: 3, vendors: 2, products: 2 })
})

test('交换记录转为 CEL 调试变量', () => {
  const ex = {
    sequence: 3,
    kind: 'http',
    method: 'POST',
    url: 'https://example.com:8443/login?a=1',
    statusCode: 200,
    latencyMs: 12,
    requestRaw: 'POST /login?a=1 HTTP/1.1\r\nHost: example.com:8443\r\nUser-Agent: gxx\r\n\r\nuser=admin',
    responseRaw: 'HTTP/1.1 200 OK\r\nServer: nginx\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n<html>hi</html>',
    bodyBytes: 15,
  }
  const { request, response } = exchangeVariables(ex)
  assert.deepEqual(response, {
    url: 'https://example.com:8443/login?a=1',
    status: 200,
    headers: { Server: 'nginx', 'Set-Cookie': ['a=1', 'b=2'] },
    body: '<html>hi</html>',
    latency: 12,
  })
  assert.deepEqual(request, { url: ex.url, method: 'POST', headers: { 'User-Agent': 'gxx' }, body: 'user=admin' })
  assert.equal(exchangeSummary(ex), 'POST /login?a=1 · 200 · 12ms')
  const tcp = { sequence: 4, kind: 'tcp', url: 'tcp://127.0.0.1:22', latencyMs: 3, cached: true, requestRaw: '', responseRaw: 'SSH-2.0', bodyBytes: 7 }
  assert.deepEqual(exchangeVariables(tcp), { response: { raw: 'SSH-2.0' } })
  assert.equal(exchangeSummary(tcp), 'TCP 127.0.0.1:22 · 复用响应')
  // 图标常在其他主机上，显示完整地址。
  const icon = { sequence: 5, kind: 'icon', method: 'GET', url: 'https://cdn.example.com/webmail/favicon.ico', statusCode: 200, latencyMs: 8, requestRaw: 'GET', responseRaw: 'x', bodyBytes: 1 }
  assert.equal(exchangeSummary(icon), '图标 GET https://cdn.example.com/webmail/favicon.ico · 200 · 8ms')
  assert.equal(usesIconHash('response.icon_hash == "-1765442030"'), true)
  assert.equal(usesIconHash('response.body.bcontains(b"icon_hashes")'), false)
  const binary = { ...tcp, responseRaw: '00000000  00 01 ff', responseBodyBase64: 'AAH/' }
  assert.deepEqual(exchangeVariables(binary), { response: { raw: 'AAH/', encoding: 'base64' } })
  // 规则求值时引擎计算的字段（图标哈希、TLS 信息）带入 CEL 调试的变量，与规则看到的相同。
  const page = { ...ex, responseFields: { icon_hash: '-1765442030', tls_version: 'TLS 1.3' } }
  const fields = exchangeVariables(page).response
  assert.equal(fields.icon_hash, '-1765442030')
  assert.equal(fields.tls_version, 'TLS 1.3')
  const fieldsInput = celInput('response.icon_hash == "-1765442030"', exchangeVariables(page))
  assert.equal(fieldsInput.response.icon_hash, '-1765442030')
  assert.equal(fieldsInput.response.tls_version, 'TLS 1.3')
})

test('图标哈希与跳转链的说明', () => {
  assert.match(iconHashNote(''), /不计算图标/)
  assert.match(iconHashNote('0'), /没有取到可用的图标/)
  assert.equal(iconHashNote('123'), 'response.icon_hash 为 "123"。')
  assert.match(iconHashNote(undefined), /没有记录/)
  assert.equal(redirectSummary({ type: 'http', status: 302, from: 'http://a/', to: 'https://a/', followed: true }), 'HTTP 跳转 302：http://a/ → https://a/')
  assert.equal(redirectSummary({ type: 'javascript', status: 200, from: 'https://a/', to: 'https://a/login', followed: true }), '脚本跳转：https://a/ → https://a/login')
  assert.equal(redirectSummary({ type: 'refresh', from: 'https://a/', to: 'https://b/', followed: false }), 'Refresh 跳转：https://a/ → https://b/（指向其他资产，没有跟随）')
})

test('调试变量转为求值入参：响应头为多值形式并按每行一项给出顺序，其他键是 set 变量', () => {
  const input = celInput('response.status == 200', {
    response: { url: 'http://a/', status: 200, headers: { 'X-B': '2', 'Set-Cookie': ['a=1', 'b=2'] }, body: 'hi', latency: 5 },
    request: { url: 'http://a/', method: 'GET' },
    domain: 'a',
    n: 5,
  })
  assert.deepEqual(input.response.headers, { 'X-B': ['2'], 'Set-Cookie': ['a=1', 'b=2'] })
  assert.deepEqual(input.response.header_order, ['X-B', 'Set-Cookie', 'Set-Cookie'])
  assert.equal(input.response.status, 200)
  assert.deepEqual(input.request, { url: 'http://a/', method: 'GET', headers: undefined, body: undefined })
  assert.deepEqual(input.variables, { domain: 'a', n: 5 })
  assert.equal(celInput('true', {}).response, undefined)
  assert.throws(() => celInput('true', { response: { status: '200' } }), /response.status 须为数字/)
  assert.throws(() => celInput('true', { response: { headers: { A: 1 } } }), /须为字符串或字符串数组/)
  assert.throws(() => celInput('true', { response: { encoding: 'hex' } }), /只支持 base64/)
  assert.throws(() => celInput('true', { request: 'x' }), /request 须为对象/)
})

test('二进制证据片段解码后显示，不可打印的字节写成 \\xNN', () => {
  const snippet = Buffer.from([...Buffer.from('SSH-2.0'), 0x00, 0x01, 0xff]).toString('base64')
  assert.equal(evidenceText({ expression: 'x', matched: true, snippet, encoding: 'base64' }), 'SSH-2.0\\x00\\x01\\xff')
  assert.equal(evidenceText({ expression: 'x', matched: true, snippet: 'text', encoding: 'utf-8' }), 'text')
  assert.equal(evidenceText({ expression: 'x', matched: false }), '')
})

test('证据显示字段的实际值：不成立时看到实际是多少，成立且有命中片段时不重复', () => {
  assert.equal(evidenceActual({ expression: 'response.icon_hash == "-1765442030"', field: 'response.icon_hash', matched: false, value: '' }), '实际值：""（这个响应不计算图标）')
  assert.equal(evidenceActual({ expression: 'response.icon_hash == "1"', field: 'response.icon_hash', matched: false, value: '0' }), '实际值："0"（没有取到可用的图标：页面没有图标，或图标请求失败、超时）')
  assert.equal(evidenceActual({ expression: 'response.status == 200', field: 'response.status', matched: false, value: '404' }), '实际值："404"')
  assert.equal(evidenceActual({ expression: 'response.headers["x-a"] == "1"', field: 'response.headers.x-a', matched: false }), '实际：没有 x-a 头')
  assert.equal(evidenceActual({ expression: 'response.body.bcontains(b"x")', field: 'response.body', matched: false }), '')
  assert.equal(evidenceActual({ expression: 'response.icon_hash == "1"', field: 'response.icon_hash', matched: true, snippet: '1', value: '1' }), '')
  assert.equal(techLabel('web_servers'), 'Web 服务器')
  assert.equal(techLabel('unknown_key'), 'unknown_key')
  assert.equal(formatBytes(512), '512 字节')
  assert.equal(formatBytes(1536), '1.5 KiB')
  assert.equal(formatBytes(2 * 1024 * 1024), '2 MiB')
})


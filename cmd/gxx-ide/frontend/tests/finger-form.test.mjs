import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parse } from 'yaml'
import { loadModule } from './helpers/load-ts.mjs'

const { yamlToForm, formToYaml, defaultFingerForm, buildSavePath, importRule, findLegacySyntax, parseMatchers, normalizeExpression } =
  await loadModule('utils/fingerForm')

test('只生成引擎实现的 http、tcp、udp 请求类型，旧的 ssl 类型给出提示', () => {
  const legacy = `id: legacy
info:
  name: legacy
  severity: high
rules:
  r0:
    request:
      type: ssl
      host: "{{hostname}}:8443"
      data: "ping"
    expression: response.raw.bcontains(b"pong")
expression: r0()
`
  const request = parse(formToYaml(yamlToForm(legacy))).rules.r0.request
  assert.equal(request.type, 'tcp')
  assert.equal(request.host, '{{hostname}}:8443')
  const notices = findLegacySyntax(legacy)
  assert.equal(notices.length, 2)
  assert.match(notices[0], /info\.severity/)
  assert.match(notices[1], /r0.*ssl.*ssl:\/\//)
  assert.deepEqual(findLegacySyntax('id: modern\nrules:\n  r0:\n    request:\n      type: UDP\n'), [])
})

test('规则格式不再包含的漏洞模板字段、transport 与 payloads 载入时删除', () => {
  const source = `id: legacy-fields
transport: tcp
info:
  name: legacy
  severity: critical
  affected: "<= 1.0"
  solutions: upgrade
  classification:
    cve-id: CVE-2026-0001
  metadata:
    owner: team-a
payloads:
  continue: true
  payloads:
    set1:
      path: /admin
rules:
  r0:
    request:
      method: GET
      path: /
    expression: response.status == 200
expression: r0()
`
  const yaml = parse(formToYaml(yamlToForm(source)))
  assert.equal(yaml.transport, undefined)
  assert.equal(yaml.payloads, undefined)
  assert.deepEqual(Object.keys(yaml.info), ['name', 'author', 'metadata'])
  assert.deepEqual(yaml.info.metadata, { owner: 'team-a' })
  const notices = findLegacySyntax(source)
  assert.equal(notices.length, 2)
  assert.match(notices[0], /info\.severity、info\.affected、info\.solutions、info\.classification、transport/)
  assert.match(notices[1], /payloads/)
})

test('表单没有控件的字段在往返后保留', () => {
  const original = `id: keep-fields
info:
  name: keep
  author: tester
  verified: true
  metadata:
    owner: {team: a}
rules:
  r0:
    request:
      type: tcp
      host: "[{{hostname}}]:22"
      data: "0a"
      data-type: hex
      read-size: 4096
      read-timeout: 3
      read-idle: 500
    expression: response.raw.bcontains(b"SSH-")
    output:
      product_version: '"1.0"'
  r1:
    request:
      raw: |
        GET /admin HTTP/1.1
        Host: {{hostname}}
    expression: response.status == 200
expression: r0() || r1()
`
  const roundTrip = parse(formToYaml(yamlToForm(original)))
  assert.deepEqual(roundTrip.info.metadata, { owner: { team: 'a' } })
  assert.equal(roundTrip.info.verified, true)
  const request = roundTrip.rules.r0.request
  assert.equal(request['data-type'], 'hex')
  assert.equal(request['read-size'], 4096)
  assert.equal(request['read-timeout'], 3)
  assert.equal(request['read-idle'], 500)
  assert.deepEqual(roundTrip.rules.r0.output, { product_version: '"1.0"' })
  assert.match(roundTrip.rules.r1.request.raw, /^GET \/admin HTTP\/1\.1/)
  assert.equal(roundTrip.expression, 'r0() || r1()')
})

test('新建规则默认是 http 且不携带额外字段', () => {
  const yaml = parse(formToYaml(defaultFingerForm()))
  assert.deepEqual(yaml.rules.r0.request, { method: 'GET', path: '/' })
  assert.deepEqual(Object.keys(yaml.rules.r0), ['request', 'expression'])
})

const standardRule = `id: weaver-e-cology
info:
  name: 泛微 e-cology
  author: tester
  product:
    id: weaver.e-cology
    name: e-cology
    vendor: 泛微网络
    category: application
    identity: product
    assurance: verified
    tags: [oa]
    aliases: [泛微OA, ecology]
    references:
      - https://www.weaver.com.cn/
    custom-key: kept
  services:
    - protocol: ssh
      transport: tcp
      ports: [22, 2222]
  metadata:
    owner: {team: a}
rules:
  r0:
    request:
      method: GET
      path: /
    expression: response.body.ibcontains(b"ecology")
expression: r0()
`

test('产品、服务与附加元数据在表单往返后保留，字段按标准顺序写出', () => {
  const form = yamlToForm(standardRule)
  assert.equal(form.info.product.id, 'weaver.e-cology')
  assert.equal(form.info.product.aliases, '泛微OA\necology')
  assert.equal(form.info.services[0].ports, '22, 2222')
  const info = parse(formToYaml(form)).info
  assert.deepEqual(Object.keys(info.product), ['id', 'name', 'vendor', 'category', 'identity', 'assurance', 'tags', 'aliases', 'references', 'custom-key'])
  assert.deepEqual(info.product.aliases, ['泛微OA', 'ecology'])
  assert.deepEqual(info.product.references, ['https://www.weaver.com.cn/'])
  assert.deepEqual(info.services, [{ protocol: 'ssh', transport: 'tcp', ports: [22, 2222] }])
  assert.deepEqual(info.metadata, { owner: { team: 'a' } })
})

test('产品声明的可选项为空时不写出，列表文本按分隔符拆分', () => {
  const form = defaultFingerForm()
  form.info.product.id = 'acme.portal'
  form.info.product.name = 'Acme Portal'
  form.info.product.tags = 'oa, vpn，login'
  form.info.services.push({ protocol: '', transport: 'tcp', ports: '', extra: {} })
  const info = parse(formToYaml(form)).info
  assert.deepEqual(info.product, { id: 'acme.portal', name: 'Acme Portal', category: 'application', identity: 'product', assurance: 'inferred', tags: ['oa', 'vpn', 'login'] })
  assert.equal(info.services, undefined)
})

test('新建规则在填写产品前不写出 product，按产品分类保存为 .yaml', () => {
  const form = defaultFingerForm()
  assert.deepEqual([form.info.product.category, form.info.product.identity, form.info.product.assurance], ['application', 'product', 'inferred'])
  assert.equal(parse(formToYaml(form)).info.product, undefined)
  assert.equal(buildSavePath('/library/', 'acme-portal'), '/library/acme-portal.yaml')
  assert.equal(buildSavePath('/library', 'acme-portal', 'web-server'), '/library/web-server/acme-portal.yaml')
  assert.equal(buildSavePath('/library', 'a b/c', ''), '/library/a-b-c.yaml')
})

test('verified 区分未声明与 false', () => {
  assert.equal(defaultFingerForm().info.verified, null)
  assert.equal('verified' in parse(formToYaml(defaultFingerForm())).info, false)
  const declaredFalse = yamlToForm('id: a-b\ninfo:\n  name: a\n  verified: false\nrules: {}\n')
  assert.equal(declaredFalse.info.verified, false)
  assert.equal(parse(formToYaml(declaredFalse)).info.verified, false)
  const absent = yamlToForm('id: a-b\ninfo:\n  name: a\nrules: {}\n')
  assert.equal(absent.info.verified, null)
})

// 回归：可视化匹配器只认识部分写法，旧实现把认不全的表达式重新生成，打开再保存会丢条件。
test('打开再保存不改变子规则表达式', () => {
  const expressions = [
    'response.raw_header.ibcontains(b"Server: nginx") && response.body.ibcontains(b"welcome")',
    'response.status == 200 && (response.body.bcontains(b"a") || response.body.bcontains(b"b"))',
    'response.body.bcontains(b"a") && response.status == 200',
    '"server" in response.headers && response.headers["server"].contains("nginx")',
    'response.body.ibcontains(b"x\\x00") || response.icon_hash == "123"',
    'response.body.ibcontains(b"foo") || response.body.ibcontains(b"bar")',
    '"admin(?:istrator)?".bmatches(response.body)',
    'response.headers["server"].contains("Apache \\"2\\"")',
  ]
  for (const expression of expressions) {
    const yaml = `id: keep-expression\ninfo:\n  name: keep\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: '${expression.replace(/'/g, "''")}'\nexpression: r0()\n`
    const saved = parse(formToYaml(yamlToForm(yaml))).rules.r0.expression
    assert.equal(saved, expression, '原写法（含空白与括号）应原样保留')
    assert.equal(normalizeExpression(saved), normalizeExpression(expression), expression)
  }
})

test('修改匹配器后写出重新生成的表达式', () => {
  const form = yamlToForm('id: edit-matchers\ninfo:\n  name: m\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: response.body.ibcontains(b"foo")   ||   response.body.ibcontains(b"bar")\nexpression: r0()\n')
  assert.equal(form.rules[0].expressionMode, 'matchers')
  assert.equal(parse(formToYaml(form)).rules.r0.expression, 'response.body.ibcontains(b"foo")   ||   response.body.ibcontains(b"bar")')
  form.rules[0].matchers[1].value = 'baz'
  assert.equal(parse(formToYaml(form)).rules.r0.expression, '(response.body.ibcontains(b"foo") || response.body.ibcontains(b"baz"))')
})

test('可以完整还原的表达式使用可视化匹配器', () => {
  const or = parseMatchers('response.body.ibcontains(b"foo") || response.body.ibcontains(b"bar")')
  assert.equal(or.mode, 'matchers')
  assert.equal(or.logic, 'or')
  assert.deepEqual(or.matchers.map((m) => [m.part, m.type, m.value]), [['body', 'icontains', 'foo'], ['body', 'icontains', 'bar']])
  const mixed = parseMatchers('response.body.bcontains(b"a") && response.status == 200')
  assert.equal(mixed.mode, 'matchers')
  assert.deepEqual(mixed.matchers.map((m) => m.type), ['contains', 'status_eq'])
  assert.equal(parseMatchers('response.raw_header.ibcontains(b"x") && response.body.ibcontains(b"y")').mode, 'matchers')
  assert.equal(parseMatchers('response.status == 200 && (response.body.bcontains(b"a") || response.body.bcontains(b"b"))').mode, 'advanced')
  assert.equal(parseMatchers('response.body.size() > 10').mode, 'advanced')
})

test('剪贴板与本地文件只导入指纹规则 YAML', () => {
  const { form, notices } = importRule('id: clip-rule\ninfo:\n  name: clip\nrules:\n  r0:\n    request:\n      method: GET\n      path: /\n    expression: "true"\nexpression: r0()\n')
  assert.equal(form.id, 'clip-rule')
  assert.deepEqual(notices, [])
  assert.throws(() => importRule(''), /内容为空/)
  assert.throws(() => importRule('just some text'), /不是指纹规则/)
  assert.throws(() => importRule('- a\n- b\n'), /不是指纹规则/)
  assert.throws(() => importRule('id: [unclosed'), /YAML 解析失败/)
})

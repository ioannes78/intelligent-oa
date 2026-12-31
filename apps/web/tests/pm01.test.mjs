import assert from 'node:assert/strict'
import test from 'node:test'
import { createPm01Client } from '../src/identity/pm01.ts'

const token = 'synthetic-active'
const requestId = 'client-1'
const traceId = '11111111-0000-4000-8000-000000000001'
const appointment = {
  appointmentId: '11111111-0000-4000-8000-00000000000a',
  companyId: '11111111-0000-4000-8000-00000000000b',
  companyName: '合成公司',
  departmentId: '11111111-0000-4000-8000-00000000000c',
  departmentName: '合成部门',
  positionId: '11111111-0000-4000-8000-00000000000d',
  positionName: '合成岗位',
  primary: true,
}
const command = { appointmentId: appointment.appointmentId, expectedRowVersion: 0, idempotencyKey: 'switch-1' }
const profile = { appointments: [appointment], context: null, rowVersion: 0 }
const envelope = { requestId, traceId }
const headers = { 'Cache-Control': 'no-store', 'Content-Type': 'application/json' }
const response = (body, status = 200, additionalHeaders = {}) =>
  new Response(body, { status, headers: { ...headers, ...additionalHeaders } })
const success = (data = profile) => response(JSON.stringify({ ...envelope, data }))
const failure = (status, code, safeMessage, retryable) =>
  response(JSON.stringify({ ...envelope, error: { code, safeMessage, retryable } }), status)
const clientWith = makeResponse => createPm01Client(async () => makeResponse())

function checkTransport(init, accessToken = token) {
  assert.equal(init.mode, 'same-origin')
  assert.equal(init.redirect, 'error')
  assert.equal(init.cache, 'no-store')
  assert.equal(init.credentials, 'omit')
  assert.equal(init.referrerPolicy, 'no-referrer')
  assert.equal(init.headers.get('accept'), 'application/json')
  assert.equal(init.headers.get('authorization'), `Bearer ${accessToken}`)
  assert.equal(init.headers.has('cookie'), false)
  assert.equal(init.headers.has('x-trace-id'), false)
  assert.equal(init.headers.has('x-tenant-id'), false)
}

test('profile takes a fresh bearer per call; it sends no body or unrelated headers', async () => {
  let calls = 0
  const client = createPm01Client(async (path, init) => {
    assert.equal(path, '/api/v1/me')
    assert.equal(init.method, 'GET')
    assert.equal(init.body, undefined)
    assert.equal(init.headers.size ?? [...init.headers].length, ++calls === 1 ? 3 : 2)
    assert.equal(init.headers.get('x-request-id'), calls === 1 ? requestId : null)
    checkTransport(init, calls === 1 ? token : 'another-synthetic-token')
    return success({ ...profile, rowVersion: 17 })
  })
  assert.equal(calls, 0)
  for (const [value, options] of [[token, { requestId }], ['another-synthetic-token', undefined]]) {
    const result = await client.readProfile(value, options)
    assert.deepEqual(result, { ok: true, ...envelope, data: { ...profile, rowVersion: 17 } })
    assert.equal(JSON.stringify(result).includes(value), false)
  }
  assert.equal(calls, 2)
})

test('switch sends the quoted CAS version and caller-issued key, unchanged on explicit replay', async () => {
  const matching = { ...command, appointmentId: command.appointmentId.toUpperCase(),
    expectedRowVersion: Number.MAX_SAFE_INTEGER - 1, tenantId: 'not-a-wire-field' }
  let calls = 0
  const client = createPm01Client(async (path, init) => {
    calls++
    assert.equal(path, '/api/v1/me/context')
    assert.equal(init.method, 'POST')
    checkTransport(init)
    assert.equal(init.headers.get('content-type'), 'application/json')
    assert.equal(init.headers.get('x-request-id'), requestId)
    assert.equal(init.headers.get('idempotency-key'), command.idempotencyKey)
    assert.equal(init.headers.get('if-match'), '"9007199254740990"')
    assert.deepEqual(JSON.parse(init.body), { appointmentId: matching.appointmentId })
    return success({ context: appointment, rowVersion: Number.MAX_SAFE_INTEGER })
  })
  for (let i = 0; i < 2; i++) {
    assert.deepEqual(await client.switchContext(token, matching, { requestId }), {
      ok: true, ...envelope, data: { context: appointment, rowVersion: Number.MAX_SAFE_INTEGER },
    })
  }
  assert.equal(calls, 2)
})

test('bad inputs fail locally without leaking bytes or calling fetch', async () => {
  let calls = 0
  const client = createPm01Client(async () => { calls++; return success() })
  for (const value of ['', undefined, null, 'Bearer synthetic', 'a,b', token + '\r\n', token + '\u2028', 'x'.repeat(16385)]) {
    assert.equal((await client.readProfile(value)).error.kind, 'invalid-input')
  }
  for (const value of ['', requestId + '\n', requestId + '\u2029', 'x'.repeat(65), token]) {
    assert.equal((await client.readProfile(token, { requestId: value })).error.kind, 'invalid-input')
  }
  for (const input of [null, {}, { ...command, appointmentId: command.appointmentId + '\n' },
    { ...command, expectedRowVersion: -1 }, { ...command, expectedRowVersion: 0.5 },
    { ...command, expectedRowVersion: Number.MAX_SAFE_INTEGER + 1 }, { ...command, expectedRowVersion: '0' },
    { ...command, idempotencyKey: 'not valid' }, { ...command, idempotencyKey: token }]) {
    assert.equal((await client.switchContext(token, input)).error.kind, 'invalid-input')
  }
  assert.equal(calls, 0)
})

test('accepts only known PM-01 errors with the corresponding status, fixed text and retryability', async () => {
  const rows = [
    [400, 'INVALID_REQUEST', '请求格式不正确。', false], [401, 'AUTH_REQUIRED', '请重新登录。', false],
    [403, 'ACCESS_DENIED', '无权执行此操作。', false], [403, 'CONTEXT_INVALID', '当前任职上下文无效。', false],
    [409, 'VERSION_CONFLICT', '版本已变化，请刷新。', false], [409, 'POLICY_CONFLICT', '当前策略不允许完成操作。', false],
    [409, 'IDEMPOTENCY_CONFLICT', '该请求键已用于其他请求。', false],
    [503, 'DEPENDENCY_UNAVAILABLE', '所需服务暂不可用。', true], [503, 'AUDIT_UNAVAILABLE', '操作暂不可用。', true],
  ]
  for (const [status, code, message, retryable] of rows) {
    let sends = 0
    const client = clientWith(() => { sends++; return failure(status, code, message, retryable) })
    assert.deepEqual(await client.switchContext(token, command), {
      ok: false, error: { kind: 'server', ...envelope, status, code, message, retryable },
    })
    assert.equal(sends, 1)
  }
  const variations = [
    [503, 'AUTH_REQUIRED', '请重新登录。', false], [401, 'AUTH_REQUIRED', '请重新登录。', true],
    [401, 'AUTH_REQUIRED', token, false], [401, '__proto__', token, false], [409, 'SOD_VIOLATION', '该操作不满足职责分离要求。', false],
  ]
  for (const args of variations) {
    const result = await clientWith(() => failure(...args)).readProfile(token)
    assert.equal(result.error.kind, 'invalid-response')
    assert.equal(JSON.stringify(result).includes(token), false)
  }
  assert.equal((await clientWith(() => failure(...rows[4])).readProfile(token)).error.kind, 'invalid-response')
})

test('validates action-specific shape, appointment/version, and request correlation', async () => {
  assert.equal((await clientWith(() => success({ ...profile, context: appointment, rowVersion: 1 })).readProfile(token)).ok, true)
  for (const invalid of [
    { ...profile, permissions: ['context.switch'] }, { ...profile, rowVersion: '0' },
    { ...profile, rowVersion: Number.MAX_SAFE_INTEGER + 1 }, { ...profile, context: appointment },
    { ...profile, context: { ...appointment, companyName: 'other' }, rowVersion: 1 },
    { ...profile, appointments: [{ ...appointment, positionName: '🙂'.repeat(101) }] },
    { ...profile, appointments: [appointment, { ...appointment, appointmentId: appointment.appointmentId.toUpperCase() }] },
    { ...profile, appointments: Array.from({ length: 101 }, () => appointment) },
    { ...profile, appointments: [{ ...appointment, companyName: `prefix ${token}` }] },
    { ...profile, appointments: [{ ...appointment, token }] },
  ]) {
    assert.equal((await clientWith(() => success(invalid)).readProfile(token)).error.kind, 'invalid-response')
  }
  for (const invalid of [profile, { context: null, rowVersion: 1 },
    { context: appointment, rowVersion: 0 }, { context: appointment, rowVersion: 2 },
    { context: { ...appointment, appointmentId: traceId }, rowVersion: 1 }]) {
    assert.equal((await clientWith(() => success(invalid)).switchContext(token, command)).error.kind, 'invalid-response')
  }
  assert.equal((await clientWith(() => success()).readProfile(token, { requestId: 'not-the-echo' })).error.kind, 'invalid-response')
  const echoed = clientWith(() => response(JSON.stringify({ ...envelope, requestId: token, data: profile })))
  assert.equal((await echoed.readProfile(token)).error.kind, 'invalid-response')
})

test('limits profile, switch and error streams and rejects wrong response media/status/redirect', async () => {
  for (const [status, bytes] of [[200, 640 * 1024], [403, 4 * 1024]]) {
    let cancelled = false
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array(bytes))
        controller.enqueue(new Uint8Array(1))
      },
      cancel() { cancelled = true },
    })
    assert.equal((await clientWith(() => response(stream, status)).readProfile(token)).error.kind, 'invalid-response')
    assert.equal(cancelled, true)
  }
  assert.equal((await clientWith(() => response(' '.repeat(8193))).switchContext(token, command)).error.kind, 'invalid-response')
  const body = JSON.stringify({ ...envelope, data: profile })
  const oversizeLength = () => response(body, 200, { 'Content-Length': '900000' })
  const redirected = () => Object.defineProperty(success(), 'redirected', { value: true })
  const wrongPath = () => Object.defineProperty(success(), 'url', { value: 'https://example.invalid/wrong' })
  for (const make of [oversizeLength, redirected, wrongPath, () => Response.redirect('https://example.invalid'),
    () => response(body, 202), () => response(body, 404), () => response('<html>', 200, { 'Content-Type': 'text/html' }),
    () => response(body, 200, { 'Content-Type': 'application/json; charset=iso-8859-1' }),
    () => response(body, 200, { 'Cache-Control': 'public' })]) {
    assert.equal((await clientWith(make).readProfile(token)).error.kind, 'invalid-response')
  }
  assert.equal((await clientWith(() => response(body, 200, { 'Content-Type': 'Application/JSON; charset="UTF-8"' }))
    .readProfile(token)).ok, true)
})

test('rejects malformed UTF-8, duplicate JSON members, fractional versions and trailing JSON', async () => {
  const body = JSON.stringify({ ...envelope, data: profile })
  const invalid = [
    new Uint8Array([0xc0, 0xaf]), body + '{}', '[{ "nest": [[[[]]]] }]',
    body.replace('"rowVersion":0', '"rowVersion":1.00000000000000000000001'),
    body.replace('"rowVersion":0', '"rowVersion":0,"row\\u0056ersion":0'),
    body.replace('"positionName":', '"positionName":"duplicate","positionName":'),
  ]
  for (const value of invalid) {
    assert.equal((await clientWith(() => response(value)).readProfile(token)).error.kind, 'invalid-response')
  }
  assert.equal((await clientWith(() => success({ ...profile, appointments: [{ ...appointment,
    companyName: '🙂'.repeat(200), departmentName: '[{"nested"}] \\" \\' }] })).readProfile(token)).ok, true)
})

test('abort and network failures never expose causes, and abort also cancels an open body', async () => {
  const abort = new AbortController()
  let opened
  const open = new Promise(resolve => { opened = resolve })
  let cancelled = false
  let sends = 0
  const client = clientWith(() => {
    sends++
    return response(new ReadableStream({ pull() { opened() }, cancel() { cancelled = true } }, { highWaterMark: 0 }))
  })
  const pending = client.readProfile(token, { signal: abort.signal })
  await open
  abort.abort(new Error(token))
  const result = await pending
  assert.equal(result.error.kind, 'cancelled')
  assert.equal(JSON.stringify(result).includes(token), false)
  assert.equal(cancelled, true)
  assert.equal((await client.readProfile(token, { signal: abort.signal })).error.kind, 'cancelled')
  assert.equal(sends, 1)
  const bad = await clientWith(() => { throw new Error(token) }).readProfile(token)
  assert.equal(bad.error.kind, 'network')
  assert.equal(JSON.stringify(bad).includes(token), false)
})

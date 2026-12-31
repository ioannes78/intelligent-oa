import assert from 'node:assert/strict'
import test from 'node:test'
import { createPm01WebSessionClient } from '../src/identity/pm01-web-session.ts'

const origin = 'https://oa.example.test:8443'
const sessionUrl = `${origin}/oidc/pm01/session`
const logoutUrl = `${origin}/oidc/pm01/logout`
const binding = { sessionMarker: '1234567890abcdef1234567890abcdef', csrfToken: 'synthetic_csrf-123' }
const data = { expiresAtMs: 2_000_000_000_000, ...binding }
const envelope = { requestId: 'server-request-1', traceId: '11111111-0000-4000-8000-000000000001', data, meta: {} }
const wire = JSON.stringify(envelope)
const headers = { 'Cache-Control': 'no-store', 'Content-Type': 'application/json' }
const unavailable = { ok: false, error: { kind: 'unavailable', message: '暂时无法确认会话操作。' } }
const auth = { ok: false, error: { kind: 'auth', message: '请重新登录。' } }

function fixture(t, fetcher) {
  globalThis.location = { origin, href: `${origin}/not-an-api?ignored` }
  t.after(() => { delete globalThis.location })
  return createPm01WebSessionClient(fetcher)
}

function json(body = wire, init = {}) {
  return new Response(body, { headers, ...init })
}

function noContent(init = {}) {
  return new Response(null, { status: 204, headers: { 'Cache-Control': 'no-store' }, ...init })
}

function identify(response, props) {
  for (const [field, value] of Object.entries(props)) Object.defineProperty(response, field, { value })
  return response
}

function assertStrictRequest(init, requestHeaders) {
  assert.deepEqual([...init.headers], requestHeaders)
  assert.equal(Object.hasOwn(init, 'body'), false)
  assert.equal(init.mode, 'same-origin')
  assert.equal(init.credentials, 'same-origin')
  assert.equal(init.cache, 'no-store')
  assert.equal(init.redirect, 'error')
  assert.equal(init.referrerPolicy, 'no-referrer')
  assert.ok(init.signal instanceof AbortSignal)
}

test('browser GET resolves the fixed HTTPS endpoint and projects only safe transport metadata', async t => {
  const fetcher = t.mock.method(globalThis, 'fetch', async () => json(wire, {
    headers: { ...headers, 'Content-Type': 'application/json; charset="UTF-8"' },
  }))
  const client = fixture(t)
  const result = await client.readMetadata()
  assert.deepEqual(result, { ok: true, data })
  assert.ok(Object.isFrozen(result.data))
  assert.equal(fetcher.mock.callCount(), 1) // Metadata does not trigger a profile read, auth inference or logout.
  const [url, init] = fetcher.mock.calls[0].arguments
  assert.equal(url, sessionUrl)
  assert.equal(init.method, 'GET')
  assertStrictRequest(init, [['accept', 'application/json']])
})

test('bodyless POST uses a single explicit binding, then accepts only an actual 204 acknowledgement', async t => {
  const fetcher = t.mock.fn(async () => noContent({ headers: { 'Cache-Control': 'no-store', 'Content-Length': '0' } }))
  const client = fixture(t, fetcher)
  assert.deepEqual(await client.logout(binding), { ok: true })
  assert.equal(fetcher.mock.callCount(), 1)
  const [url, init] = fetcher.mock.calls[0].arguments
  assert.equal(url, logoutUrl)
  assert.equal(init.method, 'POST')
  assertStrictRequest(init, [['accept', 'application/json'], ['x-csrf-token', binding.csrfToken],
    ['x-oa-web-session', binding.sessionMarker]])

  // Simulate a browser that exposes a closed stream rather than null for a bodyless 204.
  const compat = createPm01WebSessionClient(async () => identify(json(''), { status: 204, url: logoutUrl, type: 'basic' }))
  assert.deepEqual(await compat.logout(binding), { ok: true })
})

test('both methods fail closed without a real HTTPS origin', async t => {
  const fetcher = t.mock.fn(async () => noContent())
  const client = fixture(t, fetcher)
  for (const pageOrigin of [undefined, 'null', 'http://oa.example.test', `${origin}/path`, `https://user@oa.example.test`]) {
    globalThis.location = pageOrigin === undefined ? undefined : { origin: pageOrigin }
    assert.deepEqual(await client.readMetadata(), unavailable)
    assert.deepEqual(await client.logout(binding), unavailable)
  }
  assert.equal(fetcher.mock.callCount(), 0)
})

test('logout locally rejects missing, zero, upper-case, injected and mutually equal binding values', async t => {
  const fetcher = t.mock.fn(async () => noContent())
  const client = fixture(t, fetcher)
  for (const bad of [null, {}, { sessionMarker: binding.sessionMarker },
    { ...binding, sessionMarker: '0'.repeat(32) }, { ...binding, sessionMarker: binding.sessionMarker.toUpperCase() },
    { ...binding, sessionMarker: 'a'.repeat(31) }, { ...binding, sessionMarker: `${binding.sessionMarker}\n` },
    { ...binding, csrfToken: '' }, { ...binding, csrfToken: 'x'.repeat(257) }, { ...binding, csrfToken: 'bad+/=' },
    { ...binding, csrfToken: 'abc\r\nX-Evil: x' }, { ...binding, csrfToken: 'abc\n' },
    { ...binding, csrfToken: binding.sessionMarker }]) {
    assert.deepEqual(await client.logout(bad), unavailable)
  }
  assert.equal(fetcher.mock.callCount(), 0)
})

test('metadata rejects noncanonical JSON and all fields outside the exact safe envelope', async t => {
  let body
  const client = fixture(t, async () => json(body))
  for (const invalid of [
    JSON.stringify({ requestId: envelope.requestId, traceId: envelope.traceId, data }),
    JSON.stringify({ ...envelope, error: {} }),
    JSON.stringify({ ...envelope, meta: { cursor: 'unexpected' } }),
    JSON.stringify({ ...envelope, meta: null }),
    JSON.stringify({ ...envelope, meta: [] }),
    JSON.stringify({ ...envelope, data: null }),
    JSON.stringify({ ...envelope, requestId: 'bad-id\n' }),
    JSON.stringify({ ...envelope, traceId: 'not-a-uuid' }),
    JSON.stringify({ ...envelope, data: { ...data, accessToken: 'synthetic' } }),
    JSON.stringify({ ...envelope, data: { ...data, csrfToken: binding.sessionMarker } }),
    JSON.stringify({ ...envelope, data: { ...data, sessionMarker: '0'.repeat(32) } }),
    JSON.stringify({ ...envelope, data: { ...data, csrfToken: `${binding.csrfToken}\n` } }),
    ...['0', '-0', '-1', '2e12', `${data.expiresAtMs}.0`, '9007199254740992', '9007199254740991.1', '"2000"', 'null']
      .map(number => wire.replace(String(data.expiresAtMs), number)),
    wire.replace('"meta":{}', '"meta":{},"m\\u0065ta":{}'),
    wire.replace('"expiresAtMs":', '"expiresAtMs":123,"expiresAtM\\u0073":'),
    `${wire} {}`,
    `\uFEFF${wire}`,
    Uint8Array.of(0xff),
  ]) {
    body = invalid
    assert.deepEqual(await client.readMetadata(), unavailable)
  }
})

test('metadata requires HTTP 200, exact no-store, strict JSON type and bounded valid UTF-8 stream', async t => {
  let response
  const client = fixture(t, async () => response)
  for (const invalid of [
    () => json(wire, { status: 201, headers }),
    () => noContent(),
    () => json(wire, { headers: { 'Content-Type': 'application/json' } }),
    () => json(wire, { headers: { ...headers, 'Cache-Control': 'private, no-store' } }),
    () => json(wire, { headers: { ...headers, 'Content-Type': 'text/json' } }),
    () => json(wire, { headers: { ...headers, 'Content-Type': 'application/json; charset=latin1' } }),
    () => json(wire, { headers: { ...headers, 'Content-Type': 'application/json; charset=utf-8; other=utf-8' } }),
    () => json(wire, { headers: { ...headers, 'Content-Length': '4097' } }),
    () => json(wire, { headers: { ...headers, 'Content-Length': '1, 1' } }),
    () => json(`${wire}${' '.repeat(4096)}`, { headers: { ...headers, 'Content-Length': String(wire.length) } }),
  ]) {
    response = invalid()
    assert.deepEqual(await client.readMetadata(), unavailable)
  }
  const bytes = new TextEncoder().encode(wire)
  response = json(new ReadableStream({ start(controller) {
    controller.enqueue(bytes.slice(0, 11))
    controller.enqueue(bytes.slice(11))
    controller.close()
  } }))
  assert.deepEqual(await client.readMetadata(), { ok: true, data })
})

test('neither method accepts redirect, opaque, or inexact response URL', async t => {
  let alter
  const client = fixture(t, async (url, init) => identify(init.method === 'GET' ? json() : noContent(), alter(url)))
  for (const variant of [
    url => ({ url, redirected: true }),
    url => ({ url, type: 'opaque' }),
    url => ({ url, type: 'cors' }),
    url => ({ url: `${url}?`, type: 'basic' }),
    url => ({ url: `${url}#`, type: 'basic' }),
    url => ({ url: url.replace('https:', 'http:'), type: 'basic' }),
    url => ({ url: url.replace(':8443', ''), type: 'basic' }),
    url => ({ url: url.replace('oa.example', 'other.example'), type: 'basic' }),
    url => ({ url: `${url}/`, type: 'basic' }),
    url => ({ url: url.replace('://', '://user@'), type: 'basic' }),
    () => ({ url: '', type: 'basic' }),
  ]) {
    alter = variant
    assert.deepEqual(await client.readMetadata(), unavailable)
    assert.deepEqual(await client.logout(binding), unavailable)
  }
  alter = url => ({ url, type: 'basic' })
  assert.deepEqual(await client.readMetadata(), { ok: true, data })
  assert.deepEqual(await client.logout(binding), { ok: true })
})

test('logout rejects other success statuses, cache variants, and 204s with a declared or actual body', async t => {
  let response
  const client = fixture(t, async () => response)
  for (const invalid of [
    () => json(),
    () => new Response(null, { status: 202, headers }),
    () => new Response(null, { status: 205, headers }),
    () => noContent({ headers: {} }),
    () => noContent({ headers: { 'Cache-Control': 'no-store, private' } }),
    () => noContent({ headers: { 'Cache-Control': 'no-store' + ', no-store' } }),
    () => noContent({ headers: { 'Cache-Control': 'no-store', 'Content-Length': '1' } }),
    () => identify(json('unapproved'), { status: 204 }),
  ]) {
    response = invalid()
    assert.deepEqual(await client.logout(binding), unavailable)
  }
})

test('error responses and thrown diagnostics never reach callers; ambiguous logout is not retried', async t => {
  let status, cleanCache = true
  const sensitive = `raw-diagnostic ${binding.sessionMarker} ${binding.csrfToken}`
  const fetcher = t.mock.fn(async () => {
    if (status === 0) throw new Error(sensitive)
    return json(sensitive, { status, headers: { ...headers, 'Cache-Control': cleanCache ? 'no-store' : 'public', 'X-Diagnostic': sensitive } })
  })
  const client = fixture(t, fetcher)
  for (const operation of [() => client.readMetadata(), () => client.logout(binding)]) {
    for (const code of [0, 400, 401, 403, 404, 409, 500, 503]) {
      status = code
      const previousCount = fetcher.mock.callCount()
      assert.deepEqual(await operation(), code === 401 || code === 403 ? auth : unavailable)
      assert.equal(fetcher.mock.callCount(), previousCount + 1)
    }
  }
  status = 401
  cleanCache = false
  assert.deepEqual(await client.readMetadata(), unavailable)
})

test('abort before Fetch and during a delayed logout cannot acknowledge logout; abort reason stays private', async t => {
  let complete
  const fetcher = t.mock.fn(() => new Promise(resolve => { complete = resolve }))
  const client = fixture(t, fetcher)
  const aborted = AbortSignal.abort(binding.csrfToken)
  assert.deepEqual(await client.readMetadata({ signal: aborted }), unavailable)
  assert.deepEqual(await client.logout(binding, { signal: aborted }), unavailable)
  assert.equal(fetcher.mock.callCount(), 0)
  const caller = new AbortController()
  const logout = client.logout(binding, { signal: caller.signal })
  caller.abort(binding.csrfToken)
  complete(noContent())
  assert.deepEqual(await logout, unavailable)
  assert.equal(fetcher.mock.callCount(), 1)
})

test('aborting metadata cancels a stalled response body and returns only the coarse failure', async t => {
  let finishStart, cancelled = false
  const started = new Promise(resolve => { finishStart = resolve })
  const client = fixture(t, async () => json(new ReadableStream({
    pull() { finishStart() }, cancel() { cancelled = true },
  }, { highWaterMark: 0 })))
  const caller = new AbortController()
  const reading = client.readMetadata({ signal: caller.signal })
  await started
  caller.abort('private reason')
  assert.deepEqual(await reading, unavailable)
  assert.equal(cancelled, true)
})

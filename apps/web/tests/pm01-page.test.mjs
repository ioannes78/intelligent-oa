import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import test from 'node:test'

const app = readFileSync(new URL('../src/app/App.vue', import.meta.url), 'utf8')
const entry = readFileSync(new URL('../src/main.ts', import.meta.url), 'utf8')
const wiringUrl = new URL('../src/app/pm01-page-session.ts', import.meta.url)
const wiring = readFileSync(wiringUrl, 'utf8')
// Match Vite's extensionless TypeScript imports for this one module, without installing tooling.
const hooks = registerHooks({ resolve(specifier, context, next) {
  if (context.parentURL === wiringUrl.href && /^\.\.\/identity\/pm01(?:-session|-web-session)?$/.test(specifier)) {
    return next(`${specifier}.ts`, context)
  }
  return next(specifier, context)
} })
const { createPm01PageSession } = await import(wiringUrl.href)
hooks.deregister()

const origin = 'https://oa.example.test:8443'
const marker = '1234567890abcdef1234567890abcdef'
const csrf = 'synthetic_csrf-123'
const ids = { requestId: 'test-request', traceId: '11111111-0000-4000-8000-000000000001' }
const appointment = {
  appointmentId: '11111111-0000-4000-8000-00000000000a', companyId: '11111111-0000-4000-8000-00000000000b',
  companyName: '合成公司', departmentId: '11111111-0000-4000-8000-00000000000c', departmentName: '合成部门',
  positionId: '11111111-0000-4000-8000-00000000000d', positionName: '合成岗位', primary: true,
}
const profile = { appointments: [appointment], context: null, rowVersion: 0 }
const json = (body, status = 200) => new Response(JSON.stringify(body), {
  status, headers: { 'Cache-Control': 'no-store', 'Content-Type': 'application/json' },
})
const ok = data => json({ ...ids, data })
const metadata = (expiresAtMs = Date.now() + 60_000) => json({ ...ids, meta: {}, data: {
  expiresAtMs, sessionMarker: marker, csrfToken: csrf,
} })
const denied = () => json({ ...ids, error: { code: 'AUTH_REQUIRED', safeMessage: '请重新登录。', retryable: false } }, 401)
const unavailable = () => json({ ...ids, error: { code: 'DEPENDENCY_UNAVAILABLE', safeMessage: '所需服务暂不可用。', retryable: true } }, 503)
const logoutAck = () => new Response(null, { status: 204, headers: { 'Cache-Control': 'no-store' } })

function fixture(t, { enabled = true, pageOrigin = origin, directoryEnabled = false, stepUpIssuer } = {}) {
  const states = [], requests = [], navigations = [], directoryStates = []
  globalThis.location = { origin: pageOrigin, href: `${pageOrigin}/?next=https://example.invalid#x`,
    assign: value => navigations.push(value) }
  t.after(() => { delete globalThis.location })
  t.mock.method(globalThis, 'fetch', (url, init) => new Promise((resolve, reject) => {
    requests.push({ url, init, resolve, reject })
  }))
  const page = createPm01PageSession(enabled, state => states.push(state),
    directoryEnabled ? { notify: state => directoryStates.push(state) } : undefined, stepUpIssuer)
  t.after(() => page.deactivate())
  const paths = () => requests.map(request => `${request.init.method} ${new URL(request.url, origin).pathname}`)
  async function startProfile() {
    const starting = page.activate()
    requests.at(-1).resolve(metadata())
    await new Promise(setImmediate)
    return { starting, reading: requests.at(-1) }
  }
  async function start(value = profile) {
    const { starting, reading } = await startProfile()
    reading.resolve(ok(value))
    await starting
    assert.equal(page.state.kind, 'ready')
  }
  return { page, states, requests, navigations, paths, startProfile, start, directoryStates }
}

const stepUpOrigin = 'https://localhost:8443'
const stepUpIssuer = 'https://127.0.0.1:9443/realms/synthetic'
const stepUpUrl = `${stepUpIssuer}/protocol/openid-connect/auth?redirect_uri=${encodeURIComponent(`${stepUpOrigin}/oidc/pm01/callback`)}`
const profileDenied = () => json({ ...ids, error: { code: 'ACCESS_DENIED', safeMessage: '无权执行此操作。', retryable: false } }, 403)
const stepUpAck = (value, body) => {
  const headers = { 'Cache-Control': 'no-store', 'X-OA-Step-Up-Location': value }
  if (body === undefined) return new Response(null, { status: 204, headers })
  // The Response constructor rejects a stream for a 204, but Chrome exposes one on a network response.
  const response = new Response(body, { headers })
  return Object.defineProperty(response, 'status', { value: 204 })
}

for (const [label, target, body] of [['uses a single protected start then explicit navigation', stepUpUrl],
  ['accepts a 204 with an empty body stream', stepUpUrl, ''],
  ['rejects a 204 with an unexpected body', stepUpUrl, 'unexpected'],
  ['does not navigate to an unexpected issuer', stepUpUrl.replace('127.0.0.1', 'example.invalid')],
  ['does not navigate to an unexpected callback', stepUpUrl.replace('localhost', 'example.invalid')]]) {
  test(`PM-01 step-up ${label}`, async t => {
    const f = fixture(t, { pageOrigin: stepUpOrigin, stepUpIssuer })
    const { starting, reading } = await f.startProfile()
    assert.equal(f.page.canStepUp(), false)
    reading.resolve(profileDenied())
    await starting
    assert.equal(f.page.canStepUp(), true)
    const escalating = f.page.beginStepUp()
    assert.equal(f.page.state.kind, 'step-up-pending')
    await f.page.beginStepUp()
    assert.equal(f.requests.length, 3)
    const write = f.requests.at(-1)
    assert.equal(write.url, `${stepUpOrigin}/oidc/pm01/step-up`)
    assert.equal(write.init.method, 'POST')
    assert.equal(write.init.headers['X-OA-Web-Session'], marker)
    assert.equal(write.init.headers['X-CSRF-TOKEN'], csrf)
    assert.equal(write.init.redirect, 'error')
    assert.equal(write.init.mode, 'same-origin')
    assert.equal(write.init.referrerPolicy, 'no-referrer')
    assert.equal(write.init.body, undefined)
    write.resolve(stepUpAck(target, body))
    await escalating
    const allowed = target === stepUpUrl && !body
    assert.deepEqual(f.navigations, allowed ? [stepUpUrl] : [])
    assert.equal(f.page.state.kind, allowed ? 'step-up-pending' : 'error')
  })
}

test('PM-01 step-up is off without configuration', async t => {
  const off = fixture(t)
  const { starting, reading } = await off.startProfile()
  reading.resolve(profileDenied())
  await starting
  assert.equal(off.page.canStepUp(), false)
  await off.page.beginStepUp()
  assert.equal(off.requests.length, 2)
})

test('PM-01 page removal aborts a pending step-up and suppresses navigation', async t => {
  const f = fixture(t, { pageOrigin: stepUpOrigin, stepUpIssuer })
  const { starting, reading } = await f.startProfile()
  reading.resolve(profileDenied())
  await starting
  const escalating = f.page.beginStepUp()
  const write = f.requests.at(-1)
  f.page.deactivate()
  assert.equal(write.init.signal.aborted, true)
  write.resolve(stepUpAck(stepUpUrl))
  await escalating
  assert.deepEqual(f.navigations, [])
})

const firstCursor = 'a'.repeat(32)
const organizationRows = Array.from({ length: 20 }, (_, i) => ({
  kind: 'DEPARTMENT', id: `11111111-0000-4000-8000-${(100 + i).toString().padStart(12, '0')}`, name: `合成部门 ${i + 1}`,
}))
const organizationPage = (data, cursor = null) => json({ ...ids, data, meta: { cursor } })

test('organization directory needs its own switch, a confirmed appointment and an explicit action', async t => {
  const f = fixture(t, { directoryEnabled: true })
  await f.page.readOrganizations()
  await f.start()
  await f.page.readOrganizations()
  assert.deepEqual(f.paths(), ['GET /oidc/pm01/session', 'GET /oidc/pm01/me'])
  assert.deepEqual(f.directoryStates, [])
  assert.match(app, /VITE_PM04_ORG_READ_ENABLED === 'true'/)
  assert.match(app, /v-if="directoryEnabled && ready\.profile\.context"/)
})

test('organization pages use only same-origin cookie reads and the last server cursor, then 401 retires the session', async t => {
  const f = fixture(t, { directoryEnabled: true })
  await f.start({ ...profile, context: appointment, rowVersion: 1 })
  await f.page.readOrganizations(true)
  assert.equal(f.requests.length, 2)
  const first = f.page.readOrganizations()
  const request = f.requests.at(-1)
  assert.equal(request.url, `${origin}/oidc/pm01/orgs`)
  expectRequest(request, { sessionMarker: marker })
  await f.page.readOrganizations()
  assert.equal(f.requests.length, 3)
  request.resolve(organizationPage(organizationRows, firstCursor))
  await first
  assert.deepEqual(f.directoryStates.at(-1), { kind: 'ready', items: organizationRows, cursor: firstCursor })
  const next = f.page.readOrganizations(true)
  assert.equal(f.requests.at(-1).url, `${origin}/oidc/pm01/orgs?cursor=${firstCursor}`)
  f.requests.at(-1).resolve(organizationPage([{ ...organizationRows[0], name: '第二页' }]))
  await next
  assert.deepEqual(f.directoryStates.at(-1).items.map(item => item.name), ['第二页'])
  const reload = f.page.readOrganizations()
  f.requests.at(-1).resolve(denied())
  await reload
  assert.equal(f.page.state.kind, 'expired')
  assert.equal(f.directoryStates.at(-1).kind, 'idle')
  await f.page.readOrganizations()
  assert.equal(f.requests.length, 5)
})

test('directory 403 and unsafe payloads stay local, and refresh drops late results', async t => {
  const f = fixture(t, { directoryEnabled: true })
  await f.start({ ...profile, context: appointment, rowVersion: 1 })
  let read = f.page.readOrganizations()
  f.requests.at(-1).resolve(json({}, 403))
  await read
  assert.equal(f.directoryStates.at(-1).kind, 'denied')
  assert.equal(f.page.state.kind, 'ready')
  read = f.page.readOrganizations()
  f.requests.at(-1).resolve(organizationPage([{ ...organizationRows[0], kind: 'PERSON' }]))
  await read
  assert.equal(f.directoryStates.at(-1).kind, 'unavailable')
  read = f.page.readOrganizations()
  const old = f.requests.at(-1)
  const refreshing = f.page.refresh()
  assert.equal(old.init.signal.aborted, true)
  assert.equal(f.directoryStates.at(-1).kind, 'idle')
  old.resolve(organizationPage(organizationRows, firstCursor))
  f.requests.at(-1).resolve(ok({ ...profile, context: appointment, rowVersion: 1 }))
  await Promise.all([read, refreshing])
  assert.equal(f.directoryStates.at(-1).kind, 'idle')
})

test('PM-04 directory rejects ambiguous JSON at envelope, cursor and row boundaries', async t => {
  const f = fixture(t, { directoryEnabled: true })
  await f.start({ ...profile, context: appointment, rowVersion: 1 })
  const row = { ...organizationRows[0], name: '部门 {括号}、[方括号]、“引号”与 \\"name\\":' }
  const envelope = JSON.stringify({ ...ids, data: [row], meta: { cursor: null } })
  const check = async (body, expected) => {
    const reading = f.page.readOrganizations()
    f.requests.at(-1).resolve(new Response(body, { headers: {
      'content-type': 'application/json', 'cache-control': 'no-store',
    } }))
    await reading
    assert.deepEqual(f.directoryStates.at(-1), expected)
    assert.equal(f.page.state.kind, 'ready')
  }
  await check(envelope, { kind: 'ready', items: [row], cursor: null })
  for (const body of [
    envelope.replace('"data":[', '"data":[],"data":['),
    envelope.replace('"cursor":null', '"cursor":null,"cursor":null'),
    envelope.replace('"name":', String.raw`"na\u006de":"另一名称","name":`),
  ]) {
    await check(body, { kind: 'unavailable' })
  }
})

async function pendingContinuation(f) {
  const reading = f.page.readOrganizations()
  f.requests.at(-1).resolve(organizationPage(organizationRows, firstCursor))
  await reading
  assert.deepEqual(f.directoryStates.at(-1), { kind: 'ready', items: organizationRows, cursor: firstCursor })
  const paging = f.page.readOrganizations(true)
  const old = f.requests.at(-1)
  assert.equal(old.url, `${origin}/oidc/pm01/orgs?cursor=${firstCursor}`)
  return { paging, old }
}

test('PM-04 cancels the old continuation on appointment switch and leaves the new directory read intact', async t => {
  const f = fixture(t, { directoryEnabled: true })
  const target = {
    ...appointment,
    appointmentId: '22222222-0000-4000-8000-00000000000a',
    companyId: '22222222-0000-4000-8000-00000000000b', companyName: '另一合成公司',
    departmentId: '22222222-0000-4000-8000-00000000000c', departmentName: '另一合成部门',
  }
  const appointments = [appointment, target]
  await f.start({ appointments, context: appointment, rowVersion: 1 })
  const { paging, old } = await pendingContinuation(f)
  const count = f.requests.length
  await f.page.readOrganizations(true)
  assert.equal(f.requests.length, count, 'rapid Next clicks must not duplicate a continuation')

  const switching = f.page.select(target.appointmentId)
  assert.equal(f.page.state.kind, 'switching')
  assert.equal(old.init.signal.aborted, true)
  assert.equal(f.directoryStates.at(-1).kind, 'idle')
  f.requests.at(-1).resolve(ok({ context: target, rowVersion: 2 }))
  await new Promise(setImmediate)
  const verification = f.requests.at(-1)
  assert.equal(verification.url, '/oidc/pm01/me')
  await f.page.readOrganizations()
  assert.equal(f.requests.at(-1), verification, 'a switch receipt is not a confirmed context')
  verification.resolve(ok({ appointments, context: target, rowVersion: 2 }))
  await switching
  assert.deepEqual(f.page.state.profile.context, target)
  await f.page.readOrganizations(true)
  assert.equal(f.requests.at(-1), verification, 'the previous cursor must not survive the switch')

  const reading = f.page.readOrganizations()
  const current = f.requests.at(-1)
  assert.equal(current.url, `${origin}/oidc/pm01/orgs`)
  const notifications = f.directoryStates.length
  // The fetch fixture can deliver a response after abort; it must not replace or clear the new read.
  old.resolve(organizationPage(organizationRows.slice(0, 1)))
  await paging
  assert.equal(f.directoryStates.length, notifications)
  assert.equal(f.directoryStates.at(-1).kind, 'loading')
  const items = [{ kind: 'COMPANY', id: target.companyId, name: target.companyName }]
  current.resolve(organizationPage(items))
  await reading
  assert.deepEqual(f.directoryStates.at(-1), { kind: 'ready', items, cursor: null })
})

test('PM-04 clears a pending continuation immediately on local logout and ignores its late completion', async t => {
  const f = fixture(t, { directoryEnabled: true })
  await f.start({ ...profile, context: appointment, rowVersion: 1 })
  const { paging, old } = await pendingContinuation(f)
  const loggingOut = f.page.logout()
  assert.equal(f.page.state.kind, 'logout-pending')
  assert.equal(old.init.signal.aborted, true)
  assert.equal(f.directoryStates.at(-1).kind, 'idle')
  const logout = f.requests.at(-1)
  logout.resolve(logoutAck())
  await loggingOut

  const notifications = f.directoryStates.length
  old.resolve(organizationPage(organizationRows.slice(0, 1)))
  await paging
  assert.equal(f.directoryStates.length, notifications)
  assert.equal(f.directoryStates.at(-1).kind, 'idle')
  assert.equal(f.page.state.kind, 'logout-confirmed')
  await f.page.readOrganizations()
  await f.page.readOrganizations(true)
  assert.equal(f.requests.at(-1), logout, 'logout must leave neither a readable directory nor a reusable cursor')
})

function expectRequest(request, { sessionMarker = null, csrfToken = null } = {}) {
  assert.equal(request.init.mode, 'same-origin')
  assert.equal(request.init.credentials, 'same-origin')
  assert.equal(request.init.redirect, 'error')
  assert.equal(request.init.cache, 'no-store')
  assert.equal(request.init.referrerPolicy, 'no-referrer')
  assert.equal(request.init.headers.has('authorization'), false)
  assert.equal(request.init.headers.get('x-oa-web-session'), sessionMarker)
  assert.equal(request.init.headers.get('x-csrf-token'), csrfToken)
}

test('the real Vue entry defaults off and has no bearer, storage or synthetic login fallback', () => {
  assert.match(entry, /createApp\(App\)\.mount\(/)
  assert.match(app, /createPm01PageSession\(import\.meta\.env\.VITE_PM01_WEB_SESSION_ENABLED === 'true'/)
  assert.match(app, /case 'disabled': return '登录尚未配置。此环境无法登录或选择任职。'/)
  assert.match(app, /v-if="mayLogIn \|\| sessionControls" class="actions"/)
  assert.doesNotMatch(app + wiring, /createPm01Client|createPm01Session|BrowserSession|accessToken|\/api\/|localStorage|sessionStorage|indexedDB|v-html|defineProps/)
})

test('Vue shows only independent ready data and distinguishes confirmed local logout', () => {
  assert.match(app, /role="status"[^>]*>\{\{ statusText \}\}/)
  assert.match(app, /<template v-if="ready">\s*<section class="context"/)
  assert.match(app, /<dl v-if="ready\.profile\.context"/)
  assert.match(app, /@change="chooseAppointment\(appointment\)"/)
  assert.match(app, /@click="confirmAppointment"/)
  assert.match(app, /case 'logout-confirmed': return '服务器已确认本地注销；未确认身份提供方会话退出或令牌撤销。'/)
  assert.match(app, /case 'logout-unconfirmed': return '已隐藏任职，但无法确认服务器已注销本地会话。不会自动重试。'/)
  assert.match(app, /panel\.value\.hidden = true\s+session\.deactivate\(\)/)
})

test('disabled HTTPS runs no requests, writes or navigation', async t => {
  const f = fixture(t, { enabled: false })
  await f.page.activate()
  f.page.beginLogin()
  await f.page.refresh()
  await f.page.select(appointment.appointmentId)
  await f.page.logout()
  assert.equal(f.page.state.kind, 'disabled')
  assert.deepEqual(f.states, [])
  assert.deepEqual(f.requests, [])
  assert.deepEqual(f.navigations, [])
})

test('explicitly enabled but non-HTTPS fails closed before any request or navigation', async t => {
  const f = fixture(t, { pageOrigin: 'http://oa.example.test' })
  await f.page.activate()
  f.page.beginLogin()
  assert.equal(f.page.state.kind, 'disabled')
  assert.deepEqual(f.requests, [])
  assert.deepEqual(f.navigations, [])
})

test('metadata denial gates explicit navigation to the fixed HTTPS login endpoint', async t => {
  const f = fixture(t)
  f.page.beginLogin()
  const starting = f.page.activate()
  f.page.beginLogin()
  assert.deepEqual(f.navigations, [])
  assert.equal(f.page.state.kind, 'checking')
  f.requests[0].resolve(denied())
  await starting
  assert.equal(f.page.state.kind, 'signed-out')
  f.page.beginLogin()
  f.page.beginLogin()
  assert.deepEqual(f.paths(), ['GET /oidc/pm01/session'])
  assert.deepEqual(f.navigations, [`${origin}/oidc/pm01/login`])
  assert.equal(f.page.state.kind, 'redirecting')
})

test('metadata, profile, explicit switch, independent profile and local logout use only bound cookie requests', async t => {
  const f = fixture(t)
  const { starting, reading } = await f.startProfile()
  assert.equal(f.page.state.kind, 'loading')
  assert.equal(f.states.some(state => 'profile' in state), false)
  expectRequest(f.requests[0])
  expectRequest(reading, { sessionMarker: marker })
  await f.page.select(appointment.appointmentId)
  assert.equal(f.requests.length, 2)
  reading.resolve(ok(profile))
  await starting
  assert.deepEqual(f.page.state.profile, profile)

  const switching = f.page.select(appointment.appointmentId)
  const write = f.requests.at(-1)
  assert.equal(f.page.state.kind, 'switching')
  await f.page.select(appointment.appointmentId)
  expectRequest(write, { sessionMarker: marker, csrfToken: csrf })
  assert.equal(write.init.headers.get('if-match'), '"0"')
  assert.match(write.init.headers.get('idempotency-key'), /^[a-f0-9-]{36}$/)
  assert.deepEqual(JSON.parse(write.init.body), { appointmentId: appointment.appointmentId })
  write.resolve(ok({ context: appointment, rowVersion: 1 }))
  await new Promise(setImmediate)
  assert.deepEqual(f.page.state, { kind: 'switching' })
  const verification = f.requests.at(-1)
  expectRequest(verification, { sessionMarker: marker })
  verification.resolve(ok({ ...profile, context: appointment, rowVersion: 1 }))
  await switching
  assert.equal(f.page.state.profile.context.appointmentId, appointment.appointmentId)

  const loggingOut = f.page.logout()
  assert.deepEqual(f.page.state, { kind: 'logout-pending' })
  await f.page.logout()
  await f.page.refresh()
  const logout = f.requests.at(-1)
  expectRequest(logout, { sessionMarker: marker, csrfToken: csrf })
  assert.equal(logout.init.body, undefined)
  logout.resolve(logoutAck())
  await loggingOut
  assert.equal(f.page.state.kind, 'logout-confirmed')
  assert.deepEqual(f.paths(), ['GET /oidc/pm01/session', 'GET /oidc/pm01/me', 'POST /oidc/pm01/me/context',
    'GET /oidc/pm01/me', 'POST /oidc/pm01/logout'])
  assert.equal(JSON.stringify(f.states).includes(marker), false)
  assert.equal(JSON.stringify(f.states).includes(csrf), false)
})

test('profile denial discards the binding without re-reading metadata or using a stale marker', async t => {
  const f = fixture(t)
  await f.start()
  const refreshing = f.page.refresh()
  assert.deepEqual(f.page.state, { kind: 'loading' })
  f.requests.at(-1).resolve(denied())
  await refreshing
  assert.deepEqual(f.page.state, { kind: 'expired' })
  f.page.checkExpiry()
  await f.page.refresh()
  await f.page.select(appointment.appointmentId)
  await f.page.logout()
  f.page.deactivate()
  await f.page.activate()
  assert.deepEqual(f.paths(), ['GET /oidc/pm01/session', 'GET /oidc/pm01/me', 'GET /oidc/pm01/me'])
  assert.deepEqual(f.navigations, [])
})

test('expiry during metadata bootstrap fails closed before reading profile', async t => {
  const f = fixture(t)
  const starting = f.page.activate()
  f.requests[0].resolve(metadata(Date.now() - 1000))
  await starting
  assert.deepEqual(f.page.state, { kind: 'expired' })
  assert.deepEqual(f.paths(), ['GET /oidc/pm01/session'])
})

test('retryable write failure and denied logout are not retried or reported as success', async t => {
  const f = fixture(t)
  await f.start()
  const switching = f.page.select(appointment.appointmentId)
  f.requests.at(-1).resolve(unavailable())
  await switching
  assert.equal(f.page.state.kind, 'error')
  assert.equal('profile' in f.page.state, false)
  await f.page.select(appointment.appointmentId)
  assert.deepEqual(f.paths(), ['GET /oidc/pm01/session', 'GET /oidc/pm01/me', 'POST /oidc/pm01/me/context'])
  const loggingOut = f.page.logout()
  f.requests.at(-1).resolve(denied())
  await loggingOut
  assert.deepEqual(f.page.state, { kind: 'logout-unconfirmed' })
  await f.page.logout()
  await f.page.refresh()
  assert.equal(f.requests.length, 4)
  assert.equal(f.states.some(state => state.kind === 'logout-confirmed'), false)
})

test('leaving during logout detaches the page and ignores even a late 204', async t => {
  const f = fixture(t)
  await f.start()
  const loggingOut = f.page.logout()
  const logout = f.requests.at(-1)
  f.page.deactivate()
  assert.equal(logout.init.signal.aborted, true)
  await f.page.activate()
  logout.resolve(logoutAck())
  await loggingOut
  assert.deepEqual(f.page.state, { kind: 'logout-unconfirmed' })
  assert.deepEqual(f.paths(), ['GET /oidc/pm01/session', 'GET /oidc/pm01/me', 'POST /oidc/pm01/logout'])
})

test('page leave and restore ignore late bootstrap or profile responses without rebinding', async t => {
  for (const afterMetadata of [false, true]) {
    await t.test(afterMetadata ? 'profile in flight' : 'metadata in flight', async t => {
      const f = fixture(t)
      const starting = afterMetadata ? (await f.startProfile()).starting : f.page.activate()
      await f.page.activate() // A duplicate pageshow before pagehide must not bootstrap twice.
      const request = f.requests.at(-1)
      f.page.deactivate()
      assert.equal(request.init.signal.aborted, true)
      await f.page.activate()
      request.resolve(afterMetadata ? ok(profile) : metadata())
      await starting
      assert.equal(f.page.state.kind, 'signed-out')
      assert.equal(f.states.some(state => state.kind === 'ready'), false)
      assert.deepEqual(f.paths(), afterMetadata ? ['GET /oidc/pm01/session', 'GET /oidc/pm01/me'] : ['GET /oidc/pm01/session'])
    })
  }
})

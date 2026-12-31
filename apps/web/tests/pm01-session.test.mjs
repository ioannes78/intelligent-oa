import assert from 'node:assert/strict'
import test from 'node:test'
import { createPm01Client } from '../src/identity/pm01.ts'
import { createPm01Session } from '../src/identity/pm01-session.ts'

const A = appointment('a', '合成甲'), B = appointment('b', '合成乙')
const login = { accessToken: 'synthetic-in-memory-a', expiresAtMs: 2_000 }
const otherLogin = { accessToken: 'synthetic-in-memory-b', expiresAtMs: 3_000 }
const ids = { requestId: 'request-1', traceId: '11111111-0000-4000-8000-000000000001' }
const ok = data => ({ ok: true, ...ids, data })
const profile = (context = A, rowVersion = 7, appointments = [A, B]) => ({ context, rowVersion, appointments })
const denied = code => ({ ok: false, error: { kind: 'server', code, message: 'not for display', ...ids } })
const failed = kind => ({ ok: false, error: { kind, message: 'never forward diagnostic text' } })

function appointment(id, companyName) {
  return { appointmentId: `11111111-0000-4000-8000-00000000000${id}`, companyId: `21111111-0000-4000-8000-00000000000${id}`,
    companyName, departmentId: '11111111-0000-4000-8000-00000000000c', departmentName: '合成部门',
    positionId: '11111111-0000-4000-8000-00000000000d', positionName: '合成岗位', primary: id === 'a' }
}

function fixture() {
  let clock = 1_000, keys = 0
  const states = [], requests = [], timers = []
  function request(method, token, options, command) {
    return new Promise((resolve, reject) => requests.push({ method, token, command, signal: options.signal, resolve, reject }))
  }
  const controller = createPm01Session({
    readProfile: (token, options) => request('GET', token, options),
    switchContext: (token, command, options) => request('POST', token, options, command),
  }, state => states.push(state), {
    now: () => clock,
    newKey: () => `synthetic-key-${++keys}`,
    schedule(task, delay) {
      const entry = { task, delay, cancelled: false }; timers.push(entry)
      return () => { entry.cancelled = true }
    },
  })
  const last = () => states.at(-1)
  const pending = () => requests.at(-1)
  async function start(data = profile()) {
    const work = controller.start(login)
    pending().resolve(ok(data))
    await work
  }
  return { controller, states, requests, timers, last, pending, start, setClock: t => { clock = t } }
}

test('no request without trusted session; a confirmed profile is cloned and credential stays private', async () => {
  const f = fixture()
  await f.controller.refresh()
  await f.controller.select(A.appointmentId)
  assert.equal(f.requests.length, 0)
  const source = profile(null, 0, [{ ...B }])
  await f.start(source)
  assert.equal(f.last().kind, 'ready')
  assert.equal(f.last().profile.context, null)
  source.appointments[0].companyName = 'changed outside controller'
  assert.equal(f.last().profile.appointments[0].companyName, B.companyName)
  assert.equal(Object.isFrozen(f.last().profile.appointments[0]), true)
  assert.equal(JSON.stringify(f.states).includes(login.accessToken), false)
  assert.equal(f.requests[0].token, login.accessToken)
})

test('only explicitly selected listed appointment can switch; CAS and one key are used and old state is cleared', async () => {
  const f = fixture(); await f.start()
  await f.controller.select('11111111-0000-4000-8000-000000000000')
  await f.controller.select(A.appointmentId)
  assert.equal(f.requests.length, 1)
  const change = f.controller.select(B.appointmentId)
  assert.deepEqual(f.last(), { kind: 'switching' })
  await f.controller.select(B.appointmentId)
  await f.controller.refresh()
  assert.equal(f.requests.length, 2)
  assert.deepEqual(f.pending().command, { appointmentId: B.appointmentId, expectedRowVersion: 7, idempotencyKey: 'synthetic-key-1' })
  f.pending().resolve(ok({ context: B, rowVersion: 8 }))
  await Promise.resolve()
  assert.deepEqual(f.last(), { kind: 'switching' })
  assert.equal(f.pending().method, 'GET')
  f.pending().resolve(ok(profile(B, 8, [B])))
  await change
  assert.deepEqual(f.last().profile, profile(B, 8, [B]))
  assert.equal(f.requests.filter(r => r.method === 'POST').length, 1)
})

test('separate refreshed visibility is decisive after a write, including an inaccessible selected context', async () => {
  const f = fixture(); await f.start()
  const op = f.controller.select(B.appointmentId)
  f.pending().resolve(ok({ context: B, rowVersion: 8 }))
  await Promise.resolve()
  f.pending().resolve(ok(profile(null, 8, [A])))
  await op
  assert.equal(f.last().kind, 'ready')
  assert.equal(f.last().profile.context, null)
  assert.deepEqual(f.last().profile.appointments, [A])
})

test('regressed server versions or conflicting equal-version contexts never resurrect previous scope', async () => {
  for (const data of [profile(A, 7), profile(A, 8)]) {
    const f = fixture(); await f.start()
    const op = f.controller.select(B.appointmentId)
    f.pending().resolve(ok({ context: B, rowVersion: 8 }))
    await Promise.resolve()
    f.pending().resolve(ok(data))
    await op
    assert.equal(f.last().kind, 'error')
    assert.equal('profile' in f.last(), false)
  }
})

test('manual refresh after a confirmed write never accepts a regressed context', async () => {
  const f = fixture(); await f.start()
  const op = f.controller.select(B.appointmentId)
  f.pending().resolve(ok({ context: B, rowVersion: 8 }))
  await Promise.resolve()
  f.pending().resolve(failed('network'))
  await op
  assert.equal(f.last().kind, 'error')
  for (const data of [profile(A, 7), profile(A, 8), profile(null, 7, [])]) {
    const refresh = f.controller.refresh()
    f.pending().resolve(ok(data))
    await refresh
    assert.equal(f.last().kind, 'error')
  }
  const refresh = f.controller.refresh()
  f.pending().resolve(ok(profile(A, 9)))
  await refresh
  assert.equal(f.last().profile.rowVersion, 9)
  assert.equal(f.requests.filter(r => r.method === 'POST').length, 1)
})

test('409, denied or ambiguous writes never retry or restore old scope; refresh reads only', async () => {
  for (const failure of [denied('VERSION_CONFLICT'), denied('ACCESS_DENIED'), denied('CONTEXT_INVALID'), failed('network'), failed('timeout')]) {
    const f = fixture(); await f.start()
    const op = f.controller.select(B.appointmentId)
    f.pending().resolve(failure)
    await op
    assert.equal(f.last().kind, 'error')
    assert.equal('profile' in f.last(), false)
    assert.equal(JSON.stringify(f.last()).includes(failure.error.message), false)
    await f.controller.select(B.appointmentId)
    assert.equal(f.requests.length, 2)
    const refresh = f.controller.refresh()
    assert.equal(f.pending().method, 'GET')
    f.pending().resolve(ok(profile(B, 8)))
    await refresh
    assert.equal(f.last().profile.context.appointmentId, B.appointmentId)
    assert.deepEqual(f.requests.map(r => r.method), ['GET', 'POST', 'GET'])
  }
})

test('authentication failure removes the credential, cancels expiry, and requires a new sign-in', async () => {
  const f = fixture(); await f.start()
  const op = f.controller.select(B.appointmentId)
  f.pending().resolve(denied('AUTH_REQUIRED'))
  await op
  assert.deepEqual(f.last(), { kind: 'expired' })
  assert.equal(f.timers[0].cancelled, true)
  await f.controller.refresh()
  assert.equal(f.requests.length, 2)
})

test('expiry during switch aborts and drops late success even when the transport ignores abort', async () => {
  const f = fixture(); await f.start()
  const op = f.controller.select(B.appointmentId)
  const old = f.pending()
  assert.equal(f.timers[0].delay, 1_000)
  f.setClock(login.expiresAtMs)
  f.timers[0].task()
  assert.equal(old.signal.aborted, true)
  old.resolve(ok({ context: B, rowVersion: 8 }))
  await op
  assert.equal(f.requests.length, 2)
  assert.deepEqual(f.last(), { kind: 'expired' })
})

test('end or session replacement cannot be undone by older reads or timers', async () => {
  const f = fixture()
  const oldRun = f.controller.start(login), old = f.pending()
  f.controller.end()
  assert.equal(old.signal.aborted, true)
  assert.deepEqual(f.last(), { kind: 'signed-out' })
  const fresh = f.controller.start(otherLogin), next = f.pending()
  old.resolve(denied('AUTH_REQUIRED'))
  await oldRun
  f.setClock(login.expiresAtMs)
  f.timers[0].task()
  assert.equal(f.last().kind, 'loading')
  assert.equal(next.signal.aborted, false)
  next.resolve(ok(profile(B, 2, [B])))
  await fresh
  assert.equal(f.last().profile.context.appointmentId, B.appointmentId)
  assert.equal(next.token, otherLogin.accessToken)
})

test('timer chunking and a visibility-style check use actual deadline, not a stale timer estimate', async () => {
  const f = fixture()
  const endAt = 3_000_001_000
  const op = f.controller.start({ ...login, expiresAtMs: endAt })
  f.pending().resolve(ok(profile()))
  await op
  assert.equal(f.timers[0].delay, 2_147_483_647)
  f.setClock(2_147_484_647)
  f.timers[0].task()
  assert.equal(f.timers[1].delay, endAt - 2_147_484_647)
  f.setClock(endAt)
  f.controller.checkExpiry()
  assert.deepEqual(f.last(), { kind: 'expired' })
  assert.equal(f.timers[1].cancelled, true)
})

test('unknown transport exceptions and invalid session inputs do not leak text, credentials or state', async () => {
  const f = fixture()
  for (const input of [{ ...login, expiresAtMs: NaN }, { ...login, expiresAtMs: 1_000 }, { ...login, accessToken: 'bad\nheader' }]) {
    await f.controller.start(input)
    assert.deepEqual(f.last(), { kind: 'expired' })
  }
  assert.equal(f.requests.length, 0)
  const op = f.controller.start(login)
  f.pending().reject(new Error(login.accessToken))
  await op
  assert.equal(f.last().kind, 'error')
  assert.equal(JSON.stringify(f.last()).includes(login.accessToken), false)
})

test('real transport integration keeps token to same-origin headers and rechecks with GET after POST', async () => {
  const requests = [], states = []
  const client = createPm01Client(async (path, init) => {
    requests.push({ path, init })
    const data = init.method === 'POST' ? { context: B, rowVersion: 8 }
      : requests.length === 1 ? profile() : profile(B, 8, [B])
    return new Response(JSON.stringify({ ...ids, data }), {
      headers: { 'Cache-Control': 'no-store', 'Content-Type': 'application/json' },
    })
  })
  const controller = createPm01Session(client, s => states.push(s), { now: () => 1_000, newKey: () => 'synthetic-key' })
  try {
    await controller.start(login)
    await controller.select(B.appointmentId)
    assert.deepEqual(requests.map(r => [r.path, r.init.method]), [
      ['/api/v1/me', 'GET'], ['/api/v1/me/context', 'POST'], ['/api/v1/me', 'GET'],
    ])
    assert.equal(requests[1].init.headers.get('if-match'), '"7"')
    assert.equal(requests[1].init.headers.get('idempotency-key'), 'synthetic-key')
    assert.deepEqual(JSON.parse(requests[1].init.body), { appointmentId: B.appointmentId })
    for (const { init } of requests) {
      assert.equal(init.mode, 'same-origin')
      assert.equal(init.headers.get('authorization'), `Bearer ${login.accessToken}`)
      assert.equal(init.headers.has('x-tenant-id'), false)
    }
    assert.deepEqual(states.at(-1).profile, profile(B, 8, [B]))
    assert.equal(JSON.stringify(states).includes(login.accessToken), false)
  } finally { controller.end() }
})

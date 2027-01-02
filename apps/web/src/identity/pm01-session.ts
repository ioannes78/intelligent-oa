import type { Pm01Appointment, Pm01Client, Pm01Context, Pm01Failure, Pm01Profile, Pm01RequestOptions, Pm01Result, Pm01SwitchCommand } from './pm01'

/** Supplied only by a same-origin trusted sign-in integration, never by user input or browser storage. */
export interface BrowserSession {
  readonly accessToken: string
  /** Absolute UTC milliseconds from the sign-in integration, not from decoding an unverified token in the UI. */
  readonly expiresAtMs: number
}

export type Pm01SessionState =
  | { readonly kind: 'signed-out' | 'expired' | 'loading' | 'switching' }
  | { readonly kind: 'error'; readonly message: string; readonly profileDenied?: true }
  | { readonly kind: 'ready'; readonly profile: Pm01Profile; readonly message?: string }

type EndState = 'signed-out' | 'expired'
type SessionTransport<S> = {
  readProfile(session: S, options?: Pm01RequestOptions): Promise<Pm01Result<Pm01Profile>>
  switchContext(session: S, command: Pm01SwitchCommand, options?: Pm01RequestOptions): Promise<Pm01Result<Pm01Context>>
}
/** Server-confirmed expiry for a cookie-session bridge; never an OAuth credential or a permission. */
export interface SameOriginSession { readonly expiresAtMs: number }
/** Owns same-origin authenticated requests and protects writes with the server's CSRF contract. */
export interface SameOriginPm01Transport {
  readProfile(options?: Pm01RequestOptions): Promise<Pm01Result<Pm01Profile>>
  switchContext(command: Pm01SwitchCommand, options?: Pm01RequestOptions): Promise<Pm01Result<Pm01Context>>
}
interface Hooks {
  readonly now?: () => number
  /** Registers a one-shot timer and returns its cancellation callback. */
  readonly schedule?: (task: () => void, delayMs: number) => () => void
  readonly newKey?: () => string
}

const MAX_TIMER_MS = 2_147_483_647
const bearer = /^[A-Za-z0-9._~+/-]+=*$/
const keyPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const sessionUnavailable = '暂时无法确认任职，请刷新任职。'
const unconfirmedSwitch = '未能确认切换结果，请先刷新任职；不会自动重发切换。'
const switchAcknowledged = '任职切换请求已获服务端确认'
const switchProfileUnavailable = `${switchAcknowledged}，但暂时无法核对当前任职。请刷新任职；不会自动重发切换。`

/** Existing bearer path, kept for the current closed adapter and its synthetic verification. */
export function createPm01Session(client: Pm01Client, notify: (state: Pm01SessionState) => void, hooks: Hooks = {}) {
  return createSession<BrowserSession>({
    readProfile: (session, options) => client.readProfile(session.accessToken, options),
    switchContext: (session, command, options) => client.switchContext(session.accessToken, command, options),
  }, (session, now) => {
    const { accessToken, expiresAtMs } = session ?? {}
    return typeof accessToken === 'string' && accessToken.length <= 16_384 && bearer.test(accessToken)
      && validExpiry(expiresAtMs, now) ? { accessToken, expiresAtMs } : undefined
  }, notify, hooks)
}

/** Separate, unwired controller: no bearer input, URL construction or assumed authentication. */
export function createSameOriginPm01Session(client: SameOriginPm01Transport,
  notify: (state: Pm01SessionState) => void, hooks: Hooks = {}) {
  return createSession<SameOriginSession>({
    readProfile: (_session, options) => client.readProfile(options),
    switchContext: (_session, command, options) => client.switchContext(command, options),
  }, (session, now) => {
    const value = session?.expiresAtMs
    return session && Object.keys(session).length === 1 && Object.hasOwn(session, 'expiresAtMs')
      && validExpiry(value, now) ? { expiresAtMs: value } : undefined
  }, notify, hooks)
}

function validExpiry(value: unknown, now: number): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > now
}

/** Owns exactly one browser-session binding and one pending operation. */
function createSession<S extends SameOriginSession>(client: SessionTransport<S>,
  normalize: (session: S, now: number) => S | undefined, notify: (state: Pm01SessionState) => void, hooks: Hooks) {
  const now = hooks.now ?? Date.now
  const schedule = hooks.schedule ?? ((task, delayMs) => {
    const handle = setTimeout(task, delayMs)
    return () => clearTimeout(handle)
  })
  const newKey = hooks.newKey ?? (() => globalThis.crypto.randomUUID())
  let credential: Readonly<S> | undefined
  let pending: AbortController | undefined
  let cancelExpiry: (() => void) | undefined
  let latest: { version: number; appointmentId: string | null } | undefined
  let state: Pm01SessionState = { kind: 'signed-out' }

  function publish(value: Pm01SessionState) {
    state = Object.freeze(value)
    notify(state)
  }

  function clear() {
    credential = undefined
    latest = undefined
    const old = pending
    pending = undefined
    cancelExpiry?.()
    cancelExpiry = undefined
    old?.abort()
  }

  function end(reason: EndState = 'signed-out') {
    clear()
    publish({ kind: reason })
  }

  function checkExpiry() {
    if (credential && credential.expiresAtMs <= now()) end('expired')
  }

  function armExpiry(session: Readonly<S>) {
    const interval = Math.min(MAX_TIMER_MS, session.expiresAtMs - now())
    if (interval <= 0) {
      end('expired')
      return
    }
    cancelExpiry = schedule(() => {
      if (credential !== session) return
      cancelExpiry = undefined
      armExpiry(session)
    }, interval)
  }

  function begin(kind: 'loading' | 'switching') {
    checkExpiry()
    if (!credential || pending) return
    const op = { session: credential, controller: new AbortController() }
    pending = op.controller
    publish({ kind }) // Drop the old profile and its context while results are uncertain.
    return op
  }

  type Operation = NonNullable<ReturnType<typeof begin>>
  function current(op: Operation): boolean {
    checkExpiry()
    return credential === op.session && pending === op.controller && !op.controller.signal.aborted
  }

  function finish(value: Pm01SessionState) {
    pending = undefined
    publish(value)
  }

  function reject(error: Pm01Failure, switching: boolean) {
    if (error.kind === 'server') {
      switch (error.code) {
        case 'AUTH_REQUIRED': end('expired'); return
        case 'ACCESS_DENIED':
          finish(switching ? { kind: 'error', message: '无权切换到该任职，请重新读取可用任职。' }
            : { kind: 'error', message: '无权读取个人任职，请联系管理员。', profileDenied: true }); return
        case 'CONTEXT_INVALID':
          finish({ kind: 'error', message: '当前任职已失效，请重新读取可用任职。' }); return
        case 'VERSION_CONFLICT':
        case 'IDEMPOTENCY_CONFLICT':
          finish({ kind: 'error', message: '任职状态已变更，请刷新后重新选择。' }); return
        case 'POLICY_CONFLICT':
          finish({ kind: 'error', message: '当前策略不允许该操作，请刷新任职后确认。' }); return
      }
    }
    finish({ kind: 'error', message: switching ? unconfirmedSwitch : sessionUnavailable })
  }

  async function load(op: Operation, afterSwitch = false) {
    if (!current(op)) return
    const unavailable = afterSwitch ? switchProfileUnavailable : sessionUnavailable
    let response: Pm01Result<Pm01Profile>
    try {
      response = await client.readProfile(op.session, { signal: op.controller.signal })
    } catch {
      if (current(op)) finish({ kind: 'error', message: unavailable })
      return
    }
    if (!current(op)) return
    if (!response.ok) {
      // An acknowledged write is not a readable current profile; expiry still takes precedence.
      if (afterSwitch && !(response.error.kind === 'server' && response.error.code === 'AUTH_REQUIRED')) {
        finish({ kind: 'error', message: unavailable })
      } else {
        reject(response.error, false)
      }
      return
    }
    const profile = freezeProfile(response.data) // Own a snapshot; the transport's objects are not UI state.
    const appointmentId = profile.context?.appointmentId.toLowerCase() ?? null
    if (latest && (profile.rowVersion < latest.version || profile.rowVersion === latest.version
      && appointmentId !== null && latest.appointmentId !== null && appointmentId !== latest.appointmentId)) {
      finish({ kind: 'error', message: unavailable })
      return
    }
    let message: string | undefined
    if (afterSwitch) {
      if (appointmentId === null) message = `${switchAcknowledged}，但没有可显示的当前任职。`
      else if (profile.rowVersion !== latest?.version) message = '服务器已更新任职状态，请核对当前任职。'
      else message = '已切换任职，并从服务端重新读取当前任职。'
    }
    if (!latest || profile.rowVersion > latest.version || appointmentId !== null) {
      latest = { version: profile.rowVersion, appointmentId }
    }
    finish({ kind: 'ready', profile, message })
  }

  async function start(session: S) {
    clear()
    const valid = normalize(session, now())
    if (!valid) {
      end('expired')
      return
    }
    credential = Object.freeze(valid)
    armExpiry(credential)
    await refresh()
  }

  async function refresh() {
    const op = begin('loading')
    if (op) await load(op)
  }

  async function select(appointmentId: string) {
    checkExpiry()
    if (!credential || pending || state.kind !== 'ready') return
    const profile = state.profile
    const target = profile.appointments.find(item => item.appointmentId === appointmentId)
    if (!target || (profile.context && sameAppointment(profile.context, target))) return
    if (profile.rowVersion >= Number.MAX_SAFE_INTEGER) {
      finish({ kind: 'error', message: sessionUnavailable })
      return
    }
    const op = begin('switching')
    if (!op || !current(op)) return
    let idempotencyKey: string
    try { idempotencyKey = newKey() } catch {
      if (current(op)) finish({ kind: 'error', message: '当前环境无法安全发起任职切换。' })
      return
    }
    if (!current(op)) return
    if (!keyPattern.test(idempotencyKey)) { finish({ kind: 'error', message: '当前环境无法安全发起任职切换。' }); return }
    let response: Awaited<ReturnType<Pm01Client['switchContext']>>
    try {
      response = await client.switchContext(op.session, {
        appointmentId: target.appointmentId, expectedRowVersion: profile.rowVersion, idempotencyKey,
      }, { signal: op.controller.signal })
    } catch {
      if (current(op)) finish({ kind: 'error', message: unconfirmedSwitch })
      return
    }
    if (!current(op)) return
    if (!response.ok) { reject(response.error, true); return }
    if (!sameAppointment(response.data.context, target) || response.data.rowVersion !== profile.rowVersion + 1) {
      finish({ kind: 'error', message: unconfirmedSwitch })
      return
    }
    // Switching authorization and profile authorization are different. Never reuse the prior list.
    latest = { version: response.data.rowVersion, appointmentId: target.appointmentId.toLowerCase() }
    await load(op, true)
  }

  return { start, refresh, select, end, checkExpiry }
}

function sameAppointment(a: Pm01Appointment, b: Pm01Appointment): boolean {
  return a.appointmentId.toLowerCase() === b.appointmentId.toLowerCase()
}

function freezeProfile(profile: Pm01Profile): Pm01Profile {
  const appointments = Object.freeze(profile.appointments.map(item => Object.freeze({ ...item })))
  const context = profile.context === null ? null : Object.freeze({ ...profile.context })
  return Object.freeze({ appointments, context, rowVersion: profile.rowVersion })
}

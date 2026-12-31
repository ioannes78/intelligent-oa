import type { Pm01Appointment, Pm01Client, Pm01Failure, Pm01Profile, Pm01Result } from './pm01'

/** Supplied only by a same-origin trusted sign-in integration, never by user input or browser storage. */
export interface BrowserSession {
  readonly accessToken: string
  /** Absolute UTC milliseconds from the sign-in integration, not from decoding an unverified token in the UI. */
  readonly expiresAtMs: number
}

export type Pm01SessionState =
  | { readonly kind: 'signed-out' | 'expired' | 'loading' | 'switching' }
  | { readonly kind: 'error'; readonly message: string }
  | { readonly kind: 'ready'; readonly profile: Pm01Profile; readonly message?: string }

type EndState = 'signed-out' | 'expired'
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

/** Owns exactly one in-memory credential and one pending operation. Never emits credentials, grants or routes. */
export function createPm01Session(client: Pm01Client, notify: (state: Pm01SessionState) => void, hooks: Hooks = {}) {
  const now = hooks.now ?? Date.now
  const schedule = hooks.schedule ?? ((task, delayMs) => {
    const handle = setTimeout(task, delayMs)
    return () => clearTimeout(handle)
  })
  const newKey = hooks.newKey ?? (() => globalThis.crypto.randomUUID())
  let credential: BrowserSession | undefined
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

  function armExpiry(session: BrowserSession) {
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
          finish({ kind: 'error', message: switching ? '无权切换到该任职，请重新读取可用任职。' : '无权读取个人任职，请联系管理员。' }); return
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
    let response: Pm01Result<Pm01Profile>
    try {
      response = await client.readProfile(op.session.accessToken, { signal: op.controller.signal })
    } catch {
      if (current(op)) finish({ kind: 'error', message: sessionUnavailable })
      return
    }
    if (!current(op)) return
    if (!response.ok) { reject(response.error, false); return }
    const profile = freezeProfile(response.data) // Own a snapshot; the transport's objects are not UI state.
    const appointmentId = profile.context?.appointmentId.toLowerCase() ?? null
    if (latest && (profile.rowVersion < latest.version || profile.rowVersion === latest.version
      && appointmentId !== null && latest.appointmentId !== null && appointmentId !== latest.appointmentId)) {
      finish({ kind: 'error', message: sessionUnavailable })
      return
    }
    const message = afterSwitch && (appointmentId === null || profile.rowVersion !== latest?.version)
      ? '服务器已更新任职状态，请核对当前任职。' : undefined
    if (!latest || profile.rowVersion > latest.version || appointmentId !== null) {
      latest = { version: profile.rowVersion, appointmentId }
    }
    finish({ kind: 'ready', profile, message })
  }

  async function start(session: BrowserSession) {
    clear()
    if (!session || typeof session.accessToken !== 'string' || session.accessToken.length > 16_384
      || !bearer.test(session.accessToken) || !Number.isSafeInteger(session.expiresAtMs) || session.expiresAtMs <= now()) {
      end('expired')
      return
    }
    credential = Object.freeze({ accessToken: session.accessToken, expiresAtMs: session.expiresAtMs })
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
      response = await client.switchContext(op.session.accessToken, {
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

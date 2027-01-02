import { createSameOriginPm01Client } from '../identity/pm01'
import { createSameOriginPm01Session, type Pm01SessionState } from '../identity/pm01-session'
import { createPm01WebSessionClient, type Pm01WebSessionBinding, type Pm04OrganizationPage } from '../identity/pm01-web-session'

export type Pm01PageState = Pm01SessionState | {
  readonly kind: 'disabled' | 'checking' | 'metadata-error' | 'redirecting' | 'step-up-pending' | 'logout-pending' | 'logout-confirmed' | 'logout-unconfirmed'
}

type BoundSession = {
  readonly binding: Pm01WebSessionBinding
  readonly controller: ReturnType<typeof createSameOriginPm01Session>
}

export type OrganizationDirectoryState =
  | { readonly kind: 'idle' | 'loading' | 'denied' | 'unavailable' }
  | ({ readonly kind: 'ready' } & Pm04OrganizationPage)

const loginPath = '/oidc/pm01/login'

function loginUrlFor(origin: string | undefined): string | undefined {
  if (!origin) return
  try {
    const base = new URL(origin)
    if (base.protocol === 'https:' && base.origin === origin) return new URL(loginPath, base).href
  } catch { /* An invalid or opaque origin has no login entry. */ }
}

export function canBeginPm01Login(state: Pm01PageState): boolean {
  return ['signed-out', 'expired', 'metadata-error', 'logout-confirmed', 'logout-unconfirmed'].includes(state.kind)
}

/** One document's cookie-session binding. No automatic rebinding or retried writes. */
export function createPm01PageSession(buildEnabled: boolean, notify: (state: Pm01PageState) => void,
  directory?: { notify: (state: OrganizationDirectoryState) => void }, stepUpIssuer?: string) {
  const loginUrl = buildEnabled ? loginUrlFor(globalThis.location?.origin) : undefined
  const web = loginUrl ? createPm01WebSessionClient() : undefined
  let state: Pm01PageState = { kind: web ? 'signed-out' : 'disabled' }
  let active = false
  let bootstrapAttempted = false
  let generation = 0
  let pending: AbortController | undefined
  let bound: BoundSession | undefined
  let directoryPending: AbortController | undefined
  let directoryState: OrganizationDirectoryState = { kind: 'idle' }

  function publishDirectory(next: OrganizationDirectoryState) {
    directoryState = next
    directory?.notify(next)
  }

  function publish(next: Pm01PageState) {
    directoryPending?.abort()
    directoryPending = undefined
    if (directoryState.kind !== 'idle') publishDirectory({ kind: 'idle' })
    state = next
    notify(next)
  }

  function retire() {
    generation++
    const op = pending
    const previous = bound
    pending = undefined
    bound = undefined
    op?.abort()
    previous?.controller.end()
  }

  function isCurrent(expected: number) {
    return active && expected === generation
  }

  async function activate() {
    if (!web || active) return
    active = true
    if (bootstrapAttempted) return // Includes a restore from the back-forward cache.
    bootstrapAttempted = true
    const expected = generation
    const op = new AbortController()
    pending = op
    publish({ kind: 'checking' })
    try {
      const metadata = await web.readMetadata({ signal: op.signal })
      if (!isCurrent(expected)) return
      pending = undefined
      if (!metadata.ok) {
        publish({ kind: metadata.error.kind === 'auth' ? 'signed-out' : 'metadata-error' })
        return
      }
      const { expiresAtMs, sessionMarker, csrfToken } = metadata.data
      const controller = createSameOriginPm01Session(createSameOriginPm01Client({
        confirmedSessionMarker: sessionMarker,
        trustedCsrfToken: csrfToken,
      }), next => {
        if (!isCurrent(expected) || bound?.controller !== controller) return
        // A stale marker/401 or clock expiry retires this binding, without another metadata read.
        if (next.kind === 'expired') bound = undefined
        publish(next)
      })
      bound = { binding: { sessionMarker, csrfToken }, controller }
      // This separate request is the only source of the ready profile; metadata stays in memory.
      await controller.start({ expiresAtMs })
    } catch {
      if (!isCurrent(expected)) return
      retire()
      publish({ kind: 'metadata-error' })
    }
  }

  function deactivate() {
    if (!active) return
    active = false
    const previous = state.kind
    retire()
    publish({ kind: previous === 'logout-pending' ? 'logout-unconfirmed'
      : previous === 'logout-unconfirmed' || previous === 'logout-confirmed' || previous === 'expired' ? previous
      : 'signed-out' })
  }

  function beginLogin() {
    if (!active || !loginUrl || !canBeginPm01Login(state)) return
    retire()
    const previous = state.kind
    publish({ kind: 'redirecting' })
    try {
      // Absolute, fixed same-origin destination; document <base>, query and hash cannot change it.
      globalThis.location.assign(loginUrl)
    } catch {
      publish({ kind: previous === 'logout-unconfirmed' ? previous : 'metadata-error' })
    }
  }

  async function logout() {
    if (!active || !web || !bound || (state.kind !== 'ready' && state.kind !== 'error')) return
    bound.controller.checkExpiry()
    if (!bound) return
    const { binding } = bound
    // Immediately drop the profile and clear the current binding. The one write uses only the retired pair.
    retire()
    const expected = generation
    const op = new AbortController()
    pending = op
    publish({ kind: 'logout-pending' })
    try {
      const result = await web.logout(binding, { signal: op.signal })
      if (!isCurrent(expected)) return
      pending = undefined
      publish({ kind: result.ok ? 'logout-confirmed' : 'logout-unconfirmed' })
    } catch {
      if (!isCurrent(expected)) return
      pending = undefined
      publish({ kind: 'logout-unconfirmed' })
    }
  }

  function canStepUp() {
    return Boolean(active && stepUpIssuer && bound && state.kind === 'error' && state.profileDenied)
  }

  async function beginStepUp() {
    if (!web || !bound || !stepUpIssuer || !canStepUp()) return
    bound.controller.checkExpiry()
    if (!bound || !canStepUp()) return
    const previous = bound
    const expected = generation
    const op = new AbortController()
    pending = op
    publish({ kind: 'step-up-pending' })
    try {
      const target = await web.beginStepUp(previous.binding, stepUpIssuer, op.signal)
      if (!isCurrent(expected) || bound !== previous) return
      if (target) {
        globalThis.location.assign(target)
        return
      }
    } catch { /* Never retry a write automatically or expose the location. */ }
    finally { if (pending === op) pending = undefined }
    if (isCurrent(expected) && bound === previous) {
      publish({ kind: 'error', profileDenied: true, message: '未能开始额外验证，当前会话权限未提升。' })
    }
  }

  function operation(run: (controller: BoundSession['controller']) => Promise<void>) {
    if (!active || !bound) return
    const expected = generation
    return run(bound.controller).catch(() => {
      if (!isCurrent(expected)) return
      retire()
      publish({ kind: 'metadata-error' })
    })
  }

  async function readOrganizations(nextPage = false) {
    if (!directory || !active || !web || !bound || directoryPending) return
    bound.controller.checkExpiry()
    if (!bound || state.kind !== 'ready' || !state.profile.context) return
    let cursor = null
    if (nextPage) {
      if (directoryState.kind !== 'ready' || !directoryState.cursor) return
      cursor = directoryState.cursor
    }
    const session = bound
    const op = new AbortController()
    directoryPending = op
    publishDirectory({ kind: 'loading' })
    const result = await web.readOrganizations(session.binding.sessionMarker, cursor, { signal: op.signal })
    session.controller.checkExpiry()
    if (directoryPending !== op || bound !== session) return
    directoryPending = undefined
    if (result.ok) {
      if (cursor !== null && result.data.cursor === cursor) publishDirectory({ kind: 'unavailable' })
      else publishDirectory({ kind: 'ready', ...result.data })
    } else if (result.error.kind === 'auth') {
      session.controller.end('expired')
    } else {
      publishDirectory({ kind: result.error.kind })
    }
  }

  return {
    get state() { return state },
    activate, deactivate, beginLogin, beginStepUp, canStepUp, logout, readOrganizations,
    checkExpiry() { if (active) bound?.controller.checkExpiry() },
    refresh() {
      if (state.kind === 'ready' || state.kind === 'error') return operation(controller => controller.refresh())
    },
    select(appointmentId: string) {
      if (state.kind === 'ready') return operation(controller => controller.select(appointmentId))
    },
  }
}

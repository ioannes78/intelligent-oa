/** Browser PM-01 transport only. The caller owns sign-in, the credential and any UI state. */
export interface Pm01Appointment {
  readonly appointmentId: string
  readonly companyId: string
  readonly companyName: string
  readonly departmentId: string
  readonly departmentName: string
  readonly positionId: string
  readonly positionName: string
  readonly primary: boolean
}

export interface Pm01Profile {
  /** Profile visibility is not permission to switch or to perform business actions. */
  readonly appointments: readonly Pm01Appointment[]
  readonly context: Pm01Appointment | null
  /** Can be nonzero even when a stale or inaccessible context is null. */
  readonly rowVersion: number
}

export interface Pm01Context {
  readonly context: Pm01Appointment
  readonly rowVersion: number
}

export interface Pm01RequestOptions {
  readonly requestId?: string
  readonly signal?: AbortSignal
}

export interface Pm01SwitchCommand {
  readonly appointmentId: string
  /** Use the latest server version (0 before the first selection). */
  readonly expectedRowVersion: number
  /** Caller-issued per command; reuse only with the same appointment and expected version. */
  readonly idempotencyKey: string
}

// Only errors reachable from the PM-01 controller and its service, not the shared API's entire enum.
const serverErrors = {
  INVALID_REQUEST: [400, '请求格式不正确。', false],
  AUTH_REQUIRED: [401, '请重新登录。', false],
  ACCESS_DENIED: [403, '无权执行此操作。', false],
  CONTEXT_INVALID: [403, '当前任职上下文无效。', false],
  VERSION_CONFLICT: [409, '版本已变化，请刷新。', false],
  POLICY_CONFLICT: [409, '当前策略不允许完成操作。', false],
  IDEMPOTENCY_CONFLICT: [409, '该请求键已用于其他请求。', false],
  DEPENDENCY_UNAVAILABLE: [503, '所需服务暂不可用。', true],
  AUDIT_UNAVAILABLE: [503, '操作暂不可用。', true],
} as const

const localMessages = {
  'invalid-input': '身份请求参数无效。',
  cancelled: '身份请求已取消。',
  timeout: '身份请求超时。',
  network: '无法访问身份服务。',
  'invalid-response': '身份服务返回了无效响应。',
} as const

export type Pm01ServerErrorCode = keyof typeof serverErrors
export type Pm01Failure =
  | { readonly kind: keyof typeof localMessages; readonly message: string }
  | (Correlation & {
      readonly kind: 'server'
      readonly status: (typeof serverErrors)[Pm01ServerErrorCode][0]
      readonly code: Pm01ServerErrorCode
      readonly message: string
      /** Server hint, not an instruction to retry a write or use a new key. */
      readonly retryable: boolean
    })

interface Correlation {
  readonly requestId: string
  readonly traceId: string
}

export type Pm01Result<T> =
  | (Correlation & { readonly ok: true; readonly data: T })
  | { readonly ok: false; readonly error: Pm01Failure }

export interface Pm01Client {
  readProfile(accessToken: string, options?: Pm01RequestOptions): Promise<Pm01Result<Pm01Profile>>
  switchContext(
    accessToken: string,
    command: Pm01SwitchCommand,
    options?: Pm01RequestOptions,
  ): Promise<Pm01Result<Pm01Context>>
}

export interface SameOriginPm01Client {
  readProfile(options?: Pm01RequestOptions): Promise<Pm01Result<Pm01Profile>>
  switchContext(command: Pm01SwitchCommand, options?: Pm01RequestOptions): Promise<Pm01Result<Pm01Context>>
}

export interface SameOriginPm01Config {
  /** Server-confirmed local session marker for this login; not proof of authentication or permission. */
  readonly confirmedSessionMarker: string
  /** CSRF value from the trusted session bridge, required for POST; never supplied by user input or URL. */
  readonly trustedCsrfToken?: string
}

const profilePath = '/api/v1/me'
const contextPath = '/api/v1/me/context'
// Reserved technical bridge paths, not new business commands or registered routes in this client.
const cookieProfilePath = '/oidc/pm01/me'
const cookieContextPath = '/oidc/pm01/me/context'
type Pm01Path = typeof profilePath | typeof contextPath | typeof cookieProfilePath | typeof cookieContextPath
type RequestAuth = { kind: 'bearer'; token: string } | ({ kind: 'cookie' } & Partial<SameOriginPm01Config>)
const requestTimeoutMs = 10_000
// These caps leave room for fully escaped Unicode names in the controller's JSON projection.
const profileByteLimit = 640 * 1024
const contextByteLimit = 8 * 1024
const errorByteLimit = 4 * 1024
const opaqueId = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i
const bearer = /^[A-Za-z0-9._~+/-]+=*$/
const sessionMarker = /^(?!0{32}$)[0-9a-f]{32}$/
const csrfToken = /^[A-Za-z0-9_-]{1,256}$/
const jsonContentType = /^application\/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i
const browserFetch: typeof fetch = (url, init) => globalThis.fetch(url, init)

/** Defaults to browser Fetch. An injected fetch implementation must be trusted and honor RequestInit. */
export function createPm01Client(fetcher: typeof fetch = browserFetch): Pm01Client {
  return {
    readProfile(accessToken, options) {
      return request(fetcher, profilePath, { kind: 'bearer', token: accessToken }, options, isProfile)
    },
    switchContext(accessToken, command, options) {
      return switchRequest(fetcher, contextPath, { kind: 'bearer', token: accessToken }, command, options)
    },
  }
}

/** Unwired cookie transport, bound to one confirmed local session. No OAuth credentials enter this API.
 * Create a new client when that session or its CSRF value changes. The server must verify both the session
 * binding and CSRF; these headers are not authentication. Any injected Fetch must enforce RequestInit.
 */
export function createSameOriginPm01Client(config: SameOriginPm01Config, fetcher: typeof fetch = browserFetch): SameOriginPm01Client {
  const auth: RequestAuth = {
    kind: 'cookie', confirmedSessionMarker: config?.confirmedSessionMarker, trustedCsrfToken: config?.trustedCsrfToken,
  }
  return {
    readProfile(options) {
      return request(fetcher, cookieProfilePath, auth, options, isProfile)
    },
    switchContext(command, options) {
      return switchRequest(fetcher, cookieContextPath, auth, command, options)
    },
  }
}

async function switchRequest(
  fetcher: typeof fetch,
  path: typeof contextPath | typeof cookieContextPath,
  auth: RequestAuth,
  command: Pm01SwitchCommand,
  options: Pm01RequestOptions | undefined,
): Promise<Pm01Result<Pm01Context>> {
  const { appointmentId, expectedRowVersion, idempotencyKey } = command ?? {}
  if (!valid(appointmentId, uuid) || !isVersion(expectedRowVersion) || !valid(idempotencyKey, opaqueId)) {
    return localFailure('invalid-input')
  }
  return request(fetcher, path, auth, options,
    (value): value is Pm01Context => hasFields(value, 'context', 'rowVersion')
      && isAppointment(value.context)
      && value.context.appointmentId.toLowerCase() === appointmentId.toLowerCase()
      && isVersion(value.rowVersion) && value.rowVersion === expectedRowVersion + 1,
    { appointmentId, expectedRowVersion, idempotencyKey },
  )
}

async function request<T>(
  fetcher: typeof fetch,
  path: Pm01Path,
  auth: RequestAuth,
  options: Pm01RequestOptions | undefined,
  isData: (value: unknown) => value is T,
  command?: Pm01SwitchCommand,
): Promise<Pm01Result<T>> {
  const { requestId, signal: callerSignal } = options ?? {}
  let authHeaders: Record<string, string>
  let protectedValues: string[]
  if (auth.kind === 'bearer') {
    const { token } = auth
    if (typeof token !== 'string' || token.length > 16_384 || !bearer.test(token)) return localFailure('invalid-input')
    authHeaders = { Authorization: `Bearer ${token}` }
    protectedValues = [token]
  } else {
    const { confirmedSessionMarker, trustedCsrfToken } = auth
    if (!valid(confirmedSessionMarker, sessionMarker)) return localFailure('invalid-input')
    authHeaders = { 'X-OA-Web-Session': confirmedSessionMarker }
    protectedValues = [confirmedSessionMarker]
    const validCsrf = valid(trustedCsrfToken, csrfToken) && trustedCsrfToken !== confirmedSessionMarker
    if (validCsrf) protectedValues.push(trustedCsrfToken)
    if (command) {
      if (!validCsrf) return localFailure('invalid-input')
      authHeaders['X-CSRF-TOKEN'] = trustedCsrfToken
    }
  }
  const echoesProtectedValue = (value: unknown) => protectedValues.some(secret => hasCredential(value, secret))
  if ((requestId !== undefined && (!valid(requestId, opaqueId) || echoesProtectedValue(requestId)))
    || (command && (echoesProtectedValue(command.idempotencyKey) || echoesProtectedValue(command.appointmentId)))) {
    return localFailure('invalid-input')
  }
  if (callerSignal?.aborted) return localFailure('cancelled')

  const timeout = AbortSignal.timeout(requestTimeoutMs)
  const signal = callerSignal ? AbortSignal.any([callerSignal, timeout]) : timeout
  const interrupted = () => callerSignal?.aborted ? localFailure('cancelled') : localFailure('timeout')
  let response: Response | undefined
  try {
    const headers = new Headers({ Accept: 'application/json', ...authHeaders })
    if (requestId !== undefined) headers.set('X-Request-Id', requestId)
    let body: string | undefined
    if (command) {
      headers.set('Content-Type', 'application/json')
      headers.set('Idempotency-Key', command.idempotencyKey)
      headers.set('If-Match', `"${command.expectedRowVersion}"`)
      body = JSON.stringify({ appointmentId: command.appointmentId })
    }
    response = await fetcher(path, {
      method: command ? 'POST' : 'GET', headers, body, signal,
      mode: 'same-origin', credentials: auth.kind === 'cookie' ? 'same-origin' : 'omit',
      redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer',
    })
    if (signal.aborted) return interrupted()
    const { status } = response
    if (!isExpectedResponse(response, path) || (status !== 200 && ![400, 401, 403, 409, 503].includes(status))) {
      return localFailure('invalid-response')
    }

    const limit = status !== 200 ? errorByteLimit : command ? contextByteLimit : profileByteLimit
    const payload = await readJson(response, limit, signal)
    if (signal.aborted) return interrupted()
    if (!hasFields(payload, 'requestId', 'traceId', status === 200 ? 'data' : 'error')
      || !valid(payload.requestId, opaqueId) || !valid(payload.traceId, uuid)
      || (requestId !== undefined && payload.requestId !== requestId)) {
      return localFailure('invalid-response')
    }
    const correlation = { requestId: payload.requestId, traceId: payload.traceId }
    if (status === 200) {
      if (!isData(payload.data) || echoesProtectedValue(payload)) return localFailure('invalid-response')
      return { ok: true, ...correlation, data: payload.data }
    }
    return echoesProtectedValue(correlation)
      ? localFailure('invalid-response')
      : parseServerError(payload.error, status, command !== undefined, correlation)
  } catch {
    // Never expose exception text, an abort reason, headers, or a raw response.
    return signal.aborted ? interrupted() : localFailure(response ? 'invalid-response' : 'network')
  } finally {
    if (response?.body && !response.bodyUsed) void response.body.cancel().catch(() => {})
  }
}

function isExpectedResponse(response: Response, path: Pm01Path): boolean {
  if (response.redirected || (response.type !== 'basic' && response.type !== 'default')
    || response.headers.get('cache-control')?.toLowerCase() !== 'no-store'
    || !jsonContentType.test(response.headers.get('content-type') ?? '')) return false
  // Direct/synthetic Responses (e.g. local tests) may have no URL. Browser Fetch itself enforces same-origin.
  if (!response.url) return true
  const url = new URL(response.url)
  return url.pathname === path && !url.search && !url.hash && !url.username && !url.password
    && (typeof location === 'undefined' || url.origin === location.origin)
}

async function readJson(response: Response, limit: number, signal: AbortSignal): Promise<unknown> {
  const length = response.headers.get('content-length')
  if (!response.body || (length !== null && (!/^[0-9]{1,6}$/.test(length) || Number(length) > limit))) return
  // Fetch exposes decoded chunks, so Content-Length alone cannot enforce this limit.
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
  const reader = response.body.getReader()
  const cancel = () => { void reader.cancel().catch(() => {}) }
  signal.addEventListener('abort', cancel, { once: true })
  let size = 0
  let text = ''
  try {
    while (true) {
      const chunk = await reader.read()
      if (chunk.done) break
      size += chunk.value.byteLength
      if (size > limit) return
      text += decoder.decode(chunk.value, { stream: true })
    }
    text += decoder.decode()
  } finally {
    signal.removeEventListener('abort', cancel)
    cancel()
    reader.releaseLock()
  }
  return signal.aborted ? undefined : strictJson(text)
}

function strictJson(text: string): unknown {
  // Check depth, duplicate decoded member names and version spelling before JSON.parse can lose them.
  // This scan is only a precheck: JSON.parse validates the complete grammar, including trailing tokens.
  const stack: (Set<string> | undefined)[] = []
  const integer = /[ \t\r\n]*(?:0|[1-9][0-9]{0,15})(?=[ \t\r\n]*[,}])/y
  const colon = /[ \t\r\n]*:/y
  for (let i = 0; i < text.length; i++) {
    const symbol = text[i]
    if (symbol === '{' || symbol === '[') {
      if (stack.length === 4) return
      stack.push(symbol === '{' ? new Set() : undefined)
    } else if (symbol === '}' || symbol === ']') {
      stack.pop()
    } else if (symbol === '"') {
      const start = i++
      while (i < text.length && text[i] !== '"') i += text[i] === '\\' ? 2 : 1
      if (i >= text.length) return
      colon.lastIndex = i + 1
      if (!colon.test(text)) continue
      const members = stack[stack.length - 1]
      const name: string = JSON.parse(text.slice(start, i + 1))
      if (!members || members.has(name)) return
      members.add(name)
      if (name === 'rowVersion') {
        integer.lastIndex = colon.lastIndex
        if (!integer.test(text)) return
      }
    }
  }
  return JSON.parse(text)
}

function parseServerError(error: unknown, status: number, switching: boolean, ids: Correlation): Pm01Result<never> {
  if (!hasFields(error, 'code', 'safeMessage', 'retryable') || typeof error.code !== 'string'
    || !Object.hasOwn(serverErrors, error.code)) return localFailure('invalid-response')
  const code = error.code as Pm01ServerErrorCode
  const [expectedStatus, message, retryable] = serverErrors[code]
  if (status !== expectedStatus || error.safeMessage !== message || error.retryable !== retryable
    || (!switching && (code === 'VERSION_CONFLICT' || code === 'IDEMPOTENCY_CONFLICT'))) {
    return localFailure('invalid-response')
  }
  return { ok: false, error: { kind: 'server', ...ids, status: expectedStatus, code, message, retryable } }
}

function localFailure(kind: keyof typeof localMessages): Pm01Result<never> {
  return { ok: false, error: { kind, message: localMessages[kind] } }
}

function hasFields(value: unknown, ...fields: string[]): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field))
}

function valid(value: unknown, pattern: RegExp): value is string {
  return typeof value === 'string' && pattern.test(value)
}

function isVersion(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

function isLabel(value: unknown, max: number): value is string {
  // OpenAPI maxLength counts Unicode code points, not UTF-16 units.
  return typeof value === 'string' && value.length <= max * 2 && [...value].length <= max
}

function isAppointment(value: unknown): value is Pm01Appointment {
  return hasFields(value, 'appointmentId', 'companyId', 'companyName', 'departmentId', 'departmentName',
    'positionId', 'positionName', 'primary')
    && valid(value.appointmentId, uuid) && valid(value.companyId, uuid) && valid(value.departmentId, uuid)
    && valid(value.positionId, uuid) && isLabel(value.companyName, 200) && isLabel(value.departmentName, 200)
    && isLabel(value.positionName, 100) && typeof value.primary === 'boolean'
}

function isProfile(value: unknown): value is Pm01Profile {
  if (!hasFields(value, 'appointments', 'context', 'rowVersion') || !isVersion(value.rowVersion)
    || !Array.isArray(value.appointments) || value.appointments.length > 100) return false
  const byId = new Map<string, Pm01Appointment>()
  for (const item of value.appointments) {
    if (!isAppointment(item) || byId.has(item.appointmentId.toLowerCase())) return false
    byId.set(item.appointmentId.toLowerCase(), item)
  }
  if (value.context === null) return true
  const current = value.context
  if (!isAppointment(current) || value.rowVersion === 0) return false
  const item = byId.get(current.appointmentId.toLowerCase())
  return item !== undefined && item.companyId.toLowerCase() === current.companyId.toLowerCase()
    && item.departmentId.toLowerCase() === current.departmentId.toLowerCase()
    && item.positionId.toLowerCase() === current.positionId.toLowerCase()
    && item.companyName === current.companyName && item.departmentName === current.departmentName
    && item.positionName === current.positionName && item.primary === current.primary
}

function containsCredential(text: string, token: string): boolean {
  // Drop direct echoes, including an embedded full bearer when long enough not to collide with ordinary labels.
  return text === token || (token.length >= 8 && text.includes(token))
}

function hasCredential(value: unknown, token: string): boolean {
  if (typeof value === 'string') return containsCredential(value, token)
  return value !== null && typeof value === 'object' && Object.values(value).some(entry => hasCredential(entry, token))
}

/** A pair from one server metadata response. Keep it in memory; neither value authenticates a user. */
export interface Pm01WebSessionBinding {
  readonly sessionMarker: string
  readonly csrfToken: string
}

export interface Pm01WebSessionMetadata extends Pm01WebSessionBinding {
  readonly expiresAtMs: number
}

type Failure = { readonly ok: false; readonly error: { readonly kind: 'auth' | 'unavailable'; readonly message: string } }
export type Pm01WebSessionMetadataResult = { readonly ok: true; readonly data: Pm01WebSessionMetadata } | Failure
export type Pm01WebSessionLogoutResult = { readonly ok: true } | Failure
export interface Pm04Organization {
  readonly kind: 'COMPANY' | 'DEPARTMENT'
  readonly id: string
  readonly name: string
}
export interface Pm04OrganizationPage {
  readonly items: readonly Pm04Organization[]
  readonly cursor: string | null
}
type DirectoryFailure = { readonly ok: false; readonly error: { readonly kind: 'auth' | 'denied' | 'unavailable' } }
type DirectoryResult = { readonly ok: true; readonly data: Pm04OrganizationPage } | DirectoryFailure

export interface Pm01WebSessionClient {
  /** Transport metadata only. The caller must independently read the profile before treating it as available. */
  readMetadata(options?: { readonly signal?: AbortSignal }): Promise<Pm01WebSessionMetadataResult>
  /** Use the binding retained for the session being ended; a failed or interrupted request is not confirmation. */
  logout(binding: Pm01WebSessionBinding, options?: { readonly signal?: AbortSignal }): Promise<Pm01WebSessionLogoutResult>
  readOrganizations(sessionMarker: string, cursor: string | null, options?: { readonly signal?: AbortSignal }): Promise<DirectoryResult>
  beginStepUp(binding: Pm01WebSessionBinding, issuer: string, signal: AbortSignal): Promise<string | undefined>
}

const metadataPath = '/oidc/pm01/session'
const logoutPath = '/oidc/pm01/logout'
const directoryPath = '/oidc/pm01/orgs'
const directoryPageSize = 20
const directoryByteLimit = 32 * 1024
const cursorPattern = /^[0-9a-f]{32}$/
const rowIdPattern = /^(?!00000000-0000-0000-0000-000000000000$)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/
const markerPattern = /^(?!0{32}$)[0-9a-f]{32}$/
const csrfPattern = /^[A-Za-z0-9_-]{1,256}$/
const requestIdPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const traceIdPattern = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i
const jsonTypePattern = /^application\/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i
const metadataByteLimit = 4 * 1024
const browserFetch: typeof fetch = (url, init) => globalThis.fetch(url, init)

/** Unwired browser transport for the reserved HTTPS same-origin session endpoints. Injected Fetch must be trusted. */
export function createPm01WebSessionClient(fetcher: typeof fetch = browserFetch): Pm01WebSessionClient {
  return {
    readMetadata(options) {
      return request(fetcher, { kind: 'metadata' }, options?.signal)
    },
    logout(binding, options) {
      return request(fetcher, { kind: 'logout', binding }, options?.signal)
    },
    readOrganizations(sessionMarker, cursor, options) {
      return request(fetcher, { kind: 'directory', sessionMarker, cursor }, options?.signal)
    },
    async beginStepUp(candidate, issuer, callerSignal) {
      let response: Response | undefined
      try {
        const binding = parseBinding(candidate.sessionMarker, candidate.csrfToken)
        const origin = globalThis.location?.origin
        const base = origin ? new URL(origin) : undefined
        const provider = new URL(issuer)
        if (!binding || !base || base.protocol !== 'https:' || base.origin !== origin
          || provider.protocol !== 'https:' || provider.hostname === base.hostname
          || !['localhost', '127.0.0.1'].includes(provider.hostname) || !['localhost', '127.0.0.1'].includes(base.hostname)
          || provider.href !== issuer || !/^\/realms\/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(provider.pathname)
          || provider.username || provider.password || provider.search || provider.hash || callerSignal.aborted) return
        const url = new URL('/oidc/pm01/step-up', base).href
        const signal = AbortSignal.any([callerSignal, AbortSignal.timeout(10_000)])
        response = await fetcher(url, {
          method: 'POST', headers: { 'X-OA-Web-Session': binding.sessionMarker, 'X-CSRF-TOKEN': binding.csrfToken },
          signal, mode: 'same-origin', credentials: 'same-origin', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
        })
        if (signal.aborted || !expectedResponse(response, url) || response.status !== 204
          || !(await hasNoBody(response, signal)) || signal.aborted) return
        const value = response.headers.get('X-OA-Step-Up-Location')
        if (!value || value.length > 4096 || !value.startsWith(`${issuer}/protocol/openid-connect/auth?`)) return
        const target = new URL(value)
        if (target.href === value && target.origin === provider.origin && !target.hash
          && target.pathname === `${provider.pathname}/protocol/openid-connect/auth`
          && target.searchParams.get('redirect_uri') === `${origin}/oidc/pm01/callback`) return target.href
      } catch { /* Do not follow unexpected responses or disclose authorization request details. */ }
      finally { if (response?.body && !response.bodyUsed) void response.body.cancel().catch(() => {}) }
      return undefined
    },
  }
}

type MetadataOperation = { kind: 'metadata' }
type LogoutOperation = { kind: 'logout'; binding: Pm01WebSessionBinding }
type DirectoryOperation = { kind: 'directory'; sessionMarker: string; cursor: string | null }

function request(fetcher: typeof fetch, operation: MetadataOperation, callerSignal?: AbortSignal): Promise<Pm01WebSessionMetadataResult>
function request(fetcher: typeof fetch, operation: LogoutOperation, callerSignal?: AbortSignal): Promise<Pm01WebSessionLogoutResult>
function request(fetcher: typeof fetch, operation: DirectoryOperation, callerSignal?: AbortSignal): Promise<DirectoryResult>
async function request(fetcher: typeof fetch, operation: MetadataOperation | LogoutOperation | DirectoryOperation,
  callerSignal?: AbortSignal): Promise<Pm01WebSessionMetadataResult | Pm01WebSessionLogoutResult | DirectoryResult> {
  let response: Response | undefined
  try {
    const logout = operation.kind === 'logout'
    const headers = new Headers({ Accept: 'application/json' })
    let path = logout ? logoutPath : metadataPath
    if (logout) {
      const binding = parseBinding(operation.binding?.sessionMarker, operation.binding?.csrfToken)
      if (!binding) return failure('unavailable')
      headers.set('X-OA-Web-Session', binding.sessionMarker)
      headers.set('X-CSRF-TOKEN', binding.csrfToken)
    }
    if (operation.kind === 'directory') {
      const { sessionMarker, cursor } = operation
      if (!matches(sessionMarker, markerPattern) || (cursor !== null && !matches(cursor, cursorPattern))) {
        return failure('unavailable')
      }
      headers.set('X-OA-Web-Session', sessionMarker)
      path = cursor === null ? directoryPath : `${directoryPath}?cursor=${cursor}`
    }
    if (callerSignal?.aborted) return failure('unavailable')

    // Resolve the fixed path against the actual browser origin, never the page's overridable base URL.
    const origin = globalThis.location?.origin
    const base = origin ? new URL(origin) : undefined
    if (!base || base.protocol !== 'https:' || base.origin !== origin) return failure('unavailable')
    const url = new URL(path, base).href
    const timeout = AbortSignal.timeout(10_000)
    const signal = callerSignal ? AbortSignal.any([callerSignal, timeout]) : timeout
    response = await fetcher(url, {
      method: logout ? 'POST' : 'GET', headers, signal,
      mode: 'same-origin', credentials: 'same-origin', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
    })
    if (signal.aborted || !expectedResponse(response, url)) return failure('unavailable')
    // Never parse or surface an error body, auth challenge, correlation ID or exception text.
    if (response.status === 401) return failure('auth')
    if (response.status === 403) return operation.kind === 'directory' ? { ok: false, error: { kind: 'denied' } } : failure('auth')
    if (logout) {
      const contentLength = response.headers.get('content-length')
      return response.status === 204 && (contentLength === null || contentLength === '0')
        && await hasNoBody(response, signal) && !signal.aborted ? { ok: true } : failure('unavailable')
    }
    if (response.status !== 200 || !matches(response.headers.get('content-type'), jsonTypePattern)) return failure('unavailable')
    if (operation.kind === 'directory') {
      const data = parseDirectory(await readJson(response, signal, directoryByteLimit, text => strictJson(text, 'directory')))
      return !signal.aborted && data ? { ok: true, data } : failure('unavailable')
    }
    const data = parseMetadata(await readJson(response, signal))
    return !signal.aborted && data ? { ok: true, data } : failure('unavailable')
  } catch {
    return failure('unavailable')
  } finally {
    if (response?.body && !response.bodyUsed) void response.body.cancel().catch(() => {})
  }
}

function expectedResponse(response: Response, url: string): boolean {
  return !response.redirected && response.headers.get('cache-control')?.toLowerCase() === 'no-store'
    // A synthetic Response from a trusted injected Fetch may lack a URL.
    && ((response.type === 'basic' && response.url === url)
      || (response.type === 'default' && (response.url === '' || response.url === url)))
}

function failure(kind: Failure['error']['kind']): Failure {
  return { ok: false, error: { kind, message: kind === 'auth' ? '请重新登录。' : '暂时无法确认会话操作。' } }
}

function parseBinding(sessionMarker: unknown, csrfToken: unknown): Pm01WebSessionBinding | undefined {
  if (matches(sessionMarker, markerPattern) && matches(csrfToken, csrfPattern) && csrfToken !== sessionMarker) {
    return { sessionMarker, csrfToken }
  }
}

function matches(value: unknown, pattern: RegExp): value is string {
  // Comparing the whole match also excludes an otherwise permitted final line terminator in JavaScript's `$`.
  return typeof value === 'string' && pattern.exec(value)?.[0] === value
}

function hasFields(value: unknown, ...fields: string[]): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field))
}

function parseMetadata(json: unknown): Pm01WebSessionMetadata | undefined {
  if (!hasFields(json, 'requestId', 'traceId', 'data', 'meta') || !hasFields(json.meta)
    || !matches(json.requestId, requestIdPattern) || !matches(json.traceId, traceIdPattern)
    || !hasFields(json.data, 'expiresAtMs', 'sessionMarker', 'csrfToken')) return
  const { expiresAtMs, sessionMarker, csrfToken } = json.data
  const binding = parseBinding(sessionMarker, csrfToken)
  if (typeof expiresAtMs !== 'number' || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= 0 || !binding) return
  // Explicit projection: there is no authentication, authorization, correlation or other state in this result.
  return Object.freeze({ expiresAtMs, ...binding })
}

function parseDirectory(json: unknown): Pm04OrganizationPage | undefined {
  if (!hasFields(json, 'requestId', 'traceId', 'data', 'meta')
    || !matches(json.requestId, requestIdPattern) || !matches(json.traceId, traceIdPattern)
    || !hasFields(json.meta, 'cursor') || !Array.isArray(json.data) || json.data.length > directoryPageSize) return
  const { cursor } = json.meta
  if (cursor !== null && (!matches(cursor, cursorPattern) || json.data.length !== directoryPageSize)) return
  const items: Pm04Organization[] = []
  const seen = new Set<string>()
  for (const row of json.data) {
    if (!hasFields(row, 'kind', 'id', 'name') || (row.kind !== 'COMPANY' && row.kind !== 'DEPARTMENT')
      || !matches(row.id, rowIdPattern) || typeof row.name !== 'string' || !row.name.trim()
      || row.name.length > 400 || [...row.name].length > 200 || /[\u0000-\u001f\u007f-\u009f\ud800-\udfff]/u.test(row.name)) return
    const key = `${row.kind}:${row.id}`
    if (seen.has(key)) return
    seen.add(key)
    items.push({ kind: row.kind, id: row.id, name: row.name })
  }
  return { items, cursor }
}

async function readJson(response: Response, signal: AbortSignal, limit = metadataByteLimit,
  parse: (text: string) => unknown = strictJson): Promise<unknown> {
  const length = response.headers.get('content-length')
  if (!response.body || (length !== null && (length.length > String(limit).length
    || !matches(length, /^[0-9]+$/) || Number(length) > limit))) return
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
  let text = ''
  if (await readBounded(response.body, signal, limit, bytes => { text += decoder.decode(bytes, { stream: true }) })) {
    return parse(text + decoder.decode())
  }
}

function hasNoBody(response: Response, signal: AbortSignal): boolean | Promise<boolean> {
  // Some browsers represent an empty network 204 as an empty stream rather than null.
  return response.body === null || readBounded(response.body, signal, 0)
}

async function readBounded(body: ReadableStream<Uint8Array>, signal: AbortSignal, limit: number,
  accept?: (bytes: Uint8Array) => void): Promise<boolean> {
  const reader = body.getReader()
  const cancel = () => { void reader.cancel().catch(() => {}) }
  signal.addEventListener('abort', cancel, { once: true })
  let size = 0
  try {
    while (!signal.aborted) {
      const chunk = await reader.read()
      if (chunk.done) return !signal.aborted
      size += chunk.value.byteLength
      if (size > limit) return false
      accept?.(chunk.value)
    }
    return false
  } finally {
    signal.removeEventListener('abort', cancel)
    cancel()
    reader.releaseLock()
  }
}

function strictJson(text: string, shape: 'metadata' | 'directory' = 'metadata'): unknown {
  // JSON.parse alone silently keeps the last value for a duplicate member.
  const maxDepth = shape === 'directory' ? 3 : 2
  const members: (Set<string> | null)[] = []
  const colon = /[ \t\r\n]*:/y
  const positiveInteger = /[ \t\r\n]*[1-9][0-9]{0,15}(?=[ \t\r\n]*[,}])/y
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (ch === '{' || ch === '[') {
      if (members.length >= maxDepth || (ch === '[' && shape === 'metadata')) return
      members.push(ch === '{' ? new Set() : null)
    } else if (ch === '}' || ch === ']') {
      members.pop()
    } else if (ch === '"') {
      const start = i++
      while (i < text.length && text[i] !== '"') i += text[i] === '\\' ? 2 : 1
      if (i >= text.length) return
      colon.lastIndex = i + 1
      if (!colon.test(text)) continue
      const object = members.at(-1)
      const key: string = JSON.parse(text.slice(start, i + 1))
      if (!object || object.has(key)) return
      object.add(key)
      if (shape === 'metadata' && key === 'expiresAtMs') {
        positiveInteger.lastIndex = colon.lastIndex
        if (!positiveInteger.test(text)) return
      }
    }
  }
  return JSON.parse(text)
}

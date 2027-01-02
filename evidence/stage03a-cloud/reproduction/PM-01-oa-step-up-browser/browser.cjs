'use strict';
const {execFileSync} = require('node:child_process');
const {createHmac, X509Certificate} = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {createInterface} = require('node:readline/promises');
const {setTimeout: delay} = require('node:timers/promises');

const COOKIE = '__Host-OA_PM01';
const ROOT = '/oidc/pm01';
const STEP = `${ROOT}/step-up`;
const CALLBACK = `${ROOT}/callback`;
const LOGIN = '通过可信入口登录';
const STEP_BUTTON = '前往身份提供方补做验证';
const READY = '当前任职';
const TIMEOUT = 12000;
const CLIENT = 'oa-pm01-human';

class ProbeFailure extends Error {}
function check(value, label) {
  if (!value) throw new ProbeFailure(label); // Only fixed, redacted labels are reported.
}

function loopback(value) {
  check(typeof value === 'string', 'expected a loopback HTTPS URL');
  const url = new URL(value);
  check(url.protocol === 'https:' && ['localhost', '127.0.0.1'].includes(url.hostname)
    && !url.username && !url.password && !url.search && !url.hash && url.port !== '0', 'invalid loopback HTTPS URL');
  return url;
}

function validate(config) {
  check(config && typeof config === 'object' && !Array.isArray(config), 'expected an object');
  const fields = ['oa','issuer','chrome','ca','username','password','otp','sessionTtlSeconds'];
  check(Object.keys(config).length === fields.length && fields.every(key => Object.hasOwn(config, key)), 'unexpected settings fields');
  const oa = loopback(config.oa);
  const idp = loopback(config.issuer);
  check(oa.origin === config.oa && idp.href === config.issuer
    && /^\/realms\/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(idp.pathname)
    && oa.hostname !== idp.hostname, 'require exact OA origin and distinct IdP host/issuer');
  check(['chrome', 'ca'].every(key => typeof config[key] === 'string' && path.isAbsolute(config[key])), 'expected absolute artifact paths');
  check(typeof config.username === 'string' && /^pm01-[a-z0-9-]{1,50}$/.test(config.username)
    && typeof config.password === 'string' && config.password.length > 0 && config.password.length <= 256
    && typeof config.otp === 'string' && /^[a-f0-9]{20}$/.test(config.otp), 'require the disposable PM-01 fixture credentials');
  check(Number.isInteger(config.sessionTtlSeconds) && config.sessionTtlSeconds >= 60
    && config.sessionTtlSeconds <= 120, 'require a bounded 60–120 second OA deadline');
  return Object.freeze({...config, oaHost: oa.hostname, idpOrigin: idp.origin, realmPath: idp.pathname});
}

function readSettings(filename) {
  const {O_RDONLY, O_NOFOLLOW, O_NONBLOCK} = fs.constants;
  const fd = fs.openSync(filename, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  try {
    const info = fs.fstatSync(fd);
    check(info.isFile() && info.uid === process.getuid() && (info.mode & 0o7777) === 0o600
      && info.size > 0 && info.size <= 4096, 'use a private settings file (0600, current owner)');
    const data = Buffer.alloc(4097);
    const count = fs.readSync(fd, data, 0, data.length, 0);
    check(count === info.size, 'settings size changed while reading');
    return validate(JSON.parse(data.toString('utf8', 0, count)));
  } finally {
    fs.closeSync(fd);
  }
}

function otp(seed, counter) {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(counter));
  // The fixture stores 20 ASCII hex characters as its raw Keycloak secret, not decoded hex.
  const digest = createHmac('sha1', seed).update(bytes).digest();
  return String((digest.readUInt32BE(digest.at(-1) & 15) & 0x7fffffff) % 1000000).padStart(6, '0');
}

function wrongOtp(seed, counter) {
  // Reject a code outside the ±1 Keycloak look-ahead even across one period boundary.
  const nearby = new Set([-2,-1,0,1,2].map(offset => otp(seed, counter + offset)));
  return Array.from({length: 6}, (_, i) => String(i).padStart(6, '0')).find(code => !nearby.has(code));
}

function authorization(config, href, elevated) {
  check(typeof href === 'string' && href.length <= 4096, 'missing authorization location');
  const target = new URL(href);
  check(target.origin === config.idpOrigin && target.href === href && !target.username && !target.password && !target.hash
    && target.pathname === `${config.realmPath}/protocol/openid-connect/auth`, 'authorization target is not the fixture');
  const q = target.searchParams;
  const one = key => q.getAll(key).length === 1 && q.get(key);
  check(one('client_id') === CLIENT && one('redirect_uri') === config.oa + CALLBACK && one('response_type') === 'code'
    && one('code_challenge_method') === 'S256' && one('code_challenge') && one('nonce') && one('state'), 'invalid authorization parameters');
  if (elevated) {
    check(one('acr_values') === '2' && one('claims'), 'missing configured elevation ACR');
    const acr = JSON.parse(one('claims'))?.id_token?.acr;
    check(acr?.essential === true && acr.values?.length === 1 && acr.values[0] === '2', 'expected essential ACR 2');
  }
  return one('state'); // In-memory correlation only, never in results.
}

const at = (href, origin, pathname) => {
  const url = new URL(href);
  return url.origin === origin && url.pathname === pathname;
};
const button = (page, name) => page.getByRole('button', {name, exact:true});
const ready = page => page.getByRole('heading', {name:READY, exact:true});
const otpField = page => page.locator('input[name="otp"]');
const counter = () => Math.floor(Date.now() / 30000);

async function observe(page, endpoint, marker = null) {
  return page.evaluate(async ({endpoint, marker}) => {
    const r = await fetch(endpoint, {cache:'no-store', credentials:'same-origin', redirect:'error',
      signal:AbortSignal.timeout(5000), headers:marker === null ? {} : {'X-OA-Web-Session':marker}});
    const body = await r.json();
    const result = {status:r.status, hasData:Object.hasOwn(body, 'data'), code:body.error?.code};
    if (endpoint === '/oidc/pm01/session' && r.ok) {
      const {sessionMarker, csrfToken, expiresAtMs} = body.data;
      result.binding = {sessionMarker, csrfToken, expiresAtMs};
    }
    return result; // Profile contents remain in the browser; only status and data presence are returned.
  }, {endpoint, marker});
}

async function session(page) {
  const meta = await observe(page, `${ROOT}/session`);
  const binding = meta.binding;
  check(meta.status === 200 && meta.hasData && /^[a-f0-9]{32}$/.test(binding?.sessionMarker)
    && /^[A-Za-z0-9_-]{43}$/.test(binding?.csrfToken) && Number.isSafeInteger(binding?.expiresAtMs), 'OA metadata is not usable');
  return binding;
}

async function profile(page, marker, status) {
  const r = await observe(page, `${ROOT}/me`, marker);
  check(r.status === status && r.hasData === (status === 200)
    && r.code === ({401:'AUTH_REQUIRED', 403:'ACCESS_DENIED'})[status], `expected profile ${status} with matching response envelope`);
}

async function cookie(context, config) {
  const cookies = (await context.cookies(config.oa)).filter(item => item.name === COOKIE);
  const value = cookies[0];
  check(cookies.length === 1 && value.value && value.domain === config.oaHost && value.path === '/'
    && value.secure && value.httpOnly && value.sameSite === 'Lax', 'expected the host-only Secure HttpOnly Lax OA Cookie');
  check(!(await context.cookies(config.idpOrigin)).some(item => item.name === COOKIE), 'OA Cookie appeared in IdP scope');
  return value;
}

async function noOaProof(request) {
  const headers = await request.allHeaders();
  check(!headers['x-oa-web-session'] && !headers['x-csrf-token'] && !headers.cookie?.includes(`${COOKIE}=`),
    'unexpected OA proof at the IdP');
}

function nativeAction(href, config) {
  const url = new URL(href);
  return url.origin === config.idpOrigin && url.pathname.startsWith(`${config.realmPath}/login-actions/`);
}

async function challenge(page, config, field) {
  await field.waitFor({state:'visible'});
  const action = await field.evaluate(input => input.form?.action);
  check(new URL(page.url()).origin === config.idpOrigin && action && nativeAction(action, config), 'expected the native IdP challenge');
}

async function scenario(context, config, result, setStage) {
  const page = context.pages()[0] ?? await context.newPage();
  const callback = () => page.waitForResponse(r => r.request().isNavigationRequest() && at(r.url(), config.oa, CALLBACK));
  const authRequest = () => page.waitForRequest(r => r.isNavigationRequest() && r.frame() === page.mainFrame()
    && at(r.url(), config.idpOrigin, `${config.realmPath}/protocol/openid-connect/auth`));
  let callbacks = 0;
  page.on('request', req => { if (at(req.url(), config.oa, CALLBACK)) callbacks++; });

  async function landed(response, state) {
    const params = new URL(response.url()).searchParams;
    check(response.status() === 303 && await response.headerValue('location') === '/' && params.get('state') === state
      && params.has('code') && !params.has('error'), 'expected a real successful OA callback and fixed return');
    const headers = await response.headerValues('set-cookie');
    check(headers.filter(line => line.startsWith(`${COOKIE}=`)).length === 1, 'callback did not emit the OA Cookie');
    await page.waitForURL(config.oa + '/');
  }

  setStage('password-only login');
  check((await page.goto(config.oa + '/')).status() === 200, 'OA page did not load');
  const [initialAuth] = await Promise.all([authRequest(), button(page, LOGIN).click()]);
  const loginState = authorization(config, initialAuth.url(), false);
  await noOaProof(initialAuth);
  await challenge(page, config, page.locator('#username'));
  await page.locator('#username').fill(config.username);
  await page.locator('#password').fill(config.password);
  const [initial] = await Promise.all([callback(), page.locator('#kc-login').click()]);
  await landed(initial, loginState);
  await button(page, STEP_BUTTON).waitFor();
  const oldCookie = await cookie(context, config);
  const old = await session(page);
  await profile(page, old.sessionMarker, 403);
  const ttl = config.sessionTtlSeconds * 1000;
  const initialRemaining = old.expiresAtMs - Date.now();
  check(initialRemaining > ttl - 10000 && initialRemaining <= ttl, 'initial deadline does not match the configured OA fixture');
  result.passwordOnly = {metadata:200, profile:403, stepUpUi:true};

  // This separately loaded OA page witnesses the shared browser Cookie while the main page is at the IdP.
  const witness = await context.newPage();
  check((await witness.goto(config.oa + '/')).status() === 200, 'OA witness did not load');
  await button(witness, STEP_BUTTON).waitFor();
  async function unchanged() {
    const binding = await session(witness);
    check((await cookie(context, config)).value === oldCookie.value && binding.sessionMarker === old.sessionMarker
      && binding.csrfToken === old.csrfToken && binding.expiresAtMs === old.expiresAtMs, 'original OA Cookie or metadata changed');
    await profile(witness, old.sessionMarker, 403);
  }
  async function begin() {
    const start = () => page.waitForResponse(r => r.request().method() === 'POST' && at(r.url(), config.oa, STEP));
    const [post, nav] = await Promise.all([start(), authRequest(), button(page, STEP_BUTTON).click()]);
    const target = await post.headerValue('x-oa-step-up-location');
    const headers = await post.request().allHeaders();
    check(post.status() === 204 && post.request().postData() === null && new URL(post.url()).search === ''
      && headers.origin === config.oa && headers['x-oa-web-session'] === old.sessionMarker
      && headers['x-csrf-token'] === old.csrfToken && !(await post.headerValue('location'))
      && !(await post.headerValue('set-cookie')) && target === nav.url(), 'expected a proof-bound POST 204 followed by top-level navigation');
    const state = authorization(config, target, true);
    await noOaProof(nav);
    await challenge(page, config, otpField(page));
    check(!(await page.locator('#password').isVisible()), 'existing SSO unexpectedly challenged for a password');
    return state;
  }

  setStage('abandon OTP challenge');
  const before = callbacks;
  const abandoned = await begin();
  // The native OTP form has no cancel button. Leave it through ordinary browser navigation, not a fabricated OAuth error.
  check((await page.goto(config.oa + '/')).status() === 200, 'could not return to OA after abandonment');
  await button(page, STEP_BUTTON).waitFor();
  await unchanged();
  check(callbacks === before, 'abandoned flow unexpectedly reached the OA callback');
  result.abandoned = {callback:false, metadata:200, profile:403, bindingUnchanged:true};

  setStage('incorrect OTP');
  const state = await begin();
  check(state !== abandoned, 'fresh UI start did not obtain a new authorization state');
  await otpField(page).fill(wrongOtp(config.otp, counter()));
  const [rejected] = await Promise.all([
    page.waitForNavigation({waitUntil:'domcontentloaded'}), otpField(page).press('Enter'),
  ]);
  check(rejected?.status() === 200 && rejected.request().method() === 'POST' && nativeAction(rejected.url(), config)
    && callbacks === before, 'wrong OTP did not stay at the provider');
  await noOaProof(rejected.request());
  await challenge(page, config, otpField(page));
  await unchanged();
  result.wrongOtp = {providerChallenge:true, callback:false, metadata:200, profile:403, bindingUnchanged:true};

  setStage('correct OTP and Cookie rotation');
  // Allow auth_time to advance naturally beyond the second in which password login completed.
  if (Date.now() - (old.expiresAtMs - ttl) < 1100) await delay(1100);
  await otpField(page).fill(otp(config.otp, counter()));
  const [elevated] = await Promise.all([callback(), otpField(page).press('Enter')]);
  await landed(elevated, state);
  await ready(page).waitFor();
  check(callbacks === before + 1 && !(await button(page, STEP_BUTTON).isVisible()), 'unexpected elevation callback/UI state');
  const newCookie = await cookie(context, config);
  const current = await session(page);
  check(newCookie.value !== oldCookie.value && current.sessionMarker !== old.sessionMarker && current.csrfToken !== old.csrfToken,
    'successful OTP did not replace Cookie and proof');
  check(current.expiresAtMs === old.expiresAtMs && Date.now() < old.expiresAtMs, 'elevation did not preserve the live OA deadline');
  await profile(page, current.sessionMarker, 200);
  await profile(page, old.sessionMarker, 401);

  setStage('old browser Cookie before deadline');
  try {
    await context.addCookies([oldCookie]);
    check((await cookie(context, config)).value === oldCookie.value, 'old Cookie was not selected in the browser');
    const oldMeta = await observe(witness, `${ROOT}/session`);
    check(oldMeta.status === 401 && oldMeta.code === 'AUTH_REQUIRED' && !oldMeta.hasData, 'old Cookie still authenticated metadata');
    await profile(witness, old.sessionMarker, 401);
    check(Date.now() < old.expiresAtMs, 'old Cookie rejection was not witnessed before the deadline');
  } finally {
    await context.addCookies([newCookie]);
  }
  check((await cookie(context, config)).value === newCookie.value, 'replacement Cookie was not restored');
  await profile(page, current.sessionMarker, 200);
  result.rotation = {cookieAndProofChanged:true, oldCookieMetadata:401, oldCookieProfile:401, newCookieProfile:200, oldCookieRejectedBeforeDeadline:true};

  setStage('natural expiry at original deadline');
  await page.bringToFront();
  const remaining = old.expiresAtMs - Date.now();
  check(remaining > 0 && remaining <= ttl, 'no pre-expiry read window');
  await delay(remaining + 1000);
  check((await cookie(context, config)).value === newCookie.value, 'replacement Cookie no longer present at deadline check');
  const expired = await observe(page, `${ROOT}/session`);
  check(expired.status === 401 && expired.code === 'AUTH_REQUIRED' && !expired.hasData, 'metadata accepted the expired OA session');
  await profile(page, current.sessionMarker, 401);
  await button(page, '重新登录').waitFor();
  check(!(await ready(page).isVisible()), 'expired profile remained visible');
  result.deadline = {configuredOaTtlSeconds:config.sessionTtlSeconds, unchanged:true, newCookieStillPresent:true,
    expiredMetadata:401, expiredProfile:401, reauthenticationUi:true};
}

async function freshLogin(page, context, config, fromExistingSso = false) {
  check((await page.goto(config.oa + '/')).status() === 200, 'OA page did not load');
  check((await observe(page, `${ROOT}/session`)).status === 401, 'expected no initial session');
  const expectedAuth = page.waitForRequest(r => r.isNavigationRequest() && r.frame() === page.mainFrame()
    && at(r.url(), config.idpOrigin, `${config.realmPath}/protocol/openid-connect/auth`));
  const waitCallback = () => page.waitForResponse(r => r.request().isNavigationRequest() && at(r.url(), config.oa, CALLBACK));
  const early = fromExistingSso ? waitCallback() : null;
  const [request] = await Promise.all([expectedAuth, button(page, LOGIN).click(), ...(early ? [early] : [])]);
  const state = authorization(config, request.url(), false);
  await noOaProof(request);
  let response;
  if (early) response = await early;
  else {
    await challenge(page, config, page.locator('#username'));
    await page.locator('#username').fill(config.username);
    await page.locator('#password').fill(config.password);
    [response] = await Promise.all([waitCallback(), page.locator('#kc-login').click()]);
  }
  const params = new URL(response.url()).searchParams;
  check(response.status() === 303 && await response.headerValue('location') === '/' && params.get('state') === state
    && params.has('code') && !params.has('error'), 'expected correlated callback to OA');
  await page.waitForURL(config.oa + '/');
  await cookie(context, config);
  return session(page);
}

async function loginSelection(context, config, result, setStage) {
  const page = context.pages()[0] ?? await context.newPage();
  setStage('login and independent appointment read-back');
  const binding = await freshLogin(page, context, config);
  await profile(page, binding.sessionMarker, 200);
  await page.getByRole('radio', {name:/Synthetic position A/}).check();
  const selected = page.waitForResponse(r => r.request().method() === 'POST' && at(r.url(), config.oa, `${ROOT}/me/context`));
  await button(page, '确认任职').click();
  check((await selected).status() === 200, 'appointment POST did not succeed');
  const current = await session(page);
  const match = await page.evaluate(async marker => {
    const reply = await fetch('/oidc/pm01/me', {cache:'no-store', credentials:'same-origin', redirect:'error',
      headers:{'X-OA-Web-Session':marker}, signal:AbortSignal.timeout(5000)});
    return reply.status === 200 && (await reply.json()).data?.context?.appointmentId === '11111111-0000-4000-8000-000000000060';
  }, current.sessionMarker);
  check(match, 'independent GET did not return the expected synthetic appointment');
  result.loginSelection = 'PASS: fixed S256 callback, browser Cookie, appointment POST and independent GET';
  setStage('local logout and previous session rejection');
  const oldCookie = await cookie(context, config);
  const [closed] = await Promise.all([
    page.waitForResponse(r => r.request().method() === 'POST' && at(r.url(), config.oa, `${ROOT}/logout`)),
    button(page, '注销本地会话').click(),
  ]);
  check(closed.status() === 204 && (await observe(page, `${ROOT}/session`)).status === 401, 'local logout did not close session');
  await context.addCookies([oldCookie]);
  check((await observe(page, `${ROOT}/session`)).status === 401, 'logged-out browser cookie remained usable');
  result.localLogout = 'PASS: local logout and rejected previous OA cookie';
}

function logoutReturn(location, config, state) {
  const target = typeof location === 'string' && location.length <= 4096 ? new URL(location) : null;
  check(target && target.href === location && at(location, config.oa, `${ROOT}/signed-out`)
    && !target.username && !target.password && !target.hash
    && [...target.searchParams.keys()].join(',') === 'state'
    && typeof state === 'string' && /^[A-Za-z0-9_-]{43}$/.test(state) && target.search === `?state=${state}`,
  'unexpected provider logout return');
  return target.href;
}

async function openProviderLogout(page, context, config, binding, setStage) {
  const start = `${ROOT}/logout/provider`;
  const returned = `${ROOT}/signed-out`;
  const endpoint = `${config.realmPath}/protocol/openid-connect/logout`;
  setStage('same-origin provider logout start');
  const [reply, kind] = await Promise.all([
    page.waitForResponse(r => r.request().method() === 'POST' && at(r.url(), config.oa, start)),
    page.evaluate(async ({start, marker, csrf}) => (await fetch(start, {method:'POST', credentials:'same-origin',
      redirect:'manual', signal:AbortSignal.timeout(8000), headers:{'X-OA-Web-Session':marker,'X-CSRF-TOKEN':csrf}})).type,
    {start, marker:binding.sessionMarker, csrf:binding.csrfToken}),
  ]);
  check(reply.status() === 303 && kind === 'opaqueredirect', 'expected provider logout redirect');
  const raw = await reply.headerValue('location');
  const target = raw && new URL(raw);
  check(target && at(target.href, config.idpOrigin, endpoint) && !target.username && !target.password && !target.hash
    && [...target.searchParams.keys()].sort().join(',') === 'client_id,post_logout_redirect_uri,state'
    && target.searchParams.get('client_id') === CLIENT && target.searchParams.get('post_logout_redirect_uri') === config.oa + returned
    && /^[A-Za-z0-9_-]{16,256}$/.test(target.searchParams.get('state') ?? ''), 'provider logout location is not the fixed fixture');
  check((await observe(page, `${ROOT}/session`)).status === 401, 'OA did not end the local session first');
  const confirm = await context.newPage();
  setStage('native provider confirmation and fixed OA return');
  check((await confirm.goto(target.href)).status() === 200, 'expected native logout confirmation');
  const submit = confirm.locator('#kc-logout');
  await submit.waitFor({state:'visible'});
  const action = new URL(await submit.evaluate(element => element.form?.action));
  check(action.origin === config.idpOrigin && action.pathname.startsWith(endpoint + '/')
    && !(await context.cookies(config.idpOrigin)).some(item => item.name === COOKIE), 'unexpected logout form or cookie scope');
  const postedResponse = () => confirm.waitForResponse(r => r.request().method() === 'POST' && at(r.url(), action.origin, action.pathname));
  const backResponse = () => confirm.waitForResponse(r => at(r.url(), config.oa, returned));
  return {confirm, submit, postedResponse, backResponse, state:target.searchParams.get('state')};
}

async function finishProviderLogout(flow, config) {
  const [posted, back] = await Promise.all([flow.postedResponse(), flow.backResponse(), flow.submit.click()]);
  check(posted.status() === 302 && back.status() === 204
    && logoutReturn(await posted.headerValue('location'), config, flow.state) === back.url(), 'expected native confirmation and approved OA return');
}

async function providerLogout(context, config, result, setStage, deferred = false) {
  const page = context.pages()[0] ?? await context.newPage();
  setStage('provider logout fixture login');
  const binding = await freshLogin(page, context, config);
  const before = await cookie(context, config);
  const flow = await openProviderLogout(page, context, config, binding, setStage);
  const {confirm, submit, postedResponse, backResponse, state} = flow;
  if (deferred) {
    setStage('defer genuine native logout return');
    const [posted, type] = await Promise.all([postedResponse(), submit.evaluate(async element => {
      const form = element.form;
      return (await fetch(form.action, {method:'POST', body:new URLSearchParams(new FormData(form, element)),
        credentials:'same-origin', redirect:'manual', signal:AbortSignal.timeout(8000)})).type;
    })]);
    check(posted.status() === 302 && type === 'opaqueredirect', 'expected a deferred provider return');
    const destination = logoutReturn(await posted.headerValue('location'), config, state);
    check((await observe(page, `${ROOT}/session`)).status === 401, 'old OA session unexpectedly active');
    setStage('new login before delayed OA return');
    const replacement = await freshLogin(page, context, config);
    const replacementCookie = await cookie(context, config);
    const [back] = await Promise.all([backResponse(), confirm.goto(destination).catch(error => {
      if (!error.message.includes('ERR_ABORTED')) throw error; // Chromium may abort navigation for HTTP 204.
    })]);
    const current = await session(page);
    check(back.status() === 204 && current.sessionMarker === replacement.sessionMarker
      && current.csrfToken === replacement.csrfToken && current.expiresAtMs === replacement.expiresAtMs
      && (await cookie(context, config)).value === replacementCookie.value, 'delayed return changed replacement OA session');
    result.lateOaReturn = 'PASS: authentic provider return delayed until after new login; replacement session unchanged';
    return;
  }
  await finishProviderLogout(flow, config);
  await context.addCookies([before]);
  check((await observe(page, `${ROOT}/session`)).status === 401, 'previous OA Cookie remained usable');
  await context.clearCookies({name:COOKIE, domain:config.oaHost});
  await freshLogin(page, context, config); // The native password form must be required after provider logout.
  result.providerLogout = 'PASS: native confirmation, fixed return, previous OA session rejected, fresh credentials required';
}

async function lateIdpConfirmation(context, config, result, setStage) {
  const page = context.pages()[0] ?? await context.newPage();
  setStage('initial password login for delayed IdP confirmation');
  const first = await freshLogin(page, context, config);
  const stale = await openProviderLogout(page, context, config, first, setStage);
  setStage('reenter OA with existing provider SSO');
  const interim = await freshLogin(page, context, config, true);
  const currentExit = await openProviderLogout(page, context, config, interim, setStage);
  await finishProviderLogout(currentExit, config);
  setStage('new password login before original IdP confirmation');
  const replacement = await freshLogin(page, context, config);
  const replacementCookie = await cookie(context, config);
  setStage('submit original unmodified provider form');
  const [posted] = await Promise.all([stale.postedResponse(), stale.submit.click()]);
  check(posted.status() === 400, 'provider did not reject the old confirmation');
  const current = await session(page);
  check(current.sessionMarker === replacement.sessionMarker && current.csrfToken === replacement.csrfToken
    && current.expiresAtMs === replacement.expiresAtMs && (await cookie(context, config)).value === replacementCookie.value,
  'old confirmation changed replacement OA session');
  // Verify IdP SSO still works after a normal OA-only logout, independently of OA metadata.
  const [closed] = await Promise.all([
    page.waitForResponse(r => r.request().method() === 'POST' && at(r.url(), config.oa, `${ROOT}/logout`)),
    button(page, '注销本地会话').click(),
  ]);
  check(closed.status() === 204, 'expected local logout before SSO verification');
  await freshLogin(page, context, config, true);
  result.lateIdpConfirmation = 'PASS: old native confirmation rejected; replacement OA session and provider SSO unchanged';
}

function revocationWindow(binding, now = Date.now()) {
  // Leave enough lifetime for both independent OA observations and cleanup.
  return Math.max(0, Math.min(60000, binding.expiresAtMs - now - 15000));
}

async function directIdpRevocation(context, config, result, setStage) {
  const page = context.pages()[0] ?? await context.newPage();
  setStage('independent IdP revocation baseline');
  const before = await freshLogin(page, context, config);
  const original = await cookie(context, config);
  await profile(page, before.sessionMarker, 200);
  const windowMs = revocationWindow(before);
  check(windowMs >= 15000, 'insufficient original OA lifetime for assisted revocation');
  setStage('operator-assisted revocation of one synthetic IdP session');
  const terminal = createInterface({input:process.stdin, output:process.stderr, terminal:false});
  try {
    const reply = await terminal.question('Revoke only the dedicated fixture session using the isolated IdP admin tool; verify the independent control remains active. Do not enter credentials here. Type REVOKED to continue: ',
      {signal:AbortSignal.timeout(windowMs)});
    check(reply === 'REVOKED', 'operator did not confirm isolated revocation');
  } finally {
    terminal.close();
  }
  setStage('OA rejects still-unexpired original browser session');
  check(Date.now() < before.expiresAtMs && (await cookie(context, config)).value === original.value,
    'original browser Cookie or original OA lifetime changed before validation');
  const meta = await observe(page, `${ROOT}/session`);
  check(meta.status === 401 && !meta.hasData && meta.code === 'AUTH_REQUIRED', 'expected revoked session metadata to be rejected');
  // The metadata endpoint may clear the Cookie. Re-use the original in the same disposable browser for the second assertion.
  await context.addCookies([original]);
  await profile(page, before.sessionMarker, 401);
  check(Date.now() < before.expiresAtMs, 'original OA deadline elapsed before revocation validation finished');
  setStage('independent fresh login after target session revocation');
  await context.clearCookies({name:COOKIE, domain:config.oaHost});
  const fresh = await freshLogin(page, context, config); // Leave the existing IdP browser cookies intact; the native password form is required.
  await profile(page, fresh.sessionMarker, 200);
  result.directIdpRevocation = 'PASS: operator-assisted target revocation; original unexpired Cookie rejected; fresh login succeeds';
}

const EXERCISES = Object.freeze({
  '--run':scenario, '--login-selection':loginSelection, '--provider-logout':providerLogout,
  '--late-oa-return':(...args) => providerLogout(...args, true), '--late-idp-confirmation':lateIdpConfirmation,
  '--direct-idp-revocation':directIdpRevocation,
});

async function browserEnvironment(config, result, setStage, exercise) {
  setStage('configuration and local tools');
  check(!process.env.DEBUG && !process.env.PWDEBUG && !process.env.NODE_DEBUG && !process.env.SSLKEYLOGFILE,
    'debugging or key logging is incompatible with redacted evidence');
  check(process.platform === 'linux' && process.getuid() !== 0 && path.isAbsolute(config.chrome),
    'require Linux, an unprivileged user and an absolute Chrome path');
  fs.accessSync(config.chrome, fs.constants.X_OK);
  if (config.ca) {
    const ca = fs.readFileSync(config.ca, 'utf8').trim();
    check(/^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END CERTIFICATE-----$/.test(ca)
      && new X509Certificate(ca).ca, 'use one disposable public CA certificate');
  }
  const {chromium} = require('playwright'); // Use the operator's already approved local installation.
  const parent = fs.realpathSync(os.tmpdir());
  const home = fs.mkdtempSync(path.join(parent, 'pm01-step-up-'));
  let context;
  try {
    setStage('sandbox and isolated TLS trust');
    const nss = path.join(home, '.pki', 'nssdb');
    fs.mkdirSync(nss, {recursive:true, mode:0o700});
    const certOptions = {stdio:'ignore', timeout:5000, env:{PATH:process.env.PATH, HOME:home, LANG:'C'}};
    execFileSync('certutil', ['-N','--empty-password','-d',`sql:${nss}`], certOptions);
    if (config.ca) execFileSync('certutil', ['-A','-n','Stage 03-A disposable CA','-t','C,,','-i',config.ca,'-d',`sql:${nss}`], certOptions);
    else execFileSync('certutil', ['-L','-d',`sql:${nss}`], certOptions);
    context = await chromium.launchPersistentContext(path.join(home, 'profile'), {
      executablePath:config.chrome, chromiumSandbox:true, headless:true, ignoreHTTPSErrors:false,
      serviceWorkers:'block', acceptDownloads:false, timeout:20000, args:['--lang=en-US'],
      env:{PATH:process.env.PATH, LANG:'C.UTF-8', HOME:home, XDG_CONFIG_HOME:path.join(home,'config'),
        XDG_CACHE_HOME:path.join(home,'cache'), XDG_DATA_HOME:path.join(home,'data')},
    });
    context.setDefaultTimeout(TIMEOUT);
    context.setDefaultNavigationTimeout(TIMEOUT);
    const page = context.pages()[0] ?? await context.newPage();
    await page.goto('chrome://sandbox/');
    const sandbox = await page.locator('body').innerText();
    check(/You are adequately sandboxed/.test(sandbox) && /Seccomp-BPF sandbox\s+Yes/.test(sandbox), 'Chrome did not report expected active sandbox layers');
    await page.goto('chrome://version/');
    const flags = await page.locator('#command_line').innerText();
    check(!/--(?:no-sandbox|disable-(?:setuid-sandbox|seccomp-filter-sandbox|namespace-sandbox|web-security)|ignore-certificate-errors[^\s]*|allow-insecure-localhost|allow-running-insecure-content)(?:=|\s|$)/.test(flags),
      'Chrome command line contains a forbidden flag');
    result.sandbox = {adequate:true, seccompBpf:true, forbiddenFlagsAbsent:true, tlsVerificationEnabled:true};
    if (exercise) {
      // Defense in depth; the approved host still enforces the loopback boundary.
      await context.route('**/*', route => {
        const href = new URL(route.request().url());
        return [config.oa, config.idpOrigin].includes(href.origin) ? route.continue() : route.abort();
      });
      await exercise(context, config, result, setStage);
    }
    setStage('browser cleanup');
  } finally {
    try { await context?.close(); }
    finally {
      check(path.dirname(home) === parent && path.basename(home).startsWith('pm01-step-up-'), 'unexpected temporary profile path');
      fs.rmSync(home, {recursive:true, force:true});
    }
  }
}

if (require.main === module) {
  const mode = process.argv[2];
  if (process.argv.length !== 4 || !(mode === '--host-check' || Object.hasOwn(EXERCISES, mode))) {
    console.error(`Usage (explicit opt-in): node browser.cjs --host-check /absolute/chrome OR ${Object.keys(EXERCISES).join('|')} /private/browser-settings.json`);
    process.exitCode = 2;
  } else {
    const result = {};
    let stage;
    (async () => {
      stage = 'configuration and local tools';
      const config = mode === '--host-check' ? {chrome:process.argv[3]} : readSettings(process.argv[3]);
      if (mode === '--direct-idp-revocation') check(process.stdin.isTTY && process.stderr.isTTY,
        'assisted revocation requires an interactive private terminal');
      await browserEnvironment(config, result, value => { stage = value; }, EXERCISES[mode]);
    })().then(() => {
      result.status = mode === '--host-check' ? 'HOST-SANDBOX-PASS' : 'PASS-LIMITED';
    }).catch(error => {
      // Playwright errors can contain cookies, OTP, callback URLs or selectors; never print them.
      result.status = result.sandbox ? 'FAIL' : 'BLOCKED';
      result.stoppedAt = stage;
      if (error instanceof ProbeFailure) result.assertion = error.message;
      process.exitCode = 1;
    }).finally(() => console.log(JSON.stringify(result, null, 2)));
  }
}

module.exports = {validate, otp, wrongOtp, authorization, logoutReturn, revocationWindow};

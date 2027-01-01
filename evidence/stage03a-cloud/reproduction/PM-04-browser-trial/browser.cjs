'use strict';
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');
const config = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const browser = '/workspace/stage03a-admission/playwright-browsers/chromium-1234/chrome-linux64/chrome';
const tests = {};
let stage = 'sandbox';
const sessionCookie = '__Host-OA_PM01';
const sessionPath = '/oidc/pm01/session';
const idpAuthorization = '/realms/pm01-synthetic/protocol/openid-connect/auth';

async function run() {
  const home = path.join(config.root, 'browser-home');
  const db = path.join(home, '.pki/nssdb');
  fs.mkdirSync(db,{recursive:true});
  execFileSync('certutil',['-N','--empty-password','-d','sql:'+db],{stdio:'ignore'});
  execFileSync('certutil',['-A','-n','Stage 03-A disposable CA','-t','C,,',
    '-i',path.join(config.root,'ca.crt'),'-d','sql:'+db],{stdio:'ignore'});
  const context = await chromium.launchPersistentContext(path.join(home,'profile'),{
    executablePath:browser,headless:true,chromiumSandbox:true,ignoreHTTPSErrors:false,
    env:{...process.env,HOME:home,XDG_CONFIG_HOME:path.join(home,'config'),
      XDG_CACHE_HOME:path.join(home,'cache'),XDG_DATA_HOME:path.join(home,'data')},
    timeout:20000
  });
  try {
    const page = context.pages()[0];
    page.setDefaultTimeout(12000);
    await page.goto('chrome://sandbox/');
    const sandbox = await page.locator('body').innerText();
    assert.match(sandbox,/You are adequately sandboxed/);
    assert.match(sandbox,/Seccomp-BPF sandbox\s+Yes/);
    await page.goto('chrome://version/');
    const flags = await page.locator('#command_line').innerText();
    assert.doesNotMatch(flags,/--no-sandbox|--ignore-certificate-errors|--allow-insecure-localhost/);
    tests.browserSandboxAndTLSVerification = 'PASS';

    stage = 'trusted OA page and sign-in navigation';
    assert.equal((await page.goto(config.oa+'/')).status(),200);
    const sessionStatus = async () => page.evaluate(p => fetch(p,{cache:'no-store'}).then(r=>r.status),sessionPath);
    assert.equal(await sessionStatus(),401);
    const auth = page.waitForRequest(r => new URL(r.url()).origin===config.idp &&
      new URL(r.url()).pathname===idpAuthorization);
    await page.getByRole('button',{name:'通过可信入口登录'}).click();
    const authUrl = new URL((await auth).url());
    assert.equal(authUrl.searchParams.get('redirect_uri'),config.oa+'/oidc/pm01/callback');
    assert.equal(authUrl.searchParams.get('code_challenge_method'),'S256');
    assert.equal(authUrl.searchParams.get('response_type'),'code');

    stage = 'Keycloak login and exact OA callback';
    const before=(await context.cookies(config.oa)).find(c=>c.name===sessionCookie);
    assert.ok(before);
    assert.equal((await context.cookies(config.idp)).some(c=>c.name===sessionCookie),false);
    await page.locator('#username').fill('stage03a-synthetic');
    await page.locator('#password').fill(config.password);
    const callback=page.waitForResponse(r => {
      const url=new URL(r.url());
      return url.origin===config.oa && url.pathname==='/oidc/pm01/callback';
    });
    await page.locator('#kc-login').click();
    assert.equal((await callback).status(),303);
    await page.getByRole('button',{name:'刷新任职'}).waitFor();
    assert.equal(await sessionStatus(),200);
    const after=(await context.cookies(config.oa)).find(c=>c.name===sessionCookie);
    assert.ok(after && after.value !== before.value);
    assert.equal(after.domain,'localhost');
    assert.equal(after.path,'/');
    assert.equal(after.sameSite,'Lax');
    assert.ok(after.secure && after.httpOnly);
    tests.login = 'PASS: S256, exact callback, 303, authenticated metadata';
    tests.rotation = 'PASS: pre-auth cookie replaced; Secure/HttpOnly/host-only/Lax';

    if (process.argv[3] === 'expiry') {
      stage = 'natural expiry with original session';
      const metadata = () => page.evaluate(async p => {
        const response = await fetch(p, {cache:'no-store'});
        const data = (await response.json()).data;
        return { status:response.status, deadline:data?.expiresAtMs, marker:data?.sessionMarker };
      }, sessionPath);
      const profileStatus = marker => page.evaluate(async m => {
        const response = await fetch('/oidc/pm01/me', {
          cache:'no-store', headers:{'X-OA-Web-Session':m}
        });
        return response.status;
      }, marker);
      const start = await metadata();
      assert.equal(start.status, 200);
      assert.ok(Number.isSafeInteger(start.deadline) && start.deadline - Date.now() > 5000);
      assert.ok(start.deadline - Date.now() <= 30000);
      const beforeExpiry = await profileStatus(start.marker);
      assert.equal(beforeExpiry, 200);
      // Observe a normal read before the absolute deadline, without changing
      // either server or browser clocks or terminating the session.
      await new Promise(resolve => setTimeout(resolve, 2000));
      const refresh = await metadata();
      assert.equal(refresh.status, 200);
      assert.equal(refresh.deadline, start.deadline);
      assert.ok(refresh.marker === start.marker);
      await new Promise(resolve => setTimeout(resolve, Math.max(0,start.deadline - Date.now() + 1000)));
      const currentCookie = (await context.cookies(config.oa)).find(c=>c.name===sessionCookie);
      assert.ok(currentCookie?.value === after.value);
      const expiredMetadata = await metadata();
      const expiredProfile = await profileStatus(start.marker);
      assert.equal(expiredMetadata.status,401);
      assert.equal(expiredProfile,401);
      await page.getByRole('button',{name:'重新登录'}).waitFor();
      assert.equal(await page.getByRole('button',{name:'确认任职'}).count(),0);
      tests.naturalExpiry = {
        status:'PASS', configuredAbsoluteTtlSeconds:30, preExpiryProfile:beforeExpiry,
        refreshDidNotExtendDeadline:true, originalCookiePresentAfterDeadline:true,
        postExpiryMetadata:expiredMetadata.status, postExpiryProfile:expiredProfile, uiRequiresReauthentication:true
      };
      return;
    }

    stage = 'synthetic appointment switch';
    await page.getByRole('radio',{name:/Synthetic position A/}).check();
    const selected=page.waitForResponse(r=>r.request().method()==='POST' &&
      new URL(r.url()).pathname==='/oidc/pm01/me/context');
    const independent=page.waitForResponse(r=>r.request().method()==='GET' &&
      new URL(r.url()).pathname==='/oidc/pm01/me');
    await page.getByRole('button',{name:'确认任职'}).click();
    assert.equal((await selected).status(),200);
    const readBack=await independent;
    assert.equal(readBack.status(),200);
    const profile=await readBack.json();
    assert.equal(profile.data.context.appointmentId,'11111111-0000-4000-8000-000000000060');
    tests.appointment = 'PASS: POST 200 and independent GET 200 with expected synthetic appointment';

    stage = 'same-origin directory from selected appointment';
    const readDirectory = async (cursor, marker) => page.evaluate(async ({cursor, marker}) => {
      const query = new URLSearchParams({pageSize:'1'});
      if (cursor) query.set('cursor', cursor);
      const response = await fetch('/oidc/pm01/orgs?' + query, {
        cache:'no-store', credentials:'same-origin', headers:{'X-OA-Web-Session':marker}
      });
      return {status:response.status, cache:response.headers.get('cache-control'), body:await response.json()};
    }, {cursor, marker});
    const marker = await page.evaluate(async path => (await (await fetch(path,{cache:'no-store'})).json()).data.sessionMarker, sessionPath);
    const firstPage = await readDirectory(null, marker);
    assert.equal(firstPage.status, 200);
    assert.equal(firstPage.cache,'no-store');
    assert.equal(firstPage.body.data[0].name,'Synthetic company A');
    assert.deepEqual(Object.keys(firstPage.body.data[0]).sort(),['id','kind','name']);
    const directoryCursor = firstPage.body.meta.cursor;
    assert.match(directoryCursor,/^[0-9a-f]{32}$/);
    const nextPage = await readDirectory(directoryCursor, marker);
    assert.equal(nextPage.status,200);
    assert.equal(nextPage.body.data[0].name,'Synthetic department A');
    assert.equal(nextPage.body.meta.cursor,null);
    tests.directoryPages = 'PASS: selected appointment reaches real directory first and continuation pages';

    stage = 'local logout and old session invalidation';
    const logout=page.waitForResponse(r=>r.request().method()==='POST' &&
      new URL(r.url()).pathname==='/oidc/pm01/logout');
    await page.getByRole('button',{name:'注销本地会话'}).click();
    assert.equal((await logout).status(),204);
    assert.equal(await sessionStatus(),401);
    await context.addCookies([after]);
    assert.equal(await sessionStatus(),401);
    const revokedDirectory = await readDirectory(directoryCursor, marker);
    assert.equal(revokedDirectory.status,401);
    assert.equal('data' in revokedDirectory.body,false);
    assert.equal('meta' in revokedDirectory.body,false);
    tests.directoryRetired = 'PASS: old Cookie and page cursor rejected after logout with no data or cursor';
    tests.localLogout = 'PASS: 204; ordinary request and original authenticated browser cookie both rejected with 401';
    tests.invalidation = 'PASS: logged-out session could not be reused; idle expiry not exercised';
  } finally {
    await context.close();
  }
}

run().catch(error=>{
  tests.blockedAt=stage;
  const msg=String(error.message).split('\n')[0];
  tests.reason=msg.replace(/https?:\/\/[^\s]+/g,'<url>');
  process.exitCode=1;
}).finally(()=>console.log(JSON.stringify(tests,null,2)));

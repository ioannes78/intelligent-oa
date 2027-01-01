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
  const home = path.join(config.root, 'browser-home-' + process.pid);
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
    await page.setViewportSize({width: 1280, height: 800});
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
    await page.getByRole('region',{name:'组织目录'}).waitFor();
    tests.appointment = 'PASS: POST 200 and independent GET 200 with expected synthetic appointment';

    stage = 'desktop directory first page';
    const directory = page.getByRole('region',{name:'组织目录'});
    const orgResponse = () => page.waitForResponse(r => new URL(r.url()).pathname === '/oidc/pm01/orgs');
    const firstResponse = orgResponse();
    await directory.getByRole('button',{name:'读取组织目录',exact:true}).click();
    const first = await firstResponse;
    assert.equal(first.status(),200);
    assert.equal(first.headers()['cache-control'],'no-store');
    await directory.getByText('Synthetic company A',{exact:true}).waitFor();
    assert.equal(await directory.getByRole('listitem').count(),20);
    assert.equal(await directory.getByText('Synthetic company B',{exact:true}).count(),0);
    tests.desktopDirectory = 'PASS: desktop UI fetched and displayed authorized first page';

    stage = 'narrow directory continuation';
    await page.setViewportSize({width:390,height:844});
    const continuation = orgResponse();
    await directory.getByRole('button',{name:'下一页',exact:true}).click();
    const next = await continuation;
    assert.equal(next.status(),200);
    assert.match(new URL(next.url()).searchParams.get('cursor'),/^[0-9a-f]{32}$/);
    await directory.getByText('Synthetic paging department 19',{exact:true}).waitFor();
    assert.equal(await directory.getByRole('listitem').count(),5);
    assert.equal(await directory.getByText('Synthetic company A',{exact:true}).count(),0);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true);
    tests.narrowPagination = 'PASS: new rows rendered at 390px without horizontal overflow';

    stage = 'directory session-expired feedback';
    await context.clearCookies({name:sessionCookie});
    const revoked = orgResponse();
    await directory.getByRole('button',{name:'重新读取首页',exact:true}).click();
    const denied = await revoked;
    assert.equal(denied.status(),401);
    await page.getByRole('button',{name:'重新登录',exact:true}).waitFor();
    assert.equal(await directory.count(),0);
    tests.directoryExpiredFeedback = 'PASS: 401 cleared directory rows and presented sign-in';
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

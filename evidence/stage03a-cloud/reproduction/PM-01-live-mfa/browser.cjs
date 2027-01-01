'use strict';
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {createHmac} = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');

const config = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const executablePath = '/workspace/stage03a-admission/playwright-browsers/chromium-1234/chrome-linux64/chrome';
const results = {};
let stage = 'sandbox and trust';

function otp(offset = 0) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + offset));
  const digest = createHmac('sha1', config.otp).update(counter).digest();
  const position = digest.at(-1) & 15;
  return String((digest.readUInt32BE(position) & 0x7fffffff) % 1000000).padStart(6, '0');
}

async function run() {
  const home = path.join(config.root, 'browser-' + process.pid);
  const nss = path.join(home, '.pki/nssdb');
  fs.mkdirSync(nss,{recursive:true});
  execFileSync('certutil',['-N','--empty-password','-d','sql:'+nss],{stdio:'ignore'});
  execFileSync('certutil',['-A','-n','PM-01 isolated CA','-t','C,,','-i',path.join(config.root,'ca.crt'),'-d','sql:'+nss],
    {stdio:'ignore'});
  const context = await chromium.launchPersistentContext(path.join(home,'profile'),{
    executablePath, headless:true, chromiumSandbox:true, ignoreHTTPSErrors:false, timeout:20000,
    env:{...process.env, HOME:home, XDG_CONFIG_HOME:path.join(home,'config'), XDG_CACHE_HOME:path.join(home,'cache')}
  });
  try {
    const page = context.pages()[0];
    page.setDefaultTimeout(12000);
    await page.goto('chrome://sandbox/');
    assert.match(await page.locator('body').innerText(),/You are adequately sandboxed/);
    assert.match(await page.locator('body').innerText(),/Seccomp-BPF sandbox\s+Yes/);
    await page.goto('chrome://version/');
    assert.doesNotMatch(await page.locator('#command_line').innerText(),/--no-sandbox|--ignore-certificate-errors|--allow-insecure-localhost/);
    results.sandboxTLS = 'PASS';

    const callback = () => page.waitForResponse(r => new URL(r.url()).origin === config.oa
        && new URL(r.url()).pathname === '/oidc/pm01/callback');
    async function begin(user) {
      assert.equal((await page.goto(config.oa + '/')).status(),200);
      const authorization = page.waitForRequest(r => new URL(r.url()).origin === config.idp
        && new URL(r.url()).pathname.endsWith('/protocol/openid-connect/auth'));
      await page.getByRole('button',{name:'通过可信入口登录'}).click();
      assert.equal(new URL((await authorization).url()).searchParams.get('code_challenge_method'),'S256');
      await page.locator('#username').fill(user);
      await page.locator('#password').fill(config.password);
    }

    async function profileStatus() {
      return page.evaluate(async () => {
        const metadata = await fetch('/oidc/pm01/session',{cache:'no-store'});
        const {data} = await metadata.json();
        if (!data?.sessionMarker) return {metadata:metadata.status,profile:null};
        const profile = await fetch('/oidc/pm01/me',{cache:'no-store',headers:{'X-OA-Web-Session':data.sessionMarker}});
        const body = await profile.json();
        return {metadata:metadata.status,profile:profile.status,hasData:Object.hasOwn(body,'data')};
      });
    }

    stage = 'password-only session and application denial';
    await begin('pm01-weak');
    const weakCallback = callback();
    await page.locator('#kc-login').click();
    assert.equal((await weakCallback).status(),303);
    await page.waitForURL(config.oa+'/');
    assert.deepEqual(await profileStatus(),{metadata:200,profile:403,hasData:false});
    results.weakSessionDenied = 'PASS: valid OA session, profile 403 with no profile data';

    stage = 'fresh password and OTP';
    await context.clearCookies();
    await begin('pm01-strong');
    await page.locator('#kc-login').click();
    const input = page.locator('input[name="otp"]');
    await input.waitFor();
    const current = new Set([-1,0,1].map(otp));
    const wrong = ['000000','000001','000002','000003'].find(code=>!current.has(code));
    const rejectedOtp = page.waitForResponse(response => response.request().method() === 'POST'
      && new URL(response.url()).origin === config.idp && new URL(response.url()).pathname.includes('/login-actions/'));
    await input.fill(wrong);
    await input.press('Enter');
    assert.equal((await rejectedOtp).status(),200);
    await page.waitForLoadState();
    await input.waitFor();
    assert.equal(new URL(page.url()).origin, config.idp);
    results.invalidOtpDenied = 'PASS: invalid OTP stays at provider challenge';
    const strongCallback = callback();
    await input.fill(otp());
    await input.press('Enter');
    assert.equal((await strongCallback).status(),303);
    await page.waitForURL(config.oa+'/');
    assert.deepEqual(await profileStatus(),{metadata:200,profile:200,hasData:true});
    results.strongSessionAllowed = 'PASS: signed password and OTP claims accepted by actual profile gate';
  } finally {
    await context.close();
  }
}
run().catch(e => {
  results.blockedAt = stage;
  results.error = e.name;
  if (e.name === 'AssertionError' && typeof e.actual?.profile === 'number') {
    results.observedProfile = e.actual.profile;
    results.observedMetadata = e.actual.metadata;
  }
  process.exitCode = 1;
}).finally(() => console.log(JSON.stringify(results,null,2)));

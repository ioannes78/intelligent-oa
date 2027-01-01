'use strict';
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');

const config = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const chromiumPath = '/workspace/stage03a-admission/playwright-browsers/chromium-1234/chrome-linux64/chrome';
const metadataPath = '/oidc/pm01/session';
const callbackPath = '/oidc/pm01/callback';
const providerPath = '/oidc/pm01/logout/provider';
const returnPath = '/oidc/pm01/signed-out';
const logoutPath = '/realms/pm01-synthetic/protocol/openid-connect/logout';
const results = {};
let activeCase;

function trace(page) {
  page.on('response', response => {
    const url=new URL(response.url());
    if (url.pathname.startsWith('/oidc/') || url.pathname.includes('/protocol/openid-connect/') || url.pathname.includes('/login-actions/')) {
      console.error([activeCase||'control',response.request().method(),response.status(),url.origin,url.pathname].join(' '));
    }
  });
}

function localMatch(url, origin, pathname) {
  const parsed = new URL(url);
  return parsed.origin === origin && parsed.pathname === pathname;
}

async function isolatedBrowser(label) {
  const home = fs.mkdtempSync(path.join(config.root, 'browser-' + label + '-'));
  const database = path.join(home, '.pki/nssdb');
  fs.mkdirSync(database, {recursive:true});
  execFileSync('certutil', ['-N','--empty-password','-d','sql:'+database], {stdio:'ignore'});
  execFileSync('certutil', ['-A','-n','Stage 03-A disposable CA','-t','C,,',
    '-i',path.join(config.root,'ca.crt'),'-d','sql:'+database], {stdio:'ignore'});
  const browser = await chromium.launchPersistentContext(path.join(home,'profile'), {
    executablePath:chromiumPath, headless:true, chromiumSandbox:true, ignoreHTTPSErrors:false,
    env:{...process.env, HOME:home, XDG_CONFIG_HOME:path.join(home,'config'),
      XDG_CACHE_HOME:path.join(home,'cache'), XDG_DATA_HOME:path.join(home,'data')}, timeout:20000
  });
  browser.setDefaultTimeout(13000);
  const page = browser.pages()[0];
  await page.goto('chrome://sandbox/');
  const sandbox = await page.locator('body').innerText();
  assert.match(sandbox,/You are adequately sandboxed/);
  assert.match(sandbox,/Seccomp-BPF sandbox\s+Yes/);
  await page.goto('chrome://version/');
  const flags = await page.locator('#command_line').innerText();
  assert.doesNotMatch(flags,/--no-sandbox|--ignore-certificate-errors|--allow-insecure-localhost/);
  await browser.route(/^https?:\/\//, route => {
    const origin = new URL(route.request().url()).origin;
    return origin === config.oa || origin === config.idp ? route.continue() : route.abort();
  });
  return browser;
}

async function oaStatus(page) {
  return page.evaluate(p=>fetch(p,{cache:'no-store'}).then(r=>r.status),metadataPath);
}

async function atOA(browser) {
  const page=await browser.newPage();
  trace(page);
  assert.equal((await page.goto(config.oa+'/')).status(),200);
  return page;
}

async function authenticated(page) {
  const status = await oaStatus(page);
  assert.equal(status,200);
  const data = await page.evaluate(p=>fetch(p,{cache:'no-store'}).then(r=>r.json()).then(r=>r.data),metadataPath);
  assert.ok(typeof data.sessionMarker==='string' && typeof data.csrfToken==='string');
  return data;
}

async function login(page, expectedPassword) {
  await page.goto(config.oa+'/');
  if (await oaStatus(page) === 200) {
    const done = page.waitForResponse(r=>localMatch(r.url(),config.oa,'/oidc/pm01/logout'));
    await page.getByRole('button',{name:'注销本地会话'}).click();
    assert.equal((await done).status(),204);
  }
  const observed=page.waitForResponse(r=>localMatch(r.url(),config.oa,callbackPath));
  await page.getByRole('button',{name:'通过可信入口登录'}).click();
  const first=await Promise.race([
    observed.then(r=>({response:r})),
    page.locator('#kc-login').waitFor().then(()=>({form:true}))
  ]);
  const asked=Boolean(first.form);
  if (expectedPassword!==undefined) assert.equal(asked,expectedPassword);
  if (asked) {
    assert.equal(new URL(page.url()).origin,config.idp);
    await page.locator('#username').fill('stage03a-synthetic');
    await page.locator('#password').fill(config.password);
    await page.locator('#kc-login').click();
  }
  assert.equal((await observed).status(),303);
  await page.getByRole('button',{name:'刷新任职'}).waitFor();
  await authenticated(page);
  return asked;
}

async function openConfirmation(oaPage, browser) {
  const proof=await authenticated(oaPage);
  // Chromium returns an opaque redirect to page JS. Observe the same
  // browser response at DevTools' response stage, then release it unchanged.
  const devtools=await browser.newCDPSession(oaPage);
  let settle;
  let fail;
  const received=new Promise((resolve,reject)=>{ settle=resolve; fail=reject; });
  const timer=setTimeout(()=>fail(new Error('No browser response at provider exit route')),8000);
  devtools.on('Fetch.requestPaused', async event => {
    try {
      assert.equal(event.request.method,'POST');
      assert.ok(localMatch(event.request.url,config.oa,providerPath));
      const header=event.responseHeaders?.find(h=>h.name.toLowerCase()==='location');
      await devtools.send('Fetch.continueResponse',{requestId:event.requestId});
      settle({status:event.responseStatusCode,location:header?.value});
    } catch (error) {
      fail(error);
    }
  });
  let issued;
  try {
    await devtools.send('Fetch.enable',{patterns:[{urlPattern:config.oa+providerPath,requestStage:'Response'}]});
    const fetching=oaPage.evaluate(async ({url,marker,csrf}) => {
      const response=await fetch(url,{method:'POST',redirect:'manual',credentials:'same-origin',
        headers:{'X-OA-Web-Session':marker,'X-CSRF-TOKEN':csrf}});
      return response.type;
    },{url:providerPath,marker:proof.sessionMarker,csrf:proof.csrfToken});
    [issued]=await Promise.all([received,fetching]);
  } finally {
    clearTimeout(timer);
    await devtools.detach();
  }
  console.error(activeCase+' POST '+issued.status+' '+config.oa+' '+providerPath);
  assert.equal(issued.status,303);
  const target = new URL(issued.location);
  assert.ok(localMatch(target.href,config.idp,logoutPath));
  assert.ok(target.searchParams.get('post_logout_redirect_uri')===config.oa+returnPath);
  assert.ok(target.searchParams.get('client_id')==='oa-pm01-human');
  assert.deepEqual([...target.searchParams.keys()].sort(),['client_id','post_logout_redirect_uri','state']);
  assert.equal(await oaStatus(oaPage),401);
  const confirm=await browser.newPage();
  trace(confirm);
  assert.equal((await confirm.goto(target.href)).status(),200);
  await confirm.locator('#kc-logout').waitFor();
  const action=await confirm.locator('form.form-actions').getAttribute('action');
  assert.ok(new URL(action,confirm.url()).origin===config.idp);
  assert.equal((await browser.cookies(config.idp)).some(c=>c.name.startsWith('__Host-OA_')),false);
  return confirm;
}

async function clickConfirm(page) {
  const form=await page.locator('form.form-actions').getAttribute('action');
  const action=new URL(form,page.url());
  assert.equal(action.origin,config.idp);
  assert.ok(action.pathname.startsWith('/realms/pm01-synthetic/'));
  const posted=page.waitForResponse(r=>r.request().method()==='POST' &&
    localMatch(r.url(),action.origin,action.pathname));
  await page.locator('#kc-logout').click({noWaitAfter:true});
  return posted;
}

async function confirmAndObserveReturn(page) {
  const returned=page.waitForResponse(r=>localMatch(r.url(),config.oa,returnPath));
  assert.equal((await clickConfirm(page)).status(),302);
  assert.equal((await returned).status(),204);
}

async function withFresh(label, test) {
  const browser=await isolatedBrowser(label);
  try {
    await test(browser,await atOA(browser));
  } finally {
    await browser.close();
  }
}

async function recordCase(label, task) {
  activeCase=label;
  try {
    await task();
  } catch (error) {
    results[label]={status:'FAIL',reason:String(error.message).split('\n')[0].replace(/https?:\/\/[^\s]+/g,'<url>')};
    process.exitCode=1;
  }
}

async function main() {
  const control=await isolatedBrowser('control');
  try {
    const controlPage=await atOA(control);
    await login(controlPage,true);

    if (!process.argv[3] || process.argv[3]==='normal') await recordCase('normal', () => withFresh('normal',async (browser,page)=>{
      await login(page,true);
      const confirm=await openConfirmation(page,browser);
      await confirmAndObserveReturn(confirm);
      assert.equal(await oaStatus(page),401);
      assert.equal(await oaStatus(controlPage),200);
      const prompted=await login(page,true);
      results.normal={status:'PASS',oaStart:303,keycloakConfirm:302,oaReturn:204,
        oldOAMetadata:401,independentOAMetadata:200,freshLoginRequiredCredentials:prompted};
    }));

    if (!process.argv[3] || process.argv[3]==='lateOACallback') await recordCase('lateOACallback', () => withFresh('late-oa',async (browser,page)=>{
      await login(page,true);
      const confirm=await openConfirmation(page,browser);
      // Use the browser to submit the unchanged native form and retain its
      // redirect before the browser sends any request to the OA return path.
      const action=new URL(await confirm.locator('form.form-actions').getAttribute('action'),confirm.url());
      assert.ok(action.origin===config.idp && action.pathname.startsWith(logoutPath+'/'));
      const devtools=await browser.newCDPSession(confirm);
      let hold;
      let fail;
      const returned=new Promise((resolve,reject)=>{ hold=resolve; fail=reject; });
      const timer=setTimeout(()=>fail(Error('No Keycloak confirmation redirect')),8000);
      devtools.on('Fetch.requestPaused',async event=>{
        try {
          assert.equal(event.request.method,'POST');
          const location=event.responseHeaders?.find(h=>h.name.toLowerCase()==='location')?.value;
          await devtools.send('Fetch.continueResponse',{requestId:event.requestId});
          hold({status:event.responseStatusCode,location});
        } catch (error) { fail(error); }
      });
      let original;
      try {
        await devtools.send('Fetch.enable',{patterns:[{urlPattern:action.origin+action.pathname+'*',requestStage:'Response'}]});
        const submitted=confirm.evaluate(async ()=>{
          const form=document.querySelector('form.form-actions');
          const button=form.querySelector('#kc-logout');
          const body=new URLSearchParams(new FormData(form,button));
          return (await fetch(form.action,{method:'POST',body,credentials:'same-origin',redirect:'manual'})).type;
        });
        [original]=await Promise.all([returned,submitted]);
      } finally {
        clearTimeout(timer);
        await devtools.detach();
      }
      assert.equal(original.status,302);
      const captured=original.location;
      console.error(activeCase+' POST 302 '+action.origin+' '+action.pathname+' (return deferred)');
      assert.ok(captured && localMatch(captured,config.oa,returnPath));
      assert.equal(await oaStatus(page),401);
      await login(page,true);
      const current=(await authenticated(page)).sessionMarker;
      const observed=confirm.waitForResponse(r=>localMatch(r.url(),config.oa,returnPath));
      await confirm.goto(captured).catch(e=>{
        if (!e.message.includes('ERR_ABORTED')) throw e;
      });
      assert.equal((await observed).status(),204);
      assert.ok((await authenticated(page)).sessionMarker===current);
      assert.equal(await oaStatus(controlPage),200);
      results.lateOACallback={status:'PASS',oldOAMetadataBeforeNewLogin:401,oldOAReturn:204,
        newOAMetadata:200,newSessionMarkerUnchanged:true,independentOAMetadata:200};
    }));

    if (!process.argv[3] || process.argv[3]==='lateKeycloakConfirmation') await recordCase('lateKeycloakConfirmation', () => withFresh('late-keycloak',async (browser,page)=>{
      await login(page,true);
      const stale=await openConfirmation(page,browser);
      // Close the pre-existing SSO session through a separate, ordinary confirmation.
      // The original confirmation page stays open. No action URLs or form values are modified.
      await login(page,false);
      const currentConfirm=await openConfirmation(page,browser);
      await confirmAndObserveReturn(currentConfirm);
      assert.equal(await oaStatus(page),401);
      const prompted=await login(page,true);
      const current=(await authenticated(page)).sessionMarker;
      const response=await clickConfirm(stale);
      await stale.waitForLoadState('domcontentloaded').catch(()=>{});
      const currentStatus=await oaStatus(page);
      const independentStatus=await oaStatus(controlPage);
      results.lateKeycloakConfirmation={status:'OBSERVED',oldIdPNoLongerSSO:prompted,
        staleFormPost:response.status(),currentOAMetadata:currentStatus,
        currentSessionMarkerUnchanged:currentStatus===200 && (await authenticated(page)).sessionMarker===current,
        independentOAMetadata:independentStatus};
      if (currentStatus===200) {
        const stillSSO=!(await login(page));
        results.lateKeycloakConfirmation.currentIdPStillSSO=stillSSO;
      }
      const observation=results.lateKeycloakConfirmation;
      const safe=observation.currentSessionMarkerUnchanged===true &&
        observation.currentIdPStillSSO===true && independentStatus===200;
      observation.status=safe?'PASS':'FAIL';
      if (!safe) process.exitCode=1;
    }));
  } finally {
    await control.close();
  }
}

main().catch(error=>{
  results.blockedAt=activeCase||'independent session setup';
  results.reason=String(error.message).split('\n')[0].replace(/https?:\/\/[^\s]+/g,'<url>');
  process.exitCode=1;
}).finally(()=>console.log(JSON.stringify(results,null,2)));

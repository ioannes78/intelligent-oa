'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {spawnSync} = require('node:child_process');
const {validate, otp, wrongOtp, authorization, logoutReturn, revocationWindow} = require('./browser.cjs');

// Offline only: dummy inputs and RFC 4226 public test vectors, no fixture/browser imports or launches.
const settings = {
  oa:'https://localhost:3443', issuer:'https://127.0.0.1:3543/realms/pm01-synthetic',
  chrome:'/fixture/chrome', ca:'/fixture/ca.crt', username:'pm01-dummy', password:'placeholder',
  otp:'0123456789abcdef0123', sessionTtlSeconds:90,
};
const config = validate(settings);
function auth(patch = {}, endpoint = `${config.issuer}/protocol/openid-connect/auth`) {
  const params = new URLSearchParams({client_id:'oa-pm01-human',redirect_uri:config.oa+'/oidc/pm01/callback',
    response_type:'code',state:'dummy-state',nonce:'dummy-nonce',code_challenge:'dummy-challenge',
    code_challenge_method:'S256',acr_values:'2',claims:JSON.stringify({id_token:{acr:{essential:true,values:['2']}}}), ...patch});
  return `${endpoint}?${params}`;
}

test('settings enforce exact and distinct loopback origins and issuer', () => {
  assert.equal(config.idpOrigin, 'https://127.0.0.1:3543');
  for (const patch of [
    {oa:'https://localhost:3443/'}, {oa:'https://example.invalid'}, {oa:'https://localhost:0'},
    {issuer:'https://localhost:3543/realms/pm01-synthetic'}, {issuer:'http://127.0.0.1:3543/realms/pm01-synthetic'},
    {issuer:'https://x@127.0.0.1:3543/realms/pm01-synthetic'}, {issuer:settings.issuer+'?query=invalid'},
    {issuer:settings.issuer+'/'}, {issuer:settings.issuer+'/protocol/openid-connect'},
  ]) assert.throws(() => validate({...settings,...patch}));
});

test('settings reject unbounded fixtures or unknown launch options', () => {
  for (const patch of [{sessionTtlSeconds:200},{sessionTtlSeconds:0},{sessionTtlSeconds:'90'},{chrome:'chrome'},
    {ca:'ca.crt'},{otp:'placeholder'},{username:'recipient@example.invalid'},{args:[]}]) {
    assert.throws(() => validate({...settings,...patch}));
  }
});

test('authorization only accepts the fixed PKCE and essential ACR contract', () => {
  assert.equal(authorization(config, auth(), true), 'dummy-state');
  for (const patch of [{client_id:'wrong'}, {redirect_uri:config.oa+'/'}, {code_challenge_method:'plain'},
    {nonce:''}, {state:''}, {acr_values:'1'}, {claims:'{}'}]) {
    assert.throws(() => authorization(config, auth(patch), true));
  }
  assert.throws(() => authorization(config, auth()+'&state=duplicate', true));
  assert.throws(() => authorization(config, auth({}, config.idpOrigin+'/other'), true));
  assert.throws(() => authorization(config, auth({}, 'https://example.invalid'), true));
});

test('OTP matches public HOTP vectors; negative OTP avoids adjacent windows', () => {
  const seed = '12345678901234567890';
  assert.equal(otp(seed, 0), '755224');
  assert.equal(otp(seed, 1), '287082');
  for (const count of [2, 5, 100, 999999]) {
    const negative = wrongOtp(seed, count);
    assert.match(negative, /^\d{6}$/);
    assert.ok([-2,-1,0,1,2].every(offset => otp(seed, count + offset) !== negative));
  }
});

test('a late return must be the unchanged fixed OA destination and matching state', () => {
  const state = 'a'.repeat(43);
  const good = `${config.oa}/oidc/pm01/signed-out?state=${state}`;
  assert.equal(logoutReturn(good, config, state), good);
  for (const bad of [null, good.replace('localhost', '127.0.0.1'), good.replace('signed-out','callback'),
    good.replace('?state=', '?%73tate='), good.replace(state, 'b'.repeat(43)), good + '&state=' + state,
    good + '#bad', good + '&redirect_uri=x']) {
    assert.throws(() => logoutReturn(bad, config, state), /unexpected provider logout return/);
  }
});

test('no browser work without explicit opt-in', () => {
  const cli = spawnSync(process.execPath,[require.resolve('./browser.cjs'),'/private/browser-settings.json'],{encoding:'utf8',timeout:3000});
  assert.equal(cli.status,2);
  assert.equal(cli.stdout,'');
  assert.match(cli.stderr,/explicit opt-in/);
});

test('host-only check rejects a relative Chrome path without launching', () => {
  const cli = spawnSync(process.execPath,[require.resolve('./browser.cjs'),'--host-check','relative-chrome'],{encoding:'utf8',timeout:3000,
    env:{PATH:process.env.PATH}});
  assert.equal(cli.status,1);
  assert.equal(cli.stderr,'');
  assert.deepEqual(JSON.parse(cli.stdout),{status:'BLOCKED',stoppedAt:'configuration and local tools',
    assertion:'require Linux, an unprivileged user and an absolute Chrome path'});
});

test('assisted revocation leaves a fixed deadline margin and has a hard cap', () => {
  const binding = {expiresAtMs:90000};
  assert.equal(revocationWindow(binding, 1000), 60000);
  assert.equal(revocationWindow(binding, 60000), 15000);
  assert.equal(revocationWindow(binding, 78000), 0);
  assert.equal(revocationWindow(binding, 100000), 0);
});

test('assisted revocation blocks noninteractive runs before attempting browser tools', () => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pm01-probe-test-'));
  try {
    const file = path.join(root, 'settings.json');
    fs.writeFileSync(file, JSON.stringify(settings), {mode:0o600});
    const cli = spawnSync(process.execPath,[require.resolve('./browser.cjs'),'--direct-idp-revocation',file],
      {encoding:'utf8',timeout:3000,env:{PATH:process.env.PATH}});
    assert.equal(cli.status,1);
    assert.equal(cli.stderr,'');
    assert.deepEqual(JSON.parse(cli.stdout), {status:'BLOCKED',stoppedAt:'configuration and local tools',
      assertion:'assisted revocation requires an interactive private terminal'});
  } finally {
    fs.rmSync(root, {recursive:true,force:true});
  }
});

test('invalid private input reports only a redacted preflight status', () => {
  // The directory cannot satisfy the settings file fstat; subprocess does not reach Playwright.
  for (const mode of ['--run','--login-selection','--provider-logout','--late-oa-return','--late-idp-confirmation']) {
    const cli = spawnSync(process.execPath,[require.resolve('./browser.cjs'),mode,__dirname],{encoding:'utf8',timeout:3000,
      env:{PATH:process.env.PATH}});
    assert.equal(cli.status,1,mode);
    assert.equal(cli.stderr,'');
    assert.deepEqual(JSON.parse(cli.stdout),{status:'BLOCKED',stoppedAt:'configuration and local tools',assertion:'use a private settings file (0600, current owner)'});
  }
});

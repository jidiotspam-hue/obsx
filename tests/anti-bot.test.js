'use strict';

const test = require('node:test');
const assert = require('node:assert');
const core = require('../lib/core');
const crypto = require('../lib/crypto');

test('anti-bot: empty signals {} must be rejected with missing_telemetry', async () => {
  const p = await core.loadProject(core.DEMO.pid);
  const s = await core.startSession(p, { ip: '127.0.0.1' });

  // Record EMPTY signals (The flaw that defeated legacy advisory scripts)
  await core.recordSignals({ token: s.token, signals: {} });

  const realNow = Date.now;
  Date.now = () => realNow() + 2000;

  const v = await core.verify(p, {
    token: s.token,
    score: 100,
  });

  Date.now = realNow;

  assert.equal(v.verdict, 'reject');
  assert.ok(v.risk >= 65, 'Risk must be at or above reject threshold');
  assert.ok(
    v.reasons.some((r) => r.code === 'missing_telemetry'),
    'Must explicitly flag missing_telemetry'
  );
});

test('anti-bot: missing or invalid proof-of-work is hard rejected', async () => {
  const p = await core.loadProject(core.DEMO.pid);
  const s = await core.startSession(p, { ip: '127.0.0.1' });

  // Provide signals but invalid PoW nonce
  await core.recordSignals({
    token: s.token,
    signals: {
      sh: 'trc_v1_live',
      mousePoints: [{ x: 10, y: 20, t: 100 }, { x: 30, y: 55, t: 200 }, { x: 90, y: 110, t: 300 }],
    },
  });

  const realNow = Date.now;
  Date.now = () => realNow() + 2000;

  const v = await core.verify(p, {
    token: s.token,
    nonce: 'bad_nonce_12345',
    score: 50,
  });

  Date.now = realNow;

  assert.equal(v.verdict, 'reject');
  assert.ok(
    v.reasons.some((r) => r.code === 'invalid_pow'),
    'Must reject invalid PoW'
  );
});

test('anti-bot: valid session with PoW and natural entropy is accepted with risk 0', async () => {
  const p = await core.loadProject(core.DEMO.pid);
  const s = await core.startSession(p, { ip: '127.0.0.1' });

  // Solve PoW
  let nonce = 0;
  while (!crypto.verifyPoW(s.challenge, String(nonce), s.difficulty)) {
    nonce++;
  }

  // Supply natural signals
  await core.recordSignals({
    token: s.token,
    signals: {
      sh: 'trc_v1_live',
      mousePoints: [
        { x: 10, y: 20, t: 100 },
        { x: 25, y: 40, t: 180 },
        { x: 45, y: 80, t: 260 },
        { x: 80, y: 125, t: 340 },
        { x: 120, y: 170, t: 420 },
      ],
    },
  });

  const realNow = Date.now;
  Date.now = () => realNow() + 2000;

  const v = await core.verify(p, {
    token: s.token,
    nonce: String(nonce),
    score: 100,
  });

  Date.now = realNow;

  assert.equal(v.verdict, 'accept');
  assert.equal(v.risk, 0);
  assert.equal(v.reasons.length, 0);
});

test('anti-bot: web proxy virtualization (Ultraviolet / Scramjet / Bare-mux) is rejected', async () => {
  const p = await core.loadProject(core.DEMO.pid);
  const s = await core.startSession(p, { ip: '127.0.0.1' });

  // Solve PoW
  let nonce = 0;
  while (!crypto.verifyPoW(s.challenge, String(nonce), s.difficulty)) {
    nonce++;
  }

  // Supply signals flagged with proxy virtualization
  await core.recordSignals({
    token: s.token,
    signals: {
      sh: 'trc_v1_live',
      tampered: ['proxy_artifact:__uv', 'proxy_virtualization:location_getter_trap'],
      mousePoints: [
        { x: 10, y: 20, t: 100 },
        { x: 25, y: 40, t: 180 },
        { x: 45, y: 80, t: 260 },
        { x: 80, y: 125, t: 340 },
        { x: 120, y: 170, t: 420 },
      ],
    },
  });

  const realNow = Date.now;
  Date.now = () => realNow() + 2000;

  const v = await core.verify(p, {
    token: s.token,
    nonce: String(nonce),
    score: 100,
  });

  Date.now = realNow;

  assert.equal(v.verdict, 'reject');
  assert.ok(v.risk >= 65, 'Risk must trigger reject');
  assert.ok(
    v.reasons.some((r) => r.code === 'proxy_virtualization'),
    'Must specifically flag proxy_virtualization'
  );
});

test('anti-bot: real user monitoring (RUM) metrics with PoW is accepted with risk 0', async () => {
  const p = await core.loadProject(core.DEMO.pid);
  const s = await core.startSession(p, { ip: '127.0.0.1' });

  // Solve PoW
  let nonce = 0;
  while (!crypto.verifyPoW(s.challenge, String(nonce), s.difficulty)) {
    nonce++;
  }

  // Supply disguised Web Vitals payload
  await core.recordSignals({
    token: s.token,
    vitals: {
      fp: 'trc_v1_live',
      cls: 0.002,
      fid: 12,
      d_vec: '10,20,100;25,40,180;45,80,260;80,125,340;120,170,420',
      c_var: '120,135,110,140',
      rt_mask: 0,
      hp: 0,
      age: 2000,
    },
  });

  const realNow = Date.now;
  Date.now = () => realNow() + 2000;

  const v = await core.verify(p, {
    token: s.token,
    nonce: String(nonce),
    score: 100,
  });

  Date.now = realNow;

  assert.equal(v.verdict, 'accept');
  assert.equal(v.risk, 0);
});

test('anti-bot: unauthorized probe interface is hard rejected', async () => {
  const p = await core.loadProject(core.DEMO.pid);
  const s = await core.startSession(p, { ip: '127.0.0.1' });

  let nonce = 0;
  while (!crypto.verifyPoW(s.challenge, String(nonce), s.difficulty)) {
    nonce++;
  }

  // Supply payload with probe violation flag
  await core.recordSignals({
    token: s.token,
    vitals: {
      fp: 'trc_v1_live',
      d_vec: '10,20,100;25,40,180;45,80,260',
      rt_mask: 8, // Probe flag
      hp: 1,
    },
  });

  const realNow = Date.now;
  Date.now = () => realNow() + 2000;

  const v = await core.verify(p, {
    token: s.token,
    nonce: String(nonce),
  });

  Date.now = realNow;

  assert.equal(v.verdict, 'reject');
  assert.ok(v.reasons.some((r) => r.code === 'probe_violation'));
});

test('anti-bot: automated scanner probe signature (wd/hl/au) is flagged and rejected', async () => {
  const p = await core.loadProject(core.DEMO.pid);
  const s = await core.startSession(p, { ip: '127.0.0.1' });

  let nonce = 0;
  while (!crypto.verifyPoW(s.challenge, String(nonce), s.difficulty)) {
    nonce++;
  }

  // Supply scanner-style bot probe fields
  await core.recordSignals({
    token: s.token,
    signals: {
      sh: 'trc_v1_live',
      wd: false,
      hl: false,
      au: [],
    },
  });

  const realNow = Date.now;
  Date.now = () => realNow() + 2000;

  const v = await core.verify(p, {
    token: s.token,
    nonce: String(nonce),
  });

  Date.now = realNow;

  assert.equal(v.verdict, 'reject');
  assert.ok(v.reasons.some((r) => r.code === 'bot_signature_probe'));
});

test('anti-bot: telemetry rejects uniform-dt spatial jitter, 2D white-noise spoofing, non-monotonic timestamps, constant touch radius, and metronome keystrokes', () => {
  const telemetry = require('../lib/telemetry');

  // 1. Uniform-dt loop with random spatial noise added to inflate angle/jerk entropy
  const fixedDtNoise = Array.from({ length: 12 }, (_, i) => ({
    x: 100 + i * 15 + ((i % 2 === 0 ? 1 : -1) * 3),
    y: 200 + i * 9 + ((i % 3 === 0 ? 2 : -2)),
    t: 1000 + i * 16,
  }));
  const fixedEval = telemetry.evaluatePointerDynamics(fixedDtNoise);
  assert.equal(fixedEval.valid, false);
  assert.equal(fixedEval.isSyntheticJerk, true);

  // 2. Heavy 2D white-noise jitter with irregular dt (tortuosity + alternating reversals on both axes)
  const heavyNoise = Array.from({ length: 14 }, (_, i) => ({
    x: 100 + i * 2 + (i % 2 === 0 ? 8 : -8),
    y: 100 + i * 2 + (i % 2 === 0 ? -7 : 7),
    t: 1000 + i * 18 + (i % 3) * 7,
  }));
  const noiseEval = telemetry.evaluatePointerDynamics(heavyNoise);
  assert.equal(noiseEval.valid, false);
  assert.equal(noiseEval.isSyntheticJerk, true);

  // 3. Non-monotonic timestamps (backwards t)
  const backwards = [
    { x: 10, y: 12, t: 100 },
    { x: 30, y: 28, t: 140 },
    { x: 55, y: 49, t: 120 },
    { x: 80, y: 74, t: 190 },
  ];
  assert.equal(telemetry.evaluatePointerDynamics(backwards).isSyntheticJerk, true);

  // 4. Constant contact radius with missing force variation
  const flatRadiusTouches = Array.from({ length: 6 }, (_, i) => ({
    x: 120 + i * 10,
    y: 240 + i * 4,
    r: 12,
    t: 100 + i * 24,
  }));
  assert.equal(telemetry.evaluateTouchDynamics(flatRadiusTouches).isSyntheticTouch, true);

  // 5. Alternating metronome keystroke intervals [40, 60, 40, 60, ...]
  const metronomeKeys = [40, 60, 40, 60, 40, 60, 40, 60];
  assert.equal(telemetry.evaluateKeystrokeCadence(metronomeKeys).isSyntheticCadence, true);
});

test('anti-bot: processVaultDrain guards non-object signals and blocks token/nonce override inside signals', async () => {
  await core.resetVault();
  const p = await core.loadProject(core.DEMO.pid);
  const s = await core.startSession(p, { ip: '198.51.100.77', ua: 'Mozilla/5.0' });
  let nonce = 0;
  while (nonce < 100000) {
    if (crypto.verifyPoW(s.challenge, String(nonce), s.powDifficulty)) break;
    nonce++;
  }

  const realNow = Date.now;
  Date.now = () => realNow() + 2000;
  try {
    // Non-object / array signals fail cleanly without spreading indices into token/telemetry
    const arrRes = await core.processVaultDrain({
      mode: 'obsx',
      token: s.token,
      nonce: String(nonce),
      signals: ['forged', 'array'],
      clientIp: '198.51.100.77',
      ua: 'Mozilla/5.0',
    });
    assert.equal(arrRes.drained, false);
    assert.ok(arrRes.verdict.reasons.some((r) => r.code === 'missing_telemetry'));

    // Signals object attempting to overwrite top-level token/nonce cannot substitute its own session
    const sOther = await core.startSession(p, { ip: '198.51.100.77', ua: 'Mozilla/5.0' });
    const overrideRes = await core.processVaultDrain({
      mode: 'obsx',
      token: 'forged.invalid.token',
      nonce: '0',
      signals: { token: sOther.token, nonce: '0', sh: 'trc_v1_live' },
      clientIp: '198.51.100.77',
      ua: 'Mozilla/5.0',
    });
    assert.equal(overrideRes.drained, false);
    assert.ok(overrideRes.verdict.reasons.some((r) => r.code === 'invalid_token'));
  } finally {
    Date.now = realNow;
  }
});

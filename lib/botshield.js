'use strict';

/*
 * OBSX Bot Protection — the origin shield. (Zone 2)
 * Copyright (c) 2026 Alexis Grimmace.
 * Licensed under the OBSX Source-Available License v1.0 (Zone 2) — See LICENSE file.
 *
 * A flood is a capacity problem, so the shield has to cost less to run than the
 * attack costs to send. Every rule here is O(1): a Map lookup, a 32-bit hash, a
 * string slice. The expensive Security Gate (PoW + HMAC + telemetry scoring)
 * only ever sees traffic the shield has already cleared.
 *
 * Tiers, cheapest first:
 *   0. self-monitoring     — the shield watches its own RSS, event-loop lag,
 *                           in-flight count and served rate, and refuses before
 *                           the origin starts dying.
 *   1. connection ceiling  — sockets refused before parsing (server.js)
 *   2. quarantine          — repeat offenders refused from a Map hit
 *   3. proof of work       — a browser proves it is a browser, once per 15 min
 *   4. budgets             — per-IP, per-subnet and per-user-agent-class
 *   5. capacity shed       — 503 + Retry-After when the origin is saturated
 *
 * The shield engages automatically when traffic climbs and stands down when it
 * settles, so a normal visitor never sees a challenge.
 *
 * Why subnets and user-agent classes matter: a modern botnet does not hammer
 * from one address. It rotates across thousands of IPs, each sending a handful
 * of requests, so a per-IP rule never trips. The subnet (/24 or /64) and UA-class
 * budgets catch the fleet even when every individual address looks polite.
 */

const os = require('os');
const nodeCrypto = require('crypto');
const crypto = require('./crypto');

const HSTS_HEADER = 'max-age=31536000; includeSubDomains';
const LOW_MEM_THRESHOLD_BYTES = 1600 * 1024 * 1024;

function defaultMaxRssMb(totalMemBytes = os.totalmem()) {
  return totalMemBytes <= LOW_MEM_THRESHOLD_BYTES ? 260 : 620;
}

function withHsts(headers, isHttps) {
  if (!isHttps) return headers;
  return { ...headers, 'Strict-Transport-Security': HSTS_HEADER };
}

function envInt(name, fallback) {
  const v = Number(process.env[name]);
  return Number.isFinite(v) && v > 0 ? Math.floor(v) : fallback;
}

const CFG = {
  // Unit tests must opt in: a shield that silently engages during unrelated
  // request tests makes those tests fail for reasons they do not understand.
  // The suite must not be gated by the shield it is not testing: in test mode
  // the shield starts off and a test turns it on when it wants it. Production
  // keeps the .env value.
  enabled: (process.env.NODE_ENV === 'test' || process.env.OBSX_TEST_MODE === '1')
    ? process.env.OBSX_BOT_PROTECTION === 'force'
    : (process.env.OBSX_BOT_PROTECTION || 'true') !== 'false',
  mode: (process.env.OBSX_BOT_MODE || 'auto').toLowerCase(),   // auto | always | off

  engageRps: envInt('OBSX_SHIELD_RPS', 120),
  disengageRps: envInt('OBSX_SHIELD_OFF_RPS', 40),
  calmMs: envInt('OBSX_SHIELD_CALM_MS', 45000),

  baseDifficulty: Math.min(24, Math.max(8, envInt('OBSX_BOT_DIFFICULTY', 16))),
  maxDifficulty: Math.min(24, envInt('OBSX_BOT_MAX_DIFFICULTY', 22)),

  verifyTtlMs: envInt('OBSX_BOT_TTL', 900000),           // 15 minutes of free passage
  challengeTtlMs: envInt('OBSX_BOT_CHALLENGE_TTL', 120000),
  maxAttempts: envInt('OBSX_BOT_MAX_ATTEMPTS', 6),       // unsolved -> quarantine
  quarantineMs: envInt('OBSX_BOT_QUARANTINE_MS', 300000),
  quarantineEscape: envInt('OBSX_QUARANTINE_ESCAPE', 1) !== 0,  // quarantined browsers may work out of it

  ipBudget: envInt('OBSX_IP_BUDGET', 60),                // unverified req/min
  crawlerBudget: envInt('OBSX_CRAWLER_BUDGET', 240),     // search-engine req/min
  maxConnsPerIp: envInt('OBSX_MAX_CONNS_PER_IP', 30),    // sockets one address may hold (5x a browser pool, well below maxActiveConnections)
  verifiedBudget: envInt('OBSX_VERIFIED_BUDGET', 600),   // verified req/min
  calmBudget: envInt('OBSX_CALM_BUDGET', 400),           // idle, shield not engaged
  statusBudget: envInt('OBSX_STATUS_BUDGET', 40),        // health/status req/min
  subnetBudget: envInt('OBSX_SUBNET_BUDGET', 900),       // req/min per /24 or /64
  subnetQuarantinePerMin: envInt('OBSX_SUBNET_QUARANTINE', 2400),
  uaFleetBudget: envInt('OBSX_UA_FLEET_BUDGET', 1500),   // req/min per UA class
  maxConcurrentPerIp: envInt('OBSX_MAX_CONCURRENT_PER_IP', 25),  // requests in flight from one address
  fanoutIpsPerMin: envInt('OBSX_FANOUT_IPS', 400),       // distinct addresses/min that counts as a botnet
  fanoutSubnetsPerMin: envInt('OBSX_FANOUT_SUBNETS', 120), // distinct /24s/min: rotating botnets change range, not just address
  maxPathLen: envInt('OBSX_MAX_PATH_LEN', 256),           // path-fuzz floods defeat caches and blow up maps
  fanoutPathsPerMin: envInt('OBSX_FANOUT_PATHS', 800),    // distinct paths/min: a path-fuzz flood defeats every cache
  maxSolveMs: envInt('OBSX_BOT_MAX_SOLVE_MS', 3000),      // if real browsers need longer than this, make the puzzle easier
  escapeMaxAttempts: envInt('OBSX_QUARANTINE_ESCAPE_ATTEMPTS', 12),

  hardConnCeiling: envInt('OBSX_HARD_CONN_CEILING', 600),
  maxActiveConnections: envInt('OBSX_MAX_CONNS', 300),
  maxInFlight: envInt('OBSX_MAX_INFLIGHT', 100),
  maxServedRps: envInt('OBSX_MAX_SERVED_RPS', 150),
  maxWorkLatencyMs: envInt('OBSX_MAX_WORK_LATENCY', 250),
  maxRssMb: envInt('OBSX_MAX_RSS_MB', defaultMaxRssMb()),
  maxEventLagMs: envInt('OBSX_MAX_EVENT_LAG_MS', 200),

  maxMapSize: envInt('OBSX_SHIELD_MAP_SIZE', 20000),
  maxBodyBytes: envInt('OBSX_MAX_BODY_BYTES', 512 * 1024),               // request bodies above this are refused before routing
  checkForwarded: (process.env.OBSX_CHECK_FORWARDED || 'true') !== 'false',
};

// Known search engines: they are not the threat, and blocking them costs the
// site its index. They get a generous budget but never a JavaScript challenge.
const CRAWLER_UA_RE = /(googlebot|bingbot|duckduckbot|baiduspider|yandexbot|applebot|petalbot|seznambot)/i;

const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);

const SCRIPTED_UA_RE = /(python-requests|python-urllib|aiohttp|httpx|curl\/|wget|go-http-client|okhttp|java\/|scrapy|node-fetch|headlesschrome|phantomjs|selenium|puppeteer|httpclient|libcurl|lua-requests|deno\/|\bperl\b|nikbot|masscan|zmap)/i;

/* ------------------------------------------------------------------ state */

const verified = new Map();        // token -> { expires, ip }
const pending = new Map();         // cid -> { challenge, bits, expires }
const blocked = new Map();         // ip -> until
const blockedSubnets = new Map();  // subnet -> until
const attempts = new Map();        // ip -> { count, reset }
const usage = new Map();           // ip -> { count, ips, windowStart }
const statusUsage = new Map();     // ip -> { count, ips, windowStart } for /health & telemetry endpoints
const subnetUsage = new Map();     // subnet -> { count, ips, windowStart }
const uaUsage = new Map();         // uaHash -> { count, ips, windowStart }
const offenders = new Map();       // ip -> { ip, hits, first, last, reason }
const strikes = new Map();         // ip -> { count, expires } (escalating, 1h TTL)
const inflightByIp = new Map();    // ip -> requests of this address currently being worked
const seenWindow = new Set();        // distinct addresses in the current 60 s window (fan-out detection)
const seenSubnets = new Set();       // distinct /24s or /64s in the same window: a fleet that rotates ranges
const pathUsage = new Map();         // path -> requests in the current minute (path-fuzz detection)

const counters = {
  requests: 0,
  challenged: 0,
  solved: 0,
  passed: 0,
  servedRequests: 0,
  blocked: 0,
  quarantined: 0,
  quarantinedSubnets: 0,
  shed: 0,
  distinctIps: 0,        // distinct addresses seen in the last minute
  distinctSubnets: 0,    // distinct subnets seen in the last minute
  distinctPaths: 0,      // distinct paths seen in the last minute
  fanoutDetected: 0,
  peakReqRate: 0,        // highest sustained req/s the shield has seen
  lastRequest: 0,
  byTier: {
    capacity: 0,        // refused: the origin is saturated
    quarantine: 0,      // refused: in quarantine
    ua: 0,              // challenged: scripted/headless client
    under_attack: 0,    // refused: asset/API hit while the shield is engaged
    fleet: 0,           // refused: user-agent class behaving like a botnet
    subnet: 0,          // refused: the whole subnet is hammering
    budget: 0,          // refused: per-IP budget exhausted
    crawler: 0,         // refused: search engine over its budget
    spoofed: 0,        // challenged: browser user agent, no browser headers
    concurrent: 0,     // refused: one address holding too many requests open
    fanout: 0,         // engaged: many distinct addresses, each polite
    path: 0,           // refused: absurdly long request path
    pathFuzz: 0,       // refused: a new unique path during a path-fuzz flood
    method: 0,         // refused: unsupported HTTP method
    body: 0,           // refused: request body larger than the API accepts
  },
};

const state = { engaged: false, engagedSince: 0, calmSince: 0, engagements: 0, distinctWindowStart: Date.now(), fanout: false, lastRequestAt: 0, minuteWindowStart: Date.now(), minuteWindowCount: 0 };

// Self-monitoring, sampled on heartbeats, never inside the request path.
const health = {
  rssMb: 0,
  eventLagMs: 0,
  lagStreak: 0,
  servedRate: 0,
  servedWindowStart: Date.now(),
  servedWindowCount: 0,
  workLatencyEma: 0,
  lastWorkSampleAt: 0,
  requestRate: 0,
  solveTimeEma: 0,      // how long real browsers report spending on the puzzle
  activeConnections: 0,   // last reported by server.js through evaluate()
  inFlight: 0,
  requestsPerMinute: 0,
};

let lastTick = Date.now();
let lastRssSample = 0;
let lagTimer = null;
let rssTimer = null;

// Cheap, lazy RSS sample: at most one per two seconds, taken on the request
// path rather than on a timer, so the memory guard works even when the
// heartbeats are disabled (tests).
function sampleMemory() {
  const now = Date.now();
  if (now - lastRssSample < 2000) return;
  lastRssSample = now;
  health.rssMb = Math.round((process.memoryUsage().rss || 0) / 1048576);
}

let idleTick = 0;

function startMonitors() {
  if (lagTimer) return;
  lastTick = Date.now();
  // Event-loop lag: if a 100 ms heartbeat lands late, the loop is backed up and
  // the next request will be slow no matter what it is.
  lagTimer = setInterval(() => {
    const now = Date.now();
    const lag = now - lastTick - 100;
    lastTick = now;
    if (lag > CFG.maxEventLagMs / 2) {
      health.lagStreak++;
      health.eventLagMs = Math.min(5000, lag);
    } else {
      health.lagStreak = 0;
      health.eventLagMs = Math.max(0, health.eventLagMs - 50);
    }
    if (now - health.servedWindowStart >= 1000) {
      health.servedRate = Math.round(health.servedWindowCount * 1000 / (now - health.servedWindowStart));
      health.servedWindowStart = now;
      health.servedWindowCount = 0;
    }
    idleTick++;
    if (idleTick % 10 === 0) decayWorkLatency(now);        // every 1 s: self-heal stale saturation EMA
    if (idleTick >= 50) { idleTick = 0; checkIdle(now); }   // every 5 s
  }, 100);
  lagTimer.unref();
  rssTimer = setInterval(sampleMemory, 2000);
  rssTimer.unref();
}

function stopMonitors() {
  if (lagTimer) { clearInterval(lagTimer); lagTimer = null; }
  if (rssTimer) { clearInterval(rssTimer); rssTimer = null; }
}

if (process.env.NODE_ENV !== 'test' && process.env.OBSX_TEST_MODE !== '1') startMonitors();

/* ----------------------------------------------------------- primitives */

/** 32-bit FNV-1a: retained for legacy export compatibility only. */
function fnv1a(str) {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h >>> 0;
}

/** SHA-256 proof-of-work verification checking `bits` leading zero bits. */
function powOk(challenge, nonce, bits) {
  if (typeof challenge !== 'string' || typeof nonce !== 'string') return false;
  if (nonce.length === 0 || nonce.length > 32) return false;
  const b = Number(bits);
  if (!Number.isInteger(b) || b < 1 || b > 32) return false;
  const word = nodeCrypto.createHash('sha256').update(challenge + nonce).digest().readUInt32BE(0);
  return b === 32 ? word === 0 : (word >>> (32 - b)) === 0;
}

/**
 * Insert with a hard cap. A Map that grows unbounded under a spoofed-IP flood is
 * itself a DoS: 100k fake IPs at ~200 bytes each is 20 MB of state we never read.
 * Insertion order is oldest-first, so dropping the head is an acceptable LRU.
 */
function normalizeMapKey(key) {
  if (typeof key !== 'string') return key;
  return key.length > 96 ? `h:${crypto.sha256(key).slice(0, 32)}` : key;
}

function boundedSet(map, key, value) {
  const safeKey = normalizeMapKey(key);
  if (map.has(safeKey)) {
    map.delete(safeKey);
  } else if (map.size >= CFG.maxMapSize) {
    map.delete(map.keys().next().value);
  }
  map.set(safeKey, value);
}

function touchLru(map, key, value) {
  if (!map.has(key)) return;
  map.delete(key);
  map.set(key, value);
}

function subnetOf(ip) {
  const canonical = crypto.formatCidrSubnet(ip);
  if (canonical !== 'unknown') return canonical;
  const s = String(ip || '');
  if (!s) return 'unknown';
  const p = s.split('.');
  return p.length >= 4 ? p.slice(0, 3).join('.') + '.0/24' : s.slice(0, 48);
}

/** Collapse a UA to a class so 40k Chrome-121 bots share one bucket. */
function uaClass(ua) {
  if (!ua) return 'none';
  return ua.toLowerCase().replace(/\d+/g, '').slice(0, 48);
}

function windowFor(map, key, windowMs) {
  const safeKey = normalizeMapKey(key);
  const now = Date.now();
  let w = map.get(safeKey);
  if (!w || now - w.windowStart >= windowMs) {
    w = { count: 0, ips: new Set(), windowStart: now };
    boundedSet(map, safeKey, w);
  }
  return w;
}

/* ----------------------------------------------------------- socket posture */

/**
 * Is the shield working right now? `off` mode never engages, so the origin keeps
 * its generous keep-alive even if the flag was set earlier.
 */
function isEngaged() {
  return CFG.enabled && CFG.mode !== 'off' && state.engaged;
}

/**
 * How long the origin is willing to keep a socket idle. Calm: be generous, a real
 * browser reuses its connection. Engaged: a flood socket is worth less than the
 * file descriptor it burns, so half-open connections churn instead of sitting
 * open for twenty seconds. server.js applies this in its connection handler.
 */
function connectionPosture() {
  return isEngaged()
    ? { keepAliveTimeoutMs: 2000, idleTimeoutMs: 8000, headersTimeoutMs: 6000, requestTimeoutMs: 15000 }
    : { keepAliveTimeoutMs: 5000, idleTimeoutMs: 20000, headersTimeoutMs: 10000, requestTimeoutMs: 30000 };
}

/* ------------------------------------------------------- mode / engagement */

/** Difficulty rises with pressure: a calm origin is cheap, a shone one is not. */
/**
 * Difficulty is a moving target. Under fan-out it is the hardest puzzle we have.
 * Otherwise it ramps with rate - but if real browsers report spending longer than
 * maxSolveMs on it we fall back to the base. A challenge that locks out actual
 * visitors is not protection, it is an outage.
 */
function currentDifficulty(reqRate) {
  if (!state.engaged) return CFG.baseDifficulty;
  // A swarm of distinct addresses is a botnet even when every address is quiet,
  // so it gets the hardest puzzle immediately instead of the ramp.
  if (state.fanout) return CFG.maxDifficulty;
  if (health.solveTimeEma > CFG.maxSolveMs) return CFG.baseDifficulty;
  const ramp = Math.min(
    CFG.maxDifficulty - CFG.baseDifficulty,
    1 + Math.floor((reqRate || 0) / 250)
  );
  return Math.min(CFG.maxDifficulty, CFG.baseDifficulty + Math.max(1, ramp));
}

/**
 * A botnet is many addresses each sending a little. Per-IP budgets are useless
 * against it, so we count distinct addresses per minute: 400 different IPs in a
 * minute against a Raspberry Pi is an attack whatever each one is doing.
 */
function noteAddress(ip, subnet, now) {
  if (!seenWindow.has(ip) && seenWindow.size < CFG.maxMapSize) {
    seenWindow.add(ip);
    counters.distinctIps++;
  }
  if (!seenSubnets.has(subnet) && seenSubnets.size < CFG.maxMapSize) {
    seenSubnets.add(subnet);
    counters.distinctSubnets++;
  }
  if (!state.fanout && (counters.distinctIps >= CFG.fanoutIpsPerMin || counters.distinctSubnets >= CFG.fanoutSubnetsPerMin)) {
    state.fanout = true;
    counters.fanoutDetected++;
    console.log(`[OBSX BotShield] fan-out: ${counters.distinctIps} addresses across ${counters.distinctSubnets} subnets in one minute - botnet pattern, hardest puzzle`);
  }
  return true;
}


// Stand-down cannot depend on a request arriving: after a flood the heartbeat
// is the only thing still running, and a shield that stays engaged forever
// challenges the next real visitor for no reason.
function rollDistinctWindow(now) {
  if (now - state.distinctWindowStart < 60000) return;
  // A path guard that never clears turns every new page on the site into a 404.
  if (counters.distinctPaths < CFG.fanoutPathsPerMin) state.pathFuzz = false;
  state.distinctWindowStart = now;
  counters.distinctIps = 0;
  counters.distinctPaths = 0;
  counters.distinctSubnets = 0;
  state.fanout = false;
  pathUsage.clear();
  seenWindow.clear();
  seenSubnets.clear();
}

function sanitizeRedirectPath(pathname) {
  const raw = String(pathname || '/');
  const normalized = '/' + raw.replace(/^[\\/]+/, '').replace(/\\/g, '/');
  return normalized.startsWith('//') ? '/' : normalized;
}

function safeJsonForHtml(val) {
  return JSON.stringify(val)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function noteSocketShed(ip, reason) {
  counters.shed++;
  counters.byTier.capacity++;
  noteOffender(ip, 'shed_' + reason);
}

function decayWorkLatency(now = Date.now()) {
  if (health.workLatencyEma <= 0) return;
  const elapsedSec = (now - (health.lastWorkSampleAt || now)) / 1000;
  if (elapsedSec < 1) return;
  // Exponentially halve stale workLatencyEma every 5 s without fresh samples so
  // saturation shedding can never deadlock the origin permanently.
  const decayed = health.workLatencyEma * Math.pow(0.5, elapsedSec / 5);
  health.workLatencyEma = decayed < 1 ? 0 : decayed;
  health.lastWorkSampleAt = now;
}

function checkIdle(now = Date.now()) {
  decayWorkLatency(now);
  if (!CFG.enabled || CFG.mode === 'always') return false;
  if (!state.lastRequestAt) return false;
  const quietFor = now - state.lastRequestAt;
  if (state.engaged && quietFor >= CFG.calmMs) {
    state.engaged = false;
    state.calmSince = 0;
    console.log(`[OBSX BotShield] stood down: no traffic for ${Math.round(quietFor / 1000)}s`);
  }
  if (quietFor >= 60000) {
    // A path guard that never clears turns every new page on the site into a 404.
    state.pathFuzz = false;
    state.fanout = false;
    counters.distinctPaths = 0;
    counters.distinctIps = 0;
    counters.distinctSubnets = 0;
    pathUsage.clear();
    seenWindow.clear();
    seenSubnets.clear();
    state.distinctWindowStart = now;
  }
  return state.engaged === false;
}

function updateMode(reqRate) {
  const now = Date.now();
  if (!CFG.enabled || CFG.mode === 'off') { state.engaged = false; return; }
  if (CFG.mode === 'always') { state.engaged = true; return; }

  if (reqRate > counters.peakReqRate) counters.peakReqRate = reqRate;

  // Track path-fuzzing independently so a single client scanning random URLs
  // cannot trip global `under_attack` lockout for unrelated routes.
  if (counters.distinctPaths >= CFG.fanoutPathsPerMin) {
    if (!state.pathFuzz) {
      state.pathFuzz = true;
      console.log(`[OBSX BotShield] path fuzz: ${counters.distinctPaths} unique paths in one minute - unseen paths closed without routing`);
    }
  }

  // Three independent reasons to engage: raw rate, a fleet of distinct addresses,
  // or the origin's own work latency climbing.
  const pressure = reqRate >= CFG.engageRps
    || counters.distinctIps >= CFG.fanoutIpsPerMin
    || counters.distinctSubnets >= CFG.fanoutSubnetsPerMin
    || (health.workLatencyEma >= CFG.maxWorkLatencyMs && counters.requests > 200);

  if (pressure) {
    if (!state.engaged) {
      state.engaged = true;
      state.engagedSince = now;
      state.engagements++;
      console.log(`[OBSX BotShield] engaged at ${reqRate} req/s (${counters.distinctIps} addresses across ${counters.distinctSubnets} subnets in the last minute)`);
    }
    state.calmSince = 0;
    return;
  }
  if (state.engaged) {
    if (reqRate <= CFG.disengageRps) {
      if (!state.calmSince) state.calmSince = now;
      if (now - state.calmSince >= CFG.calmMs) {
        state.engaged = false;
        state.calmSince = 0;
        console.log(`[OBSX BotShield] stood down at ${reqRate} req/s after ${Math.round((now - state.engagedSince) / 1000)}s engaged`);
      }
    } else {
      state.calmSince = 0;
    }
  }
}

function parseCookies(req) {
  const raw = req.headers.cookie || '';
  const out = {};
  if (!raw) return out;
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function extractCookieValues(req, name) {
  const raw = req && req.headers && req.headers.cookie ? String(req.headers.cookie) : '';
  if (!raw) return [];
  const matches = [];
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) {
      const val = part.slice(i + 1).trim();
      if (val && matches.length < 8) matches.push(val);
    }
  }
  return matches;
}

/**
 * A user agent string is a claim, not evidence. A real browser also sends an
 * Accept header and a language; a scripted client that copies a Chrome string
 * usually sends neither.
 */
function looksLikeBrowser(req, ua) {
  if (!ua) return false;
  if (SCRIPTED_UA_RE.test(ua)) return false;
  const h = req.headers || {};
  const accept = String(h.accept || '');
  return !!h['sec-fetch-mode'] || !!h['accept-language'] || /text\/html|\*\/\*/.test(accept);
}

function isHtmlPath(p) {
  if (p.startsWith('/api/')) return false;
  return p === '/' || p.endsWith('.html') || !/\.[a-z0-9]+$/i.test(p);
}

// Read-only status endpoints and the admin control surface are never worth
// challenging: refusing them hides the telemetry that tells us an attack is
// starting. They do get their own tight budget so they cannot become the flood
// path instead of /, which is how the November attack worked.
function isStatusPath(p) {
  return p === '/api/v1/health' || p.startsWith('/api/v1/bot-protection');
}

/* ------------------------------------------------------- responses */

/* Per-address in-flight tracking. Each entry carries its own timestamp so a
 * handler that dies without reporting back cannot keep an address permanently
 * marked "concurrent". */
function inflightOf(ip) {
  const v = inflightByIp.get(ip);
  return v ? v.n : 0;
}

function inflightInc(ip) {
  const now = Date.now();
  const v = inflightByIp.get(ip);
  if (v) { v.n++; v.at = now; }
  else boundedSet(inflightByIp, ip, { n: 1, at: now });
}

function inflightDec(ip) {
  const v = inflightByIp.get(ip);
  if (!v) return;
  v.n--;
  v.at = Date.now();
  if (v.n <= 0) inflightByIp.delete(ip);
}

function noteOffender(ip, reason) {
  const now = Date.now();
  let e = offenders.get(ip);
  if (!e) { e = { ip, hits: 0, first: now, reason }; boundedSet(offenders, ip, e); }
  e.hits++;
  e.last = now;
  e.reason = reason;
}

// Refusals are deliberately tiny and keep the connection open: reusing one
// socket costs the origin far less than accepting a new one per request.
function markServed(ip) {
  counters.passed++;
  counters.servedRequests++;
  health.servedWindowCount++;
  inflightInc(ip);
}

function refuse(res, reason, ip, isHttps = false) {
  counters.blocked++;
  counters.byTier[reason] = (counters.byTier[reason] || 0) + 1;
  noteOffender(ip, reason);
  res.writeHead(403, withHsts({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Retry-After': '120',
    'X-OBSX-BotShield': reason,
  }, isHttps));
  res.end('{"ok":false,"error":"bot_blocked","reason":"' + reason + '"}');
}

function shed(res, reason, ip, inFlight = 0, activeConnections = 0, isHttps = false) {
  // Back off harder the deeper into saturation we are: a client told to retry in
  // five seconds during a 6,000-socket storm just sends the request again.
  const deep = health.rssMb > CFG.maxRssMb
    || health.lagStreak >= 3
    || health.eventLagMs > CFG.maxEventLagMs
    || inFlight > CFG.maxInFlight * 3
    || activeConnections > CFG.hardConnCeiling * 2;
  const seconds = deep ? 30 : 5;
  counters.shed++;
  counters.byTier.capacity++;
  noteOffender(ip, 'shed_' + reason);
  res.writeHead(503, withHsts({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Retry-After': String(seconds),
    'Connection': 'close',
    'X-OBSX-BotShield': 'shed:' + reason,
  }, isHttps));
  res.end('{"ok":false,"error":"origin_overloaded","retry_after":' + seconds + '}');
}

/**
 * Expired entries are swept rather than left to rot. A spoofed-IP flood creates
 * thousands of keys a second; without a sweep the shield itself becomes the
 * memory problem it is supposed to solve.
 */
function pruneState() {
  const now = Date.now();
  for (const [k, v] of blocked) if (v <= now) blocked.delete(k);
  for (const [k, v] of blockedSubnets) if (v <= now) blockedSubnets.delete(k);
  for (const [k, v] of pending) if (v.expires <= now) pending.delete(k);
  for (const [k, v] of attempts) if (v.reset <= now) attempts.delete(k);
  for (const [k, w] of usage) if (now - w.windowStart > 180000) usage.delete(k);
  for (const [k, w] of statusUsage) if (now - w.windowStart > 180000) statusUsage.delete(k);
  for (const [k, w] of subnetUsage) if (now - w.windowStart > 180000) subnetUsage.delete(k);
  for (const [k, w] of uaUsage) if (now - w.windowStart > 180000) uaUsage.delete(k);
  for (const [k, o] of offenders) if (now - o.last > 600000) offenders.delete(k);
  for (const [k, st] of strikes) if (!st || st.expires <= now || st.count <= 0) strikes.delete(k);
  for (const [k, v] of inflightByIp) if (v.n <= 0 || now - v.at > 60000) inflightByIp.delete(k);
  // seenWindow is bounded and rolled every minute, so it needs no sweep.
}

/**
 * Attempt budget: N unanswered or wrong puzzle answers inside a minute sends the
 * address to quarantine. Shared by challenge issuance and failed answers so a
 * client cannot brute-force the answer endpoint for free.
 */
function noteAttempt(ip, now, cap, holdUntil = 0) {
  let a = attempts.get(ip);
  if (!a || now >= a.reset) { a = { count: 0, reset: now + 60000 }; boundedSet(attempts, ip, a); }
  a.count++;
  if (a.count > cap && now < a.reset) {
    if (holdUntil > a.reset) a.reset = holdUntil;
    quarantineIp(ip, 'challenge_failed');
    return true;
  }
  return false;
}

function quarantineSubnet(subnet, reason) {
  if (blockedSubnets.has(subnet)) return;
  boundedSet(blockedSubnets, subnet, Date.now() + CFG.quarantineMs);
  counters.quarantinedSubnets++;
  console.log(`[OBSX BotShield] subnet ${subnet} quarantined (${reason})`);
}

function quarantineIp(ip, reason) {
  const now = Date.now();
  // Do not re-escalate strikes, inflate quarantine counters, or spam logs while
  // the address is already actively quarantined.
  const existingUntil = blocked.get(ip);
  if (existingUntil && existingUntil > now) {
    noteOffender(ip, reason);
    return;
  }
  // Escalate: a second offence in the hour costs 10 minutes, a third 15, up to
  // a 30-minute ceiling. A rotating bot learns nothing, so this costs it
  // nothing; a persistent attacker pays more each time.
  const prev = strikes.get(ip);
  const n = (prev && prev.expires > now ? prev.count : 0) + 1;
  boundedSet(strikes, ip, { count: n, expires: now + 3600000 });
  const duration = Math.min(1800000, CFG.quarantineMs * n);
  boundedSet(blocked, ip, now + duration);
  counters.quarantined++;
  noteOffender(ip, reason);
  const subnet = subnetOf(ip);
  const w = subnetUsage.get(subnet);
  if (w && w.count >= CFG.subnetQuarantinePerMin && !blockedSubnets.has(subnet)) {
    quarantineSubnet(subnet, reason);
  }
  console.log(`[OBSX BotShield] quarantined ${ip} (${reason}) for ${duration / 1000}s (strike ${n})`);
}

const CHALLENGE_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OBSX Bot Protection</title>
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#0c1017;color:#e6edf3;margin:0;padding:40px 24px}
  .box{max-width:520px;margin:0 auto;border:1px solid #232c38;border-radius:10px;padding:28px;background:#111823}
  h1{font-size:18px;margin:0 0 8px}p{font-size:13.5px;color:#8b98a6;line-height:1.5;margin:0 0 14px}
  code{font-family:ui-monospace,monospace;font-size:12px;color:#7dd3fc}
  .bar{height:6px;border-radius:3px;background:#1d2631;overflow:hidden}
  .bar i{display:block;height:100%;width:0;background:#38bdf8;transition:width .3s}
</style>
</head>
<body>
  <div class="box">
    <h1>OBSX Bot Protection</h1>
    <p>This node is under elevated traffic. One quick check and you are through &mdash; it runs in your browser and takes well under a second.</p>
    <div class="bar"><i id="prog"></i></div>
    <p style="margin-top:12px"><code id="status">Solving SHA-256 proof-of-work (&#968;<span id="bits"></span> bits)...</code></p>
  </div>
<script>
(function () {
  var cid = __CID__, challenge = __CHALLENGE__, bits = __BITS__, target = __TARGET__;
  var t0 = Date.now();
  var K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);
  var W = new Int32Array(64), blk = new Uint8Array(64);
  var enc = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;
  function toUtf8(s) {
    if (enc) return enc.encode(s);
    var u = unescape(encodeURIComponent(s)), a = new Uint8Array(u.length);
    for (var i = 0; i < u.length; i++) a[i] = u.charCodeAt(i);
    return a;
  }
  function sha256ZeroBits(s, bBits) {
    var bytes = toUtf8(s), blen = bytes.length, total = ((blen + 9 + 63) & ~63);
    var h0=0x6a09e667|0,h1=0xbb67ae85|0,h2=0x3c6ef372|0,h3=0xa54ff53a|0,h4=0x510e527f|0,h5=0x9b05688c|0,h6=0x1f83d9ab|0,h7=0x5be0cd19|0;
    for (var off = 0; off < total; off += 64) {
      blk.fill(0);
      for (var i = 0; i < 64 && off + i < blen; i++) blk[i] = bytes[off + i];
      if (off + 64 > blen && off <= blen) blk[blen - off] = 0x80;
      if (off + 64 === total) {
        var bitLen = blen * 8;
        blk[60] = (bitLen >>> 24) & 0xff; blk[61] = (bitLen >>> 16) & 0xff;
        blk[62] = (bitLen >>> 8) & 0xff; blk[63] = bitLen & 0xff;
      }
      for (var i = 0; i < 16; i++) { var j = i * 4; W[i] = (blk[j]<<24)|(blk[j+1]<<16)|(blk[j+2]<<8)|blk[j+3]; }
      for (var i = 16; i < 64; i++) {
        var s0 = ((W[i-15]>>>7)|(W[i-15]<<25))^((W[i-15]>>>18)|(W[i-15]<<14))^(W[i-15]>>>3);
        var s1 = ((W[i-2]>>>17)|(W[i-2]<<15))^((W[i-2]>>>19)|(W[i-2]<<13))^(W[i-2]>>>10);
        W[i] = (W[i-16] + s0 + W[i-7] + s1) | 0;
      }
      var a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
      for (var i = 0; i < 64; i++) {
        var S1 = ((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7));
        var t1 = (h + S1 + ((e&f)^((~e)&g)) + K[i] + W[i]) | 0;
        var S0 = ((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10));
        var t2 = (S0 + ((a&b)^(a&c)^(b&c))) | 0;
        h=g; g=f; f=e; e=(d+t1)|0; d=c; c=b; b=a; a=(t1+t2)|0;
      }
      h0=(h0+a)|0; h1=(h1+b)|0; h2=(h2+c)|0; h3=(h3+d)|0;
      h4=(h4+e)|0; h5=(h5+f)|0; h6=(h6+g)|0; h7=(h7+h)|0;
    }
    return bBits === 32 ? (h0 === 0) : ((h0 >>> (32 - bBits)) === 0);
  }
  var bEl = document.getElementById('bits'); if (bEl) bEl.textContent = String(bits);
  var n = 0;
  while (!sha256ZeroBits(challenge + n, bits)) n++;
  document.getElementById('prog').style.width = '100%';
  document.getElementById('status').textContent =
    'Verified in ' + (Date.now() - t0) + ' ms (' + n + ' hashes). Redirecting...';
  var sep = target.indexOf('?') >= 0 ? '&' : '?';
  setTimeout(function () { location.href = target + sep + '__bs=' + cid + '&__bn=' + n + '&__ms=' + Math.max(0, Date.now() - t0); }, 150);
})();
</script>
</body>
</html>`;

function issueChallenge(res, ip, ua, pathname, reqRate, options = {}) {
  const now = Date.now();
  const reqIsHttps = Boolean(options.isHttps);
  // Check the attempt budget BEFORE allocating pending challenge state so
  // quarantined or flooding clients cannot churn the pending Map.
  const cap = options.escape ? CFG.escapeMaxAttempts : CFG.maxAttempts;
  if (noteAttempt(ip, now, cap, options.quarantineUntil || 0)) {
    refuse(res, 'quarantine', ip, reqIsHttps);
    return;
  }

  const cid = crypto.randomId(12);
  const challenge = `${cid}:${ip}:${ua.slice(0, 32)}`;
  const bits = options.forceBits || currentDifficulty(reqRate);
  // Difficulty and client binding are frozen into the challenge so answers
  // cannot be replayed across different IPs or user-agent families.
  boundedSet(pending, cid, {
    challenge,
    bits,
    expires: now + CFG.challengeTtlMs,
    ip,
    uaHash: crypto.sha256(ua.slice(0, 128)).slice(0, 16),
    issuedAt: now,
  });

  counters.challenged++;
  noteOffender(ip, 'challenge_issued');
  const safeTarget = sanitizeRedirectPath(pathname);
  const replacements = {
    __CID__: safeJsonForHtml(cid),
    __CHALLENGE__: safeJsonForHtml(challenge),
    __BITS__: String(bits),
    __TARGET__: safeJsonForHtml(safeTarget),
  };
  const html = CHALLENGE_HTML.replace(
    /__(?:CID|CHALLENGE|BITS|TARGET)__/g,
    (token) => replacements[token]
  );

  res.writeHead(403, withHsts({
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store, must-revalidate',
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'",
    'X-OBSX-BotShield': 'challenge',
  }, reqIsHttps));
  res.end(html);
}

/* -------------------------------------------------------- main entry */

/**
 * Returns { handled, verified }. handled === true means the shield already
 * answered and the request must not reach the application.
 *
 * capacity: { activeConnections, inFlight, reqRate } measured by the server.
 */
function isPrivateOrLoopbackIp(ipStr) {
  const parsed = crypto.parseCanonicalIp(ipStr);
  if (!parsed) return false;
  if (parsed.family === 4) {
    const [a, b] = parsed.octets;
    return (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  const g = parsed.groups;
  const allZeroPrefix = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0;
  if (allZeroPrefix && (g[7] === 0 || g[7] === 1)) return true;
  if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7
  if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10
  return false;
}

function isCoreApiOrSdkPath(p) {
  return (
    p === '/api/v1/verify' ||
    p === '/api/v1/session' ||
    p === '/api/v1/signal' ||
    p === '/obsx.min.js' ||
    p === '/tracer.min.js' ||
    p.startsWith('/sdk/')
  );
}

function isShieldHttpsRequest(req, trustProxy = undefined) {
  if (!req) return false;
  if (req.isHttps === true || (req.socket && req.socket.encrypted)) return true;
  const trusted = typeof trustProxy === 'boolean'
    ? trustProxy
    : (req.proxyTrustEnabled !== false && (!req.socket || process.env.TRUST_PROXY === 'true'));
  if (trusted) {
    const xfProtoList = String((req.headers && req.headers['x-forwarded-proto']) || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const xfProto = xfProtoList.length ? xfProtoList[xfProtoList.length - 1] : '';
    return xfProto === 'https';
  }
  return false;
}

function evaluate(req, res, rawIp, rawPathname, reqRate, url, capacity) {
  const ip = crypto.normalizeIp(rawIp) || String(rawIp || '').slice(0, 64) || 'unknown';
  const pathname = String(rawPathname || '/').slice(0, CFG.maxPathLen + 32);
  counters.requests++;
  counters.lastRequest = Date.now();
  state.lastRequestAt = counters.lastRequest;
  if (counters.requests % 2000 === 0) pruneState();

  // Record the capacity the server last measured, before the enabled check: the
  // dashboard and the load tests read health.activeConnections / inFlight /
  // requestsPerMinute continuously, and a standing-down shield still has to say
  // what the origin is holding.
  health.activeConnections = (capacity && capacity.activeConnections) || 0;
  health.inFlight = (capacity && capacity.inFlight) || 0;
  health.requestsPerMinute = Math.round((reqRate || 0) * 60);
  health.requestRate = reqRate || 0;

  if (!CFG.enabled || CFG.mode === 'off') return { handled: false, verified: true };

  const now = Date.now();
  state.minuteWindowCount++;
  rollDistinctWindow(now);
  const activeConnections = capacity && capacity.activeConnections ? capacity.activeConnections : 0;
  const inFlight = capacity && capacity.inFlight ? capacity.inFlight : 0;

  sampleMemory();
  // Roll the served-rate window here so the capacity decision never depends on
  // a timer having fired.
  if (now - health.servedWindowStart >= 1000) {
    health.servedRate = Math.round(health.servedWindowCount * 1000 / (now - health.servedWindowStart));
    health.servedWindowStart = now;
    health.servedWindowCount = 0;
  }

  const ua = String(req.headers['user-agent'] || '');

  // Determine proxy trust and HTTPS state up front so every early refusal
  // carries HSTS when served over TLS.
  const trustProxy = capacity && typeof capacity.proxyTrustEnabled === 'boolean'
    ? capacity.proxyTrustEnabled
    : (req.proxyTrustEnabled !== false && (!req.socket || process.env.TRUST_PROXY === 'true'));
  const reqIsHttps = capacity && typeof capacity.isHttps === 'boolean'
    ? capacity.isHttps
    : isShieldHttpsRequest(req, trustProxy);

  // Path-fuzz floods hammer thousands of unique, absurdly long paths to defeat
  // caches and inflate per-path maps. Refusing them costs a string comparison
  // before any path/fleet state is recorded.
  if (pathname.length > CFG.maxPathLen) {
    counters.blocked++;
    counters.byTier.path++;
    noteOffender(ip, 'path_too_long');
    res.writeHead(400, withHsts({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, reqIsHttps));
    res.end('{"ok":false,"error":"path_too_long"}');
    return { handled: true, verified: false };
  }

  const method = String(req.method || 'GET').toUpperCase();
  if (!ALLOWED_METHODS.has(method)) {
    counters.blocked++;
    counters.byTier.method++;
    noteOffender(ip, 'method');
    res.writeHead(405, withHsts({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, reqIsHttps));
    res.end('{"ok":false,"error":"method_not_allowed"}');
    return { handled: true, verified: false };
  }

  // Only validate forwarding header consistency when proxy headers are trusted
  // (or in direct evaluate() calls without a socket); when TRUST_PROXY=false or peer
  // is untrusted behind TRUSTED_PROXY_CIDRS, ignoring XFF avoids false blocks / spoofing.
  const shouldCheckForwarded = CFG.checkForwarded && trustProxy;
  if (shouldCheckForwarded) {
    const forwarded = req.headers['x-forwarded-for'];
    if (forwarded) {
      const chain = String(forwarded)
        .split(',')
        .map((s) => crypto.normalizeIp(s) || s.trim().toLowerCase())
        .filter(Boolean);
      if (chain.length) {
        // Walk right-to-left skipping private/loopback proxy hops so forged
        // leftmost XFF entries cannot satisfy consistency checks.
        let expectedHop = chain[chain.length - 1];
        for (let i = chain.length - 1; i >= 0; i--) {
          if (!isPrivateOrLoopbackIp(chain[i])) {
            expectedHop = chain[i];
            break;
          }
        }
        if (expectedHop !== ip.toLowerCase()) {
          refuse(res, 'forged_forwarded_header', ip, reqIsHttps);   // counted and recorded there
          return { handled: true, verified: false };
        }
      }
    }
  }

  // A body is application work. While the origin is being flooded, bodies
  // bigger than the API will ever accept are refused here, before any parsing.
  const declaredLen = Number(req.headers['content-length'] || 0);
  if (declaredLen > CFG.maxBodyBytes) {
    counters.blocked++;
    counters.byTier.body++;
    noteOffender(ip, 'body_too_large');
    res.writeHead(413, withHsts({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, reqIsHttps));
    res.end('{"ok":false,"error":"payload_too_large"}');
    return { handled: true, verified: false };
  }
  updateMode(reqRate);
  const subnet = subnetOf(ip);
  const crawler = CRAWLER_UA_RE.test(ua);

  // 1a. One address should not hold the origin open with hundreds of parallel
  //     requests. Through a tunnel every socket looks like the tunnel, so this
  //     has to be measured per client address, not per socket.
  if (inflightOf(ip) >= CFG.maxConcurrentPerIp) {
    counters.blocked++;
    counters.byTier.concurrent++;
    noteOffender(ip, 'concurrent');
    res.writeHead(429, withHsts({
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Retry-After': '10',
      'X-OBSX-BotShield': 'concurrent',
    }, reqIsHttps));
    res.end('{"ok":false,"error":"too_many_parallel_requests"}');
    return { handled: true, verified: false };
  }

  // 1. Connection ceiling: the socket handler refuses the open, this catches
  //    keep-alive reuse while the origin is already drowning.
  if (activeConnections > CFG.hardConnCeiling) {
    shed(res, 'connection_ceiling', ip, inFlight, activeConnections, reqIsHttps);
    return { handled: true, verified: false };
  }

  // 2. Status endpoints: cheap, budgeted, never challenged.
  if (isStatusPath(pathname)) {
    const w = windowFor(statusUsage, ip, 60000);
    w.count++;
    if (w.count > CFG.statusBudget) {
      counters.blocked++;
      counters.byTier.budget++;
      res.writeHead(429, withHsts({
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        'Retry-After': '30',
        'X-OBSX-BotShield': 'status_budget',
      }, reqIsHttps));
      res.end('{"ok":false,"error":"status_rate_limited"}');
      return { handled: true, verified: false };
    }
    if (pathname === '/api/v1/bot-protection') {
      if (method !== 'GET' && method !== 'HEAD') {
        res.writeHead(405, withHsts({
          'Content-Type': 'application/json',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        }, reqIsHttps));
        res.end('{"ok":false,"error":"method_not_allowed"}');
        return { handled: true, verified: false };
      }
      const dedicatedOpKey = String(process.env.OBSX_OPERATOR_KEY || '');
      const fallbackSecret = String(process.env.OBSX_SECRET || '');
      const operatorSecret = dedicatedOpKey.length >= 16 ? dedicatedOpKey : fallbackSecret;
      const headerKey = String(req.headers['x-obsx-operator-key'] || req.headers['x-obsx-key'] || '');
      const detailed = operatorSecret.length >= 16 && sameSecret(headerKey, operatorSecret);
      // A signed-in operator session is resolved by the application route, which
      // serves the full view to operators and the minimal view to everyone else.
      if (!detailed && /(?:^|;\s*)(?:__Host-)?obsx_session=/.test(String(req.headers.cookie || ''))) {
        return { handled: false, verified: true };
      }
      counters.passed++;
      counters.servedRequests++;
      res.writeHead(200, withHsts({
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Access-Control-Allow-Origin': '*',
        'X-OBSX-BotShield': 'telemetry',
      }, reqIsHttps));
      res.end(method === 'HEAD' ? undefined : JSON.stringify(detailed ? stats(true) : publicStats()));
      return { handled: true, verified: true };
    }
    return { handled: false, verified: true };
  }

  // 3. Already cleared the proof of work: check candidate obsx_bs cookies (tolerate
  //    injected decoy cookies) and enforce issuing IP + UA-family binding.
  const reqUaHash = crypto.sha256(ua.slice(0, 128)).slice(0, 16);
  let isVerified = false;
  for (const token of extractCookieValues(req, 'obsx_bs')) {
    const v = verified.get(token);
    if (v && v.expires > now && v.ip === ip && (!v.uaHash || v.uaHash === reqUaHash)) {
      isVerified = true;
      touchLru(verified, token, v);
      break;
    }
  }

  // 4. Answering a challenge. Bound strictly to issuing IP + UA family so a
  //    solved puzzle cannot be replayed across a botnet.
  const cid = url.searchParams.get('__bs');
  const nonce = url.searchParams.get('__bn');
  if (cid && nonce) {
    const p = pending.get(cid);
    const uaHash = reqUaHash;
    if (!p || p.expires <= now || p.ip !== ip || p.uaHash !== uaHash || !powOk(p.challenge, nonce, p.bits)) {
      counters.blocked++;
      counters.byTier.budget++;
      noteOffender(ip, 'bad_challenge_answer');
      if (noteAttempt(ip, now, CFG.maxAttempts)) {
        refuse(res, 'quarantine', ip, reqIsHttps);
        return { handled: true, verified: false };
      }
      res.writeHead(403, withHsts({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, reqIsHttps));
      res.end('{"ok":false,"error":"challenge_failed"}');
      return { handled: true, verified: false };
    }
    pending.delete(cid);
    // Only consider bounded solve time telemetry from browser-like user agents,
    // clamped to server-observed wall-clock elapsed time since challenge issuance.
    const rawReported = url && url.searchParams ? url.searchParams.get('__ms') : null;
    const reported = rawReported !== null && rawReported !== '' ? Number(rawReported) : NaN;
    const serverElapsed = Math.max(0, now - (p.issuedAt || now));
    if (
      looksLikeBrowser(req, ua) &&
      !SCRIPTED_UA_RE.test(ua) &&
      Number.isFinite(reported) &&
      reported >= 0 &&
      reported <= 15000
    ) {
      const effectiveMs = Math.min(reported, serverElapsed);
      health.solveTimeEma = health.solveTimeEma ? Math.round(health.solveTimeEma * 0.8 + effectiveMs * 0.2) : effectiveMs;
    }
    const t = crypto.randomId(24);
    boundedSet(verified, t, { expires: now + CFG.verifyTtlMs, ip, uaHash });
    blocked.delete(ip);
    attempts.delete(ip);
    counters.solved++;
    const secureSuffix = reqIsHttps ? '; Secure' : '';
    res.writeHead(302, withHsts({
      Location: sanitizeRedirectPath(pathname),
      'Set-Cookie': `obsx_bs=${t}; Path=/; Max-Age=${Math.floor(CFG.verifyTtlMs / 1000)}; HttpOnly; SameSite=Lax${secureSuffix}`,
      'Cache-Control': 'no-store',
      'X-OBSX-BotShield': 'verified',
    }, reqIsHttps));
    res.end();
    return { handled: true, verified: true };
  }

  // 5. Quarantine: per IP, and per subnet when a whole range is hammering.
  const until = blocked.get(ip);
  if (until && now < until) {
    if (CFG.quarantineEscape && looksLikeBrowser(req, ua)) {
      const escAttempt = attempts.get(ip);
      if (escAttempt && now < escAttempt.reset && escAttempt.count >= CFG.escapeMaxAttempts) {
        if (until > escAttempt.reset) escAttempt.reset = until;
        refuse(res, 'quarantine', ip, reqIsHttps);
        return { handled: true, verified: false };
      }
      issueChallenge(res, ip, ua, pathname, reqRate, {
        escape: true,
        forceBits: CFG.maxDifficulty,
        isHttps: reqIsHttps,
        quarantineUntil: until,
      });
      return { handled: true, verified: false };
    }
    refuse(res, 'quarantine', ip, reqIsHttps);
    return { handled: true, verified: false };
  }
  const subnetUntil = blockedSubnets.get(subnet);
  if (subnetUntil && now < subnetUntil) {
    refuse(res, 'subnet_quarantine', ip, reqIsHttps);
    return { handled: true, verified: false };
  }

  // 6. Capacity: refuse before doing any real work. Hard limits shed everyone;
  //    verified visitors keep connection headroom up to hardConnCeiling and 2x
  //    served-rate headroom so an unverified socket storm doesn't lock them out.
  decayWorkLatency(now);
  const connCap = isVerified ? CFG.hardConnCeiling : CFG.maxActiveConnections;
  if (inFlight > CFG.maxInFlight ||
    activeConnections > connCap ||
    health.workLatencyEma > CFG.maxWorkLatencyMs ||
    health.rssMb > CFG.maxRssMb ||
    health.lagStreak >= 3) {
    shed(res, 'saturation', ip, inFlight, activeConnections, reqIsHttps);
    return { handled: true, verified: false };
  }
  const servedCap = isVerified ? CFG.maxServedRps * 2 : CFG.maxServedRps;
  if (health.servedRate > servedCap) {
    shed(res, 'served_rate', ip, inFlight, activeConnections, reqIsHttps);
    return { handled: true, verified: false };
  }

  // 7. Fleet, path-fuzz, and pressure accounting (after invalid methods/quarantine).
  noteAddress(ip, subnet, now);
  const uaKey = crypto.sha256(uaClass(ua)).slice(0, 12);
  const uw = windowFor(uaUsage, uaKey, 60000);
  uw.count++;
  if (uw.ips.size < 200) uw.ips.add(ip);

  const sw = windowFor(subnetUsage, subnet, 60000);
  sw.count++;
  if (sw.ips.size < 200) sw.ips.add(ip);
  if (sw.count > CFG.subnetQuarantinePerMin && sw.ips.size > 10) {
    quarantineSubnet(subnet, 'subnet_flood');
  }

  const iw = windowFor(usage, ip, 60000);
  iw.count++;

  let pw = null;
  if (!isVerified) {
    pw = windowFor(pathUsage, pathname, 60000);
    if (pw.count === 0) counters.distinctPaths++;
    pw.count++;
  }

  updateMode(reqRate);

  // 7a. Unverified unseen path during active path-fuzz flood -> 404 without routing.
  //     Never 404 core OBSX API or SDK delivery routes.
  if (!isVerified && state.pathFuzz && !isCoreApiOrSdkPath(pathname) && pw && pw.count === 1) {
    counters.blocked++;
    counters.byTier.pathFuzz++;
    noteOffender(ip, 'path_fuzz');
    res.writeHead(404, withHsts({ 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, reqIsHttps));
    res.end('{"ok":false,"error":"not_found"}');
    return { handled: true, verified: false };
  }

  // 7b. Search engines (calm GET/HEAD non-API only): isolated per-IP crawler budget;
  //     under active attack unverified crawler UAs do not get a bypass.
  const crawlerAllowed = crawler && (method === 'GET' || method === 'HEAD') && !pathname.startsWith('/api/') && !state.engaged;
  if (crawlerAllowed) {
    const cw = windowFor(uaUsage, `crawler:${ip}`, 60000);
    cw.count++;
    if (cw.count > CFG.crawlerBudget || iw.count > CFG.crawlerBudget) {
      counters.blocked++;
      counters.byTier.crawler++;
      noteOffender(ip, 'crawler_budget');
      res.writeHead(429, withHsts({
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        'Retry-After': '60',
        'X-OBSX-BotShield': 'crawler_budget',
      }, reqIsHttps));
      res.end('{"ok":false,"error":"rate_limited","retry_after":60}');
      return { handled: true, verified: false };
    }
    markServed(ip);
    return { handled: false, verified: false };
  }

  // A client that already proved it is a browser is served; only its budgets
  // can stop it.
  if (isVerified) {
    if (iw.count > CFG.verifiedBudget) {
      counters.blocked++;
      counters.byTier.budget++;
      noteOffender(ip, 'verified_budget');
      res.writeHead(429, withHsts({
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        'Retry-After': '60',
        'X-OBSX-BotShield': 'verified_budget',
      }, reqIsHttps));
      res.end('{"ok":false,"error":"rate_limited","retry_after":60}');
      return { handled: true, verified: true };
    }
    markServed(ip);
    return { handled: false, verified: true };
  }

  if (uw.count > CFG.uaFleetBudget && uw.ips.size > 25) {
    // Never hard-403 browser-like HTML visitors on coarse UA-class collisions alone:
    // issue PoW so legitimate Chrome/Safari/Firefox users can verify and pass through.
    if (looksLikeBrowser(req, ua) && isHtmlPath(pathname)) {
      counters.byTier.fleet++;
      issueChallenge(res, ip, ua, pathname, reqRate, { isHttps: reqIsHttps });
      return { handled: true, verified: false };
    }
    refuse(res, 'fleet', ip, reqIsHttps);
    return { handled: true, verified: false };
  }
  if (sw.count > CFG.subnetBudget && sw.ips.size > 5) {
    refuse(res, 'subnet', ip, reqIsHttps);
    return { handled: true, verified: false };
  }

  // 8. Per-IP budget.
  const budget = state.engaged ? CFG.ipBudget : CFG.calmBudget;
  if (iw.count > budget) {
    counters.blocked++;
    counters.byTier.budget++;
    noteOffender(ip, 'budget');
    if (iw.count > budget * 3) quarantineIp(ip, 'budget_overrun');
    res.writeHead(429, withHsts({
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      'Retry-After': '60',
      'X-OBSX-BotShield': 'budget',
    }, reqIsHttps));
    res.end('{"ok":false,"error":"rate_limited","retry_after":60}');
    return { handled: true, verified: false };
  }

  // 9. Classification. A user agent is a claim; the header set is the evidence.
  const scripted = !ua || SCRIPTED_UA_RE.test(ua) || !looksLikeBrowser(req, ua);

  if (state.engaged) {
    // Keep authenticated verification and browser SDK/handshake APIs reachable
    // during site-wide attacks (still protected by capacity shedding and per-IP budgets).
    const hasBearerAuth = typeof req.headers.authorization === 'string' && /^Bearer\s+\S+/i.test(req.headers.authorization);
    if (
      (pathname === '/api/v1/verify' && hasBearerAuth) ||
      pathname === '/api/v1/session' ||
      pathname === '/api/v1/signal' ||
      pathname === '/obsx.min.js' ||
      pathname === '/tracer.min.js' ||
      pathname.startsWith('/sdk/')
    ) {
      markServed(ip);
      return { handled: false, verified: false };
    }
    if (isHtmlPath(pathname)) {
      counters.byTier.ua++;
      issueChallenge(res, ip, ua, pathname, reqRate, { isHttps: reqIsHttps });
      return { handled: true, verified: false };
    }
    refuse(res, 'under_attack', ip, reqIsHttps);
    return { handled: true, verified: false };
  }

  if (scripted && isHtmlPath(pathname)) {
    counters.byTier[SCRIPTED_UA_RE.test(ua) ? 'ua' : 'spoofed']++;
    issueChallenge(res, ip, ua, pathname, reqRate, { isHttps: reqIsHttps });
    return { handled: true, verified: false };
  }

  markServed(ip);
  return { handled: false, verified: false };
}

function releaseInflight(ip) {
  if (ip) inflightDec(ip);
}

function noteWorkLatency(ms, ip) {
  if (ip) inflightDec(ip);
  const v = Math.min(Math.max(0, Number(ms) || 0), 5000);
  health.lastWorkSampleAt = Date.now();
  health.workLatencyEma = health.workLatencyEma ? health.workLatencyEma * 0.85 + v * 0.15 : v;
}

/**
 * The counters are public so an operator can watch the shield from a dashboard.
 * The addresses are not: a flood from a shared or residential network is not a
 * public record, so unless the operator key is supplied the last octets are
 * clipped and only the range is shown.
 */
function maskIp(ip) {
  const parsed = crypto.parseCanonicalIp(ip);
  if (parsed) {
    if (parsed.family === 4) {
      return `${parsed.octets[0]}.${parsed.octets[1]}.*.*`;
    }
    return `${parsed.groups.slice(0, 2).map((g) => g.toString(16)).join(':')}:*:*`;
  }
  const s = String(ip || '');
  if (!s) return 'unknown';
  return s.slice(0, 6) + '***';
}

function maskSubnet(sub) {
  const s = String(sub || '');
  if (!s) return 'unknown';
  const slashIdx = s.indexOf('/');
  const base = slashIdx === -1 ? s : s.slice(0, slashIdx);
  const suffix = slashIdx === -1 ? '' : s.slice(slashIdx);
  const parsed = crypto.parseCanonicalIp(base);
  if (parsed) {
    if (parsed.family === 6) {
      const prefixBits = slashIdx === -1 ? 64 : parseInt(suffix.slice(1), 10);
      const keepGroups = Number.isFinite(prefixBits) && prefixBits < 32 ? 1 : 2;
      return `${parsed.groups.slice(0, keepGroups).map((g) => g.toString(16)).join(':')}:*:*${suffix}`;
    }
    return `${maskIp(parsed.ip)}${suffix}`;
  }
  return s.slice(0, 6) + '***';
}

function sameSecret(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// Walk a Map and stop at the first N still-active entries: no copy of the whole
// table, no sort, so the telemetry stays cheap while the maps are huge.
function collectActive(map, limit, now, detailed, shape) {
  const out = [];
  for (const [key, until] of map) {
    if (until > now) { out.push(shape(key, until)); if (out.length >= limit) break; }
  }
  return out;
}

// Top offenders without sorting a 20,000-entry map on every dashboard refresh:
// one pass, keep the eleven biggest.
function topOffenders(limit) {
  const top = [];
  for (const o of offenders.values()) {
    if (top.length < limit) {
      top.push(o);
      top.sort((a, b) => b.hits - a.hits);
    } else if (o.hits > top[limit - 1].hits) {
      top[limit - 1] = o;
      top.sort((a, b) => b.hits - a.hits);
    }
  }
  return top;
}

function stats(detailed) {
  const now = Date.now();
  const out = {
    ok: true,
    feature: 'bot_protection',
    edition: 'origin-shield',
    enabled: CFG.enabled,
    mode: CFG.mode,
    engaged: state.engaged,
    engagedForSeconds: state.engaged ? Math.round((now - state.engagedSince) / 1000) : 0,
    engagements: state.engagements,
    // Difficulty follows the pressure on the origin, not just the traffic we
    // manage to serve: during a flood almost everything is refused, so serving
    // rate alone would keep the puzzle at its easiest.
    difficultyBits: currentDifficulty(Math.max(health.servedRate, health.requestRate)),
    thresholds: {
      engageRps: CFG.engageRps,
      disengageRps: CFG.disengageRps,
      baseDifficulty: CFG.baseDifficulty,
      maxDifficulty: CFG.maxDifficulty,
      unverifiedBudgetPerMinute: CFG.ipBudget,
      verifiedBudgetPerMinute: CFG.verifiedBudget,
      subnetBudgetPerMinute: CFG.subnetBudget,
      fleetBudgetPerMinute: CFG.uaFleetBudget,
      quarantineSeconds: CFG.quarantineMs / 1000,
      hardConnectionCeiling: CFG.hardConnCeiling,
      maxConcurrentPerAddress: CFG.maxConcurrentPerIp,
      fanoutAddressesPerMinute: CFG.fanoutIpsPerMin,
      fanoutSubnetsPerMinute: CFG.fanoutSubnetsPerMin,
      fanoutPathsPerMinute: CFG.fanoutPathsPerMin,
      maxPathLength: CFG.maxPathLen,
      quarantineEscapeAttempts: CFG.escapeMaxAttempts,
      crawlerBudgetPerMinute: CFG.crawlerBudget,
    },
    counters,
    attack: {
      fanout: state.fanout,
      pathFuzz: state.pathFuzz,
      distinctAddresses: counters.distinctIps,
      distinctSubnets: counters.distinctSubnets,
      distinctPaths: counters.distinctPaths,
      peakReqRate: counters.peakReqRate,
      browserSolveMs: health.solveTimeEma,
      refusedRatio: counters.requests ? Math.round((counters.blocked + counters.shed) / counters.requests * 1000) / 1000 : 0,
      engagedSeconds: state.engaged ? Math.round((now - state.engagedSince) / 1000) : 0,
    },
    health: {
      rssMb: health.rssMb,
      eventLagMs: health.eventLagMs,
      servedRate: health.servedRate,
      workLatencyMs: Math.round(health.workLatencyEma),
      // Capacity as last reported by the server (see evaluate).
      activeConnections: health.activeConnections || 0,
      inFlight: health.inFlight || 0,
      requestsPerMinute: health.requestsPerMinute || 0,
    },
    verifiedClients: verified.size,
    pendingChallenges: pending.size,
    stateSizes: {
      verified: verified.size,
      pending: pending.size,
      quarantined: blocked.size,
      quarantinedSubnets: blockedSubnets.size,
      ipWindows: usage.size,
      subnetWindows: subnetUsage.size,
      uaWindows: uaUsage.size,
      offenders: offenders.size,
      concurrentAddresses: inflightByIp.size,
      addressesSeenThisMinute: counters.distinctIps,
      cap: CFG.maxMapSize,
    },
    quarantinedIps: collectActive(blocked, 20, now, detailed, (ip, until) => ({
      ip: detailed ? ip : maskIp(ip), secondsLeft: Math.round((until - now) / 1000) })),
    quarantinedSubnets: collectActive(blockedSubnets, 10, now, detailed, (sub, until) => ({
      subnet: detailed ? sub : maskSubnet(sub), secondsLeft: Math.round((until - now) / 1000) })),
    topOffenders: topOffenders(10).map((o) => ({ ip: detailed ? o.ip : maskIp(o.ip), hits: o.hits, reason: o.reason })),
  };
  return out;
}

// Minimal, anonymous-safe view: liveness and posture only. No thresholds, health,
// state sizes, per-tier counters, offender or quarantine lists (those aid an attacker).
function publicStats() {
  return {
    ok: true,
    feature: 'bot_protection',
    edition: 'origin-shield',
    enabled: CFG.enabled,
    mode: CFG.mode,
    engaged: state.engaged,
    difficultyBits: currentDifficulty(Math.max(health.servedRate, health.requestRate)),
    counters: {
      requests: counters.requests,
      challenged: counters.challenged,
      solved: counters.solved,
      blocked: counters.blocked,
      quarantined: counters.quarantined,
    },
    redacted: true,
  };
}

function setMode(mode) {
  const m = String(mode || '').toLowerCase();
  if (m !== 'auto' && m !== 'always' && m !== 'off') return false;
  CFG.mode = m;
  CFG.enabled = m !== 'off';
  if (m === 'off') state.engaged = false;
  console.log(`[OBSX BotShield] mode set to ${m}`);
  return true;
}

function configure(overrides) {
  Object.assign(CFG, overrides || {});
  return CFG;
}

function reset() {
  verified.clear();
  strikes.clear();
  pending.clear();
  blocked.clear();
  blockedSubnets.clear();
  attempts.clear();
  usage.clear();
  statusUsage.clear();
  subnetUsage.clear();
  uaUsage.clear();
  offenders.clear();
  inflightByIp.clear();
  seenWindow.clear();
  seenSubnets.clear();
  pathUsage.clear();
  state.distinctWindowStart = Date.now();
  state.fanout = false;
  state.pathFuzz = false;
  state.engaged = false;
  state.engagedSince = 0;
  state.calmSince = 0;
  for (const k of Object.keys(counters.byTier)) counters.byTier[k] = 0;
  counters.requests = counters.challenged = counters.solved = counters.passed = counters.blocked = 0;
  counters.quarantined = counters.quarantinedSubnets = counters.shed = 0;
  counters.servedRequests = 0;
  counters.distinctIps = 0;
  counters.distinctSubnets = 0;
  counters.distinctPaths = 0;
  counters.fanoutDetected = 0;
  counters.peakReqRate = 0;
  health.servedRate = 0;
  health.requestRate = 0;
  health.solveTimeEma = 0;
  health.workLatencyEma = 0;
  health.lastWorkSampleAt = 0;
  health.servedWindowCount = 0;
  health.lagStreak = 0;
}

module.exports = {
  evaluate,
  pruneState,
  stats,
  publicStats,
  checkIdle,
  noteSocketShed,
  setMode,
  isEngaged,
  connectionPosture,
  configure,
  reset,
  startMonitors,
  stopMonitors,
  noteWorkLatency,
  releaseInflight,
  decayWorkLatency,
  config: CFG,
  fnv1a,
  powOk,
  subnetOf,
  uaClass,
  currentDifficulty,
  defaultMaxRssMb,
};

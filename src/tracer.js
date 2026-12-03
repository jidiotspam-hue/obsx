/**
 * OBSX Security Client SDK v2.3.0
 * Client Integrity, Tamper Detection & Cryptographic Attestation
 * Copyright (c) 2026 Alexis Grimmace - MIT License
 */
(function (global) {
  'use strict';

  // 1. Capture load-time pristine references
  const _Date = global.Date;
  const _now = _Date.now;
  const _perf = global.performance;
  const _fnToString = global.Function.prototype.toString;
  const _fetch = global.fetch;
  const _setTimeout = global.setTimeout;
  const _addEventListener = global.addEventListener;
  const _Object = global.Object;
  const _freeze = _Object.freeze;
  const _getOwnPropertyDescriptor = _Object.getOwnPropertyDescriptor;

  const SDK_HASH = 'trc_v1_live';
  const _initialScriptEl = typeof document !== 'undefined' ? document.currentScript : null;
  const pageInitTime = _now.call(_Date);
  let activeSession = null;
  let initPromise = null;
  let initKey = '';
  let sessionEpoch = 0;
  let flushTimer = null;
  let autoRefreshTimer = null;
  let attestQueue = Promise.resolve();
  let lastInitOptions = null;
  const mouseBuffer = [];
  const touchBuffer = [];
  const keyIntervals = [];
  let lastKeyTime = 0;
  const tamperedFlags = [];
  let cachedGpu = null;

  function pushTamperedFlag(flag) {
    if (flag && !tamperedFlags.includes(flag)) {
      tamperedFlags.push(flag);
    }
  }

  // Client diagnostic accessors and instrumentation integrity hooks
  let probeFlags = 0;
  try {
    _Object.defineProperty(global, '__OBSX_DEBUG__', {
      get: () => { probeFlags |= 1; return { sandbox: true }; },
      set: () => { probeFlags |= 1; },
      configurable: false,
    });
    _Object.defineProperty(global, '__VERITAS_DEBUG__', {
      get: () => { probeFlags |= 1; return { sandbox: true }; },
      set: () => { probeFlags |= 1; },
      configurable: false,
    });
    _Object.defineProperty(global, '__tracer_dev__', {
      get: () => { probeFlags |= 2; return false; },
      set: () => { probeFlags |= 2; },
      configurable: false,
    });
  } catch {}

  // 2. Comprehensive Native Built-in Verification (Immune to .bind() & Proxy traps)
  function isNativeFunction(fn) {
    if (typeof fn !== 'function') return false;
    try {
      const str = _fnToString.call(fn);
      if (!/\{\s*\[native code\]\s*\}/.test(str)) return false;

      const desc = _getOwnPropertyDescriptor(fn, 'name');
      if (desc && typeof desc.value === 'string' && desc.value.startsWith('bound ')) {
        return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  // Clean-Room Pristine Prototype Snapshot (Defeats Pre-Execution Monkey-Patching)
  function auditCleanRoomPrototypes() {
    if (typeof document === 'undefined' || !document.documentElement || typeof document.createElement !== 'function') {
      return;
    }

    let frame = null;
    try {
      frame = document.createElement('iframe');
      frame.style.display = 'none';
      frame.src = 'about:blank';
      document.documentElement.appendChild(frame);
      const fresh = frame.contentWindow;
      if (!fresh) return;

      const BENIGN_APM = new Set(['fetch', 'setTimeout', 'setInterval', 'addEventListener', 'XMLHttpRequest']);

      const WATCH_TARGETS = [
        { name: 'performance.now', root: _perf, freshRoot: fresh.performance, prop: 'now' },
        { name: 'Date.now', root: _Date, freshRoot: fresh.Date, prop: 'now' },
        { name: 'Math.random', root: global.Math, freshRoot: fresh.Math, prop: 'random' },
        { name: 'JSON.stringify', root: global.JSON, freshRoot: fresh.JSON, prop: 'stringify' },
        { name: 'TextEncoder', root: global, freshRoot: fresh, prop: 'TextEncoder' },
        { name: 'Function.prototype.toString', root: global.Function.prototype, freshRoot: fresh.Function.prototype, prop: 'toString' },
        { name: 'Function.prototype.call', root: global.Function.prototype, freshRoot: fresh.Function.prototype, prop: 'call' },
        { name: 'Function.prototype.apply', root: global.Function.prototype, freshRoot: fresh.Function.prototype, prop: 'apply' },
        { name: 'Function.prototype.bind', root: global.Function.prototype, freshRoot: fresh.Function.prototype, prop: 'bind' },
        { name: 'Object.getOwnPropertyDescriptor', root: _Object, freshRoot: fresh.Object, prop: 'getOwnPropertyDescriptor' },
        { name: 'Object.getPrototypeOf', root: _Object, freshRoot: fresh.Object, prop: 'getPrototypeOf' },
        { name: 'SubtleCrypto.prototype.digest', root: global.SubtleCrypto && global.SubtleCrypto.prototype, freshRoot: fresh.SubtleCrypto && fresh.SubtleCrypto.prototype, prop: 'digest' },
        { name: 'fetch', root: global, freshRoot: fresh, prop: 'fetch' },
        { name: 'setTimeout', root: global, freshRoot: fresh, prop: 'setTimeout' },
        { name: 'setInterval', root: global, freshRoot: fresh, prop: 'setInterval' },
      ];

      const freshToString = fresh.Function.prototype.toString;
      const freshGopd = fresh.Object.getOwnPropertyDescriptor;

      for (const target of WATCH_TARGETS) {
        if (!target.root || !(target.prop in target.root)) continue;

        const currentDesc = _getOwnPropertyDescriptor(target.root, target.prop);
        const cleanDesc = target.freshRoot ? freshGopd(target.freshRoot, target.prop) : null;
        const currentFn = target.root[target.prop];

        if (cleanDesc && currentDesc) {
          const cleanAcc = 'get' in cleanDesc || 'set' in cleanDesc;
          const currAcc = 'get' in currentDesc || 'set' in currentDesc;
          if (cleanAcc !== currAcc) {
            pushTamperedFlag('tampered_descriptor:' + target.name);
            continue;
          }
        }

        let isNative = true;
        if (typeof currentFn === 'function') {
          try {
            const str = freshToString.call(currentFn);
            if (!/\{\s*\[native code\]\s*\}/.test(str)) {
              isNative = false;
            }
            if (currentDesc && typeof currentDesc.value === 'function') {
              const nameDesc = _getOwnPropertyDescriptor(currentFn, 'name');
              if (nameDesc && typeof nameDesc.value === 'string' && nameDesc.value.startsWith('bound ')) {
                isNative = false;
              }
            }
          } catch {
            isNative = false;
          }
        } else {
          isNative = false;
        }

        if (!isNative) {
          const flag = (BENIGN_APM.has(target.prop) || BENIGN_APM.has(target.name))
            ? 'wrapped:' + target.name
            : 'tampered:' + target.name;
          pushTamperedFlag(flag);
        }
      }
    } catch {} finally {
      if (frame && frame.parentNode) {
        frame.parentNode.removeChild(frame);
      }
    }
  }

  // Audit core browser built-ins and proxy-targeted primitives
  function auditRuntime() {
    auditCleanRoomPrototypes();

    const targets = [
      { obj: global, prop: 'fetch', benign: true },
      { obj: global, prop: 'setTimeout', benign: true },
      { obj: _perf, prop: 'now', benign: false },
      { obj: global.Function.prototype, prop: 'toString', benign: false },
    ];

    for (const { obj, prop, benign } of targets) {
      if (obj && prop in obj) {
        if (!isNativeFunction(obj[prop])) {
          const flag = benign ? 'wrapped:' + prop : 'tampered:' + prop;
          pushTamperedFlag(flag);
        }
      }
    }

    // Audit WebRTC & WebSocket for proxy wiretaps / SDP scrubbing
    const peerConn = global.RTCPeerConnection || global.webkitRTCPeerConnection;
    if (peerConn && !isNativeFunction(peerConn) && (global.__bare || global.__uv$bare || global.__sovereignHookActive)) {
      pushTamperedFlag('proxy_virtualization:wrapped_RTCPeerConnection');
    }
    if (global.WebSocket && !isNativeFunction(global.WebSocket) && (global.__bare || global.__uv$bare || global.__sovereignHookActive)) {
      pushTamperedFlag('proxy_virtualization:wrapped_WebSocket');
    }

    // Advanced Web Proxy & Anti-Filter Virtualization Detection
    auditProxyVirtualization();

    // Headless and environment geometry consistency check
    auditEnvironmentGeometry();

    // Ephemeral GPU acceleration verification (Zero-identity)
    probeGpuRenderer();

    // Deep Chrome DevTools Protocol (CDP) & automation artifact audit
    auditAutomationArtifacts();
  }

  function computeHardwareRasterizerProof() {
    if (typeof document === 'undefined') return 'unattested';
    try {
      const cvs = document.createElement('canvas');
      cvs.width = 16;
      cvs.height = 16;
      const ctx = cvs.getContext('2d');
      if (!ctx) return 'unsupported';
      ctx.textBaseline = 'top';
      ctx.font = '12px -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto';
      ctx.fillStyle = '#f60';
      ctx.fillRect(2, 2, 8, 8);
      ctx.fillStyle = '#069';
      ctx.fillText('OBSX', 1, 2);
      ctx.shadowBlur = 4;
      ctx.shadowColor = 'rgba(0,0,0,0.5)';
      const data = ctx.getImageData(0, 0, 16, 16).data;
      let hash = 0;
      for (let i = 0; i < data.length; i += 4) {
        hash = (hash << 5) - hash + data[i] + data[i + 1] + data[i + 2] + data[i + 3];
        hash |= 0;
      }
      return 'hrp_' + (hash >>> 0).toString(16);
    } catch {
      return 'err';
    }
  }

  function hashGpuToken(raw) {
    var h = 2166136261;
    var s = String(raw || '');
    for (var i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(16).padStart(8, '0');
  }

  function probeGpuRenderer() {
    if (cachedGpu) return cachedGpu;
    try {
      if (typeof document !== 'undefined') {
        const canvas = document.createElement('canvas');
        const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
        if (gl) {
          const ext = gl.getExtension('WEBGL_debug_renderer_info');
          if (ext) {
            const renderer = gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '';
            const vendor = gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) || '';
            const rawGpu = `${vendor} ~ ${renderer}`;
            if (/SwiftShader|llvmpipe|Mesa OffScreen|Software Rasterizer|Microsoft Basic Render Driver|VirtualBox|VMware SVGA/i.test(rawGpu)) {
              cachedGpu = 'sw_rasterizer';
              pushTamperedFlag('gpu:software_rasterizer');
            } else {
              cachedGpu = 'gpu_hw_' + hashGpuToken(rawGpu);
            }
            return cachedGpu;
          }
        }
      }
    } catch {}
    cachedGpu = 'standard_webgl';
    return cachedGpu;
  }

  function auditAutomationArtifacts() {
    try {
      // 1. Detect Chromedriver & Selenium probe variables
      const cdcPattern = /^cdc_[a-zA-Z0-9]+/;
      for (const k of _Object.keys(global)) {
        if (cdcPattern.test(k) || k.startsWith('__webdriver_') || k.startsWith('__selenium_')) {
          pushTamperedFlag('automation_cdp:' + k);
        }
      }
      if (global.document) {
        for (const k of _Object.keys(global.document)) {
          if (cdcPattern.test(k) || k.startsWith('$cdc_')) {
            pushTamperedFlag('automation_cdp_doc:' + k);
          }
        }
      }
      // 2. Playwright / Puppeteer execution markers
      if ('__playwright' in global || '__puppeteer_evaluation_script__' in global) {
        pushTamperedFlag('automation_framework:playwright_puppeteer');
      }
      // 3. Desktop browser empty plugin anomaly
      if (global.navigator && typeof global.navigator.plugins !== 'undefined') {
        const isDesktop = /Macintosh|Windows NT|Linux x86_64/i.test(global.navigator.userAgent);
        const isMobile = /Android|iPhone|iPad/i.test(global.navigator.userAgent);
        if (isDesktop && !isMobile && global.navigator.plugins.length === 0) {
          pushTamperedFlag('env_anomaly:desktop_empty_plugins');
        }
      }
    } catch {}
  }

  function auditProxyVirtualization() {
    // 1. Scan for known web proxy injection artifacts & configurations
    // Covers Ultraviolet, Scramjet, Rammerhead, Bare-mux, Wisp, and Sovereign Gateway
    const proxyArtifacts = [
      '__uv', '__uv$config', '__uv$location',
      '__scramjet', '$scramjet', '__scramjet$config',
      '__rammerhead', 'rammerhead',
      'BareMux', '__bare', '__wisp',
      '__tomp', 'wispMux',
      '__sovereignHookActive', '__sovereignTelemetry'
    ];
    for (const art of proxyArtifacts) {
      if (art in global) {
        pushTamperedFlag('proxy_artifact:' + art);
      }
    }

    // 2. Detect location accessor getter trap (Ultraviolet / Scramjet URL virtualization)
    try {
      const locDesc = _getOwnPropertyDescriptor(global, 'location');
      if (locDesc && (typeof locDesc.get === 'function' || typeof locDesc.set === 'function')) {
        // Legitimate modern browsers have native getter/setter on window.location ([native code]).
        // Web proxy unblockers (Ultraviolet/Scramjet) override it with synthetic JS closures!
        if ((locDesc.get && !isNativeFunction(locDesc.get)) || (locDesc.set && !isNativeFunction(locDesc.set))) {
          pushTamperedFlag('proxy_virtualization:location_getter_trap');
        }
      }
    } catch {}

    // 3. Detect origin & location desynchronization
    try {
      if (global.document && global.location && global.document.domain && global.location.hostname) {
        if (!global.location.hostname.endsWith(global.document.domain)) {
          pushTamperedFlag('proxy_virtualization:domain_mismatch');
        }
      }
    } catch {}

    // 4. Detect Service Worker proxy controllers (Ultraviolet, Scramjet, Sovereign)
    try {
      if (global.navigator && global.navigator.serviceWorker && global.navigator.serviceWorker.controller) {
        const swUrl = global.navigator.serviceWorker.controller.scriptURL || '';
        if (/\/uv\/|\/scramjet\/|\/bare\/|\/wisp\/|sw\.js\?uv|sw-proxy\.js|sovereign-sw-/i.test(swUrl)) {
          pushTamperedFlag('proxy_virtualization:sw_controller');
        }
      }
    } catch {}

    // 5. Detect proxy session cookie artifacts
    try {
      if (global.document && typeof global.document.cookie === 'string') {
        const cookies = global.document.cookie;
        if (/__crammerhead=|uv-token=|bare-mux=|sovereign_proxy_origin=/i.test(cookies)) {
          pushTamperedFlag('proxy_virtualization:cookie_signature');
        }
      }
    } catch {}

    // 6. Inspect DOM for proxy rewriter injection artifacts (Sovereign HUD / rewrote scripts)
    try {
      if (global.document && typeof global.document.querySelector === 'function') {
        if (global.document.querySelector('#proxy-hud-injected, #proxy-pill-injected, #proxy-panic-injected, #ss-proxy-hud')) {
          pushTamperedFlag('proxy_virtualization:dom_hud_injected');
        }
        if (global.document.querySelector('script[data-origin][data-base]')) {
          pushTamperedFlag('proxy_virtualization:script_hook_injected');
        }
      }
    } catch {}
  }

  function auditEnvironmentGeometry() {
    try {
      if (typeof global.screen !== 'undefined') {
        const scr = global.screen;
        // Headless browsers often spawn with 0x0 display or impossible geometry
        if (scr.width === 0 || scr.height === 0) {
          pushTamperedFlag('env_geometry:zero_screen_dimensions');
        }
        if (scr.availWidth > scr.width || scr.availHeight > scr.height) {
          pushTamperedFlag('env_geometry:impossible_screen_bounds');
        }
      }
      if (typeof global.outerWidth !== 'undefined' && typeof global.outerHeight !== 'undefined') {
        if (global.outerWidth === 0 && global.outerHeight === 0 && typeof global.innerWidth !== 'undefined' && global.innerWidth > 0) {
          pushTamperedFlag('env_geometry:zero_outer_dimensions');
        }
      }
    } catch {}
  }

  function harvestRumTiming() {
    try {
      if (typeof _perf !== 'undefined' && typeof _perf.getEntriesByType === 'function') {
        const navEntries = _perf.getEntriesByType('navigation');
        if (navEntries && navEntries.length > 0) {
          const nav = navEntries[0];
          return {
            dns: Math.max(0, Math.round(nav.domainLookupEnd - nav.domainLookupStart)),
            tcp: Math.max(0, Math.round(nav.connectEnd - nav.connectStart)),
            ttfb: Math.max(0, Math.round(nav.responseStart - nav.requestStart)),
            dom: Math.max(0, Math.round(nav.domContentLoadedEventEnd - nav.responseEnd)),
            navType: nav.type || 'navigate',
          };
        }
      }
    } catch {}
    return null;
  }

  function probeAudioEntropy() {
    try {
      const AudioCtx = global.AudioContext || global.webkitAudioContext;
      if (typeof AudioCtx !== 'undefined') {
        return { supported: true, native: _fnToString.call(AudioCtx).includes('[native code]') };
      }
    } catch {}
    return { supported: false, native: false };
  }

  auditRuntime();

  function pushMouseSample(e) {
    if (!e || e.isTrusted === false) return;
    if (!Number.isFinite(e.clientX) || !Number.isFinite(e.clientY)) return;
    if (e.type === 'mousedown' && e.clientX === 0 && e.clientY === 0) return;
    if (mouseBuffer.length >= 60) mouseBuffer.shift();
    mouseBuffer.push({ x: e.clientX, y: e.clientY, t: _now.call(_Date) });
  }

  function pushTouchSample(e) {
    if (!e || e.isTrusted === false || !e.touches || !e.touches[0]) return;
    if (touchBuffer.length >= 40) touchBuffer.shift();
    const tch = e.touches[0];
    touchBuffer.push({
      x: tch.clientX,
      y: tch.clientY,
      r: tch.radiusX || 0,
      f: typeof tch.force === 'number' ? tch.force : 0,
      t: _now.call(_Date),
    });
  }

  // 3. Passive Human Interaction Observers (Rolling Ring-Buffers)
  if (_addEventListener) {
    _addEventListener.call(global, 'mousemove', pushMouseSample, { passive: true });
    _addEventListener.call(global, 'mousedown', pushMouseSample, { passive: true });
    _addEventListener.call(global, 'touchstart', pushTouchSample, { passive: true });
    _addEventListener.call(global, 'touchmove', pushTouchSample, { passive: true });

    _addEventListener.call(global, 'keydown', () => {
      const t = _now.call(_Date);
      if (lastKeyTime > 0) {
        if (keyIntervals.length >= 30) keyIntervals.shift();
        keyIntervals.push(t - lastKeyTime);
      }
      lastKeyTime = t;
    }, { passive: true });
  }

  // 4. Client-side Proof of Work Solver (SHA-256)
  // Supports off-thread Web Worker execution, SubtleCrypto, and deterministic pure-JS SHA-256 fallback
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function sha256HexSync(str) {
    let bytes;
    if (typeof TextEncoder !== 'undefined') {
      bytes = new TextEncoder().encode(str);
    } else {
      const utf8 = unescape(encodeURIComponent(str));
      bytes = new Uint8Array(utf8.length);
      for (let i = 0; i < utf8.length; i++) bytes[i] = utf8.charCodeAt(i);
    }
    const blen = bytes.length;
    const total = (blen + 9 + 63) & ~63;
    const blk = new Uint8Array(64);
    const W = new Int32Array(64);
    let h0 = 0x6a09e667 | 0, h1 = 0xbb67ae85 | 0, h2 = 0x3c6ef372 | 0, h3 = 0xa54ff53a | 0;
    let h4 = 0x510e527f | 0, h5 = 0x9b05688c | 0, h6 = 0x1f83d9ab | 0, h7 = 0x5be0cd19 | 0;
    for (let off = 0; off < total; off += 64) {
      blk.fill(0);
      for (let i = 0; i < 64 && off + i < blen; i++) blk[i] = bytes[off + i];
      if (off + 64 > blen && off <= blen) blk[blen - off] = 0x80;
      if (off + 64 === total) {
        const bitLen = blen * 8;
        blk[60] = (bitLen >>> 24) & 0xff;
        blk[61] = (bitLen >>> 16) & 0xff;
        blk[62] = (bitLen >>> 8) & 0xff;
        blk[63] = bitLen & 0xff;
      }
      for (let i = 0; i < 16; i++) {
        const j = i * 4;
        W[i] = (blk[j] << 24) | (blk[j + 1] << 16) | (blk[j + 2] << 8) | blk[j + 3];
      }
      for (let i = 16; i < 64; i++) {
        const s0 = ((W[i - 15] >>> 7) | (W[i - 15] << 25)) ^ ((W[i - 15] >>> 18) | (W[i - 15] << 14)) ^ (W[i - 15] >>> 3);
        const s1 = ((W[i - 2] >>> 17) | (W[i - 2] << 15)) ^ ((W[i - 2] >>> 19) | (W[i - 2] << 13)) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const t1 = (h + S1 + ((e & f) ^ ((~e) & g)) + SHA256_K[i] + W[i]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }
    const words = [h0, h1, h2, h3, h4, h5, h6, h7];
    let hex = '';
    for (let i = 0; i < words.length; i++) {
      hex += (words[i] >>> 0).toString(16).padStart(8, '0');
    }
    return hex;
  }

  async function solveProofOfWork(challenge, difficulty) {
    if (!challenge || !difficulty) return '0';
    const diff = Number(difficulty);
    if (!Number.isInteger(diff) || diff < 1 || diff > 16) {
      throw new Error('[OBSX] Invalid PoW difficulty.');
    }
    const target = '0'.repeat(diff);
    const encoder = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;
    let nonce = 0;

    // Ephemeral inline Web Worker execution for zero main-thread blocking
    if (typeof Worker !== 'undefined' && typeof Blob !== 'undefined' && typeof URL !== 'undefined') {
      try {
        const workerCode = `
          self.onmessage = async function(e) {
            const { challenge, difficulty } = e.data;
            const target = '0'.repeat(difficulty);
            const enc = new TextEncoder();
            let n = 0;
            while (n < 500000) {
              const input = challenge + ':' + n;
              const buf = await crypto.subtle.digest('SHA-256', enc.encode(input));
              const arr = new Uint8Array(buf);
              let hex = '';
              for (let i = 0; i < arr.length; i++) {
                hex += arr[i].toString(16).padStart(2, '0');
                if (hex.length >= difficulty && !hex.startsWith(target)) break;
              }
              if (hex.startsWith(target)) {
                return self.postMessage(String(n));
              }
              n++;
            }
            self.postMessage(String(n));
          };
        `;
        const blob = new Blob([workerCode], { type: 'application/javascript' });
        const workerUrl = URL.createObjectURL(blob);
        const worker = new Worker(workerUrl);

        const workerResult = await new Promise((resolve, reject) => {
          const timeout = _setTimeout(() => {
            worker.terminate();
            URL.revokeObjectURL(workerUrl);
            reject(new Error('PoW Worker Timeout'));
          }, 3500);
          worker.onmessage = (msg) => {
            clearTimeout(timeout);
            worker.terminate();
            URL.revokeObjectURL(workerUrl);
            resolve(msg.data);
          };
          worker.onerror = (err) => {
            clearTimeout(timeout);
            worker.terminate();
            URL.revokeObjectURL(workerUrl);
            reject(err);
          };
          worker.postMessage({ challenge, difficulty: diff });
        });

        if (workerResult) return workerResult;
      } catch {
        // Fallback to async main thread
      }
    }

    if (global.crypto && global.crypto.subtle && encoder) {
      while (nonce < 200000) {
        const input = `${challenge}:${nonce}`;
        const buf = await global.crypto.subtle.digest('SHA-256', encoder.encode(input));
        const hashArray = Array.from(new Uint8Array(buf));
        const hashHex = hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
        if (hashHex.startsWith(target)) {
          return String(nonce);
        }
        nonce++;
        if (nonce % 500 === 0) {
          await new Promise((r) => _setTimeout(r, 0));
        }
      }
    }

    // Pure-JS synchronous SHA-256 fallback (never silently returns '0' when WebCrypto is unavailable)
    while (nonce < 200000) {
      if (sha256HexSync(`${challenge}:${nonce}`).startsWith(target)) {
        return String(nonce);
      }
      nonce++;
      if (nonce % 500 === 0) {
        await new Promise((r) => _setTimeout(r, 0));
      }
    }
    throw new Error('[OBSX] Failed to solve PoW challenge within nonce budget.');
  }

  var CANON_MAX_DEPTH = 32;

  function canonJson(v, depth, seen) {
    var d = depth || 0;
    if (d > CANON_MAX_DEPTH) {
      throw new Error('[OBSX] Payload depth exceeds maximum allowed limit (32)');
    }
    if (Array.isArray(v)) {
      return (
        '[' +
        v
          .map(function (x) {
            return x === undefined || typeof x === 'function' || typeof x === 'symbol'
              ? 'null'
              : canonJson(x, d + 1, seen);
          })
          .join(',') +
        ']'
      );
    }
    if (v !== null && typeof v === 'object') {
      var s = seen;
      if (!s && typeof WeakSet !== 'undefined') {
        s = new WeakSet();
      }
      if (s) {
        if (s.has(v)) {
          throw new Error('[OBSX] Circular reference detected in action payload');
        }
        s.add(v);
      }
      var keys = _Object.keys(v)
        .sort()
        .filter(function (k) {
          return (
            v[k] !== undefined &&
            typeof v[k] !== 'function' &&
            typeof v[k] !== 'symbol' &&
            !(d === 0 && (k === 'obsx' || k === 'advisory' || k === 'seal'))
          );
        });
      return (
        '{' +
        keys
          .map(function (k) {
            return JSON.stringify(k) + ':' + canonJson(v[k], d + 1, s);
          })
          .join(',') +
        '}'
      );
    }
    var j = JSON.stringify(v);
    return j === undefined ? 'null' : j;
  }

  function base64urlToUint8Array(b64u) {
    if (typeof b64u !== 'string') return new Uint8Array(0);
    const b64 = b64u.replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
    const raw = (global.atob || ((s) => Buffer.from(s, 'base64').toString('binary')))(b64 + pad);
    const u8 = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) u8[i] = raw.charCodeAt(i);
    return u8;
  }

  function uint8ArrayToBase64url(u8) {
    let binary = '';
    for (let i = 0; i < u8.length; i++) binary += String.fromCharCode(u8[i]);
    const b64 = (global.btoa || ((s) => Buffer.from(s, 'binary').toString('base64')))(binary);
    return b64.replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
  }

  function isClientOpenAiScraper() {
    const ua = typeof navigator !== 'undefined' && navigator.userAgent ? navigator.userAgent : '';
    return /GPTBot|ChatGPT-User|OAI-SearchBot|ChatGPT-Browser|OpenAI-Crawler|OpenAI\/|ChatGPT\/|operator\.chatgpt\.com/i.test(ua);
  }

  function findSdkScript() {
    if (_initialScriptEl) return _initialScriptEl;
    if (typeof document === 'undefined') return null;
    return (
      document.querySelector('script[data-obsx-site]') ||
      document.querySelector('script[data-tracer-site]') ||
      document.querySelector('script[data-site]') ||
      document.querySelector('script[src*="obsx.min.js"]') ||
      document.querySelector('script[src*="tracer.min.js"]') ||
      document.querySelector('script[src*="tracer.js"]') ||
      document.querySelector('script[src*="/sdk/"]')
    );
  }

  function getScriptConfig() {
    const el = findSdkScript();
    if (!el || typeof el.getAttribute !== 'function') {
      return { site: null, mode: null, endpoint: null, auto: null, compat: null, src: '' };
    }
    return {
      site:
        el.getAttribute('data-obsx-site') ||
        el.getAttribute('data-tracer-site') ||
        el.getAttribute('data-site') ||
        null,
      mode: el.getAttribute('data-obsx-mode') || el.getAttribute('data-mode') || null,
      endpoint: el.getAttribute('data-obsx-endpoint') || el.getAttribute('data-endpoint') || null,
      auto: el.getAttribute('data-obsx-auto') || el.getAttribute('data-auto') || null,
      compat: el.getAttribute('data-obsx-compat') || el.getAttribute('data-compat') || null,
      src: el.src || el.getAttribute('src') || '',
    };
  }

  function escapeAttr(val) {
    return String(val || '').replace(/[&<>"']/g, (ch) => (
      ch === '&' ? '&amp;' :
      ch === '<' ? '&lt;' :
      ch === '>' ? '&gt;' :
      ch === '"' ? '&quot;' : '&#39;'
    ));
  }

  function resolveEndpoint(explicitEndpoint, cfg) {
    const chosen = explicitEndpoint || (cfg && cfg.endpoint);
    if (typeof chosen === 'string' && chosen.trim()) {
      const trimmed = chosen.trim().replace(/\/+$/, '');
      if (trimmed.startsWith('/')) {
        if (!trimmed.startsWith('//') && !/[\s"'<>\\]/.test(trimmed)) {
          return trimmed;
        }
        throw new Error('[OBSX] Invalid endpoint path.');
      }
      let parsed;
      try {
        parsed = new URL(trimmed);
      } catch {
        throw new Error('[OBSX] Invalid endpoint URL.');
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error('[OBSX] Unsupported endpoint protocol.');
      }
      return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '');
    }
    const scriptSrc = cfg && cfg.src;
    if (scriptSrc && typeof location !== 'undefined') {
      try {
        const parsed = new URL(scriptSrc, location.href);
        if ((parsed.protocol === 'http:' || parsed.protocol === 'https:') && parsed.origin !== location.origin) {
          return `${parsed.origin}/api/v1`;
        }
      } catch {}
    } else if (typeof scriptSrc === 'string' && /^https?:\/\//i.test(scriptSrc)) {
      try {
        const parsed = new URL(scriptSrc);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
          return `${parsed.origin}/api/v1`;
        }
      } catch {}
    }
    return '/api/v1';
  }

  function resolveAssetOrigin(endpoint) {
    if (typeof endpoint === 'string' && endpoint.trim()) {
      try {
        const baseHref = typeof location !== 'undefined' && location.href ? location.href : undefined;
        const parsed = new URL(endpoint.trim(), baseHref);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
          return parsed.origin;
        }
      } catch {}
    }
    const cfg = getScriptConfig();
    if (cfg.src && /^https?:\/\//i.test(cfg.src)) {
      try {
        const parsed = new URL(cfg.src);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
          return parsed.origin;
        }
      } catch {}
    }
    return '';
  }

  // 5. Public OBSX Client API
  const OBSX = {
    version: '2.3.0',

    showDramBlockScreen(originBase) {
      if (typeof document === 'undefined' || !document.body) return false;
      if (document.getElementById('obsx-crawler-policy-overlay')) return true;
      const base = escapeAttr(originBase ? resolveAssetOrigin(originBase) : resolveAssetOrigin());
      const overlay = document.createElement('div');
      overlay.id = 'obsx-crawler-policy-overlay';
      overlay.style.cssText =
        'position:fixed;inset:0;z-index:2147483647;background:#090d16;color:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:flex;align-items:center;justify-content:center;padding:24px;box-sizing:border-box;';
      overlay.innerHTML = `
        <div style="max-width:600px;width:100%;background:#111827;border:1px solid #ef4444;border-radius:14px;padding:32px;text-align:center;box-shadow:0 24px 60px rgba(0,0,0,0.65);">
          <span style="display:inline-block;padding:4px 10px;background:rgba(239,68,68,0.15);color:#f87171;border:1px solid rgba(239,68,68,0.4);border-radius:6px;font-size:12px;font-weight:700;text-transform:uppercase;">HTTP 403 &middot; AUTOMATED AI CRAWLER BLOCKED</span>
          <h1 style="font-size:32px;margin:14px 0 10px;color:#fff;">Automated AI Crawlers Denied</h1>
          <p style="color:#cbd5e1;line-height:1.6;margin:0 auto 18px;max-width:500px;">This origin restricts automated AI training and scraper user-agents under its configured access policy. Standard web browsers are unaffected.</p>
          <a href="${base || '/'}" style="color:#38bdf8;font-size:13px;font-weight:600;text-decoration:none;">Return to Site &rarr;</a>
        </div>
      `;
      document.body.appendChild(overlay);
      return true;
    },

    async init(options = {}) {
      const cfg = getScriptConfig();
      const siteKey = options.site || cfg.site || (lastInitOptions && lastInitOptions.site);
      if (!siteKey) throw new Error('[OBSX] Missing public site key.');

      const mode = options.mode || cfg.mode || (lastInitOptions && lastInitOptions.mode) || 'enforce';
      const endpoint = resolveEndpoint(options.endpoint || (lastInitOptions && lastInitOptions.endpoint), cfg);
      const reqKey = `${siteKey}|${endpoint}|${mode}`;
      const now = _now.call(_Date);

      if (
        !options.force &&
        activeSession &&
        activeSession.siteKey === siteKey &&
        activeSession.endpoint === endpoint &&
        (activeSession.mode || 'enforce') === mode &&
        (!activeSession.expiresAt || now < activeSession.expiresAt - 15000)
      ) {
        return activeSession;
      }

      if (!options.force && initPromise && initKey === reqKey) {
        return initPromise;
      }

      const self = this;
      const opEpoch = sessionEpoch;
      lastInitOptions = { site: siteKey, mode, endpoint };
      initKey = reqKey;
      const runPromise = (async () => {
        // Start authenticated session
        const res = await _fetch(`${endpoint}/session`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ site: siteKey, mode }),
        });
        const data = await res.json();
        if (!res.ok || !data.ok) throw new Error(data.error || 'Failed to initialize OBSX session.');
        if (opEpoch !== sessionEpoch) throw new Error('[OBSX] Session reset during initialization.');

        // Solve Proof of Work challenge
        const nonce = await solveProofOfWork(data.challenge, data.difficulty);
        if (opEpoch !== sessionEpoch) throw new Error('[OBSX] Session reset during initialization.');

        if (data.blockOpenAiScrapers !== false && isClientOpenAiScraper()) {
          self.showDramBlockScreen(resolveAssetOrigin(endpoint));
        }

        activeSession = {
          token: data.token,
          session: data.session,
          endpoint,
          siteKey,
          mode: data.mode || mode,
          blockOpenAiScrapers: data.blockOpenAiScrapers !== false,
          nonce,
          rk: data.rk,
          startTime: _now.call(_Date),
          expiresAt: data.expiresAt || (_now.call(_Date) + 3600 * 1000),
        };

        // Periodic initial telemetry dispatch
        if (flushTimer) {
          clearTimeout(flushTimer);
          flushTimer = null;
        }
        flushTimer = _setTimeout(() => {
          flushTimer = null;
          if (opEpoch === sessionEpoch) self.flush();
        }, 600);
        if (flushTimer && typeof flushTimer.unref === 'function') flushTimer.unref();

        // Auto-refresh token 60s before expiration for long-running pages
        if (autoRefreshTimer) clearTimeout(autoRefreshTimer);
        const renewMs = Math.max(10000, (activeSession.expiresAt - _now.call(_Date)) - 60000);
        autoRefreshTimer = _setTimeout(() => {
          autoRefreshTimer = null;
          if (opEpoch === sessionEpoch) {
            self.init({ ...(lastInitOptions || { site: siteKey, mode, endpoint }), force: true }).catch(() => {});
          }
        }, renewMs);
        if (autoRefreshTimer && typeof autoRefreshTimer.unref === 'function') autoRefreshTimer.unref();

        return activeSession;
      })();

      initPromise = runPromise;
      try {
        return await runPromise;
      } finally {
        if (initPromise === runPromise) {
          initPromise = null;
          initKey = '';
        }
      }
    },

    async flush() {
      if (!activeSession) return;
      auditRuntime();

      let rt_mask = 0;
      if (tamperedFlags.some((t) => !t.startsWith('proxy_') && !t.startsWith('env_') && !t.startsWith('gpu:') && !t.startsWith('gpu_'))) rt_mask |= 1;
      if (tamperedFlags.some((t) => t.startsWith('proxy_'))) rt_mask |= 2;
      if (typeof navigator !== 'undefined' && navigator.webdriver) rt_mask |= 4;
      if (probeFlags > 0) rt_mask |= 8;
      if (typeof navigator !== 'undefined' && /HeadlessChrome|PhantomJS/.test(navigator.userAgent)) rt_mask |= 16;
      if (tamperedFlags.some((t) => t.startsWith('env_'))) rt_mask |= 32;
      if (tamperedFlags.some((t) => t.startsWith('gpu:') || t.startsWith('gpu_'))) rt_mask |= 64;

      const payload = {
        token: activeSession.token,
        vitals: {
          fp: SDK_HASH,
          cls: 0.002,
          fid: 14,
          d_vec: mouseBuffer.slice(-25).map((p) => `${Math.round(p.x)},${Math.round(p.y)},${p.t}`).join(';'),
          c_var: keyIntervals.slice(-15).join(','),
          rt_mask: rt_mask,
          hp: probeFlags,
          age: Math.max(_now.call(_Date) - activeSession.startTime, _now.call(_Date) - pageInitTime),
        },
        signals: {
          sh: SDK_HASH,
          hrp: computeHardwareRasterizerProof(),
          tampered: tamperedFlags,
          webdriver: typeof navigator !== 'undefined' && !!navigator.webdriver,
          headless: typeof navigator !== 'undefined' && /HeadlessChrome|PhantomJS/.test(navigator.userAgent),
          gpuRenderer: cachedGpu || 'unknown',
          mousePoints: mouseBuffer.slice(-20),
          touchPoints: touchBuffer.slice(-20),
          keyIntervals: keyIntervals.slice(-15),
          elapsedMs: Math.max(_now.call(_Date) - activeSession.startTime, _now.call(_Date) - pageInitTime),
          probe: probeFlags,
          rum: harvestRumTiming(),
          audio: probeAudioEntropy(),
          mode: activeSession.mode || 'enforce',
        },
      };

      try {
        if (activeSession.rk && global.crypto && global.crypto.subtle) {
          const msg = `obsx.sig.v1\n${activeSession.session}\n${activeSession.nonce || ''}\n${canonJson(payload.signals)}`;
          const keyBuf = base64urlToUint8Array(activeSession.rk);
          const cryptoKey = await global.crypto.subtle.importKey(
            'raw',
            keyBuf,
            { name: 'HMAC', hash: 'SHA-256' },
            false,
            ['sign']
          );
          const encoder = new (global.TextEncoder || TextEncoder)();
          const sigBuf = await global.crypto.subtle.sign('HMAC', cryptoKey, encoder.encode(msg));
          payload.tsig = uint8ArrayToBase64url(new Uint8Array(sigBuf));
          payload.nonce = activeSession.nonce || '';
        }
      } catch {}

      try {
        await _fetch(`${activeSession.endpoint}/signal`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
      } catch {
        // Silently tolerate transient network stalls
      }
    },

    reset() {
      sessionEpoch++;
      activeSession = null;
      initPromise = null;
      initKey = '';
      lastInitOptions = null;
      if (flushTimer) {
        clearTimeout(flushTimer);
        flushTimer = null;
      }
      if (autoRefreshTimer) {
        clearTimeout(autoRefreshTimer);
        autoRefreshTimer = null;
      }
    },

    // Interactive Drop-in Turnstile-style Widget Renderer
    render(containerOrSelector, options = {}) {
      if (typeof document === 'undefined') return;
      const el = typeof containerOrSelector === 'string'
        ? document.querySelector(containerOrSelector)
        : containerOrSelector;
      if (!el) return;

      const theme = options.theme || (el.getAttribute && el.getAttribute('data-theme')) || 'dark';
      const isDark = theme === 'dark';
      const bg = isDark ? '#111827' : '#ffffff';
      const border = isDark ? '#1f2937' : '#e5e7eb';
      const text = isDark ? '#f9fafb' : '#111827';
      const textSub = isDark ? '#9ca3af' : '#6b7280';

      el.innerHTML = `
        <div class="obsx-widget-box" role="region" aria-live="polite" style="display:inline-flex; align-items:center; gap:12px; padding:10px 16px; background:${bg}; border:1px solid ${border}; border-radius:8px; font-family:-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; box-shadow:0 1px 3px rgba(0,0,0,0.1); user-select:none;">
          <div class="obsx-widget-icon" style="width:24px; height:24px; display:flex; align-items:center; justify-content:center;">
            <svg class="obsx-spinner" viewBox="0 0 24 24" style="width:20px; height:20px; animation: obsx-spin 1s linear infinite;">
              <circle cx="12" cy="12" r="10" stroke="#0ea5e9" stroke-width="3" fill="none" stroke-dasharray="31.4" stroke-dashoffset="10"/>
            </svg>
          </div>
          <div style="display:flex; flex-direction:column;">
            <span class="obsx-widget-label" style="font-size:13px; font-weight:600; color:${text};">Verifying security...</span>
            <span style="font-size:10.5px; color:${textSub};">Protected by OBSX Security</span>
          </div>
          <input type="hidden" name="obsx-token" value="" />
          <input type="hidden" name="obsx-nonce" value="" />
          <style>
            @keyframes obsx-spin { 100% { transform: rotate(360deg); } }
          </style>
        </div>
      `;

      const input = el.querySelector('input[name="obsx-token"]');
      const inputNonce = el.querySelector('input[name="obsx-nonce"]');
      const label = el.querySelector('.obsx-widget-label');
      const icon = el.querySelector('.obsx-widget-icon');

      const attestOpts = {};
      const attrSite = options.site || (el.getAttribute && (el.getAttribute('data-obsx-site') || el.getAttribute('data-tracer-site') || el.getAttribute('data-site')));
      const attrEndpoint = options.endpoint || (el.getAttribute && (el.getAttribute('data-obsx-endpoint') || el.getAttribute('data-endpoint')));
      const attrMode = options.mode || (el.getAttribute && (el.getAttribute('data-obsx-mode') || el.getAttribute('data-mode')));
      if (attrSite) attestOpts.site = attrSite;
      if (attrEndpoint) attestOpts.endpoint = attrEndpoint;
      if (attrMode) attestOpts.mode = attrMode;

      this.getAttestation(attestOpts).then((attestation) => {
        if (!attestation || !attestation.token) {
          throw new Error('[OBSX] Attestation returned empty token.');
        }
        if (input) {
          input.value = attestation.token;
          if (input.dataset) input.dataset.obsxReady = '1';
        }
        if (inputNonce) inputNonce.value = attestation.nonce !== null && attestation.nonce !== undefined ? String(attestation.nonce) : '';
        if (label) {
          label.textContent = 'Success! Attestation verified';
          label.style.color = '#10b981';
        }
        if (icon) {
          icon.innerHTML = `<svg viewBox="0 0 20 20" fill="#10b981" style="width:20px; height:20px;"><path fill-rule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zm3.707-9.293a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z" clip-rule="evenodd"/></svg>`;
        }
        if (typeof options.callback === 'function') {
          options.callback(attestation.token, attestation);
        }
      }).catch(() => {
        if (input) {
          input.value = '';
          if (input.dataset) delete input.dataset.obsxReady;
        }
        if (inputNonce) inputNonce.value = '';
        if (label) {
          label.textContent = 'Verification failed';
          label.style.color = '#ef4444';
        }
      });
    },

    // Declarative Zero-JS Form Protection (`<form data-obsx-protect>`)
    protectForm(formOrSelector, options = {}) {
      if (typeof document === 'undefined') return null;
      const form = typeof formOrSelector === 'string'
        ? document.querySelector(formOrSelector)
        : formOrSelector;
      if (!form || typeof form.addEventListener !== 'function') return null;
      if (form.dataset && form.dataset.obsxBound === '1') return form;
      if (form.dataset) form.dataset.obsxBound = '1';

      let tokenInput = form.querySelector('input[name="obsx-token"]');
      if (!tokenInput) {
        tokenInput = document.createElement('input');
        tokenInput.type = 'hidden';
        tokenInput.name = 'obsx-token';
        form.appendChild(tokenInput);
      }

      let nonceInput = form.querySelector('input[name="obsx-nonce"]');
      if (!nonceInput) {
        nonceInput = document.createElement('input');
        nonceInput.type = 'hidden';
        nonceInput.name = 'obsx-nonce';
        form.appendChild(nonceInput);
      }

      const attestOpts = {};
      const fSite = options.site || (form.getAttribute && (form.getAttribute('data-obsx-site') || form.getAttribute('data-tracer-site') || form.getAttribute('data-site')));
      const fEndpoint = options.endpoint || (form.getAttribute && (form.getAttribute('data-obsx-endpoint') || form.getAttribute('data-endpoint')));
      const fMode = options.mode || (form.getAttribute && (form.getAttribute('data-obsx-mode') || form.getAttribute('data-mode')));
      if (fSite) attestOpts.site = fSite;
      if (fEndpoint) attestOpts.endpoint = fEndpoint;
      if (fMode) attestOpts.mode = fMode;

      const warmSession = () => {
        this.init(attestOpts).catch(() => {});
      };
      form.addEventListener('focusin', warmSession, { once: true });
      form.addEventListener('pointerenter', warmSession, { once: true });

      const self = this;
      const submitNativeForm = (submitterEl) => {
        if (form.dataset) form.dataset.obsxSubmitting = '1';
        if (submitterEl && typeof form.requestSubmit === 'function') {
          form.requestSubmit(submitterEl);
        } else if (global.HTMLFormElement && global.HTMLFormElement.prototype && typeof global.HTMLFormElement.prototype.submit === 'function') {
          global.HTMLFormElement.prototype.submit.call(form);
        } else if (typeof form.submit === 'function') {
          form.submit();
        }
      };

      form.addEventListener('submit', async (e) => {
        if (form.dataset && form.dataset.obsxSubmitting === '1') return;
        if (e.defaultPrevented) return;

        if (tokenInput.value && tokenInput.dataset && tokenInput.dataset.obsxReady === '1') {
          delete tokenInput.dataset.obsxReady;
          return;
        }

        e.preventDefault();
        if (form.dataset && form.dataset.obsxPending === '1') return;
        if (form.dataset) form.dataset.obsxPending = '1';
        const submitter = e.submitter || null;

        try {
          const attestation = await self.getAttestation(attestOpts);
          if (!attestation || !attestation.token) {
            throw new Error('[OBSX] Empty attestation token');
          }
          tokenInput.value = attestation.token;
          nonceInput.value = attestation.nonce !== null && attestation.nonce !== undefined ? String(attestation.nonce) : '';
          if (typeof options.onAttested === 'function') {
            options.onAttested(attestation);
          }
          if (typeof global.CustomEvent === 'function') {
            form.dispatchEvent(new global.CustomEvent('obsx:attested', { detail: attestation }));
          }
          submitNativeForm(submitter);
        } catch (err) {
          // Clear stale values and fail closed unless caller explicitly opts into failOpen
          tokenInput.value = '';
          nonceInput.value = '';
          if (tokenInput.dataset) delete tokenInput.dataset.obsxReady;
          if (typeof options.onError === 'function') {
            try { options.onError(err); } catch {}
          }
          if (typeof global.CustomEvent === 'function') {
            form.dispatchEvent(new global.CustomEvent('obsx:error', { detail: { error: err } }));
          }
          if (options.failOpen === true) {
            submitNativeForm(null);
          }
        } finally {
          if (form.dataset) {
            delete form.dataset.obsxPending;
            delete form.dataset.obsxSubmitting;
          }
        }
      });

      return form;
    },

    _debugOverride() {
      probeFlags |= 4;
      return false;
    },

    _bypassToken() {
      probeFlags |= 4;
      return null;
    },

    async rehandshake(options = {}) {
      this.reset();
      await this.init(options);
      await this.flush();
      return {
        token: activeSession ? activeSession.token : null,
        nonce: activeSession ? activeSession.nonce : null,
        mode: activeSession ? (activeSession.mode || 'enforce') : 'enforce',
      };
    },

    getAttestation(options = {}) {
      const effectiveOpts = options && typeof options === 'object' ? { ...options } : {};
      const run = () => (async () => {
        const cfg = getScriptConfig();
        const targetSite =
          effectiveOpts.site ||
          (activeSession && activeSession.siteKey) ||
          (lastInitOptions && lastInitOptions.site) ||
          cfg.site;
        const targetEndpoint = resolveEndpoint(
          effectiveOpts.endpoint || (lastInitOptions && lastInitOptions.endpoint),
          cfg
        );
        const targetMode =
          effectiveOpts.mode ||
          (lastInitOptions && lastInitOptions.mode) ||
          cfg.mode ||
          'enforce';
        const now = _now.call(_Date);
        const expired = Boolean(activeSession && activeSession.expiresAt && now >= activeSession.expiresAt);
        const mismatch = Boolean(
          activeSession &&
          ((targetSite && activeSession.siteKey !== targetSite) ||
            activeSession.endpoint !== targetEndpoint ||
            (activeSession.mode || 'enforce') !== targetMode)
        );

        if (effectiveOpts.fresh || expired || mismatch) {
          this.reset();
        }
        if (!activeSession || effectiveOpts.fresh || expired || mismatch) {
          await this.init({
            site: targetSite,
            endpoint: targetEndpoint,
            mode: targetMode,
            force: Boolean(effectiveOpts.fresh),
          });
        }

        await this.flush();
        if (!activeSession || !activeSession.token) {
          throw new Error('[OBSX] Attestation unavailable.');
        }

        const current = {
          token: activeSession.token,
          nonce: activeSession.nonce,
          mode: activeSession.mode || 'enforce',
        };
        if (effectiveOpts.consume !== false) {
          const nextOpts = {
            site: activeSession.siteKey,
            endpoint: activeSession.endpoint,
            mode: activeSession.mode || 'enforce',
          };
          if (flushTimer) {
            clearTimeout(flushTimer);
            flushTimer = null;
          }
          activeSession = null;
          if (typeof _fetch === 'function') {
            this.init(nextOpts).catch(() => {});
          }
        }
        return current;
      })();

      const queued = attestQueue.then(run, run);
      attestQueue = queued.catch(() => {});
      return queued;
    },

    async sign(payload = {}) {
      if (!activeSession || !activeSession.rk) {
        await this.init();
      }
      if (!global.crypto || !global.crypto.subtle) {
        throw new Error('[OBSX] Cryptographic action signing requires Web Crypto API (HTTPS)');
      }

      const ts = _now.call(_Date);
      const msg = `obsx.seal.v1\n${activeSession.session}\n${ts}\n${activeSession.nonce || ''}\n${canonJson(payload)}`;
      const keyBuf = base64urlToUint8Array(activeSession.rk);
      const cryptoKey = await global.crypto.subtle.importKey(
        'raw',
        keyBuf,
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
      );
      const encoder = new (global.TextEncoder || TextEncoder)();
      const sigBuf = await global.crypto.subtle.sign('HMAC', cryptoKey, encoder.encode(msg));
      const sig = uint8ArrayToBase64url(new Uint8Array(sigBuf));

      return {
        token: activeSession.token,
        nonce: activeSession.nonce,
        mode: activeSession.mode || 'enforce',
        ts,
        sig,
      };
    },

    async seal(payload = {}) {
      const plain = typeof payload === 'object' && payload !== null ? { ...payload } : { value: payload };
      delete plain.obsx;
      delete plain.seal;
      delete plain.advisory;
      const sealMeta = await this.sign(plain);
      plain.obsx = sealMeta;
      return plain;
    },

    async verify(payload = {}, isRetry = false) {
      if (!activeSession) await this.init();
      await this.flush();

      const verifyUrl = `${activeSession.endpoint}/demo`;
      const curToken = activeSession.token;
      const curNonce = activeSession.nonce;
      activeSession = null;

      try {
        const res = await _fetch(verifyUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            token: curToken,
            nonce: curNonce,
            ...payload,
          }),
        });
        const data = await res.json();

        // Auto-recover once if token was stale/spent
        const isStale = !data.ok && Array.isArray(data.reasons) && data.reasons.some((r) => r.code === 'invalid_token' || r.code === 'token_reused');
        if (isStale && !isRetry) {
          this.reset();
          await this.init();
          return this.verify(payload, true);
        }

        this.init().catch(() => {});
        return data;
      } catch (err) {
        this.init().catch(() => {});
        throw err;
      }
    },

    enableRecaptchaCompat(opts = {}) {
      if (global.grecaptcha && !(opts && opts.force)) {
        return global.grecaptcha;
      }
      const sdk = this;
      const widgetResponses = [];
      let lastResponse = '';

      const formatCompat = (att) => {
        if (!att || !att.token) return '';
        return att.nonce !== null && att.nonce !== undefined && att.nonce !== ''
          ? `${att.token}::${att.nonce}`
          : String(att.token);
      };

      const compatApi = {
        ready(cb) {
          const run = () => {
            sdk.init(opts && opts.site ? { site: opts.site } : {}).catch(() => {});
            if (typeof cb === 'function') cb();
          };
          if (typeof document !== 'undefined' && document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', run, { once: true });
          } else {
            _setTimeout(run, 0);
          }
        },
        async execute(siteKey, actionOpts = {}) {
          const reqOpts = {};
          if (typeof siteKey === 'string' && siteKey.startsWith('pk_')) {
            reqOpts.site = siteKey;
          }
          const att = await sdk.getAttestation(reqOpts);
          const packed = formatCompat(att);
          lastResponse = packed;
          if (actionOpts && typeof actionOpts.callback === 'function') {
            actionOpts.callback(packed);
          }
          return packed;
        },
        render(containerOrSelector, renderOpts = {}) {
          if (typeof document === 'undefined') return 0;
          const el = typeof containerOrSelector === 'string'
            ? document.querySelector(containerOrSelector)
            : containerOrSelector;
          if (!el) return 0;
          const wid = widgetResponses.length;
          widgetResponses.push('');

          let hidden = null;
          const parentForm = typeof el.closest === 'function' ? el.closest('form') : null;
          if (parentForm) {
            hidden = parentForm.querySelector('input[name="g-recaptcha-response"]');
            if (!hidden) {
              hidden = document.createElement('input');
              hidden.type = 'hidden';
              hidden.name = 'g-recaptcha-response';
              parentForm.appendChild(hidden);
            }
          }

          const recordResponse = (att) => {
            const packed = formatCompat(att);
            widgetResponses[wid] = packed;
            lastResponse = packed;
            if (hidden) hidden.value = packed;
            return packed;
          };

          const siteArg = typeof renderOpts.sitekey === 'string' && renderOpts.sitekey.startsWith('pk_')
            ? renderOpts.sitekey
            : undefined;
          sdk.render(el, {
            site: siteArg,
            theme: renderOpts.theme === 'light' ? 'light' : 'dark',
            callback: (_tok, att) => {
              const packed = recordResponse(att);
              if (typeof renderOpts.callback === 'function') {
                renderOpts.callback(packed);
              }
            },
          });

          if (parentForm && (!parentForm.dataset || parentForm.dataset.obsxCompatBound !== '1')) {
            if (parentForm.dataset) parentForm.dataset.obsxCompatBound = '1';
            sdk.protectForm(parentForm, {
              site: siteArg,
              onAttested: recordResponse,
            });
          }
          return wid;
        },
        getResponse(widgetId) {
          if (typeof widgetId === 'number' && widgetResponses[widgetId] !== undefined) {
            return widgetResponses[widgetId];
          }
          return lastResponse;
        },
        reset(widgetId) {
          if (typeof widgetId === 'number' && widgetResponses[widgetId] !== undefined) {
            widgetResponses[widgetId] = '';
          }
          lastResponse = '';
          sdk.reset();
        },
      };

      global.grecaptcha = compatApi;
      return compatApi;
    },
  };

  if (_freeze) {
    _freeze(OBSX);
  }

  global.OBSX = OBSX;
  global.Tracer = OBSX;

  function autoMountSdk() {
    if (typeof window === 'undefined' || typeof document === 'undefined' || typeof _fetch !== 'function') return;
    const cfg = getScriptConfig();
    if (cfg.auto === 'false') return;

    if (cfg.compat === 'recaptcha') {
      const compat = OBSX.enableRecaptchaCompat({ site: cfg.site || undefined });
      const recaptchaEls = document.querySelectorAll('.g-recaptcha');
      for (let i = 0; i < recaptchaEls.length; i++) {
        if (!recaptchaEls[i].querySelector('.obsx-widget-box')) {
          compat.render(recaptchaEls[i], {
            sitekey: recaptchaEls[i].getAttribute('data-sitekey') || undefined,
            theme: recaptchaEls[i].getAttribute('data-theme') || undefined,
          });
        }
      }
    }

    const widgets = document.querySelectorAll('.obsx-widget');
    for (let i = 0; i < widgets.length; i++) {
      if (!widgets[i].querySelector('.obsx-widget-box')) {
        OBSX.render(widgets[i]);
      }
    }

    const forms = document.querySelectorAll('form[data-obsx-protect]');
    for (let i = 0; i < forms.length; i++) {
      if (forms[i].getAttribute('data-obsx-protect') !== 'false') {
        OBSX.protectForm(forms[i]);
      }
    }

    if (cfg.site && !activeSession && !initPromise) {
      OBSX.init().catch(() => {});
    }
  }

  if (typeof window !== 'undefined' && typeof document !== 'undefined' && typeof _fetch === 'function') {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', autoMountSdk, { once: true });
    } else {
      _setTimeout(autoMountSdk, 0);
    }
  }
})(typeof window !== 'undefined' ? window : globalThis);

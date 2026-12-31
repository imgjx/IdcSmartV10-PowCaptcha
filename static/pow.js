/* 内置 PoW + 浏览器环境检查 + 反调试验证码前端
 * 样式与交互 1:1 还原 www.1tg.click 登录页验证框
 * 无外部依赖：内置纯 JS SHA-256，HTTP/HTTPS 均可使用
 * 注意：__POW_SEED__ 为挑战盐种子占位符，后台修改 challenge_secret 后由插件自动替换；
 *       建议在替换完成后对整个文件进行 JS 混淆以防止破解。
 */
(function () {
  'use strict';

  // ---------------- 挑战盐种子（编码在验证码挑战中，勿泄露） ----------------
  var POW_SEED_INLINE = '__POW_SEED__';
  function powSeed() {
    try {
      if (typeof window.POW_SEED === 'string' && window.POW_SEED) return window.POW_SEED;
    } catch (e) {}
    return POW_SEED_INLINE;
  }

  // ---------------- 纯 JS SHA-256（与 1tgCaptcha 前端一致） ----------------
  function sha256Hex(input) {
    var K = [
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ];
    var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    var msg = unescape(encodeURIComponent(String(input)));
    var len = msg.length;
    var bytes = [];
    for (var i = 0; i < len; i++) bytes.push(msg.charCodeAt(i) & 0xff);
    var bitLenHi = Math.floor(len / 0x20000000);
    var bitLenLo = (len * 8) >>> 0;
    bytes.push(0x80);
    while ((bytes.length % 64) !== 56) bytes.push(0);
    bytes.push((bitLenHi >>> 24) & 255, (bitLenHi >>> 16) & 255, (bitLenHi >>> 8) & 255, bitLenHi & 255);
    bytes.push((bitLenLo >>> 24) & 255, (bitLenLo >>> 16) & 255, (bitLenLo >>> 8) & 255, bitLenLo & 255);

    var w = new Array(64);
    for (var off = 0; off < bytes.length; off += 64) {
      for (var t = 0; t < 16; t++) {
        var b = off + t * 4;
        w[t] = ((bytes[b] << 24) | (bytes[b + 1] << 16) | (bytes[b + 2] << 8) | bytes[b + 3]) >>> 0;
      }
      for (var t2 = 16; t2 < 64; t2++) {
        var x = w[t2 - 15], y = w[t2 - 2];
        var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[t2] = (w[t2 - 16] + s0 + w[t2 - 7] + s1) >>> 0;
      }
      var a = H[0], b0 = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (var r = 0; r < 64; r++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var ch = (e & f) ^ ((~e) & g);
        var t1 = (h + S1 + ch + K[r] + w[r]) >>> 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var maj = (a & b0) ^ (a & c) ^ (b0 & c);
        var t2v = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b0; b0 = a; a = (t1 + t2v) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b0) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    var out = '';
    for (var k = 0; k < 8; k++) {
      var hex = (H[k] >>> 0).toString(16);
      while (hex.length < 8) hex = '0' + hex;
      out += hex;
    }
    return out;
  }

  // ---------------- 代码完整性自校验（防运行时篡改/劫持哈希实现） ----------------
  var SELF_TEST_VECTOR = null;
  try { SELF_TEST_VECTOR = sha256Hex('pow-self-test'); } catch (e) { SELF_TEST_VECTOR = ''; }

  function integrityOk() {
    try {
      return SELF_TEST_VECTOR !== '' && sha256Hex('pow-self-test') === SELF_TEST_VECTOR;
    } catch (e) { return false; }
  }

  // ---------------- 反调试 ----------------
  function devToolsOpen() {
    try {
      var dw = (window.outerWidth || 0) - (window.innerWidth || 0);
      var dh = (window.outerHeight || 0) - (window.innerHeight || 0);
      if (dw > 160 && dh > 160) return true;
    } catch (e) {}
    try {
      var t0 = Date.now();
      debugger;
      if (Date.now() - t0 > 50) return true;
    } catch (e) {}
    return false;
  }

  function consoleTampered() {
    try {
      if (!window.console || typeof console.log !== 'function') return true;
      return String(console.log).indexOf('[native code]') === -1;
    } catch (e) { return true; }
  }

  // 求解期间周期性 debugger 陷阱：附加调试器会被反复暂停
  (function antiDebugTrap() {
    try {
      setInterval(function () { debugger; }, 2000);
    } catch (e) {}
  })();

  // ---------------- 交互计数（脚本环境通常全程零交互） ----------------
  var interactions = 0;
  function countInteraction() { interactions++; }
  try {
    document.addEventListener('mousemove', countInteraction, { passive: true });
    document.addEventListener('mousedown', countInteraction, { passive: true });
    document.addEventListener('keydown', countInteraction, { passive: true });
    document.addEventListener('touchstart', countInteraction, { passive: true });
    document.addEventListener('pointerdown', countInteraction, { passive: true });
  } catch (e) {}

  // ---------------- 指纹工具 ----------------
  function fnv1a(str) {
    var h = 0x811c9dc5;
    for (var i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    return (h >>> 0).toString(16);
  }

  function collectCanvas() {
    try {
      var c = document.createElement('canvas');
      c.width = 240; c.height = 60;
      var g = c.getContext('2d');
      if (!g) return '';
      g.textBaseline = 'top';
      g.font = '14px Arial';
      g.fillStyle = '#f60';
      g.fillRect(0, 0, 100, 30);
      g.fillStyle = '#069';
      g.fillText('Pow-1tg', 4, 4);
      g.fillStyle = 'rgba(102, 204, 0, 0.7)';
      g.fillText('环境检测', 4, 22);
      return fnv1a(c.toDataURL());
    } catch (e) { return ''; }
  }

  function collectWebgl() {
    try {
      var c = document.createElement('canvas');
      var g = c.getContext('webgl') || c.getContext('experimental-webgl');
      if (!g) return { ok: '', renderer: '' };
      var ext = g.getExtension('WEBGL_debug_renderer_info');
      var renderer = ext ? String(g.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '') : String(g.getParameter(g.RENDERER) || '');
      var vendor = ext ? String(g.getParameter(ext.UNMASKED_VENDOR_WEBGL) || '') : String(g.getParameter(g.VENDOR) || '');
      return { ok: fnv1a(vendor + '|' + renderer), renderer: renderer };
    } catch (e) { return { ok: '', renderer: '' }; }
  }

  function collectFonts() {
    try {
      var test = 'mmmmmmmmmmlli';
      var sizes = [];
      var bases = ['monospace', 'sans-serif', 'serif'];
      var probes = ['Arial', 'Verdana', 'Times New Roman', 'Courier New', 'Microsoft YaHei', 'PingFang SC'];
      var c = document.createElement('canvas');
      var g = c.getContext('2d');
      if (!g) return '';
      for (var i = 0; i < bases.length; i++) {
        g.font = '72px ' + bases[i];
        var base = g.measureText(test).width;
        for (var j = 0; j < probes.length; j++) {
          g.font = '72px "' + probes[j] + '",' + bases[i];
          sizes.push(Math.abs(g.measureText(test).width - base) > 0.5 ? '1' : '0');
        }
      }
      return sizes.join('');
    } catch (e) { return ''; }
  }

  // 音频指纹：Headless 环境常命中 124.04x 经典特征
  function collectAudio() {
    return new Promise(function (resolve) {
      var done = false;
      function finish(v) { if (!done) { done = true; resolve(v); } }
      try {
        var AC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
        if (!AC) { finish(''); return; }
        var ctx = new AC(1, 8000, 44100);
        var osc = ctx.createOscillator();
        osc.type = 'triangle';
        osc.frequency.value = 10000;
        var comp = ctx.createDynamicsCompressor();
        osc.connect(comp); comp.connect(ctx.destination);
        osc.start(0);
        ctx.startRendering().then(function (buf) {
          try {
            var ch = buf.getChannelData(0);
            var sum = 0;
            for (var i = 4500; i < 5000; i++) sum += Math.abs(ch[i]);
            finish(sum.toFixed(6));
          } catch (e) { finish(''); }
        })['catch'](function () { finish(''); });
        setTimeout(function () { finish(''); }, 500);
      } catch (e) { finish(''); }
    });
  }

  function matchMediaSafe(q) {
    try { return !!(window.matchMedia && window.matchMedia(q).matches); } catch (e) { return null; }
  }

  // ---------------- 浏览器环境特征采集（异步，含反调试自检） ----------------
  function collectEnv() {
    var automation = [];
    var globals = [
      '__nightmare', '__phantom', 'callPhantom', '_phantom', '__playwright',
      '__pwInitScripts', '__puppeteer', 'domAutomation', 'domAutomationController',
      '__selenium', '__webdriver', '__karma'
    ];
    for (var i = 0; i < globals.length; i++) {
      try {
        if (typeof window[globals[i]] !== 'undefined') automation.push(globals[i]);
      } catch (e) {}
    }
    try {
      if (document.documentElement && document.documentElement.getAttribute('webdriver')) automation.push('html_webdriver');
    } catch (e) {}

    var webgl = collectWebgl();
    var nav = navigator || {};
    var scr = window.screen || {};
    var storage = false;
    try {
      window.localStorage.setItem('__pow_probe__', '1');
      window.localStorage.removeItem('__pow_probe__');
      storage = true;
    } catch (e) { storage = false; }

    var tz = '';
    try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) {}

    var brands = '';
    try {
      if (nav.userAgentData && nav.userAgentData.brands) {
        brands = nav.userAgentData.brands.map(function (b) { return b.brand; }).join('|');
      }
    } catch (e) {}

    var antidebug = [];
    if (devToolsOpen()) antidebug.push('devtools_open');
    if (consoleTampered()) antidebug.push('console_tamper');
    if (!integrityOk()) antidebug.push('code_tamper');

    var env = {
      ua: nav.userAgent || '',
      language: nav.language || '',
      languages: nav.languages ? Array.prototype.slice.call(nav.languages) : [],
      timezone: tz,
      tzOffset: new Date().getTimezoneOffset(),
      screen: [scr.width, scr.height, scr.availWidth, scr.availHeight, scr.colorDepth].join('x'),
      dpr: window.devicePixelRatio || 0,
      inner: [window.innerWidth, window.innerHeight].join('x'),
      outer: [window.outerWidth, window.outerHeight].join('x'),
      cores: nav.hardwareConcurrency || 0,
      memory: nav.deviceMemory || 0,
      platform: nav.platform || '',
      vendor: nav.vendor || '',
      touch: ('ontouchstart' in window) || (nav.maxTouchPoints > 0),
      plugins: nav.plugins ? nav.plugins.length : -1,
      mimeTypes: nav.mimeTypes ? nav.mimeTypes.length : -1,
      cookies: !!nav.cookieEnabled,
      storage: storage,
      visibility: document.visibilityState || 'visible',
      webdriver: !!nav.webdriver,
      automation: automation,
      antidebug: antidebug,
      chromeObj: (typeof window.chrome !== 'undefined'),
      pointerFine: matchMediaSafe('(pointer: fine)'),
      hover: matchMediaSafe('(hover: hover)'),
      interactions: interactions,
      uaBrands: brands,
      canvas: collectCanvas(),
      webgl: webgl.ok,
      webglRenderer: webgl.renderer,
      fonts: collectFonts(),
      audio: ''
    };

    return collectAudio().then(function (audio) {
      env.audio = audio;
      return env;
    });
  }

  // ---------------- 验证框状态机 ----------------
  function setState(root, state, label) {
    var box = root.querySelector('.pow-verify-box');
    if (!box) return;
    box.setAttribute('data-state', state);
    var el = box.querySelector('.pow-label');
    if (el) el.textContent = label;
  }

  function now() {
    return (window.performance && performance.now) ? performance.now() : Date.now();
  }

  // PoW 输入构造：sha256(种子 + challenge:nonce)，种子来自后台配置并被编码进挑战
  function powInput(base, nonce) {
    return powSeed() + base + ':' + nonce;
  }

  function solvePow(base, prefix, root, runId) {
    var nonce = 0;
    var t0 = now();
    return new Promise(function (resolve, reject) {
      function chunk() {
        if (root.__powRunId !== runId) { reject(new Error('stale')); return; }
        var end = nonce + 1200;
        for (; nonce < end; nonce++) {
          if (sha256Hex(powInput(base, nonce)).slice(0, prefix.length) === prefix) {
            resolve({ nonce: String(nonce), elapsed: Math.round(now() - t0) });
            return;
          }
        }
        setTimeout(chunk, 0);
      }
      chunk();
    });
  }

  function postJson(url, payload) {
    return fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        'Accept': 'application/json'
      },
      body: JSON.stringify(payload)
    }).then(function (r) { return r.json(); });
  }

  function showSuccess(root, nonce, ticket) {
    setState(root, 'success', '验证通过');
    var btn = root.querySelector('#PowBtn');
    var okBtn = root.querySelector('#PowBtnSuccess');
    if (btn && okBtn) { btn.style.display = 'none'; okBtn.style.display = ''; }
    if (typeof window.captchaCheckSuccsss === 'function') {
      window.captchaCheckSuccsss(true, nonce, ticket);
    }
  }

  function showError(root) {
    setState(root, 'error', '验证未通过，点击重试');
  }

  function run(root, cfg) {
    if (root.__powBusy) return Promise.resolve();
    root.__powBusy = true;
    var runId = (root.__powRunId || 0) + 1;
    root.__powRunId = runId;
    setState(root, 'checking', '正在验证');

    return fetch(cfg.challengeUrl + '?_t=' + Date.now(), {
      credentials: 'same-origin',
      headers: { 'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json' }
    }).then(function (r) { return r.json(); }).then(function (res) {
      if (!res || res.status !== 200 || !res.data || !res.data.challenge || !res.data.ticket) {
        throw new Error('challenge failed');
      }
      var data = res.data;
      var prefix = data.prefix || (new Array(parseInt(data.difficulty || cfg.difficulty, 10) + 1)).join('0');
      return solvePow(data.challenge, prefix, root, runId).then(function (proof) {
        if (root.__powRunId !== runId) throw new Error('stale');
        return collectEnv().then(function (env) {
          if (root.__powRunId !== runId) throw new Error('stale');

          // 本地反调试自检发现问题：立刻上报服务器（服务器将作废票据并提升下次下发难度），本地直接显示验证失败
          if (env.antidebug && env.antidebug.length) {
            return postJson(cfg.telemetryUrl, {
              ticket: data.ticket,
              env: env,
              elapsed: proof.elapsed,
              local_fail: env.antidebug
            }).then(function () {
              throw new Error('local fail');
            });
          }

          // 1) 环境检查上报
          return postJson(cfg.telemetryUrl, {
            ticket: data.ticket,
            env: env,
            elapsed: proof.elapsed
          }).then(function (check) {
            if (!check || check.status !== 200) throw new Error('env failed');
            if (root.__powRunId !== runId) throw new Error('stale');
            // 2) 异步确认：向服务器复核 PoW 并获取真实通过凭证，拿到凭证才算验证成功
            return postJson(cfg.verifyUrl, {
              ticket: data.ticket,
              nonce: proof.nonce
            }).then(function (confirmRes) {
              if (!confirmRes || confirmRes.status !== 200 || !confirmRes.data || !confirmRes.data.pass_token) {
                throw new Error('confirm failed');
              }
              return { ticket: data.ticket, nonce: proof.nonce };
            });
          });
        });
      });
    }).then(function (result) {
      if (root.__powRunId !== runId) return;
      showSuccess(root, result.nonce, result.ticket);
    }).catch(function () {
      if (root.__powRunId !== runId) return;
      showError(root);
    })['finally'](function () {
      if (root.__powRunId === runId) root.__powBusy = false;
    });
  }

  function init() {
    var cfg = window.PowConfig || {};
    var roots = document.querySelectorAll('.pow-captcha-root:not([data-pow-init])');
    for (var i = 0; i < roots.length; i++) {
      (function (root) {
        root.setAttribute('data-pow-init', '1');
        var box = root.querySelector('.pow-verify-box');
        if (box) {
          box.addEventListener('click', function () {
            if (box.getAttribute('data-state') === 'error') run(root, cfg);
          });
        }
        var btn = root.querySelector('#PowBtn');
        if (btn) btn.addEventListener('click', function () { run(root, cfg); });
        if (!cfg.admin) {
          setTimeout(function () { run(root, cfg); }, 30);
        }
      })(roots[i]);
    }
  }

  window.PowRefresh = function () {
    var roots = document.querySelectorAll('.pow-captcha-root');
    for (var i = 0; i < roots.length; i++) {
      roots[i].__powRunId = (roots[i].__powRunId || 0) + 1;
      roots[i].__powBusy = false;
      run(roots[i], window.PowConfig || {});
    }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();

// Passive client-side recorder for playwright-cli (init script). Observes only: every wrapped API
// calls the original with the original arguments and never sends a request of its own.
// Records into window.__bbcs (array of objects) and mirrors each entry to console.debug("[bbcs] <json>").
// Token-looking values are shortened (first 8 chars + length) in the log.
(() => {
  if (window.__bbcs_installed) return;
  Object.defineProperty(window, "__bbcs_installed", { value: true });
  const LOG = [];
  Object.defineProperty(window, "__bbcs", { value: LOG, enumerable: false });
  const MAX = 3000;
  const TOK = /eyJ[\w-]{8,}\.[\w-]{8,}|[A-Za-z0-9_\-]{32,}|\b[0-9a-f]{24,}\b/;
  const TOKKEY = /token|secret|code|auth|session|jwt|bearer|password|key/i;
  const clip = (s, n = 200) => { s = String(s); return s.length > n ? s.slice(0, n) + "..." : s; };
  const where = () => { try { return (new Error().stack || "").split("\n").slice(3, 6).map(s => s.trim()).join(" | "); } catch (e) { return ""; } };
  const frame = () => { try { return { url: location.origin + location.pathname, top: window === window.top }; } catch (e) { return {}; } };
  function rec(kind, data) {
    if (LOG.length >= MAX) return;
    const e = Object.assign({ t: new Date().toISOString(), kind }, frame(), data);
    LOG.push(e);
    try { console.debug("[bbcs] " + JSON.stringify(e)); } catch (x) {}
  }
  const redact = (v) => {
    let s; try { s = typeof v === "string" ? v : JSON.stringify(v); } catch (e) { s = String(v); }
    if (s == null) return { len: 0 };
    const tok = TOK.test(s);
    return { len: s.length, tokenish: tok, preview: tok ? s.slice(0, 8) + "..." : clip(s, 120) };
  };
  const tokenKeys = (v, d = 0) => {
    const out = [];
    if (d > 3 || v == null || typeof v !== "object") return out;
    for (const k of Object.keys(v)) {
      if (TOKKEY.test(k)) out.push(k);
      try { out.push(...tokenKeys(v[k], d + 1).map(x => k + "." + x)); } catch (e) {}
    }
    return out;
  };
  const wrap = (obj, name, fn) => {
    try {
      const orig = obj[name];
      if (typeof orig !== "function") return;
      Object.defineProperty(obj, name, { value: function (...a) { try { fn.call(this, a); } catch (e) {} return orig.apply(this, a); }, configurable: true, writable: true });
    } catch (e) {}
  };

  // --- postMessage listeners: source location, static origin check, runtime access of origin/source
  const wrapped = new WeakMap();
  const trackListener = (fn, how) => {
    if (typeof fn !== "function" && !(fn && typeof fn.handleEvent === "function")) return fn;
    if (wrapped.has(fn)) return wrapped.get(fn);
    const f = typeof fn === "function" ? fn : fn.handleEvent.bind(fn);
    const src = (() => { try { return Function.prototype.toString.call(f); } catch (e) { return ""; } })();
    const staticCheck = /\.origin\b|\.source\b|isTrusted|allowedOrigins|whitelist|allowlist/.test(src);
    const loc = where();
    rec("message-listener", { how, staticOriginCheck: staticCheck, loc, src: clip(src, 300) });
    const w = function (ev) {
      let originRead = false, sourceRead = false;
      try {
        const P = MessageEvent.prototype;
        const go = Object.getOwnPropertyDescriptor(P, "origin").get, gs = Object.getOwnPropertyDescriptor(P, "source").get;
        Object.defineProperty(ev, "origin", { configurable: true, get() { originRead = true; return go.call(ev); } });
        Object.defineProperty(ev, "source", { configurable: true, get() { sourceRead = true; return gs.call(ev); } });
      } catch (e) {}
      try { return f.apply(this, arguments); }
      finally {
        let d; try { d = ev.data; } catch (e) {}
        const readO = originRead, readS = sourceRead;
        let from; try { delete ev.origin; delete ev.source; from = ev.origin; } catch (e) {}
        rec("message-received", { from, originRead: readO, sourceRead: readS, data: redact(d), tokenKeys: tokenKeys(d), loc });
      }
    };
    wrapped.set(fn, w);
    return w;
  };
  try {
    const oAdd = EventTarget.prototype.addEventListener, oRem = EventTarget.prototype.removeEventListener;
    EventTarget.prototype.addEventListener = function (type, fn, opt) {
      if (type === "message" && (this === window || this instanceof Window)) { try { fn = trackListener(fn, "addEventListener"); } catch (e) {} }
      return oAdd.call(this, type, fn, opt);
    };
    EventTarget.prototype.removeEventListener = function (type, fn, opt) {
      return oRem.call(this, type, wrapped.get(fn) || fn, opt);
    };
    const d = Object.getOwnPropertyDescriptor(window, "onmessage") || Object.getOwnPropertyDescriptor(Window.prototype, "onmessage");
    if (d && d.set) Object.defineProperty(window, "onmessage", { configurable: true, get: d.get, set(fn) { try { fn = trackListener(fn, "onmessage"); } catch (e) {} d.set.call(this, fn); } });
  } catch (e) {}

  // --- postMessage senders
  const onPost = function (a) {
    let target = a[1]; if (target && typeof target === "object") target = target.targetOrigin;
    rec("postMessage-send", { targetOrigin: target === undefined ? "(default)" : target, wildcard: target === "*", data: redact(a[0]), tokenKeys: tokenKeys(a[0]), loc: where() });
  };
  // Chrome defines postMessage as an own property of each window (and of cross-frame proxies via the prototype)
  wrap(window, "postMessage", onPost);
  wrap(Window.prototype, "postMessage", onPost);
  try {
    wrap(BroadcastChannel.prototype, "postMessage", function (a) { rec("broadcast-send", { name: this.name, data: redact(a[0]), tokenKeys: tokenKeys(a[0]) }); });
    const BC = window.BroadcastChannel;
    window.BroadcastChannel = new Proxy(BC, { construct(t, args) { rec("broadcast-open", { name: args[0] }); return Reflect.construct(t, args); } });
  } catch (e) {}
  wrap(window, "open", function (a) { rec("window.open", { url: clip(a[0] || ""), target: a[1], features: a[2], loc: where() }); });

  // --- service workers
  try { wrap(ServiceWorkerContainer.prototype, "register", function (a) { rec("sw-register", { script: String(a[0]), scope: a[1] && a[1].scope, loc: where() }); }); } catch (e) {}

  // --- storage writes + IndexedDB opens
  try {
    wrap(Storage.prototype, "setItem", function (a) {
      rec("storage-set", { area: this === localStorage ? "local" : this === sessionStorage ? "session" : "?", key: a[0], value: redact(a[1]), keyTokenish: TOKKEY.test(String(a[0])) });
    });
  } catch (e) {}
  try { wrap(IDBFactory.prototype, "open", function (a) { rec("idb-open", { name: a[0], version: a[1] }); }); } catch (e) {}

  // --- DOM sinks fed by URL params / hash
  const urlVals = () => {
    const out = [];
    const add = (k, v) => { v = String(v); if (v.length >= 6) out.push([k, v]); };
    try {
      for (const [k, v] of new URLSearchParams(location.search)) add("?" + k, v);
      const h = location.hash.replace(/^#!?\/?/, "");
      if (h) { add("#", h); for (const [k, v] of new URLSearchParams(h.includes("=") ? h : "")) add("#" + k, v); }
      try { add("pathname", decodeURIComponent(location.pathname.split("/").pop() || "")); } catch (e) {}
    } catch (e) {}
    return out;
  };
  const taint = (sink, val, extra) => {
    if (val == null) return;
    const s = String(val);
    if (s.length < 6) return;
    for (const [k, v] of urlVals()) {
      if (s.includes(v) || (v.length >= 10 && s.includes(v.slice(0, 10)))) {
        rec("url-to-sink", Object.assign({ sink, param: k, value: clip(s, 160), loc: where() }, extra));
        return;
      }
    }
  };
  const setter = (proto, prop, sink) => {
    try {
      const d = Object.getOwnPropertyDescriptor(proto, prop);
      if (!d || !d.set) return;
      Object.defineProperty(proto, prop, { configurable: true, enumerable: d.enumerable, get: d.get, set(v) { try { taint(sink, v); } catch (e) {} d.set.call(this, v); } });
    } catch (e) {}
  };
  setter(Element.prototype, "innerHTML", "innerHTML");
  setter(Element.prototype, "outerHTML", "outerHTML");
  setter(HTMLScriptElement.prototype, "src", "script.src");
  setter(HTMLScriptElement.prototype, "text", "script.text");
  setter(HTMLIFrameElement.prototype, "src", "iframe.src");
  setter(HTMLIFrameElement.prototype, "srcdoc", "iframe.srcdoc");
  wrap(Element.prototype, "insertAdjacentHTML", function (a) { taint("insertAdjacentHTML", a[1]); });
  wrap(Element.prototype, "setAttribute", function (a) {
    const n = String(a[0]).toLowerCase();
    if (/^on|^(src|href|srcdoc|action|formaction|data)$/.test(n)) taint("setAttribute:" + n, a[1]);
  });
  wrap(Document.prototype, "write", function (a) { taint("document.write", a.join("")); });
  wrap(Document.prototype, "writeln", function (a) { taint("document.writeln", a.join("")); });
  wrap(window, "eval", function (a) { if (typeof a[0] === "string") taint("eval", a[0]); });
  wrap(window, "setTimeout", function (a) { if (typeof a[0] === "string") taint("setTimeout(string)", a[0]); });
  wrap(window, "setInterval", function (a) { if (typeof a[0] === "string") taint("setInterval(string)", a[0]); });
  try {
    const F = window.Function;
    window.Function = new Proxy(F, { construct(t, a) { taint("Function()", a[a.length - 1]); return Reflect.construct(t, a); }, apply(t, th, a) { taint("Function()", a[a.length - 1]); return Reflect.apply(t, th, a); } });
  } catch (e) {}

  // --- storage snapshot on demand (called by tools/clientside dump)
  Object.defineProperty(window, "__bbcs_snapshot", { value: async () => {
    const snap = { kind: "storage-snapshot", url: location.origin + location.pathname, local: [], session: [], idb: [], sw: [] };
    const keys = (s) => { try { return Object.keys(s).map(k => ({ key: k, tokenish: TOKKEY.test(k) || TOK.test(String(s.getItem(k))), len: String(s.getItem(k)).length })); } catch (e) { return []; } };
    snap.local = keys(localStorage); snap.session = keys(sessionStorage);
    try { snap.idb = (await indexedDB.databases()).map(d => d.name); } catch (e) {}
    try { snap.sw = (await navigator.serviceWorker.getRegistrations()).map(r => r.scope); } catch (e) {}
    return snap;
  } });
})();

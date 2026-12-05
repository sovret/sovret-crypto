/* Sovret Minimal Declarative Hypermedia & Safe DOM Morpher (datastar.js)
 * Public AGPL-3.0 auditable client runtime (ADR-032).
 * Zero eval / zero new Function (strict CSP `script-src 'self'`).
 */
(() => {
  "use strict";

  const doc = typeof document !== "undefined" ? document : null;
  const win = typeof window !== "undefined" ? window : null;

  // Synchronously apply persisted color-mode before <style> evaluation / first paint (zero FOUC).
  try {
    const htmlEl = doc && doc.documentElement;
    if (htmlEl && typeof htmlEl.getAttribute === "function" && (htmlEl.getAttribute("data-color-mode") || "") !== "dark_only" && win && win.localStorage) {
      const savedMode = win.localStorage.getItem("sovret_color_mode");
      if (savedMode === "dark" || savedMode === "light") {
        htmlEl.setAttribute("data-color-mode", savedMode);
        const meta = doc.querySelector && doc.querySelector('meta[name="color-scheme"]');
        if (meta && typeof meta.setAttribute === "function") meta.setAttribute("content", savedMode);
      }
    }
  } catch {}

  const XHTML_NS = "http://www.w3.org/1999/xhtml";

  function protoDesc(proto, prop, kind) {
    for (let cur = proto; cur; cur = Object.getPrototypeOf(cur)) {
      const d = Object.getOwnPropertyDescriptor(cur, prop);
      if (d && typeof d[kind] === "function") return d[kind];
    }
    return null;
  }

  const getter = (proto, prop) => {
    const fn = proto ? protoDesc(proto, prop, "get") : null;
    return (o) => (fn ? fn.call(o) : o[prop]);
  };
  const elP = Element.prototype, nP = Node.prototype, aP = typeof Attr !== "undefined" ? Attr.prototype : null;
  const { getAttribute: elGetAttribute, setAttribute: elSetAttribute, hasAttribute: elHasAttribute, removeAttribute: elRemoveAttribute, remove: elRemove, replaceWith: elReplaceWith } = elP;
  const { insertBefore: nodeInsertBefore, removeChild: nodeRemoveChild } = nP;

  const rawTag = getter(elP, "tagName");
  const getTag = (el) => String(rawTag(el)).toUpperCase();
  const getNs = getter(elP, "namespaceURI");
  const rawAttrs = getter(elP, "attributes");
  const getAttrs = (el) => Array.from(rawAttrs(el));
  const getId = getter(elP, "id");
  const rawChildren = getter(elP, "children");
  const getChildren = (el) => Array.from(rawChildren(el));
  const getAttrName = getter(aP, "name");
  const getAttrVal = getter(aP, "value");
  const getNodeType = getter(nP, "nodeType");
  const rawChildNodes = getter(nP, "childNodes");
  const getChildNodes = (n) => Array.from(rawChildNodes(n));
  const getFirstChild = getter(nP, "firstChild");
  const getNextSibling = getter(nP, "nextSibling");
  const getText = getter(nP, "textContent");
  const textContentSet = protoDesc(nP, "textContent", "set");
  const setText = (n, v) => {
    if (textContentSet) textContentSet.call(n, v);
    else n.textContent = v;
  };

  const BLOCKED_TAGS = new Set(
    "SCRIPT IFRAME OBJECT EMBED APPLET SVG MATH BASE META LINK NOSCRIPT STYLE TEMPLATE FRAME FRAMESET PORTAL NOEMBED NOFRAMES XMP PLAINTEXT".split(" "),
  );
  const URI_ATTRS = new Set("href src action formaction poster data srcset imagesrcset ping xlink:href background".split(" "));

  function isSafeUri(val) {
    const norm = String(val ?? "").replace(/[\u0000-\u0020\u007f]+/g, "");
    if (!norm) return true;
    if (norm.includes("\\")) return false;
    const lower = norm.toLowerCase();
    if (/^(?:https?:\/\/|mailto:|#|\?)/.test(lower)) return true;
    if (lower.startsWith("/")) return !lower.startsWith("//");
    const colonIdx = lower.indexOf(":");
    if (colonIdx === -1) return true;
    const slashIdx = lower.search(/[/?#]/);
    return slashIdx !== -1 && slashIdx < colonIdx;
  }

  function isSafeUriAttr(name, val) {
    const raw = String(val ?? "");
    if (name === "srcset" || name === "imagesrcset") {
      return raw.split(",").every((part) => {
        const trimmed = part.replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, "");
        return Boolean(trimmed) && isSafeUri(trimmed.split(/[\u0000-\u0020]+/)[0]);
      });
    }
    if (name === "ping") return raw.split(/[\u0000-\u0020]+/).filter(Boolean).every(isSafeUri);
    return isSafeUri(raw);
  }

  function isSafeStyleAttr(val) {
    const raw = String(val ?? "");
    if (raw.includes("\\")) return false;
    const stripped = raw.replace(/\/\*[\s\S]*?(?:\*\/|$)/g, "").replace(/[\u0000-\u0020\u007f]+/g, "").toLowerCase();
    return !/(?:url|image-set|src|cross-fade|expression)\(|@import/.test(stripped);
  }

  const isBlockedElement = (el) => getNs(el) !== XHTML_NS || BLOCKED_TAGS.has(getTag(el));

  function sanitizeElementAttributes(el) {
    for (const attr of getAttrs(el)) {
      const rawName = getAttrName(attr), name = rawName.toLowerCase(), val = getAttrVal(attr);
      if (name.startsWith("on") || name === "srcdoc" || (name === "style" && !isSafeStyleAttr(val)) || (URI_ATTRS.has(name) && !isSafeUriAttr(name, val))) {
        elRemoveAttribute.call(el, rawName);
      }
    }
  }

  function sanitizeNodeTree(root) {
    if (getNodeType(root) === Node.ELEMENT_NODE) {
      if (isBlockedElement(root)) { elRemove.call(root); return false; }
      sanitizeElementAttributes(root);
    }
    const walker = doc.createTreeWalker(root, NodeFilter.SHOW_ELEMENT), toRemove = [];
    for (let el = walker.nextNode(); el; el = walker.nextNode()) {
      if (isBlockedElement(el)) toRemove.push(el);
      else sanitizeElementAttributes(el);
    }
    for (const bad of toRemove) elRemove.call(bad);
    return true;
  }

  function parseHtmlFragment(html) {
    const d = new DOMParser().parseFromString(String(html || ""), "text/html");
    sanitizeNodeTree(d.body);
    return d.body;
  }

  function syncAttributes(target, source) {
    for (const attr of getAttrs(target)) {
      const name = getAttrName(attr);
      if (!elHasAttribute.call(source, name)) elRemoveAttribute.call(target, name);
    }
    for (const attr of getAttrs(source)) {
      const name = getAttrName(attr), val = getAttrVal(attr);
      if (elGetAttribute.call(target, name) !== val) elSetAttribute.call(target, name, val);
    }
  }

  const morphKeyOf = (el) => getId(el) || elGetAttribute.call(el, "data-morph-key") || elGetAttribute.call(el, "data-product-id");

  function morphChildren(target, source) {
    const existingById = new Map();
    for (const child of getChildren(target)) {
      const key = morphKeyOf(child);
      if (key) existingById.set(key, child);
    }
    let cursor = getFirstChild(target);
    for (const incoming of getChildNodes(source)) {
      const incomingType = getNodeType(incoming);
      if (incomingType === Node.TEXT_NODE) {
        if (cursor && getNodeType(cursor) === Node.TEXT_NODE) {
          const nextText = getText(incoming);
          if (getText(cursor) !== nextText) setText(cursor, nextText);
          cursor = getNextSibling(cursor);
        } else {
          nodeInsertBefore.call(target, doc.createTextNode(getText(incoming) || ""), cursor);
        }
        continue;
      }
      if (incomingType !== Node.ELEMENT_NODE) continue;
      const key = morphKeyOf(incoming);
      let match = key ? existingById.get(key) : null;
      if (!match && cursor && getNodeType(cursor) === Node.ELEMENT_NODE && getTag(cursor) === getTag(incoming) && !morphKeyOf(cursor) && !key) {
        match = cursor;
      }
      if (match) {
        if (match !== cursor) nodeInsertBefore.call(target, match, cursor);
        else cursor = getNextSibling(cursor);
        morphElementClean(match, incoming);
      } else {
        nodeInsertBefore.call(target, doc.importNode(incoming, true), cursor);
      }
    }
    while (cursor) {
      const next = getNextSibling(cursor);
      nodeRemoveChild.call(target, cursor);
      cursor = next;
    }
  }

  function morphElementClean(target, source) {
    const targetTag = getTag(target);
    if (targetTag !== getTag(source)) { elReplaceWith.call(target, doc.importNode(source, true)); return; }
    syncAttributes(target, source);
    if (targetTag === "INPUT" || targetTag === "TEXTAREA" || targetTag === "SELECT") {
      if (doc.activeElement !== target) {
        if ("value" in source && target.value !== source.value) target.value = source.value;
        if ("checked" in source && target.checked !== source.checked) target.checked = source.checked;
      }
      return;
    }
    morphChildren(target, source);
  }

  function morphElement(target, source) {
    if (!target || !source || getNodeType(target) !== Node.ELEMENT_NODE || getNodeType(source) !== Node.ELEMENT_NODE || !sanitizeNodeTree(source)) return;
    morphElementClean(target, source);
  }

  function morphById(elementId, fragmentHtml) {
    const target = doc.getElementById(elementId);
    if (!target) return false;
    const body = parseHtmlFragment(fragmentHtml);
    const incoming = body.querySelector("#" + CSS.escape(elementId)) || body.firstElementChild;
    if (!incoming) return false;
    morphElementClean(target, incoming);
    return true;
  }

  function readCustomerCsrfCookie() {
    let fb = "";
    for (const p of String((doc && doc.cookie) || "").split(";")) {
      const i = p.indexOf("=");
      if (i <= 0) continue;
      const k = p.slice(0, i).trim();
      if (k !== "__Host-rc_cust_csrf" && k !== "rc_cust_csrf") continue;
      try {
        const v = decodeURIComponent(p.slice(i + 1).trim());
        if (!v) continue;
        if (k === "__Host-rc_cust_csrf") return v;
        if (!fb) fb = v;
      } catch {}
    }
    return fb;
  }

  async function fetchSameOrigin(url, options) {
    const origin = win.location.origin, raw = String(url || "");
    const deny = (m) => { throw new Error(m + " blocked by Sovret JS-Proof runtime"); };
    if (!origin || origin === "null") deny("opaque origin");
    if (!raw || raw.includes("\\")) deny("invalid request URL");
    const r = new URL(raw, origin);
    if (r.origin !== origin || (r.protocol !== "https:" && r.protocol !== "http:") || !r.pathname.startsWith("/") || r.pathname.startsWith("//")) deny("cross-origin request");
    if (options && options.redirect !== undefined && options.redirect !== "error") deny("redirect override");
    if (options && options.credentials !== undefined && options.credentials !== "same-origin") deny("credentials override");
    const opts = { ...(options || {}) };
    if (!/^(?:GET|HEAD|OPTIONS)$/i.test(opts.method || "GET")) {
      const csrf = readCustomerCsrfCookie();
      if (csrf) {
        const h = opts.headers;
        const hdrs = Object.fromEntries(Array.isArray(h) ? h : h && h.entries ? h.entries() : Object.entries(h || {}));
        if (!Object.keys(hdrs).some((k) => k.toLowerCase() === "x-sovret-csrf")) hdrs["X-Sovret-Csrf"] = csrf;
        opts.headers = hdrs;
      }
    }
    return fetch(r.href, { ...opts, credentials: "same-origin", redirect: "error" });
  }

  let I18N = null;
  const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

  function getLang() {
    const r = doc && doc.documentElement;
    return String((r && (r.lang || (r.getAttribute && r.getAttribute("lang")))) || "").trim();
  }

  function readI18n() {
    if (I18N !== null) return I18N;
    const el = doc && doc.getElementById && doc.getElementById("sovret-i18n");
    if (el) {
      try {
        const p = JSON.parse(el.textContent || "");
        I18N = p && typeof p === "object" && !Array.isArray(p) ? p : {};
      } catch {
        I18N = {};
      }
      return I18N;
    }
    return doc && doc.readyState !== "loading" ? (I18N = {}) : {};
  }

  function t(key, fallback, vars) {
    const d = readI18n();
    const s = own(d, key) && typeof d[key] === "string" && d[key] ? d[key] : fallback;
    return vars ? String(s).replace(/\{\$?(\w+)\}/g, (m, k) => (own(vars, k) ? String(vars[k]) : m)) : s;
  }

  function pickI18n(map, fallback) {
    if (!map || typeof map !== "object") return fallback || "";
    const entries = Object.entries(map).filter(([, v]) => typeof v === "string" && v.trim());
    if (!entries.length) return fallback || "";
    const lo = getLang().toLowerCase(), dash = lo.lastIndexOf("-");
    const byLo = new Map(entries.map(([k, v]) => [k.toLowerCase(), v.trim()]));
    for (const c of [lo, dash > 0 ? lo.slice(0, dash) : "", lo.split("-")[0], "en-us", "en"]) {
      if (c && byLo.has(c)) return byLo.get(c);
    }
    return entries[0][1].trim();
  }

  function formatMoney(minor, currency) {
    const n = Number(minor);
    if (!Number.isFinite(n)) return "";
    const cur = String(currency || "EUR").trim().toUpperCase(), loc = getLang() || (typeof navigator !== "undefined" && navigator.language) || "en";
    if (typeof Intl !== "undefined" && Intl.NumberFormat) {
      try {
        const nf = new Intl.NumberFormat(loc, { style: "currency", currency: cur }), defD = nf.resolvedOptions().maximumFractionDigits;
        const d = cur === "HUF" ? 2 : cur === "IQD" ? 3 : defD;
        return (d === defD ? nf : new Intl.NumberFormat(loc, { style: "currency", currency: cur, minimumFractionDigits: d, maximumFractionDigits: d })).format(d ? n / 10 ** d : Math.round(n));
      } catch {}
    }
    return (n < 0 ? "-" : "") + (Math.abs(n) / 100).toFixed(2) + (cur ? " " + cur : "");
  }

  function mkEl(tag, attrs, text) {
    const n = doc.createElement(tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null) n.setAttribute(k, String(v));
    if (text !== undefined) n.textContent = String(text);
    return n;
  }

  function extractApiError(j, fallback) {
    if (j && typeof j === "object") for (const k of ["detail", "title", "error"]) if (typeof j[k] === "string" && j[k].trim()) return j[k].trim();
    return fallback;
  }

  window.SovretDatastar = Object.freeze({
    version: "1.0.0",
    morphById,
    morphElement,
    parseHtmlFragment,
    fetchSameOrigin,
    readCustomerCsrfCookie,
    getLang,
    t,
    pickI18n,
    formatMoney,
    mkEl,
    extractApiError,
  });
})();

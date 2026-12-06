/* AGPL-3.0 */
(() => {
"use strict";
const doc = typeof document !== "undefined" ? document : null, win = typeof window !== "undefined" ? window : null;
try {
const h = doc?.documentElement;
if (h?.getAttribute && (h.getAttribute("data-color-mode") || "") !== "dark_only" && win?.localStorage) {
const m = win.localStorage.getItem("sovret_color_mode");
if (m === "dark" || m === "light") {
h.setAttribute("data-color-mode", m);
doc.querySelector?.('meta[name="color-scheme"]')?.setAttribute?.("content", m);
}
}
} catch {}
const XHTML = "http://www.w3.org/1999/xhtml";
function pDesc(p, k, kind) {
for (let c = p; c; c = Object.getPrototypeOf(c)) {
const d = Object.getOwnPropertyDescriptor(c, k);
if (d && typeof d[kind] === "function") return d[kind];
}
return null;
}
const getr = (p, k) => { const f = p ? pDesc(p, k, "get") : null; return (o) => (f ? f.call(o) : o[k]); };
const eP = Element.prototype, nP = Node.prototype, aP = typeof Attr !== "undefined" ? Attr.prototype : null;
const { getAttribute: eGA, setAttribute: eSA, hasAttribute: eHA, removeAttribute: eRA, remove: eRm, replaceWith: eRw } = eP;
const { insertBefore: nIB, removeChild: nRC } = nP;
const rTag = getr(eP, "tagName"), gTag = (e) => String(rTag(e)).toUpperCase(), gNs = getr(eP, "namespaceURI");
const rAt = getr(eP, "attributes"), gAt = (e) => Array.from(rAt(e)), gId = getr(eP, "id");
const rCh = getr(eP, "children"), gCh = (e) => Array.from(rCh(e)), gAN = getr(aP, "name"), gAV = getr(aP, "value");
const gNT = getr(nP, "nodeType"), rCN = getr(nP, "childNodes"), gCN = (n) => Array.from(rCN(n));
const gFC = getr(nP, "firstChild"), gNS = getr(nP, "nextSibling"), gTx = getr(nP, "textContent"), sTxF = pDesc(nP, "textContent", "set");
const sTx = (n, v) => (sTxF ? sTxF.call(n, v) : (n.textContent = v));
const BAD_TAGS = new Set("SCRIPT IFRAME OBJECT EMBED APPLET SVG MATH BASE META LINK NOSCRIPT STYLE TEMPLATE FRAME FRAMESET PORTAL NOEMBED NOFRAMES XMP PLAINTEXT".split(" "));
const URI_ATTRS = new Set("href src action formaction poster data srcset imagesrcset ping xlink:href background".split(" "));
function okUri(v) {
const n = String(v ?? "").replace(/[\u0000-\u0020\u007f]+/g, "");
if (!n) return true;
if (n.includes("\\")) return false;
const l = n.toLowerCase();
if (/^(?:https?:\/\/|mailto:|#|\?)/.test(l)) return true;
if (l.startsWith("/")) return !l.startsWith("//");
const c = l.indexOf(":");
if (c === -1) return true;
const s = l.search(/[/?#]/);
return s !== -1 && s < c;
}
function okUriAttr(k, v) {
const r = String(v ?? "");
if (k === "srcset" || k === "imagesrcset") return r.split(",").every((p) => { const tr = p.replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, ""); return Boolean(tr) && okUri(tr.split(/[\u0000-\u0020]+/)[0]); });
return k === "ping" ? r.split(/[\u0000-\u0020]+/).filter(Boolean).every(okUri) : okUri(r);
}
function okStyle(v) {
const r = String(v ?? "");
if (r.includes("\\")) return false;
return !/(?:url|image-set|src|cross-fade|expression)\(|@import/.test(r.replace(/\/\*[\s\S]*?(?:\*\/|$)/g, "").replace(/[\u0000-\u0020\u007f]+/g, "").toLowerCase());
}
const badEl = (e) => gNs(e) !== XHTML || BAD_TAGS.has(gTag(e));
function cleanAttrs(e) {
for (const a of gAt(e)) {
const rk = gAN(a), k = rk.toLowerCase(), v = gAV(a);
if (k.startsWith("on") || k === "srcdoc" || (k === "style" && !okStyle(v)) || (URI_ATTRS.has(k) && !okUriAttr(k, v))) eRA.call(e, rk);
}
}
function cleanTree(r) {
if (gNT(r) === Node.ELEMENT_NODE) {
if (badEl(r)) { eRm.call(r); return false; }
cleanAttrs(r);
}
const w = doc.createTreeWalker(r, NodeFilter.SHOW_ELEMENT), rm = [];
for (let e = w.nextNode(); e; e = w.nextNode()) if (badEl(e)) rm.push(e); else cleanAttrs(e);
for (const b of rm) eRm.call(b);
return true;
}
function parseHtmlFragment(html) {
const d = new DOMParser().parseFromString(String(html || ""), "text/html");
cleanTree(d.body);
return d.body;
}
function syncAttrs(dst, src) {
for (const a of gAt(dst)) { const k = gAN(a); if (!eHA.call(src, k)) eRA.call(dst, k); }
for (const a of gAt(src)) { const k = gAN(a), v = gAV(a); if (eGA.call(dst, k) !== v) eSA.call(dst, k, v); }
}
const mKey = (e) => gId(e) || eGA.call(e, "data-morph-key") || eGA.call(e, "data-product-id");
function morphKids(dst, src) {
const byK = new Map();
for (const c of gCh(dst)) { const k = mKey(c); if (k) byK.set(k, c); }
let cur = gFC(dst);
for (const inc of gCN(src)) {
const nt = gNT(inc);
if (nt === Node.TEXT_NODE) {
if (cur && gNT(cur) === Node.TEXT_NODE) { const t = gTx(inc); if (gTx(cur) !== t) sTx(cur, t); cur = gNS(cur); }
else nIB.call(dst, doc.createTextNode(gTx(inc) || ""), cur);
continue;
}
if (nt !== Node.ELEMENT_NODE) continue;
const k = mKey(inc);
let m = k ? byK.get(k) : null;
if (!m && cur && gNT(cur) === Node.ELEMENT_NODE && gTag(cur) === gTag(inc) && !mKey(cur) && !k) m = cur;
if (m) { if (m !== cur) nIB.call(dst, m, cur); else cur = gNS(cur); morphClean(m, inc); }
else nIB.call(dst, doc.importNode(inc, true), cur);
}
while (cur) { const nx = gNS(cur); nRC.call(dst, cur); cur = nx; }
}
function morphClean(dst, src) {
const tg = gTag(dst);
if (tg !== gTag(src)) { eRw.call(dst, doc.importNode(src, true)); return; }
syncAttrs(dst, src);
if (tg === "INPUT" || tg === "TEXTAREA" || tg === "SELECT") {
if (doc.activeElement !== dst) {
if ("value" in src && dst.value !== src.value) dst.value = src.value;
if ("checked" in src && dst.checked !== src.checked) dst.checked = src.checked;
}
return;
}
morphKids(dst, src);
}
function morphElement(dst, src) {
if (!dst || !src || gNT(dst) !== Node.ELEMENT_NODE || gNT(src) !== Node.ELEMENT_NODE || !cleanTree(src)) return;
morphClean(dst, src);
}
function morphById(id, html) {
const dst = doc.getElementById(id);
if (!dst) return false;
const b = parseHtmlFragment(html), inc = b.querySelector("#" + CSS.escape(id)) || b.firstElementChild;
if (!inc) return false;
morphClean(dst, inc);
return true;
}
function readCustomerCsrfCookie() {
let fb = "";
for (const p of String(doc?.cookie || "").split(";")) {
const i = p.indexOf("=");
if (i <= 0) continue;
const k = p.slice(0, i).trim();
if (k !== "__Host-rc_cust_csrf" && k !== "rc_cust_csrf") continue;
try { const v = decodeURIComponent(p.slice(i + 1).trim()); if (v) { if (k === "__Host-rc_cust_csrf") return v; if (!fb) fb = v; } } catch {}
}
return fb;
}
async function fetchSameOrigin(url, options) {
const o = win.location.origin, raw = String(url || ""), deny = (m) => { throw new Error(m + " blocked by Sovret JS-Proof runtime"); };
if (!o || o === "null") deny("opaque origin");
if (!raw || raw.includes("\\")) deny("invalid request URL");
const r = new URL(raw, o);
if (r.origin !== o || !/^https?:$/.test(r.protocol) || !r.pathname.startsWith("/") || r.pathname.startsWith("//")) deny("cross-origin request");
if (options?.redirect !== undefined && options.redirect !== "error") deny("redirect override");
if (options?.credentials !== undefined && options.credentials !== "same-origin") deny("credentials override");
const opts = { ...(options || {}) };
if (!/^(?:GET|HEAD|OPTIONS)$/i.test(opts.method || "GET")) {
const c = readCustomerCsrfCookie();
if (c) {
const h = opts.headers, hdrs = Object.fromEntries(Array.isArray(h) ? h : h?.entries ? h.entries() : Object.entries(h || {}));
if (!Object.keys(hdrs).some((k) => k.toLowerCase() === "x-sovret-csrf")) hdrs["X-Sovret-Csrf"] = c;
opts.headers = hdrs;
}
}
return fetch(r.href, { ...opts, credentials: "same-origin", redirect: "error" });
}
let I18N = null;
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const getLang = () => String(doc?.documentElement?.lang || doc?.documentElement?.getAttribute?.("lang") || "").trim();
function readI18n() {
if (I18N !== null) return I18N;
const el = doc?.getElementById?.("sovret-i18n");
if (el) {
try { const p = JSON.parse(el.textContent || ""); I18N = p && typeof p === "object" && !Array.isArray(p) ? p : {}; } catch { I18N = {}; }
return I18N;
}
return doc && doc.readyState !== "loading" ? (I18N = {}) : {};
}
function t(key, fallback, vars) {
const d = readI18n(), s = own(d, key) && typeof d[key] === "string" && d[key] ? d[key] : fallback;
return vars ? String(s).replace(/\{\$?(\w+)\}/g, (m, k) => (own(vars, k) ? String(vars[k]) : m)) : s;
}
function pickI18n(map, fallback) {
if (!map || typeof map !== "object") return fallback || "";
const es = Object.entries(map).filter(([, v]) => typeof v === "string" && v.trim());
if (!es.length) return fallback || "";
const lo = getLang().toLowerCase(), dash = lo.lastIndexOf("-"), m = new Map(es.map(([k, v]) => [k.toLowerCase(), v.trim()]));
for (const c of [lo, dash > 0 ? lo.slice(0, dash) : "", lo.split("-")[0], "en-us", "en"]) if (c && m.has(c)) return m.get(c);
return es[0][1].trim();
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
if (attrs) for (const [k, v] of Object.entries(attrs)) if (v != null) n.setAttribute(k, String(v));
if (text !== undefined) n.textContent = String(text);
return n;
}
function extractApiError(j, fallback) {
if (j && typeof j === "object") for (const k of ["detail", "title", "error"]) if (typeof j[k] === "string" && j[k].trim()) return j[k].trim();
return fallback;
}
const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const byId = (id) => doc.getElementById(id), qs = (n, s) => n?.querySelector?.(s) || null, qsa = (n, s) => n.querySelectorAll(s);
const ga = (n, a) => n.getAttribute(a), sa = (n, a, v) => n.setAttribute(a, v), ra = (n, a) => n.removeAttribute(a);
const tr = (s) => String(s || "").trim(), lo = (s) => tr(s).toLowerCase(), arr = (x) => (Array.isArray(x) ? x : []), err = (m) => { throw new Error(m); };
const pInt = (v, d = 0) => { const n = Number.parseInt(String(v ?? ""), 10); return Number.isFinite(n) ? n : d; };
const on = (n, e, f, o) => n?.addEventListener?.(e, f, o), setTxt = (e, v) => { if (e) e.textContent = String(v ?? ""); };
const sq = (slug, ex) => {
const p = new URLSearchParams();
if (slug) p.set("store", slug);
if (ex) for (const [k, v] of Object.entries(ex)) if (v != null && v !== "") p.set(k, String(v));
const q = p.toString();
return q ? "?" + q : "";
};
window.SovretDatastar = Object.freeze({ version: "1.0.0", morphById, morphElement, parseHtmlFragment, fetchSameOrigin, readCustomerCsrfCookie, getLang, t, pickI18n, formatMoney, mkEl, extractApiError, toHex, sq, byId, qs, qsa, ga, sa, ra, tr, lo, arr, err, pInt, on, setTxt });
})();

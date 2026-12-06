/* AGPL-3.0 */
(() => {
"use strict";
const ds = window.SovretDatastar;
if (!ds) return;
const { t, pickI18n, formatMoney, mkEl, extractApiError, getLang, toHex, sq, byId, qs, qsa, ga, sa, ra, tr, lo, arr, err, pInt, on, setTxt } = ds;
const tl = (k, fb, v) => t("live." + k, fb, v), doc = document, win = window, root = doc.documentElement, API = "/api/v1/store/", jS = JSON.stringify, jP = JSON.parse, eU = encodeURIComponent;
const qsp = () => new URLSearchParams(win.location.search || "");
const storeSlug = root.dataset.storeSlug || "", storeQuery = (ex) => sq(storeSlug, ex);
let catEpoch = pInt(root.dataset.catalogEpoch), cartVer = pInt(root.dataset.cartVersion);
let pendStore = false, pendCart = false, refBusy = false, qStore = false, qCart = false, cartMut = 0;
let bufCartV = 0, bufCartRs = false, cartMutRef = false, reconnMs = 1000, ws = null, srchT = null, toastT = null;
const redMot = () => Boolean(win.matchMedia?.("(prefers-reduced-motion: reduce)").matches);
const isDirty = () => { const a = doc.activeElement; return Boolean((a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) || qs(doc, "form[data-sovret-dirty='true']")); };
const isFocused = () => !doc.hidden && doc.hasFocus();
function safeStorePath(rawVal) {
const raw = String(rawVal || ""), o = win.location.origin;
if (!raw.startsWith("/") || raw.startsWith("//") || /[\u0000-\u001f\u007f\\]/.test(raw) || !o || o === "null") return "/";
try { const r = new URL(raw, o); return r.origin === o && r.pathname.startsWith("/") && !r.pathname.startsWith("//") ? r.pathname + r.search + r.hash : "/"; } catch { return "/"; }
}
function previewExtras() {
const out = {};
try { const cur = qsp(); for (const k of ["theme_preview", "theme"]) { const v = cur.get(k); if (v) out[k] = v; } } catch {}
return out;
}
function withPreviewParams(rawPath) {
const safe = safeStorePath(rawPath);
try {
const cur = qsp(), keep = ["store", "theme_preview", "theme", "currency"];
if (!keep.some((k) => Boolean(cur.get(k)))) return safe;
const r = new URL(safe, win.location.origin);
for (const k of keep) { const v = cur.get(k); if (v && !r.searchParams.has(k)) r.searchParams.set(k, v); }
return r.pathname + r.search + r.hash;
} catch { return safe; }
}
function safeMediaPath(rawVal, allowTh) {
const raw = tr(rawVal), o = win.location.origin;
const okP = (p) => p.startsWith("/media/") || (allowTh && p.startsWith("/theme-assets/"));
if (!raw || raw.startsWith("//") || raw.includes("..") || /[\u0000-\u001f\u007f\\]/.test(raw) || !o || o === "null" || (!allowTh && !raw.startsWith("/media/")) || /^(?:javascript|data|blob):/i.test(raw)) return null;
try { const r = new URL(raw, o); return r.origin === o && /^https?:$/.test(r.protocol) && okP(r.pathname) && !r.pathname.startsWith("//") && !r.pathname.includes("..") ? r.pathname + r.search : null; } catch { return null; }
}
function hex16(hex) {
if (typeof hex !== "string" || !/^[0-9a-fA-F]{32}$/.test(hex)) err("bad hex16");
const out = new Uint8Array(16);
for (let i = 0; i < 16; i += 1) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
return out;
}
const errMsg = async (r, fb) => extractApiError(await r.json().catch(() => ({})), fb);
function updateToast() {
const toast = byId("sovret-live-toast"), msgEl = byId("sovret-live-toast-msg"), rBtn = byId("sovret-live-refresh-btn");
if (!toast || !msgEl) return;
ra(toast, "data-tone"); if (rBtn) rBtn.hidden = false;
if (!pendStore && !pendCart) { toast.hidden = true; return; }
msgEl.textContent = pendStore && pendCart ? tl("store_and_cart_updated", "Store and cart updated")
: pendCart ? tl("cart_updated", "Your cart has been updated") : tl("store_updated", "Store updated");
toast.hidden = false;
}
function showToast(msg, isErr) {
const toast = byId("sovret-live-toast"), msgEl = byId("sovret-live-toast-msg"), rBtn = byId("sovret-live-refresh-btn");
if (!toast || !msgEl) return;
if (toastT) win.clearTimeout(toastT);
msgEl.textContent = String(msg || tl("error_generic", "Something went wrong."));
sa(toast, "data-tone", isErr ? "error" : "info");
if (rBtn) rBtn.hidden = true; toast.hidden = false;
toastT = win.setTimeout(() => { toastT = null; updateToast(); }, 4500);
}
function setCartOpen(open) {
const o = Boolean(open), dr = byId("sovret-cart-drawer"), bd = byId("sovret-cart-backdrop");
if (dr) { sa(dr, "data-open", String(o)); dr.hidden = !o; }
if (bd) bd.hidden = !o;
for (const b of qsa(doc, "[data-sovret-cart-toggle]")) sa(b, "aria-expanded", String(o));
}
function setNavOpen(open) {
const o = Boolean(open), nav = byId("sovret-mobile-nav");
if (nav) { nav.hidden = !o; sa(nav, "data-open", String(o)); }
for (const b of qsa(doc, "[data-sovret-menu-toggle]")) sa(b, "aria-expanded", String(o));
}
function syncBadge(dr, body) {
const badge = byId("sovret-cart-count");
if (!badge) return;
let tot = null;
if (dr) {
const ls = qsa(dr, "[data-sovret-cart-line]");
if (ls.length) { tot = 0; for (const el of ls) tot += Math.max(0, pInt(ga(el, "data-qty"))); }
else if (dr.dataset.itemCount !== undefined && dr.dataset.itemCount !== "") { const p = pInt(dr.dataset.itemCount, -1); if (p >= 0) tot = p; }
}
if (tot === null && Array.isArray(body?.items)) { tot = 0; for (const it of body.items) tot += Math.max(0, Number(it?.quantity) || 0); }
if (tot !== null) badge.textContent = String(tot);
}
function syncCartV(v) { const n = Number(v) || 0; if (n > cartVer) { cartVer = n; root.dataset.cartVersion = String(cartVer); } }
async function refreshCart(forceOpen, body) {
const dr = byId("sovret-cart-drawer");
if (!dr) { syncBadge(null, body); return; }
const wasOpen = ga(dr, "data-open") === "true" || !dr.hidden, ex = previewExtras(), lang = getLang();
if (lang) ex.locale = lang;
const r = await ds.fetchSameOrigin(API + "partials/cart" + storeQuery(ex), { cache: "no-store" });
if (r.ok) { const h = await r.text(); if (h) ds.morphById("sovret-cart-drawer", h); }
const nx = byId("sovret-cart-drawer");
if (nx) { if (nx.dataset.cartVersion) syncCartV(pInt(nx.dataset.cartVersion)); setCartOpen(Boolean(forceOpen || wasOpen)); syncBadge(nx, body); }
else syncBadge(null, body);
}
function syncVacation(sBody) {
const inc = qs(sBody, ".sv-vacation-banner"), ex = qs(doc.body, ".sv-vacation-banner");
if (inc) {
const tx = tr(inc.textContent);
if (ex) { if (ex.textContent !== tx) ex.textContent = tx; }
else if (doc.body) {
const b = mkEl("div", { class: "sv-vacation-banner", role: "status" }, tx), a = qs(doc, "header.sv-header") || findMain(doc);
if (a?.parentNode) a.parentNode.insertBefore(b, a); else doc.body.prepend(b);
}
} else if (ex) ex.remove();
}
async function fetchLiveMain(allowNF) {
const u = new URL((win.location.pathname || "/") + (win.location.search || ""), win.location.origin);
if (catEpoch > 0) u.searchParams.set("_live", String(catEpoch));
const r = await ds.fetchSameOrigin(u.pathname + u.search, { method: "GET", cache: "no-store", headers: { Accept: "text/html", "X-Sovret-Live-Refresh": "1" } });
const ct = r?.headers?.get?.("content-type") || "";
if (!r || !(r.ok || (allowNF && (r.status === 404 || r.status === 410))) || !ct.toLowerCase().includes("text/html")) return null;
const ht = await r.text();
if (!ht) return null;
const pd = new DOMParser().parseFromString(ht, "text/html");
if (docHardNav(pd)) return { hardNav: true };
const sb = ds.parseHtmlFragment(ht), sm = findMain(sb);
return sm ? { doc: pd, sb, sm } : null;
}
async function refreshView() {
const lm = findMain(doc);
if (lm && !curHardNav()) {
try {
const res = await fetchLiveMain(false);
if (res && !res.hardNav) {
ds.morphElement(lm, res.sm); syncVacation(res.sb);
const nt = readTitle(res.doc); if (nt) doc.title = nt;
const ne = readEpoch(res.doc, res.sm); if (ne > 0) syncEpoch(ne);
clearPrefetch(); initCountdowns(); return true;
}
} catch {}
}
if (byId("sovret-store-grid")) {
const ex = previewExtras(), lang = getLang(); ex.path = win.location.pathname; if (lang) ex.locale = lang;
const r = await ds.fetchSameOrigin(API + "partials/view" + storeQuery(ex), { cache: "no-store" });
if (r.ok) {
const h = await r.text();
if (h) { ds.morphById("sovret-store-grid", h); const g = byId("sovret-store-grid"); if (g?.dataset.catalogEpoch) syncEpoch(pInt(g.dataset.catalogEpoch)); clearPrefetch(); return true; }
}
}
return false;
}
async function applyRefresh(rStore, rCart, openCart) {
if (refBusy) { if (rStore) qStore = true; if (rCart) qCart = true; return; }
refBusy = true; const sx = win.scrollX, sy = win.scrollY;
try {
const tasks = [];
if (rStore) tasks.push(refreshView().catch(() => false));
if (rCart && byId("sovret-cart-drawer")) tasks.push(refreshCart(Boolean(openCart), null).catch(() => {}));
await Promise.all(tasks);
if (rStore && !qStore) pendStore = false;
if (rCart && !qCart) pendCart = false;
updateToast(); win.scrollTo(sx, sy);
} finally {
refBusy = false;
if (qStore || qCart) {
const ns = qStore, nc = qCart; qStore = qCart = false;
if (!isFocused() && !isDirty()) void applyRefresh(ns, nc, false);
else { if (ns) pendStore = true; if (nc) pendCart = true; updateToast(); }
}
}
}
function patchState(k, v) {
if (!k) return;
const esc = CSS.escape(k), emp = v === null || v === undefined || v === false || v === "";
for (const el of qsa(doc, '[data-sovret-state-key="' + esc + '"]')) el.hidden = emp;
for (const el of qsa(doc, '[data-sovret-state-text="' + esc + '"]')) { el.hidden = emp; if (!emp && (typeof v === "string" || typeof v === "number")) el.textContent = String(v); }
}
const normHex = (r) => lo(r).replace(/-/g, "");
function normRmPath(r) {
const s = tr(r);
if (!s.startsWith("/") || s.startsWith("//") || /[\u0000-\u001f\u007f\\]/.test(s)) return "";
const c = s.split(/[?#]/)[0].toLowerCase();
return c.length > 1 && c.endsWith("/") ? c.slice(0, -1) : c;
}
const stripLoc = (p) => { const n = normRmPath(p); return n ? n.replace(/^\/[a-z]{2,3}(?:-[a-z]{4})?(?:-(?:[a-z]{2}|[0-9]{3}))?(?=\/|$)/, "") || "/" : ""; };
const readCustomerCsrfCookie = () => ds.readCustomerCsrfCookie?.() || "";
const customerCsrfHeaders = (b) => { const h = { ...(b || {}) }, c = readCustomerCsrfCookie(); if (c) h["X-Sovret-Csrf"] = c; return h; };
const pathInSet = (p, s) => { if (!s?.size) return false; const n = normRmPath(p); return Boolean(n && (s.has(n) || s.has(stripLoc(n)))); };
const linkInSet = (href, s) => { if (!href || !s?.size) return false; try { const u = new URL(href, win.location.origin); return u.origin === win.location.origin && pathInSet(u.pathname, s); } catch { return false; } };
async function refreshRemoved() {
pendStore = false; updateToast();
findMain(doc)?.replaceChildren();
if (qs(doc, "[data-sovret-cart-line]") && byId("sovret-cart-drawer")) void refreshCart(false, null).catch(() => {});
if (!curHardNav()) {
try {
const res = await fetchLiveMain(true), tm = findMain(doc);
if (res && !res.hardNav && tm) { ds.morphElement(tm, res.sm); const nt = readTitle(res.doc); if (nt) doc.title = nt; clearPrefetch(); return; }
} catch {}
}
win.location?.reload?.();
}
function handleRemoved(pl) {
clearPrefetch();
const idS = new Set(arr(pl.product_ids).map(normHex).filter(Boolean));
const pS = new Set(arr(pl.paths).map(normRmPath).filter(Boolean));
if (!idS.size && !pS.size) return;
const pdpEl = idS.size ? qs(doc, "[data-sovret-pdp-id]") : null, pdpHit = Boolean(pdpEl && idS.has(normHex(ga(pdpEl, "data-sovret-pdp-id"))));
if (pathInSet(win.location.pathname, pS) || (pdpHit && pS.size > 0)) { void refreshRemoved(); return; }
let rmAny = false;
if (idS.size) for (const el of qsa(doc, "[data-product-id]")) if (idS.has(normHex(ga(el, "data-product-id")))) { (el.hasAttribute("data-sovret-featured-product") ? el.closest?.("section") || el : el).remove(); rmAny = true; }
if (pS.size) for (const c of qsa(doc, ".sv-product-card, .sv-card, .sv-facet-chip, .sovret-search-hit")) {
const ls = c.tagName === "A" ? [c] : Array.from(qsa(c, "a[href]"));
if (ls.some((a) => linkInSet(ga(a, "href"), pS))) { c.remove(); rmAny = true; }
}
const hasC = Boolean(qs(doc, "[data-sovret-cart-line]"));
if ((((rmAny || pdpHit) && !curHardNav()) || !isFocused()) && !isDirty()) void applyRefresh(true, hasC, false);
else if (hasC && byId("sovret-cart-drawer") && !isDirty()) void refreshCart(false, null).catch(() => {});
}
function handleLiveEv(kind, data) {
if (kind === "store") {
clearPrefetch(); const pl = data?.payload;
if (pl?.kind === "items_removed") { handleRemoved(pl); return; }
if (pl?.state_key && !isFocused() && !isDirty()) { patchState(pl.state_key, pl.value); return; }
if (!isFocused() && !isDirty()) void applyRefresh(true, false, false); else { pendStore = true; updateToast(); }
} else if (kind === "cart") {
const iv = Number(data?.cart_version) || 0, rs = Boolean(data?.kind === "resync_required");
if (!rs && iv > 0 && iv <= cartVer) return;
if (cartMut > 0) { if (rs) bufCartRs = true; else if (iv > bufCartV) bufCartV = iv; return; }
if (!isFocused() && !isDirty()) void applyRefresh(false, true, false); else { pendCart = true; if (!toastT) updateToast(); }
}
}
function connectWs() {
if (typeof WebSocket === "undefined" || win.location.pathname.startsWith("/themes/share/")) return;
try { ws = new WebSocket((win.location.protocol === "https:" ? "wss:" : "ws:") + "//" + win.location.host + API + "ws" + storeQuery({ catalog_epoch: catEpoch })); } catch { return; }
on(ws, "open", () => { reconnMs = 1000; });
on(ws, "message", (ev) => {
let m; try { m = jP(String(ev.data || "{}")); } catch { return; }
if (m.kind === "hello") { if (m.catalog_epoch) syncEpoch(m.catalog_epoch); if (m.stale) handleLiveEv("store", m); }
else if (m.channel === "store") { if (m.catalog_epoch) syncEpoch(m.catalog_epoch); handleLiveEv("store", m); }
else if (m.channel === "cart") handleLiveEv("cart", m);
});
on(ws, "close", () => { const w = Math.min(reconnMs, 30000); reconnMs = Math.min(reconnMs * 2, 30000); win.setTimeout(connectWs, w); });
}
let cartCh = null;
if (typeof BroadcastChannel !== "undefined") {
try {
cartCh = new BroadcastChannel("sovret-cart-sync:" + storeSlug);
on(cartCh, "message", (ev) => { if (ev.data?.type === "cart_updated") handleLiveEv("cart", { cart_version: ev.data.cart_version }); });
} catch { cartCh = null; }
}
function effColorMode() {
const m = root.dataset.colorMode || ga(root, "data-color-mode") || "light";
if (m === "dark" || m === "dark_only") return "dark";
return m === "system_with_toggle" && win.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}
function syncColorBtns() {
const dk = effColorMode() === "dark";
for (const b of qsa(doc, "[data-sovret-color-mode-toggle]")) sa(b, "aria-pressed", String(dk));
const m = root.dataset.colorMode || ga(root, "data-color-mode") || "", mt = qs(doc, 'meta[name="color-scheme"]');
if (mt) sa(mt, "content", m === "dark" || m === "dark_only" ? "dark" : m === "light" || m === "light_only" ? "light" : "light dark");
}
syncColorBtns();
function swapImg(srcRaw, altRaw, thumbEl) {
const safe = safeMediaPath(srcRaw), img = byId("sovret-pdp-main-img");
if (!safe || !img) return;
sa(img, "src", safe); if (altRaw) sa(img, "alt", String(altRaw));
const par = img.parentElement;
if (par?.tagName === "PICTURE") {
const map = { "image/jxl": "data-jxl-src", "image/avif": "data-avif-src", "image/webp": "data-webp-src" };
for (const s of Array.from(qsa(par, "source"))) {
const a = map[(ga(s, "type") || "").toLowerCase()], ov = thumbEl && a ? safeMediaPath(ga(thumbEl, a)) : null;
if (ov) sa(s, "srcset", ov); else s.remove();
}
}
}
function selectVariant(vb) {
const g = (a) => ga(vb, a) || "", vid = g("data-variant-id"), pf = g("data-price-formatted"), cf = g("data-compare-formatted");
const uf = g("data-unit-price-formatted"), oLow = g("data-omnibus-lowest"), oDisc = g("data-omnibus-discount");
const sku = g("data-sku"), sLbl = g("data-stock-label"), sSt = lo(g("data-stock-status"));
const lowA = ga(vb, "data-low-stock"), selA = ga(vb, "data-sellable"), sell = selA !== "false" && selA !== "0";
for (const b of qsa(doc, "[data-sovret-variant-btn]")) { const a = b === vb; if (a) sa(b, "aria-current", "true"); else ra(b, "aria-current"); sa(b, "aria-pressed", String(a)); }
if (pf) setTxt(byId("sovret-pdp-price"), pf);
const setHid = (id, tx) => { const e = byId(id); if (e) { e.textContent = tx; e.hidden = !tx; } };
setHid("sovret-pdp-compare", cf);
setHid("sovret-pdp-unit-price", uf);
setHid("sovret-pdp-omnibus-discount", oDisc ? tl("omnibus_discount", "-{percent}%", { percent: oDisc }) : "");
setHid("sovret-pdp-omnibus-low", oLow ? tl("omnibus_lowest_30d", "30d low: {price}", { price: oLow }) : "");
setTxt(byId("sovret-pdp-sku"), sku);
const stEl = byId("sovret-pdp-stock");
if (stEl) {
if (sLbl) stEl.textContent = sLbl;
const st = sSt === "low" || sSt === "low_stock" || lowA === "true" || lowA === "1" ? "low"
: sSt === "out" || sSt === "out_of_stock" || !sell ? "out"
: sSt === "in_stock" || sSt === "in" ? "in"
: lowA === "false" || lowA === "0" ? "" : /\blow\b/i.test(sLbl) ? "low" : "";
if (st) sa(stEl, "data-state", st); else ra(stEl, "data-state");
}
if (pf) setTxt(byId("sovret-sticky-atc-price"), pf);
const atcs = new Set(qsa(doc, "#sovret-pdp-atc, [data-sovret-pdp-atc], .sv-sticky-atc [data-sovret-add-to-cart]"));
const sc = vb.closest("article, section"); if (sc) for (const b of qsa(sc, "form [data-sovret-add-to-cart]")) atcs.add(b);
for (const b of atcs) {
if (vid) sa(b, "data-variant-id", vid);
b.disabled = !sell;
const ps = qs(b, "[data-sovret-atc-price], #sovret-pdp-atc-price");
if (ps) { ps.textContent = sell ? pf : ""; ps.hidden = !sell || !pf; }
else { const bl = ga(b, "data-atc-label") || tl("add_to_bag", "Add to Bag"); b.textContent = sell ? (pf ? bl + " \u2014 " + pf : bl) : sLbl || tl("out_of_stock", "Out of Stock"); }
}
const vi = g("data-image-src"); if (vi) swapImg(vi, g("data-image-alt"), vb);
const db = byId("sovret-pdp-donation-badge"); if (db) db.hidden = g("data-donation") !== "true";
const pw = byId("sovret-pdp-pwyw");
if (pw) {
const isP = g("data-pwyw") === "true"; pw.hidden = !isP;
if (isP) {
sa(pw, "data-min-minor", g("data-pwyw-min") || "0");
const mx = g("data-pwyw-max"); if (mx) sa(pw, "data-max-minor", mx); else ra(pw, "data-max-minor");
const pi = byId("sovret-pwyw-input");
if (pi) { pi.min = g("data-pwyw-min-dec") || "0"; const mxd = g("data-pwyw-max-dec"); if (mxd) pi.max = mxd; else ra(pi, "max"); pi.value = g("data-pwyw-dec") || ""; }
for (const pr of qsa(pw, "[data-pwyw-presets-for]")) pr.hidden = ga(pr, "data-pwyw-presets-for") !== vid;
}
}
if (sku && win.history?.replaceState) {
try {
const u = new URL(curHref()); u.searchParams.set("variant", sku);
win.history.replaceState(win.history.state || { sovretSoftNav: true, scrollY: win.scrollY || 0 }, "", u.pathname + u.search + stripSec(u.hash));
lastNavPS = u.pathname + u.search;
} catch {}
}
}
let vipFrag = "";
const stripSec = (h) => { const s = String(h || ""); if (!/(?:^#|&)(?:k|review_token)=/i.test(s)) return s; const r = s.slice(1).split("&").filter((x) => !/^(?:k|review_token)=/i.test(x)).join("&"); return r ? "#" + r : ""; };
const consumeVipFragment = () => { const v = vipFrag; vipFrag = ""; return v; };
function sendPv(po) {
try { if (navigator?.sendBeacon) navigator.sendBeacon(API + "pv", new Blob([jS({ path: typeof po === "string" && po ? po : win.location.pathname, store: storeSlug || undefined })], { type: "application/json" })); } catch {}
}
if (doc.prerendering) on(doc, "prerenderingchange", () => sendPv(), { once: true });
const pfCache = new Map(), hnMap = new Map(), pfInF = new Map(), preImgs = new Set();
let pfGen = 0, navSeq = 0, lastNavPS = (win.location.pathname || "/") + (win.location.search || ""), hvT = null, hvK = null;
function curHref() { if (win.location.href) return win.location.href; const o = win.location.origin; return !o || o === "null" ? "http://invalid.local/" : o + (win.location.pathname || "/") + (win.location.search || "") + (win.location.hash || ""); }
function clearPrefetch() { pfGen += 1; pfCache.clear(); hnMap.clear(); pfInF.clear(); }
function syncEpoch(ne) {
const n = Number(ne) || 0;
if (n > catEpoch) { catEpoch = n; root.dataset.catalogEpoch = String(catEpoch); for (const [k, v] of pfCache.entries()) if (v.catalogEpoch > 0 && v.catalogEpoch < catEpoch) pfCache.delete(k); hnMap.clear(); }
}
const HN_PFX = ["/cart", "/checkout", "/portal", "/account", "/withdraw", "/b2b", "/pay", "/newsletter", "/unsubscribe", "/themes/share", "/api", "/media", "/assets", "/.well-known", "/auth", "/admin", "/feeds"];
const HN_EX = new Set(["/robots.txt", "/sitemap.xml", "/llms.txt"]);
function isHardPath(pn) {
const rl = String(pn || "").toLowerCase();
let dl; try { dl = decodeURIComponent(rl).toLowerCase(); } catch { return true; }
if (!normRmPath(dl)) return true;
for (const p of [rl, stripLoc(rl), dl, stripLoc(dl)]) {
if (!p) continue;
if (HN_EX.has(p) || p.endsWith(".md")) return true;
for (const x of HN_PFX) if (p === x || p.startsWith(x + "/")) return true;
}
return false;
}
const curHardNav = () => { const l = win.location; return Boolean(root?.dataset?.requiresFullNav === "1" || (l && (isHardPath(l.pathname) || /[?&]review_token=/i.test(l.search || "") || /^#(?:.*&)?(?:k|review_token)=/i.test(l.hash || ""))) || docHardNav(doc)); };
function resolveSoftUrl(rawHref, aEl) {
if (curHardNav()) return null;
const o = win.location.origin; if (!o || o === "null") return null;
if (aEl) {
if (aEl.hasAttribute("download") || aEl.hasAttribute("data-sovret-hard-nav") || aEl.hasAttribute("data-sovret-variant-btn") || aEl.hasAttribute("hreflang")) return null;
const tg = lo(ga(aEl, "target")); if (tg && tg !== "_self") return null;
}
const raw = tr(rawHref);
if (!raw || raw.startsWith("#") || raw.startsWith("//") || /[\u0000-\u001f\u007f\\]/.test(raw) || /^(?:javascript|mailto|tel|data|blob):/i.test(raw)) return null;
let r; try { r = new URL(raw, curHref()); } catch { return null; }
if (r.origin !== o || !/^https?:$/.test(r.protocol) || !r.pathname.startsWith("/") || r.pathname.startsWith("//")) return null;
if (isHardPath(r.pathname) || r.searchParams.has("review_token") || (r.hash && /^#(?:.*&)?(?:k|review_token)=/i.test(r.hash))) return null;
try { const c = new URL(curHref()); for (const k of ["theme", "theme_preview", "store"]) if (r.searchParams.get(k) !== c.searchParams.get(k)) return null; } catch {}
return r;
}
const isSoftNavEligible = (h, a) => { const r = resolveSoftUrl(h, a); return Boolean(r && !(r.pathname === win.location.pathname && r.search === win.location.search && r.hash)); };
const firstSrcset = (ss) => { for (const p of tr(ss).split(",")) { const s = safeMediaPath(p.trim().split(/\s+/)[0], true); if (s) return s; } return null; };
let prefMimes = null;
function detectMimes() {
if (prefMimes !== null) return prefMimes;
try {
for (const pic of qsa(doc, "picture")) {
const cur = lo(qs(pic, "img")?.currentSrc); if (!cur) continue;
if (cur.includes(".jxl") || cur.includes("format=jxl")) return (prefMimes = ["image/jxl", "image/avif", "image/webp"]);
const ts = new Set(Array.from(qsa(pic, "source"), (s) => lo(ga(s, "type"))));
if (!ts.has("image/jxl")) continue;
if (cur.includes(".avif") || cur.includes("format=avif")) return (prefMimes = ["image/avif", "image/webp"]);
if (!ts.has("image/avif")) continue;
return (prefMimes = cur.includes(".webp") || cur.includes("format=webp") ? ["image/webp"] : []);
}
} catch {}
return null;
}
function collectMedia(mEl) {
const urls = [], seen = new Set(), pm = detectMimes(), add = (u) => { if (u && !seen.has(u)) { seen.add(u); urls.push(u); } };
for (const pic of qsa(mEl, "picture")) {
const ss = Array.from(qsa(pic, "source")); if (ss.length && pm === null) continue;
let pk = null;
if (pm) for (const w of pm) { for (const s of ss) if (lo(ga(s, "type")) === w && (pk = firstSrcset(ga(s, "srcset")))) break; if (pk) break; }
if (!pk) { const im = qs(pic, "img"); if (im) pk = safeMediaPath(ga(im, "src"), true); }
add(pk);
}
for (const im of qsa(mEl, "img")) if (!im.closest?.("picture")) add(safeMediaPath(ga(im, "src"), true));
return urls;
}
function preloadMedia(urls) {
if (typeof Image !== "function") return;
for (const u of urls) {
if (preImgs.has(u)) continue;
if (preImgs.size >= 120) { const o = preImgs.values().next().value; if (o !== undefined) preImgs.delete(o); }
preImgs.add(u); const im = new Image(); im.decoding = "async"; im.src = u;
}
}
const findMain = (n) => { const m = qs(n, "#main-content"); return m?.tagName === "MAIN" ? m : qs(n, "main"); };
const readAttr = (d, a) => { const h = (d.documentElement?.hasAttribute?.(a) ? d.documentElement : null) || qs(d, "html"); return h ? ga(h, a) || "" : ""; };
const readTitle = (d) => (typeof d.title === "string" && d.title.trim() ? d.title.trim() : tr(qs(d, "title")?.textContent));
const readEpoch = (d, m) => Math.max(0, pInt(readAttr(d, "data-catalog-epoch") || ga(qs(m, "[data-catalog-epoch]") || { getAttribute: () => "" }, "data-catalog-epoch")));
const lruSet = (m, k, v, max) => { m.delete(k); while (m.size >= max) { const o = m.keys().next().value; if (o === undefined) break; m.delete(o); } m.set(k, v); };
const getPf = (k) => { const e = pfCache.get(k); if (!e) return null; if (Date.now() - e.fetchedAt > 30000) { pfCache.delete(k); return null; } return e; };
const isHn = (k) => { const ts = hnMap.get(k); if (!ts) return false; if (Date.now() - ts > 30000) { hnMap.delete(k); return false; } return true; };
const markHn = (k) => { pfCache.delete(k); lruSet(hnMap, k, Date.now(), 64); };
function docHardNav(d) {
if (readAttr(d, "data-requires-full-nav") === "1") return true;
for (const s of qsa(d, "script[src]")) { const src = (ga(s, "src") || "").toLowerCase(); if (src.includes("checkout.js") || src.includes("portal.js") || /(?:^|\/)(?:checkout|portal)(?:\.[a-z0-9_-]+)?\.js(?:$|[?#])/.test(src)) return true; }
if (qs(d, ".sv-sandbox-bar, [data-sovret-sandbox-bar], [data-sovret-private-unlock], #sovret-checkout-form, #sovret-portal-lookup-form, #sovret-portal-unlock-form, #sovret-account-root, #sovret-withdraw-root")) return true;
const ns = readAttr(d, "data-store-slug"), ct = root.dataset.theme || "", nt = readAttr(d, "data-theme");
if ((storeSlug && ns && ns !== storeSlug) || (ct && nt && nt !== ct)) return true;
const cl = lo(getLang()), nl = lo(readAttr(d, "lang"));
return Boolean(cl && nl && nl !== cl);
}
async function fetchSoft(r, urgent) {
const k = r.pathname + r.search;
if (!urgent && navigator?.connection?.saveData) return null;
const c = getPf(k); if (c) return c;
if (isHn(k)) return { hardNav: true };
if (pfInF.has(k)) return pfInF.get(k);
const gen = pfGen, fail = () => { if (gen === pfGen) markHn(k); return { hardNav: true }; };
const w = (async () => {
try {
const resp = await ds.fetchSameOrigin(k, { method: "GET", headers: { Accept: "text/html", "X-Sovret-Soft-Nav": "1" } }), gh = (n) => resp?.headers?.get?.(n) ?? null;
if (!resp || resp.status !== 200 || gh("x-sovret-requires-full-nav") === "1" || !(gh("content-type") || "").toLowerCase().includes("text/html")) return fail();
let fps = k;
if (resp.url) { const rr = resolveSoftUrl(resp.url); if (!rr) return fail(); fps = rr.pathname + rr.search; } else if (resp.redirected) return fail();
const ht = await resp.text(); if (!ht) return fail();
const pd = new DOMParser().parseFromString(ht, "text/html"); if (docHardNav(pd)) return fail();
const mEl = findMain(pd); if (!mEl) return fail();
const e = { title: readTitle(pd), lang: readAttr(pd, "lang"), dir: readAttr(pd, "dir"), fps, catalogEpoch: readEpoch(pd, mEl), ht, fetchedAt: Date.now() };
if (e.catalogEpoch > 0) syncEpoch(e.catalogEpoch);
preloadMedia(collectMedia(mEl));
if (gen === pfGen) { lruSet(pfCache, k, e, 24); if (fps !== k) lruSet(pfCache, fps, e, 24); }
return e;
} catch { return fail(); } finally { if (pfInF.get(k) === w) pfInF.delete(k); }
})();
pfInF.set(k, w); return w;
}
const normPn = (p) => { const s = String(p || "/"); return s.length > 1 && s.endsWith("/") ? s.slice(0, -1) : s; };
function syncNav(tp, nl) {
const nt = normPn(tp);
for (const a of qsa(doc, ".sv-nav a, .sv-mobile-links a")) {
const h = ga(a, "href"); if (!h) continue;
try { const u = new URL(h, curHref()); if (u.origin === win.location.origin && normPn(u.pathname) === nt) sa(a, "aria-current", "page"); else ra(a, "aria-current"); } catch { ra(a, "aria-current"); }
}
if (nl) { const l0 = lo(nl); for (const a of qsa(doc, ".sv-locale-nav a[hreflang]")) if (lo(ga(a, "hreflang")) === l0) sa(a, "aria-current", "true"); else ra(a, "aria-current"); }
}
function closeOverlays() { setCartOpen(false); setNavOpen(false); const dd = byId("sovret-search-dropdown"); if (dd) dd.hidden = true; }
function scrollNav(rUrl, isPop, sy) {
if (isPop) { win.scrollTo(0, Number.isFinite(sy) ? Math.max(0, sy) : 0); return; }
const h = rUrl?.hash || "";
if (h.length > 1) { let id = h.slice(1); try { id = decodeURIComponent(id); } catch {} const el = byId(id); if (el?.scrollIntoView) { el.scrollIntoView(); return; } }
win.scrollTo(0, 0);
}
const fbHard = (r, isPop) => (isPop ? win.location?.reload?.() : win.location?.assign?.(safeStorePath(r.pathname + r.search + r.hash)));
function applySoft(e, r, opts) {
const lm = findMain(doc), isPop = Boolean(opts?.isPopstate);
if (!lm || !e?.ht) { fbHard(r, isPop); return false; }
const sm = findMain(ds.parseHtmlFragment(e.ht)); if (!sm) { fbHard(r, isPop); return false; }
const fu = e.fps + stripSec(r.hash), bu = (win.location.pathname || "/") + (win.location.search || "") + stripSec(win.location.hash);
closeOverlays();
lm.replaceChildren(...Array.from(sm.childNodes, (n) => doc.importNode(n, true)));
ra(lm, "aria-busy");
if (e.title) doc.title = e.title;
if (e.lang && root.lang !== e.lang) root.lang = e.lang;
if ((e.dir === "ltr" || e.dir === "rtl") && root.dir !== e.dir) root.dir = e.dir;
if (e.catalogEpoch > 0) syncEpoch(e.catalogEpoch);
if (!isPop && win.history) { try { (fu === bu ? win.history.replaceState : win.history.pushState)?.call(win.history, { sovretSoftNav: true, scrollY: 0 }, "", fu); } catch {} }
let nu = r; try { nu = new URL(fu, curHref()); } catch {}
lastNavPS = nu.pathname + nu.search; syncNav(nu.pathname, e.lang); scrollNav(nu, isPop, opts?.savedScrollY || 0);
initCountdowns(); if (pendStore) { pendStore = false; updateToast(); } sendPv(nu.pathname);
return true;
}
async function softNav(r, opts) {
const isPop = Boolean(opts?.isPopstate), seq = ++navSeq, k = r.pathname + r.search;
if (!isPop && win.history?.replaceState) { try { const u = new URL(curHref()); win.history.replaceState({ sovretSoftNav: true, scrollY: win.scrollY || 0 }, "", u.pathname + u.search + stripSec(u.hash)); } catch {} }
if (isHn(k)) { fbHard(r, isPop); return; }
const c = getPf(k); if (c) { applySoft(c, r, opts); return; }
const lm = findMain(doc); lm && sa(lm, "aria-busy", "true");
const e = await fetchSoft(r, true);
if (seq !== navSeq) return;
lm && ra(lm, "aria-busy");
if (!e || e.hardNav) { fbHard(r, isPop); return; }
applySoft(e, r, opts);
}
function pfTarget(tEl) {
if (!tEl?.closest) return null;
const a = tEl.closest("a[href]") || qs(tEl.closest(".sv-product-card, .sv-card, .sv-cart-line"), "a.sv-card-link, a.sv-card-media-link, .sv-product-title a, a.sv-cart-line-title, a[href]");
if (!a) return null;
const rh = ga(a, "href"); return isSoftNavEligible(rh, a) ? resolveSoftUrl(rh, a) : null;
}
const cancelHv = () => { if (hvT !== null) { win.clearTimeout(hvT); hvT = null; } hvK = null; };
function onHv(ev) {
if (ev.pointerType === "touch") return;
const r = pfTarget(ev.target); if (!r) return cancelHv();
const k = r.pathname + r.search; if (k === lastNavPS || getPf(k) || isHn(k)) return cancelHv();
if (k === hvK) return;
cancelHv(); hvK = k; hvT = win.setTimeout(() => { hvT = hvK = null; void fetchSoft(r, false); }, 35);
}
const onHvOut = (ev) => { if (hvT === null) return; const n = pfTarget(ev.relatedTarget); if (!n || n.pathname + n.search !== hvK) cancelHv(); };
function onImmPf(ev) {
if (ev.type === "mousedown" && (ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey)) return;
const r = pfTarget(ev.target); if (!r) return;
cancelHv(); const k = r.pathname + r.search; if (k !== lastNavPS && !getPf(k) && !isHn(k)) void fetchSoft(r, false);
}
if (!curHardNav()) for (const [e, f, o] of [["pointerover", onHv], ["mouseover", onHv], ["pointerout", onHvOut], ["mouseout", onHvOut], ["focusin", onImmPf], ["mousedown", onImmPf], ["touchstart", onImmPf, { passive: true }]]) on(doc, e, f, o);
on(win, "popstate", (ev) => {
if ((win.location.pathname || "/") + (win.location.search || "") === lastNavPS) return;
const st = ev?.state, r = resolveSoftUrl(curHref());
if (!st?.sovretSoftNav || !r || !findMain(doc)) { win.location?.reload?.(); return; }
void softNav(r, { isPopstate: true, savedScrollY: Number(st.scrollY) || 0 });
});
async function solveAltchaChallenge(issued) {
const sub = globalThis.crypto?.subtle;
if (!sub?.importKey || !sub?.deriveBits) err("PoW crypto");
const ch = issued && typeof issued === "object" ? issued.challenge : null, p = ch && typeof ch === "object" ? ch.parameters : null;
if (!p || typeof p !== "object" || typeof ch.signature !== "string" || !/^[0-9a-fA-F]{64,128}$/.test(ch.signature) || p.algorithm !== "PBKDF2/SHA-256" || !Number.isInteger(p.cost) || p.cost < 1 || p.cost > 20000 || p.keyLength !== 32 || typeof p.keyPrefix !== "string" || p.keyPrefix.length < 1 || p.keyPrefix.length > 32 || !/^[0-9a-fA-F]+$/.test(p.keyPrefix)) err("invalid PoW");
const nb = hex16(p.nonce), sb = hex16(p.salt), kp = p.keyPrefix.toLowerCase(), pw = new Uint8Array(20), dv = new DataView(pw.buffer), dl = Date.now() + 10000;
pw.set(nb, 0);
for (let c = 1; c <= 50000; c += 1) {
if ((c & 7) === 1 && Date.now() > dl) err("PoW timeout");
dv.setUint32(16, c, false);
const k = await sub.importKey("raw", pw, { name: "PBKDF2" }, false, ["deriveBits"]);
const hx = toHex(new Uint8Array(await sub.deriveBits({ name: "PBKDF2", salt: sb, iterations: p.cost, hash: "SHA-256" }, k, 256)));
if (hx.startsWith(kp)) return { challenge: ch, solution: { counter: c, derivedKey: hx } };
}
err("PoW bounds");
}
async function fetchAndSolvePow(scope, actionKey) {
if (!globalThis.crypto?.subtle) err("PoW crypto");
const r = await ds.fetchSameOrigin(API + "pow/challenge" + storeQuery({ scope, action_key: actionKey }));
if (!r.ok) err("PoW fetch");
const ch = await r.json(); if (typeof ch?.session_nonce !== "string" || !ch.session_nonce) err("PoW nonce");
return { sessionNonce: ch.session_nonce, powPayloadB64: btoa(jS(await solveAltchaChallenge(ch))), requireQueueToken: Boolean(ch.require_queue_token) };
}
const postJson = (path, body) => ds.fetchSameOrigin(path, { method: "POST", headers: { "content-type": "application/json" }, body: jS(body) });
async function mutateCart(payload, fbErr) {
cartMut += 1;
try {
const r = await postJson(API + "cart/items" + storeQuery(), payload);
if (!r.ok) { showToast(await errMsg(r, fbErr), true); return false; }
const b = await r.json().catch(() => ({})), nv = Number(b.cart_version) || 0;
syncCartV(nv > 0 ? nv : cartVer + 1); bufCartRs = false;
await refreshCart(true, b); cartMutRef = true;
cartCh?.postMessage({ type: "cart_updated", cart_version: cartVer });
return true;
} catch { showToast(tl("cart_network_error", "Network error"), true); return false; }
finally {
cartMut = Math.max(0, cartMut - 1);
if (cartMut === 0) {
const nv = bufCartV, rs = bufCartRs, dr = cartMutRef; bufCartV = 0; bufCartRs = cartMutRef = false;
if (rs || nv > cartVer) handleLiveEv("cart", rs ? { kind: "resync_required" } : { cart_version: nv });
else if (dr && pendCart) { pendCart = false; if (!toastT) updateToast(); }
}
}
}
on(doc, "click", async (ev) => {
const tg = ev.target; if (!tg?.closest) return;
if (tg.closest("#sovret-live-refresh-btn")) { ev.preventDefault(); await applyRefresh(pendStore, pendCart, false); return; }
if (tg.closest("#sovret-cart-backdrop, [data-sovret-cart-close]")) { ev.preventDefault(); setCartOpen(false); return; }
if (tg.closest("[data-sovret-cart-toggle]")) { ev.preventDefault(); const dr = byId("sovret-cart-drawer"); if (dr) { const o = ga(dr, "data-open") === "true" && !dr.hidden; if (!o) setNavOpen(false); setCartOpen(!o); } return; }
if (tg.closest("[data-sovret-menu-toggle]")) { ev.preventDefault(); const n = byId("sovret-mobile-nav"); if (n) { const o = !n.hidden && ga(n, "data-open") === "true"; if (!o) setCartOpen(false); setNavOpen(!o); } return; }
if (tg.closest("[data-sovret-color-mode-toggle]")) {
ev.preventDefault(); if ((root.dataset.colorMode || ga(root, "data-color-mode") || "") === "dark_only") return;
const nx = effColorMode() === "dark" ? "light" : "dark"; root.dataset.colorMode = nx;
try { win.localStorage?.setItem("sovret_color_mode", nx); } catch {}
syncColorBtns(); return;
}
const thB = tg.closest("[data-sovret-gallery-thumb]");
if (thB) {
ev.preventDefault(); const ic = qs(thB, "img");
swapImg(ga(thB, "data-src") || ga(thB, "data-image-src") || (ic && ga(ic, "src")) || "", ga(thB, "data-alt") || ga(thB, "data-image-alt") || (ic && ga(ic, "alt")) || "", thB);
for (const el of qsa(doc, "[data-sovret-gallery-thumb]")) if (el === thB) sa(el, "aria-current", "true"); else ra(el, "aria-current");
return;
}
const vBtn = tg.closest("[data-sovret-variant-btn]"); if (vBtn) { ev.preventDefault(); selectVariant(vBtn); return; }
const pwB = tg.closest("[data-sovret-pwyw-preset]");
if (pwB) {
ev.preventDefault(); const pi = byId("sovret-pwyw-input"), dc = ga(pwB, "data-decimal"); if (pi && dc) pi.value = dc;
for (const b of qsa(pwB.parentElement || doc, "[data-sovret-pwyw-preset]")) sa(b, "aria-pressed", String(b === pwB));
return;
}
const qBtn = tg.closest("[data-sovret-qty-step]");
if (qBtn) {
ev.preventDefault(); const st = pInt(ga(qBtn, "data-sovret-qty-step")), inp = qs(qBtn.closest("[data-sovret-qty-wrap]"), "input[type='number']");
if (inp) { const c = pInt(inp.value, 1), mn = pInt(inp.min, 1), mx = pInt(inp.max, 99); inp.value = String(Math.max(mn, Math.min(mx, c + st))); }
return;
}
const clC = tg.closest("[data-sovret-cart-inc], [data-sovret-cart-dec], [data-sovret-cart-remove]");
if (clC) {
ev.preventDefault(); if (clC.disabled) return;
const dr = byId("sovret-cart-drawer"); if (!dr) return;
const ol = clC.closest("[data-sovret-cart-line]"), tv = ga(clC, "data-variant-id") || (ol && ga(ol, "data-variant-id")) || "";
if (!tv) return;
const uls = [];
for (const le of qsa(dr, "[data-sovret-cart-line]")) {
if (ga(le, "data-free-gift") === "1") continue;
const vid = ga(le, "data-variant-id"); if (!vid) continue;
let qty = Math.max(0, pInt(ga(le, "data-qty")));
if (vid === tv) qty = clC.hasAttribute("data-sovret-cart-inc") ? Math.min(99, qty + 1) : clC.hasAttribute("data-sovret-cart-dec") ? Math.max(0, qty - 1) : 0;
if (qty > 0) { const it = { variant_id: vid, quantity: qty }, pm = ga(le, "data-pwyw-minor"); if (pm) it.pwyw_unit_price_minor = pInt(pm); uls.push(it); }
}
clC.disabled = true; try { await mutateCart({ mode: "set", lines: uls }, tl("cart_update_error", "Update error")); } finally { clC.disabled = false; }
return;
}
const aBtn = tg.closest("[data-sovret-add-to-cart], [data-sovret-quick-add]");
if (aBtn) {
ev.preventDefault(); if (aBtn.disabled) return;
const vid = ga(aBtn, "data-variant-id") || ga(aBtn, "data-sovret-quick-add"); if (!vid) return;
const fId = ga(aBtn, "form"), af = aBtn.closest("form") || (fId ? byId(fId) : null), qi = qs(af, "input[name='quantity']"), qty = Math.max(1, pInt(qi ? qi.value : "1", 1));
const ln = { variant_id: vid, quantity: qty }, pw = qs(af, "[data-sovret-pwyw]");
if (pw && !pw.hidden) {
const pi = qs(pw, "input[name='pwyw_amount']") || byId("sovret-pwyw-input"), dg = pInt(ga(pw, "data-minor-digits"), 2), mn = pInt(ga(pw, "data-min-minor")), mxS = ga(pw, "data-max-minor"), mx = mxS ? pInt(mxS) : null;
const rv = Number(tr(pi?.value).replace(",", ".")), pm = Number.isFinite(rv) ? Math.round(rv * 10 ** dg) : -1;
if (pm < mn || (mx !== null && pm > mx)) { showToast(tl("pwyw_invalid", "Invalid amount"), true); return; }
ln.pwyw_unit_price_minor = pm;
}
aBtn.disabled = true; try { await mutateCart({ mode: "add", lines: [ln] }, tl("cart_add_error", "Add error")); } finally { aBtn.disabled = false; }
return;
}
const acB = tg.closest("[data-sovret-workflow-action]");
if (acB && acB.tagName === "BUTTON" && !acB.closest("form[data-sovret-workflow-form]")) {
ev.preventDefault(); const ak = ga(acB, "data-sovret-workflow-action"), st = byId("sovret-action-status-" + ak); if (!ak) return;
acB.disabled = true;
try {
const { sessionNonce, powPayloadB64 } = await fetchAndSolvePow("action", ak);
const r = await postJson(API + "actions/" + eU(ak) + storeQuery(), { pow_session_nonce: sessionNonce, pow_payload_b64: powPayloadB64, payload: {} });
setTxt(st, r.ok ? tl("action_submitted", "Submitted") : tl("action_error", "Error"));
} catch { setTxt(st, tl("action_failed", "Failed")); } finally { acB.disabled = false; }
return;
}
if (tg.closest("[data-sovret-ex-vat-toggle]")) {
ev.preventDefault(); const nm = root.dataset.priceMode === "inc-vat" ? "ex-vat" : "inc-vat"; root.dataset.priceMode = nm;
try { win.sessionStorage?.setItem("sovret_b2b_price_mode", nm); } catch {}
for (const b of qsa(doc, "[data-sovret-ex-vat-toggle]")) {
const ex = nm === "ex-vat", saT = lo(b.dataset.labelStyle), full = saT === "full" || (saT !== "short" && b.textContent.includes(":"));
sa(b, "aria-pressed", String(ex));
b.textContent = full ? (ex ? tl("prices_ex_vat", "Prices: Ex-VAT") : tl("prices_inc_vat", "Prices: Inc-VAT")) : (ex ? tl("ex_vat", "Ex-VAT") : tl("inc_vat", "Inc-VAT"));
}
return;
}
const aqB = tg.closest("[data-sovret-b2b-add-quoted]");
if (aqB) {
ev.preventDefault(); let ls = []; try { ls = jP(aqB.dataset.quotedLinesJson || "[]"); } catch {}
if (!Array.isArray(ls) || !ls.length) return;
aqB.disabled = true; try { await mutateCart({ mode: "add", lines: ls }, tl("b2b_add_quoted_error", "Add error")); } finally { aqB.disabled = false; }
return;
}
const apB = tg.closest("[data-sovret-b2b-approve-btn]");
if (apB) {
ev.preventDefault(); const oid = tr(apB.dataset.orderId); if (!oid) return;
const st = qs(doc, "[data-sovret-b2b-approve-status]"); apB.disabled = true; setTxt(st, tl("b2b_approving", "Approving..."));
try {
const r = await postJson(API + "b2b/orders/" + eU(oid) + "/approve" + storeQuery(), {}), d = await r.json().catch(() => ({}));
if (r.ok) {
const sk = lo(d.status || "approved");
setTxt(qs(doc, '[data-b2b-order-status="' + CSS.escape(oid) + '"]'), t("portal.status." + sk, String(d.status || "approved")));
apB.textContent = tl("b2b_approved", "Approved"); setTxt(st, tl("b2b_order_approved", "Approved"));
} else { apB.disabled = false; setTxt(st, extractApiError(d, tl("b2b_approve_error", "Error"))); }
} catch { apB.disabled = false; setTxt(st, tl("b2b_approve_unavailable", "Error")); }
return;
}
const dd = byId("sovret-search-dropdown");
if (dd && !dd.hidden && !tg.closest("#sovret-search-dropdown") && !tg.closest("[data-sovret-instant-search]")) dd.hidden = true;
const nl = tg.closest("a[href]");
if (!curHardNav() && nl && !ev.defaultPrevented && ev.button === 0 && !ev.metaKey && !ev.ctrlKey && !ev.shiftKey && !ev.altKey && win.history?.pushState && findMain(doc)) {
const rh = ga(nl, "href");
if (isSoftNavEligible(rh, nl)) {
const r = resolveSoftUrl(rh, nl);
if (r && !isHn(r.pathname + r.search)) {
ev.preventDefault(); cancelHv();
if (nl.closest("#sovret-cart-drawer, #sovret-mobile-nav, #sovret-search-dropdown")) closeOverlays();
void softNav(r, { isPopstate: false });
}
}
}
});
on(doc, "keydown", (ev) => { if (ev.key === "Escape") closeOverlays(); });
on(doc, "submit", async (ev) => {
const wf = ev.target.closest("form[data-sovret-workflow-form]");
if (wf) {
ev.preventDefault(); const ak = ga(wf, "data-sovret-workflow-form"); if (!ak) return;
const st = qs(wf, "[data-sovret-form-status]"), sb = qs(wf, "button[type='submit']"), pl = {};
for (const [k, v] of new FormData(wf).entries()) pl[k] = typeof v === "string" ? v.trim() : "";
if (sb) sb.disabled = true; setTxt(st, tl("verifying", "Verifying..."));
try {
const { sessionNonce, powPayloadB64 } = await fetchAndSolvePow("action", ak);
const r = await postJson(API + "actions/" + eU(ak) + storeQuery(), { pow_session_nonce: sessionNonce, pow_payload_b64: powPayloadB64, payload: pl });
if (r.ok) { wf.reset(); ra(wf, "data-sovret-dirty"); setTxt(st, tl("submitted_ok", "Submitted")); }
else setTxt(st, tl("submission_rejected", "Rejected"));
} catch { setTxt(st, tl("submission_error", "Error")); } finally { if (sb) sb.disabled = false; }
return;
}
const wl = ev.target.closest("form[data-sovret-waitlist-form]");
if (wl) {
ev.preventDefault(); const fd = new FormData(wl), vid = tr(fd.get("variant_id") || wl.dataset.variantId); if (!vid) return;
const fail = tl("waitlist_failed", "Failed");
try {
const { sessionNonce, powPayloadB64 } = await fetchAndSolvePow("waitlist"), em = tr(fd.get("email")), lg = getLang();
const r = await postJson(API + "waitlist" + storeQuery(), { variant_id: vid, pow_session_nonce: sessionNonce, pow_payload_b64: powPayloadB64, ...(em ? { email: em } : {}), ...(lg ? { locale: lg } : {}) });
if (r.ok) wl.reset();
showToast(r.ok ? tl("waitlist_joined", "Joined") : await errMsg(r, fail), !r.ok);
} catch { showToast(fail, true); }
return;
}
const rf = ev.target.closest("form[data-sovret-review-form]");
if (rf) {
ev.preventDefault(); const st = qs(rf, "[data-sovret-review-status]"), sb = qs(rf, "button[type='submit']"), fd = new FormData(rf), f = (k) => tr(fd.get(k));
const tw = f("token_wire"), rt = pInt(f("rating"), 5), da = f("display_alias"), ti = f("title"), bd = f("body");
if (!tw || !da || !ti || !bd) return setTxt(st, tl("review_fill_fields", "Fill fields"));
if (sb) sb.disabled = true; setTxt(st, tl("review_submitting", "Submitting..."));
try {
const r = await postJson(API + "reviews" + storeQuery(), { token_wire: tw, rating: Math.min(5, Math.max(1, rt)), display_alias: da, title: ti, body: bd }), d = await r.json().catch(() => ({}));
if (r.ok) { rf.reset(); setTxt(st, tl("review_published", "Published")); }
else setTxt(st, extractApiError(d, tl("review_token_error", "Token error")));
} catch { setTxt(st, tl("review_error", "Error")); } finally { if (sb) sb.disabled = false; }
return;
}
const bf = ev.target.closest("form[data-sovret-b2b-quick-order-form]");
if (bf) {
ev.preventDefault(); const st = qs(bf, "[data-sovret-b2b-quote-status]"), ab = qs(bf, "[data-sovret-b2b-add-quoted]"), sb = qs(bf, "button[type='submit']"), re = qs(bf.parentElement, "[data-sovret-b2b-quote-result]"), ls = [];
for (const rl of String(new FormData(bf).get("sku_lines") || "").split(/\r?\n/)) { const ps = rl.trim().split(/[\s,;]+/).filter(Boolean), q = pInt(ps[1] || "1"); if (ps[0] && q > 0) ls.push({ sku: ps[0], quantity: q }); }
if (!ls.length) return setTxt(st, tl("b2b_enter_sku", "Enter SKU"));
if (sb) sb.disabled = true; setTxt(st, tl("b2b_quoting", "Quoting..."));
try {
const r = await postJson(API + "b2b/quick-order/quote" + storeQuery(), { lines: ls }), d = await r.json().catch(() => ({}));
if (!r.ok) return setTxt(st, extractApiError(d, tl("b2b_quote_error", "Error")));
const ql = arr(d.lines), ccy = String(d.currency || "EUR");
if (re) { re.replaceChildren(mkEl("p", { class: "sv-mono" }, tl("b2b_subtotal_ex_vat", "Subtotal: {amount}", { amount: formatMoney(d.subtotal_ex_vat_minor || 0, ccy) }) + (Number(d.total_savings_vs_retail_minor) > 0 ? tl("b2b_contract_savings", " ({amount})", { amount: formatMoney(d.total_savings_vs_retail_minor, ccy) }) : ""))); re.hidden = false; }
if (ab) { ab.dataset.quotedLinesJson = jS(ql.filter((l) => l.variant_id && Number(l.quantity) > 0).map((l) => ({ variant_id: l.variant_id, quantity: Number(l.quantity) }))); ab.hidden = !ql.length; }
setTxt(st, tl("b2b_quoted_lines", "{count} line(s)", { count: ql.length }));
} catch { setTxt(st, tl("b2b_quote_unreachable", "Error")); } finally { if (sb) sb.disabled = false; }
}
});
on(doc, "change", (ev) => { const s = ev.target?.closest?.("[data-sovret-locale-switcher]"); if (!s) return; const h = safeStorePath(s.value); if (h) win.location.assign(h); });
on(doc, "input", (ev) => {
const f = ev.target.closest("form");
if (f && (f.hasAttribute("data-sovret-workflow-form") || f.id === "sovret-checkout-form")) sa(f, "data-sovret-dirty", "true");
const si = ev.target.closest("[data-sovret-instant-search]"), dd = byId("sovret-search-dropdown");
if (!si || !dd) return;
if (srchT) win.clearTimeout(srchT);
const term = si.value.trim(); if (term.length < 2) { dd.hidden = true; dd.replaceChildren(); return; }
srchT = win.setTimeout(async () => {
try {
const sp = { q: term, limit: 6, submit: "0" }, lg = getLang(), ac = qsp().get("currency");
if (lg) sp.locale = lg; if (ac) sp.currency = ac;
const r = await ds.fetchSameOrigin(API + "search" + storeQuery(sp)); if (!r.ok) return;
const d = await r.json(), hits = arr(d.hits);
dd.replaceChildren();
if (!hits.length) { dd.appendChild(mkEl("div", { class: "sovret-search-empty" }, tl("search_no_matches", "No matches found"))); dd.hidden = false; return; }
if (d.rescued_by_jev) dd.appendChild(mkEl("div", { class: "sovret-search-empty" }, tl("search_closest_matches", "Showing closest matches")));
for (const hit of hits) {
const a = mkEl("a", { class: "sovret-search-hit", href: withPreviewParams(hit.custom_path) }), po = hit.primary_image && typeof hit.primary_image === "object" ? hit.primary_image : null;
const iu = safeMediaPath(po?.fallback_url || po?.url || hit.primary_image_url);
if (iu) {
const ju = safeMediaPath(po?.jxl_url), au = safeMediaPath(po?.avif_url), im = mkEl("img", { class: "sovret-search-thumb", src: iu, alt: "", width: 40, height: 40, loading: "lazy" });
if (ju || au) { const pic = mkEl("picture"); if (ju) pic.appendChild(mkEl("source", { type: "image/jxl", srcset: ju })); if (au) pic.appendChild(mkEl("source", { type: "image/avif", srcset: au })); pic.appendChild(im); a.appendChild(pic); }
else a.appendChild(im);
}
const mt = mkEl("span", { class: "sovret-search-meta" });
mt.appendChild(mkEl("span", { class: "sovret-search-title" }, pickI18n(hit.title_i18n, hit.title || tl("product_fallback", "Product"))));
if (hit.brand) mt.appendChild(mkEl("span", { class: "sovret-search-brand" }, hit.brand));
a.append(mt, mkEl("span", { class: "sovret-search-price" }, hit.min_price_minor != null ? formatMoney(hit.min_price_minor, hit.currency || "EUR") : ""));
dd.appendChild(a);
}
dd.hidden = false;
} catch {}
}, 140);
});
let cdT = null;
function tickCd() {
const ns = qsa(doc, "[data-sovret-countdown]"); if (!ns.length) return;
const now = Date.now();
for (const el of ns) {
const tm = Date.parse(ga(el, "data-sovret-countdown") || ""); if (!Number.isFinite(tm)) continue;
const ds0 = Math.max(0, Math.floor((tm - now) / 1000));
if (!ds0) el.textContent = tl("countdown_live", "Live now");
else { const d = Math.floor(ds0 / 86400), h = Math.floor((ds0 % 86400) / 3600), m = Math.floor((ds0 % 3600) / 60), s = ds0 % 60; el.textContent = redMot() ? tl("countdown_fmt_reduced", "{d}d {h}h {m}m", { d, h, m }) : tl("countdown_fmt", "{d}d {h}h {m}m {s}s", { d, h, m, s }); }
}
}
function initCountdowns() { if (cdT !== null) { win.clearInterval?.(cdT); cdT = null; } if (qs(doc, "[data-sovret-countdown]")) { tickCd(); cdT = win.setInterval(tickCd, redMot() ? 60000 : 1000); } }
function scrubLoc(ho) {
let u; try { u = new URL(curHref()); } catch { return; }
const h = u.hash || "", nh = stripSec(h), fT = new URLSearchParams(h.slice(1)).get("review_token"), qT = u.searchParams.get("review_token");
if (nh === h && qT === null) return;
if (/(?:^#|&)k=/i.test(h)) { root.dataset.requiresFullNav = "1"; if (ho && qs(doc, "[data-sovret-private-unlock]")) vipFrag = h; }
u.searchParams.delete("review_token");
const tok = tr(fT || qT);
if (tok && tok.length <= 512 && !/[\u0000-\u001f\u007f]/.test(tok)) {
root.dataset.requiresFullNav = "1";
const inp = byId("sv-rev-token");
if (inp) { if (fT || !inp.value) inp.value = tok; const dt = inp.closest?.("details"); if (dt) dt.open = true; }
}
try { win.history?.replaceState?.(null, "", u.pathname + u.search + nh); } catch {}
}
scrubLoc(true); on(win, "hashchange", () => scrubLoc(false)); initCountdowns();
try { if (qsp().get("open_cart") === "1") setCartOpen(true); } catch {}
window.SovretLive = Object.freeze({
solveAltchaChallenge, fetchAndSolvePow, safeStorePath, formatMoney, isSoftNavEligible, readCustomerCsrfCookie, customerCsrfHeaders, consumeVipFragment,
refreshCartDrawer: (open, body) => { const v = Number(body?.cart_version) || 0; if (v > 0) syncCartV(v); cartCh?.postMessage({ type: "cart_updated", cart_version: cartVer }); return refreshCart(Boolean(open), body || null); },
});
connectWs();
})();

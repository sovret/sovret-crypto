/* AGPL-3.0 */
(() => {
"use strict";
const MAX_RCSTR = 33 * 1024 * 1024, LEG_TOK = "sovret_portal_token", API = "/api/v1/store/", jS = JSON.stringify, jP = JSON.parse, eU = encodeURIComponent;
const doc = document, win = window, root = doc.documentElement, ds = root.dataset;
const byId = (id) => doc.getElementById(id), qs = (n, s) => n?.querySelector?.(s) || null, qsa = (n, s) => n.querySelectorAll(s);
const ga = (n, a) => n.getAttribute(a), sa = (n, a, v) => n.setAttribute(a, v), ra = (n, a) => n.removeAttribute(a);
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k), on = (n, e, f) => n?.addEventListener?.(e, f), setTxt = (e, v) => { if (e) e.textContent = String(v ?? ""); };
const tr = (s) => String(s || "").trim(), lo = (s) => tr(s).toLowerCase(), arr = (x) => (Array.isArray(x) ? x : []), err = (m) => { throw new Error(m); };
const h32 = (s) => lo(s).replace(/-/g, ""), pInt = (v, d = 1) => Number.parseInt(String(v ?? ""), 10) || d;
const encU8 = (s) => new TextEncoder().encode(s), decU8 = (b) => new TextDecoder("utf-8", { fatal: true }).decode(b);
const tidHex = lo(ds.tenantIdHex), tierName = lo(ds.privacyTier);
const wJsP = ds.wasmJsPath || "", wBinP = ds.wasmBinPath || "", wJsI = tr(ds.wasmJsIntegrity), wBinI = tr(ds.wasmBinIntegrity);
const isLo = (h) => /^(?:127\.0\.0\.1|localhost|\[::1\])$/.test(h || "");
const devMode = win.location?.protocol === "http:" && isLo(win.location?.hostname) && ds.sovretDevMode === "true";
let wasmP = null, pTok = "", actOrd = null, actStrict = "", I18N = null;
const memCp = new Map();
const getSlug = () => { if (ds.storeSlug) return ds.storeSlug; try { return new URLSearchParams(win.location.search || "").get("store") || ""; } catch { return ""; } };
const tokKey = () => {
if (/^[0-9a-f]{32}$/.test(tidHex)) return "sovret_portal_token:" + tidHex;
const s = lo(getSlug()); if (s) return "sovret_portal_token:slug:" + s;
const h = lo(win.location?.host);
return "sovret_portal_token:" + (h ? "host:" + h : "default");
};
function tokStore(op, tok) {
try {
const s = win.sessionStorage; if (!s) return "";
const k = tokKey(), v = op === "get" ? tr(s.getItem(k)) : "";
if (op === "set") s.setItem(k, String(tok)); else if (op === "del") s.removeItem?.(k);
s.removeItem?.(LEG_TOK); return v;
} catch { return ""; }
}
function storeQ(ex) {
const p = new URLSearchParams(), s = getSlug(); if (s) p.set("store", s);
if (ex) for (const [k, v] of Object.entries(ex)) if (v != null && v !== "") p.set(k, String(v));
const q = p.toString(); return q ? "?" + q : "";
}
const tierRank = (n) => ({ legacy: 1, enhanced: 2, strict: 3 }[lo(n)] || 0);
const parseTier = (n) => tierRank(n) || err("bad tier");
const findSId = (sc) => qs(sc || doc, "input[data-sovret-field='strict_account_id'], #portal-strict-id, input[name='strict_account_id']");
const toHex = (bs) => Array.from(bs, (b) => b.toString(16).padStart(2, "0")).join("");
function unhex(h) {
const c = tr(h); if (c.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(c)) err("bad hex");
const o = new Uint8Array(c.length / 2); for (let i = 0; i < o.length; i += 1) o[i] = Number.parseInt(c.slice(i * 2, i * 2 + 2), 16); return o;
}
const getLang = () => tr(root.lang || root.getAttribute?.("lang"));
const getLoc = () => getLang() || (typeof navigator !== "undefined" && navigator.language) || "en";
function readI18n() {
if (I18N !== null) return I18N;
const el = byId("sovret-i18n");
if (el) { try { const p = jP(el.textContent || ""); I18N = p && typeof p === "object" && !Array.isArray(p) ? p : {}; } catch { I18N = {}; } return I18N; }
return doc.readyState !== "loading" ? (I18N = {}) : {};
}
function t(k, fb, vs) {
const d = readI18n(), s = own(d, k) && typeof d[k] === "string" && d[k] ? d[k] : fb;
return vs ? String(s).replace(/\{\$?(\w+)\}/g, (m, x) => (own(vs, x) ? String(vs[x]) : m)) : s;
}
const tp = (k, fb, v) => t("portal." + k, fb, v), tw = (k, fb, v) => t("withdraw." + k, fb, v), ta = (k, fb, v) => t("account." + k, fb, v);
function mkEl(tg, a, tx) { const n = doc.createElement(tg); if (a) for (const [k, v] of Object.entries(a)) if (v != null) sa(n, k, String(v)); if (tx !== undefined) n.textContent = String(tx); return n; }
const mkP = (tx, ex) => mkEl("p", ex, tx), pMuted = (tx, ex) => mkP(tx, ex ? { class: "sv-muted", ...ex } : { class: "sv-muted" }), liveA = { role: "status", "aria-live": "polite" };
const wipe = async (b) => { if (b) { try { const w = await wasmP; if (w?.wipe_bytes) w.wipe_bytes(b); else b.fill(0); } catch { b.fill(0); } } };
const fetchSame = (u, o) => fetch(u, { ...(o || {}), credentials: "same-origin", redirect: "error" });
const readCsrf = () => {
const ext = win.SovretDatastar?.readCustomerCsrfCookie?.(); if (ext) return ext;
let fb = "";
for (const p of String(doc.cookie || "").split(";")) {
const i = p.indexOf("="); if (i <= 0) continue;
const k = p.slice(0, i).trim(); if (k !== "__Host-rc_cust_csrf" && k !== "rc_cust_csrf") continue;
try { const v = decodeURIComponent(p.slice(i + 1).trim()); if (v) { if (k === "__Host-rc_cust_csrf") return v; if (!fb) fb = v; } } catch {}
}
return fb;
};
const dlUrl = (b, n) => { const u = URL.createObjectURL(b), a = mkEl("a", { href: u }); a.download = n; a.click(); win.setTimeout(() => URL.revokeObjectURL(u), 1000); };
const dlBlob = (d, n, tp0) => dlUrl(new Blob(Array.isArray(d) ? d : [d], { type: tp0 || "text/plain;charset=utf-8" }), n);
const hexUuid = (h) => { const s = lo(h); return /^[0-9a-f]{32}$/.test(s) ? s.slice(0, 8) + "-" + s.slice(8, 12) + "-" + s.slice(12, 16) + "-" + s.slice(16, 20) + "-" + s.slice(20) : ""; };
const genUuidHex = () => { const b = new Uint8Array(16); win.crypto.getRandomValues(b); b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80; return toHex(b); };
const b64Url = (u8) => { let s = ""; for (const b of u8) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const mkCard = (ti, id, tg = "section", cl = "sv-card sv-portal-card") => { const c = mkEl(tg, { id, class: cl }), b = mkEl("div", { class: "sv-card-body" }); if (ti) b.appendChild(mkEl("h3", null, ti)); c.appendChild(b); return [c, b]; };
const mkField = (id, lb, ct) => { const w = mkEl("div", { class: "sv-field" }); w.append(mkEl("label", id ? { for: id } : null, lb), ct); return w; };
const mkBtn = (cl, tx, ex) => mkEl("button", { type: "button", class: cl, ...(ex || {}) }, tx), mkSub = (cl, tx, ex) => mkEl("button", { type: "submit", class: cl, ...(ex || {}) }, tx), mkActs = () => mkEl("div", { class: "sv-actions" }), mkBdg = (tx, tg = "span") => mkEl(tg, { class: "sv-badge" }, tx);
const mkA = (cl, hr, tx, ex) => mkEl("a", { class: cl, href: hr, ...(ex || {}) }, tx);
const safeLocPfx = (r) => (/^\/[a-z]{2,3}(?:-[a-zA-Z0-9]{2,4})*$/.test(String(r || "")) ? String(r) : "");
function fmtMoney(mn, ccy) {
const n = Number(mn); if (!Number.isFinite(n)) return "";
const cur = String(ccy || "EUR").trim().toUpperCase(), loc = getLoc();
if (typeof Intl !== "undefined" && Intl.NumberFormat) {
try {
const nf = new Intl.NumberFormat(loc, { style: "currency", currency: cur }), defD = nf.resolvedOptions().maximumFractionDigits;
const d = cur === "HUF" ? 2 : cur === "IQD" ? 3 : defD;
return (d === defD ? nf : new Intl.NumberFormat(loc, { style: "currency", currency: cur, minimumFractionDigits: d, maximumFractionDigits: d })).format(d ? n / 10 ** d : Math.round(n));
} catch {}
}
return (n < 0 ? "-" : "") + (Math.abs(n) / 100).toFixed(2) + (cur ? " " + cur : "");
}
function fmtDate(raw) {
if (!raw) return ""; const ms = Date.parse(String(raw)); if (!Number.isFinite(ms)) return String(raw);
const d = new Date(ms);
if (typeof Intl !== "undefined" && Intl.DateTimeFormat) try { return new Intl.DateTimeFormat(getLoc(), { dateStyle: "medium", timeStyle: "short" }).format(d); } catch {}
return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}
function safeFn(raw, fb) {
const c = String(raw || "").replace(/[\u0000-\u001f\u007f\\/]+/g, "_").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/\.{2,}/g, "_").replace(/^[._]+|[._]+$/g, "").slice(0, 128);
return c && c !== "." && c !== ".." ? c : fb;
}
function sameHref(rawU, ext) {
const o = win.location.origin, raw = tr(rawU);
if (!o || o === "null" || !raw || raw.includes("\\") || (ext && /[?#]|\.\./.test(raw))) err("bad path");
const r = new URL(raw, o);
if (r.origin !== o || !/^https?:$/.test(r.protocol) || !r.pathname.startsWith("/") || r.pathname.startsWith("//")) err("cross-origin");
if (ext) {
const ex = typeof ext === "string" ? ext : "";
if (r.search || r.hash || (ex && !r.pathname.endsWith(ex)) || !/^\/assets\/v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\/[A-Za-z0-9_-][A-Za-z0-9._-]*$/.test(r.pathname)) err("WASM path");
}
return r.href;
}
function parseSri(rawI) {
const raw = tr(rawI); if (!raw) return null;
const m = raw.match(/^(sha384|sha256)-([A-Za-z0-9+/]+=*)$/); if (!m) err("WASM SRI");
let bin; try { bin = atob(m[2]); } catch { err("WASM SRI"); }
if (bin.length !== (m[1] === "sha384" ? 48 : 32)) err("WASM SRI");
return { raw, alg: m[1] === "sha384" ? "SHA-384" : "SHA-256", exp: Uint8Array.from(bin, (c) => c.charCodeAt(0)) };
}
async function verifySri(buf, sri) {
if (typeof win.crypto?.subtle?.digest !== "function") err("WASM SRI");
const act = new Uint8Array(await win.crypto.subtle.digest(sri.alg, buf));
let d = act.length ^ sri.exp.length; for (let i = 0; i < act.length; i += 1) d |= act[i] ^ sri.exp[i];
if (d !== 0) err("WASM SRI mismatch");
}
function classifyDl(rawU) {
const o = win.location.origin, raw = tr(rawU);
if (!o || o === "null" || !raw || raw.length > 4096 || raw.includes("\\") || raw.startsWith("//") || /[\u0000-\u001f\u007f]/.test(raw)) err("Blocked");
const r = new URL(raw, o); if (r.username || r.password) err("Blocked");
if (r.origin === o) { if (!/^https?:$/.test(r.protocol) || !r.pathname.startsWith("/") || r.pathname.startsWith("//")) err("Blocked"); return { kind: "same-origin", href: r.href }; }
if (r.protocol === "https:" || (devMode && r.protocol === "http:" && isLo(r.hostname))) return { kind: "presigned-https", href: r.href };
err("Blocked");
}
const safeExtHref = (u) => { try { return classifyDl(u).href; } catch { return null; } };
function pickAi(ai) {
if (!ai) return null;
if (typeof ai === "string") { const s = ai.trim(); return s ? { text: s, createdAt: null } : null; }
if (typeof ai === "object" && !Array.isArray(ai)) { const r = ai.plaintext_body ?? ai.reply_text ?? ai.reply ?? ai.text ?? ai.body ?? "", s = typeof r === "string" ? r.trim() : ""; return s ? { text: s, createdAt: typeof ai.created_at === "string" ? ai.created_at : null } : null; }
return null;
}
function apiErr(j, fb) { if (j && typeof j === "object") for (const k of ["detail", "title"]) if (typeof j[k] === "string" && j[k].trim()) return j[k].trim(); return fb; }
async function fetchJson(pq, opts) {
const o = { ...(opts || {}) };
if (!/^(?:GET|HEAD|OPTIONS)$/i.test(o.method || "GET")) {
const c = readCsrf(), h = { ...(o.headers || {}) };
if (c && !Object.keys(h).some((k) => k.toLowerCase() === "x-sovret-csrf")) h["X-Sovret-Csrf"] = c;
o.headers = h;
}
const r = await fetchSame(sameHref(pq, false), o);
return { resp: r, data: await r.json().catch(() => ({})) };
}
const apiJson = (p, m, b, ex) => fetchJson((p.startsWith("/") ? p : API + p) + (p.includes("?") ? "" : storeQ()), { method: m || "GET", headers: { ...(b !== undefined ? { "content-type": "application/json" } : {}), ...(ex || {}) }, ...(b !== undefined ? { body: typeof b === "string" ? b : jS(b) } : {}) });
const apiOk = async (p, m, b, fb, ex) => { const { resp, data } = await apiJson(p, m, b, ex); if (!resp.ok) err(apiErr(data, fb)); return data; };
async function attachPow(pl, sc) { if (win.SovretLive?.fetchAndSolvePow) try { const p = await win.SovretLive.fetchAndSolvePow(sc || "support_message"); pl.pow_session_nonce = p.sessionNonce; pl.pow_payload_b64 = p.powPayloadB64; } catch {} }
const loadMod = (h, sri) => new Promise((res, rej) => {
const m = doc.head || root, el = m && mkEl("script", { type: "module", integrity: sri.raw, crossorigin: "anonymous" });
if (!el || !("integrity" in el)) return rej(new Error("WASM SRI"));
on(el, "load", () => res()); on(el, "error", () => { try { el.remove(); } catch {} rej(new Error("WASM SRI")); });
sa(el, "src", h); m.appendChild(el);
});
async function loadWasm() {
if (!wasmP) {
wasmP = (async () => {
const jH = sameHref(wJsP, ".js"), bH = sameHref(wBinP, ".wasm");
if (new URL(jH).pathname.replace(/\/[^/]+$/, "") !== new URL(bH).pathname.replace(/\/[^/]+$/, "")) err("WASM dir");
const jS = parseSri(wJsI), bS = parseSri(wBinI);
if ((!jS || !bS) && (!devMode || jS || bS)) err("WASM SRI");
if (jS) await loadMod(jH, jS);
const mod = await import(jH), r = await fetchSame(bH, bS ? { integrity: bS.raw } : undefined);
if (!r.ok) err("WASM " + r.status);
const b = await r.arrayBuffer(); if (bS) await verifySri(b, bS);
await mod.default({ module_or_path: b }); return mod;
})().catch((e) => { wasmP = null; throw e; });
}
return wasmP;
}
async function fetchSkl(w) {
if (!/^[0-9a-f]{32}$/.test(tidHex)) err("SKL tenant");
const sk = "sovret_skl_checkpoint:" + tidHex;
let pin = memCp.get(tidHex) || null; try { const v = win.localStorage?.getItem(sk); if (v) pin = v; } catch {}
const dPin = tr(ds.sklCheckpointJson) || null, r = await fetchSame(sameHref("/.well-known/sovret-skl.json" + storeQ(), false));
if (!r.ok) err("SKL fetch");
const tx = await r.text();
if (pin && dPin && pin !== dPin) w.verify_skl_json(tidHex, tx, dPin);
const ver = jP(w.verify_skl_json(tidHex, tx, pin || dPin));
if (!ver || !Number.isInteger(ver.latest_seq) || ver.latest_seq < 0 || !/^[0-9a-f]{64}$/i.test(ver.latest_entry_hash_hex || "") || !/^[0-9a-f]{64}$/i.test(ver.current_identity_pk_hex || "")) err("SKL fields");
const nx = jS({ seq: ver.latest_seq, entry_hash_hex: ver.latest_entry_hash_hex, identity_ed25519_pk_hex: ver.current_identity_pk_hex });
memCp.set(tidHex, nx); try { win.localStorage?.setItem(sk, nx); } catch {}
return ver;
}
async function encOrg(ptTxt, rHex, knd, tName, sIdRaw) {
const w = await loadWasm(), skl = await fetchSkl(w), ok = skl.fulfillment || skl.org_master;
if (!ok) err("SKL key");
const recs = [{ recipient_type: 1, key_id_hex: ok.key_id_hex, key_version: ok.key_version, xwing_public_key_hex: ok.xwing_pk_hex }];
if (tName === "strict") {
const raw = sIdRaw || actStrict || findSId(byId("sovret-portal-unlock-form") || doc)?.value.trim() || "";
if (!raw) err(tp("unlock_strict_first", "Unlock Strict ID"));
const sess = jP(w.derive_strict_session_json(w.validate_strict_account_id(raw), tidHex));
recs.push({ recipient_type: 2, key_id_hex: sess.xwing_key_id_hex, key_version: 1, xwing_public_key_hex: sess.xwing_public_key_hex });
}
const pt = encU8(ptTxt);
try { return toHex(w.encrypt_rcenc_xwing(pt, tidHex, rHex, knd, parseTier(tName), 1, jS(recs))); } finally { w.wipe_bytes(pt); }
}
async function readBounded(r, maxB) {
const msg = "exceeds 33 MiB limit", cl = r.headers?.get?.("content-length") ?? null;
if (cl !== null && cl !== "") { const d = Number.parseInt(cl, 10); if (!Number.isFinite(d) || d < 0 || d > maxB) { await r.body?.cancel?.().catch(() => {}); err(msg); } }
if (typeof r.body?.getReader === "function") {
const rd = r.body.getReader(), cs = []; let tot = 0;
try { while (true) { const { done, value } = await rd.read(); if (done) break; const c = value instanceof Uint8Array ? value : new Uint8Array(value); tot += c.byteLength; if (tot > maxB) { await rd.cancel().catch(() => {}); err(msg); } cs.push(c); } } finally { rd.releaseLock(); }
const o = new Uint8Array(tot); let off = 0; for (const c of cs) { o.set(c, off); off += c.byteLength; } return o;
}
const buf = await r.arrayBuffer(); if (buf.byteLength > maxB) err(msg); return new Uint8Array(buf);
}
const FLAB = { street: "Street Address", state_region: "State / Region", state: "State / Region", destination_country: "Country" };
const humKey = (k) => tp("field." + k, own(FLAB, k) ? FLAB[k] : String(k || "").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase()));
function showOrdDet(out, raw) {
out.replaceChildren(); let p = null; try { p = jP(raw); } catch {}
if (p && typeof p === "object" && !Array.isArray(p)) {
const dl = mkEl("dl", { class: "sv-kv-list" });
for (const [k, v] of Object.entries(p)) { if (v == null || String(v).trim() === "") continue; const r = mkEl("div", { class: "sv-kv-row" }); r.append(mkEl("dt", null, humKey(k)), mkEl("dd", null, typeof v === "object" ? jS(v) : v)); dl.appendChild(r); }
out.appendChild(dl.children.length ? dl : pMuted(tp("no_recipient_details", "No details.")));
} else out.appendChild(mkEl("pre", { class: "sovret-portal-json" }, raw));
out.hidden = false;
}
async function decStrictTxt(eHex, sId, rHex, knd, tName, sv, kv) {
const tb = parseTier(tName), w = await loadWasm(), pt = w.decrypt_rcenc_strict_customer(unhex(eHex), w.validate_strict_account_id(sId), tidHex, rHex, knd, tb, sv, kv);
try { return decU8(pt); } finally { w.wipe_bytes(pt); }
}
async function decOrderPanel(pnl, sId) {
const st = qs(pnl, "[data-sovret-portal-status]"), out = qs(pnl, "[data-sovret-portal-decrypted]");
const eH = pnl.dataset.envelopeHex || "", oH = h32(pnl.dataset.orderIdHex), kv = pInt(pnl.dataset.keyVersion);
if (!eH || !oH || !out) return;
setTxt(st, tp("decrypting_order", "Decrypting..."));
try { showOrdDet(out, await decStrictTxt(eH, sId, oH, 1, pnl.dataset.privacyTier || tierName, 1, kv)); setTxt(st, tp("order_decrypted", "Decrypted.")); }
catch (e) { setTxt(st, tp("decryption_failed", "Decryption failed: {error}", { error: String(e.message || e) })); }
}
async function copyClip(tx, st, msg) { if (navigator.clipboard?.writeText) { await navigator.clipboard.writeText(tx); setTxt(st, msg); } }
const licCopied = () => tp("license_copied", "Copied.");
async function decLicCard(card, sId) {
const st = qs(card, "[data-sovret-license-status]"), rev = qs(card, "[data-sovret-license-plaintext]"), cpB = qs(card, "[data-sovret-copy-license]"), svB = qs(card, "[data-sovret-save-license]");
const eH = card.dataset.licenseEnvelopeHex || "", rH = h32(card.dataset.orderIdHex || card.dataset.resourceIdHex);
const kd = pInt(card.dataset.envelopeKind), sv = pInt(card.dataset.schemaVersion, 2), kv = pInt(card.dataset.customerKeyVersion);
if (!eH || !rH || !rev) return;
setTxt(st, tp("decrypting_license", "Decrypting..."));
try {
const kt = await decStrictTxt(eH, sId, rH, kd, card.dataset.privacyTier || tierName, sv, kv);
rev.textContent = kt; rev.hidden = false;
if (cpB) { cpB.hidden = false; cpB.onclick = () => copyClip(kt, st, licCopied()); }
if (svB) { svB.hidden = false; const sb = safeFn(card.dataset.filename || "license-key", "license-key"); svB.onclick = () => dlBlob([kt, "\n"], sb.endsWith(".txt") ? sb : sb + ".txt"); }
setTxt(st, tp("decrypted_wasm", "Decrypted."));
} catch (e) { setTxt(st, tp("license_decrypt_failed", "Failed: {error}", { error: String(e.message || e) })); }
}
async function decMsg(el, sId) {
const eH = el.dataset.envelopeHex || "", oH = h32(el.dataset.orderIdHex), kv = pInt(el.dataset.keyVersion);
if (!eH || !oH) return;
try { el.textContent = await decStrictTxt(eH, sId, oH, 3, el.dataset.privacyTier || tierName, 1, kv); el.className = "sv-message-body"; } catch {}
}
function unwrapDek(w, gHex, cId, oHex, tb, gSv, cKv) {
const pt = w.decrypt_rcenc_strict_customer(unhex(gHex), cId, tidHex, oHex, 1, tb, gSv, cKv);
try {
if (pt.byteLength === 32) return { fileDek: pt.slice(), fileIdHex: "", filename: "" };
const p = jP(decU8(pt).trim()), dh = p && typeof p === "object" ? String(p.file_dek_hex || "").trim() : "";
if (!/^[0-9a-fA-F]{64}$/.test(dh)) err("bad DEK");
const fi = h32(p.file_id_hex || p.digital_asset_id_hex);
return { fileDek: unhex(dh), fileIdHex: /^[0-9a-f]{32}$/.test(fi) ? fi : "", filename: typeof p.filename === "string" ? p.filename.trim() : "" };
} finally { w.wipe_bytes(pt); }
}
const fetchDl = (di) => di.kind === "same-origin" ? fetch(di.href, { credentials: "same-origin", redirect: "error", headers: pTok ? { "X-Sovret-Portal-Token": pTok } : {} }) : fetch(di.href, { credentials: "omit", redirect: "error" });
async function decFileBtn(btn, sId) {
const st = byId(btn.dataset.statusId || ""), rawU = tr(btn.dataset.downloadUrl);
let gH = tr(btn.dataset.fileDekGrantHex), fH = h32(btn.dataset.fileIdHex), sn = safeFn(btn.dataset.filename || "download.bin", "download.bin");
const oH = h32(btn.dataset.orderIdHex || fH), cV = pInt(btn.dataset.customerKeyVersion || btn.dataset.keyVersion);
const gSv = pInt(btn.dataset.grantSchemaVersion, 3), sK = pInt(btn.dataset.envelopeKind, 3), sSv = pInt(btn.dataset.schemaVersion);
if (!rawU && !gH) return;
let di = null;
if (rawU) { try { di = classifyDl(rawU); } catch { return setTxt(st, tp("download_blocked", "Blocked")); } }
btn.disabled = true; setTxt(st, di ? tp("downloading_rcstr", "Downloading...") : tp("decrypting_dek", "Decrypting..."));
let gr = null;
try {
const tb = parseTier(btn.dataset.privacyTier || tierName), w = await loadWasm(), cId = w.validate_strict_account_id(sId);
let enc = null;
if (di) {
let r = await fetchDl(di); if (!r.ok) err("dl " + r.status);
const ct = lo(r.headers?.get?.("content-type"));
if (di.kind === "same-origin" && ct.includes("application/json")) {
const tk = await r.json().catch(() => ({}));
if (tk.encrypted_delivery_rcenc_hex && !gH) gH = tr(tk.encrypted_delivery_rcenc_hex);
if (tk.display_filename) sn = safeFn(tk.display_filename, sn);
if (tk.digital_asset_id && !fH) fH = h32(tk.digital_asset_id);
r = tk.download_url ? await fetchDl(classifyDl(tk.download_url)) : null;
if (r && !r.ok) err("dl " + r.status);
}
if (r) enc = await readBounded(r, MAX_RCSTR);
}
if (gH) { gr = unwrapDek(w, gH, cId, oH, tb, gSv, cV); if (gr.fileIdHex) fH = gr.fileIdHex; if (gr.filename) sn = safeFn(gr.filename, sn); }
if (!enc) { if (gr) return setTxt(st, tp("dek_verified", "Verified.")); err("no file"); }
if (!fH) err("no file ID");
const pt = gr && typeof w.decrypt_rcstr_with_file_dek === "function" ? w.decrypt_rcstr_with_file_dek(enc, gr.fileDek, tidHex, fH) : w.decrypt_rcstr_strict_customer(enc, cId, tidHex, fH, sK, tb, sSv, cV);
let blob; try { blob = new Blob([pt], { type: "application/octet-stream" }); } finally { w.wipe_bytes(pt); }
dlUrl(blob, sn);
setTxt(st, tp("decrypted_saved", "Saved."));
} catch (e) { setTxt(st, tp("decrypt_failed", "Failed: {error}", { error: String(e.message || e) })); }
finally { await wipe(gr?.fileDek); btn.disabled = false; }
}
function wireUnlock(f) {
if (!f || f.dataset.sovretWired === "true") return;
f.dataset.sovretWired = "true";
on(f, "submit", async (ev) => {
ev.preventDefault(); const inp = findSId(f), sId = (inp ? inp.value.trim() : "") || actStrict; if (!sId) return;
actStrict = sId; if (inp) inp.value = "";
const op = byId("sovret-portal-order-panel"); if (op) await decOrderPanel(op, sId);
for (const c of qsa(doc, "[data-sovret-license-card]")) await decLicCard(c, sId);
for (const m of qsa(doc, "[data-sovret-e2ee-msg]")) await decMsg(m, sId);
for (const b of qsa(doc, "[data-sovret-e2ee-file-btn]")) { b.disabled = false; b.dataset.unlockedAccountReady = "true"; }
});
const sb = qs(f, "button[type='submit']"); if (sb) sb.disabled = false;
}
const stageOf = (s) => { const x = lo(s); return /^(?:cancelled|canceled|refunded)$/.test(x) ? -1 : /^(?:delivered|fulfilled|completed)$/.test(x) ? 3 : /^(?:shipped|partially_fulfilled|ready|in_transit)$/.test(x) ? 2 : /^(?:paid|processing|partially_refunded)$/.test(x) ? 1 : 0; };
const humSt = (s) => { const r = lo(s || "pending_payment"), n = r === "canceled" ? "cancelled" : r; return tp("status." + n, n.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase())); };
const liTi = (li, fb) => String(li.title || li.title_snapshot || li.sku || fb);
function addMsg(list, m, oHex, oTier, kv, localEcho) {
qs(list, "[data-sovret-messages-empty]")?.remove();
const st = oTier === "strict" || tierName === "strict", sr = lo(m.sender || "buyer"), sT = lo(m.sender_type);
const pr = m.plaintext_body || m.body, aiP = typeof pr === "string" && pr.startsWith("[AI Assistant] "), isAi = !st && (m.is_ai === true || sT === "ai" || sT === "ai_assistant" || sr === "ai" || (sr === "system" && aiP));
const it = mkEl("article", { class: "sv-message-item", "data-sender": isAi ? "ai" : undefined }), mt = mkEl("div", { class: "sv-message-meta" });
mt.appendChild(mkEl("strong", null, isAi ? tp("sender_ai", "AI Assistant") : sr === "buyer" || sr === "customer" ? tp("sender_you", "You") : sr === "system" ? tp("sender_system", "System") : tp("sender_store", "Store")));
if (m.created_at) mt.appendChild(mkEl("span", { class: "sv-muted" }, " \u00b7 " + fmtDate(m.created_at)));
const pl = isAi && aiP ? pr.slice(15) : pr, eH = m.encrypted_body_rcenc_hex || m.encrypted_body_hex;
const ea = { class: "sv-muted", "data-sovret-e2ee-msg": "", "data-envelope-hex": eH, "data-order-id-hex": oHex, "data-key-version": kv, "data-privacy-tier": oTier };
const rm = () => pMuted(tp("msg_removed", "[Message removed]"));
const bd = st ? (localEcho === true && (sr === "buyer" || sr === "customer") && pl ? mkEl("p", { class: "sv-message-body" }, pl) : eH ? mkEl("p", ea, tp("msg_encrypted_strict", "Encrypted.")) : pl ? pMuted(tp("msg_strict_blocked", "Blocked plaintext."), { role: "alert", "data-sovret-strict-plaintext-blocked": "true" }) : rm()) : pl ? mkEl("p", { class: "sv-message-body" }, pl) : eH ? mkEl("p", ea, tp("msg_e2ee_sent", "Encrypted.")) : rm();
it.append(mt, bd); list.appendChild(it);
}
function renderPortal(lr, ord) {
lr.replaceChildren();
const cur = tr(ord.currency || "EUR").toUpperCase(), pR = tierRank(tierName), rT = ord?.privacy_tier != null ? lo(ord.privacy_tier) : "", rR = rT ? tierRank(rT) : 0;
const secC = "sv-btn sv-btn-secondary sv-hit", priC = "sv-btn sv-hit";
if (pR === 0 || (rT && rR === 0) || (rR > 0 && rR < pR)) {
const [ec, eb] = mkCard(tp("security_failed", "Security Error"));
eb.appendChild(pMuted(tp("tier_downgrade_refused", "Privacy tier mismatch."), { role: "alert", "data-sovret-tier-downgrade-error": "true" }));
lr.appendChild(ec); lr.hidden = false; return;
}
const eR = Math.max(pR, rR), oTier = eR === 3 ? "strict" : eR === 2 ? "enhanced" : "legacy", isS = oTier === "strict" || tierName === "strict", isL = oTier === "legacy" && tierName === "legacy";
const oHex = h32(ord.order_id_hex || ord.order_id), kv = Number(ord.key_version) || 1;
const waitA = tp("awaiting_staff_approval", "Awaiting Staff E2EE Approval"), humReq = tp("human_requested", "Human Support Requested");
const [hc, hb] = mkCard(), top = mkEl("div", { class: "sv-header-row" });
top.append(mkEl("h2", null, tp("order_heading", "Order {order}", { order: String(ord.order_number || ord.order_id || "") })), mkBdg(humSt(ord.status)));
hb.appendChild(top);
if (ord.created_at) hb.appendChild(pMuted(tp("placed_at", "Placed {date}", { date: fmtDate(ord.created_at) })));
const stg = stageOf(ord.status);
if (stg >= 0) {
const ol = mkEl("ol", { class: "sv-stepper", "aria-label": tp("milestones_aria", "Milestones") });
["placed", "paid", "shipped", "delivered"].forEach((k, i) => {
const s = i < stg ? "done" : i === stg ? "active" : "pending";
ol.appendChild(mkEl("li", { class: "sv-step", "data-state": s, "aria-current": s === "active" ? "step" : undefined }, (s === "done" ? "\u2713 " : "") + tp("step_" + k, k)));
});
hb.appendChild(ol);
}
if (ord.invoice_pdf_url) try { const p = mkP(); p.appendChild(mkA(secC, sameHref(ord.invoice_pdf_url, false), tp("download_invoice", "Invoice"))); hb.appendChild(p); } catch {}
lr.appendChild(hc);
const pmO = (ord.payment && typeof ord.payment === "object" ? ord.payment : null) || (ord.payment_method && typeof ord.payment_method === "object" ? ord.payment_method : null);
const pmN = pmO?.display_name || pmO?.name || pmO?.label || ord.payment_method_label || ord.payment_method_name || "", pmI = pmO?.instructions || ord.payment_instructions || "", pmR = pmO?.reference || ord.payment_reference || "";
const pmU = safeExtHref(pmO?.checkout_url || pmO?.payment_url || ord.checkout_redirect_url || ord.payment_url || "");
if (pmN || pmI || pmR || pmU) {
const [pc, pb] = mkCard(tp("payment_details", "Payment"));
if (pmN) { const p = mkP(); p.appendChild(mkEl("strong", null, pmN)); pb.appendChild(p); }
if (pmR) pb.appendChild(mkP(tp("payment_reference", "{ref}", { ref: String(pmR) })));
if (pmI) pb.appendChild(mkP(pmI, { class: "sv-muted sv-pre-wrap" }));
if (pmU) { const p = mkP(); p.appendChild(mkA(priC, pmU, tp("open_payment_link", "Pay"), { rel: "noopener noreferrer" })); pb.appendChild(p); }
lr.appendChild(pc);
}
const ships = Array.isArray(ord.shipments) ? ord.shipments : ord.shipment && typeof ord.shipment === "object" ? [ord.shipment] : ord.tracking_number || ord.tracking_url ? [{ carrier_code: ord.carrier_code || ord.carrier || "", tracking_number: ord.tracking_number || "", tracking_url: ord.tracking_url || "", status: ord.shipment_status || ord.status || "", shipped_at: ord.shipped_at || null }] : [];
if (ships.length) {
const [sc, sb] = mkCard(tp("shipment_tracking", "Tracking"));
for (const sh of ships) {
const row = mkEl("div", { class: "sv-shipment-row" }), ps = [];
if (sh.carrier_code || sh.carrier) ps.push(String(sh.carrier_code || sh.carrier).toUpperCase());
if (sh.tracking_number) ps.push(tp("tracking_number", "#{number}", { number: String(sh.tracking_number) }));
if (sh.status) ps.push("(" + humSt(sh.status) + ")");
row.appendChild(mkP(ps.join(" \u00b7 ") || tp("shipment_prepared", "Prepared")));
if (sh.shipped_at) row.appendChild(pMuted(tp("shipped_at", "{date}", { date: fmtDate(sh.shipped_at) })));
const tu = safeExtHref(sh.tracking_url); if (tu) row.appendChild(mkA(secC, tu, tp("track_shipment", "Track"), { rel: "noopener noreferrer" }));
sb.appendChild(row);
}
lr.appendChild(sc);
}
const [ic, ib] = mkCard(tp("order_summary", "Summary")), lis = arr(ord.items || ord.lines), itFb = tp("col_item", "Item");
if (lis.length) {
const w = mkEl("div", { class: "sv-table-wrap" }), tb = mkEl("table", { class: "sv-table" }), th = mkEl("thead"), hr = mkEl("tr"), td = mkEl("tbody");
for (const c of [itFb, tp("col_qty", "Qty"), tp("col_unit", "Unit"), tp("col_total", "Total")]) hr.appendChild(mkEl("th", null, c));
th.appendChild(hr);
for (const li of lis) {
const row = mkEl("tr"), ti = liTi(li, itFb), q = Number(li.quantity) || 1, uM = Number(li.unit_price_minor ?? 0) || 0, lM = li.line_total_minor !== undefined ? Number(li.line_total_minor) : uM * q;
row.append(mkEl("td", null, li.sku && li.sku !== ti ? ti + " (" + li.sku + ")" : ti), mkEl("td", null, q), mkEl("td", null, fmtMoney(uM, cur)), mkEl("td", null, fmtMoney(lM, cur)));
td.appendChild(row);
}
tb.append(th, td); w.appendChild(tb); ib.appendChild(w);
}
const tots = mkEl("dl", { class: "sv-totals" }), addT = (l, v, st) => { const r = mkEl("div", { class: st ? "sv-totals-row sv-totals-grand" : "sv-totals-row" }); r.append(mkEl("dt", null, l), mkEl("dd", null, v)); tots.appendChild(r); };
addT(tp("subtotal", "Subtotal"), fmtMoney(ord.subtotal_minor ?? 0, cur));
const dM = Number(ord.discount_minor ?? ord.order_discount_minor ?? 0) || 0; if (dM > 0) addT(tp("discount", "Discount"), fmtMoney(-dM, cur));
const sM = Number(ord.shipping_minor ?? 0) || 0; addT(tp("shipping", "Shipping"), sM === 0 ? tp("free", "Free") : fmtMoney(sM, cur));
const tM = Number(ord.tax_minor ?? 0) || 0; if (tM > 0) addT(tp("tax", "Tax"), fmtMoney(tM, cur));
addT(tp("total", "Total"), fmtMoney(ord.total_minor ?? 0, cur), true);
ib.appendChild(tots); lr.appendChild(ic);
if (oTier === "strict" && ord.encrypted_fulfillment_hex) {
const [pnl, pb] = mkCard(tp("unlock_heading", "Unlock"), "sovret-portal-order-panel", "article");
Object.assign(pnl.dataset, { envelopeHex: ord.encrypted_fulfillment_hex, orderIdHex: oHex, keyVersion: kv, privacyTier: oTier });
const f = mkEl("form", { id: "sovret-portal-unlock-form", method: "dialog" }), out = mkEl("div", { "data-sovret-portal-decrypted": "" }); out.hidden = true;
f.append(mkField("portal-strict-id", tp("strict_id_label", "Strict ID"), mkEl("input", { id: "portal-strict-id", class: "sv-input", type: "text", "data-sovret-field": "strict_account_id", required: "", autocomplete: "off", placeholder: "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX" })), mkSub(priC, tp("decrypt_locally", "Decrypt")), pMuted("", { "data-sovret-portal-status": "", ...liveA }));
pb.append(pMuted(tp("unlock_desc", "Strict ID")), f, out);
lr.appendChild(pnl); wireUnlock(f);
}
const lics = arr(ord.license_deliveries);
if (lics.length) {
const ls = mkEl("section", { class: "sv-portal-card", "aria-label": tp("licenses_aria", "Licenses") }), cpL = tp("copy_key", "Copy Key");
ls.appendChild(mkEl("h3", null, tp("licenses_heading", "Licenses")));
lics.forEach((lic, i) => {
const [c, b] = mkCard(null, undefined, "article", "sv-card");
b.appendChild(mkEl("strong", null, lic.title || tp("license_fallback", "#{index}", { index: i + 1 })));
const eH = lic.encrypted_key_rcenc_hex || lic.envelope_hex || "", pL = lic.plaintext_license_key || lic.plaintext_key || "";
if (lic.awaiting_staff_approval) b.appendChild(mkBdg(waitA, "p"));
else if (lic.requires_eu_withdrawal_waiver && !eH && !pL) b.appendChild(pMuted(tp("waiver_required_license", "Waiver"), { "data-sovret-waiver-required": "true" }));
else if (eH) {
sa(c, "data-sovret-license-card", "");
Object.assign(c.dataset, { licenseEnvelopeHex: String(eH), orderIdHex: oHex, resourceIdHex: oHex, envelopeKind: "1", schemaVersion: "2", customerKeyVersion: String(lic.buyer_key_version || lic.customer_key_version || 1), filename: String(lic.filename || "license-key-" + (i + 1)), privacyTier: oTier });
const pre = mkEl("pre", { "data-sovret-license-plaintext": "" }), nv = mkEl("div", { class: "sv-nav" }), cb = mkBtn(priC, cpL, { "data-sovret-copy-license": "" }), sb = mkBtn(secC, tp("save_txt", "Save"), { "data-sovret-save-license": "" });
pre.hidden = cb.hidden = sb.hidden = true; nv.append(cb, sb);
b.append(pMuted(tp("unlock_to_reveal_license", "Unlock"), { "data-sovret-license-status": "" }), pre, nv);
} else if (pL && !isS) { const kt = String(pL), st = pMuted(""), cb = mkBtn(priC, cpL); cb.onclick = () => copyClip(kt, st, licCopied()); b.append(mkEl("pre", null, kt), cb, st); }
else if (pL) b.appendChild(pMuted(tp("license_strict_blocked", "Blocked"), { role: "alert", "data-sovret-strict-plaintext-blocked": "true" }));
else b.appendChild(pMuted(tp("available_after_payment", "Pending")));
ls.appendChild(c);
});
lr.appendChild(ls);
}
const dfs = arr(ord.digital_files || ord.digital_entitlements);
if (dfs.length) {
const ds0 = mkEl("section", { class: "sv-portal-card", "aria-label": tp("downloads_aria", "Downloads") });
ds0.appendChild(mkEl("h3", null, tp("downloads_heading", "Downloads")));
dfs.forEach((df, i) => {
const [c, b] = mkCard(null, undefined, "article", "sv-card"), fn = String(df.filename || df.display_filename || df.title || df.delivery_mode || tp("download_fallback", "#{index}", { index: i + 1 }));
b.appendChild(mkEl("strong", null, fn));
if (df.download_count !== undefined && df.max_downloads != null) b.appendChild(pMuted(tp("downloads_used", "Downloads used: {used} / {max}", { used: df.download_count, max: df.max_downloads })));
const dm = lo(df.delivery_mode), gH = tr(df.encrypted_delivery_rcenc_hex), isE = df.is_e2ee_rcstr === true || df.client_encrypted === true || dm === "e2ee_staff_approved" || Boolean(gH) || isS, du = tr(df.download_url);
if (df.awaiting_staff_approval) b.appendChild(mkBdg(waitA, "p"));
else if (df.revoked) b.appendChild(mkBdg(tp("download_revoked", "Download Revoked"), "p"));
else if (df.requires_eu_withdrawal_waiver && !df.eu_withdrawal_waived_at) b.appendChild(pMuted(tp("waiver_required_download", "Waiver"), { "data-sovret-waiver-required": "true" }));
else if (isE && (du || gH)) {
const sid = "sovret-df-status-" + i, bt = mkBtn(priC, du ? tp("decrypt_download", "Download") : tp("unlock_file_key", "Unlock"), { "data-sovret-e2ee-file-btn": "", "data-download-url": du || undefined, "data-file-dek-grant-hex": gH || undefined, "data-grant-schema-version": gH ? df.grant_schema_version || 3 : undefined, "data-order-id-hex": oHex, "data-file-id-hex": h32(df.file_id_hex || df.digital_asset_id || df.id) || oHex, "data-filename": fn, "data-customer-key-version": df.buyer_key_version || df.customer_key_version || 1, "data-key-version": df.key_version || kv, "data-envelope-kind": df.envelope_kind || undefined, "data-schema-version": df.schema_version || undefined, "data-privacy-tier": oTier, "data-is-e2ee-rcstr": "true", "data-status-id": sid });
bt.disabled = !actStrict; b.append(bt, pMuted("", { id: sid, role: "status" }));
} else if (du && !isE && !isS) { try { const a = mkA(priC, classifyDl(du).href, tp("download_file", "Download"), { rel: "noopener noreferrer" }); a.download = safeFn(fn, "download"); b.appendChild(a); } catch {} }
else b.appendChild(pMuted(tp("status_line", "{status}", { status: humSt(df.status || "pending") })));
ds0.appendChild(c);
});
lr.appendChild(ds0);
}
const [mc, mb] = mkCard(tp("messages_heading", "Messages"), "sovret-portal-messages-section"), ml = mkEl("div", { id: "sovret-portal-messages-list", class: "sv-messages" });
const rMs = arr(ord.messages || ord.portal_messages);
if (!rMs.length) ml.appendChild(pMuted(tp("messages_empty", "None"), { "data-sovret-messages-empty": "" }));
else for (const m of rMs) addMsg(ml, m, oHex, oTier, kv);
mb.appendChild(ml);
const mf = mkEl("form", { id: "sovret-portal-message-form", class: "sv-message-form", method: "dialog" }), ma = mkEl("textarea", { id: "sovret-portal-message-input", class: "sv-input", "data-sovret-field": "body", rows: 3, maxlength: 4000, required: "", placeholder: tp("message_placeholder", "Message") });
const mActs = mkActs(), mBtn = mkSub(priC, tp("send_message", "Send")), eBtn = mkBtn("sv-btn sv-btn-secondary sv-btn-sm", isS ? tp("strict_direct_human", "Human") : tp("speak_to_human", "Human"), { id: "sovret-portal-escape-btn", "data-sovret-strict-direct-human": isS ? "true" : undefined });
mActs.append(mBtn, eBtn);
const mSt = pMuted("", { id: "sovret-portal-message-status", ...liveA });
const postP = (p, b, fb) => apiOk(p, "POST", b, fb, { "X-Sovret-Portal-Token": pTok });
on(eBtn, "click", async () => {
if (isS) return setTxt(mSt, tp("strict_human_info", "Human"));
if (!pTok) return; eBtn.disabled = true; setTxt(mSt, tp("connecting_human", "..."));
try { await postP("portal/messages/escape", "{}", tp("human_connect_error", "Error")); eBtn.textContent = humReq; setTxt(mSt, tp("human_connected", "OK")); }
catch (e) { eBtn.disabled = false; setTxt(mSt, e.message || e); }
});
mf.append(mkField("sovret-portal-message-input", isL ? tp("message_label", "Message") : tp("message_label_e2ee", "Message"), ma), mActs, mSt);
on(mf, "submit", async (ev) => {
ev.preventDefault(); const tx = ma.value.trim(); if (!tx || !pTok) return;
mBtn.disabled = true; setTxt(mSt, tp("sending_message", "..."));
try {
const pl = isL ? { plaintext_body: tx } : { encrypted_body_rcenc_hex: await encOrg(tx, oHex, 3, oTier) };
await attachPow(pl);
const data = await postP("portal/messages", pl, tp("message_send_error", "Error"));
const nowIso = () => new Date().toISOString();
ma.value = ""; addMsg(ml, { sender: "buyer", plaintext_body: tx, created_at: data?.created_at || nowIso() }, oHex, oTier, kv, true);
const ai = !isS && data ? pickAi(data.ai_reply) : null;
if (ai) { addMsg(ml, { sender: "system", sender_type: "ai", is_ai: true, plaintext_body: ai.text, created_at: ai.createdAt || nowIso() }, oHex, oTier, kv, false); setTxt(mSt, tp("ai_replied", "Replied")); }
else if (data?.handed_off_to_human) { if (!isS) { eBtn.disabled = true; eBtn.textContent = humReq; } setTxt(mSt, tp("routed_to_human", "Routed")); }
else setTxt(mSt, tp("message_sent", "Sent"));
} catch (e) { setTxt(mSt, e.message || e); } finally { mBtn.disabled = false; }
});
mb.appendChild(mf); lr.appendChild(mc);
const canR = /^(?:paid|fulfilled|partially_fulfilled|delivered|completed|partially_refunded)$/.test(lo(ord.status)), exR = arr(ord.returns), rIs = lis.filter((li) => Boolean(li && (li.id || li.order_item_id)));
if (exR.length || (canR && rIs.length)) {
const [rc, rb] = mkCard(tp("rma_heading", "Returns"), "sovret-portal-rma-section"), rl = mkEl("div", { id: "sovret-portal-returns-list" });
const addR = (r) => rl.appendChild(pMuted(String(r.rma_number || r.id || tp("rma_return_fallback", "Return")) + " \u2014 " + humSt(r.status || "requested") + (r.reason_code ? " \u00b7 " + tp("rma_reason." + r.reason_code, r.reason_code) : "")));
exR.forEach(addR); rb.appendChild(rl);
if (canR && rIs.length) {
const rf = mkEl("form", { id: "sovret-portal-return-form", method: "dialog" }), ibx = mkEl("div", { class: "sv-field" }), rRows = [];
ibx.appendChild(mkEl("label", null, tp("rma_select_items", "Items")));
rIs.forEach((li, i) => {
const id = tr(li.id || li.order_item_id), mx = Math.max(1, pInt(li.quantity)), uM = Number(li.unit_price_minor ?? 0) || 0, lM = li.line_total_minor !== undefined ? Number(li.line_total_minor) : uM * mx;
const cb = mkEl("input", { type: "checkbox", "data-sovret-rma-line": id, "data-order-item-id": id }), qe = mkEl("input", { type: "number", min: 1, max: mx, "data-sovret-rma-qty": id, value: mx }), row = mkEl("div", { class: "sv-rma-line-row" });
cb.checked = i === 0; rRows.push({ cb, qe, id, mx, uM, lM });
row.append(cb, mkEl("span", null, " " + liTi(li, itFb) + " "), qe); ibx.appendChild(row);
});
const mkSel = (id, lb, fl, px, ks) => { const s = mkEl("select", { id, class: "sv-input", "data-sovret-field": fl }); for (const k of ks) s.appendChild(mkEl("option", { value: k }, tp(px + k, k))); s.value = ks[0]; return [mkField(id, lb, s), s]; };
const [rF, rS] = mkSel("sovret-rma-reason", tp("rma_reason_label", "Reason"), "reason_code", "rma_reason.", ["damaged", "defective", "wrong_item", "not_as_described", "changed_mind", "other"]);
const [mF, mS] = mkSel("sovret-rma-refund-method", tp("rma_method_label", "Refund"), "refund_method", "rma_method.", ["original_payment", "store_credit"]);
const na = mkEl("textarea", { id: "sovret-rma-note", class: "sv-input", "data-sovret-field": "buyer_note", rows: 2, maxlength: 2000, placeholder: tp("rma_note_placeholder", "Note") }), rSub = mkSub(secC, tp("rma_submit", "Return"), { id: "sovret-rma-submit" }), rSt = pMuted("", { id: "sovret-rma-status", ...liveA });
rf.append(ibx, rF, mF, mkField("sovret-rma-note", isL ? tp("rma_note_label", "Note") : tp("rma_note_label_e2ee", "Note"), na), rSub, rSt);
on(rf, "submit", async (ev) => {
ev.preventDefault(); if (!pTok) return;
const ls = [];
for (const { cb, qe, id, mx, uM, lM } of rRows) { if (!cb.checked) continue; const q = Math.min(mx, Math.max(1, pInt(qe.value || mx))); ls.push({ order_item_id: id, quantity: q, refund_line_minor: Math.max(0, lM > 0 ? Math.round((lM * q) / mx) : uM * q) }); }
if (!ls.length) return setTxt(rSt, tp("rma_select_one", "Select item"));
const rc0 = tr(rS.value || "other").slice(0, 64), nt = na.value.trim(); rSub.disabled = true; setTxt(rSt, tp("rma_submitting", "..."));
try {
const pl = { reason_code: rc0, refund_method: tr(mS.value || "original_payment"), lines: ls };
if (nt) { if (isL) pl.buyer_note = nt; else pl.encrypted_note_rcenc_hex = await encOrg(nt, oHex, 3, oTier); }
await attachPow(pl);
const data = await postP(tr(ord.return_request_url) || "/api/v1/store/portal/returns", pl, tp("rma_error", "Error"));
na.value = ""; addR({ rma_number: data.rma_number || data.id || "RMA", status: data.status || "requested", reason_code: rc0 });
setTxt(rSt, data?.rma_number ? tp("rma_submitted_num", "{number}", { number: data.rma_number }) : tp("rma_submitted", "Submitted"));
} catch (e) { setTxt(rSt, e.message || e); } finally { rSub.disabled = false; }
});
rb.appendChild(rf);
}
lr.appendChild(rc);
}
lr.hidden = false;
}
async function loadPortal(tok) {
const ct = tr(tok), lr = byId("sovret-portal-live-root"), emp = byId("sovret-portal-empty"), st = byId("sovret-portal-lookup-status");
if (!ct || !lr) return;
setTxt(st, tp("loading_order", "..."));
try {
const { resp, data } = await apiJson("/api/v1/store/portal/order", "GET", undefined, { "X-Sovret-Portal-Token": ct });
if (!resp.ok) {
const msg = apiErr(data, tp("order_not_found", "Not found"));
if (resp.status === 401 || resp.status === 403) tokStore("del");
if (st) st.textContent = msg; else { lr.replaceChildren(pMuted(msg)); lr.hidden = false; }
if (emp) emp.hidden = false; return;
}
pTok = ct; actOrd = data; tokStore("set", ct); setTxt(st, ""); if (emp) emp.hidden = true;
renderPortal(lr, actOrd);
} catch (e) { setTxt(st, tp("load_order_error", "{error}", { error: String(e.message || e) })); }
}
const exUnl = byId("sovret-portal-unlock-form"); if (exUnl) wireUnlock(exUnl);
const lkF = byId("sovret-portal-lookup-form");
if (lkF) {
on(lkF, "submit", async (ev) => {
ev.preventDefault(); const v = qs(lkF, "input[data-sovret-field='portal_token'], #sovret-portal-token-input, input[name='portal_token']")?.value.trim() || "";
if (!v) return setTxt(byId("sovret-portal-lookup-status"), tp("enter_token", "Enter token"));
await loadPortal(v);
});
const sb = qs(lkF, "button[type='submit']"); if (sb) sb.disabled = false;
}
let initTok = "";
const hm = (win.location.hash || "").match(/(?:^#|&)token=([^&]+)/);
if (hm?.[1]) { try { initTok = decodeURIComponent(hm[1]).trim(); } catch { initTok = hm[1].trim(); } win.history?.replaceState?.(null, "", win.location.pathname + win.location.search); if (initTok) tokStore("set", initTok); }
else initTok = tokStore("get");
if (initTok && byId("sovret-portal-live-root")) void loadPortal(initTok);
on(doc, "click", (ev) => {
const fb = ev.target?.closest?.("[data-sovret-e2ee-file-btn]"); if (!fb) return;
ev.preventDefault(); const sId = actStrict || findSId(byId("sovret-portal-unlock-form") || doc)?.value.trim() || ""; if (sId) void decFileBtn(fb, sId);
});
const wdR = byId("sovret-withdraw-root");
if (wdR) {
const wT = lo(wdR.dataset.privacyTier || tierName || "enhanced"), wI = (s) => byId("sovret-wd-" + s);
const tkI = wI("token"), ldB = wI("load-btn"), ctB = wI("continue-btn"), oS = wI("order-select"), oI = wI("order-id");
const lSt = wI("load-status"), iW = wI("items-wrap"), iL = wI("items-list"), s1 = wI("step1-status"), s2 = wI("step2-status"), cfB = wI("confirm-btn");
const curSc = () => qs(wdR, 'input[name="withdraw_scope"]:checked')?.value || "full_order";
let pend = null, sOrds = [];
if (tkI && initTok) tkI.value = initTok; if (ldB) ldB.disabled = false; if (ctB) ctB.disabled = false;
const setStp = (n) => {
for (const li of qsa(wdR, "[data-wd-step]")) { const k = Number(li.dataset.wdStep || 0), st = k < n ? "done" : k === n ? "active" : "pending"; sa(li, "data-state", st); if (st === "active") sa(li, "aria-current", "step"); else ra(li, "aria-current"); }
for (const k of [1, 2, 3]) { const s = byId("sovret-withdraw-step" + k); if (s) s.hidden = k !== n; }
};
const renIts = (its) => {
if (!iL) return; iL.replaceChildren();
for (const li of arr(its)) {
const id = tr(li.order_item_id || li.id); if (!id) continue;
const row = mkEl("label", { class: "sv-rma-line-row" }), cb = mkEl("input", { type: "checkbox", "data-wd-item-id": id }); cb.checked = true;
row.append(cb, mkEl("span", null, " " + liTi(li, id) + " \u00d7 " + (Number(li.quantity) || 1))); iL.appendChild(row);
}
};
for (const r of qsa(wdR, 'input[name="withdraw_scope"]')) on(r, "change", () => { if (iW) iW.hidden = curSc() !== "partial_items"; });
on(ldB, "click", async () => {
const tk = tr(tkI?.value); if (!tk) return setTxt(lSt, tp("enter_token", "Enter token"));
ldB.disabled = true; setTxt(lSt, tp("loading_order", "..."));
try {
const data = await apiOk("portal/order", "GET", undefined, tp("order_not_found", "Not found"), { "X-Sovret-Portal-Token": tk });
if (oI && data.order_id) oI.value = String(data.order_id); renIts(data.items || data.lines);
setTxt(lSt, tp("order_heading", "Order {order}", { order: String(data.order_number || data.order_id || "") }));
} catch (e) { setTxt(lSt, e.message || e); } finally { ldB.disabled = false; }
});
if (oS) {
on(oS, "change", () => { const m = sOrds.find((o) => String(o.id) === oS.value); if (oI && oS.value) oI.value = oS.value; if (m) renIts(m.items); });
void apiJson("account/orders").then(({ resp, data }) => {
if (!resp.ok || !Array.isArray(data.orders) || !data.orders.length) return;
sOrds = data.orders; oS.replaceChildren(mkEl("option", { value: "" }, "\u2014"));
const pre = tr(wdR.dataset.prefillOrderId);
for (const o of sOrds) oS.appendChild(mkEl("option", { value: o.id }, String(o.order_number || o.id) + " \u2014 " + fmtMoney(o.total_minor, o.currency)));
const m = pre && sOrds.find((o) => String(o.id) === pre); if (m) { oS.value = pre; renIts(m.items); }
const sw = wI("session-wrap"); if (sw) sw.hidden = false;
}).catch(() => {});
}
on(byId("sovret-withdraw-form"), "submit", (ev) => {
ev.preventDefault(); const tk = tr(tkI?.value), oid = tr(oI?.value), sc = curSc(), sm = tr(wI("statement")?.value);
if (!tk && !oid) return setTxt(s1, tw("enter_token_or_order", "Enter order"));
const ids = sc === "partial_items" ? Array.from(qsa(wdR, "[data-wd-item-id]:checked"), (c) => c.dataset.wdItemId).filter(Boolean) : [];
if (sc === "partial_items" && !ids.length) return setTxt(s1, tw("select_item", "Select item"));
setTxt(s1, ""); pend = { tk, oid, sc, ids, sm };
const box = wI("summary");
if (box) {
box.replaceChildren(mkP(tw("summary_order", "{order}", { order: oid || tp("order_summary", "Order") })), mkP(sc === "partial_items" ? tw("summary_scope_partial", "{count}", { count: ids.length }) : tw("summary_scope_full", "Full")));
if (sm) box.appendChild(pMuted(wT === "legacy" ? sm : tp("msg_e2ee_sent", "Encrypted")));
}
setStp(2);
});
on(wI("back-btn"), "click", () => { setTxt(s2, ""); setStp(1); });
on(cfB, "click", async () => {
if (!pend) return; cfB.disabled = true; setTxt(s2, tw("submitting", "..."));
try {
const { tk, oid, sc, ids, sm } = pend, b = { confirm_withdrawal: true, scope: sc, item_ids: ids };
if (oid) b.order_id = oid;
if (sm) {
if (wT === "legacy") b.buyer_statement = sm;
else { const oh = h32(oid); if (!/^[0-9a-f]{32}$/.test(oh)) err(tw("enter_token_or_order", "Order ID")); b.encrypted_statement_rcenc = await encOrg(sm, oh, 3, wT, tr(wI("strict-id")?.value)); }
}
const data = await apiOk("withdrawals", "POST", b, tw("failed", "Failed"), tk ? { "X-Sovret-Portal-Token": tk } : undefined);
const rec = String(data.durable_ack_receipt_text || "");
setTxt(wI("ack-note"), data.ack_email_enqueued ? tw("email_sent", "Sent") : tw("strict_save", "Save"));
setTxt(wI("ref"), data.withdrawal_reference); setTxt(wI("confirmed-at"), fmtDate(data.confirmed_at)); setTxt(wI("channel"), data.durable_ack_channel); setTxt(wI("sha256"), data.ack_receipt_sha256); setTxt(wI("receipt-text"), rec);
const db = wI("download-btn"); if (db) db.onclick = () => dlBlob(rec + "\n", "withdrawal-" + safeFn(data.withdrawal_reference || "receipt", "receipt") + ".txt");
setTxt(s2, tw("confirmed", "Confirmed")); setStp(3);
} catch (e) { setTxt(s2, e.message || e); } finally { cfB.disabled = false; }
});
}
const acR = byId("sovret-account-root");
if (acR) {
const aT = lo(acR.dataset.privacyTier || tierName || "enhanced"), lp = safeLocPfx(acR.dataset.localePrefix), isL = aT === "legacy", isS = aT === "strict", aI = (s) => byId("sovret-acct-" + s);
const gEl = byId("sovret-account-guest"), hEl = byId("sovret-account-hub"), aF = aI("addr-form"), oL = aI("orders-list"), oSt = aI("orders-status"), aL = aI("addr-list"), aSt = aI("addr-status"), fL = aI("fav-list"), fSt = aI("fav-status");
const sSm = "sv-btn sv-btn-secondary sv-btn-sm", pSm = "sv-btn sv-btn-sm", rC = { class: "sv-header-row", style: "min-height:auto;flex-wrap:wrap" };
const AF = [["recipient_name", "recipient"], ["street_line1", "street1"], ["street_line2", "street2"], ["postal_code", "postal"], ["city", "city"], ["state_region", "state"], ["country_code", "country"], ["phone", "phone"]];
let cAd = [], dAd = new Map();
for (const b of qsa(acR, "form button[type='submit'][disabled]")) b.disabled = false;
const wTabs = (at, px) => { const bs = Array.from(qsa(acR, "[" + at + "]")); for (const b of bs) on(b, "click", () => { const v = ga(b, at); for (const x of bs) { const k = ga(x, at), ok = k === v, p = byId(px + k); sa(x, "aria-selected", String(ok)); if (p) p.hidden = !ok; } }); };
wTabs("data-sovret-acct-auth-tab", "sovret-acct-panel-"); wTabs("data-sovret-acct-tab", "sovret-acct-tab-");
on(byId("sv-acct-gen-strict-btn"), "click", async () => {
const inp = byId("sv-acct-reg-strict-id");
try { const w = await loadWasm(), rb = w.generate_strict_account_id_bytes?.(); let f = ""; if (rb) { try { f = decU8(rb); } finally { w.wipe_bytes(rb); } } else f = w.generate_strict_account_id(); if (inp) inp.value = f; }
catch (e) { setTxt(aI("register-status"), e.message || e); }
});
on(byId("sv-acct-save-strict-btn"), "click", () => { const v = byId("sv-acct-reg-strict-id")?.value.trim(); if (v) dlBlob([t("checkout.strict_id_backup_header", "Strict ID") + "\n", v + "\n", t("checkout.strict_id_backup_note", "Backup") + "\n"], "sovret-strict-account-id.txt"); });
async function opqReg(w, id, sc) {
if (!w.opaque_register_start || !w.opaque_register_finish) err(ta("opaque_unavailable", "WASM"));
const s1 = jP(w.opaque_register_start(sc)), data = await apiOk("auth/opaque/register/start", "POST", { ...id, registration_request_hex: s1.registration_request_hex }, ta("auth_error", "Error"));
const h = tr(w.opaque_register_finish(s1.client_state_hex, data.registration_response_hex));
return { h, b64: b64Url(unhex(h)) };
}
async function runAuth(md, fm, st) {
const bt = qs(fm, "button[type='submit']"); if (bt) bt.disabled = true; setTxt(st, ta("loading", "..."));
let sc = null;
try {
const w = await loadWasm(), id = {}, ex = {}, ae = ta("auth_error", "Error");
if (isS) {
const cn = w.validate_strict_account_id(findSId(fm)?.value.trim() || ""), ss = jP(w.derive_strict_session_json(cn, tidHex));
id.auth_lookup_id_hex = ss.auth_lookup_id_hex; ex.customer_vault_xwing_pk_hex = ss.xwing_public_key_hex; ex.customer_vault_ed25519_pk_hex = ss.ed25519_public_key_hex;
sc = w.derive_strict_auth_secret(cn, tidHex); actStrict = cn;
} else {
const fd = new FormData(fm), pw = String(fd.get("password") || "");
if (md === "register" && pw !== String(fd.get("password_confirm") || "")) err(ta("pw_mismatch", "Mismatch"));
id.email = tr(fd.get("email")); sc = encU8(pw);
}
if (md === "register") {
const b = { ...id, ...ex, registration_upload_hex: (await opqReg(w, id, sc)).h }; await attachPow(b, "strict_auth");
await apiOk("auth/register", "POST", b, ae);
} else {
if (!w.opaque_login_start || !w.opaque_login_finish) err(ta("opaque_unavailable", "WASM"));
const s1 = jP(w.opaque_login_start(sc)), d1 = await apiOk("auth/opaque/login/start", "POST", { ...id, credential_request_hex: s1.credential_request_hex }, ae);
const b = { challenge_id: d1.challenge_id, credential_finalization_hex: tr(w.opaque_login_finish(s1.client_state_hex, d1.credential_response_hex)) };
await attachPow(b, "strict_auth");
await apiOk("auth/opaque/login/finish", "POST", b, ae);
}
fm.reset(); setTxt(st, ""); await hydrate();
} catch (e) { setTxt(st, e.message || e); } finally { await wipe(sc); if (bt) bt.disabled = false; }
}
for (const [m, f, s] of [["signin", "signin-form", "signin-status"], ["register", "register-form", "register-status"]]) { const fm = aI(f); on(fm, "submit", (ev) => { ev.preventDefault(); void runAuth(m, fm, aI(s)); }); }
const rRF = aI("reset-req-form"), rCF = aI("reset-confirm-form");
on(rRF, "submit", async (ev) => {
ev.preventDefault(); const em = tr(new FormData(rRF).get("email")), st = aI("reset-req-status"); if (!em) return;
try { const pw = await win.SovretLive?.fetchAndSolvePow?.("strict_auth"); await apiOk("auth/password-reset/request", "POST", { email: em, ...(pw ? { pow_session_nonce: pw.sessionNonce, pow_payload_b64: pw.powPayloadB64 } : {}) }, ta("reset_error", "Error")); setTxt(st, ta("reset_sent", "Sent")); } catch (e) { setTxt(st, e.message || e); }
});
on(rCF, "submit", async (ev) => {
ev.preventDefault(); const st = aI("reset-confirm-status"), fd = new FormData(rCF); let pw = null;
try {
const w = await loadWasm(); pw = encU8(String(fd.get("new_password") || ""));
const { b64 } = await opqReg(w, { email: tr(fd.get("email")) }, pw);
await apiOk("auth/password-reset/confirm", "POST", { reset_token: tr(fd.get("reset_token")), opaque_registration_upload_b64: b64 }, ta("reset_error", "Error"));
rCF.reset(); setTxt(st, ta("reset_done", "Updated"));
} catch (e) { setTxt(st, e.message || e); } finally { await wipe(pw); }
});
async function loadOrds() {
if (!oL) return; const { resp, data } = await apiJson("account/orders"); if (!resp.ok) return;
const os = arr(data.orders); oL.replaceChildren();
if (!os.length) return void oL.appendChild(pMuted(ta("orders_empty", "None")));
for (const o of os) {
const [c, b] = mkCard(), row = mkEl("div", rC), ac = mkActs();
row.append(mkEl("strong", null, String(o.order_number || o.id)), mkBdg(humSt(o.status)));
b.append(row, pMuted(fmtDate(o.created_at) + " \u00b7 " + fmtMoney(o.total_minor, o.currency)));
const is = arr(o.items); if (is.length) b.appendChild(pMuted(is.map((i) => (Number(i.quantity) || 1) + "\u00d7 " + String(i.title || i.sku || "")).join(", ")));
if (o.can_reorder) {
const rb = mkBtn(pSm, ta("reorder", "Reorder"));
on(rb, "click", async () => {
rb.disabled = true; setTxt(oSt, ta("reordering", "..."));
try {
const d = await apiOk("account/orders/" + eU(o.id) + "/reorder", "POST", {}, ta("reorder_error", "Error"));
setTxt(oSt, ta("reordered", "{count}", { count: Number(d.added_count) || 0 }));
await win.SovretLive?.refreshCartDrawer?.(true, d);
} catch (e) { setTxt(oSt, e.message || e); } finally { rb.disabled = false; }
});
ac.appendChild(rb);
}
const tu = safeExtHref(o.latest_tracking_url); if (tu) ac.appendChild(mkA(sSm, tu, tp("track_shipment", "Track"), { rel: "noopener noreferrer" }));
ac.append(mkA(sSm + " no-prerender", lp + "/portal" + storeQ(), ta("open_portal", "Portal"), { "data-sovret-hard-nav": "" }), mkA(sSm + " no-prerender", lp + "/withdraw" + storeQ({ order_id: o.id }), ta("withdraw_order", "Withdraw"), { "data-sovret-hard-nav": "" }));
b.appendChild(ac); oL.appendChild(c);
}
}
function openAF(ed, f) {
if (!aF) return; const sv = (id, v) => { const e = byId("sv-addr-" + id); if (e) e.value = v || ""; };
sv("edit-id", ed?.id); sv("label", ed?.label);
for (const [k, id] of AF) sv(id, f?.[k] || (k === "country_code" ? ed?.country_code_hint : ""));
for (const [id, v] of [["def-ship", ed?.is_default_shipping], ["def-bill", ed?.is_default_billing]]) { const e = byId("sv-addr-" + id); if (e) e.checked = Boolean(v); }
aF.hidden = false;
}
function renAds() {
if (!aL) return; aL.replaceChildren();
if (!cAd.length) return void aL.appendChild(pMuted(ta("addresses_empty", "None")));
for (const a of cAd) {
const [c, b] = mkCard(), hr = mkEl("div", rC), bg = mkActs(), ac = mkActs();
if (a.is_default_shipping) bg.appendChild(mkBdg(ta("addr_default_ship", "Shipping")));
if (a.is_default_billing) bg.appendChild(mkBdg(ta("addr_default_bill", "Billing")));
hr.append(mkEl("strong", null, String(a.label || "") + (a.country_code_hint ? " (" + a.country_code_hint + ")" : "")), bg); b.appendChild(hr);
const pt = isL ? a : dAd.get(a.id) || null;
if (pt) { b.appendChild(pMuted([pt.recipient_name, pt.street_line1, pt.street_line2, [pt.postal_code, pt.city, pt.state_region].filter(Boolean).join(" "), pt.country_code, pt.phone].filter(Boolean).join(" \u00b7 "))); const eb = mkBtn(sSm, ta("addr_edit", "Edit")); eb.onclick = () => openAF(a, pt); ac.appendChild(eb); }
else b.appendChild(pMuted(ta("addr_e2ee_locked", "Encrypted")));
const db = mkBtn(sSm, ta("addr_delete", "Delete"));
db.onclick = async () => { db.disabled = true; try { await apiOk("account/addresses/" + eU(a.id), "DELETE", undefined, ta("addr_error", "Error")); dAd.delete(a.id); setTxt(aSt, ta("addr_deleted", "Removed")); await loadAds(); } catch (e) { db.disabled = false; setTxt(aSt, e.message || e); } };
ac.appendChild(db); b.appendChild(ac); aL.appendChild(c);
}
}
async function loadAds() { const { resp, data } = await apiJson("account/addresses"); if (resp.ok) { cAd = arr(data.addresses); renAds(); } }
on(aI("addr-new-btn"), "click", () => openAF(null, null));
on(aI("addr-cancel-btn"), "click", () => { if (aF) aF.hidden = true; });
const uF = aI("addr-unlock-form");
on(uF, "submit", async (ev) => {
ev.preventDefault(); const inp = findSId(uF), rId = inp?.value.trim() || actStrict; if (!rId) return;
actStrict = rId; if (inp) inp.value = "";
for (const a of cAd) if (a.encrypted_address_rcenc_hex) try { dAd.set(a.id, jP(await decStrictTxt(a.encrypted_address_rcenc_hex, rId, h32(a.id), 1, a.privacy_tier || aT, 1, 1))); } catch {}
renAds();
});
on(aF, "submit", async (ev) => {
ev.preventDefault(); const fd = new FormData(aF), g = (k) => tr(fd.get(k)), eid = g("address_id"), fls = {};
for (const [k] of AF) fls[k] = k === "country_code" ? g(k).toUpperCase() : g(k) || null;
const bs = { label: g("label"), is_default_shipping: Boolean(byId("sv-addr-def-ship")?.checked), is_default_billing: Boolean(byId("sv-addr-def-bill")?.checked) };
try {
let b;
if (isL) b = { ...bs, ...fls };
else {
const rId = actStrict || byId("sv-acct-addr-strict-id")?.value.trim() || ""; if (!rId) err(tp("unlock_strict_first", "Unlock"));
const aH = eid ? h32(eid) : genUuidHex(), w = await loadWasm(), cn = w.validate_strict_account_id(rId), ss = jP(w.derive_strict_session_json(cn, tidHex));
actStrict = cn; const pt = encU8(jS(fls)); let eH;
try { eH = toHex(w.encrypt_rcenc_xwing(pt, tidHex, aH, 1, parseTier(aT), 1, jS([{ recipient_type: 2, key_id_hex: ss.xwing_key_id_hex, key_version: 1, xwing_public_key_hex: ss.xwing_public_key_hex }]))); } finally { w.wipe_bytes(pt); }
b = { ...bs, id: hexUuid(aH), country_code_hint: fls.country_code || null, encrypted_address_rcenc: eH }; dAd.set(b.id, fls);
}
await apiOk(eid ? "account/addresses/" + eU(eid) : "account/addresses", eid ? "PATCH" : "POST", b, ta("addr_error", "Error"));
aF.hidden = true; setTxt(aSt, ta("addr_saved", "Saved")); await loadAds();
} catch (e) { setTxt(aSt, e.message || e); }
});
async function loadFavs() {
if (!fL) return; const { resp, data } = await apiJson("favorites"); if (!resp.ok) return;
const is = arr(data.items); fL.replaceChildren();
if (!is.length) return void fL.appendChild(pMuted(ta("favorites_empty", "None")));
for (const f of is) {
const [c, b] = mkCard(), row = mkEl("div", rC), rm = mkBtn(sSm, ta("fav_remove", "Remove"));
row.append(mkEl("strong", null, String(f.title || f.product_id || f.id)), mkEl("span", { class: "sv-muted" }, fmtMoney(f.price_when_favorited_minor, f.currency)));
rm.onclick = async () => { rm.disabled = true; try { await apiOk("favorites/" + eU(f.id), "DELETE", undefined, ta("fav_error", "Error")); setTxt(fSt, ta("fav_removed", "Removed")); await loadFavs(); } catch (e) { rm.disabled = false; setTxt(fSt, e.message || e); } };
b.append(row, rm); fL.appendChild(c);
}
}
const exB = aI("export-btn"), outB = aI("signout-btn"), abIn = aI("abandoned-optin"), abSt = aI("prefs-status");
if (abIn && !isS) on(abIn, "change", async () => {
const v = Boolean(abIn.checked); abIn.disabled = true;
try { await apiOk("account/preferences", "PATCH", { abandoned_cart_opt_in: v }, ta("prefs_error", "Error")); setTxt(abSt, ta("prefs_saved", "Saved")); }
catch (e) { abIn.checked = !v; setTxt(abSt, e.message || e); } finally { abIn.disabled = false; }
});
on(exB, "click", async () => {
const st = aI("export-status"); exB.disabled = true; setTxt(st, ta("export_downloading", "..."));
try { const r = await fetchSame(sameHref(API + "account/export" + storeQ(), false)); if (!r.ok) err(ta("export_error", "Error")); dlBlob(await r.text(), "sovret-dsar-export.json", "application/json;charset=utf-8"); setTxt(st, ""); }
catch (e) { setTxt(st, e.message || e); } finally { exB.disabled = false; }
});
on(outB, "click", async () => {
outB.disabled = true;
try { await apiJson("auth/logout", "POST", {}); actStrict = ""; cAd = []; dAd.clear(); if (hEl) hEl.hidden = true; if (gEl) gEl.hidden = false; setTxt(aI("global-status"), ta("signout_ok", "Signed out")); } finally { outB.disabled = false; }
});
async function hydrate() {
try {
const { resp, data } = await apiJson("auth/me");
if (!resp.ok) { if (gEl) gEl.hidden = false; if (hEl) hEl.hidden = true; return; }
setTxt(aI("identity"), data.email || data.customer_id || ""); const b2 = aI("b2b-block"); if (b2) b2.hidden = !data.b2b_company_id;
if (abIn && !isS) abIn.checked = Boolean(data.abandoned_cart_opt_in);
if (gEl) gEl.hidden = true; if (hEl) hEl.hidden = false;
await Promise.all([loadOrds(), loadAds(), loadFavs()]);
} catch {}
}
void hydrate();
}
})();

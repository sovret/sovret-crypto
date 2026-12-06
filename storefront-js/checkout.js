/* AGPL-3.0 */
(() => {
"use strict";
const doc = document, win = window;
function stripVip(rawH) {
const h = String(rawH || "");
if (!/(?:^#|&)k=/i.test(h)) return null;
const hp = new URLSearchParams(h.replace(/^#/, ""));
let rm = false;
for (const k of Array.from(hp.keys())) if (k.toLowerCase() === "k") { hp.delete(k); rm = true; }
if (!rm) return null;
const rem = hp.toString();
return rem ? "#" + rem : "";
}
function scrubVip() {
const ch = win.location?.hash || "", cl = stripVip(ch);
if (cl !== null && win.history?.replaceState) try { win.history.replaceState(null, "", (win.location.pathname || "/") + (win.location.search || "") + cl); } catch {}
return ch;
}
const rawH = scrubVip(), handoff = win.SovretLive?.consumeVipFragment?.() || "";
const initH = /(?:^#|&)k=/i.test(rawH) ? rawH : handoff || "", initVip = /(?:^#|&)k=/i.test(initH);
win.addEventListener?.("hashchange", () => scrubVip());
const ds = win.SovretDatastar;
if (!ds) return;
const { t, pickI18n, formatMoney, mkEl, extractApiError, getLang, toHex, sq, byId, qs, qsa, ga, sa, ra, tr, lo, arr, err, pInt, on, setTxt } = ds;
const tc = (k, fb, v) => t("checkout." + k, fb, v), root = doc.documentElement, rds = root.dataset, jS = JSON.stringify, jP = JSON.parse, te = new TextEncoder(), td = new TextDecoder("utf-8", { fatal: true }), h32 = (s) => /^[0-9a-f]{32}$/.test(s);
const pMuted = (tx, ex) => mkEl("p", ex ? { class: "sv-muted", ...ex } : { class: "sv-muted" }, tx);
const LEG_TOK_KEY = "sovret_portal_token", slug = rds.storeSlug || "", tidHex = lo(rds.tenantIdHex), tierName = lo(rds.privacyTier);
const wJsP = rds.wasmJsPath || "", wBinP = rds.wasmBinPath || "", wJsI = tr(rds.wasmJsIntegrity), wBinI = tr(rds.wasmBinIntegrity);
const isLo = (h) => /^(?:127\.0\.0\.1|localhost|\[::1\])$/.test(h || "");
const devMode = win.location?.protocol === "http:" && isLo(win.location?.hostname) && rds.sovretDevMode === "true";
const storeQ = (ex) => sq(slug, ex);
let wasmP = null; const memCp = new Map();
const tokKey = () => {
if (h32(tidHex)) return "sovret_portal_token:" + tidHex;
const s = lo(slug); if (s) return "sovret_portal_token:slug:" + s;
const h = lo(win.location?.host);
return "sovret_portal_token:" + (h ? "host:" + h : "default");
};
const parseTier = (n) => ({ legacy: 1, enhanced: 2, strict: 3 }[n] || err("bad tier"));
function unhex(h) {
const c = tr(h); if (c.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(c)) err("bad hex");
const o = new Uint8Array(c.length / 2); for (let i = 0; i < o.length; i += 1) o[i] = Number.parseInt(c.slice(i * 2, i * 2 + 2), 16); return o;
}
const hexUuid = (h) => { const s = lo(h); return h32(s) ? s.slice(0, 8) + "-" + s.slice(8, 12) + "-" + s.slice(12, 16) + "-" + s.slice(16, 20) + "-" + s.slice(20) : ""; };
function okRedir(raw) {
const s = tr(raw);
if (!s || s.length > 2048 || s.includes("\\") || s.startsWith("//") || /[\u0000-\u001f\u007f]/.test(s)) return null;
try { const u = new URL(s); if (u.username || u.password) return null; return u.protocol === "https:" || (devMode && u.protocol === "http:" && isLo(u.hostname)) ? u.href : null; } catch { return null; }
}
const okPayUri = (raw) => { const s = tr(raw); return s && s.length <= 2048 && !/[\s\\\u0000-\u001f\u007f]/.test(s) && /^(?:bitcoin|lightning|monero):[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+$/i.test(s) ? s : null; };
const B3_IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const B3_P = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const B3_G = [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15], [0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]];
function b3Blk(cv, msg, fl) {
const m = new Uint32Array(16), p = new Uint8Array(64); p.set(msg.subarray(0, 64));
for (let i = 0; i < 16; i += 1) m[i] = p[i * 4] | (p[i * 4 + 1] << 8) | (p[i * 4 + 2] << 16) | (p[i * 4 + 3] << 24);
const s = new Uint32Array([...cv, B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3], 0, 0, msg.length, fl]), rr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
for (let r = 0; r < 7; r += 1) {
for (let k = 0; k < 8; k += 1) {
const [a, b, c, d] = B3_G[k];
s[a] = (s[a] + s[b] + m[k * 2]) >>> 0; s[d] = rr(s[d] ^ s[a], 16); s[c] = (s[c] + s[d]) >>> 0; s[b] = rr(s[b] ^ s[c], 12);
s[a] = (s[a] + s[b] + m[k * 2 + 1]) >>> 0; s[d] = rr(s[d] ^ s[a], 8); s[c] = (s[c] + s[d]) >>> 0; s[b] = rr(s[b] ^ s[c], 7);
}
if (r < 6) m.set(B3_P.map((j) => m[j]));
}
const o = new Uint32Array(8); for (let i = 0; i < 8; i += 1) o[i] = (s[i] ^ s[i + 8]) >>> 0;
p.fill(0); m.fill(0); s.fill(0); return o;
}
function vipFragSeed(kv, seed, w) {
const raw = new Uint8Array(39);
try {
raw[0] = 1; new DataView(raw.buffer).setUint32(1, kv, false); raw.set(seed, 5);
const ctx = b3Blk(B3_IV, te.encode("sovret-v1-vip-fragment-chk"), 43), mat = b3Blk(ctx, raw.subarray(0, 37), 75);
raw[37] = mat[0] & 0xff; raw[38] = (mat[0] >>> 8) & 0xff; ctx.fill(0); mat.fill(0);
return "#k=" + btoa(String.fromCharCode(...raw)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
} finally { if (w?.wipe_bytes) w.wipe_bytes(raw); else raw.fill(0); }
}
const QR_T = [[7, 1, 19], [10, 1, 34], [15, 1, 55], [20, 1, 80], [26, 1, 108], [18, 2, 68], [20, 2, 78], [24, 2, 97], [30, 2, 116], [18, 2, 68, 2, 69], [20, 4, 81], [24, 2, 92, 2, 93], [26, 4, 107], [30, 3, 115, 1, 116]];
function renderQr(box, uri) {
box.replaceChildren();
const bs = te.encode(String(uri || "")), vi = QR_T.findIndex((s, i) => 4 + (i < 9 ? 8 : 16) + bs.length * 8 <= (s[1] * s[2] + (s[3] || 0) * (s[4] || 0)) * 8);
if (vi < 0) return false;
const ver = vi + 1, [el, b1, d1, b2 = 0, d2 = 0] = QR_T[vi], sz = ver * 4 + 17;
const al = ver === 1 ? [] : ver < 7 ? [6, sz - 7] : ver < 14 ? [6, (sz - 1) >> 1, sz - 7] : [6, 26, 46, 66], cap = b1 * d1 + b2 * d2, dcw = [], ln = bs.length;
if (ver < 10) dcw.push(0x40 | (ln >>> 4)); else dcw.push(0x40 | (ln >>> 12), (ln >>> 4) & 0xff);
let car = (ln & 0xf) << 4; for (const b of bs) { dcw.push(car | (b >>> 4)); car = (b & 0xf) << 4; } dcw.push(car);
for (let p = 0; dcw.length < cap; p += 1) dcw.push(p & 1 ? 17 : 236);
const gm = (a, b) => { let r = 0; for (let x = a, y = b; y; y >>>= 1) { if (y & 1) r ^= x; x = (x << 1) ^ (x & 128 ? 285 : 0); } return r & 255; };
let gen = [1]; for (let i = 0, rt = 1; i < el; i += 1, rt = gm(rt, 2)) { const nx = new Array(gen.length + 1).fill(0); for (let j = 0; j < gen.length; j += 1) { nx[j] ^= gen[j]; nx[j + 1] ^= gm(gen[j], rt); } gen = nx; }
const blks = [], ebs = []; let off = 0;
for (const [cnt, dl] of [[b1, d1], [b2, d2]]) for (let i = 0; i < cnt; i += 1) {
const blk = dcw.slice(off, (off += dl)), rem = new Array(el).fill(0);
for (const b of blk) { const f = b ^ rem.shift(); rem.push(0); if (f) for (let j = 0; j < el; j += 1) rem[j] ^= gm(gen[j + 1], f); }
blks.push(blk); ebs.push(rem);
}
const st = []; for (let i = 0; i < Math.max(d1, d2); i += 1) for (const b of blks) if (i < b.length) st.push(b[i]); for (let i = 0; i < el; i += 1) for (const e of ebs) st.push(e[i]);
const mod = Array.from({ length: sz }, () => new Uint8Array(sz)), fn = Array.from({ length: sz }, () => new Uint8Array(sz));
const sf = (r, c, v) => { if (r >= 0 && r < sz && c >= 0 && c < sz) { mod[r][c] = v ? 1 : 0; fn[r][c] = 1; } };
for (const [r0, c0] of [[0, 0], [0, sz - 7], [sz - 7, 0]]) for (let dr = -1; dr <= 7; dr += 1) for (let dc = -1; dc <= 7; dc += 1) { const ic = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6; sf(r0 + dr, c0 + dc, ic && (!dr || dr === 6 || !dc || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4))); }
for (const ar of al) for (const ac of al) if (!fn[ar][ac]) for (let dr = -2; dr <= 2; dr += 1) for (let dc = -2; dc <= 2; dc += 1) sf(ar + dr, ac + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
for (let i = 8; i < sz - 8; i += 1) { sf(6, i, !(i & 1)); sf(i, 6, !(i & 1)); }
const fmt = 0x77c4; for (let i = 0; i <= 5; i += 1) { sf(8, i, (fmt >>> (14 - i)) & 1); sf(5 - i, 8, (fmt >>> (5 - i)) & 1); }
sf(8, 7, (fmt >>> 8) & 1); sf(8, 8, (fmt >>> 7) & 1); sf(7, 8, (fmt >>> 6) & 1);
for (let i = 0; i < 8; i += 1) sf(8, sz - 1 - i, (fmt >>> i) & 1); for (let i = 0; i < 7; i += 1) sf(sz - 1 - i, 8, (fmt >>> (14 - i)) & 1); sf(sz - 8, 8, 1);
if (ver >= 7) { let vr = ver << 12; for (let i = 17; i >= 12; i -= 1) if ((vr >>> i) & 1) vr ^= 0x1f25 << (i - 12); const vb = (ver << 12) | vr; for (let i = 0; i < 18; i += 1) { const b = (vb >>> i) & 1, x = (i / 3) | 0, y = sz - 11 + (i % 3); sf(x, y, b); sf(y, x, b); } }
for (let bi = 0, up = true, rt = sz - 1; rt >= 1; rt -= 2, up = !up) {
if (rt === 6) rt = 5;
for (let k0 = 0; k0 < sz; k0 += 1) { const r = up ? sz - 1 - k0 : k0; for (let k = 0; k < 2; k += 1) { const c = rt - k; if (!fn[r][c]) { const bit = bi < st.length * 8 ? (st[bi >>> 3] >>> (7 - (bi & 7))) & 1 : 0; bi += 1; mod[r][c] = bit ^ (((r + c) & 1) === 0 ? 1 : 0); } } }
}
const ns = "http://www.w3.org/2000/svg", mkS = (tg, a) => { const n = doc.createElementNS(ns, tg); for (const [k, v] of Object.entries(a)) n.setAttribute(k, String(v)); return n; };
const dm = sz + 8, dp = []; for (let r = 0; r < sz; r += 1) for (let c = 0; c < sz; c += 1) if (mod[r][c]) dp.push("M" + (c + 4) + "," + (r + 4) + "h1v1h-1z");
const svg = mkS("svg", { viewBox: "0 0 " + dm + " " + dm, width: 200, height: 200, role: "img", "aria-label": tc("qr_aria", "Crypto payment QR code"), "data-qr-size": sz });
svg.append(mkS("rect", { width: dm, height: dm, fill: "#fff" }), mkS("path", { fill: "#000", d: dp.join("") }));
box.appendChild(svg); return true;
}
function wasmHref(rawP, ext) {
const o = win.location.origin, raw = tr(rawP);
if (!o || o === "null" || !raw || /[\\?#]|\.\./.test(raw)) err("WASM path");
const r = new URL(raw, o);
if (r.origin !== o || !/^https?:$/.test(r.protocol) || r.search || r.hash || !r.pathname.endsWith(ext) || !/^\/assets\/v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\/[A-Za-z0-9_-][A-Za-z0-9._-]*$/.test(r.pathname)) err("WASM path");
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
const loadMod = (href, sri) => new Promise((res, rej) => {
const m = doc.head || root, el = m && mkEl("script", { type: "module", integrity: sri.raw, crossorigin: "anonymous" });
if (!el || !("integrity" in el)) return rej(new Error("WASM SRI"));
on(el, "load", () => res()); on(el, "error", () => { try { el.remove(); } catch {} rej(new Error("WASM SRI")); });
sa(el, "src", href); m.appendChild(el);
});
async function loadWasm() {
if (!wasmP) {
wasmP = (async () => {
const jH = wasmHref(wJsP, ".js"), bH = wasmHref(wBinP, ".wasm");
if (new URL(jH).pathname.replace(/\/[^/]+$/, "") !== new URL(bH).pathname.replace(/\/[^/]+$/, "")) err("WASM dir");
const jS = parseSri(wJsI), bS = parseSri(wBinI);
if ((!jS || !bS) && (!devMode || jS || bS)) err("WASM SRI");
if (jS) await loadMod(jH, jS);
const mod = await import(jH), r = await fetch(bH, { credentials: "same-origin", redirect: "error", ...(bS ? { integrity: bS.raw } : {}) });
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
const dPin = tr(rds.sklCheckpointJson) || null, r = await ds.fetchSameOrigin("/.well-known/sovret-skl.json" + storeQ());
if (!r.ok) err("SKL fetch");
const tx = await r.text();
if (pin && dPin && pin !== dPin) w.verify_skl_json(tidHex, tx, dPin);
const ver = jP(w.verify_skl_json(tidHex, tx, pin || dPin));
if (!ver || !Number.isInteger(ver.latest_seq) || ver.latest_seq < 0 || !/^[0-9a-f]{64}$/i.test(ver.latest_entry_hash_hex || "") || !/^[0-9a-f]{64}$/i.test(ver.current_identity_pk_hex || "")) err("SKL fields");
const nx = jS({ seq: ver.latest_seq, entry_hash_hex: ver.latest_entry_hash_hex, identity_ed25519_pk_hex: ver.current_identity_pk_hex });
memCp.set(tidHex, nx); try { win.localStorage?.setItem(sk, nx); } catch {}
return ver;
}
function renderMd(box, md) {
box.replaceChildren();
for (const rl of String(md || "").split(/\r?\n/)) {
const l = rl.trim(); if (!l) continue;
box.appendChild(l.startsWith("### ") ? mkEl("h4", null, l.slice(4)) : /^#{1,2} /.test(l) ? mkEl("h2", null, l.replace(/^#+\s+/, "")) : l.startsWith("> ") ? mkEl("blockquote", null, l.slice(2)) : /^[-*] /.test(l) ? mkEl("p", { class: "sovret-md-bullet" }, "\u2022 " + l.slice(2)) : mkEl("p", null, l));
}
}
on(byId("sovret-generate-strict-id"), "click", async (ev) => {
ev.preventDefault(); const inp = byId("sovret-strict-account-id"), st = byId("sovret-strict-id-status");
try {
const w = await loadWasm(), rb = w.generate_strict_account_id_bytes(); let fmt = "";
try { fmt = td.decode(rb); } finally { w.wipe_bytes(rb); }
if (inp) inp.value = fmt; setTxt(st, tc("strict_id_generated", "Generated."));
} catch (e) { setTxt(st, tc("strict_id_failed", "Failed to generate Strict ID: {error}", { error: String(e) })); }
});
on(byId("sovret-download-strict-id"), "click", (ev) => {
ev.preventDefault(); const v = byId("sovret-strict-account-id")?.value.trim(); if (!v) return;
const u = URL.createObjectURL(new Blob([tc("strict_id_backup_header", "Strict ID") + "\n", v, "\n" + tc("strict_id_backup_note", "Keep offline.") + "\n"], { type: "text/plain;charset=utf-8" })), a = mkEl("a", { href: u });
a.download = "sovret-strict-account-id.txt"; a.click(); win.setTimeout(() => URL.revokeObjectURL(u), 1000);
});
const cForm = byId("sovret-checkout-form");
if (cForm) {
const shipBox = byId("sovret-shipping-options"), payBox = byId("sovret-payment-methods"), sumShip = byId("sovret-summary-shipping"), sumDisc = byId("sovret-summary-discount"), sumTot = byId("sovret-summary-total");
const subBtn = byId("sovret-checkout-submit"), pIn = byId("sovret-promo-input"), pApp = byId("sovret-promo-apply"), pClr = byId("sovret-promo-clear"), pFb = byId("sovret-promo-feedback");
const ccy = (cForm.dataset.currency || "EUR").trim().toUpperCase(), subEl = byId("sovret-summary-subtotal"), taxEl = byId("sovret-summary-tax"), mDig = pInt(cForm.dataset.minorDigits, 2);
const sumTip = byId("sovret-summary-tip"), sumBump = byId("sovret-summary-bump");
let subM = pInt(cForm.dataset.subtotalMinor || subEl?.dataset.minor), shipM = pInt(cForm.dataset.shippingMinor), freeS = false, pCode = "", discM = 0, tipOn = false, tipBps = 0, tipCust = 0, bumpOn = false, bumpM = 0;
const taxM = pInt(cForm.dataset.taxMinor || taxEl?.dataset.minor);
const parseLines = () => { try { return arr(jP(cForm.dataset.linesJson || "[]")); } catch { return []; } };
const promoLines = () => parseLines().filter((l) => l && typeof l === "object" && tr(l.variant_id) && pInt(l.quantity) > 0).map((l) => ({ variant_id: tr(l.variant_id), quantity: pInt(l.quantity) }));
const rf = (name) => {
const esc = CSS.escape(name), df = qs(cForm, '[data-sovret-field="' + esc + '"]'); if (typeof df?.value === "string") return df.value;
const cr = qs(cForm, 'input[type="radio"][name="' + esc + '"]:checked'); if (cr?.value) return cr.value;
const fd = new FormData(cForm).get(name); if (typeof fd === "string" && fd !== "") return fd;
const el = qs(cForm, 'select[name="' + esc + '"], input[name="' + esc + '"]'); return typeof el?.value === "string" ? el.value : "";
};
const isB2b = () => { const ex = lo(cForm.dataset.isB2b || rds.isB2b); return ex === "true" || ex === "1" ? true : ex === "false" || ex === "0" ? false : Boolean(tr(cForm.dataset.b2bCompanyId || rds.b2bCompanyId) || qs(doc, "[data-sovret-ex-vat-toggle]") || rf("buyer_vat_id").trim() || rf("b2b_po_number").trim()); };
const qIn = (sel, n) => qs(cForm, sel + ', input[name="' + n + '"], input[data-sovret-field="' + n + '"]');
const postC = (p, b, ex) => ds.fetchSameOrigin("/api/v1/store/" + p + storeQ(), { method: "POST", headers: { "content-type": "application/json", ...(ex || {}) }, body: jS(b) });
const csrfH = (b) => { const lv = win.SovretLive; if (lv?.customerCsrfHeaders) return lv.customerCsrfHeaders(b); const h = { ...(b || {}) }, c = ds.readCustomerCsrfCookie?.() || ""; if (c) h["X-Sovret-Csrf"] = c; return h; };
const postJ = (p, b, ex) => postC(p, b, csrfH(ex));
function readWaiver() {
const imE = qIn("[data-sovret-eu-waiver-immediate]", "accepted_immediate_performance"), acE = qIn("[data-sovret-eu-waiver-loss]", "acknowledged_loss_of_withdrawal_right"), cbE = !imE && !acE ? qIn("[data-sovret-eu-waiver]", "eu_digital_waiver_accepted") : null;
if (!imE && !acE && !cbE) return null;
const im = Boolean((imE || cbE)?.checked), ac = Boolean((acE || cbE)?.checked);
if ((imE?.hasAttribute("required") && !im) || (acE?.hasAttribute("required") && !ac) || (cbE?.hasAttribute("required") && !im)) err(tc("eu_waiver_required", "EU/UK 14-day"));
if (im !== ac) err(tc("eu_waiver_both", "EU/UK 14-day"));
if (!im) return null;
const ver = tr(imE?.dataset.waiverVersion || acE?.dataset.waiverVersion || cbE?.dataset.waiverVersion || cForm.dataset.euWaiverVersion);
return { accepted_immediate_performance: true, acknowledged_loss_of_withdrawal_right: true, ...(ver ? { waiver_version: ver } : {}) };
}
function readConsents() {
const ks = ["marketing_email_opt_in", "abandoned_cart_opt_in", "ai_personalization_opt_in", "review_magic_link_opt_in", "carrier_data_sharing_opt_in"], out = {}, st = tierName === "strict";
let found = false;
for (const k of ks) { const el = qIn('[data-sovret-consent="' + k + '"], input[name="consents.' + k + '"]', k); if (el) found = true; out[k] = st ? false : Boolean(el?.checked); }
if (!found) return null;
const pv = tr(cForm.dataset.consentPolicyVersion || qs(cForm, "[data-sovret-consent-policy-version]")?.dataset.sovretConsentPolicyVersion);
if (pv) out.policy_version = pv;
return out;
}
const getCtry = () => { const r = rf("destination_country").trim().toUpperCase(); return /^[A-Z]{2}$/.test(r) ? r : "DE"; };
const tipM = () => (!tipOn ? 0 : tipBps > 0 ? Math.round((Math.max(0, subM - discM) * tipBps) / 10000) : tipCust);
const tipSel = () => (!tipOn ? null : tipBps > 0 ? { mode: "preset_bps", bps: tipBps } : tipCust > 0 ? { mode: "custom_minor", amount_minor: tipCust } : null);
const ordTot = () => Math.max(0, subM - discM + (freeS ? 0 : shipM) + taxM + (bumpOn ? bumpM : 0) + tipM()), freeLbl = () => tc("free", "Free");
const setRow = (el, sel, amt, show) => { if (!el) return; const row = el.closest(sel); el.textContent = formatMoney(amt, ccy); if (show) el.hidden = false; if (row) row.hidden = !show; };
function updSum() {
const es = freeS ? 0 : shipM, tm = tipM(), tot = ordTot();
setTxt(sumShip, es === 0 ? freeLbl() : formatMoney(es, ccy));
setRow(sumDisc, "[data-sovret-discount-row]", discM > 0 ? -discM : 0, discM > 0);
setRow(sumBump, "[data-sovret-bump-row]", bumpOn ? bumpM : 0, bumpOn);
setRow(sumTip, "[data-sovret-tip-row]", tm, tm > 0);
setTxt(sumTot, formatMoney(tot, ccy));
if (subBtn) { const sp = qs(subBtn, "[data-sovret-submit-total], #sovret-checkout-submit-total"); if (sp) sp.textContent = formatMoney(tot, ccy); else if (subM > 0 || tot > 0) subBtn.textContent = (subBtn.dataset.baseLabel || tc("complete_order", "Complete Order")) + " \u2014 " + formatMoney(tot, ccy); }
}
const fmtTr = (o) => {
const mn = Number(o.estimated_min_days ?? o.transit_min_days), mx = Number(o.estimated_max_days ?? o.transit_max_days);
if (Number.isFinite(mn) && mn > 0) return Number.isFinite(mx) && mx > mn ? tc("transit_range", "{min}-{max}d", { min: mn, max: mx }) : tc(mn === 1 ? "transit_one" : "transit_many", "{min}d", { min: mn });
return typeof o.transit_label === "string" ? o.transit_label.trim() : "";
};
const optN = (o, fb) => pickI18n(o.name_i18n) || tr(o.name) || tr(o.label) || fb;
async function loadShip() {
if (!shipBox) return; const ls = parseLines(); if (!ls.length) return;
const ctry = getCtry(), prev = qs(shipBox, 'input[name="shipping_option_code"]:checked')?.value || "", emp = (m) => { shipBox.replaceChildren(pMuted(m)); shipM = 0; updSum(); };
try {
const r = await postC("shipping-quotes", { destination_country: ctry, currency: ccy, lines: ls });
if (!r.ok) return emp(extractApiError(await r.json().catch(() => ({})), tc("shipping_load_error", "Shipping error")));
const d = await r.json();
if (subM === 0 && d?.subtotal_minor !== undefined && Number.isFinite(Number(d.subtotal_minor))) subM = Math.max(0, Number(d.subtotal_minor));
if (d?.requires_shipping === false) return emp(tc("digital_no_shipping", "Digital"));
const opts = arr(d?.shipping_options || d?.options);
if (!opts.length) return emp(tc("no_shipping_for", "{country}", { country: ctry }));
shipBox.replaceChildren();
const mi = prev ? opts.findIndex((o) => String(o.option_code || o.code || "") === prev) : -1, si = mi >= 0 ? mi : 0;
opts.forEach((o, i) => {
const cd = String(o.option_code || o.code || "rate-" + i), amt = Math.max(0, Number(o.total_amount_minor ?? o.amount_minor ?? o.price_minor ?? 0) || 0), oc = String(o.currency || ccy).toUpperCase(), tr0 = fmtTr(o), ck = i === si;
const lb = mkEl("label", { class: "sv-radio-card sv-card" }), rd = mkEl("input", { type: "radio", name: "shipping_option_code", value: cd, "data-amount-minor": amt }), bd = mkEl("span", { class: "sv-radio-body" });
rd.checked = ck; bd.appendChild(mkEl("strong", null, optN(o, cd))); if (tr0) bd.appendChild(mkEl("span", { class: "sv-muted" }, tr0));
lb.append(rd, bd, mkEl("span", { class: "sv-radio-price" }, amt === 0 ? freeLbl() : formatMoney(amt, oc))); shipBox.appendChild(lb);
if (ck) shipM = amt;
});
updSum();
} catch {}
}
async function loadPay() {
if (!payBox) return; const ctry = getCtry(), prev = qs(payBox, 'input[name="payment_method_id"]:checked')?.value || "";
try {
const r = await ds.fetchSameOrigin("/api/v1/store/payment-methods" + storeQ({ country: ctry, order_minor: ordTot(), is_b2b: isB2b() ? "true" : "false", locale: getLang() || undefined }));
if (!r.ok) return;
const d = await r.json(), ms = arr(d?.methods); payBox.replaceChildren();
if (!ms.length) return void payBox.appendChild(pMuted(tc("no_payment_for", "{country}", { country: ctry })));
const mi = prev ? ms.findIndex((m) => String(m.id || "") === prev) : -1, si = mi >= 0 ? mi : 0;
ms.forEach((pm, i) => {
const lb = mkEl("label", { class: "sv-radio-card sv-card" }), rd = mkEl("input", { type: "radio", name: "payment_method_id", value: pm.id || "", "data-method-kind": pm.method_kind || undefined }), bd = mkEl("span", { class: "sv-radio-body" });
rd.checked = i === si; bd.appendChild(mkEl("strong", null, pm.display_name || pm.id || tc("payment_method", "Payment Method"))); if (pm.instructions) bd.appendChild(mkEl("span", { class: "sv-muted" }, pm.instructions));
lb.append(rd, bd); payBox.appendChild(lb);
});
} catch {}
}
if (shipBox) {
const ir = qs(shipBox, 'input[name="shipping_option_code"]:checked'); if (ir?.dataset.amountMinor) shipM = pInt(ir.dataset.amountMinor);
on(shipBox, "change", async (ev) => { const rd = ev.target?.closest?.('input[name="shipping_option_code"]'); if (!rd) return; shipM = Math.max(0, pInt(rd.dataset.amountMinor)); updSum(); await loadPay(); });
}
const cEl = qs(cForm, 'select[name="destination_country"], input[name="destination_country"]');
on(cEl, "change", async () => { if (tr(cEl.value).length === 2) { await loadShip(); await loadPay(); } });
for (const el of qsa(cForm, 'input[name="buyer_vat_id"], input[data-sovret-field="buyer_vat_id"], input[name="b2b_po_number"], input[data-sovret-field="b2b_po_number"]')) on(el, "change", () => void loadPay());
if (shipBox || payBox) void (async () => { if (shipBox && !qs(shipBox, 'input[name="shipping_option_code"]')) await loadShip(); if (payBox && !qs(payBox, 'input[name="payment_method_id"]')) await loadPay(); updSum(); })();
async function applyPromo() {
if (!pIn) return; const code = tr(pIn.value).toUpperCase(), sFb = (m, tn) => { if (!pFb) return; pFb.textContent = m; if (tn) pFb.dataset.tone = tn; else ra(pFb, "data-tone"); };
if (!code) return sFb(tc("promo_enter", "Enter code"), "error");
if (pApp) pApp.disabled = true; sFb(tc("promo_checking", "Checking..."));
try {
const r = await postC("promo-preview", { code, subtotal_minor: subM, currency: ccy, lines: promoLines() });
const res = await r.json().catch(() => ({})), dm = Math.max(0, Number(res.discount_minor) || 0), vk = lo(res.value_kind || res.discount_kind);
const isF = res.free_shipping === true || vk === "free_shipping" || (res.valid === true && dm === 0 && /\bfree\s+shipping\b/i.test(String(res.message || "")));
if (r.ok && res.valid !== false && (dm > 0 || isF || res.applied === true)) {
pCode = tr(res.code || code).toUpperCase(); discM = dm; freeS = isF;
sFb(res.message || res.label || (isF && dm === 0 ? tc("promo_free_shipping", "{code}", { code: pCode }) : tc("promo_applied", "{code} (-{amount})", { code: pCode, amount: formatMoney(discM, ccy) })), "success");
if (pClr) pClr.hidden = false; updSum(); await loadPay();
} else { pCode = ""; discM = 0; freeS = false; sFb(res.reason || res.message || extractApiError(res, tc("promo_invalid", "Invalid code")), "error"); if (pClr) pClr.hidden = true; updSum(); }
} catch { sFb(tc("promo_error", "Error"), "error"); } finally { if (pApp) pApp.disabled = false; }
}
on(pApp, "click", (ev) => { ev.preventDefault(); void applyPromo(); });
on(pIn, "keydown", (ev) => { if (ev.key === "Enter") { ev.preventDefault(); void applyPromo(); } });
on(pClr, "click", async (ev) => { ev.preventDefault(); pCode = ""; discM = 0; freeS = false; if (pIn) pIn.value = ""; if (pFb) { pFb.textContent = ""; ra(pFb, "data-tone"); } pClr.hidden = true; updSum(); await loadPay(); });
if (pIn?.dataset.autoApply === "1" && tr(pIn.value)) void applyPromo();
const tipTg = byId("sovret-tip-toggle"), tipCt = byId("sovret-tip-controls"), tipIn = byId("sovret-tip-custom"), tipBs = Array.from(qsa(cForm, "[data-sovret-tip-bps]"));
if (tipTg) {
tipTg.checked = false;
const clrTip = () => { for (const b of tipBs) sa(b, "aria-pressed", "false"); };
on(tipTg, "change", () => { tipOn = Boolean(tipTg.checked); if (tipCt) tipCt.hidden = !tipOn; if (!tipOn) { tipBps = tipCust = 0; clrTip(); if (tipIn) tipIn.value = ""; } updSum(); void loadPay(); });
for (const b of tipBs) on(b, "click", () => { tipBps = pInt(ga(b, "data-sovret-tip-bps")); tipCust = 0; if (tipIn) tipIn.value = ""; for (const x of tipBs) sa(x, "aria-pressed", String(x === b)); updSum(); void loadPay(); });
on(tipIn, "input", () => { tipBps = 0; clrTip(); const v = Number(tr(tipIn.value).replace(",", ".")); tipCust = Number.isFinite(v) && v > 0 ? Math.round(v * 10 ** mDig) : 0; updSum(); });
on(tipIn, "change", () => void loadPay());
}
const bumpBox = byId("sovret-order-bump");
if (bumpBox && cForm.dataset.upsellsEnabled === "1") {
void ds.fetchSameOrigin("/api/v1/store/recommendations" + storeQ({ currency: ccy })).then(async (r) => {
if (!r.ok) return; const ob = (await r.json().catch(() => ({})))?.order_bump;
if (!ob?.variant_id) return;
const reg = Math.max(0, Number(ob.regular_unit_price_minor) || 0), eff = Math.max(0, Number(ob.effective_unit_price_minor ?? reg) || 0);
const ti = pickI18n(ob.title_i18n) || String(ob.sku || ""), hd = pickI18n(ob.headline_i18n) || tc("bump_kicker", "Add-on"), ds0 = pickI18n(ob.description_i18n);
const cb = mkEl("input", { id: "sovret-order-bump-toggle", type: "checkbox", name: "include_order_bump" }), lb = mkEl("label", { class: "sv-optin-label" }), rw = mkEl("div", { class: "sv-bump-row" }), pr = mkEl("span", { class: "sv-bump-price sv-mono", dir: "ltr" });
cb.checked = false; lb.append(cb, mkEl("span", null, tc("bump_checkbox", "{title}", { title: ti })));
if (reg > eff) pr.appendChild(mkEl("s", { class: "sv-compare" }, formatMoney(reg, ccy)));
pr.appendChild(mkEl("strong", null, formatMoney(eff, ccy))); rw.append(lb, pr);
bumpBox.replaceChildren(mkEl("p", { class: "sv-kicker" }, hd), ...(ds0 ? [pMuted(ds0)] : []), rw); bumpBox.hidden = false;
on(cb, "change", () => { bumpOn = Boolean(cb.checked); bumpM = bumpOn ? eff : 0; updSum(); void loadPay(); });
}).catch(() => {});
}
if (tierName !== "strict") {
const abCb = qIn('[data-sovret-consent="abandoned_cart_opt_in"]', "abandoned_cart_opt_in"), emEl = qs(cForm, '[data-sovret-field="email"], input[name="email"]');
if (abCb) {
const syncAb = async () => {
const on0 = Boolean(abCb.checked), em = tr(emEl?.value);
if (on0 && !em.includes("@")) return;
const b = { abandoned_cart_opt_in: on0 };
if (on0 && em) { b.email = em; const p = await win.SovretLive?.fetchAndSolvePow?.("waitlist").catch(() => null); if (p) { b.pow_session_nonce = p.sessionNonce; b.pow_payload_b64 = p.powPayloadB64; } }
await postJ("cart/abandoned-opt-in", b).catch(() => {});
};
on(abCb, "change", syncAb); on(emEl, "change", () => { if (abCb.checked) void syncAb(); });
}
}
on(cForm, "submit", async (ev) => {
ev.preventDefault(); const sEl = byId("sovret-checkout-status"), setSt = (m) => setTxt(sEl, m), sb = subBtn || qs(cForm, "button[type='submit']"), ls = parseLines();
if (!ls.length) return setSt(tc("cart_empty", "Your cart is empty."));
if (sb) sb.disabled = true; setSt(tc("securing", "Securing checkout..."));
try {
const tb = parseTier(tierName), oid = lo(cForm.dataset.orderIdHex);
if (!h32(oid)) err("bad order ID");
const cv = (rf("destination_country") || "DE").trim().toUpperCase(), bo = { destination_country: cv };
for (const f of ["full_name", "middle_name", "email", "street", "postal_code", "city", "state_region", "phone"]) bo[f] = rf(f).trim() || null;
const rb = { order_id: oid, currency: cForm.dataset.currency || undefined, destination_country: cv, lines: ls }, oTok = tr(cForm.dataset.orderIdToken);
if (oTok) rb.order_id_token = oTok; if (pCode) rb.promo_code = pCode;
for (const f of ["shipping_option_code", "payment_method_id", "buyer_vat_id", "b2b_po_number"]) { const v = rf(f).trim(); if (v) rb[f] = v; }
const ew = readWaiver(); if (ew) rb.eu_withdrawal_waiver = ew;
const cs = readConsents(); if (cs) rb.consents = cs;
const tp0 = tipSel(); if (tp0) rb.tip = tp0;
if (bumpOn) rb.include_order_bump = true;
if (tierName === "legacy") Object.assign(rb, bo);
else {
const w = await loadWasm(), skl = await fetchSkl(w), fk = skl.fulfillment || skl.org_master, ak = skl.accounting || skl.org_master;
if (!fk || !ak) err("SKL keys");
const mkO = (k) => [{ recipient_type: 1, key_id_hex: k.key_id_hex, key_version: k.key_version, xwing_public_key_hex: k.xwing_pk_hex }], fRec = mkO(fk), aRec = mkO(ak);
const sIn = byId("sovret-strict-account-id") || qs(cForm, "input[data-sovret-field='strict_account_id'], input[name='strict_account_id']"), sId = tr(sIn ? sIn.value : rf("strict_account_id"));
if (tierName === "strict") {
if (!sId) err(tc("strict_id_required", "Strict ID required"));
const sess = jP(w.derive_strict_session_json(w.validate_strict_account_id(sId), tidHex));
rb.buyer_vault_xwing_pk_hex = sess.xwing_public_key_hex; fRec.push({ recipient_type: 2, key_id_hex: sess.xwing_key_id_hex, key_version: 1, xwing_public_key_hex: sess.xwing_public_key_hex });
} else Object.assign(rb, bo);
const pt = te.encode(jS(bo));
try { rb.encrypted_fulfillment_hex = toHex(w.encrypt_rcenc_xwing(pt, tidHex, oid, 1, tb, 1, jS(fRec))); rb.encrypted_accounting_hex = toHex(w.encrypt_rcenc_xwing(pt, tidHex, oid, 2, tb, 1, jS(aRec))); } finally { w.wipe_bytes(pt); }
}
const live = win.SovretLive; if (typeof live?.fetchAndSolvePow !== "function") err(tc("pow_unavailable", "PoW unavailable"));
async function getQt(pr) {
setSt(tc("queue_verifying", "Verifying queue..."));
const r = await postJ("pow/queue-token", { scope: "checkout", pow_session_nonce: pr.sessionNonce, pow_payload_b64: pr.powPayloadB64 }), j = await r.json().catch(() => ({}));
if (!r.ok || typeof j.queue_token !== "string" || !j.queue_token.trim()) err(extractApiError(j, tc("queue_rejected", "Queue rejected")));
const nb = Number(j.not_before_unix);
if (Number.isFinite(nb) && nb > 0) { const wt = Math.min(15000, Math.max(0, nb * 1000 - Date.now())); if (wt > 0) { setSt(tc("queue_holding", "Holding...")); await new Promise((res) => win.setTimeout(res, wt)); } }
return { qTok: j.queue_token.trim(), sNonce: tr(j.session_nonce || pr.sessionNonce) };
}
let pow = await live.fetchAndSolvePow("checkout"), qTok = typeof pow.queueToken === "string" ? pow.queueToken.trim() : "";
if (!qTok && pow.requireQueueToken === true) { const qt = await getQt(pow); qTok = qt.qTok; if (qt.sNonce) pow = { ...pow, sessionNonce: qt.sNonce }; }
rb.pow_session_nonce = pow.sessionNonce; rb.pow_payload_b64 = pow.powPayloadB64;
const subOnce = async (q) => { if (q) rb.queue_token = q; const r = await postJ("checkout", rb, q ? { "X-Sovret-Queue-Token": q } : null); return { resp: r, j: await r.json().catch(() => ({})) }; };
let { resp, j } = await subOnce(qTok);
if (!resp.ok && !qTok && (resp.status === 429 || resp.status === 403) && (j.require_queue_token === true || lo(j.code || j.error_code) === "queue_token_required" || /queue[\s_-]?token/i.test(extractApiError(j, "")))) {
const rp = await live.fetchAndSolvePow("checkout"), qt = await getQt(rp); qTok = qt.qTok; rb.pow_session_nonce = qt.sNonce || rp.sessionNonce; rb.pow_payload_b64 = rp.powPayloadB64; ({ resp, j } = await subOnce(qTok));
}
if (!resp.ok) err(extractApiError(j, tc("rejected", "Checkout rejected")));
ra(cForm, "data-sovret-dirty"); setTxt(byId("sovret-cart-count"), "0");
try { await postJ("cart/items", { mode: "set", lines: [] }, { Accept: "application/json" }); } catch {}
if (typeof BroadcastChannel !== "undefined") { try { const ch = new BroadcastChannel("sovret-cart-sync:" + slug); ch.postMessage({ type: "cart_updated", cart_version: Date.now() }); ch.close(); } catch {} }
const reqB2b = j.b2b_requires_company_approval === true || lo(j.status) === "awaiting_approval", pTok = tr(j.portal_access_token);
const lm = String(win.location?.pathname || "").match(/^(\/[a-z]{2,3}(?:-[a-z]{4})?(?:-(?:[a-z]{2}|[0-9]{3}))?)\/checkout(?:\/|$)/i);
const pUrl = pTok ? (lm ? lm[1] : "") + "/portal" + storeQ() + "#token=" + encodeURIComponent(pTok) : "";
if (pTok) try { win.sessionStorage?.setItem(tokKey(), pTok); win.sessionStorage?.removeItem?.(LEG_TOK_KEY); } catch {}
const oSt = lo(j.status), paid = /^(?:paid|fulfilled|completed)$/.test(oSt);
const rRed = tr(j.checkout_redirect_url), rPay = tr(j.payment_uri), sRed = rRed ? okRedir(rRed) : null, sPay = rPay ? okPayUri(rPay) : null;
if (!reqB2b && !paid) {
if (rPay && !sPay) err(tc("unsafe_payment_uri", "Blocked unsafe URI"));
if (rRed && !sRed && !sPay) err(tc("unsafe_redirect_url", "Blocked unsafe URL"));
}
const oNum = String(j.order_number || "");
if (reqB2b) {
setSt(tc("b2b_approval_status", "Order {order}", { order: oNum }));
const bn = byId("sovret-b2b-approval-banner"), lk = byId("sovret-b2b-approval-portal-link");
setTxt(byId("sovret-b2b-approval-detail"), tc("b2b_approval_detail", "Order {order}", { order: oNum }));
if (lk && pUrl) sa(lk, "href", pUrl);
if (bn) bn.hidden = false; else if (pUrl) win.location.assign(pUrl);
} else if (!paid && sPay) {
const dCcy = String(j.currency || ccy).toUpperCase(), dMin = Number(j.amount_due_minor);
setSt(tc("crypto_created", "Order {order}", { order: oNum }));
let pnl = byId("sovret-payment-uri-panel");
if (!pnl) { pnl = mkEl("section", { id: "sovret-payment-uri-panel", class: "sv-card", "data-sovret-payment-uri-panel": "true" }); (cForm.parentNode || doc.body).appendChild(pnl); }
pnl.replaceChildren(); pnl.hidden = false;
const bd = mkEl("div", { class: "sv-card-body" }), qrW = mkEl("div", { "data-sovret-payment-qr": "true" }), acts = mkEl("div", { class: "sv-actions" }), sBtn = "sv-btn sv-btn-secondary sv-hit";
bd.append(mkEl("h3", null, tc("complete_payment", "Payment") + (j.payment_method_label ? " \u2014 " + String(j.payment_method_label) : "")), pMuted(tc("order_label", "Order {order}", { order: oNum }) + (Number.isFinite(dMin) && dMin > 0 ? tc("amount_due", " {amount}", { amount: formatMoney(dMin, dCcy) }) : "")));
if (j.payment_instructions) bd.appendChild(pMuted(j.payment_instructions));
renderQr(qrW, sPay);
const cpB = mkEl("button", { type: "button", class: "sv-btn sv-hit", "data-sovret-copy-payment-uri": "true" }, tc("copy_payment_uri", "Copy")), ckB = mkEl("button", { type: "button", class: sBtn, "data-sovret-check-payment-status": "true" }, tc("check_payment", "Check"));
acts.append(cpB, mkEl("a", { class: sBtn, "data-sovret-payment-wallet-link": "true", rel: "noopener noreferrer", href: sPay }, tc("open_wallet", "Wallet")));
if (sRed) acts.appendChild(mkEl("a", { class: sBtn, "data-sovret-hosted-checkout-link": "true", rel: "noopener noreferrer", href: sRed }, tc("open_hosted_invoice", "Invoice")));
acts.appendChild(ckB);
if (pUrl) acts.appendChild(mkEl("a", { class: "sv-btn sv-btn-ghost", "data-sovret-payment-portal-link": "true", href: pUrl }, tc("open_portal", "Portal")));
const pSt = pMuted(tc("awaiting_payment", "Pending..."), { "data-sovret-payment-poll-status": "true", role: "status", "aria-live": "polite" });
bd.append(qrW, mkEl("code", { class: "sv-mono", "data-sovret-payment-uri": "true" }, sPay), acts, pSt); pnl.appendChild(bd);
cpB.onclick = async () => { if (navigator.clipboard?.writeText) { await navigator.clipboard.writeText(sPay); pSt.textContent = tc("payment_uri_copied", "Copied"); } };
if (pTok) {
let pc = 0, pd = false;
const ckP = async (man) => {
if (pd) return; pc += 1;
try {
const pr = await ds.fetchSameOrigin("/api/v1/store/portal/order" + storeQ(), { method: "GET", headers: { "X-Sovret-Portal-Token": pTok } });
if (pr.ok) {
const st = lo((await pr.json().catch(() => ({}))).status);
if (st === "paid" || st === "fulfilled" || st === "completed") { pd = true; pSt.textContent = tc("payment_confirmed", "Confirmed"); if (pUrl) win.location.assign(pUrl); return; }
if (st === "cancelled" || st === "canceled" || st === "payment_failed") { pd = true; pSt.textContent = tc("payment_status", "{status}", { status: t("portal.status." + (st === "canceled" ? "cancelled" : st), st) }); return; }
if (man) pSt.textContent = tc("payment_still_pending", "{status}", { status: t("portal.status." + (st || "pending"), st || "pending") });
}
} catch {}
if (!pd && pc < 90 && !man) win.setTimeout(() => void ckP(false), 4000);
};
ckB.onclick = () => void ckP(true); win.setTimeout(() => void ckP(false), 4000);
}
} else if (!paid && sRed) { setSt(tc("redirecting_payment", "Order {order}", { order: oNum })); win.location.assign(sRed); }
else { setSt(tc("order_placed", "Order {order}", { order: oNum })); if (pUrl) win.location.assign(pUrl); }
} catch (e) { setSt(e.message || e); } finally { if (sb) sb.disabled = false; }
});
const iSub = subBtn || qs(cForm, "button[type='submit']"); if (iSub) iSub.disabled = false;
}
async function unlockPriv(pnl, pwOv, hOv) {
const stEl = qs(pnl, "[data-sovret-unlock-status]"), tgEl = qs(pnl, "[data-sovret-unlocked-body]");
let eHex = tr(pnl.dataset.envelopeHex), vgHex = lo(pnl.dataset.vipGroupIdHex);
const rHex = lo(pnl.dataset.resourceIdHex), am = lo(pnl.dataset.accessMode);
if (!rHex || !tgEl) return;
const rh = hOv !== undefined ? hOv : scrubVip(), useVip = am.includes("vip") && /(?:^#|&)k=/i.test(rh);
const useLi = !useVip && (am === "logged_in_e2ee" || am.includes("logged_in") || am === "vip_rcvip" || Boolean(pnl.dataset.wrappedGroupKeyHex) || (am.includes("vip") && h32(vgHex)));
const setErr = (e) => setTxt(stEl, tc("decrypt_failed", "{error}", { error: String(e.message || e) }));
if (!eHex && useLi && h32(rHex)) {
try {
const r = await ds.fetchSameOrigin("/api/v1/store/blog-private/" + hexUuid(rHex) + storeQ()), bp = await r.json().catch(() => ({}));
if (!r.ok) err(extractApiError(bp, tc("envelope_load_error", "Error")));
eHex = tr(bp.encrypted_post_rcenc_hex || bp.encrypted_envelope_hex);
if (bp.vip_group_id) vgHex = lo(bp.vip_group_id).replace(/-/g, "");
} catch (e) { return setErr(e); }
}
if (!eHex) return;
setTxt(stEl, tc("decrypting_wasm", "..."));
try {
const tb = parseTier(tierName), rv = tr(pnl.dataset.schemaVersion || "1"), sv = /^[0-9]+$/.test(rv) ? pInt(rv) : 0;
if (!Number.isInteger(sv) || sv < 1 || sv > 0xffff || sv === 0x8001) err("bad schema");
const w = await loadWasm(), ct = unhex(eHex); let pt;
if (useVip) pt = w.decrypt_private_product_vip_fragment(ct, tidHex, rHex, tb, sv, vgHex, rh);
else if (useLi) {
const kIn = qs(pnl, "input[data-sovret-field='strict_account_id'], input[name='strict_account_id'], input[data-sovret-field='unlock_password'], #sv-unlock-pw, #sv-blog-pw, input[name='unlock_password']");
const sr = tr(pwOv !== undefined ? pwOv : kIn ? kIn.value : "");
if (!sr) return setTxt(stEl, tc("enter_strict_id_unlock", "Strict ID"));
if (kIn) kIn.value = "";
const cId = w.validate_strict_account_id(sr), cVer = pInt(pnl.dataset.customerKeyVersion, 1);
let wHex = tr(pnl.dataset.wrappedGroupKeyHex);
if (!wHex && h32(vgHex)) {
const r = await ds.fetchSameOrigin("/api/v1/store/vip-groups/" + hexUuid(vgHex) + "/key" + storeQ()), j = await r.json().catch(() => ({}));
if (!r.ok) err(extractApiError(j, tc("vip_key_denied", "Denied")));
wHex = tr(j.wrapped_group_key_rcenc_hex);
}
if (wHex) {
if (!h32(vgHex)) err("bad VIP ID");
const rcv = w.decrypt_rcenc_strict_customer(unhex(wHex), cId, tidHex, vgHex, 4, tb, 0x8001, cVer);
try {
if (rcv.byteLength !== 74 || String.fromCharCode(...rcv.subarray(0, 5)) !== "RCVIP" || rcv[5] !== 1) err("bad RCVIP");
if (toHex(rcv.subarray(6, 22)) !== tidHex || toHex(rcv.subarray(22, 38)) !== vgHex) err("RCVIP mismatch");
const gv = new DataView(rcv.buffer, rcv.byteOffset, rcv.byteLength).getUint32(38, false); if (gv < 1) err("bad RCVIP ver");
const sd = rcv.subarray(42, 74);
pt = typeof w.decrypt_private_product_vip_seed === "function" ? w.decrypt_private_product_vip_seed(ct, tidHex, rHex, tb, sv, vgHex, gv, sd) : w.decrypt_private_product_vip_fragment(ct, tidHex, rHex, tb, sv, vgHex, vipFragSeed(gv, sd, w));
} finally { w.wipe_bytes(rcv); }
} else pt = w.decrypt_rcenc_strict_customer(ct, cId, tidHex, rHex, 4, tb, sv, cVer);
} else {
const pIn = qs(pnl, "input[data-sovret-field='unlock_password'], #sv-unlock-pw, #sv-blog-pw, input[name='unlock_password']"), pw = pwOv !== undefined ? pwOv : pIn ? pIn.value : "";
if (!pw) return setTxt(stEl, tc("enter_password_or_vip", "Password"));
pt = w.decrypt_private_product_password(ct, tidHex, rHex, tb, sv, pw); if (pIn) pIn.value = "";
}
let dec = ""; try { dec = td.decode(pt); } finally { w.wipe_bytes(pt); }
let p = null; try { p = jP(dec); } catch {}
renderMd(tgEl, p && typeof p === "object" ? (p.title ? "# " + String(p.title) + "\n\n" : "") + String(p.body_markdown || p.description_markdown || dec) : dec);
tgEl.hidden = false; setTxt(stEl, tc("decrypted_ok", "Decrypted"));
} catch (e) { setErr(e); }
}
for (const pnl of Array.from(qsa(doc, "[data-sovret-private-unlock]"))) {
const f = qs(pnl, "form");
if (f) { on(f, "submit", (ev) => { ev.preventDefault(); void unlockPriv(pnl); }); const b = qs(f, "button[type='submit']"); if (b) b.disabled = false; }
if (initVip && (pnl.dataset.accessMode || "").toLowerCase().includes("vip")) void unlockPriv(pnl, undefined, initH);
}
})();

/* Sovret Lazy E2EE Checkout, Private/VIP Product & E2EE Blog Client (checkout.js)
 * Public AGPL-3.0 auditable client runtime (ADR-026, ADR-032, ADR-034).
 * Loaded ONLY on /checkout, Private/VIP unlock pages, and Logged-In E2EE Blog pages.
 */
(() => {
  "use strict";

  const doc = document, win = window;
  function stripVipFragmentFromHash(rawHash) {
    const h = String(rawHash || "");
    if (!/(?:^#|&)k=/i.test(h)) return null;
    const hp = new URLSearchParams(h.replace(/^#/, ""));
    let removed = false;
    for (const k of Array.from(hp.keys())) if (k.toLowerCase() === "k") { hp.delete(k); removed = true; }
    if (!removed) return null;
    const rem = hp.toString();
    return rem ? "#" + rem : "";
  }
  function scrubVipHashFromLocation() {
    const curHash = (win.location && win.location.hash) || "", cleaned = stripVipFragmentFromHash(curHash);
    if (cleaned !== null && win.history && typeof win.history.replaceState === "function") {
      try { win.history.replaceState(null, "", (win.location.pathname || "/") + (win.location.search || "") + cleaned); } catch {}
    }
    return curHash;
  }
  const rawLocationHash = scrubVipHashFromLocation();
  const handoffHash = win.SovretLive && typeof win.SovretLive.consumeVipFragment === "function" ? win.SovretLive.consumeVipFragment() : "";
  const initialHash = /(?:^#|&)k=/i.test(rawLocationHash) ? rawLocationHash : handoffHash || "";
  const initialHasVipKey = /(?:^#|&)k=/i.test(initialHash);
  if (typeof win.addEventListener === "function") win.addEventListener("hashchange", () => scrubVipHashFromLocation());

  const ds = win.SovretDatastar;
  if (!ds) return;
  const { t, pickI18n, formatMoney, mkEl, extractApiError, getLang } = ds;
  const tc = (k, fb, v) => t("checkout." + k, fb, v);
  const root = doc.documentElement, rds = root.dataset, byId = (id) => doc.getElementById(id);
  const pMuted = (txt, extra) => mkEl("p", extra ? { class: "sv-muted", ...extra } : { class: "sv-muted" }, txt);

  const LEGACY_PORTAL_TOKEN_KEY = "sovret_portal_token";
  const storeSlug = rds.storeSlug || "", tenantIdHex = (rds.tenantIdHex || "").trim().toLowerCase(), privacyTierName = (rds.privacyTier || "").trim().toLowerCase();
  const wasmJsPath = rds.wasmJsPath || "", wasmBinPath = rds.wasmBinPath || "";
  const wasmJsIntegrity = (rds.wasmJsIntegrity || "").trim(), wasmBinIntegrity = (rds.wasmBinIntegrity || "").trim();
  const isLoopbackHost = (h) => /^(?:127\.0\.0\.1|localhost|\[::1\])$/.test(h || "");
  const sovretDevMode = win.location?.protocol === "http:" && isLoopbackHost(win.location?.hostname) && rds.sovretDevMode === "true";

  let wasmPromise = null;
  const memCheckpoints = new Map();

  function portalTokenStorageKey() {
    if (/^[0-9a-f]{32}$/.test(tenantIdHex)) return "sovret_portal_token:" + tenantIdHex;
    const slug = String(storeSlug || "").trim().toLowerCase();
    if (slug) return "sovret_portal_token:slug:" + slug;
    const host = String(win.location?.host || "").trim().toLowerCase();
    return "sovret_portal_token:" + (host ? "host:" + host : "default");
  }

  function storeQuery(extra) {
    const params = new URLSearchParams();
    if (storeSlug) params.set("store", storeSlug);
    if (extra) for (const [k, v] of Object.entries(extra)) if (v != null && v !== "") params.set(k, String(v));
    const qs = params.toString();
    return qs ? "?" + qs : "";
  }

  function parsePrivacyTier(name) {
    const r = { legacy: 1, enhanced: 2, strict: 3 }[name];
    if (r) return r;
    throw new Error("unknown or missing store privacy tier");
  }

  const bytesToHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  function hexToBytes(hex) {
    const clean = String(hex || "").trim();
    if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) throw new Error("invalid hex input");
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  function hexToUuid(h) {
    const s = String(h || "").trim().toLowerCase();
    return /^[0-9a-f]{32}$/.test(s) ? s.slice(0, 8) + "-" + s.slice(8, 12) + "-" + s.slice(12, 16) + "-" + s.slice(16, 20) + "-" + s.slice(20) : "";
  }
  function validateCheckoutRedirectUrl(raw) {
    const s = String(raw || "").trim();
    if (!s || s.length > 2048 || s.includes("\\") || s.startsWith("//") || /[\u0000-\u001f\u007f]/.test(s)) return null;
    try {
      const u = new URL(s);
      if (u.username || u.password) return null;
      if (u.protocol === "https:") return u.href;
      return sovretDevMode && u.protocol === "http:" && isLoopbackHost(u.hostname) ? u.href : null;
    } catch { return null; }
  }
  function validatePaymentUri(raw) {
    const s = String(raw || "").trim();
    return s && s.length <= 2048 && !/[\s\\\u0000-\u001f\u007f]/.test(s) && /^(?:bitcoin|lightning|monero):[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+$/i.test(s) ? s : null;
  }

  // Single-block BLAKE3 derive_key (<= 64 B) for 16-bit VipInviteFragment checksum.
  const B3_IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const B3_P = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
  const B3_G = [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15], [0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]];

  function blake3Block(cv, msg, flags) {
    const m = new Uint32Array(16);
    const p = new Uint8Array(64);
    p.set(msg.subarray(0, 64));
    for (let i = 0; i < 16; i += 1) m[i] = p[i * 4] | (p[i * 4 + 1] << 8) | (p[i * 4 + 2] << 16) | (p[i * 4 + 3] << 24);
    const s = new Uint32Array([...cv, B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3], 0, 0, msg.length, flags]);
    const rr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
    for (let r = 0; r < 7; r += 1) {
      for (let k = 0; k < 8; k += 1) {
        const [a, b, c, d] = B3_G[k];
        s[a] = (s[a] + s[b] + m[k * 2]) >>> 0;
        s[d] = rr(s[d] ^ s[a], 16);
        s[c] = (s[c] + s[d]) >>> 0;
        s[b] = rr(s[b] ^ s[c], 12);
        s[a] = (s[a] + s[b] + m[k * 2 + 1]) >>> 0;
        s[d] = rr(s[d] ^ s[a], 8);
        s[c] = (s[c] + s[d]) >>> 0;
        s[b] = rr(s[b] ^ s[c], 7);
      }
      if (r < 6) m.set(B3_P.map((j) => m[j]));
    }
    const out = new Uint32Array(8);
    for (let i = 0; i < 8; i += 1) out[i] = (s[i] ^ s[i + 8]) >>> 0;
    p.fill(0);
    m.fill(0);
    s.fill(0);
    return out;
  }

  function buildVipFragmentFromSeed(keyVersion, seedBytes, wasm) {
    const raw = new Uint8Array(39);
    try {
      raw[0] = 1;
      new DataView(raw.buffer).setUint32(1, keyVersion, false);
      raw.set(seedBytes, 5);
      const ctx = blake3Block(B3_IV, new TextEncoder().encode("sovret-v1-vip-fragment-chk"), 43);
      const mat = blake3Block(ctx, raw.subarray(0, 37), 75);
      raw[37] = mat[0] & 0xff;
      raw[38] = (mat[0] >>> 8) & 0xff;
      ctx.fill(0);
      mat.fill(0);
      return "#k=" + btoa(String.fromCharCode(...raw)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    } finally {
      if (wasm && typeof wasm.wipe_bytes === "function") wasm.wipe_bytes(raw);
      else raw.fill(0);
    }
  }

  const QR_T = [
    [7, 1, 19], [10, 1, 34], [15, 1, 55], [20, 1, 80], [26, 1, 108], [18, 2, 68], [20, 2, 78],
    [24, 2, 97], [30, 2, 116], [18, 2, 68, 2, 69], [20, 4, 81], [24, 2, 92, 2, 93], [26, 4, 107], [30, 3, 115, 1, 116],
  ];

  function renderPaymentQrInto(container, paymentUri) {
    container.replaceChildren();
    const bytes = new TextEncoder().encode(String(paymentUri || ""));
    const vi = QR_T.findIndex((s, i) => 4 + (i < 9 ? 8 : 16) + bytes.length * 8 <= (s[1] * s[2] + (s[3] || 0) * (s[4] || 0)) * 8);
    if (vi < 0) return false;
    const ver = vi + 1;
    const [eccLen, b1, d1, b2 = 0, d2 = 0] = QR_T[vi];
    const sz = ver * 4 + 17;
    const align = ver === 1 ? [] : ver < 7 ? [6, sz - 7] : ver < 14 ? [6, (sz - 1) >> 1, sz - 7] : [6, 26, 46, 66];
    const dataCap = b1 * d1 + b2 * d2;

    const dcw = [];
    const len = bytes.length;
    if (ver < 10) dcw.push(0x40 | (len >>> 4));
    else dcw.push(0x40 | (len >>> 12), (len >>> 4) & 0xff);
    let carry = (len & 0xf) << 4;
    for (const b of bytes) {
      dcw.push(carry | (b >>> 4));
      carry = (b & 0xf) << 4;
    }
    dcw.push(carry);
    for (let p = 0; dcw.length < dataCap; p += 1) dcw.push(p & 1 ? 17 : 236);

    const gmul = (a, b) => {
      let r = 0;
      for (let x = a, y = b; y; y >>>= 1) { if (y & 1) r ^= x; x = (x << 1) ^ (x & 128 ? 285 : 0); }
      return r & 255;
    };
    let gen = [1];
    for (let i = 0, rt = 1; i < eccLen; i += 1, rt = gmul(rt, 2)) {
      const nx = new Array(gen.length + 1).fill(0);
      for (let j = 0; j < gen.length; j += 1) { nx[j] ^= gen[j]; nx[j + 1] ^= gmul(gen[j], rt); }
      gen = nx;
    }
    const blks = [];
    const ebs = [];
    let off = 0;
    for (const [cnt, dl] of [[b1, d1], [b2, d2]]) {
      for (let i = 0; i < cnt; i += 1) {
        const blk = dcw.slice(off, (off += dl));
        const rem = new Array(eccLen).fill(0);
        for (const b of blk) {
          const f = b ^ rem.shift();
          rem.push(0);
          if (f) for (let j = 0; j < eccLen; j += 1) rem[j] ^= gmul(gen[j + 1], f);
        }
        blks.push(blk);
        ebs.push(rem);
      }
    }
    const stream = [];
    for (let i = 0; i < Math.max(d1, d2); i += 1) for (const b of blks) if (i < b.length) stream.push(b[i]);
    for (let i = 0; i < eccLen; i += 1) for (const e of ebs) stream.push(e[i]);

    const mod = Array.from({ length: sz }, () => new Uint8Array(sz));
    const fn = Array.from({ length: sz }, () => new Uint8Array(sz));
    const sf = (r, c, v) => { if (r >= 0 && r < sz && c >= 0 && c < sz) { mod[r][c] = v ? 1 : 0; fn[r][c] = 1; } };
    for (const [r0, c0] of [[0, 0], [0, sz - 7], [sz - 7, 0]]) {
      for (let dr = -1; dr <= 7; dr += 1) {
        for (let dc = -1; dc <= 7; dc += 1) {
          const ic = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
          sf(r0 + dr, c0 + dc, ic && (!dr || dr === 6 || !dc || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)));
        }
      }
    }
    for (const ar of align) for (const ac of align) if (!fn[ar][ac]) for (let dr = -2; dr <= 2; dr += 1) for (let dc = -2; dc <= 2; dc += 1) sf(ar + dr, ac + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
    for (let i = 8; i < sz - 8; i += 1) { sf(6, i, !(i & 1)); sf(i, 6, !(i & 1)); }
    const fmt = 0x77c4;
    for (let i = 0; i <= 5; i += 1) { sf(8, i, (fmt >>> (14 - i)) & 1); sf(5 - i, 8, (fmt >>> (5 - i)) & 1); }
    sf(8, 7, (fmt >>> 8) & 1); sf(8, 8, (fmt >>> 7) & 1); sf(7, 8, (fmt >>> 6) & 1);
    for (let i = 0; i < 8; i += 1) sf(8, sz - 1 - i, (fmt >>> i) & 1);
    for (let i = 0; i < 7; i += 1) sf(sz - 1 - i, 8, (fmt >>> (14 - i)) & 1);
    sf(sz - 8, 8, 1);
    if (ver >= 7) {
      let vr = ver << 12;
      for (let i = 17; i >= 12; i -= 1) if ((vr >>> i) & 1) vr ^= 0x1f25 << (i - 12);
      const vb = (ver << 12) | vr;
      for (let i = 0; i < 18; i += 1) { const b = (vb >>> i) & 1, x = (i / 3) | 0, y = sz - 11 + (i % 3); sf(x, y, b); sf(y, x, b); }
    }
    for (let bi = 0, up = true, right = sz - 1; right >= 1; right -= 2, up = !up) {
      if (right === 6) right = 5;
      for (let st = 0; st < sz; st += 1) {
        const r = up ? sz - 1 - st : st;
        for (let k = 0; k < 2; k += 1) {
          const c = right - k;
          if (!fn[r][c]) {
            const bit = bi < stream.length * 8 ? (stream[bi >>> 3] >>> (7 - (bi & 7))) & 1 : 0;
            bi += 1;
            mod[r][c] = bit ^ (((r + c) & 1) === 0 ? 1 : 0);
          }
        }
      }
    }

    const ns = "http://www.w3.org/2000/svg";
    const mkS = (t, a) => {
      const n = document.createElementNS(ns, t);
      for (const [k, v] of Object.entries(a)) n.setAttribute(k, String(v));
      return n;
    };
    const dim = sz + 8;
    const d = [];
    for (let r = 0; r < sz; r += 1) for (let c = 0; c < sz; c += 1) if (mod[r][c]) d.push("M" + (c + 4) + "," + (r + 4) + "h1v1h-1z");
    const svg = mkS("svg", { viewBox: "0 0 " + dim + " " + dim, width: 200, height: 200, role: "img", "aria-label": tc("qr_aria", "Crypto payment QR code"), "data-qr-size": sz });
    svg.append(mkS("rect", { width: dim, height: dim, fill: "#fff" }), mkS("path", { fill: "#000", d: d.join("") }));
    container.appendChild(svg);
    return true;
  }

  function resolveWasmAssetHref(rawPath, expectedExt) {
    const origin = win.location.origin, raw = String(rawPath || "").trim();
    if (!origin || origin === "null") throw new Error("opaque origin rejected for WASM loader");
    if (!raw || /[\\?#]|\.\./.test(raw)) throw new Error("missing or invalid pinned WASM asset path");
    const r = new URL(raw, origin);
    if (r.origin !== origin || !/^https?:$/.test(r.protocol) || r.search || r.hash || !r.pathname.endsWith(expectedExt) || !/^\/assets\/v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\/[A-Za-z0-9_-][A-Za-z0-9._-]*$/.test(r.pathname)) {
      throw new Error("cross-origin or unpinned WASM module rejected");
    }
    return r.href;
  }

  function parseSriIntegrity(rawIntegrity, label) {
    const raw = String(rawIntegrity || "").trim();
    if (!raw) return null;
    const m = raw.match(/^(sha384|sha256)-([A-Za-z0-9+/]+=*)$/);
    if (!m) throw new Error("invalid WASM SRI format (" + label + ")");
    let bin;
    try { bin = atob(m[2]); } catch { throw new Error("invalid WASM SRI base64 (" + label + ")"); }
    if (bin.length !== (m[1] === "sha384" ? 48 : 32)) throw new Error("invalid WASM SRI length (" + label + ")");
    return { raw, alg: m[1] === "sha384" ? "SHA-384" : "SHA-256", expected: Uint8Array.from(bin, (c) => c.charCodeAt(0)) };
  }

  async function verifySubresourceIntegrity(arrayBuf, sri, label) {
    if (typeof win.crypto?.subtle?.digest !== "function") throw new Error("WebCrypto unavailable for WASM SRI (" + label + ")");
    const actual = new Uint8Array(await win.crypto.subtle.digest(sri.alg, arrayBuf));
    let diff = actual.length ^ sri.expected.length;
    for (let i = 0; i < actual.length; i += 1) diff |= actual[i] ^ sri.expected[i];
    if (diff !== 0) throw new Error("WASM SRI mismatch (" + label + ")");
  }

  const loadMod = (href, sri) => new Promise((res, rej) => {
    const m = doc.head || doc.documentElement, el = m && mkEl("script", { type: "module", integrity: sri.raw, crossorigin: "anonymous" });
    if (!el || !("integrity" in el)) return rej(new Error("script SRI unsupported"));
    el.addEventListener("load", () => res(), { once: true });
    el.addEventListener("error", () => { try { el.remove(); } catch {} rej(new Error("WASM JS SRI failed")); }, { once: true });
    el.setAttribute("src", href); m.appendChild(el);
  });

  async function loadCryptoWasm() {
    if (!wasmPromise) {
      wasmPromise = (async () => {
        const jsHref = resolveWasmAssetHref(wasmJsPath, ".js"), binHref = resolveWasmAssetHref(wasmBinPath, ".wasm");
        if (new URL(jsHref).pathname.replace(/\/[^/]+$/, "") !== new URL(binHref).pathname.replace(/\/[^/]+$/, "")) throw new Error("WASM release dir mismatch");
        const jsSri = parseSriIntegrity(wasmJsIntegrity, "wasm-js"), binSri = parseSriIntegrity(wasmBinIntegrity, "wasm-bin");
        if ((!jsSri || !binSri) && (!sovretDevMode || jsSri || binSri)) throw new Error("missing WASM SRI hash");
        if (jsSri) await loadMod(jsHref, jsSri);
        const mod = await import(jsHref);
        const r = await fetch(binHref, { credentials: "same-origin", redirect: "error", ...(binSri ? { integrity: binSri.raw } : {}) });
        if (!r.ok) throw new Error("WASM binary fetch failed (" + r.status + ")");
        const b = await r.arrayBuffer();
        if (binSri) await verifySubresourceIntegrity(b, binSri, "wasm-bin");
        await mod.default({ module_or_path: b });
        return mod;
      })().catch((err) => { wasmPromise = null; throw err; });
    }
    return wasmPromise;
  }

  async function fetchVerifiedStoreKeys(wasm) {
    if (!/^[0-9a-f]{32}$/.test(tenantIdHex)) throw new Error("invalid 32-hex store tenant ID");
    const storageKey = "sovret_skl_checkpoint:" + tenantIdHex;
    let storedPin = memCheckpoints.get(tenantIdHex) || null;
    try { const v = win.localStorage?.getItem(storageKey); if (v) storedPin = v; } catch {}
    const datasetPin = String(rds.sklCheckpointJson || "").trim() || null;
    const resp = await ds.fetchSameOrigin("/.well-known/sovret-skl.json" + storeQuery());
    if (!resp.ok) throw new Error("failed to fetch store SKL");
    const sklText = await resp.text();
    if (storedPin && datasetPin && storedPin !== datasetPin) wasm.verify_skl_json(tenantIdHex, sklText, datasetPin);
    const verified = JSON.parse(wasm.verify_skl_json(tenantIdHex, sklText, storedPin || datasetPin));
    if (!verified || !Number.isInteger(verified.latest_seq) || verified.latest_seq < 0 || !/^[0-9a-f]{64}$/i.test(verified.latest_entry_hash_hex || "") || !/^[0-9a-f]{64}$/i.test(verified.current_identity_pk_hex || "")) {
      throw new Error("verified SKL missing checkpoint fields");
    }
    const nextPin = JSON.stringify({ seq: verified.latest_seq, entry_hash_hex: verified.latest_entry_hash_hex, identity_ed25519_pk_hex: verified.current_identity_pk_hex });
    memCheckpoints.set(tenantIdHex, nextPin);
    try { win.localStorage?.setItem(storageKey, nextPin); } catch {}
    return verified;
  }

  function renderSafeMarkdownInto(container, markdownText) {
    container.replaceChildren();
    for (const rawLine of String(markdownText || "").split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      container.appendChild(line.startsWith("### ") ? mkEl("h4", null, line.slice(4)) : line.startsWith("## ") || line.startsWith("# ") ? mkEl("h2", null, line.replace(/^#+\s+/, "")) : line.startsWith("> ") ? mkEl("blockquote", null, line.slice(2)) : line.startsWith("- ") || line.startsWith("* ") ? mkEl("p", { class: "sovret-md-bullet" }, "\u2022 " + line.slice(2)) : mkEl("p", null, line));
    }
  }

  const genStrictBtn = byId("sovret-generate-strict-id");
  if (genStrictBtn) {
    genStrictBtn.addEventListener("click", async (ev) => {
      ev.preventDefault();
      const input = byId("sovret-strict-account-id"), status = byId("sovret-strict-id-status");
      try {
        const wasm = await loadCryptoWasm(), rawBytes = wasm.generate_strict_account_id_bytes();
        let formatted = "";
        try { formatted = new TextDecoder("utf-8", { fatal: true }).decode(rawBytes); } finally { wasm.wipe_bytes(rawBytes); }
        if (input) input.value = formatted;
        if (status) status.textContent = tc("strict_id_generated", "Generated fresh 128-bit Crockford Account ID. Save it now.");
      } catch (err) { if (status) status.textContent = tc("strict_id_failed", "Failed to generate Strict ID: {error}", { error: String(err) }); }
    });
  }

  const downloadStrictBtn = byId("sovret-download-strict-id");
  if (downloadStrictBtn) {
    downloadStrictBtn.addEventListener("click", (ev) => {
      ev.preventDefault();
      const input = byId("sovret-strict-account-id");
      if (!input || !input.value.trim()) return;
      const url = URL.createObjectURL(new Blob([tc("strict_id_backup_header", "Sovret Strict Account ID") + "\n", input.value.trim(), "\n" + tc("strict_id_backup_note", "Keep offline and private.") + "\n"], { type: "text/plain;charset=utf-8" }));
      const a = mkEl("a", { href: url }); a.download = "sovret-strict-account-id.txt"; a.click();
      win.setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }

  const checkoutForm = byId("sovret-checkout-form");
  if (checkoutForm) {
    const shipBox = byId("sovret-shipping-options"), payBox = byId("sovret-payment-methods");
    const sumShip = byId("sovret-summary-shipping"), sumDisc = byId("sovret-summary-discount"), sumTot = byId("sovret-summary-total");
    const subBtn = byId("sovret-checkout-submit"), promoIn = byId("sovret-promo-input"), promoApply = byId("sovret-promo-apply"), promoClear = byId("sovret-promo-clear"), promoFb = byId("sovret-promo-feedback");
    const currency = (checkoutForm.dataset.currency || "EUR").trim().toUpperCase(), subEl = byId("sovret-summary-subtotal"), taxEl = byId("sovret-summary-tax");
    let subMinor = Number.parseInt(checkoutForm.dataset.subtotalMinor || subEl?.dataset.minor || "0", 10) || 0;
    const taxMinor = Number.parseInt(checkoutForm.dataset.taxMinor || taxEl?.dataset.minor || "0", 10) || 0;
    let shipMinor = Number.parseInt(checkoutForm.dataset.shippingMinor || "0", 10) || 0, freeShip = false, promoCode = "", discMinor = 0;

    const parseLines = () => { try { const p = JSON.parse(checkoutForm.dataset.linesJson || "[]"); return Array.isArray(p) ? p : []; } catch { return []; } };
    const promoLines = () => parseLines().filter((l) => l && typeof l === "object" && String(l.variant_id || "").trim() && Number.parseInt(String(l.quantity ?? ""), 10) > 0).map((l) => ({ variant_id: String(l.variant_id).trim(), quantity: Number.parseInt(String(l.quantity), 10) }));
    function isB2b() {
      const ex = String(checkoutForm.dataset.isB2b || rds.isB2b || "").trim().toLowerCase();
      if (ex === "true" || ex === "1") return true;
      if (ex === "false" || ex === "0") return false;
      return Boolean(String(checkoutForm.dataset.b2bCompanyId || rds.b2bCompanyId || "").trim() || doc.querySelector("[data-sovret-ex-vat-toggle]") || readField("buyer_vat_id").trim() || readField("b2b_po_number").trim());
    }
    const qIn = (extraSel, name) => checkoutForm.querySelector(extraSel + ', input[name="' + name + '"], input[data-sovret-field="' + name + '"]');
    function readWaiver() {
      const immEl = qIn("[data-sovret-eu-waiver-immediate]", "accepted_immediate_performance"), ackEl = qIn("[data-sovret-eu-waiver-loss]", "acknowledged_loss_of_withdrawal_right");
      const combEl = !immEl && !ackEl ? qIn("[data-sovret-eu-waiver]", "eu_digital_waiver_accepted") : null;
      if (!immEl && !ackEl && !combEl) return null;
      const imm = Boolean((immEl || combEl)?.checked), ack = Boolean((ackEl || combEl)?.checked);
      if ((immEl?.hasAttribute("required") && !imm) || (ackEl?.hasAttribute("required") && !ack) || (combEl?.hasAttribute("required") && !imm)) {
        throw new Error(tc("eu_waiver_required", "Please accept the EU/UK 14-day digital withdrawal waiver to continue."));
      }
      if (imm !== ack) throw new Error(tc("eu_waiver_both", "Both EU/UK digital withdrawal waiver acknowledgements are required."));
      if (!imm) return null;
      const ver = String(immEl?.dataset.waiverVersion || ackEl?.dataset.waiverVersion || combEl?.dataset.waiverVersion || checkoutForm.dataset.euWaiverVersion || "").trim();
      return { accepted_immediate_performance: true, acknowledged_loss_of_withdrawal_right: true, ...(ver ? { waiver_version: ver } : {}) };
    }
    function readConsents() {
      const keys = ["marketing_email_opt_in", "abandoned_cart_opt_in", "ai_personalization_opt_in", "review_magic_link_opt_in", "carrier_data_sharing_opt_in"];
      let found = false;
      const out = {}, isStrict = privacyTierName === "strict";
      for (const k of keys) { const el = qIn('[data-sovret-consent="' + k + '"], input[name="consents.' + k + '"]', k); if (el) found = true; out[k] = isStrict ? false : Boolean(el?.checked); }
      if (!found) return null;
      const pv = String(checkoutForm.dataset.consentPolicyVersion || checkoutForm.querySelector("[data-sovret-consent-policy-version]")?.dataset.sovretConsentPolicyVersion || "").trim();
      if (pv) out.policy_version = pv;
      return out;
    }
    function readField(name) {
      const esc = CSS.escape(name);
      const df = checkoutForm.querySelector('[data-sovret-field="' + esc + '"]');
      if (df && typeof df.value === "string") return df.value;
      const cr = checkoutForm.querySelector('input[type="radio"][name="' + esc + '"]:checked');
      if (cr?.value) return cr.value;
      const fromFd = new FormData(checkoutForm).get(name);
      if (typeof fromFd === "string" && fromFd !== "") return fromFd;
      const el = checkoutForm.querySelector('select[name="' + esc + '"], input[name="' + esc + '"]');
      return el && typeof el.value === "string" ? el.value : "";
    }
    const getCountry = () => { const r = readField("destination_country").trim().toUpperCase(); return /^[A-Z]{2}$/.test(r) ? r : "DE"; };
    const orderTotal = () => Math.max(0, subMinor - discMinor + (freeShip ? 0 : shipMinor) + taxMinor);
    const freeLabel = () => tc("free", "Free");
    function updateSummary() {
      const effShip = freeShip ? 0 : shipMinor, tot = orderTotal();
      if (sumShip) sumShip.textContent = effShip === 0 ? freeLabel() : formatMoney(effShip, currency);
      if (sumDisc) {
        const row = sumDisc.closest("[data-sovret-discount-row]");
        sumDisc.textContent = discMinor > 0 ? formatMoney(-discMinor, currency) : formatMoney(0, currency);
        if (discMinor > 0) sumDisc.hidden = false;
        if (row) row.hidden = discMinor <= 0;
      }
      if (sumTot) sumTot.textContent = formatMoney(tot, currency);
      if (subBtn) {
        const span = subBtn.querySelector("[data-sovret-submit-total], #sovret-checkout-submit-total");
        if (span) span.textContent = formatMoney(tot, currency);
        else if (subMinor > 0 || tot > 0) subBtn.textContent = (subBtn.dataset.baseLabel || tc("complete_order", "Complete Order")) + " \u2014 " + formatMoney(tot, currency);
      }
    }
    function fmtTransit(opt) {
      const minD = Number(opt.estimated_min_days ?? opt.transit_min_days), maxD = Number(opt.estimated_max_days ?? opt.transit_max_days);
      if (Number.isFinite(minD) && minD > 0) {
        return Number.isFinite(maxD) && maxD > minD ? tc("transit_range", "{min}\u2013{max} business days", { min: minD, max: maxD }) : minD === 1 ? tc("transit_one", "{min} business day", { min: minD }) : tc("transit_many", "{min} business days", { min: minD });
      }
      return typeof opt.transit_label === "string" ? opt.transit_label.trim() : "";
    }
    const optName = (opt, fb) => pickI18n(opt.name_i18n) || (typeof opt.name === "string" && opt.name.trim()) || (typeof opt.label === "string" && opt.label.trim()) || fb;
    async function loadShip() {
      if (!shipBox) return;
      const lines = parseLines();
      if (!lines.length) return;
      const country = getCountry(), prevCode = shipBox.querySelector('input[name="shipping_option_code"]:checked')?.value || "";
      const emptyShip = (msg) => { shipBox.replaceChildren(pMuted(msg)); shipMinor = 0; updateSummary(); };
      try {
        const resp = await ds.fetchSameOrigin("/api/v1/store/shipping-quotes" + storeQuery(), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ destination_country: country, currency, lines }) });
        if (!resp.ok) { emptyShip(extractApiError(await resp.json().catch(() => ({})), tc("shipping_load_error", "Could not load shipping options."))); return; }
        const data = await resp.json();
        if (subMinor === 0 && data?.subtotal_minor !== undefined && Number.isFinite(Number(data.subtotal_minor))) subMinor = Math.max(0, Number(data.subtotal_minor));
        if (data?.requires_shipping === false) { emptyShip(tc("digital_no_shipping", "Digital delivery \u2014 no shipping required.")); return; }
        const opts = Array.isArray(data?.shipping_options) ? data.shipping_options : Array.isArray(data?.options) ? data.options : [];
        if (!opts.length) { emptyShip(tc("no_shipping_for", "No shipping options available for {country}.", { country })); return; }
        shipBox.replaceChildren();
        const matchIdx = prevCode ? opts.findIndex((o) => String(o.option_code || o.code || "") === prevCode) : -1, selIdx = matchIdx >= 0 ? matchIdx : 0;
        opts.forEach((opt, idx) => {
          const code = String(opt.option_code || opt.code || "rate-" + idx), amt = Math.max(0, Number(opt.total_amount_minor ?? opt.amount_minor ?? opt.price_minor ?? 0) || 0);
          const optCur = String(opt.currency || currency).toUpperCase(), transit = fmtTransit(opt), isChk = idx === selIdx;
          const label = mkEl("label", { class: "sv-radio-card sv-card" }), radio = mkEl("input", { type: "radio", name: "shipping_option_code", value: code, "data-amount-minor": amt }), body = mkEl("span", { class: "sv-radio-body" });
          radio.checked = isChk;
          body.appendChild(mkEl("strong", null, optName(opt, code)));
          if (transit) body.appendChild(mkEl("span", { class: "sv-muted" }, transit));
          label.append(radio, body, mkEl("span", { class: "sv-radio-price" }, amt === 0 ? freeLabel() : formatMoney(amt, optCur)));
          shipBox.appendChild(label);
          if (isChk) shipMinor = amt;
        });
        updateSummary();
      } catch {}
    }
    async function loadPay() {
      if (!payBox) return;
      const country = getCountry(), prevId = payBox.querySelector('input[name="payment_method_id"]:checked')?.value || "";
      try {
        const resp = await ds.fetchSameOrigin("/api/v1/store/payment-methods" + storeQuery({ country, order_minor: orderTotal(), is_b2b: isB2b() ? "true" : "false", locale: getLang() || undefined }));
        if (!resp.ok) return;
        const data = await resp.json(), methods = Array.isArray(data?.methods) ? data.methods : [];
        payBox.replaceChildren();
        if (!methods.length) { payBox.appendChild(pMuted(tc("no_payment_for", "No eligible payment methods for {country}.", { country }))); return; }
        const matchIdx = prevId ? methods.findIndex((m) => String(m.id || "") === prevId) : -1, selIdx = matchIdx >= 0 ? matchIdx : 0;
        methods.forEach((pm, idx) => {
          const label = mkEl("label", { class: "sv-radio-card sv-card" }), radio = mkEl("input", { type: "radio", name: "payment_method_id", value: pm.id || "", "data-method-kind": pm.method_kind || undefined }), body = mkEl("span", { class: "sv-radio-body" });
          radio.checked = idx === selIdx;
          body.appendChild(mkEl("strong", null, pm.display_name || pm.id || tc("payment_method", "Payment Method")));
          if (pm.instructions) body.appendChild(mkEl("span", { class: "sv-muted" }, pm.instructions));
          label.append(radio, body); payBox.appendChild(label);
        });
      } catch {}
    }
    if (shipBox) {
      const initR = shipBox.querySelector('input[name="shipping_option_code"]:checked');
      if (initR?.dataset.amountMinor) shipMinor = Number.parseInt(initR.dataset.amountMinor, 10) || 0;
      shipBox.addEventListener("change", async (ev) => {
        const radio = ev.target?.closest?.('input[name="shipping_option_code"]');
        if (!radio) return;
        shipMinor = Math.max(0, Number.parseInt(radio.dataset.amountMinor || "0", 10) || 0);
        updateSummary(); await loadPay();
      });
    }
    const ctryEl = checkoutForm.querySelector('select[name="destination_country"], input[name="destination_country"]');
    if (ctryEl) ctryEl.addEventListener("change", async () => { if (String(ctryEl.value || "").trim().length === 2) { await loadShip(); await loadPay(); } });
    for (const el of checkoutForm.querySelectorAll('input[name="buyer_vat_id"], input[data-sovret-field="buyer_vat_id"], input[name="b2b_po_number"], input[data-sovret-field="b2b_po_number"]')) el.addEventListener("change", () => void loadPay());
    if (shipBox || payBox) {
      void (async () => {
        if (shipBox && !shipBox.querySelector('input[name="shipping_option_code"]')) await loadShip();
        if (payBox && !payBox.querySelector('input[name="payment_method_id"]')) await loadPay();
        updateSummary();
      })();
    }
    async function applyPromo() {
      if (!promoIn) return;
      const code = promoIn.value.trim().toUpperCase();
      const setFb = (msg, tone) => { if (!promoFb) return; promoFb.textContent = msg; if (tone) promoFb.dataset.tone = tone; else promoFb.removeAttribute("data-tone"); };
      if (!code) { setFb(tc("promo_enter", "Enter a promo code."), "error"); return; }
      if (promoApply) promoApply.disabled = true;
      setFb(tc("promo_checking", "Checking code..."));
      try {
        const resp = await ds.fetchSameOrigin("/api/v1/store/promo-preview" + storeQuery(), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code, subtotal_minor: subMinor, currency, lines: promoLines() }) });
        const res = await resp.json().catch(() => ({})), dm = Math.max(0, Number(res.discount_minor) || 0);
        const valKind = String(res.value_kind || res.discount_kind || "").trim().toLowerCase();
        const isFree = res.free_shipping === true || valKind === "free_shipping" || (res.valid === true && dm === 0 && /\bfree\s+shipping\b/i.test(String(res.message || "")));
        if (resp.ok && res.valid !== false && (dm > 0 || isFree || res.applied === true)) {
          promoCode = String(res.code || code).trim().toUpperCase(); discMinor = dm; freeShip = isFree;
          setFb(res.message || res.label || (isFree && dm === 0 ? tc("promo_free_shipping", "Code {code} applied (free shipping).", { code: promoCode }) : tc("promo_applied", "Code {code} applied (-{amount}).", { code: promoCode, amount: formatMoney(discMinor, currency) })), "success");
          if (promoClear) promoClear.hidden = false;
          updateSummary(); await loadPay();
        } else {
          promoCode = ""; discMinor = 0; freeShip = false;
          setFb(res.reason || res.message || extractApiError(res, tc("promo_invalid", "Promo code is not valid for this order.")), "error");
          if (promoClear) promoClear.hidden = true;
          updateSummary();
        }
      } catch { setFb(tc("promo_error", "Could not verify promo code right now."), "error"); }
      finally { if (promoApply) promoApply.disabled = false; }
    }
    if (promoApply) promoApply.addEventListener("click", (ev) => { ev.preventDefault(); void applyPromo(); });
    if (promoIn) promoIn.addEventListener("keydown", (ev) => { if (ev.key === "Enter") { ev.preventDefault(); void applyPromo(); } });
    if (promoClear) {
      promoClear.addEventListener("click", async (ev) => {
        ev.preventDefault(); promoCode = ""; discMinor = 0; freeShip = false;
        if (promoIn) promoIn.value = "";
        if (promoFb) { promoFb.textContent = ""; promoFb.removeAttribute("data-tone"); }
        promoClear.hidden = true; updateSummary(); await loadPay();
      });
    }
    checkoutForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const sEl = byId("sovret-checkout-status"), setSt = (m) => { if (sEl) sEl.textContent = m; };
      const submitBtn = subBtn || checkoutForm.querySelector("button[type='submit']"), lines = parseLines();
      if (!lines.length) { setSt(tc("cart_empty", "Your cart is empty.")); return; }
      if (submitBtn) submitBtn.disabled = true;
      setSt(tc("securing", "Securing checkout..."));
      try {
        const tierByte = parsePrivacyTier(privacyTierName), orderIdHex = String(checkoutForm.dataset.orderIdHex || "").trim().toLowerCase();
        if (!/^[0-9a-f]{32}$/.test(orderIdHex)) throw new Error("missing or invalid 32-hex checkout order ID");
        const countryVal = (readField("destination_country") || "DE").trim().toUpperCase(), buyerObj = { destination_country: countryVal };
        for (const f of ["full_name", "middle_name", "email", "street", "postal_code", "city", "state_region", "phone"]) buyerObj[f] = readField(f).trim() || null;
        const reqBody = { order_id: orderIdHex, currency: checkoutForm.dataset.currency || undefined, destination_country: countryVal, lines };
        const orderIdToken = String(checkoutForm.dataset.orderIdToken || "").trim();
        if (orderIdToken) reqBody.order_id_token = orderIdToken;
        if (promoCode) reqBody.promo_code = promoCode;
        for (const f of ["shipping_option_code", "payment_method_id", "buyer_vat_id", "b2b_po_number"]) { const v = readField(f).trim(); if (v) reqBody[f] = v; }
        const euWaiver = readWaiver(); if (euWaiver) reqBody.eu_withdrawal_waiver = euWaiver;
        const consents = readConsents(); if (consents) reqBody.consents = consents;
        if (privacyTierName === "legacy") Object.assign(reqBody, buyerObj);
        else {
          const wasm = await loadCryptoWasm(), skl = await fetchVerifiedStoreKeys(wasm), fulfKey = skl.fulfillment || skl.org_master, acctKey = skl.accounting || skl.org_master;
          if (!fulfKey || !acctKey) throw new Error("store SKL missing active X-Wing encryption keys");
          const mkOrg = (k) => [{ recipient_type: 1, key_id_hex: k.key_id_hex, key_version: k.key_version, xwing_public_key_hex: k.xwing_pk_hex }];
          const fulfRec = mkOrg(fulfKey), acctRec = mkOrg(acctKey);
          const strictEl = byId("sovret-strict-account-id") || checkoutForm.querySelector("input[data-sovret-field='strict_account_id'], input[name='strict_account_id']");
          const strictId = String((strictEl ? strictEl.value : readField("strict_account_id")) || "").trim();
          if (privacyTierName === "strict") {
            if (!strictId) throw new Error(tc("strict_id_required", "Strict checkout requires a 28-char Crockford Account ID"));
            const sess = JSON.parse(wasm.derive_strict_session_json(wasm.validate_strict_account_id(strictId), tenantIdHex));
            reqBody.buyer_vault_xwing_pk_hex = sess.xwing_public_key_hex;
            fulfRec.push({ recipient_type: 2, key_id_hex: sess.xwing_key_id_hex, key_version: 1, xwing_public_key_hex: sess.xwing_public_key_hex });
          } else Object.assign(reqBody, buyerObj);
          const ptBytes = new TextEncoder().encode(JSON.stringify(buyerObj));
          try {
            reqBody.encrypted_fulfillment_hex = bytesToHex(wasm.encrypt_rcenc_xwing(ptBytes, tenantIdHex, orderIdHex, 1, tierByte, 1, JSON.stringify(fulfRec)));
            reqBody.encrypted_accounting_hex = bytesToHex(wasm.encrypt_rcenc_xwing(ptBytes, tenantIdHex, orderIdHex, 2, tierByte, 1, JSON.stringify(acctRec)));
          } finally { wasm.wipe_bytes(ptBytes); }
        }
        const liveApi = win.SovretLive;
        if (typeof liveApi?.fetchAndSolvePow !== "function") throw new Error(tc("pow_unavailable", "Checkout anti-bot verification runtime unavailable"));
        const csrfHdrs = (base) => {
          if (typeof liveApi.customerCsrfHeaders === "function") return liveApi.customerCsrfHeaders(base);
          const h = { ...(base || {}) }, c = ds.readCustomerCsrfCookie?.() || "";
          if (c) h["X-Sovret-Csrf"] = c;
          return h;
        };
        const postJson = (path, body, extraHdrs) =>
          ds.fetchSameOrigin(path + storeQuery(), { method: "POST", headers: csrfHdrs({ "content-type": "application/json", ...(extraHdrs || {}) }), body: JSON.stringify(body) });
        async function getQueueTok(powRes) {
          setSt(tc("queue_verifying", "Verifying traffic queue admission..."));
          const r = await postJson("/api/v1/store/pow/queue-token", { scope: "checkout", pow_session_nonce: powRes.sessionNonce, pow_payload_b64: powRes.powPayloadB64 });
          const j = await r.json().catch(() => ({}));
          if (!r.ok || typeof j.queue_token !== "string" || !j.queue_token.trim()) throw new Error(extractApiError(j, tc("queue_rejected", "Queue admission token rejected")));
          const nb = Number(j.not_before_unix);
          if (Number.isFinite(nb) && nb > 0) {
            const w = Math.min(15000, Math.max(0, nb * 1000 - Date.now()));
            if (w > 0) { setSt(tc("queue_holding", "High traffic queue \u2014 holding briefly...")); await new Promise((res) => win.setTimeout(res, w)); }
          }
          return { queueToken: j.queue_token.trim(), sessionNonce: String(j.session_nonce || powRes.sessionNonce || "").trim() };
        }
        let pow = await liveApi.fetchAndSolvePow("checkout"), qTok = typeof pow.queueToken === "string" ? pow.queueToken.trim() : "";
        if (!qTok && pow.requireQueueToken === true) {
          const qt = await getQueueTok(pow);
          qTok = qt.queueToken;
          if (qt.sessionNonce) pow = { ...pow, sessionNonce: qt.sessionNonce };
        }
        reqBody.pow_session_nonce = pow.sessionNonce; reqBody.pow_payload_b64 = pow.powPayloadB64;
        async function submitOnce(qtVal) {
          if (qtVal) reqBody.queue_token = qtVal;
          const r = await postJson("/api/v1/store/checkout", reqBody, qtVal ? { "X-Sovret-Queue-Token": qtVal } : null);
          return { resp: r, resJson: await r.json().catch(() => ({})) };
        }
        let { resp, resJson } = await submitOnce(qTok);
        if (!resp.ok && !qTok && (resp.status === 429 || resp.status === 403) && (resJson.require_queue_token === true || String(resJson.code || resJson.error_code || "").toLowerCase() === "queue_token_required" || /queue[\s_-]?token/i.test(extractApiError(resJson, "")))) {
          const retryPow = await liveApi.fetchAndSolvePow("checkout"), qt = await getQueueTok(retryPow);
          qTok = qt.queueToken; reqBody.pow_session_nonce = qt.sessionNonce || retryPow.sessionNonce; reqBody.pow_payload_b64 = retryPow.powPayloadB64;
          ({ resp, resJson } = await submitOnce(qTok));
        }
        if (!resp.ok) throw new Error(extractApiError(resJson, tc("rejected", "Checkout rejected")));
        checkoutForm.removeAttribute("data-sovret-dirty");
        const badge = byId("sovret-cart-count"); if (badge) badge.textContent = "0";
        try { await postJson("/api/v1/store/cart/items", { mode: "set", lines: [] }, { Accept: "application/json" }); } catch {}
        if (typeof BroadcastChannel !== "undefined") { try { const ch = new BroadcastChannel("sovret-cart-sync:" + storeSlug); ch.postMessage({ type: "cart_updated", cart_version: Date.now() }); ch.close(); } catch {} }
        const reqB2b = resJson.b2b_requires_company_approval === true || String(resJson.status || "").toLowerCase() === "awaiting_approval";
        const portalToken = String(resJson.portal_access_token || "").trim();
        const locM = String(win.location?.pathname || "").match(/^(\/[a-z]{2,3}(?:-[a-z]{4})?(?:-(?:[a-z]{2}|[0-9]{3}))?)\/checkout(?:\/|$)/i);
        const portalUrl = portalToken ? (locM ? locM[1] : "") + "/portal" + storeQuery() + "#token=" + encodeURIComponent(portalToken) : "";
        if (portalToken) {
          try { win.sessionStorage?.setItem(portalTokenStorageKey(), portalToken); win.sessionStorage?.removeItem?.(LEGACY_PORTAL_TOKEN_KEY); } catch {}
        }
        const orderStatus = String(resJson.status || "").trim().toLowerCase(), isPaid = /^(?:paid|fulfilled|completed)$/.test(orderStatus);
        const rawRedirect = String(resJson.checkout_redirect_url || "").trim(), rawPayUri = String(resJson.payment_uri || "").trim();
        const safeRedirect = rawRedirect ? validateCheckoutRedirectUrl(rawRedirect) : null, safePayUri = rawPayUri ? validatePaymentUri(rawPayUri) : null;
        if (!reqB2b && !isPaid) {
          if (rawPayUri && !safePayUri) throw new Error(tc("unsafe_payment_uri", "Blocked unsafe payment URI returned by server."));
          if (rawRedirect && !safeRedirect && !safePayUri) throw new Error(tc("unsafe_redirect_url", "Blocked unsafe checkout redirect URL returned by server."));
        }
        const orderNum = String(resJson.order_number || "");
        if (reqB2b) {
          setSt(tc("b2b_approval_status", "Order {order} submitted \u2014 pending B2B manager approval.", { order: orderNum }));
          const banner = byId("sovret-b2b-approval-banner"), detail = byId("sovret-b2b-approval-detail"), link = byId("sovret-b2b-approval-portal-link");
          if (detail) detail.textContent = tc("b2b_approval_detail", "Order {order} is queued for company approver sign-off.", { order: orderNum });
          if (link && portalUrl) link.setAttribute("href", portalUrl);
          if (banner) banner.hidden = false;
          else if (portalUrl) win.location.assign(portalUrl);
        } else if (!isPaid && safePayUri) {
          const dueCur = String(resJson.currency || currency).toUpperCase(), dueMinor = Number(resJson.amount_due_minor);
          setSt(tc("crypto_created", "Order {order} created. Complete crypto payment below to confirm.", { order: orderNum }));
          let payPanel = byId("sovret-payment-uri-panel");
          if (!payPanel) {
            payPanel = mkEl("section", { id: "sovret-payment-uri-panel", class: "sv-card", "data-sovret-payment-uri-panel": "true" });
            (checkoutForm.parentNode || doc.body).appendChild(payPanel);
          }
          payPanel.replaceChildren(); payPanel.hidden = false;
          const body = mkEl("div", { class: "sv-card-body" });
          body.append(
            mkEl("h3", null, tc("complete_payment", "Complete Payment") + (resJson.payment_method_label ? " \u2014 " + String(resJson.payment_method_label) : "")),
            pMuted(tc("order_label", "Order {order}", { order: orderNum }) + (Number.isFinite(dueMinor) && dueMinor > 0 ? tc("amount_due", " \u00b7 Amount due: {amount}", { amount: formatMoney(dueMinor, dueCur) }) : "")),
          );
          if (resJson.payment_instructions) body.appendChild(pMuted(resJson.payment_instructions));
          const qrWrap = mkEl("div", { "data-sovret-payment-qr": "true" }); renderPaymentQrInto(qrWrap, safePayUri);
          const uriCode = mkEl("code", { class: "sv-mono", "data-sovret-payment-uri": "true" }, safePayUri), actions = mkEl("div", { class: "sv-actions" });
          const secBtn = "sv-btn sv-btn-secondary sv-hit", copyBtn = mkEl("button", { type: "button", class: "sv-btn sv-hit", "data-sovret-copy-payment-uri": "true" }, tc("copy_payment_uri", "Copy Payment URI"));
          const walletLink = mkEl("a", { class: secBtn, "data-sovret-payment-wallet-link": "true", rel: "noopener noreferrer", href: safePayUri }, tc("open_wallet", "Open in Wallet"));
          const checkBtn = mkEl("button", { type: "button", class: secBtn, "data-sovret-check-payment-status": "true" }, tc("check_payment", "Check Payment Status"));
          actions.append(copyBtn, walletLink);
          if (safeRedirect) actions.appendChild(mkEl("a", { class: secBtn, "data-sovret-hosted-checkout-link": "true", rel: "noopener noreferrer", href: safeRedirect }, tc("open_hosted_invoice", "Open Hosted Invoice")));
          actions.appendChild(checkBtn);
          if (portalUrl) actions.appendChild(mkEl("a", { class: "sv-btn sv-btn-ghost", "data-sovret-payment-portal-link": "true", href: portalUrl }, tc("open_portal", "Open Order Portal")));
          const pollSt = pMuted(tc("awaiting_payment", "Awaiting on-chain / Lightning payment confirmation..."), { "data-sovret-payment-poll-status": "true", role: "status", "aria-live": "polite" });
          body.append(qrWrap, uriCode, actions, pollSt); payPanel.appendChild(body);
          copyBtn.onclick = async () => { if (navigator.clipboard?.writeText) { await navigator.clipboard.writeText(safePayUri); pollSt.textContent = tc("payment_uri_copied", "Payment URI copied to clipboard."); } };
          if (portalToken) {
            let pollCount = 0, pollDone = false;
            const checkPay = async (manual) => {
              if (pollDone) return;
              pollCount += 1;
              try {
                const pResp = await ds.fetchSameOrigin("/api/v1/store/portal/order" + storeQuery(), { method: "GET", headers: { "X-Sovret-Portal-Token": portalToken } });
                if (pResp.ok) {
                  const st = String(((await pResp.json().catch(() => ({}))).status) || "").trim().toLowerCase();
                  if (st === "paid" || st === "fulfilled" || st === "completed") { pollDone = true; pollSt.textContent = tc("payment_confirmed", "Payment confirmed! Opening Buyer Portal..."); if (portalUrl) win.location.assign(portalUrl); return; }
                  if (st === "cancelled" || st === "canceled" || st === "payment_failed") { pollDone = true; pollSt.textContent = tc("payment_status", "Payment status: {status}.", { status: t("portal.status." + (st === "canceled" ? "cancelled" : st), st) }); return; }
                  if (manual) pollSt.textContent = tc("payment_still_pending", "Still awaiting confirmation ({status}).", { status: t("portal.status." + (st || "pending"), st || "pending") });
                }
              } catch {}
              if (!pollDone && pollCount < 90 && !manual) win.setTimeout(() => void checkPay(false), 4000);
            };
            checkBtn.onclick = () => void checkPay(true);
            win.setTimeout(() => void checkPay(false), 4000);
          }
        } else if (!isPaid && safeRedirect) {
          setSt(tc("redirecting_payment", "Order {order} created. Redirecting to payment...", { order: orderNum }));
          win.location.assign(safeRedirect);
        } else {
          setSt(tc("order_placed", "Order {order} placed. Opening Buyer Portal...", { order: orderNum }));
          if (portalUrl) win.location.assign(portalUrl);
        }
      } catch (err) { setSt(String(err.message || err)); }
      finally { if (submitBtn) submitBtn.disabled = false; }
    });
    const initSubmit = subBtn || checkoutForm.querySelector("button[type='submit']");
    if (initSubmit) initSubmit.disabled = false;
  }

  async function attemptPrivateUnlock(panel, passwordOverride, hashOverride) {
    const statusEl = panel.querySelector("[data-sovret-unlock-status]"), targetEl = panel.querySelector("[data-sovret-unlocked-body]");
    let envelopeHex = (panel.dataset.envelopeHex || "").trim(), vipGroupIdHex = (panel.dataset.vipGroupIdHex || "").trim().toLowerCase();
    const resourceIdHex = (panel.dataset.resourceIdHex || "").trim().toLowerCase(), accessMode = (panel.dataset.accessMode || "").trim().toLowerCase();
    if (!resourceIdHex || !targetEl) return;
    const rawHash = hashOverride !== undefined ? hashOverride : scrubVipHashFromLocation();
    const useVip = accessMode.includes("vip") && /(?:^#|&)k=/i.test(rawHash);
    const useLoggedIn = !useVip && (accessMode === "logged_in_e2ee" || accessMode.includes("logged_in") || accessMode === "vip_rcvip" || Boolean(panel.dataset.wrappedGroupKeyHex) || (accessMode.includes("vip") && /^[0-9a-f]{32}$/.test(vipGroupIdHex)));
    const setErr = (err) => { if (statusEl) statusEl.textContent = tc("decrypt_failed", "Could not decrypt: {error}", { error: String(err.message || err) }); };

    if (!envelopeHex && useLoggedIn && /^[0-9a-f]{32}$/.test(resourceIdHex)) {
      try {
        const r = await ds.fetchSameOrigin("/api/v1/store/blog-private/" + hexToUuid(resourceIdHex) + storeQuery()), bp = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(extractApiError(bp, tc("envelope_load_error", "Could not load encrypted envelope.")));
        envelopeHex = String(bp.encrypted_post_rcenc_hex || bp.encrypted_envelope_hex || "").trim();
        if (bp.vip_group_id) vipGroupIdHex = String(bp.vip_group_id).replace(/-/g, "").trim().toLowerCase();
      } catch (err) { setErr(err); return; }
    }
    if (!envelopeHex) return;
    if (statusEl) statusEl.textContent = tc("decrypting_wasm", "Decrypting locally in WebAssembly...");
    try {
      const tierByte = parsePrivacyTier(privacyTierName), rawVer = String(panel.dataset.schemaVersion || "1").trim();
      const schemaVersion = /^[0-9]+$/.test(rawVer) ? Number.parseInt(rawVer, 10) : 0;
      if (!Number.isInteger(schemaVersion) || schemaVersion < 1 || schemaVersion > 0xffff || schemaVersion === 0x8001) throw new Error("invalid private envelope schema version");
      const wasm = await loadCryptoWasm(), ctBytes = hexToBytes(envelopeHex);
      let ptBytes;
      if (useVip) ptBytes = wasm.decrypt_private_product_vip_fragment(ctBytes, tenantIdHex, resourceIdHex, tierByte, schemaVersion, vipGroupIdHex, rawHash);
      else if (useLoggedIn) {
        const keyIn = panel.querySelector("input[data-sovret-field='strict_account_id'], input[name='strict_account_id'], input[data-sovret-field='unlock_password'], #sv-unlock-pw, #sv-blog-pw, input[name='unlock_password']");
        const strictRaw = String(passwordOverride !== undefined ? passwordOverride : keyIn ? keyIn.value : "").trim();
        if (!strictRaw) { if (statusEl) statusEl.textContent = tc("enter_strict_id_unlock", "Enter your 28-char Strict Account ID to unlock."); return; }
        if (keyIn) keyIn.value = "";
        const canonicalId = wasm.validate_strict_account_id(strictRaw), custVer = Number.parseInt(panel.dataset.customerKeyVersion || "1", 10) || 1;
        let wrappedHex = String(panel.dataset.wrappedGroupKeyHex || "").trim();
        if (!wrappedHex && /^[0-9a-f]{32}$/.test(vipGroupIdHex)) {
          const r = await ds.fetchSameOrigin("/api/v1/store/vip-groups/" + hexToUuid(vipGroupIdHex) + "/key" + storeQuery()), j = await r.json().catch(() => ({}));
          if (!r.ok) throw new Error(extractApiError(j, tc("vip_key_denied", "VIP group key access denied.")));
          wrappedHex = String(j.wrapped_group_key_rcenc_hex || "").trim();
        }
        if (wrappedHex) {
          if (!/^[0-9a-f]{32}$/.test(vipGroupIdHex)) throw new Error("invalid 32-hex VIP group ID");
          const rcvip = wasm.decrypt_rcenc_strict_customer(hexToBytes(wrappedHex), canonicalId, tenantIdHex, vipGroupIdHex, 4, tierByte, 0x8001, custVer);
          try {
            if (rcvip.byteLength !== 74 || String.fromCharCode(...rcvip.subarray(0, 5)) !== "RCVIP" || rcvip[5] !== 1) throw new Error("invalid RCVIP frame");
            if (bytesToHex(rcvip.subarray(6, 22)) !== tenantIdHex || bytesToHex(rcvip.subarray(22, 38)) !== vipGroupIdHex) throw new Error("RCVIP tenant/group mismatch");
            const gVer = new DataView(rcvip.buffer, rcvip.byteOffset, rcvip.byteLength).getUint32(38, false);
            if (gVer < 1) throw new Error("invalid RCVIP key version");
            const seed = rcvip.subarray(42, 74);
            ptBytes = typeof wasm.decrypt_private_product_vip_seed === "function"
              ? wasm.decrypt_private_product_vip_seed(ctBytes, tenantIdHex, resourceIdHex, tierByte, schemaVersion, vipGroupIdHex, gVer, seed)
              : wasm.decrypt_private_product_vip_fragment(ctBytes, tenantIdHex, resourceIdHex, tierByte, schemaVersion, vipGroupIdHex, buildVipFragmentFromSeed(gVer, seed, wasm));
          } finally { wasm.wipe_bytes(rcvip); }
        } else ptBytes = wasm.decrypt_rcenc_strict_customer(ctBytes, canonicalId, tenantIdHex, resourceIdHex, 4, tierByte, schemaVersion, custVer);
      } else {
        const pwIn = panel.querySelector("input[data-sovret-field='unlock_password'], #sv-unlock-pw, #sv-blog-pw, input[name='unlock_password']");
        const password = passwordOverride !== undefined ? passwordOverride : pwIn ? pwIn.value : "";
        if (!password) { if (statusEl) statusEl.textContent = tc("enter_password_or_vip", "Enter the unlock password or open your #k= VIP link."); return; }
        ptBytes = wasm.decrypt_private_product_password(ctBytes, tenantIdHex, resourceIdHex, tierByte, schemaVersion, password);
        if (pwIn) pwIn.value = "";
      }
      let decoded = "";
      try { decoded = new TextDecoder("utf-8", { fatal: true }).decode(ptBytes); } finally { wasm.wipe_bytes(ptBytes); }
      let parsed = null;
      try { parsed = JSON.parse(decoded); } catch {}
      renderSafeMarkdownInto(targetEl, parsed && typeof parsed === "object" ? (parsed.title ? "# " + String(parsed.title) + "\n\n" : "") + String(parsed.body_markdown || parsed.description_markdown || decoded) : decoded);
      targetEl.hidden = false;
      if (statusEl) statusEl.textContent = tc("decrypted_ok", "Decrypted locally in your browser.");
    } catch (err) { setErr(err); }
  }

  for (const panel of Array.from(doc.querySelectorAll("[data-sovret-private-unlock]"))) {
    const form = panel.querySelector("form");
    if (form) {
      form.addEventListener("submit", (ev) => { ev.preventDefault(); void attemptPrivateUnlock(panel); });
      const unlockSubmit = form.querySelector("button[type='submit']");
      if (unlockSubmit) unlockSubmit.disabled = false;
    }
    if (initialHasVipKey && (panel.dataset.accessMode || "").toLowerCase().includes("vip")) void attemptPrivateUnlock(panel, undefined, initialHash);
  }
})();

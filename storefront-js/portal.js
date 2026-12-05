/* Sovret Buyer Tracking, Strict Zero-Knowledge Portal & E2EE Digital Delivery (portal.js)
 * Public AGPL-3.0 auditable client runtime (ADR-026, ADR-032).
 * Loaded ONLY on /portal pages; self-contained, strict CSP safe (zero eval, zero innerHTML),
 * performs 100% local WASM decryption and buffer wiping.
 */
(() => {
  "use strict";

  const MAX_RCSTR_DOWNLOAD_BYTES = 33 * 1024 * 1024;
  const LEGACY_PORTAL_TOKEN_KEY = "sovret_portal_token";

  const doc = document, win = window, root = doc.documentElement, ds = root.dataset;
  const byId = (id) => doc.getElementById(id);
  const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  const tenantIdHex = (ds.tenantIdHex || "").trim().toLowerCase(), privacyTierName = (ds.privacyTier || "").trim().toLowerCase();
  const wasmJsPath = ds.wasmJsPath || "", wasmBinPath = ds.wasmBinPath || "";
  const wasmJsIntegrity = (ds.wasmJsIntegrity || "").trim(), wasmBinIntegrity = (ds.wasmBinIntegrity || "").trim();
  const isLoopbackHost = (h) => /^(?:127\.0\.0\.1|localhost|\[::1\])$/.test(h || "");
  const sovretDevMode = win.location?.protocol === "http:" && isLoopbackHost(win.location?.hostname) && ds.sovretDevMode === "true";

  let wasmPromise = null, activePortalToken = "", activeOrder = null, activeStrictAccountId = "", I18N = null;
  const memCheckpoints = new Map();

  function getStoreSlug() {
    if (ds.storeSlug) return ds.storeSlug;
    try { return new URLSearchParams(win.location.search || "").get("store") || ""; } catch { return ""; }
  }

  function portalTokenStorageKey() {
    if (/^[0-9a-f]{32}$/.test(tenantIdHex)) return "sovret_portal_token:" + tenantIdHex;
    const slug = String(getStoreSlug() || "").trim().toLowerCase();
    if (slug) return "sovret_portal_token:slug:" + slug;
    const host = String(win.location?.host || "").trim().toLowerCase();
    return "sovret_portal_token:" + (host ? "host:" + host : "default");
  }

  function tokenStorage(op, token) {
    try {
      const s = win.sessionStorage;
      if (!s) return "";
      const k = portalTokenStorageKey();
      const v = op === "get" ? (s.getItem(k) || "").trim() : "";
      if (op === "set") s.setItem(k, String(token));
      else if (op === "del") s.removeItem?.(k);
      s.removeItem?.(LEGACY_PORTAL_TOKEN_KEY);
      return v;
    } catch { return ""; }
  }

  function storeQuery(extra) {
    const params = new URLSearchParams(), slug = getStoreSlug();
    if (slug) params.set("store", slug);
    if (extra) for (const [k, v] of Object.entries(extra)) if (v != null && v !== "") params.set(k, String(v));
    const qs = params.toString();
    return qs ? "?" + qs : "";
  }

  const tierRank = (name) => ({ legacy: 1, enhanced: 2, strict: 3 }[String(name || "").trim().toLowerCase()] || 0);
  function parsePrivacyTier(name) {
    const r = tierRank(name);
    if (r > 0) return r;
    throw new Error("unknown or missing store privacy tier");
  }
  const findStrictIdInput = (scope) => (scope || doc).querySelector("input[data-sovret-field='strict_account_id'], #portal-strict-id, input[name='strict_account_id']");
  const bytesToHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  function hexToBytes(hex) {
    const clean = String(hex || "").trim();
    if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) throw new Error("invalid hex payload");
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  const getLang = () => String(root.lang || root.getAttribute?.("lang") || "").trim();
  const getLocale = () => getLang() || (typeof navigator !== "undefined" && navigator.language) || "en";

  function readI18n() {
    if (I18N !== null) return I18N;
    const el = byId("sovret-i18n");
    if (el) {
      try { const p = JSON.parse(el.textContent || ""); I18N = p && typeof p === "object" && !Array.isArray(p) ? p : {}; } catch { I18N = {}; }
      return I18N;
    }
    return doc.readyState !== "loading" ? (I18N = {}) : {};
  }

  function t(key, fallback, vars) {
    const d = readI18n(), s = own(d, key) && typeof d[key] === "string" && d[key] ? d[key] : fallback;
    return vars ? String(s).replace(/\{\$?(\w+)\}/g, (m, k) => (own(vars, k) ? String(vars[k]) : m)) : s;
  }
  const tp = (k, fb, v) => t("portal." + k, fb, v);
  const pMuted = (txt, extra) => mkEl("p", extra ? { class: "sv-muted", ...extra } : { class: "sv-muted" }, txt);
  const fetchSame = (url, opts) => fetch(url, { ...(opts || {}), credentials: "same-origin", redirect: "error" });

  function formatMoney(minor, currency) {
    const n = Number(minor);
    if (!Number.isFinite(n)) return "";
    const cur = String(currency || "EUR").trim().toUpperCase(), loc = getLocale();
    if (typeof Intl !== "undefined" && Intl.NumberFormat) {
      try {
        const nf = new Intl.NumberFormat(loc, { style: "currency", currency: cur }), defD = nf.resolvedOptions().maximumFractionDigits;
        const d = cur === "HUF" ? 2 : cur === "IQD" ? 3 : defD;
        return (d === defD ? nf : new Intl.NumberFormat(loc, { style: "currency", currency: cur, minimumFractionDigits: d, maximumFractionDigits: d })).format(d ? n / 10 ** d : Math.round(n));
      } catch {}
    }
    return (n < 0 ? "-" : "") + (Math.abs(n) / 100).toFixed(2) + (cur ? " " + cur : "");
  }

  function formatDateShort(raw) {
    if (!raw) return "";
    const ms = Date.parse(String(raw));
    if (!Number.isFinite(ms)) return String(raw);
    const d = new Date(ms);
    if (typeof Intl !== "undefined" && Intl.DateTimeFormat) {
      try { return new Intl.DateTimeFormat(getLocale(), { dateStyle: "medium", timeStyle: "short" }).format(d); } catch {}
    }
    return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  }

  function sanitizeDownloadFilename(raw, fallback) {
    const c = String(raw || "").replace(/[\u0000-\u001f\u007f\\/]+/g, "_").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/\.{2,}/g, "_").replace(/^[._]+|[._]+$/g, "").slice(0, 128);
    return c && c !== "." && c !== ".." ? c : fallback;
  }

  function resolveSameOriginHref(rawUrl, requireWasmAssetExt) {
    const origin = win.location.origin, raw = String(rawUrl || "").trim();
    if (!origin || origin === "null") throw new Error("opaque origin rejected");
    if (!raw || raw.includes("\\")) throw new Error("invalid same-origin path");
    if (requireWasmAssetExt && /[?#]|\.\./.test(raw)) throw new Error("unpinned WASM path rejected");
    const r = new URL(raw, origin);
    if (r.origin !== origin || !/^https?:$/.test(r.protocol) || !r.pathname.startsWith("/") || r.pathname.startsWith("//")) throw new Error("cross-origin URL rejected");
    if (requireWasmAssetExt) {
      const ext = typeof requireWasmAssetExt === "string" ? requireWasmAssetExt : "";
      if (r.search || r.hash || (ext && !r.pathname.endsWith(ext)) || !/^\/assets\/v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\/[A-Za-z0-9_-][A-Za-z0-9._-]*$/.test(r.pathname)) {
        throw new Error("unpinned WASM asset path rejected");
      }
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

  function mkEl(tag, attrs, text) {
    const n = doc.createElement(tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) if (v != null) n.setAttribute(k, String(v));
    if (text !== undefined) n.textContent = String(text);
    return n;
  }

  function classifyDownloadUrl(rawUrl) {
    const origin = win.location.origin, raw = String(rawUrl || "").trim();
    if (!origin || origin === "null") throw new Error("Blocked download from opaque origin.");
    if (!raw || raw.length > 4096 || raw.includes("\\") || raw.startsWith("//") || /[\u0000-\u001f\u007f]/.test(raw)) throw new Error("Blocked unsafe download URL.");
    const r = new URL(raw, origin);
    if (r.username || r.password) throw new Error("Blocked download URL credentials.");
    if (r.origin === origin) {
      if ((r.protocol !== "https:" && r.protocol !== "http:") || !r.pathname.startsWith("/") || r.pathname.startsWith("//")) throw new Error("Blocked unsafe same-origin path.");
      return { kind: "same-origin", href: r.href };
    }
    if (r.protocol === "https:" || (sovretDevMode && r.protocol === "http:" && isLoopbackHost(r.hostname))) return { kind: "presigned-https", href: r.href };
    throw new Error("Blocked non-HTTPS cross-origin download URL.");
  }

  const safeExternalOrSameOriginHref = (rawUrl) => { try { return classifyDownloadUrl(rawUrl).href; } catch { return null; } };

  function extractAiReply(aiReply) {
    if (!aiReply) return null;
    if (typeof aiReply === "string") { const s = aiReply.trim(); return s ? { text: s, createdAt: null } : null; }
    if (typeof aiReply === "object" && !Array.isArray(aiReply)) {
      const raw = aiReply.plaintext_body ?? aiReply.reply_text ?? aiReply.reply ?? aiReply.text ?? aiReply.body ?? "", s = typeof raw === "string" ? raw.trim() : "";
      return s ? { text: s, createdAt: typeof aiReply.created_at === "string" ? aiReply.created_at : null } : null;
    }
    return null;
  }

  function extractApiError(j, fallback) {
    if (j && typeof j === "object") for (const k of ["detail", "title"]) if (typeof j[k] === "string" && j[k].trim()) return j[k].trim();
    return fallback;
  }

  async function fetchSameOriginJson(pathWithQuery, opts) {
    const resp = await fetchSame(resolveSameOriginHref(pathWithQuery, false), opts);
    return { resp, data: await resp.json().catch(() => ({})) };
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
        const jsHref = resolveSameOriginHref(wasmJsPath, ".js"), binHref = resolveSameOriginHref(wasmBinPath, ".wasm");
        if (new URL(jsHref).pathname.replace(/\/[^/]+$/, "") !== new URL(binHref).pathname.replace(/\/[^/]+$/, "")) throw new Error("WASM release dir mismatch");
        const jsSri = parseSriIntegrity(wasmJsIntegrity, "wasm-js"), binSri = parseSriIntegrity(wasmBinIntegrity, "wasm-bin");
        if ((!jsSri || !binSri) && (!sovretDevMode || jsSri || binSri)) throw new Error("missing WASM SRI hash");
        if (jsSri) await loadMod(jsHref, jsSri);
        const mod = await import(jsHref);
        const r = await fetchSame(binHref, binSri ? { integrity: binSri.raw } : undefined);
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
    const datasetPin = String(ds.sklCheckpointJson || "").trim() || null;
    const resp = await fetchSame(resolveSameOriginHref("/.well-known/sovret-skl.json" + storeQuery(), false));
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

  async function readBoundedResponseBytes(resp, maxBytes) {
    const errMsg = "encrypted download exceeds 33 MiB browser limit", cl = resp.headers?.get?.("content-length") ?? null;
    if (cl !== null && cl !== "") {
      const dec = Number.parseInt(cl, 10);
      if (!Number.isFinite(dec) || dec < 0 || dec > maxBytes) { await resp.body?.cancel?.().catch(() => {}); throw new Error(errMsg); }
    }
    if (typeof resp.body?.getReader === "function") {
      const reader = resp.body.getReader(), chunks = [];
      let total = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
          total += chunk.byteLength;
          if (total > maxBytes) { await reader.cancel().catch(() => {}); throw new Error(errMsg); }
          chunks.push(chunk);
        }
      } finally { reader.releaseLock(); }
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) { out.set(c, off); off += c.byteLength; }
      return out;
    }
    const buf = await resp.arrayBuffer();
    if (buf.byteLength > maxBytes) throw new Error(errMsg);
    return new Uint8Array(buf);
  }

  const FIELD_LABELS = { street: "Street Address", state_region: "State / Region", state: "State / Region", destination_country: "Country" };
  const humanizeKey = (key) => tp("field." + key, own(FIELD_LABELS, key) ? FIELD_LABELS[key] : String(key || "").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase()));

  function renderDecryptedOrderDetails(outEl, rawText) {
    outEl.replaceChildren();
    let parsed = null;
    try { parsed = JSON.parse(rawText); } catch {}
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const dl = mkEl("dl", { class: "sv-kv-list" });
      for (const [k, v] of Object.entries(parsed)) {
        if (v === null || v === undefined || String(v).trim() === "") continue;
        const row = mkEl("div", { class: "sv-kv-row" });
        row.append(mkEl("dt", null, humanizeKey(k)), mkEl("dd", null, typeof v === "object" ? JSON.stringify(v) : v));
        dl.appendChild(row);
      }
      outEl.appendChild(dl.children.length ? dl : pMuted(tp("no_recipient_details", "No recipient details stored in this envelope.")));
    } else outEl.appendChild(mkEl("pre", { class: "sovret-portal-json" }, rawText));
    outEl.hidden = false;
  }

  async function decryptStrictRcencText(envHex, accountIdRaw, resIdHex, kind, tierName, schemaVer, keyVer) {
    const tierByte = parsePrivacyTier(tierName), wasm = await loadCryptoWasm();
    const pt = wasm.decrypt_rcenc_strict_customer(hexToBytes(envHex), wasm.validate_strict_account_id(accountIdRaw), tenantIdHex, resIdHex, kind, tierByte, schemaVer, keyVer);
    try { return new TextDecoder("utf-8", { fatal: true }).decode(pt); } finally { wasm.wipe_bytes(pt); }
  }

  async function decryptStrictOrderPanel(panel, accountIdRaw) {
    const statusEl = panel.querySelector("[data-sovret-portal-status]"), outEl = panel.querySelector("[data-sovret-portal-decrypted]");
    const envelopeHex = panel.dataset.envelopeHex || "", orderIdHex = (panel.dataset.orderIdHex || "").trim().toLowerCase();
    const keyVersion = Number.parseInt(panel.dataset.keyVersion || "1", 10) || 1;
    if (!envelopeHex || !orderIdHex || !outEl) return;
    if (statusEl) statusEl.textContent = tp("decrypting_order", "Decrypting order in WebAssembly...");
    try {
      renderDecryptedOrderDetails(outEl, await decryptStrictRcencText(envelopeHex, accountIdRaw, orderIdHex, 1, panel.dataset.privacyTier || privacyTierName, 1, keyVersion));
      if (statusEl) statusEl.textContent = tp("order_decrypted", "Order decrypted locally (keys never left your browser).");
    } catch (err) {
      if (statusEl) statusEl.textContent = tp("decryption_failed", "Decryption failed: {error}", { error: String(err.message || err) });
    }
  }

  async function copyToClipboard(text, statusEl, msg) {
    if (navigator.clipboard && navigator.clipboard.writeText) { await navigator.clipboard.writeText(text); if (statusEl) statusEl.textContent = msg; }
  }

  const licCopiedMsg = () => tp("license_copied", "License key copied to clipboard.");

  async function decryptLicenseKeyCard(card, accountIdRaw) {
    const statusEl = card.querySelector("[data-sovret-license-status]"), revealEl = card.querySelector("[data-sovret-license-plaintext]");
    const copyBtn = card.querySelector("[data-sovret-copy-license]"), saveBtn = card.querySelector("[data-sovret-save-license]");
    const envelopeHex = card.dataset.licenseEnvelopeHex || "", resourceIdHex = (card.dataset.orderIdHex || card.dataset.resourceIdHex || "").trim().toLowerCase();
    const envelopeKind = Number.parseInt(card.dataset.envelopeKind || "1", 10) || 1;
    const schemaVersion = Number.parseInt(card.dataset.schemaVersion || "2", 10) || 2;
    const customerKeyVersion = Number.parseInt(card.dataset.customerKeyVersion || "1", 10) || 1;
    if (!envelopeHex || !resourceIdHex || !revealEl) return;
    if (statusEl) statusEl.textContent = tp("decrypting_license", "Decrypting license key locally...");
    try {
      const keyText = await decryptStrictRcencText(envelopeHex, accountIdRaw, resourceIdHex, envelopeKind, card.dataset.privacyTier || privacyTierName, schemaVersion, customerKeyVersion);
      revealEl.textContent = keyText; revealEl.hidden = false;
      if (copyBtn) { copyBtn.hidden = false; copyBtn.onclick = () => copyToClipboard(keyText, statusEl, licCopiedMsg()); }
      if (saveBtn) {
        saveBtn.hidden = false;
        const safeBase = sanitizeDownloadFilename(card.dataset.filename || "license-key", "license-key");
        saveBtn.onclick = () => {
          const url = URL.createObjectURL(new Blob([keyText, "\n"], { type: "text/plain;charset=utf-8" })), a = mkEl("a", { href: url });
          a.download = safeBase.endsWith(".txt") ? safeBase : safeBase + ".txt";
          a.click();
          win.setTimeout(() => URL.revokeObjectURL(url), 1000);
        };
      }
      if (statusEl) statusEl.textContent = tp("decrypted_wasm", "Decrypted locally in WebAssembly.");
    } catch (err) {
      if (statusEl) statusEl.textContent = tp("license_decrypt_failed", "Could not decrypt license key: {error}", { error: String(err.message || err) });
    }
  }

  async function decryptE2eePortalMessage(msgEl, accountIdRaw) {
    const envelopeHex = msgEl.dataset.envelopeHex || "", orderIdHex = (msgEl.dataset.orderIdHex || "").trim().toLowerCase();
    const keyVersion = Number.parseInt(msgEl.dataset.keyVersion || "1", 10) || 1;
    if (!envelopeHex || !orderIdHex) return;
    try {
      msgEl.textContent = await decryptStrictRcencText(envelopeHex, accountIdRaw, orderIdHex, 3, msgEl.dataset.privacyTier || privacyTierName, 1, keyVersion);
      msgEl.className = "sv-message-body";
    } catch {}
  }

  function unwrapFileDekGrant(wasm, grantHex, canonicalId, orderIdHex, tierByte, grantSchemaVer, custKeyVer) {
    const pt = wasm.decrypt_rcenc_strict_customer(hexToBytes(grantHex), canonicalId, tenantIdHex, orderIdHex, 1, tierByte, grantSchemaVer, custKeyVer);
    try {
      if (pt.byteLength === 32) return { fileDek: pt.slice(), fileIdHex: "", filename: "" };
      const p = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(pt).trim());
      const dekHex = p && typeof p === "object" ? String(p.file_dek_hex || "").trim() : "";
      if (!/^[0-9a-fA-F]{64}$/.test(dekHex)) throw new Error("invalid FileDEK grant");
      const fId = String(p.file_id_hex || p.digital_asset_id_hex || "").replace(/-/g, "").trim().toLowerCase();
      return { fileDek: hexToBytes(dekHex), fileIdHex: /^[0-9a-f]{32}$/.test(fId) ? fId : "", filename: typeof p.filename === "string" ? p.filename.trim() : "" };
    } finally { wasm.wipe_bytes(pt); }
  }

  const fetchClassifiedDownload = (dlInfo) =>
    dlInfo.kind === "same-origin"
      ? fetch(dlInfo.href, { credentials: "same-origin", redirect: "error", headers: activePortalToken ? { "X-Sovret-Portal-Token": activePortalToken } : {} })
      : fetch(dlInfo.href, { credentials: "omit", redirect: "error" });

  async function decryptDigitalFileButton(btn, accountIdRaw) {
    const statusEl = byId(btn.dataset.statusId || ""), rawUrl = (btn.dataset.downloadUrl || "").trim();
    let grantHex = (btn.dataset.fileDekGrantHex || "").trim(), fileIdHex = (btn.dataset.fileIdHex || "").trim().toLowerCase();
    const orderIdHex = (btn.dataset.orderIdHex || fileIdHex || "").trim().toLowerCase();
    let safeName = sanitizeDownloadFilename(btn.dataset.filename || "download.bin", "download.bin");
    const custVer = Number.parseInt(btn.dataset.customerKeyVersion || btn.dataset.keyVersion || "1", 10) || 1;
    const grantSchemaVer = Number.parseInt(btn.dataset.grantSchemaVersion || "3", 10) || 3;
    const streamKind = Number.parseInt(btn.dataset.envelopeKind || "3", 10) || 3, streamSchemaVer = Number.parseInt(btn.dataset.schemaVersion || "1", 10) || 1;
    if (!rawUrl && !grantHex) return;

    let dlInfo = null;
    if (rawUrl) {
      try { dlInfo = classifyDownloadUrl(rawUrl); }
      catch { if (statusEl) statusEl.textContent = tp("download_blocked", "Blocked unsafe or cross-origin encrypted download."); return; }
    }
    btn.disabled = true;
    if (statusEl) statusEl.textContent = dlInfo ? tp("downloading_rcstr", "Downloading and decrypting RCSTR file...") : tp("decrypting_dek", "Decrypting E2EE FileDEK grant...");
    let grant = null;
    try {
      const tierByte = parsePrivacyTier(btn.dataset.privacyTier || privacyTierName), wasm = await loadCryptoWasm(), canonicalId = wasm.validate_strict_account_id(accountIdRaw);
      let encBytes = null;
      if (dlInfo) {
        let resp = await fetchClassifiedDownload(dlInfo);
        if (!resp.ok) throw new Error("download failed (" + resp.status + ")");
        const ct = resp.headers && resp.headers.get ? String(resp.headers.get("content-type") || "").toLowerCase() : "";
        if (dlInfo.kind === "same-origin" && ct.includes("application/json")) {
          const tk = await resp.json().catch(() => ({}));
          if (tk.encrypted_delivery_rcenc_hex && !grantHex) grantHex = String(tk.encrypted_delivery_rcenc_hex).trim();
          if (tk.display_filename) safeName = sanitizeDownloadFilename(tk.display_filename, safeName);
          if (tk.digital_asset_id && !fileIdHex) fileIdHex = String(tk.digital_asset_id).replace(/-/g, "").toLowerCase();
          resp = tk.download_url ? await fetchClassifiedDownload(classifyDownloadUrl(tk.download_url)) : null;
          if (resp && !resp.ok) throw new Error("presigned download failed (" + resp.status + ")");
        }
        if (resp) encBytes = await readBoundedResponseBytes(resp, MAX_RCSTR_DOWNLOAD_BYTES);
      }
      if (grantHex) {
        grant = unwrapFileDekGrant(wasm, grantHex, canonicalId, orderIdHex, tierByte, grantSchemaVer, custVer);
        if (grant.fileIdHex) fileIdHex = grant.fileIdHex;
        if (grant.filename) safeName = sanitizeDownloadFilename(grant.filename, safeName);
      }
      if (!encBytes) {
        if (grant) { if (statusEl) statusEl.textContent = tp("dek_verified", "E2EE FileDEK grant decrypted and verified locally."); return; }
        throw new Error("no encrypted file payload");
      }
      if (!fileIdHex) throw new Error("missing file ID");

      const ptBytes = grant && typeof wasm.decrypt_rcstr_with_file_dek === "function"
        ? wasm.decrypt_rcstr_with_file_dek(encBytes, grant.fileDek, tenantIdHex, fileIdHex)
        : wasm.decrypt_rcstr_strict_customer(encBytes, canonicalId, tenantIdHex, fileIdHex, streamKind, tierByte, streamSchemaVer, custVer);
      let blob;
      try { blob = new Blob([ptBytes], { type: "application/octet-stream" }); } finally { wasm.wipe_bytes(ptBytes); }
      const url = URL.createObjectURL(blob), a = mkEl("a", { href: url });
      a.download = safeName; a.click();
      win.setTimeout(() => URL.revokeObjectURL(url), 1000);
      if (statusEl) statusEl.textContent = tp("decrypted_saved", "Decrypted and saved locally.");
    } catch (err) {
      if (statusEl) statusEl.textContent = tp("decrypt_failed", "Decrypt failed: {error}", { error: String(err.message || err) });
    } finally {
      if (grant && grant.fileDek) {
        try { const w = await wasmPromise; if (w && w.wipe_bytes) w.wipe_bytes(grant.fileDek); else grant.fileDek.fill(0); } catch { grant.fileDek.fill(0); }
      }
      btn.disabled = false;
    }
  }

  function wireUnlockForm(formEl) {
    if (!formEl || formEl.dataset.sovretWired === "true") return;
    formEl.dataset.sovretWired = "true";
    formEl.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const input = findStrictIdInput(formEl), accountId = (input ? input.value.trim() : "") || activeStrictAccountId;
      if (!accountId) return;
      activeStrictAccountId = accountId;
      if (input) input.value = "";
      const orderPanel = byId("sovret-portal-order-panel");
      if (orderPanel) await decryptStrictOrderPanel(orderPanel, accountId);
      for (const card of doc.querySelectorAll("[data-sovret-license-card]")) await decryptLicenseKeyCard(card, accountId);
      for (const msgEl of doc.querySelectorAll("[data-sovret-e2ee-msg]")) await decryptE2eePortalMessage(msgEl, accountId);
      for (const btn of doc.querySelectorAll("[data-sovret-e2ee-file-btn]")) { btn.disabled = false; btn.dataset.unlockedAccountReady = "true"; }
    });
    const submitBtn = formEl.querySelector("button[type='submit']");
    if (submitBtn) submitBtn.disabled = false;
  }

  function computeMilestoneStage(statusRaw) {
    const s = String(statusRaw || "").toLowerCase();
    if (/^(?:cancelled|canceled|refunded)$/.test(s)) return -1;
    if (/^(?:delivered|fulfilled|completed)$/.test(s)) return 3;
    if (/^(?:shipped|partially_fulfilled|ready|in_transit)$/.test(s)) return 2;
    return /^(?:paid|processing|partially_refunded)$/.test(s) ? 1 : 0;
  }

  function humanizeStatus(statusRaw) {
    const raw = String(statusRaw || "pending_payment").trim().toLowerCase(), norm = raw === "canceled" ? "cancelled" : raw;
    return tp("status." + norm, norm.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase()));
  }

  function appendMessageItem(listEl, msg, orderIdHex, orderTier, keyVersion, isLocalEcho) {
    const emptyEl = listEl.querySelector("[data-sovret-messages-empty]");
    if (emptyEl) emptyEl.remove();
    const isStrict = orderTier === "strict" || privacyTierName === "strict";
    const senderRaw = String(msg.sender || "buyer").toLowerCase(), senderType = String(msg.sender_type || "").trim().toLowerCase();
    const plainRaw = msg.plaintext_body || msg.body, hasAiPrefix = typeof plainRaw === "string" && plainRaw.startsWith("[AI Assistant] ");
    const isAi = !isStrict && (msg.is_ai === true || senderType === "ai" || senderType === "ai_assistant" || senderRaw === "ai" || (senderRaw === "system" && hasAiPrefix));
    const item = mkEl("article", { class: "sv-message-item", "data-sender": isAi ? "ai" : undefined });
    const meta = mkEl("div", { class: "sv-message-meta" });
    meta.appendChild(mkEl("strong", null, isAi ? tp("sender_ai", "AI Assistant") : senderRaw === "buyer" || senderRaw === "customer" ? tp("sender_you", "You") : senderRaw === "system" ? tp("sender_system", "System") : tp("sender_store", "Store")));
    if (msg.created_at) meta.appendChild(mkEl("span", { class: "sv-muted" }, " \u00b7 " + formatDateShort(msg.created_at)));

    const plain = isAi && hasAiPrefix ? plainRaw.slice(15) : plainRaw, encHex = msg.encrypted_body_rcenc_hex || msg.encrypted_body_hex;
    const e2eeAttrs = { class: "sv-muted", "data-sovret-e2ee-msg": "", "data-envelope-hex": encHex, "data-order-id-hex": orderIdHex, "data-key-version": keyVersion, "data-privacy-tier": orderTier };
    const msgRemoved = () => pMuted(tp("msg_removed", "[Message removed]"));
    let bodyEl;
    if (isStrict) {
      if (isLocalEcho === true && (senderRaw === "buyer" || senderRaw === "customer") && plain) bodyEl = mkEl("p", { class: "sv-message-body" }, plain);
      else if (encHex) bodyEl = mkEl("p", e2eeAttrs, tp("msg_encrypted_strict", "Encrypted message \u2014 unlock with your Strict Account ID above to read."));
      else if (plain) bodyEl = pMuted(tp("msg_strict_blocked", "Blocked unencrypted message in Strict privacy mode."), { role: "alert", "data-sovret-strict-plaintext-blocked": "true" });
      else bodyEl = msgRemoved();
    } else if (plain) bodyEl = mkEl("p", { class: "sv-message-body" }, plain);
    else if (encHex) bodyEl = mkEl("p", e2eeAttrs, tp("msg_e2ee_sent", "End-to-end encrypted message sent to store."));
    else bodyEl = msgRemoved();
    item.append(meta, bodyEl);
    listEl.appendChild(item);
  }

  function renderLivePortalOrder(liveRoot, order) {
    liveRoot.replaceChildren();
    const cur = String(order.currency || "EUR").toUpperCase(), pageRank = tierRank(privacyTierName);
    const rTier = order?.privacy_tier != null ? String(order.privacy_tier).trim().toLowerCase() : "", rRank = rTier ? tierRank(rTier) : 0;
    const mkCard = (title, id, tag = "section", cls = "sv-card sv-portal-card") => {
      const card = mkEl(tag, { id, class: cls }), body = mkEl("div", { class: "sv-card-body" });
      if (title) body.appendChild(mkEl("h3", null, title));
      card.appendChild(body);
      return [card, body];
    };
    const mkField = (id, label, ctrl) => {
      const w = mkEl("div", { class: "sv-field" });
      w.append(mkEl("label", id ? { for: id } : null, label), ctrl);
      return w;
    };
    const secCls = "sv-btn sv-btn-secondary sv-hit", priCls = "sv-btn sv-hit";
    if (pageRank === 0 || (rTier && rRank === 0) || (rRank > 0 && rRank < pageRank)) {
      const [errCard, errBody] = mkCard(tp("security_failed", "Security Verification Failed"));
      errBody.appendChild(pMuted(tp("tier_downgrade_refused", "Refusing to render order: server reported a lower or invalid privacy tier than this store requires."), { role: "alert", "data-sovret-tier-downgrade-error": "true" }));
      liveRoot.appendChild(errCard); liveRoot.hidden = false; return;
    }
    const eRank = Math.max(pageRank, rRank), orderTier = eRank === 3 ? "strict" : eRank === 2 ? "enhanced" : "legacy";
    const isStrict = orderTier === "strict" || privacyTierName === "strict", isLegacy = orderTier === "legacy" && privacyTierName === "legacy";
    const orderIdHex = String(order.order_id_hex || String(order.order_id || "").replace(/-/g, "")).trim().toLowerCase(), keyVersion = Number(order.key_version) || 1;
    const waitAppr = tp("awaiting_staff_approval", "Awaiting Staff E2EE Approval");
    const needId = tp("unlock_strict_first", "Unlock your Strict Account ID above first.");
    const humanReq = tp("human_requested", "Human Support Requested");

    const [hCard, hBody] = mkCard(), topRow = mkEl("div", { class: "sv-header-row" });
    topRow.append(mkEl("h2", null, tp("order_heading", "Order {order}", { order: String(order.order_number || order.order_id || "") })), mkEl("span", { class: "sv-badge" }, humanizeStatus(order.status)));
    hBody.appendChild(topRow);
    if (order.created_at) hBody.appendChild(pMuted(tp("placed_at", "Placed {date}", { date: formatDateShort(order.created_at) })));
    const stage = computeMilestoneStage(order.status);
    if (stage >= 0) {
      const ol = mkEl("ol", { class: "sv-stepper", "aria-label": tp("milestones_aria", "Order milestones") });
      [tp("step_placed", "Order Placed"), tp("step_paid", "Paid"), tp("step_shipped", "Shipped / Ready"), tp("step_delivered", "Delivered")].forEach((lbl, idx) => {
        const state = idx < stage ? "done" : idx === stage ? "active" : "pending";
        ol.appendChild(mkEl("li", { class: "sv-step", "data-state": state, "aria-current": state === "active" ? "step" : undefined }, (state === "done" ? "\u2713 " : "") + lbl));
      });
      hBody.appendChild(ol);
    }
    if (order.invoice_pdf_url) {
      try { const p = mkEl("p"); p.appendChild(mkEl("a", { class: secCls, href: resolveSameOriginHref(order.invoice_pdf_url, false) }, tp("download_invoice", "Download VAT Invoice (PDF)"))); hBody.appendChild(p); } catch {}
    }
    liveRoot.appendChild(hCard);

    const pmObj = (order.payment && typeof order.payment === "object" ? order.payment : null) || (order.payment_method && typeof order.payment_method === "object" ? order.payment_method : null);
    const pmName = pmObj?.display_name || pmObj?.name || pmObj?.label || order.payment_method_label || order.payment_method_name || "";
    const pmInst = pmObj?.instructions || order.payment_instructions || "", pmRef = pmObj?.reference || order.payment_reference || "";
    const pmUrl = safeExternalOrSameOriginHref(pmObj?.checkout_url || pmObj?.payment_url || order.checkout_redirect_url || order.payment_url || "");
    if (pmName || pmInst || pmRef || pmUrl) {
      const [payCard, payBody] = mkCard(tp("payment_details", "Payment Details"));
      if (pmName) { const p = mkEl("p"); p.appendChild(mkEl("strong", null, pmName)); payBody.appendChild(p); }
      if (pmRef) payBody.appendChild(mkEl("p", null, tp("payment_reference", "Reference: {ref}", { ref: String(pmRef) })));
      if (pmInst) payBody.appendChild(mkEl("p", { class: "sv-muted sv-pre-wrap" }, pmInst));
      if (pmUrl) { const p = mkEl("p"); p.appendChild(mkEl("a", { class: priCls, href: pmUrl, rel: "noopener noreferrer" }, tp("open_payment_link", "Open Payment Link"))); payBody.appendChild(p); }
      liveRoot.appendChild(payCard);
    }

    const ships = Array.isArray(order.shipments) ? order.shipments
      : order.shipment && typeof order.shipment === "object" ? [order.shipment]
      : order.tracking_number || order.tracking_url ? [{ carrier_code: order.carrier_code || order.carrier || "", tracking_number: order.tracking_number || "", tracking_url: order.tracking_url || "", status: order.shipment_status || order.status || "", shipped_at: order.shipped_at || null }] : [];
    if (ships.length) {
      const [sCard, sBody] = mkCard(tp("shipment_tracking", "Shipment Tracking"));
      for (const sh of ships) {
        const row = mkEl("div", { class: "sv-shipment-row" }), parts = [];
        if (sh.carrier_code || sh.carrier) parts.push(String(sh.carrier_code || sh.carrier).toUpperCase());
        if (sh.tracking_number) parts.push(tp("tracking_number", "Tracking #{number}", { number: String(sh.tracking_number) }));
        if (sh.status) parts.push("(" + humanizeStatus(sh.status) + ")");
        row.appendChild(mkEl("p", null, parts.join(" \u00b7 ") || tp("shipment_prepared", "Shipment prepared")));
        if (sh.shipped_at) row.appendChild(pMuted(tp("shipped_at", "Shipped {date}", { date: formatDateShort(sh.shipped_at) })));
        const safeTrack = safeExternalOrSameOriginHref(sh.tracking_url);
        if (safeTrack) row.appendChild(mkEl("a", { class: secCls, href: safeTrack, rel: "noopener noreferrer" }, tp("track_shipment", "Track Shipment")));
        sBody.appendChild(row);
      }
      liveRoot.appendChild(sCard);
    }

    const [iCard, iBody] = mkCard(tp("order_summary", "Order Summary"));
    const lineItems = Array.isArray(order.items) ? order.items : Array.isArray(order.lines) ? order.lines : [], itemFb = tp("col_item", "Item");
    if (lineItems.length) {
      const wrap = mkEl("div", { class: "sv-table-wrap" }), table = mkEl("table", { class: "sv-table" }), thead = mkEl("thead"), htr = mkEl("tr"), tbody = mkEl("tbody");
      for (const col of [itemFb, tp("col_qty", "Qty"), tp("col_unit", "Unit"), tp("col_total", "Total")]) htr.appendChild(mkEl("th", null, col));
      thead.appendChild(htr);
      for (const li of lineItems) {
        const tr = mkEl("tr"), title = String(li.title || li.title_snapshot || li.sku || itemFb), qty = Number(li.quantity) || 1;
        const uMin = Number(li.unit_price_minor ?? 0) || 0, lMin = li.line_total_minor !== undefined ? Number(li.line_total_minor) : uMin * qty;
        tr.append(mkEl("td", null, li.sku && li.sku !== title ? title + " (" + li.sku + ")" : title), mkEl("td", null, qty), mkEl("td", null, formatMoney(uMin, cur)), mkEl("td", null, formatMoney(lMin, cur)));
        tbody.appendChild(tr);
      }
      table.append(thead, tbody); wrap.appendChild(table); iBody.appendChild(wrap);
    }
    const totals = mkEl("dl", { class: "sv-totals" });
    const addTot = (label, val, strong) => { const row = mkEl("div", { class: strong ? "sv-totals-row sv-totals-grand" : "sv-totals-row" }); row.append(mkEl("dt", null, label), mkEl("dd", null, val)); totals.appendChild(row); };
    addTot(tp("subtotal", "Subtotal"), formatMoney(order.subtotal_minor ?? 0, cur));
    const discM = Number(order.discount_minor ?? order.order_discount_minor ?? 0) || 0;
    if (discM > 0) addTot(tp("discount", "Discount"), formatMoney(-discM, cur));
    const shipM = Number(order.shipping_minor ?? 0) || 0;
    addTot(tp("shipping", "Shipping"), shipM === 0 ? tp("free", "Free") : formatMoney(shipM, cur));
    const taxM = Number(order.tax_minor ?? 0) || 0;
    if (taxM > 0) addTot(tp("tax", "Tax"), formatMoney(taxM, cur));
    addTot(tp("total", "Total"), formatMoney(order.total_minor ?? 0, cur), true);
    iBody.appendChild(totals);
    liveRoot.appendChild(iCard);

    if (orderTier === "strict" && order.encrypted_fulfillment_hex) {
      const [panel, pBody] = mkCard(tp("unlock_heading", "Unlock Encrypted Order & Digital Keys Locally"), "sovret-portal-order-panel", "article");
      Object.assign(panel.dataset, { envelopeHex: order.encrypted_fulfillment_hex, orderIdHex, keyVersion, privacyTier: orderTier });
      const form = mkEl("form", { id: "sovret-portal-unlock-form", method: "dialog" });
      form.append(
        mkField("portal-strict-id", tp("strict_id_label", "Strict Account ID"), mkEl("input", { id: "portal-strict-id", class: "sv-input", type: "text", "data-sovret-field": "strict_account_id", required: "", autocomplete: "off", placeholder: "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX" })),
        mkEl("button", { type: "submit", class: priCls }, tp("decrypt_locally", "Decrypt Locally")),
        pMuted("", { "data-sovret-portal-status": "", role: "status", "aria-live": "polite" }),
      );
      const outDiv = mkEl("div", { "data-sovret-portal-decrypted": "" }); outDiv.hidden = true;
      pBody.append(pMuted(tp("unlock_desc", "Enter your 28-char Crockford Strict Account ID. Decryption runs 100% locally in WebAssembly.")), form, outDiv);
      liveRoot.appendChild(panel); wireUnlockForm(form);
    }

    const lics = Array.isArray(order.license_deliveries) ? order.license_deliveries : [];
    if (lics.length) {
      const licSec = mkEl("section", { class: "sv-portal-card", "aria-label": tp("licenses_aria", "License keys") }), copyLbl = tp("copy_key", "Copy Key");
      licSec.appendChild(mkEl("h3", null, tp("licenses_heading", "License Keys")));
      lics.forEach((lic, idx) => {
        const [card, body] = mkCard(null, undefined, "article", "sv-card");
        body.appendChild(mkEl("strong", null, lic.title || tp("license_fallback", "License Key #{index}", { index: idx + 1 })));
        const envHex = lic.encrypted_key_rcenc_hex || lic.envelope_hex || "", plainLic = lic.plaintext_license_key || lic.plaintext_key || "";
        if (lic.awaiting_staff_approval) body.appendChild(mkEl("p", { class: "sv-badge" }, waitAppr));
        else if (lic.requires_eu_withdrawal_waiver && !envHex && !plainLic) body.appendChild(pMuted(tp("waiver_required_license", "EU/UK 14-day digital withdrawal waiver required before release."), { "data-sovret-waiver-required": "true" }));
        else if (envHex) {
          card.setAttribute("data-sovret-license-card", "");
          Object.assign(card.dataset, { licenseEnvelopeHex: String(envHex), orderIdHex, resourceIdHex: orderIdHex, envelopeKind: "1", schemaVersion: "2", customerKeyVersion: String(lic.buyer_key_version || lic.customer_key_version || 1), filename: String(lic.filename || "license-key-" + (idx + 1)), privacyTier: orderTier });
          const pre = mkEl("pre", { "data-sovret-license-plaintext": "" }), nav = mkEl("div", { class: "sv-nav" });
          const copyBtn = mkEl("button", { type: "button", class: priCls, "data-sovret-copy-license": "" }, copyLbl);
          const saveBtn = mkEl("button", { type: "button", class: secCls, "data-sovret-save-license": "" }, tp("save_txt", "Save .txt"));
          pre.hidden = copyBtn.hidden = saveBtn.hidden = true;
          nav.append(copyBtn, saveBtn);
          body.append(pMuted(tp("unlock_to_reveal_license", "Unlock above with your Strict Account ID to reveal your license key."), { "data-sovret-license-status": "" }), pre, nav);
        } else if (plainLic && !isStrict) {
          const keyText = String(plainLic), st = pMuted(""), copyBtn = mkEl("button", { type: "button", class: priCls }, copyLbl);
          copyBtn.onclick = () => copyToClipboard(keyText, st, licCopiedMsg());
          body.append(mkEl("pre", null, keyText), copyBtn, st);
        } else if (plainLic) body.appendChild(pMuted(tp("license_strict_blocked", "Blocked unencrypted license key in Strict privacy mode."), { role: "alert", "data-sovret-strict-plaintext-blocked": "true" }));
        else body.appendChild(pMuted(tp("available_after_payment", "Available once payment is confirmed.")));
        licSec.appendChild(card);
      });
      liveRoot.appendChild(licSec);
    }

    const dFiles = Array.isArray(order.digital_files) ? order.digital_files : Array.isArray(order.digital_entitlements) ? order.digital_entitlements : [];
    if (dFiles.length) {
      const dfSec = mkEl("section", { class: "sv-portal-card", "aria-label": tp("downloads_aria", "Digital downloads") });
      dfSec.appendChild(mkEl("h3", null, tp("downloads_heading", "Digital Downloads")));
      dFiles.forEach((df, idx) => {
        const [card, body] = mkCard(null, undefined, "article", "sv-card");
        const fname = String(df.filename || df.display_filename || df.title || df.delivery_mode || tp("download_fallback", "Digital Download #{index}", { index: idx + 1 }));
        body.appendChild(mkEl("strong", null, fname));
        if (df.download_count !== undefined && df.max_downloads != null) body.appendChild(pMuted(tp("downloads_used", "Downloads used: {used} / {max}", { used: df.download_count, max: df.max_downloads })));
        const dMode = String(df.delivery_mode || "").trim().toLowerCase(), grantHex = String(df.encrypted_delivery_rcenc_hex || "").trim();
        const isE2ee = df.is_e2ee_rcstr === true || df.client_encrypted === true || dMode === "e2ee_staff_approved" || Boolean(grantHex) || isStrict;
        const dlUrl = String(df.download_url || "").trim();
        if (df.awaiting_staff_approval) body.appendChild(mkEl("p", { class: "sv-badge" }, waitAppr));
        else if (df.revoked) body.appendChild(mkEl("p", { class: "sv-badge" }, tp("download_revoked", "Download Revoked")));
        else if (df.requires_eu_withdrawal_waiver && !df.eu_withdrawal_waived_at) body.appendChild(pMuted(tp("waiver_required_download", "EU/UK 14-day digital withdrawal waiver required before download."), { "data-sovret-waiver-required": "true" }));
        else if (isE2ee && (dlUrl || grantHex)) {
          const statusId = "sovret-df-status-" + idx;
          const btn = mkEl("button", {
            type: "button", class: priCls, "data-sovret-e2ee-file-btn": "",
            "data-download-url": dlUrl || undefined, "data-file-dek-grant-hex": grantHex || undefined,
            "data-grant-schema-version": grantHex ? df.grant_schema_version || 3 : undefined, "data-order-id-hex": orderIdHex,
            "data-file-id-hex": String(df.file_id_hex || String(df.digital_asset_id || df.id || "").replace(/-/g, "") || orderIdHex).toLowerCase(),
            "data-filename": fname, "data-customer-key-version": df.buyer_key_version || df.customer_key_version || 1,
            "data-key-version": df.key_version || keyVersion, "data-envelope-kind": df.envelope_kind || undefined,
            "data-schema-version": df.schema_version || undefined, "data-privacy-tier": orderTier, "data-is-e2ee-rcstr": "true", "data-status-id": statusId,
          }, dlUrl ? tp("decrypt_download", "Decrypt & Download File") : tp("unlock_file_key", "Unlock E2EE File Key"));
          btn.disabled = !activeStrictAccountId;
          body.append(btn, pMuted("", { id: statusId, role: "status" }));
        } else if (dlUrl && !isE2ee && !isStrict) {
          try { const a = mkEl("a", { class: priCls, href: classifyDownloadUrl(dlUrl).href, rel: "noopener noreferrer" }, tp("download_file", "Download File")); a.download = sanitizeDownloadFilename(fname, "download"); body.appendChild(a); } catch {}
        } else body.appendChild(pMuted(tp("status_line", "Status: {status}", { status: humanizeStatus(df.status || "pending") })));
        dfSec.appendChild(card);
      });
      liveRoot.appendChild(dfSec);
    }

    const [msgCard, msgBody] = mkCard(tp("messages_heading", "Order Messages"), "sovret-portal-messages-section");
    const msgList = mkEl("div", { id: "sovret-portal-messages-list", class: "sv-messages" });
    const rawMsgs = Array.isArray(order.messages) ? order.messages : Array.isArray(order.portal_messages) ? order.portal_messages : [];
    if (!rawMsgs.length) msgList.appendChild(pMuted(tp("messages_empty", "No messages yet. Need help with your order? Send a message below."), { "data-sovret-messages-empty": "" }));
    else for (const m of rawMsgs) appendMessageItem(msgList, m, orderIdHex, orderTier, keyVersion);
    msgBody.appendChild(msgList);

    const msgForm = mkEl("form", { id: "sovret-portal-message-form", class: "sv-message-form", method: "dialog" });
    const msgArea = mkEl("textarea", { id: "sovret-portal-message-input", class: "sv-input", "data-sovret-field": "body", rows: 3, maxlength: 4000, required: "", placeholder: tp("message_placeholder", "Write a message to the merchant...") });
    const msgActions = mkEl("div", { class: "sv-actions" }), msgBtn = mkEl("button", { type: "submit", class: priCls }, tp("send_message", "Send Message"));
    const escBtn = mkEl("button", { id: "sovret-portal-escape-btn", type: "button", class: "sv-btn sv-btn-secondary sv-btn-sm", "data-sovret-strict-direct-human": isStrict ? "true" : undefined }, isStrict ? tp("strict_direct_human", "Direct Human Support (Strict E2EE)") : tp("speak_to_human", "Speak to a Human"));
    msgActions.append(msgBtn, escBtn);
    const msgSt = pMuted("", { id: "sovret-portal-message-status", role: "status", "aria-live": "polite" });
    const postPortal = (path, body) => fetchSameOriginJson(path.includes("?") ? path : path + storeQuery(), { method: "POST", headers: { "content-type": "application/json", "X-Sovret-Portal-Token": activePortalToken }, body: typeof body === "string" ? body : JSON.stringify(body) });

    escBtn.addEventListener("click", async () => {
      if (isStrict) { msgSt.textContent = tp("strict_human_info", "Strict Zero-Knowledge orders communicate directly with human store staff \u2014 AI and triage are disabled."); return; }
      if (!activePortalToken) return;
      escBtn.disabled = true;
      msgSt.textContent = tp("connecting_human", "Connecting you to human support...");
      try {
        const { resp, data } = await postPortal("/api/v1/store/portal/messages/escape", "{}");
        if (!resp.ok) throw new Error(extractApiError(data, tp("human_connect_error", "Could not connect to human support.")));
        escBtn.textContent = humanReq;
        msgSt.textContent = tp("human_connected", "Connected to human support \u2014 automated AI replies are paused.");
      } catch (err) { escBtn.disabled = false; msgSt.textContent = String(err.message || err); }
    });

    async function encPortalHex(plainText) {
      const wasm = await loadCryptoWasm(), skl = await fetchVerifiedStoreKeys(wasm), orgKey = skl.fulfillment || skl.org_master;
      if (!orgKey) throw new Error("store SKL missing active encryption key");
      const recs = [{ recipient_type: 1, key_id_hex: orgKey.key_id_hex, key_version: orgKey.key_version, xwing_public_key_hex: orgKey.xwing_pk_hex }];
      if (isStrict) {
        const raw = activeStrictAccountId || findStrictIdInput(byId("sovret-portal-unlock-form") || doc)?.value.trim() || "";
        if (!raw) throw new Error(needId);
        const sess = JSON.parse(wasm.derive_strict_session_json(wasm.validate_strict_account_id(raw), tenantIdHex));
        recs.push({ recipient_type: 2, key_id_hex: sess.xwing_key_id_hex, key_version: 1, xwing_public_key_hex: sess.xwing_public_key_hex });
      }
      const pt = new TextEncoder().encode(plainText);
      try { return bytesToHex(wasm.encrypt_rcenc_xwing(pt, tenantIdHex, orderIdHex, 3, parsePrivacyTier(orderTier), 1, JSON.stringify(recs))); }
      finally { wasm.wipe_bytes(pt); }
    }

    async function attachPow(payloadObj) {
      if (typeof win.SovretLive?.fetchAndSolvePow === "function") {
        try { const pow = await win.SovretLive.fetchAndSolvePow("support_message"); payloadObj.pow_session_nonce = pow.sessionNonce; payloadObj.pow_payload_b64 = pow.powPayloadB64; } catch {}
      }
    }

    msgForm.append(mkField("sovret-portal-message-input", isLegacy ? tp("message_label", "Message to Store") : tp("message_label_e2ee", "Encrypted Message to Store"), msgArea), msgActions, msgSt);
    msgForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const text = msgArea.value.trim();
      if (!text || !activePortalToken) return;
      msgBtn.disabled = true;
      msgSt.textContent = tp("sending_message", "Sending message...");
      try {
        const payload = isLegacy ? { plaintext_body: text } : { encrypted_body_rcenc_hex: await encPortalHex(text) };
        await attachPow(payload);
        const { resp, data } = await postPortal("/api/v1/store/portal/messages", payload);
        if (!resp.ok) throw new Error(extractApiError(data, tp("message_send_error", "Could not send message.")));
        msgArea.value = "";
        appendMessageItem(msgList, { sender: "buyer", plaintext_body: text, created_at: data?.created_at || new Date().toISOString() }, orderIdHex, orderTier, keyVersion, true);
        const ai = !isStrict && data ? extractAiReply(data.ai_reply) : null;
        if (ai) {
          appendMessageItem(msgList, { sender: "system", sender_type: "ai", is_ai: true, plaintext_body: ai.text, created_at: ai.createdAt || new Date().toISOString() }, orderIdHex, orderTier, keyVersion, false);
          msgSt.textContent = tp("ai_replied", "AI Assistant replied. Use Speak to a Human anytime.");
        } else if (data?.handed_off_to_human) {
          if (!isStrict) { escBtn.disabled = true; escBtn.textContent = humanReq; }
          msgSt.textContent = tp("routed_to_human", "Message routed to human store staff.");
        } else msgSt.textContent = tp("message_sent", "Message sent.");
      } catch (err) { msgSt.textContent = String(err.message || err); }
      finally { msgBtn.disabled = false; }
    });
    msgBody.appendChild(msgForm); liveRoot.appendChild(msgCard);

    const canRma = /^(?:paid|fulfilled|partially_fulfilled|delivered|completed|partially_refunded)$/.test(String(order.status || "").trim().toLowerCase());
    const exRet = Array.isArray(order.returns) ? order.returns : [], rmaItems = lineItems.filter((li) => Boolean(li && (li.id || li.order_item_id)));
    if (exRet.length || (canRma && rmaItems.length)) {
      const [rmaCard, rmaBody] = mkCard(tp("rma_heading", "Returns & Refunds (RMA)"), "sovret-portal-rma-section");
      const rmaList = mkEl("div", { id: "sovret-portal-returns-list" });
      const addRetRow = (r) => rmaList.appendChild(pMuted(String(r.rma_number || r.id || tp("rma_return_fallback", "Return")) + " \u2014 " + humanizeStatus(r.status || "requested") + (r.reason_code ? " \u00b7 " + tp("rma_reason." + r.reason_code, r.reason_code) : "")));
      exRet.forEach(addRetRow);
      rmaBody.appendChild(rmaList);
      if (canRma && rmaItems.length) {
        const rmaForm = mkEl("form", { id: "sovret-portal-return-form", method: "dialog" }), itemsBox = mkEl("div", { class: "sv-field" }), rmaRows = [];
        itemsBox.appendChild(mkEl("label", null, tp("rma_select_items", "Select Items to Return")));
        rmaItems.forEach((li, idx) => {
          const itemId = String(li.id || li.order_item_id || "").trim(), maxQ = Math.max(1, Number.parseInt(String(li.quantity || 1), 10) || 1);
          const unitM = Number(li.unit_price_minor ?? 0) || 0, lineM = li.line_total_minor !== undefined ? Number(li.line_total_minor) : unitM * maxQ;
          const cb = mkEl("input", { type: "checkbox", "data-sovret-rma-line": itemId, "data-order-item-id": itemId }); cb.checked = idx === 0;
          const qtyEl = mkEl("input", { type: "number", min: 1, max: maxQ, "data-sovret-rma-qty": itemId, value: maxQ });
          rmaRows.push({ cb, qtyEl, itemId, maxQ, unitM, lineM });
          const row = mkEl("div", { class: "sv-rma-line-row" });
          row.append(cb, mkEl("span", null, " " + String(li.title || li.title_snapshot || li.sku || itemFb) + " "), qtyEl);
          itemsBox.appendChild(row);
        });
        const mkSel = (id, label, field, opts) => {
          const s = mkEl("select", { id, class: "sv-input", "data-sovret-field": field });
          for (const [v, lbl] of opts) s.appendChild(mkEl("option", { value: v }, lbl));
          s.value = opts[0][0]; return [mkField(id, label, s), s];
        };
        const [rField, rSel] = mkSel("sovret-rma-reason", tp("rma_reason_label", "Return Reason"), "reason_code", [
          ["damaged", tp("rma_reason.damaged", "Damaged")], ["defective", tp("rma_reason.defective", "Defective")],
          ["wrong_item", tp("rma_reason.wrong_item", "Wrong item")], ["not_as_described", tp("rma_reason.not_as_described", "Not as described")],
          ["changed_mind", tp("rma_reason.changed_mind", "Changed mind")], ["other", tp("rma_reason.other", "Other")],
        ]);
        const [mField, mSel] = mkSel("sovret-rma-refund-method", tp("rma_method_label", "Refund Method"), "refund_method", [
          ["original_payment", tp("rma_method.original_payment", "Original payment")], ["store_credit", tp("rma_method.store_credit", "Store credit")],
        ]);
        const noteArea = mkEl("textarea", { id: "sovret-rma-note", class: "sv-input", "data-sovret-field": "buyer_note", rows: 2, maxlength: 2000, placeholder: tp("rma_note_placeholder", "Return details...") });
        const rmaSub = mkEl("button", { id: "sovret-rma-submit", type: "submit", class: secCls }, tp("rma_submit", "Request Return (RMA)"));
        const rmaSt = pMuted("", { id: "sovret-rma-status", role: "status", "aria-live": "polite" });
        rmaForm.append(itemsBox, rField, mField, mkField("sovret-rma-note", isLegacy ? tp("rma_note_label", "Return Note (Optional)") : tp("rma_note_label_e2ee", "Encrypted Return Note (Optional)"), noteArea), rmaSub, rmaSt);
        rmaForm.addEventListener("submit", async (ev) => {
          ev.preventDefault();
          if (!activePortalToken) return;
          const lines = [];
          for (const { cb, qtyEl, itemId, maxQ, unitM, lineM } of rmaRows) {
            if (!cb.checked) continue;
            const qty = Math.min(maxQ, Math.max(1, Number.parseInt(qtyEl.value || String(maxQ), 10) || 1));
            lines.push({ order_item_id: itemId, quantity: qty, refund_line_minor: Math.max(0, lineM > 0 ? Math.round((lineM * qty) / maxQ) : unitM * qty) });
          }
          if (!lines.length) { rmaSt.textContent = tp("rma_select_one", "Select at least one item to return."); return; }
          const rCode = String(rSel.value || "other").trim().slice(0, 64), noteText = noteArea.value.trim();
          rmaSub.disabled = true;
          rmaSt.textContent = tp("rma_submitting", "Submitting return request...");
          try {
            const payload = { reason_code: rCode, refund_method: String(mSel.value || "original_payment").trim(), lines };
            if (noteText) { if (isLegacy) payload.buyer_note = noteText; else payload.encrypted_note_rcenc_hex = await encPortalHex(noteText); }
            await attachPow(payload);
            const ep = typeof order.return_request_url === "string" && order.return_request_url.trim() ? order.return_request_url.trim() : "/api/v1/store/portal/returns";
            const { resp, data } = await postPortal(ep, payload);
            if (!resp.ok) throw new Error(extractApiError(data, tp("rma_error", "Could not submit return request.")));
            noteArea.value = "";
            addRetRow({ rma_number: data.rma_number || data.id || "RMA", status: data.status || "requested", reason_code: rCode });
            rmaSt.textContent = data?.rma_number ? tp("rma_submitted_num", "Return request submitted ({number}).", { number: data.rma_number }) : tp("rma_submitted", "Return request submitted.");
          } catch (err) { rmaSt.textContent = String(err.message || err); }
          finally { rmaSub.disabled = false; }
        });
        rmaBody.appendChild(rmaForm);
      }
      liveRoot.appendChild(rmaCard);
    }
    liveRoot.hidden = false;
  }

  async function loadLivePortalOrder(token) {
    const cleanToken = String(token || "").trim(), liveRoot = byId("sovret-portal-live-root"), emptyEl = byId("sovret-portal-empty"), lookupStatus = byId("sovret-portal-lookup-status");
    if (!cleanToken || !liveRoot) return;
    if (lookupStatus) lookupStatus.textContent = tp("loading_order", "Loading your order...");
    try {
      const { resp, data } = await fetchSameOriginJson("/api/v1/store/portal/order" + storeQuery(), { method: "GET", headers: { "X-Sovret-Portal-Token": cleanToken } });
      if (!resp.ok) {
        const msg = extractApiError(data, tp("order_not_found", "Order not found or access token is invalid."));
        if (resp.status === 401 || resp.status === 403) tokenStorage("del");
        if (lookupStatus) lookupStatus.textContent = msg;
        else { liveRoot.replaceChildren(pMuted(msg)); liveRoot.hidden = false; }
        if (emptyEl) emptyEl.hidden = false;
        return;
      }
      activePortalToken = cleanToken; activeOrder = data; tokenStorage("set", cleanToken);
      if (lookupStatus) lookupStatus.textContent = "";
      if (emptyEl) emptyEl.hidden = true;
      renderLivePortalOrder(liveRoot, activeOrder);
    } catch (err) { if (lookupStatus) lookupStatus.textContent = tp("load_order_error", "Could not load order: {error}", { error: String(err.message || err) }); }
  }

  const existingUnlockForm = byId("sovret-portal-unlock-form");
  if (existingUnlockForm) wireUnlockForm(existingUnlockForm);
  const lookupForm = byId("sovret-portal-lookup-form");
  if (lookupForm) {
    lookupForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const tokenVal = lookupForm.querySelector("input[data-sovret-field='portal_token'], #sovret-portal-token-input, input[name='portal_token']")?.value.trim() || "";
      const st = byId("sovret-portal-lookup-status");
      if (!tokenVal) { if (st) st.textContent = tp("enter_token", "Enter your order access token."); return; }
      await loadLivePortalOrder(tokenVal);
    });
    const lookupSubmit = lookupForm.querySelector("button[type='submit']");
    if (lookupSubmit) lookupSubmit.disabled = false;
  }

  let initialToken = "";
  const hashMatch = (win.location.hash || "").match(/(?:^#|&)token=([^&]+)/);
  if (hashMatch && hashMatch[1]) {
    try { initialToken = decodeURIComponent(hashMatch[1]).trim(); } catch { initialToken = hashMatch[1].trim(); }
    win.history?.replaceState?.(null, "", win.location.pathname + win.location.search);
    if (initialToken) tokenStorage("set", initialToken);
  } else initialToken = tokenStorage("get");
  if (initialToken && byId("sovret-portal-live-root")) void loadLivePortalOrder(initialToken);

  doc.addEventListener("click", (ev) => {
    const fileBtn = ev.target?.closest?.("[data-sovret-e2ee-file-btn]");
    if (!fileBtn) return;
    ev.preventDefault();
    const accountId = activeStrictAccountId || findStrictIdInput(byId("sovret-portal-unlock-form") || doc)?.value.trim() || "";
    if (accountId) void decryptDigitalFileButton(fileBtn, accountId);
  });
})();

/* Sovret Buyer Tracking, Strict Zero-Knowledge Portal & E2EE Digital Delivery (portal.js)
 * Public AGPL-3.0 auditable client runtime (ADR-026, ADR-032).
 * Loaded ONLY on /portal pages; self-contained, strict CSP safe (zero eval, zero innerHTML),
 * performs 100% local WASM decryption and buffer wiping.
 */
(() => {
  "use strict";

  const MAX_RCSTR_DOWNLOAD_BYTES = 33 * 1024 * 1024;
  const PORTAL_TOKEN_KEY = "sovret_portal_token";

  const root = document.documentElement;
  const tenantIdHex = (root.dataset.tenantIdHex || "").trim().toLowerCase();
  const privacyTierName = (root.dataset.privacyTier || "").trim().toLowerCase();
  const wasmJsPath = root.dataset.wasmJsPath || "";
  const wasmBinPath = root.dataset.wasmBinPath || "";

  let wasmPromise = null;
  let activePortalToken = "";
  let activeOrder = null;
  let activeStrictAccountId = "";
  const memCheckpoints = new Map();

  function getStoreSlug() {
    if (root.dataset.storeSlug) return root.dataset.storeSlug;
    try {
      const sp = new URLSearchParams(window.location.search || "");
      return sp.get("store") || "";
    } catch {
      return "";
    }
  }

  function storeQuery(extra) {
    const params = new URLSearchParams();
    const slug = getStoreSlug();
    if (slug) params.set("store", slug);
    if (extra) {
      for (const [k, v] of Object.entries(extra)) {
        if (v !== undefined && v !== null && v !== "") params.set(k, String(v));
      }
    }
    const qs = params.toString();
    return qs ? "?" + qs : "";
  }

  function tierRank(name) {
    const clean = String(name || "").trim().toLowerCase();
    if (clean === "legacy") return 1;
    if (clean === "enhanced") return 2;
    if (clean === "strict") return 3;
    return 0;
  }

  function parsePrivacyTier(name) {
    const rank = tierRank(name);
    if (rank > 0) return rank;
    throw new Error("unknown or missing store privacy tier");
  }

  function findStrictIdInput(scope) {
    const rootNode = scope || document;
    return rootNode.querySelector(
      "input[data-sovret-field='strict_account_id'], #portal-strict-id, input[name='strict_account_id']",
    );
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function hexToBytes(hex) {
    const clean = String(hex || "").trim();
    if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
      throw new Error("invalid hex payload");
    }
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i += 1) {
      out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function formatMoney(minor, currency) {
    const n = Number(minor);
    if (!Number.isFinite(n)) return "";
    const cur = String(currency || "EUR").trim().toUpperCase();
    const neg = n < 0 ? "-" : "";
    const abs = Math.abs(n);
    if (cur === "JPY" || cur === "KRW") {
      const sym = cur === "JPY" ? "\u00a5" : "\u20a9";
      return neg + sym + String(Math.round(abs));
    }
    const dec = (abs / 100).toFixed(2);
    if (cur === "EUR") return neg + "\u20ac" + dec;
    if (cur === "USD") return neg + "$" + dec;
    if (cur === "GBP") return neg + "\u00a3" + dec;
    return neg + (cur ? cur + " " : "") + dec;
  }

  function formatDateShort(raw) {
    if (!raw) return "";
    const ms = Date.parse(String(raw));
    if (!Number.isFinite(ms)) return String(raw);
    const d = new Date(ms);
    return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  }

  function sanitizeDownloadFilename(raw, fallback) {
    const cleaned = String(raw || "")
      .replace(/[\u0000-\u001f\u007f\\/]+/g, "_")
      .replace(/[^A-Za-z0-9._-]+/g, "_")
      .replace(/\.{2,}/g, "_")
      .replace(/^[._]+|[._]+$/g, "")
      .slice(0, 128);
    return cleaned && cleaned !== "." && cleaned !== ".." ? cleaned : fallback;
  }

  function resolveSameOriginHref(rawUrl, requireWasmAssetPrefix) {
    const origin = window.location.origin;
    if (!origin || origin === "null") {
      throw new Error("opaque origin rejected");
    }
    const raw = String(rawUrl || "").trim();
    if (!raw || raw.includes("\\")) {
      throw new Error("missing or invalid same-origin asset path");
    }
    const resolved = new URL(raw, origin);
    if (
      resolved.origin !== origin ||
      (resolved.protocol !== "https:" && resolved.protocol !== "http:") ||
      !resolved.pathname.startsWith("/") ||
      resolved.pathname.startsWith("//")
    ) {
      throw new Error("cross-origin URL rejected");
    }
    if (
      requireWasmAssetPrefix &&
      (!resolved.pathname.startsWith("/assets/v") || resolved.pathname.includes(".."))
    ) {
      throw new Error("unpinned WASM asset path rejected");
    }
    return resolved.href;
  }

  function safeExternalOrSameOriginHref(rawUrl) {
    const raw = String(rawUrl || "").trim();
    if (!raw || raw.includes("\\") || raw.startsWith("//") || /[\u0000-\u001f\u007f]/.test(raw)) {
      return null;
    }
    try {
      const origin = window.location.origin;
      const resolved = new URL(raw, origin && origin !== "null" ? origin : undefined);
      if (resolved.protocol === "https:") return resolved.href;
      if (resolved.protocol === "http:" && origin && resolved.origin === origin) {
        return resolved.href;
      }
      return null;
    } catch {
      return null;
    }
  }

  function extractApiError(resJson, fallback) {
    if (resJson && typeof resJson === "object") {
      if (typeof resJson.detail === "string" && resJson.detail.trim()) {
        return resJson.detail.trim();
      }
      if (typeof resJson.title === "string" && resJson.title.trim()) {
        return resJson.title.trim();
      }
    }
    return fallback;
  }

  async function fetchSameOriginJson(pathWithQuery, opts) {
    const href = resolveSameOriginHref(pathWithQuery, false);
    const resp = await fetch(href, {
      ...(opts || {}),
      credentials: "same-origin",
      redirect: "error",
    });
    const data = await resp.json().catch(() => ({}));
    return { resp, data };
  }

  async function loadCryptoWasm() {
    if (!wasmPromise) {
      wasmPromise = (async () => {
        const jsHref = resolveSameOriginHref(wasmJsPath, true);
        const binHref = resolveSameOriginHref(wasmBinPath, true);
        const mod = await import(jsHref);
        await mod.default(binHref);
        return mod;
      })().catch((err) => {
        wasmPromise = null;
        throw err;
      });
    }
    return wasmPromise;
  }

  async function fetchVerifiedStoreKeys(wasm) {
    if (!/^[0-9a-f]{32}$/.test(tenantIdHex)) {
      throw new Error("missing or invalid 32-hex store tenant ID");
    }
    const storageKey = "sovret_skl_checkpoint:" + tenantIdHex;
    let storedPin = memCheckpoints.get(tenantIdHex) || null;
    try {
      if (window.localStorage) {
        const lsVal = window.localStorage.getItem(storageKey);
        if (lsVal) storedPin = lsVal;
      }
    } catch {}
    const datasetPin = String(root.dataset.sklCheckpointJson || "").trim() || null;

    const sklHref = resolveSameOriginHref("/.well-known/sovret-skl.json" + storeQuery(), false);
    const resp = await fetch(sklHref, { credentials: "same-origin", redirect: "error" });
    if (!resp.ok) {
      throw new Error("failed to fetch store Signed Key List (SKL)");
    }
    const sklText = await resp.text();
    let verifiedJson;
    if (storedPin && datasetPin && storedPin !== datasetPin) {
      wasm.verify_skl_json(tenantIdHex, sklText, datasetPin);
      verifiedJson = wasm.verify_skl_json(tenantIdHex, sklText, storedPin);
    } else {
      verifiedJson = wasm.verify_skl_json(tenantIdHex, sklText, storedPin || datasetPin);
    }
    const verified = JSON.parse(verifiedJson);
    if (
      !verified ||
      !Number.isInteger(verified.latest_seq) ||
      verified.latest_seq < 0 ||
      !/^[0-9a-f]{64}$/i.test(verified.latest_entry_hash_hex || "") ||
      !/^[0-9a-f]{64}$/i.test(verified.current_identity_pk_hex || "")
    ) {
      throw new Error("verified SKL summary missing checkpoint fields");
    }
    const nextCheckpointJson = JSON.stringify({
      seq: verified.latest_seq,
      entry_hash_hex: verified.latest_entry_hash_hex,
      identity_ed25519_pk_hex: verified.current_identity_pk_hex,
    });
    memCheckpoints.set(tenantIdHex, nextCheckpointJson);
    try {
      if (window.localStorage) {
        window.localStorage.setItem(storageKey, nextCheckpointJson);
      }
    } catch {}
    return verified;
  }

  async function readBoundedResponseBytes(resp, maxBytes) {
    const clHeader =
      resp.headers && typeof resp.headers.get === "function"
        ? resp.headers.get("content-length")
        : null;
    if (clHeader !== null && clHeader !== "") {
      const declared = Number.parseInt(clHeader, 10);
      if (!Number.isFinite(declared) || declared < 0 || declared > maxBytes) {
        if (resp.body && typeof resp.body.cancel === "function") {
          await resp.body.cancel().catch(() => {});
        }
        throw new Error("encrypted download exceeds 33 MiB browser limit");
      }
    }
    if (resp.body && typeof resp.body.getReader === "function") {
      const reader = resp.body.getReader();
      const chunks = [];
      let total = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
          total += chunk.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            throw new Error("encrypted download exceeds 33 MiB browser limit");
          }
          chunks.push(chunk);
        }
      } finally {
        reader.releaseLock();
      }
      const out = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        out.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return out;
    }
    const buf = await resp.arrayBuffer();
    if (buf.byteLength > maxBytes) {
      throw new Error("encrypted download exceeds 33 MiB browser limit");
    }
    return new Uint8Array(buf);
  }

  const FIELD_LABELS = {
    full_name: "Full Name",
    middle_name: "Middle Name",
    email: "Email",
    street: "Street Address",
    postal_code: "Postal Code",
    city: "City",
    state_region: "State / Region",
    state: "State / Region",
    destination_country: "Country",
    country: "Country",
    phone: "Phone",
  };

  function humanizeKey(key) {
    if (Object.prototype.hasOwnProperty.call(FIELD_LABELS, key)) {
      return FIELD_LABELS[key];
    }
    return String(key || "")
      .replace(/_/g, " ")
      .replace(/\b\w/g, (c) => c.toUpperCase());
  }

  function renderDecryptedOrderDetails(outEl, rawText) {
    outEl.replaceChildren();
    let parsed = null;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      parsed = null;
    }

    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const dl = document.createElement("dl");
      dl.className = "sv-kv-list";
      let count = 0;
      for (const [k, v] of Object.entries(parsed)) {
        if (v === null || v === undefined || String(v).trim() === "") continue;
        const row = document.createElement("div");
        row.className = "sv-kv-row";
        const dt = document.createElement("dt");
        dt.textContent = humanizeKey(k);
        const dd = document.createElement("dd");
        dd.textContent = typeof v === "object" ? JSON.stringify(v) : String(v);
        row.append(dt, dd);
        dl.appendChild(row);
        count += 1;
      }
      if (count > 0) {
        outEl.appendChild(dl);
      } else {
        const empty = document.createElement("p");
        empty.className = "sv-muted";
        empty.textContent = "No recipient details stored in this envelope.";
        outEl.appendChild(empty);
      }
    } else {
      const pre = document.createElement("pre");
      pre.className = "sovret-portal-json";
      pre.textContent = rawText;
      outEl.appendChild(pre);
    }
    outEl.hidden = false;
  }

  async function decryptStrictOrderPanel(panel, accountIdRaw) {
    const statusEl = panel.querySelector("[data-sovret-portal-status]");
    const outEl = panel.querySelector("[data-sovret-portal-decrypted]");
    const envelopeHex = panel.dataset.envelopeHex || "";
    const orderIdHex = (panel.dataset.orderIdHex || "").trim().toLowerCase();
    const keyVersion = Number.parseInt(panel.dataset.keyVersion || "1", 10) || 1;
    const tierName = panel.dataset.privacyTier || privacyTierName;
    if (!envelopeHex || !orderIdHex || !outEl) return;

    if (statusEl) statusEl.textContent = "Decrypting order in WebAssembly...";
    try {
      const tierByte = parsePrivacyTier(tierName);
      const wasm = await loadCryptoWasm();
      const canonicalId = wasm.validate_strict_account_id(accountIdRaw);
      const ct = hexToBytes(envelopeHex);
      const pt = wasm.decrypt_rcenc_strict_customer(
        ct,
        canonicalId,
        tenantIdHex,
        orderIdHex,
        1, // OrderFulfillment
        tierByte,
        1,
        keyVersion,
      );
      let text = "";
      try {
        text = new TextDecoder("utf-8", { fatal: true }).decode(pt);
      } finally {
        wasm.wipe_bytes(pt);
      }

      renderDecryptedOrderDetails(outEl, text);
      if (statusEl) statusEl.textContent = "Order decrypted locally (keys never left your browser).";
    } catch (err) {
      if (statusEl) statusEl.textContent = "Decryption failed: " + String(err.message || err);
    }
  }

  async function decryptLicenseKeyCard(card, accountIdRaw) {
    const statusEl = card.querySelector("[data-sovret-license-status]");
    const revealEl = card.querySelector("[data-sovret-license-plaintext]");
    const copyBtn = card.querySelector("[data-sovret-copy-license]");
    const saveBtn = card.querySelector("[data-sovret-save-license]");
    const envelopeHex = card.dataset.licenseEnvelopeHex || "";
    const resourceIdHex = (card.dataset.resourceIdHex || "").trim().toLowerCase();
    const keyVersion = Number.parseInt(card.dataset.keyVersion || "1", 10) || 1;
    const tierName = card.dataset.privacyTier || privacyTierName;

    if (!envelopeHex || !resourceIdHex || !revealEl) return;
    if (statusEl) statusEl.textContent = "Decrypting license key locally...";
    try {
      const tierByte = parsePrivacyTier(tierName);
      const wasm = await loadCryptoWasm();
      const canonicalId = wasm.validate_strict_account_id(accountIdRaw);
      const ct = hexToBytes(envelopeHex);
      const pt = wasm.decrypt_rcenc_strict_customer(
        ct,
        canonicalId,
        tenantIdHex,
        resourceIdHex,
        3, // PortalMessage / E2EE license envelope
        tierByte,
        1,
        keyVersion,
      );
      let keyText = "";
      try {
        keyText = new TextDecoder("utf-8", { fatal: true }).decode(pt);
      } finally {
        wasm.wipe_bytes(pt);
      }

      revealEl.textContent = keyText;
      revealEl.hidden = false;
      if (copyBtn) {
        copyBtn.hidden = false;
        copyBtn.onclick = async () => {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(keyText);
            if (statusEl) statusEl.textContent = "License key copied to clipboard.";
          }
        };
      }
      if (saveBtn) {
        saveBtn.hidden = false;
        const safeBase = sanitizeDownloadFilename(card.dataset.filename || "license-key", "license-key");
        saveBtn.onclick = () => {
          const blob = new Blob([keyText, "\n"], { type: "text/plain;charset=utf-8" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = safeBase.endsWith(".txt") ? safeBase : safeBase + ".txt";
          a.click();
          window.setTimeout(() => URL.revokeObjectURL(url), 1000);
        };
      }
      if (statusEl) statusEl.textContent = "Decrypted locally in WebAssembly.";
    } catch (err) {
      if (statusEl) statusEl.textContent = "Could not decrypt license key: " + String(err.message || err);
    }
  }

  async function decryptE2eePortalMessage(msgEl, accountIdRaw) {
    const envelopeHex = msgEl.dataset.envelopeHex || "";
    const orderIdHex = (msgEl.dataset.orderIdHex || "").trim().toLowerCase();
    const keyVersion = Number.parseInt(msgEl.dataset.keyVersion || "1", 10) || 1;
    const tierName = msgEl.dataset.privacyTier || privacyTierName;
    if (!envelopeHex || !orderIdHex) return;

    try {
      const tierByte = parsePrivacyTier(tierName);
      const wasm = await loadCryptoWasm();
      const canonicalId = wasm.validate_strict_account_id(accountIdRaw);
      const ct = hexToBytes(envelopeHex);
      const pt = wasm.decrypt_rcenc_strict_customer(
        ct,
        canonicalId,
        tenantIdHex,
        orderIdHex,
        3, // PortalMessage
        tierByte,
        1,
        keyVersion,
      );
      let text = "";
      try {
        text = new TextDecoder("utf-8", { fatal: true }).decode(pt);
      } finally {
        wasm.wipe_bytes(pt);
      }
      msgEl.className = "sv-message-body";
      msgEl.textContent = text;
    } catch {}
  }

  async function decryptDigitalFileButton(btn, accountIdRaw) {
    const statusEl = document.getElementById(btn.dataset.statusId || "");
    const downloadUrl = btn.dataset.downloadUrl || "";
    const fileIdHex = (btn.dataset.fileIdHex || "").trim().toLowerCase();
    const safeFilename = sanitizeDownloadFilename(btn.dataset.filename || "download.bin", "download.bin");
    const keyVersion = Number.parseInt(btn.dataset.keyVersion || "1", 10) || 1;
    const tierName = btn.dataset.privacyTier || privacyTierName;
    if (!downloadUrl || !fileIdHex) return;

    let downloadHref;
    try {
      downloadHref = resolveSameOriginHref(downloadUrl, false);
    } catch {
      if (statusEl) statusEl.textContent = "Blocked cross-origin encrypted download.";
      return;
    }

    btn.disabled = true;
    if (statusEl) statusEl.textContent = "Downloading and decrypting RCSTR file locally...";
    try {
      const tierByte = parsePrivacyTier(tierName);
      const wasm = await loadCryptoWasm();
      const canonicalId = wasm.validate_strict_account_id(accountIdRaw);
      const fetchHeaders = {};
      if (activePortalToken) fetchHeaders["X-Sovret-Portal-Token"] = activePortalToken;
      const resp = await fetch(downloadHref, {
        credentials: "same-origin",
        redirect: "error",
        headers: fetchHeaders,
      });
      if (!resp.ok) throw new Error("download failed (" + resp.status + ")");
      const encBytes = await readBoundedResponseBytes(resp, MAX_RCSTR_DOWNLOAD_BYTES);
      const ptBytes = wasm.decrypt_rcstr_strict_customer(
        encBytes,
        canonicalId,
        tenantIdHex,
        fileIdHex,
        3,
        tierByte,
        1,
        keyVersion,
      );
      let blob;
      try {
        blob = new Blob([ptBytes], { type: "application/octet-stream" });
      } finally {
        wasm.wipe_bytes(ptBytes);
      }
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = safeFilename;
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      if (statusEl) statusEl.textContent = "Decrypted and saved locally.";
    } catch (err) {
      if (statusEl) statusEl.textContent = "Decrypt failed: " + String(err.message || err);
    } finally {
      btn.disabled = false;
    }
  }

  function wireUnlockForm(formEl) {
    if (!formEl || formEl.dataset.sovretWired === "true") return;
    formEl.dataset.sovretWired = "true";
    formEl.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const input = findStrictIdInput(formEl);
      const accountId = input ? input.value.trim() : "";
      if (!accountId) return;
      activeStrictAccountId = accountId;

      const orderPanel = document.getElementById("sovret-portal-order-panel");
      if (orderPanel) {
        await decryptStrictOrderPanel(orderPanel, accountId);
      }
      for (const card of document.querySelectorAll("[data-sovret-license-card]")) {
        await decryptLicenseKeyCard(card, accountId);
      }
      for (const msgEl of document.querySelectorAll("[data-sovret-e2ee-msg]")) {
        await decryptE2eePortalMessage(msgEl, accountId);
      }
      for (const btn of document.querySelectorAll("[data-sovret-e2ee-file-btn]")) {
        btn.disabled = false;
        btn.dataset.unlockedAccountReady = "true";
      }
    });
    const submitBtn = formEl.querySelector("button[type='submit']");
    if (submitBtn) submitBtn.disabled = false;
  }

  function computeMilestoneStage(statusRaw) {
    const s = String(statusRaw || "").toLowerCase();
    if (s === "cancelled" || s === "canceled" || s === "refunded") return -1;
    if (s === "delivered" || s === "fulfilled" || s === "completed") return 3;
    if (s === "shipped" || s === "partially_fulfilled" || s === "ready" || s === "in_transit") return 2;
    if (s === "paid" || s === "processing" || s === "partially_refunded") return 1;
    return 0;
  }

  function humanizeStatus(statusRaw) {
    const raw = String(statusRaw || "pending_payment").trim();
    const compact = raw.toLowerCase().replace(/[^a-z0-9]/g, "");
    const known = {
      pendingpayment: "Pending Payment",
      awaitingpayment: "Awaiting Payment",
      paymentfailed: "Payment Failed",
      paid: "Paid",
      processing: "Processing",
      inprogress: "In Progress",
      shipped: "Shipped",
      fulfilled: "Fulfilled",
      partiallyfulfilled: "Partially Fulfilled",
      delivered: "Delivered",
      completed: "Completed",
      refunded: "Refunded",
      partiallyrefunded: "Partially Refunded",
      cancelled: "Cancelled",
      canceled: "Cancelled",
      awaitingapproval: "Awaiting Approval",
      manualreview: "Manual Review",
    };
    if (Object.prototype.hasOwnProperty.call(known, compact)) {
      return known[compact];
    }
    const s = raw.replace(/_/g, " ");
    return s.replace(/\b\w/g, (c) => c.toUpperCase());
  }

  function appendMessageItem(listEl, msg, orderIdHex, orderTier, keyVersion) {
    const emptyEl = listEl.querySelector("[data-sovret-messages-empty]");
    if (emptyEl) emptyEl.remove();

    const item = document.createElement("article");
    item.className = "sv-message-item";

    const meta = document.createElement("div");
    meta.className = "sv-message-meta";
    const senderRaw = String(msg.sender || "buyer").toLowerCase();
    const senderStrong = document.createElement("strong");
    senderStrong.textContent =
      senderRaw === "buyer" || senderRaw === "customer"
        ? "You"
        : senderRaw === "system"
          ? "System"
          : "Store";
    meta.appendChild(senderStrong);
    if (msg.created_at) {
      const timeSpan = document.createElement("span");
      timeSpan.className = "sv-muted";
      timeSpan.textContent = " \u00b7 " + formatDateShort(msg.created_at);
      meta.appendChild(timeSpan);
    }

    const bodyEl = document.createElement("p");
    const plain = msg.plaintext_body || msg.body;
    const encHex = msg.encrypted_body_rcenc_hex || msg.encrypted_body_hex;
    if (plain) {
      bodyEl.className = "sv-message-body";
      bodyEl.textContent = String(plain);
    } else if (encHex) {
      bodyEl.className = "sv-muted";
      bodyEl.setAttribute("data-sovret-e2ee-msg", "");
      bodyEl.dataset.envelopeHex = String(encHex);
      bodyEl.dataset.orderIdHex = orderIdHex;
      bodyEl.dataset.keyVersion = String(keyVersion);
      bodyEl.dataset.privacyTier = orderTier;
      bodyEl.textContent =
        orderTier === "strict"
          ? "Encrypted message \u2014 unlock with your Strict Account ID above to read."
          : "End-to-end encrypted message sent to store.";
    } else {
      bodyEl.className = "sv-muted";
      bodyEl.textContent = "[Message removed]";
    }

    item.append(meta, bodyEl);
    listEl.appendChild(item);
  }

  function renderLivePortalOrder(liveRoot, order) {
    liveRoot.replaceChildren();
    const cur = String(order.currency || "EUR").toUpperCase();
    const pageRank = tierRank(privacyTierName);
    const reportedTierRaw =
      order && order.privacy_tier !== undefined && order.privacy_tier !== null
        ? String(order.privacy_tier).trim().toLowerCase()
        : "";
    const reportedRank = reportedTierRaw ? tierRank(reportedTierRaw) : 0;
    if (
      pageRank === 0 ||
      (reportedTierRaw && reportedRank === 0) ||
      (reportedRank > 0 && reportedRank < pageRank)
    ) {
      const errCard = document.createElement("section");
      errCard.className = "sv-card sv-portal-card";
      const errBody = document.createElement("div");
      errBody.className = "sv-card-body";
      const errH3 = document.createElement("h3");
      errH3.textContent = "Security Verification Failed";
      const errP = document.createElement("p");
      errP.className = "sv-muted";
      errP.setAttribute("role", "alert");
      errP.setAttribute("data-sovret-tier-downgrade-error", "true");
      errP.textContent =
        "Refusing to render order: server reported a lower or invalid privacy tier than this store requires.";
      errBody.append(errH3, errP);
      errCard.appendChild(errBody);
      liveRoot.appendChild(errCard);
      liveRoot.hidden = false;
      return;
    }
    const effectiveRank = Math.max(pageRank, reportedRank);
    const orderTier = effectiveRank === 3 ? "strict" : effectiveRank === 2 ? "enhanced" : "legacy";
    const orderIdHex = String(
      order.order_id_hex || String(order.order_id || "").replace(/-/g, ""),
    )
      .trim()
      .toLowerCase();
    const keyVersion = Number(order.key_version) || 1;

    // 1. Order Header & Milestone Stepper
    const headerCard = document.createElement("section");
    headerCard.className = "sv-card sv-portal-card";
    const headerBody = document.createElement("div");
    headerBody.className = "sv-card-body";

    const topRow = document.createElement("div");
    topRow.className = "sv-header-row";
    const h2 = document.createElement("h2");
    h2.textContent = "Order " + String(order.order_number || order.order_id || "");
    const statusBadge = document.createElement("span");
    statusBadge.className = "sv-badge";
    statusBadge.textContent = humanizeStatus(order.status);
    topRow.append(h2, statusBadge);
    headerBody.appendChild(topRow);

    if (order.created_at) {
      const dateP = document.createElement("p");
      dateP.className = "sv-muted";
      dateP.textContent = "Placed " + formatDateShort(order.created_at);
      headerBody.appendChild(dateP);
    }

    const stage = computeMilestoneStage(order.status);
    if (stage >= 0) {
      const labels = ["Order Placed", "Paid", "Shipped / Ready", "Delivered"];
      const ol = document.createElement("ol");
      ol.className = "sv-stepper";
      ol.setAttribute("aria-label", "Order milestones");
      labels.forEach((lbl, idx) => {
        const li = document.createElement("li");
        li.className = "sv-step";
        const state = idx < stage ? "done" : idx === stage ? "active" : "pending";
        li.dataset.state = state;
        if (state === "active") li.setAttribute("aria-current", "step");
        li.textContent = (state === "done" ? "\u2713 " : "") + lbl;
        ol.appendChild(li);
      });
      headerBody.appendChild(ol);
    }

    if (order.invoice_pdf_url) {
      try {
        const invHref = resolveSameOriginHref(order.invoice_pdf_url, false);
        const invP = document.createElement("p");
        const invLink = document.createElement("a");
        invLink.className = "sv-btn sv-btn-secondary sv-hit";
        invLink.href = invHref;
        invLink.textContent = "Download VAT Invoice (PDF)";
        invP.appendChild(invLink);
        headerBody.appendChild(invP);
      } catch {}
    }

    headerCard.appendChild(headerBody);
    liveRoot.appendChild(headerCard);

    // 2. Payment Method & Offline Instructions
    const pmObj =
      (order.payment && typeof order.payment === "object" ? order.payment : null) ||
      (order.payment_method && typeof order.payment_method === "object" ? order.payment_method : null);
    const pmName =
      (pmObj && (pmObj.display_name || pmObj.name)) || order.payment_method_name || "";
    const pmInstructions =
      (pmObj && pmObj.instructions) || order.payment_instructions || "";
    const pmReference = (pmObj && pmObj.reference) || order.payment_reference || "";
    const pmUrl = safeExternalOrSameOriginHref(
      (pmObj && (pmObj.checkout_url || pmObj.payment_url)) || order.payment_url || "",
    );

    if (pmName || pmInstructions || pmReference || pmUrl) {
      const payCard = document.createElement("section");
      payCard.className = "sv-card sv-portal-card";
      const payBody = document.createElement("div");
      payBody.className = "sv-card-body";
      const payH3 = document.createElement("h3");
      payH3.textContent = "Payment Details";
      payBody.appendChild(payH3);
      if (pmName) {
        const p = document.createElement("p");
        const strong = document.createElement("strong");
        strong.textContent = String(pmName);
        p.appendChild(strong);
        payBody.appendChild(p);
      }
      if (pmReference) {
        const p = document.createElement("p");
        p.textContent = "Reference: " + String(pmReference);
        payBody.appendChild(p);
      }
      if (pmInstructions) {
        const pre = document.createElement("p");
        pre.className = "sv-muted sv-pre-wrap";
        pre.textContent = String(pmInstructions);
        payBody.appendChild(pre);
      }
      if (pmUrl) {
        const linkP = document.createElement("p");
        const a = document.createElement("a");
        a.className = "sv-btn sv-hit";
        a.href = pmUrl;
        a.setAttribute("rel", "noopener noreferrer");
        a.textContent = "Open Payment Link";
        linkP.appendChild(a);
        payBody.appendChild(linkP);
      }
      payCard.appendChild(payBody);
      liveRoot.appendChild(payCard);
    }

    // 3. Shipment Tracking
    const shipments = Array.isArray(order.shipments)
      ? order.shipments
      : order.shipment && typeof order.shipment === "object"
        ? [order.shipment]
        : order.tracking_number || order.tracking_url
          ? [
              {
                carrier_code: order.carrier_code || order.carrier || "",
                tracking_number: order.tracking_number || "",
                tracking_url: order.tracking_url || "",
                status: order.shipment_status || order.status || "",
                shipped_at: order.shipped_at || null,
              },
            ]
          : [];

    if (shipments.length > 0) {
      const shipCard = document.createElement("section");
      shipCard.className = "sv-card sv-portal-card";
      const shipBody = document.createElement("div");
      shipBody.className = "sv-card-body";
      const shipH3 = document.createElement("h3");
      shipH3.textContent = "Shipment Tracking";
      shipBody.appendChild(shipH3);

      for (const sh of shipments) {
        const row = document.createElement("div");
        row.className = "sv-shipment-row";
        const summary = document.createElement("p");
        const parts = [];
        if (sh.carrier_code || sh.carrier) parts.push(String(sh.carrier_code || sh.carrier).toUpperCase());
        if (sh.tracking_number) parts.push("Tracking #" + String(sh.tracking_number));
        if (sh.status) parts.push("(" + humanizeStatus(sh.status) + ")");
        summary.textContent = parts.join(" \u00b7 ") || "Shipment prepared";
        row.appendChild(summary);

        if (sh.shipped_at) {
          const ts = document.createElement("p");
          ts.className = "sv-muted";
          ts.textContent = "Shipped " + formatDateShort(sh.shipped_at);
          row.appendChild(ts);
        }

        const safeTrack = safeExternalOrSameOriginHref(sh.tracking_url);
        if (safeTrack) {
          const a = document.createElement("a");
          a.className = "sv-btn sv-btn-secondary sv-hit";
          a.href = safeTrack;
          a.setAttribute("rel", "noopener noreferrer");
          a.textContent = "Track Shipment";
          row.appendChild(a);
        }
        shipBody.appendChild(row);
      }
      shipCard.appendChild(shipBody);
      liveRoot.appendChild(shipCard);
    }

    // 4. Line Items Table + Price Breakdown
    const itemsCard = document.createElement("section");
    itemsCard.className = "sv-card sv-portal-card";
    const itemsBody = document.createElement("div");
    itemsBody.className = "sv-card-body";
    const itemsH3 = document.createElement("h3");
    itemsH3.textContent = "Order Summary";
    itemsBody.appendChild(itemsH3);

    const lineItems = Array.isArray(order.items)
      ? order.items
      : Array.isArray(order.lines)
        ? order.lines
        : [];
    if (lineItems.length > 0) {
      const wrap = document.createElement("div");
      wrap.className = "sv-table-wrap";
      const table = document.createElement("table");
      table.className = "sv-table";

      const thead = document.createElement("thead");
      const htr = document.createElement("tr");
      for (const col of ["Item", "Qty", "Unit", "Total"]) {
        const th = document.createElement("th");
        th.textContent = col;
        htr.appendChild(th);
      }
      thead.appendChild(htr);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      for (const li of lineItems) {
        const tr = document.createElement("tr");
        const tdName = document.createElement("td");
        const title = String(li.title || li.title_snapshot || li.sku || "Item");
        tdName.textContent = li.sku && li.sku !== title ? title + " (" + li.sku + ")" : title;

        const qty = Number(li.quantity) || 1;
        const tdQty = document.createElement("td");
        tdQty.textContent = String(qty);

        const unitMinor = Number(li.unit_price_minor ?? 0) || 0;
        const tdUnit = document.createElement("td");
        tdUnit.textContent = formatMoney(unitMinor, cur);

        const lineMinor =
          li.line_total_minor !== undefined ? Number(li.line_total_minor) : unitMinor * qty;
        const tdTotal = document.createElement("td");
        tdTotal.textContent = formatMoney(lineMinor, cur);

        tr.append(tdName, tdQty, tdUnit, tdTotal);
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      wrap.appendChild(table);
      itemsBody.appendChild(wrap);
    }

    const totals = document.createElement("dl");
    totals.className = "sv-totals";
    function addTotalRow(label, valueText, isStrong) {
      const row = document.createElement("div");
      row.className = isStrong ? "sv-totals-row sv-totals-grand" : "sv-totals-row";
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.textContent = valueText;
      row.append(dt, dd);
      totals.appendChild(row);
    }

    addTotalRow("Subtotal", formatMoney(order.subtotal_minor ?? 0, cur), false);
    const discountMinor = Number(order.discount_minor ?? order.order_discount_minor ?? 0) || 0;
    if (discountMinor > 0) {
      addTotalRow("Discount", "-" + formatMoney(discountMinor, cur), false);
    }
    const shipMinor = Number(order.shipping_minor ?? 0) || 0;
    addTotalRow("Shipping", shipMinor === 0 ? "Free" : formatMoney(shipMinor, cur), false);
    const taxMinor = Number(order.tax_minor ?? 0) || 0;
    if (taxMinor > 0) {
      addTotalRow("Tax", formatMoney(taxMinor, cur), false);
    }
    addTotalRow("Total", formatMoney(order.total_minor ?? 0, cur), true);
    itemsBody.appendChild(totals);
    itemsCard.appendChild(itemsBody);
    liveRoot.appendChild(itemsCard);

    // 5. Strict E2EE Unlock Panel
    if (orderTier === "strict" && order.encrypted_fulfillment_hex) {
      const panel = document.createElement("article");
      panel.id = "sovret-portal-order-panel";
      panel.className = "sv-card sv-portal-card";
      panel.dataset.envelopeHex = String(order.encrypted_fulfillment_hex);
      panel.dataset.orderIdHex = orderIdHex;
      panel.dataset.keyVersion = String(keyVersion);
      panel.dataset.privacyTier = orderTier;

      const pBody = document.createElement("div");
      pBody.className = "sv-card-body";
      const pH3 = document.createElement("h3");
      pH3.textContent = "Unlock Encrypted Order & Digital Keys Locally";
      const pDesc = document.createElement("p");
      pDesc.className = "sv-muted";
      pDesc.textContent =
        "Enter your 28-char Crockford Strict Account ID. Decryption runs 100% locally in WebAssembly.";

      const form = document.createElement("form");
      form.id = "sovret-portal-unlock-form";
      form.setAttribute("method", "dialog");
      const field = document.createElement("div");
      field.className = "sv-field";
      const lbl = document.createElement("label");
      lbl.setAttribute("for", "portal-strict-id");
      lbl.textContent = "Strict Account ID";
      const inp = document.createElement("input");
      inp.id = "portal-strict-id";
      inp.className = "sv-input";
      inp.setAttribute("type", "text");
      inp.setAttribute("data-sovret-field", "strict_account_id");
      inp.setAttribute("required", "");
      inp.setAttribute("autocomplete", "off");
      inp.setAttribute("placeholder", "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX");
      if (activeStrictAccountId) inp.value = activeStrictAccountId;
      field.append(lbl, inp);

      const btn = document.createElement("button");
      btn.setAttribute("type", "submit");
      btn.className = "sv-btn sv-hit";
      btn.textContent = "Decrypt Locally";

      const st = document.createElement("p");
      st.className = "sv-muted";
      st.setAttribute("data-sovret-portal-status", "");
      st.setAttribute("role", "status");
      st.setAttribute("aria-live", "polite");

      form.append(field, btn, st);

      const outDiv = document.createElement("div");
      outDiv.setAttribute("data-sovret-portal-decrypted", "");
      outDiv.hidden = true;

      pBody.append(pH3, pDesc, form, outDiv);
      panel.appendChild(pBody);
      liveRoot.appendChild(panel);
      wireUnlockForm(form);
    }

    // 6. License Keys
    const licenses = Array.isArray(order.license_deliveries) ? order.license_deliveries : [];
    if (licenses.length > 0) {
      const licSec = document.createElement("section");
      licSec.className = "sv-portal-card";
      licSec.setAttribute("aria-label", "License keys");
      const licH3 = document.createElement("h3");
      licH3.textContent = "License Keys";
      licSec.appendChild(licH3);

      licenses.forEach((lic, idx) => {
        const card = document.createElement("article");
        card.className = "sv-card";
        const body = document.createElement("div");
        body.className = "sv-card-body";

        const titleEl = document.createElement("strong");
        titleEl.textContent = String(lic.title || "License Key #" + (idx + 1));
        body.appendChild(titleEl);

        const envHex = lic.encrypted_key_rcenc_hex || lic.envelope_hex || "";
        if (lic.awaiting_staff_approval) {
          const badge = document.createElement("p");
          badge.className = "sv-badge";
          badge.textContent = "Awaiting Staff E2EE Approval";
          body.appendChild(badge);
        } else if (envHex) {
          card.setAttribute("data-sovret-license-card", "");
          card.dataset.licenseEnvelopeHex = String(envHex);
          card.dataset.resourceIdHex = String(
            lic.resource_id_hex || String(lic.id || "").replace(/-/g, "") || orderIdHex,
          ).toLowerCase();
          card.dataset.keyVersion = String(lic.key_version || keyVersion);
          card.dataset.filename = String(lic.filename || "license-key-" + (idx + 1));
          card.dataset.privacyTier = orderTier;

          const st = document.createElement("p");
          st.className = "sv-muted";
          st.setAttribute("data-sovret-license-status", "");
          st.textContent = "Unlock above with your Strict Account ID to reveal your license key.";

          const pre = document.createElement("pre");
          pre.setAttribute("data-sovret-license-plaintext", "");
          pre.hidden = true;

          const nav = document.createElement("div");
          nav.className = "sv-nav";
          const copyBtn = document.createElement("button");
          copyBtn.setAttribute("type", "button");
          copyBtn.className = "sv-btn sv-hit";
          copyBtn.setAttribute("data-sovret-copy-license", "");
          copyBtn.textContent = "Copy Key";
          copyBtn.hidden = true;

          const saveBtn = document.createElement("button");
          saveBtn.setAttribute("type", "button");
          saveBtn.className = "sv-btn sv-btn-secondary sv-hit";
          saveBtn.setAttribute("data-sovret-save-license", "");
          saveBtn.textContent = "Save .txt";
          saveBtn.hidden = true;

          nav.append(copyBtn, saveBtn);
          body.append(st, pre, nav);
        } else if (lic.plaintext_key) {
          const keyText = String(lic.plaintext_key);
          const pre = document.createElement("pre");
          pre.textContent = keyText;
          const st = document.createElement("p");
          st.className = "sv-muted";
          const copyBtn = document.createElement("button");
          copyBtn.setAttribute("type", "button");
          copyBtn.className = "sv-btn sv-hit";
          copyBtn.textContent = "Copy Key";
          copyBtn.onclick = async () => {
            if (navigator.clipboard && navigator.clipboard.writeText) {
              await navigator.clipboard.writeText(keyText);
              st.textContent = "License key copied to clipboard.";
            }
          };
          body.append(pre, copyBtn, st);
        } else {
          const waitP = document.createElement("p");
          waitP.className = "sv-muted";
          waitP.textContent = "Available once payment is confirmed.";
          body.appendChild(waitP);
        }

        card.appendChild(body);
        licSec.appendChild(card);
      });
      liveRoot.appendChild(licSec);
    }

    // 7. Digital Downloads
    const digitalFiles = Array.isArray(order.digital_files)
      ? order.digital_files
      : Array.isArray(order.digital_entitlements)
        ? order.digital_entitlements
        : [];
    if (digitalFiles.length > 0) {
      const dfSec = document.createElement("section");
      dfSec.className = "sv-portal-card";
      dfSec.setAttribute("aria-label", "Digital downloads");
      const dfH3 = document.createElement("h3");
      dfH3.textContent = "Digital Downloads";
      dfSec.appendChild(dfH3);

      digitalFiles.forEach((df, idx) => {
        const card = document.createElement("article");
        card.className = "sv-card";
        const body = document.createElement("div");
        body.className = "sv-card-body";

        const fname = String(df.filename || df.title || df.delivery_mode || "Digital Download #" + (idx + 1));
        const nameStrong = document.createElement("strong");
        nameStrong.textContent = fname;
        body.appendChild(nameStrong);

        if (df.download_count !== undefined && df.max_downloads !== undefined && df.max_downloads !== null) {
          const meta = document.createElement("p");
          meta.className = "sv-muted";
          meta.textContent = "Downloads used: " + df.download_count + " / " + df.max_downloads;
          body.appendChild(meta);
        }

        if (df.awaiting_staff_approval) {
          const b = document.createElement("p");
          b.className = "sv-badge";
          b.textContent = "Awaiting Staff E2EE Approval";
          body.appendChild(b);
        } else if (df.revoked) {
          const b = document.createElement("p");
          b.className = "sv-badge";
          b.textContent = "Download Revoked";
          body.appendChild(b);
        } else if ((df.is_e2ee_rcstr || orderTier === "strict" || privacyTierName === "strict") && df.download_url) {
          const statusId = "sovret-df-status-" + idx;
          const btn = document.createElement("button");
          btn.setAttribute("type", "button");
          btn.className = "sv-btn sv-hit";
          btn.setAttribute("data-sovret-e2ee-file-btn", "");
          btn.dataset.downloadUrl = String(df.download_url);
          btn.dataset.fileIdHex = String(
            df.file_id_hex || String(df.id || "").replace(/-/g, "") || orderIdHex,
          ).toLowerCase();
          btn.dataset.filename = fname;
          btn.dataset.keyVersion = String(df.key_version || keyVersion);
          btn.dataset.privacyTier = orderTier;
          btn.dataset.statusId = statusId;
          btn.disabled = !activeStrictAccountId;
          btn.textContent = "Decrypt & Download File";

          const st = document.createElement("p");
          st.id = statusId;
          st.className = "sv-muted";
          st.setAttribute("role", "status");
          body.append(btn, st);
        } else if (df.download_url && orderTier !== "strict" && privacyTierName !== "strict") {
          try {
            const safeDl = resolveSameOriginHref(df.download_url, false);
            const a = document.createElement("a");
            a.className = "sv-btn sv-hit";
            a.href = safeDl;
            a.textContent = "Download File";
            body.appendChild(a);
          } catch {}
        } else {
          const st = document.createElement("p");
          st.className = "sv-muted";
          st.textContent = "Status: " + humanizeStatus(df.status || "pending");
          body.appendChild(st);
        }

        card.appendChild(body);
        dfSec.appendChild(card);
      });
      liveRoot.appendChild(dfSec);
    }

    // 8. Order Messages List + Composer
    const msgCard = document.createElement("section");
    msgCard.id = "sovret-portal-messages-section";
    msgCard.className = "sv-card sv-portal-card";
    const msgBody = document.createElement("div");
    msgBody.className = "sv-card-body";
    const msgH3 = document.createElement("h3");
    msgH3.textContent = "Order Messages";
    msgBody.appendChild(msgH3);

    const msgList = document.createElement("div");
    msgList.id = "sovret-portal-messages-list";
    msgList.className = "sv-messages";
    const rawMsgs = Array.isArray(order.messages)
      ? order.messages
      : Array.isArray(order.portal_messages)
        ? order.portal_messages
        : [];
    if (rawMsgs.length === 0) {
      const emptyMsg = document.createElement("p");
      emptyMsg.className = "sv-muted";
      emptyMsg.setAttribute("data-sovret-messages-empty", "");
      emptyMsg.textContent = "No messages yet. Need help with your order? Send a message below.";
      msgList.appendChild(emptyMsg);
    } else {
      for (const m of rawMsgs) {
        appendMessageItem(msgList, m, orderIdHex, orderTier, keyVersion);
      }
    }
    msgBody.appendChild(msgList);

    const msgForm = document.createElement("form");
    msgForm.id = "sovret-portal-message-form";
    msgForm.className = "sv-message-form";
    msgForm.setAttribute("method", "dialog");
    const msgField = document.createElement("div");
    msgField.className = "sv-field";
    const msgLbl = document.createElement("label");
    msgLbl.setAttribute("for", "sovret-portal-message-input");
    msgLbl.textContent =
      orderTier === "legacy" && privacyTierName === "legacy"
        ? "Message to Store"
        : "Encrypted Message to Store";
    const msgArea = document.createElement("textarea");
    msgArea.id = "sovret-portal-message-input";
    msgArea.className = "sv-input";
    msgArea.setAttribute("data-sovret-field", "body");
    msgArea.setAttribute("rows", "3");
    msgArea.setAttribute("maxlength", "4000");
    msgArea.setAttribute("required", "");
    msgArea.setAttribute("placeholder", "Write a message to the merchant...");
    msgField.append(msgLbl, msgArea);

    const msgBtn = document.createElement("button");
    msgBtn.setAttribute("type", "submit");
    msgBtn.className = "sv-btn sv-hit";
    msgBtn.textContent = "Send Message";

    const msgStatus = document.createElement("p");
    msgStatus.id = "sovret-portal-message-status";
    msgStatus.className = "sv-muted";
    msgStatus.setAttribute("role", "status");
    msgStatus.setAttribute("aria-live", "polite");

    msgForm.append(msgField, msgBtn, msgStatus);
    msgForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const text = msgArea.value.trim();
      if (!text || !activePortalToken) return;

      msgBtn.disabled = true;
      msgStatus.textContent = "Sending message...";
      try {
        let payload;
        if (orderTier === "legacy" && privacyTierName === "legacy") {
          payload = { plaintext_body: text };
        } else {
          const tierByte = parsePrivacyTier(orderTier);
          const wasm = await loadCryptoWasm();
          const skl = await fetchVerifiedStoreKeys(wasm);
          const orgKey = skl.fulfillment || skl.org_master;
          if (!orgKey) {
            throw new Error("store SKL missing active encryption key");
          }
          const recipients = [
            {
              recipient_type: 1,
              key_id_hex: orgKey.key_id_hex,
              key_version: orgKey.key_version,
              xwing_public_key_hex: orgKey.xwing_pk_hex,
            },
          ];
          if (orderTier === "strict") {
            const strictInput = findStrictIdInput(
              document.getElementById("sovret-portal-unlock-form") || document,
            );
            const strictRaw =
              activeStrictAccountId || (strictInput ? strictInput.value.trim() : "");
            if (!strictRaw) {
              throw new Error("Unlock your Strict Account ID above before sending encrypted messages.");
            }
            const canonicalId = wasm.validate_strict_account_id(strictRaw);
            const sess = JSON.parse(wasm.derive_strict_session_json(canonicalId, tenantIdHex));
            recipients.push({
              recipient_type: 2,
              key_id_hex: sess.xwing_key_id_hex,
              key_version: 1,
              xwing_public_key_hex: sess.xwing_public_key_hex,
            });
          }

          const ptBytes = new TextEncoder().encode(text);
          let encBytes;
          try {
            encBytes = wasm.encrypt_rcenc_xwing(
              ptBytes,
              tenantIdHex,
              orderIdHex,
              3, // PortalMessage
              tierByte,
              1,
              JSON.stringify(recipients),
            );
          } finally {
            wasm.wipe_bytes(ptBytes);
          }
          payload = { encrypted_body_rcenc_hex: bytesToHex(encBytes) };
        }

        const { resp, data } = await fetchSameOriginJson(
          "/api/v1/store/portal/messages" + storeQuery(),
          {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "X-Sovret-Portal-Token": activePortalToken,
            },
            body: JSON.stringify(payload),
          },
        );
        if (!resp.ok) {
          throw new Error(extractApiError(data, "Could not send message."));
        }
        msgArea.value = "";
        msgStatus.textContent = "Message sent.";
        appendMessageItem(
          msgList,
          {
            sender: "buyer",
            plaintext_body: text,
            created_at: (data && data.created_at) || new Date().toISOString(),
          },
          orderIdHex,
          orderTier,
          keyVersion,
        );
      } catch (err) {
        msgStatus.textContent = String(err.message || err);
      } finally {
        msgBtn.disabled = false;
      }
    });

    msgBody.appendChild(msgForm);
    msgCard.appendChild(msgBody);
    liveRoot.appendChild(msgCard);

    liveRoot.hidden = false;
  }

  async function loadLivePortalOrder(token) {
    const cleanToken = String(token || "").trim();
    const liveRoot = document.getElementById("sovret-portal-live-root");
    const emptyEl = document.getElementById("sovret-portal-empty");
    const lookupStatus = document.getElementById("sovret-portal-lookup-status");
    if (!cleanToken || !liveRoot) return;

    if (lookupStatus) lookupStatus.textContent = "Loading your order...";
    try {
      const { resp, data } = await fetchSameOriginJson(
        "/api/v1/store/portal/order" + storeQuery(),
        {
          method: "GET",
          headers: { "X-Sovret-Portal-Token": cleanToken },
        },
      );
      if (!resp.ok) {
        const msg = extractApiError(data, "Order not found or access token is invalid.");
        if (resp.status === 401 || resp.status === 403) {
          try {
            if (window.sessionStorage) window.sessionStorage.removeItem(PORTAL_TOKEN_KEY);
          } catch {}
        }
        if (lookupStatus) {
          lookupStatus.textContent = msg;
        } else {
          liveRoot.replaceChildren();
          const p = document.createElement("p");
          p.className = "sv-muted";
          p.textContent = msg;
          liveRoot.appendChild(p);
          liveRoot.hidden = false;
        }
        if (emptyEl) emptyEl.hidden = false;
        return;
      }

      activePortalToken = cleanToken;
      activeOrder = data;
      try {
        if (window.sessionStorage) {
          window.sessionStorage.setItem(PORTAL_TOKEN_KEY, cleanToken);
        }
      } catch {}
      if (lookupStatus) lookupStatus.textContent = "";
      if (emptyEl) emptyEl.hidden = true;
      renderLivePortalOrder(liveRoot, activeOrder);
    } catch (err) {
      if (lookupStatus) {
        lookupStatus.textContent = "Could not load order: " + String(err.message || err);
      }
    }
  }

  // Wire SSR-rendered unlock form if present (keeps SSR + security harness 100% compatible)
  const existingUnlockForm = document.getElementById("sovret-portal-unlock-form");
  if (existingUnlockForm) {
    wireUnlockForm(existingUnlockForm);
  }

  // Wire manual order token lookup form (#sovret-portal-lookup-form)
  const lookupForm = document.getElementById("sovret-portal-lookup-form");
  if (lookupForm) {
    lookupForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const input = lookupForm.querySelector(
        "input[data-sovret-field='portal_token'], #sovret-portal-token-input, input[name='portal_token']",
      );
      const tokenVal = input ? input.value.trim() : "";
      const lookupStatus = document.getElementById("sovret-portal-lookup-status");
      if (!tokenVal) {
        if (lookupStatus) lookupStatus.textContent = "Enter your order access token.";
        return;
      }
      await loadLivePortalOrder(tokenVal);
    });
    const lookupSubmit = lookupForm.querySelector("button[type='submit']");
    if (lookupSubmit) lookupSubmit.disabled = false;
  }

  // Extract #token=... from hash (immediately scrub from history!), else fall back to sessionStorage
  let initialToken = "";
  const rawHash = window.location.hash || "";
  const hashMatch = rawHash.match(/(?:^#|&)token=([^&]+)/);
  if (hashMatch && hashMatch[1]) {
    try {
      initialToken = decodeURIComponent(hashMatch[1]).trim();
    } catch {
      initialToken = hashMatch[1].trim();
    }
    if (window.history && typeof window.history.replaceState === "function") {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }
    if (initialToken) {
      try {
        if (window.sessionStorage) {
          window.sessionStorage.setItem(PORTAL_TOKEN_KEY, initialToken);
        }
      } catch {}
    }
  } else {
    try {
      if (window.sessionStorage) {
        initialToken = (window.sessionStorage.getItem(PORTAL_TOKEN_KEY) || "").trim();
      }
    } catch {}
  }

  if (initialToken && document.getElementById("sovret-portal-live-root")) {
    void loadLivePortalOrder(initialToken);
  }

  // Delegated click handler for E2EE digital file decryption (works for SSR & live-rendered portals)
  document.addEventListener("click", (ev) => {
    const fileBtn =
      ev.target && typeof ev.target.closest === "function"
        ? ev.target.closest("[data-sovret-e2ee-file-btn]")
        : null;
    if (!fileBtn) return;
    ev.preventDefault();
    const input = findStrictIdInput(
      document.getElementById("sovret-portal-unlock-form") || document,
    );
    const accountId = activeStrictAccountId || (input ? input.value.trim() : "");
    if (!accountId) return;
    void decryptDigitalFileButton(fileBtn, accountId);
  });
})();

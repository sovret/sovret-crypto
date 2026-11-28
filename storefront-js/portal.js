/* Sovret Buyer Tracking, Strict Zero-Knowledge Portal & E2EE Digital Delivery (portal.js)
 * Public AGPL-3.0 auditable client runtime (ADR-026, ADR-032).
 * Loaded ONLY on /portal pages; performs 100% local WASM decryption and buffer wiping.
 */
(() => {
  "use strict";

  const MAX_RCSTR_DOWNLOAD_BYTES = 33 * 1024 * 1024;

  const root = document.documentElement;
  const tenantIdHex = (root.dataset.tenantIdHex || "").trim().toLowerCase();
  const privacyTierName = (root.dataset.privacyTier || "").trim().toLowerCase();
  const wasmJsPath = root.dataset.wasmJsPath || "";
  const wasmBinPath = root.dataset.wasmBinPath || "";

  let wasmPromise = null;

  function parsePrivacyTier(name) {
    if (name === "legacy") return 1;
    if (name === "enhanced") return 2;
    if (name === "strict") return 3;
    throw new Error("unknown or missing store privacy tier");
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

  async function decryptStrictOrderPanel(panel, accountIdRaw) {
    const statusEl = panel.querySelector("[data-sovret-portal-status]");
    const outEl = panel.querySelector("[data-sovret-portal-decrypted]");
    const envelopeHex = panel.dataset.envelopeHex || "";
    const orderIdHex = (panel.dataset.orderIdHex || "").trim().toLowerCase();
    const keyVersion = Number.parseInt(panel.dataset.keyVersion || "1", 10) || 1;
    if (!envelopeHex || !orderIdHex || !outEl) return;

    if (statusEl) statusEl.textContent = "Decrypting order in WebAssembly...";
    try {
      const tierByte = parsePrivacyTier(privacyTierName);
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

      outEl.replaceChildren();
      const pre = document.createElement("pre");
      pre.className = "sovret-portal-json";
      pre.textContent = text;
      outEl.appendChild(pre);
      outEl.hidden = false;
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

    if (!envelopeHex || !resourceIdHex || !revealEl) return;
    if (statusEl) statusEl.textContent = "Decrypting license key locally...";
    try {
      const tierByte = parsePrivacyTier(privacyTierName);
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

  async function decryptDigitalFileButton(btn, accountIdRaw) {
    const statusEl = document.getElementById(btn.dataset.statusId || "");
    const downloadUrl = btn.dataset.downloadUrl || "";
    const fileIdHex = (btn.dataset.fileIdHex || "").trim().toLowerCase();
    const safeFilename = sanitizeDownloadFilename(btn.dataset.filename || "download.bin", "download.bin");
    const keyVersion = Number.parseInt(btn.dataset.keyVersion || "1", 10) || 1;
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
      const tierByte = parsePrivacyTier(privacyTierName);
      const wasm = await loadCryptoWasm();
      const canonicalId = wasm.validate_strict_account_id(accountIdRaw);
      const resp = await fetch(downloadHref, {
        credentials: "same-origin",
        redirect: "error",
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

  const unlockForm = document.getElementById("sovret-portal-unlock-form");
  if (unlockForm) {
    unlockForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const input = unlockForm.querySelector("input[name='strict_account_id']");
      const accountId = input ? input.value.trim() : "";
      if (!accountId) return;

      const orderPanel = document.getElementById("sovret-portal-order-panel");
      if (orderPanel) {
        await decryptStrictOrderPanel(orderPanel, accountId);
      }
      for (const card of document.querySelectorAll("[data-sovret-license-card]")) {
        await decryptLicenseKeyCard(card, accountId);
      }
      for (const btn of document.querySelectorAll("[data-sovret-e2ee-file-btn]")) {
        btn.disabled = false;
        btn.dataset.unlockedAccountReady = "true";
      }
    });
  }

  document.addEventListener("click", (ev) => {
    const fileBtn = ev.target.closest("[data-sovret-e2ee-file-btn]");
    if (!fileBtn) return;
    ev.preventDefault();
    const input = document.querySelector("#sovret-portal-unlock-form input[name='strict_account_id']");
    const accountId = input ? input.value.trim() : "";
    if (!accountId) return;
    void decryptDigitalFileButton(fileBtn, accountId);
  });
})();

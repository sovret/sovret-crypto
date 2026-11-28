/* Sovret Lazy E2EE Checkout, Private/VIP Product & E2EE Blog Client (checkout.js)
 * Public AGPL-3.0 auditable client runtime (ADR-026, ADR-032, ADR-034).
 * Loaded ONLY on /checkout, Private/VIP unlock pages, and Logged-In E2EE Blog pages.
 */
(() => {
  "use strict";

  const ds = window.SovretDatastar;
  const root = document.documentElement;
  const storeSlug = root.dataset.storeSlug || "";
  const tenantIdHex = (root.dataset.tenantIdHex || "").trim().toLowerCase();
  const privacyTierName = (root.dataset.privacyTier || "").trim().toLowerCase();
  const wasmJsPath = root.dataset.wasmJsPath || "";
  const wasmBinPath = root.dataset.wasmBinPath || "";

  let wasmPromise = null;
  const memCheckpoints = new Map();

  function parsePrivacyTier(name) {
    if (name === "legacy") return 1;
    if (name === "enhanced") return 2;
    if (name === "strict") return 3;
    throw new Error("unknown or missing store privacy tier");
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function hexToBytes(hex) {
    const clean = String(hex || "").trim();
    if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
      throw new Error("invalid hex input");
    }
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i += 1) {
      out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function resolveWasmAssetHref(rawPath) {
    const origin = window.location.origin;
    if (!origin || origin === "null") {
      throw new Error("opaque origin rejected for WASM loader");
    }
    const raw = String(rawPath || "").trim();
    if (!raw || raw.includes("\\")) {
      throw new Error("missing pinned WASM asset paths");
    }
    const resolved = new URL(raw, origin);
    if (
      resolved.origin !== origin ||
      (resolved.protocol !== "https:" && resolved.protocol !== "http:") ||
      !resolved.pathname.startsWith("/assets/v") ||
      resolved.pathname.startsWith("//") ||
      resolved.pathname.includes("..")
    ) {
      throw new Error("cross-origin or unpinned WASM module rejected");
    }
    return resolved.href;
  }

  async function loadCryptoWasm() {
    if (!wasmPromise) {
      wasmPromise = (async () => {
        const jsHref = resolveWasmAssetHref(wasmJsPath);
        const binHref = resolveWasmAssetHref(wasmBinPath);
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

    const qs = storeSlug ? "?store=" + encodeURIComponent(storeSlug) : "";
    const resp = await ds.fetchSameOrigin("/.well-known/sovret-skl.json" + qs);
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

  function renderSafeMarkdownInto(container, markdownText) {
    container.replaceChildren();
    const lines = String(markdownText || "").split(/\r?\n/);
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) continue;
      let node;
      if (line.startsWith("### ")) {
        node = document.createElement("h4");
        node.textContent = line.slice(4);
      } else if (line.startsWith("## ") || line.startsWith("# ")) {
        // Auto-demote H1 -> H2 inside decrypted rich descriptions (ADR-025)
        node = document.createElement("h2");
        node.textContent = line.replace(/^#+\s+/, "");
      } else if (line.startsWith("> ")) {
        node = document.createElement("blockquote");
        node.textContent = line.slice(2);
      } else if (line.startsWith("- ") || line.startsWith("* ")) {
        node = document.createElement("p");
        node.className = "sovret-md-bullet";
        node.textContent = "\u2022 " + line.slice(2);
      } else {
        node = document.createElement("p");
        node.textContent = line;
      }
      container.appendChild(node);
    }
  }

  // 1. Strict 28-char Mullvad Account ID generator & `.txt` download helper
  const genStrictBtn = document.getElementById("sovret-generate-strict-id");
  if (genStrictBtn) {
    genStrictBtn.addEventListener("click", async (ev) => {
      ev.preventDefault();
      const input = document.getElementById("sovret-strict-account-id");
      const status = document.getElementById("sovret-strict-id-status");
      try {
        const wasm = await loadCryptoWasm();
        const rawBytes = wasm.generate_strict_account_id_bytes();
        let formatted = "";
        try {
          formatted = new TextDecoder("utf-8", { fatal: true }).decode(rawBytes);
        } finally {
          wasm.wipe_bytes(rawBytes);
        }
        if (input) input.value = formatted;
        if (status) status.textContent = "Generated fresh 128-bit Crockford Account ID. Save it now.";
      } catch (err) {
        if (status) status.textContent = "Failed to generate Strict ID: " + String(err);
      }
    });
  }

  const downloadStrictBtn = document.getElementById("sovret-download-strict-id");
  if (downloadStrictBtn) {
    downloadStrictBtn.addEventListener("click", (ev) => {
      ev.preventDefault();
      const input = document.getElementById("sovret-strict-account-id");
      if (!input || !input.value.trim()) return;
      const blob = new Blob(
        ["Sovret Strict Account ID\n", input.value.trim(), "\nKeep offline and private.\n"],
        { type: "text/plain;charset=utf-8" },
      );
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "sovret-strict-account-id.txt";
      a.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }

  // 2. 3-Tier Checkout form handler (Legacy / Enhanced / Strict)
  const checkoutForm = document.getElementById("sovret-checkout-form");
  if (checkoutForm) {
    checkoutForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const statusEl = document.getElementById("sovret-checkout-status");
      const submitBtn = checkoutForm.querySelector("button[type='submit']");
      const fd = new FormData(checkoutForm);

      const linesJson = checkoutForm.dataset.linesJson || "[]";
      let lines = [];
      try {
        lines = JSON.parse(linesJson);
      } catch {
        lines = [];
      }
      if (!Array.isArray(lines) || lines.length === 0) {
        if (statusEl) statusEl.textContent = "Your cart is empty.";
        return;
      }

      if (submitBtn) submitBtn.disabled = true;
      if (statusEl) statusEl.textContent = "Securing checkout...";

      try {
        const tierByte = parsePrivacyTier(privacyTierName);
        const orderIdHex = String(checkoutForm.dataset.orderIdHex || "").trim().toLowerCase();
        if (!/^[0-9a-f]{32}$/.test(orderIdHex)) {
          throw new Error("missing or invalid 32-hex checkout order ID");
        }

        const buyerObj = {
          full_name: String(fd.get("full_name") || "").trim() || null,
          middle_name: String(fd.get("middle_name") || "").trim() || null,
          email: String(fd.get("email") || "").trim() || null,
          street: String(fd.get("street") || "").trim() || null,
          postal_code: String(fd.get("postal_code") || "").trim() || null,
          city: String(fd.get("city") || "").trim() || null,
          state_region: String(fd.get("state_region") || "").trim() || null,
          destination_country: String(fd.get("destination_country") || "DE").trim().toUpperCase(),
          phone: String(fd.get("phone") || "").trim() || null,
        };

        const reqBody = {
          order_id: orderIdHex,
          currency: checkoutForm.dataset.currency || undefined,
          destination_country: buyerObj.destination_country,
          lines,
        };

        if (privacyTierName === "legacy") {
          Object.assign(reqBody, buyerObj);
        } else {
          const wasm = await loadCryptoWasm();
          const skl = await fetchVerifiedStoreKeys(wasm);
          const fulfillmentKey = skl.fulfillment || skl.org_master;
          const accountingKey = skl.accounting || skl.org_master;
          if (!fulfillmentKey || !accountingKey) {
            throw new Error("store SKL missing active X-Wing encryption keys");
          }

          const fulfRecipients = [
            {
              recipient_type: 1,
              key_id_hex: fulfillmentKey.key_id_hex,
              key_version: fulfillmentKey.key_version,
              xwing_public_key_hex: fulfillmentKey.xwing_pk_hex,
            },
          ];
          const acctRecipients = [
            {
              recipient_type: 1,
              key_id_hex: accountingKey.key_id_hex,
              key_version: accountingKey.key_version,
              xwing_public_key_hex: accountingKey.xwing_pk_hex,
            },
          ];

          const strictIdVal = String(fd.get("strict_account_id") || "").trim();
          if (privacyTierName === "strict") {
            if (!strictIdVal) {
              throw new Error("Strict checkout requires a 28-char Crockford Account ID");
            }
            const canonicalId = wasm.validate_strict_account_id(strictIdVal);
            const sess = JSON.parse(wasm.derive_strict_session_json(canonicalId, tenantIdHex));
            reqBody.buyer_vault_xwing_pk_hex = sess.xwing_public_key_hex;
            fulfRecipients.push({
              recipient_type: 2,
              key_id_hex: sess.xwing_key_id_hex,
              key_version: 1,
              xwing_public_key_hex: sess.xwing_public_key_hex,
            });
          } else {
            // Enhanced tier sends plaintext fields strictly for server-side enhanced_policy_json
            // obfuscation while sealing full plaintext inside E2EE RCENC envelopes.
            Object.assign(reqBody, buyerObj);
          }

          const ptBytes = new TextEncoder().encode(JSON.stringify(buyerObj));
          let fulfEnc;
          let acctEnc;
          try {
            fulfEnc = wasm.encrypt_rcenc_xwing(
              ptBytes,
              tenantIdHex,
              orderIdHex,
              1, // OrderFulfillment
              tierByte,
              1,
              JSON.stringify(fulfRecipients),
            );
            acctEnc = wasm.encrypt_rcenc_xwing(
              ptBytes,
              tenantIdHex,
              orderIdHex,
              2, // OrderAccounting
              tierByte,
              1,
              JSON.stringify(acctRecipients),
            );
          } finally {
            wasm.wipe_bytes(ptBytes);
          }

          reqBody.encrypted_fulfillment_hex = bytesToHex(fulfEnc);
          reqBody.encrypted_accounting_hex = bytesToHex(acctEnc);
        }

        const qs = storeSlug ? "?store=" + encodeURIComponent(storeSlug) : "";
        const resp = await ds.fetchSameOrigin("/api/v1/store/checkout" + qs, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(reqBody),
        });
        const resJson = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          throw new Error(resJson.detail || resJson.title || "Checkout rejected");
        }
        checkoutForm.removeAttribute("data-sovret-dirty");
        if (statusEl) {
          statusEl.textContent =
            "Order " + String(resJson.order_number || "") + " placed. Opening Buyer Portal...";
        }
        if (resJson.portal_access_token) {
          try {
            window.sessionStorage.setItem("sovret_portal_token", String(resJson.portal_access_token));
          } catch {}
          const portalUrl =
            "/portal" +
            (storeSlug ? "?store=" + encodeURIComponent(storeSlug) : "") +
            "#token=" +
            encodeURIComponent(resJson.portal_access_token);
          window.location.assign(portalUrl);
        }
      } catch (err) {
        if (statusEl) statusEl.textContent = String(err.message || err);
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  }

  // 3. Private/VIP Product & E2EE Blog Unlock Handler (Password or #k=... VIP fragment)
  async function attemptPrivateUnlock(panel, passwordOverride, hashOverride) {
    const statusEl = panel.querySelector("[data-sovret-unlock-status]");
    const targetEl = panel.querySelector("[data-sovret-unlocked-body]");
    const envelopeHex = panel.dataset.envelopeHex || "";
    const resourceIdHex = (panel.dataset.resourceIdHex || "").trim().toLowerCase();
    const accessMode = (panel.dataset.accessMode || "").toLowerCase();
    const vipGroupIdHex = (panel.dataset.vipGroupIdHex || "").trim().toLowerCase();

    if (!envelopeHex || !resourceIdHex || !targetEl) return;

    const rawHash = hashOverride !== undefined ? hashOverride : window.location.hash || "";
    const useVip = accessMode.includes("vip") && /(?:^#|&)k=/.test(rawHash);
    if (
      useVip &&
      window.location.hash &&
      window.history &&
      typeof window.history.replaceState === "function"
    ) {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }

    if (statusEl) statusEl.textContent = "Decrypting locally in WebAssembly...";
    try {
      const tierByte = parsePrivacyTier(privacyTierName);
      const rawSchemaVer = String(panel.dataset.schemaVersion || "1").trim();
      const schemaVersion = /^[0-9]+$/.test(rawSchemaVer)
        ? Number.parseInt(rawSchemaVer, 10)
        : 0;
      if (
        !Number.isInteger(schemaVersion) ||
        schemaVersion < 1 ||
        schemaVersion > 0xffff ||
        schemaVersion === 0x8001
      ) {
        throw new Error("invalid private envelope schema version");
      }

      const wasm = await loadCryptoWasm();
      const ctBytes = hexToBytes(envelopeHex);
      let ptBytes;

      if (useVip) {
        ptBytes = wasm.decrypt_private_product_vip_fragment(
          ctBytes,
          tenantIdHex,
          resourceIdHex,
          tierByte,
          schemaVersion,
          vipGroupIdHex,
          rawHash,
        );
      } else {
        const pwInput = panel.querySelector("input[name='unlock_password']");
        const password =
          passwordOverride !== undefined ? passwordOverride : pwInput ? pwInput.value : "";
        if (!password) {
          if (statusEl) statusEl.textContent = "Enter the unlock password or open your #k= VIP link.";
          return;
        }
        ptBytes = wasm.decrypt_private_product_password(
          ctBytes,
          tenantIdHex,
          resourceIdHex,
          tierByte,
          schemaVersion,
          password,
        );
        if (pwInput) pwInput.value = "";
      }

      let decoded = "";
      try {
        decoded = new TextDecoder("utf-8", { fatal: true }).decode(ptBytes);
      } finally {
        wasm.wipe_bytes(ptBytes);
      }

      let parsed = null;
      try {
        parsed = JSON.parse(decoded);
      } catch {
        parsed = null;
      }
      if (parsed && typeof parsed === "object") {
        const title = parsed.title ? "# " + String(parsed.title) + "\n\n" : "";
        const body = String(parsed.body_markdown || parsed.description_markdown || decoded);
        renderSafeMarkdownInto(targetEl, title + body);
      } else {
        renderSafeMarkdownInto(targetEl, decoded);
      }
      targetEl.hidden = false;
      if (statusEl) statusEl.textContent = "Decrypted locally in your browser.";
    } catch (err) {
      if (statusEl) statusEl.textContent = "Could not decrypt: " + String(err.message || err);
    }
  }

  const initialHash = window.location.hash || "";
  const initialHasVipKey = /(?:^#|&)k=/.test(initialHash);
  const unlockPanels = Array.from(document.querySelectorAll("[data-sovret-private-unlock]"));
  if (
    initialHasVipKey &&
    unlockPanels.some((p) => (p.dataset.accessMode || "").toLowerCase().includes("vip"))
  ) {
    if (window.history && typeof window.history.replaceState === "function") {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }
  }

  for (const panel of unlockPanels) {
    const form = panel.querySelector("form");
    if (form) {
      form.addEventListener("submit", (ev) => {
        ev.preventDefault();
        void attemptPrivateUnlock(panel);
      });
    }
    if (initialHasVipKey && (panel.dataset.accessMode || "").toLowerCase().includes("vip")) {
      void attemptPrivateUnlock(panel, undefined, initialHash);
    }
  }
})();

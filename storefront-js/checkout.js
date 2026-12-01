/* Sovret Lazy E2EE Checkout, Private/VIP Product & E2EE Blog Client (checkout.js)
 * Public AGPL-3.0 auditable client runtime (ADR-026, ADR-032, ADR-034).
 * Loaded ONLY on /checkout, Private/VIP unlock pages, and Logged-In E2EE Blog pages.
 */
(() => {
  "use strict";

  const ds = window.SovretDatastar;
  if (!ds) return;

  const root = document.documentElement;
  const storeSlug = root.dataset.storeSlug || "";
  const tenantIdHex = (root.dataset.tenantIdHex || "").trim().toLowerCase();
  const privacyTierName = (root.dataset.privacyTier || "").trim().toLowerCase();
  const wasmJsPath = root.dataset.wasmJsPath || "";
  const wasmBinPath = root.dataset.wasmBinPath || "";

  let wasmPromise = null;
  const memCheckpoints = new Map();

  function storeQuery(extra) {
    const params = new URLSearchParams();
    if (storeSlug) params.set("store", storeSlug);
    if (extra) {
      for (const [k, v] of Object.entries(extra)) {
        if (v !== undefined && v !== null && v !== "") params.set(k, String(v));
      }
    }
    const qs = params.toString();
    return qs ? "?" + qs : "";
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

  function extractApiError(resJson, fallback) {
    if (resJson && typeof resJson === "object") {
      if (typeof resJson.detail === "string" && resJson.detail.trim()) {
        return resJson.detail.trim();
      }
      if (typeof resJson.title === "string" && resJson.title.trim()) {
        return resJson.title.trim();
      }
      if (typeof resJson.error === "string" && resJson.error.trim()) {
        return resJson.error.trim();
      }
    }
    return fallback;
  }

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

    const resp = await ds.fetchSameOrigin("/.well-known/sovret-skl.json" + storeQuery());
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

  // 2. 3-Tier Checkout form handler + dynamic shipping, payment methods & promo preview
  const checkoutForm = document.getElementById("sovret-checkout-form");
  if (checkoutForm) {
    const shippingContainer = document.getElementById("sovret-shipping-options");
    const paymentContainer = document.getElementById("sovret-payment-methods");
    const summaryShippingEl = document.getElementById("sovret-summary-shipping");
    const summaryDiscountEl = document.getElementById("sovret-summary-discount");
    const summaryTotalEl = document.getElementById("sovret-summary-total");
    const checkoutSubmitBtn = document.getElementById("sovret-checkout-submit");
    const promoInput = document.getElementById("sovret-promo-input");
    const promoApplyBtn = document.getElementById("sovret-promo-apply");
    const promoClearBtn = document.getElementById("sovret-promo-clear");
    const promoFeedbackEl = document.getElementById("sovret-promo-feedback");

    const currency = (checkoutForm.dataset.currency || "EUR").trim().toUpperCase();
    const subtotalEl = document.getElementById("sovret-summary-subtotal");
    let subtotalMinor =
      Number.parseInt(
        checkoutForm.dataset.subtotalMinor || (subtotalEl && subtotalEl.dataset.minor) || "0",
        10,
      ) || 0;
    const taxEl = document.getElementById("sovret-summary-tax");
    const taxMinor =
      Number.parseInt(
        checkoutForm.dataset.taxMinor || (taxEl && taxEl.dataset.minor) || "0",
        10,
      ) || 0;
    let selectedShippingMinor =
      Number.parseInt(checkoutForm.dataset.shippingMinor || "0", 10) || 0;
    let promoFreeShipping = false;
    let appliedPromoCode = "";
    let discountMinor = 0;

    function parseLines() {
      try {
        const parsed = JSON.parse(checkoutForm.dataset.linesJson || "[]");
        return Array.isArray(parsed) ? parsed : [];
      } catch {
        return [];
      }
    }

    function readFormField(name) {
      const esc = CSS.escape(name);
      const dataField = checkoutForm.querySelector('[data-sovret-field="' + esc + '"]');
      if (dataField && typeof dataField.value === "string") return dataField.value;
      const checkedRadio = checkoutForm.querySelector(
        'input[type="radio"][name="' + esc + '"]:checked',
      );
      if (checkedRadio && checkedRadio.value) return checkedRadio.value;
      const fd = new FormData(checkoutForm);
      const fromFd = fd.get(name);
      if (typeof fromFd === "string" && fromFd !== "") return fromFd;
      const el = checkoutForm.querySelector(
        'select[name="' + esc + '"], input[name="' + esc + '"]',
      );
      return el && typeof el.value === "string" ? el.value : "";
    }

    function getSelectedCountry() {
      const raw = readFormField("destination_country").trim().toUpperCase();
      return /^[A-Z]{2}$/.test(raw) ? raw : "DE";
    }

    function computeOrderTotalMinor() {
      const effShipping = promoFreeShipping ? 0 : selectedShippingMinor;
      return Math.max(0, subtotalMinor - discountMinor + effShipping + taxMinor);
    }

    function updateCheckoutSummary() {
      const effShipping = promoFreeShipping ? 0 : selectedShippingMinor;
      const totalMinor = computeOrderTotalMinor();

      if (summaryShippingEl) {
        summaryShippingEl.textContent =
          effShipping === 0 ? "Free" : formatMoney(effShipping, currency);
      }

      if (summaryDiscountEl) {
        const discountRow = summaryDiscountEl.closest("[data-sovret-discount-row]");
        if (discountMinor > 0) {
          summaryDiscountEl.textContent = "-" + formatMoney(discountMinor, currency);
          summaryDiscountEl.hidden = false;
          if (discountRow) discountRow.hidden = false;
        } else {
          summaryDiscountEl.textContent = formatMoney(0, currency);
          if (discountRow) discountRow.hidden = true;
        }
      }

      if (summaryTotalEl) {
        summaryTotalEl.textContent = formatMoney(totalMinor, currency);
      }

      if (checkoutSubmitBtn) {
        const totalSpan = checkoutSubmitBtn.querySelector(
          "[data-sovret-submit-total], #sovret-checkout-submit-total",
        );
        if (totalSpan) {
          totalSpan.textContent = formatMoney(totalMinor, currency);
        } else if (subtotalMinor > 0 || totalMinor > 0) {
          const baseLabel = checkoutSubmitBtn.dataset.baseLabel || "Complete Order";
          checkoutSubmitBtn.textContent = baseLabel + " \u2014 " + formatMoney(totalMinor, currency);
        }
      }
    }

    function formatTransitDays(opt) {
      const minD = Number(opt.estimated_min_days ?? opt.transit_min_days);
      const maxD = Number(opt.estimated_max_days ?? opt.transit_max_days);
      if (Number.isFinite(minD) && minD > 0) {
        if (Number.isFinite(maxD) && maxD > minD) {
          return minD + "\u2013" + maxD + " business days";
        }
        return minD + (minD === 1 ? " business day" : " business days");
      }
      if (typeof opt.transit_label === "string" && opt.transit_label.trim()) {
        return opt.transit_label.trim();
      }
      return "";
    }

    function resolveLocalizedName(opt, fallback) {
      if (typeof opt.name === "string" && opt.name.trim()) return opt.name.trim();
      if (typeof opt.label === "string" && opt.label.trim()) return opt.label.trim();
      if (opt.name_i18n && typeof opt.name_i18n === "object") {
        const en = opt.name_i18n.en;
        if (typeof en === "string" && en.trim()) return en.trim();
        for (const v of Object.values(opt.name_i18n)) {
          if (typeof v === "string" && v.trim()) return v.trim();
        }
      }
      return fallback;
    }

    async function refreshShippingQuotes() {
      if (!shippingContainer) return;
      const lines = parseLines();
      if (lines.length === 0) return;
      const country = getSelectedCountry();
      const prevRadio = shippingContainer.querySelector('input[name="shipping_option_code"]:checked');
      const prevCode = prevRadio ? prevRadio.value : "";

      try {
        const resp = await ds.fetchSameOrigin("/api/v1/store/shipping-quotes" + storeQuery(), {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            destination_country: country,
            currency,
            lines,
          }),
        });
        if (!resp.ok) {
          const errJson = await resp.json().catch(() => ({}));
          shippingContainer.replaceChildren();
          const p = document.createElement("p");
          p.className = "sv-muted";
          p.textContent = extractApiError(errJson, "Could not load shipping options.");
          shippingContainer.appendChild(p);
          selectedShippingMinor = 0;
          updateCheckoutSummary();
          return;
        }
        const data = await resp.json();
        if (
          subtotalMinor === 0 &&
          data &&
          data.subtotal_minor !== undefined &&
          Number.isFinite(Number(data.subtotal_minor))
        ) {
          subtotalMinor = Math.max(0, Number(data.subtotal_minor));
        }

        shippingContainer.replaceChildren();
        if (data && data.requires_shipping === false) {
          const p = document.createElement("p");
          p.className = "sv-muted";
          p.textContent = "Digital delivery \u2014 no shipping required.";
          shippingContainer.appendChild(p);
          selectedShippingMinor = 0;
          updateCheckoutSummary();
          return;
        }

        const options = Array.isArray(data && data.shipping_options)
          ? data.shipping_options
          : Array.isArray(data && data.options)
            ? data.options
            : [];
        if (options.length === 0) {
          const p = document.createElement("p");
          p.className = "sv-muted";
          p.textContent = "No shipping options available for " + country + ".";
          shippingContainer.appendChild(p);
          selectedShippingMinor = 0;
          updateCheckoutSummary();
          return;
        }

        let selectedIdx = 0;
        if (prevCode) {
          const matchIdx = options.findIndex(
            (o) => String(o.option_code || o.code || "") === prevCode,
          );
          if (matchIdx >= 0) selectedIdx = matchIdx;
        }

        options.forEach((opt, idx) => {
          const code = String(opt.option_code || opt.code || "rate-" + idx);
          const amtMinor = Math.max(
            0,
            Number(opt.total_amount_minor ?? opt.amount_minor ?? opt.price_minor ?? 0) || 0,
          );
          const optCur = String(opt.currency || currency).toUpperCase();
          const name = resolveLocalizedName(opt, code);
          const transit = formatTransitDays(opt);
          const isChecked = idx === selectedIdx;

          const label = document.createElement("label");
          label.className = "sv-radio-card sv-card";

          const radio = document.createElement("input");
          radio.setAttribute("type", "radio");
          radio.setAttribute("name", "shipping_option_code");
          radio.setAttribute("value", code);
          radio.dataset.amountMinor = String(amtMinor);
          radio.checked = isChecked;

          const body = document.createElement("span");
          body.className = "sv-radio-body";
          const titleEl = document.createElement("strong");
          titleEl.textContent = name;
          body.appendChild(titleEl);
          if (transit) {
            const sub = document.createElement("span");
            sub.className = "sv-muted";
            sub.textContent = transit;
            body.appendChild(sub);
          }

          const priceEl = document.createElement("span");
          priceEl.className = "sv-radio-price";
          priceEl.textContent = amtMinor === 0 ? "Free" : formatMoney(amtMinor, optCur);

          label.append(radio, body, priceEl);
          shippingContainer.appendChild(label);

          if (isChecked) {
            selectedShippingMinor = amtMinor;
          }
        });
        updateCheckoutSummary();
      } catch {}
    }

    async function refreshPaymentMethods() {
      if (!paymentContainer) return;
      const country = getSelectedCountry();
      const orderMinor = computeOrderTotalMinor();
      const prevRadio = paymentContainer.querySelector('input[name="payment_method_id"]:checked');
      const prevId = prevRadio ? prevRadio.value : "";

      try {
        const resp = await ds.fetchSameOrigin(
          "/api/v1/store/payment-methods" + storeQuery({ country, order_minor: orderMinor }),
        );
        if (!resp.ok) return;
        const data = await resp.json();
        const methods = Array.isArray(data && data.methods) ? data.methods : [];
        paymentContainer.replaceChildren();

        if (methods.length === 0) {
          const p = document.createElement("p");
          p.className = "sv-muted";
          p.textContent = "No eligible payment methods for " + country + ".";
          paymentContainer.appendChild(p);
          return;
        }

        let selectedIdx = 0;
        if (prevId) {
          const matchIdx = methods.findIndex((m) => String(m.id || "") === prevId);
          if (matchIdx >= 0) selectedIdx = matchIdx;
        }

        methods.forEach((pm, idx) => {
          const label = document.createElement("label");
          label.className = "sv-radio-card sv-card";

          const radio = document.createElement("input");
          radio.setAttribute("type", "radio");
          radio.setAttribute("name", "payment_method_id");
          radio.setAttribute("value", String(pm.id || ""));
          if (pm.method_kind) radio.dataset.methodKind = String(pm.method_kind);
          radio.checked = idx === selectedIdx;

          const body = document.createElement("span");
          body.className = "sv-radio-body";
          const titleEl = document.createElement("strong");
          titleEl.textContent = String(pm.display_name || pm.id || "Payment Method");
          body.appendChild(titleEl);
          if (pm.instructions) {
            const inst = document.createElement("span");
            inst.className = "sv-muted";
            inst.textContent = String(pm.instructions);
            body.appendChild(inst);
          }

          label.append(radio, body);
          paymentContainer.appendChild(label);
        });
      } catch {}
    }

    if (shippingContainer) {
      const initialShipRadio = shippingContainer.querySelector(
        'input[name="shipping_option_code"]:checked',
      );
      if (initialShipRadio && initialShipRadio.dataset.amountMinor) {
        selectedShippingMinor = Number.parseInt(initialShipRadio.dataset.amountMinor, 10) || 0;
      }
      shippingContainer.addEventListener("change", async (ev) => {
        const radio = ev.target && ev.target.closest
          ? ev.target.closest('input[name="shipping_option_code"]')
          : null;
        if (!radio) return;
        selectedShippingMinor = Math.max(
          0,
          Number.parseInt(radio.dataset.amountMinor || "0", 10) || 0,
        );
        updateCheckoutSummary();
        await refreshPaymentMethods();
      });
    }

    const countryField = checkoutForm.querySelector(
      'select[name="destination_country"], input[name="destination_country"]',
    );
    if (countryField) {
      countryField.addEventListener("change", async () => {
        const raw = String(countryField.value || "").trim().toUpperCase();
        if (raw.length !== 2) return;
        await refreshShippingQuotes();
        await refreshPaymentMethods();
      });
    }

    // Hydrate shipping & payment methods on load when their containers exist and are empty
    if (shippingContainer || paymentContainer) {
      void (async () => {
        if (
          shippingContainer &&
          !shippingContainer.querySelector('input[name="shipping_option_code"]')
        ) {
          await refreshShippingQuotes();
        }
        if (
          paymentContainer &&
          !paymentContainer.querySelector('input[name="payment_method_id"]')
        ) {
          await refreshPaymentMethods();
        }
        updateCheckoutSummary();
      })();
    }

    // Promo code apply & clear
    async function applyPromoCode() {
      if (!promoInput) return;
      const code = promoInput.value.trim().toUpperCase();
      if (!code) {
        if (promoFeedbackEl) {
          promoFeedbackEl.textContent = "Enter a promo code.";
          promoFeedbackEl.dataset.tone = "error";
        }
        return;
      }
      if (promoApplyBtn) promoApplyBtn.disabled = true;
      if (promoFeedbackEl) {
        promoFeedbackEl.textContent = "Checking code...";
        promoFeedbackEl.removeAttribute("data-tone");
      }
      try {
        const resp = await ds.fetchSameOrigin("/api/v1/store/promo-preview" + storeQuery(), {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            code,
            subtotal_minor: subtotalMinor,
            currency,
          }),
        });
        const res = await resp.json().catch(() => ({}));
        const discMinor = Math.max(0, Number(res.discount_minor) || 0);
        const isFreeShip = Boolean(res.free_shipping);
        const okApplied = resp.ok && res.valid !== false && (discMinor > 0 || isFreeShip || res.applied === true);

        if (okApplied) {
          appliedPromoCode = String(res.code || code).trim().toUpperCase();
          discountMinor = discMinor;
          promoFreeShipping = isFreeShip;
          if (promoFeedbackEl) {
            promoFeedbackEl.textContent =
              res.message ||
              res.label ||
              (isFreeShip && discMinor === 0
                ? "Code " + appliedPromoCode + " applied (free shipping)."
                : "Code " +
                  appliedPromoCode +
                  " applied (-" +
                  formatMoney(discountMinor, currency) +
                  ").");
            promoFeedbackEl.dataset.tone = "success";
          }
          if (promoClearBtn) promoClearBtn.hidden = false;
          updateCheckoutSummary();
          await refreshPaymentMethods();
        } else {
          appliedPromoCode = "";
          discountMinor = 0;
          promoFreeShipping = false;
          if (promoFeedbackEl) {
            promoFeedbackEl.textContent = extractApiError(
              res,
              res.reason || res.message || "Promo code is not valid for this order.",
            );
            promoFeedbackEl.dataset.tone = "error";
          }
          if (promoClearBtn) promoClearBtn.hidden = true;
          updateCheckoutSummary();
        }
      } catch {
        if (promoFeedbackEl) {
          promoFeedbackEl.textContent = "Could not verify promo code right now.";
          promoFeedbackEl.dataset.tone = "error";
        }
      } finally {
        if (promoApplyBtn) promoApplyBtn.disabled = false;
      }
    }

    if (promoApplyBtn) {
      promoApplyBtn.addEventListener("click", async (ev) => {
        ev.preventDefault();
        await applyPromoCode();
      });
    }
    if (promoInput) {
      promoInput.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") {
          ev.preventDefault();
          void applyPromoCode();
        }
      });
    }
    if (promoClearBtn) {
      promoClearBtn.addEventListener("click", async (ev) => {
        ev.preventDefault();
        appliedPromoCode = "";
        discountMinor = 0;
        promoFreeShipping = false;
        if (promoInput) promoInput.value = "";
        if (promoFeedbackEl) {
          promoFeedbackEl.textContent = "";
          promoFeedbackEl.removeAttribute("data-tone");
        }
        promoClearBtn.hidden = true;
        updateCheckoutSummary();
        await refreshPaymentMethods();
      });
    }

    checkoutForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const statusEl = document.getElementById("sovret-checkout-status");
      const submitBtn = checkoutSubmitBtn || checkoutForm.querySelector("button[type='submit']");

      const lines = parseLines();
      if (lines.length === 0) {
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

        const countryVal = (readFormField("destination_country") || "DE").trim().toUpperCase();
        const buyerObj = {
          full_name: readFormField("full_name").trim() || null,
          middle_name: readFormField("middle_name").trim() || null,
          email: readFormField("email").trim() || null,
          street: readFormField("street").trim() || null,
          postal_code: readFormField("postal_code").trim() || null,
          city: readFormField("city").trim() || null,
          state_region: readFormField("state_region").trim() || null,
          destination_country: countryVal,
          phone: readFormField("phone").trim() || null,
        };

        const reqBody = {
          order_id: orderIdHex,
          currency: checkoutForm.dataset.currency || undefined,
          destination_country: buyerObj.destination_country,
          lines,
        };

        const orderIdToken = String(checkoutForm.dataset.orderIdToken || "").trim();
        if (orderIdToken) reqBody.order_id_token = orderIdToken;

        const selectedShippingCode = readFormField("shipping_option_code").trim();
        if (selectedShippingCode) reqBody.shipping_option_code = selectedShippingCode;

        const selectedPaymentId = readFormField("payment_method_id").trim();
        if (selectedPaymentId) reqBody.payment_method_id = selectedPaymentId;

        if (appliedPromoCode) reqBody.promo_code = appliedPromoCode;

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

          const strictInputEl =
            document.getElementById("sovret-strict-account-id") ||
            checkoutForm.querySelector(
              "input[data-sovret-field='strict_account_id'], input[name='strict_account_id']",
            );
          const strictIdVal = String(
            (strictInputEl ? strictInputEl.value : readFormField("strict_account_id")) || "",
          ).trim();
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

        const liveApi = window.SovretLive;
        if (!liveApi || typeof liveApi.fetchAndSolvePow !== "function") {
          throw new Error("Checkout anti-bot verification runtime unavailable");
        }
        const pow = await liveApi.fetchAndSolvePow("checkout");
        reqBody.pow_session_nonce = pow.sessionNonce;
        reqBody.pow_payload_b64 = pow.powPayloadB64;

        const resp = await ds.fetchSameOrigin("/api/v1/store/checkout" + storeQuery(), {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(reqBody),
        });
        const resJson = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          throw new Error(extractApiError(resJson, "Checkout rejected"));
        }
        checkoutForm.removeAttribute("data-sovret-dirty");

        const badge = document.getElementById("sovret-cart-count");
        if (badge) badge.textContent = "0";
        try {
          await ds.fetchSameOrigin("/api/v1/store/cart/items" + storeQuery(), {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Accept: "application/json",
            },
            body: JSON.stringify({ mode: "set", lines: [] }),
          });
        } catch {}
        if (typeof BroadcastChannel !== "undefined") {
          try {
            const ch = new BroadcastChannel("sovret-cart-sync:" + storeSlug);
            ch.postMessage({ type: "cart_updated", cart_version: Date.now() });
            ch.close();
          } catch {}
        }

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
            storeQuery() +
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
    const initialCheckoutSubmit =
      checkoutSubmitBtn || checkoutForm.querySelector("button[type='submit']");
    if (initialCheckoutSubmit) initialCheckoutSubmit.disabled = false;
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
        const pwInput = panel.querySelector(
          "input[data-sovret-field='unlock_password'], #sv-unlock-pw, #sv-blog-pw, input[name='unlock_password']",
        );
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
      const unlockSubmit = form.querySelector("button[type='submit']");
      if (unlockSubmit) unlockSubmit.disabled = false;
    }
    if (initialHasVipKey && (panel.dataset.accessMode || "").toLowerCase().includes("vip")) {
      void attemptPrivateUnlock(panel, undefined, initialHash);
    }
  }
})();

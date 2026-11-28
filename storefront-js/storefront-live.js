/* Sovret Focus-Aware Live Storefront, Cart Sync & Declarative Actions (storefront-live.js)
 * Public AGPL-3.0 auditable client runtime (ADR-027, ADR-032, ADR-035).
 * Strictly same-origin WS/fetch, zero eval, zero third-party telemetry.
 */
(() => {
  "use strict";

  const ds = window.SovretDatastar;
  if (!ds) return;

  const root = document.documentElement;
  const storeSlug = root.dataset.storeSlug || "";
  let catalogEpoch = Number.parseInt(root.dataset.catalogEpoch || "0", 10) || 0;
  let cartVersion = Number.parseInt(root.dataset.cartVersion || "0", 10) || 0;

  let pendingStoreRefresh = false;
  let pendingCartRefresh = false;
  let reconnectDelayMs = 1000;
  let ws = null;
  let searchTimer = null;

  const reducedMotion = () =>
    Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);

  const isFormDirty = () => {
    const active = document.activeElement;
    if (active && /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName)) {
      return true;
    }
    return Boolean(document.querySelector("form[data-sovret-dirty='true']"));
  };

  const isTabFocused = () => !document.hidden && document.hasFocus();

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

  function safeStorePath(rawVal) {
    const raw = String(rawVal || "");
    const origin = window.location.origin;
    if (
      !raw.startsWith("/") ||
      raw.startsWith("//") ||
      /[\u0000-\u001f\u007f\\]/.test(raw) ||
      !origin ||
      origin === "null"
    ) {
      return "/";
    }
    try {
      const resolved = new URL(raw, origin);
      if (
        resolved.origin !== origin ||
        !resolved.pathname.startsWith("/") ||
        resolved.pathname.startsWith("//")
      ) {
        return "/";
      }
      return resolved.pathname + resolved.search + resolved.hash;
    } catch {
      return "/";
    }
  }

  function hexToBytes16(hex) {
    if (typeof hex !== "string" || !/^[0-9a-fA-F]{32}$/.test(hex)) {
      throw new Error("invalid 16-byte hex parameter");
    }
    const out = new Uint8Array(16);
    for (let i = 0; i < 16; i += 1) {
      out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function updateToastVisibility() {
    const toast = document.getElementById("sovret-live-toast");
    const msgEl = document.getElementById("sovret-live-toast-msg");
    if (!toast || !msgEl) return;

    if (!pendingStoreRefresh && !pendingCartRefresh) {
      toast.hidden = true;
      return;
    }

    if (pendingStoreRefresh && pendingCartRefresh) {
      msgEl.textContent = "Store items and your cart have been updated";
    } else if (pendingCartRefresh) {
      msgEl.textContent = "Your cart has been updated";
    } else {
      msgEl.textContent = "Store items have been updated";
    }
    toast.hidden = false;
  }

  async function applyInPlaceRefresh(refreshStore, refreshCart) {
    const scrollX = window.scrollX;
    const scrollY = window.scrollY;
    const tasks = [];

    if (refreshStore && document.getElementById("sovret-store-grid")) {
      tasks.push(
        ds
          .fetchSameOrigin("/api/v1/store/partials/view" + storeQuery({ path: window.location.pathname }))
          .then((r) => (r.ok ? r.text() : null))
          .then((html) => {
            if (html) {
              ds.morphById("sovret-store-grid", html);
              const grid = document.getElementById("sovret-store-grid");
              if (grid && grid.dataset.catalogEpoch) {
                catalogEpoch = Number.parseInt(grid.dataset.catalogEpoch, 10) || catalogEpoch;
                root.dataset.catalogEpoch = String(catalogEpoch);
              }
            }
          })
          .catch(() => {}),
      );
    }

    if (refreshCart && document.getElementById("sovret-cart-drawer")) {
      tasks.push(
        ds
          .fetchSameOrigin("/api/v1/store/partials/cart" + storeQuery())
          .then((r) => (r.ok ? r.text() : null))
          .then((html) => {
            if (html) {
              const drawer = document.getElementById("sovret-cart-drawer");
              const wasOpen = drawer && drawer.getAttribute("data-open") === "true";
              ds.morphById("sovret-cart-drawer", html);
              const nextDrawer = document.getElementById("sovret-cart-drawer");
              if (nextDrawer) {
                if (wasOpen) nextDrawer.setAttribute("data-open", "true");
                if (nextDrawer.dataset.cartVersion) {
                  cartVersion = Number.parseInt(nextDrawer.dataset.cartVersion, 10) || cartVersion;
                  root.dataset.cartVersion = String(cartVersion);
                }
                const badge = document.getElementById("sovret-cart-count");
                if (badge && nextDrawer.dataset.itemCount !== undefined) {
                  badge.textContent = nextDrawer.dataset.itemCount;
                }
              }
            }
          })
          .catch(() => {}),
      );
    }

    await Promise.all(tasks);
    pendingStoreRefresh = refreshStore ? false : pendingStoreRefresh;
    pendingCartRefresh = refreshCart ? false : pendingCartRefresh;
    updateToastVisibility();
    window.scrollTo(scrollX, scrollY);
  }

  function applyDynamicStatePatch(stateKey, value) {
    if (!stateKey) return;
    const nodes = document.querySelectorAll('[data-sovret-state-key="' + CSS.escape(stateKey) + '"]');
    for (const el of nodes) {
      if (value === null || value === undefined || value === false || value === "") {
        el.hidden = true;
      } else {
        el.hidden = false;
        if (typeof value === "string" || typeof value === "number") {
          el.textContent = String(value);
        }
      }
    }
  }

  function handleIncomingLiveEvent(kind, data) {
    if (kind === "store") {
      if (data && data.payload && data.payload.state_key) {
        if (!isTabFocused() && !isFormDirty()) {
          applyDynamicStatePatch(data.payload.state_key, data.payload.value);
          return;
        }
      }
      if (!isTabFocused() && !isFormDirty()) {
        void applyInPlaceRefresh(true, false);
      } else {
        pendingStoreRefresh = true;
        updateToastVisibility();
      }
    } else if (kind === "cart") {
      const incomingVer = Number(data && data.cart_version) || 0;
      if (incomingVer > 0 && incomingVer <= cartVersion) return;
      if (!isTabFocused() && !isFormDirty()) {
        void applyInPlaceRefresh(false, true);
      } else {
        pendingCartRefresh = true;
        updateToastVisibility();
      }
    }
  }

  function connectLiveSocket() {
    if (typeof WebSocket === "undefined") return;
    if (window.location.pathname.startsWith("/themes/share/")) return;

    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl =
      proto +
      "//" +
      window.location.host +
      "/api/v1/store/ws" +
      storeQuery({ catalog_epoch: catalogEpoch });

    try {
      ws = new WebSocket(wsUrl);
    } catch {
      return;
    }

    ws.addEventListener("open", () => {
      reconnectDelayMs = 1000;
    });

    ws.addEventListener("message", (ev) => {
      let msg;
      try {
        msg = JSON.parse(String(ev.data || "{}"));
      } catch {
        return;
      }
      if (msg.kind === "hello") {
        if (msg.stale) {
          handleIncomingLiveEvent("store", msg);
        }
        return;
      }
      if (msg.channel === "store") {
        handleIncomingLiveEvent("store", msg);
      } else if (msg.channel === "cart") {
        handleIncomingLiveEvent("cart", msg);
      }
    });

    ws.addEventListener("close", () => {
      const wait = Math.min(reconnectDelayMs, 30000);
      reconnectDelayMs = Math.min(reconnectDelayMs * 2, 30000);
      window.setTimeout(connectLiveSocket, wait);
    });
  }

  // Multi-tab cart sync via BroadcastChannel (same-origin browser tabs)
  let cartChannel = null;
  if (typeof BroadcastChannel !== "undefined") {
    try {
      cartChannel = new BroadcastChannel("sovret-cart-sync:" + storeSlug);
      cartChannel.addEventListener("message", (ev) => {
        if (ev.data && ev.data.type === "cart_updated") {
          handleIncomingLiveEvent("cart", { cart_version: ev.data.cart_version });
        }
      });
    } catch {
      cartChannel = null;
    }
  }

  // Prerender activation cookieless pageview beacon (ADR-023)
  function sendPageviewBeacon() {
    if (!navigator.sendBeacon) return;
    const payload = JSON.stringify({
      path: window.location.pathname,
      store: storeSlug || undefined,
    });
    const blob = new Blob([payload], { type: "application/json" });
    navigator.sendBeacon("/api/v1/store/pv", blob);
  }
  if (document.prerendering) {
    document.addEventListener("prerenderingchange", sendPageviewBeacon, { once: true });
  }

  // ALTCHA v2 (`altcha 1.1.0`, PBKDF2/SHA-256, CounterMode::Uint32) bounded PoW solver
  async function solveAltchaChallenge(issued) {
    if (
      !globalThis.crypto ||
      !globalThis.crypto.subtle ||
      typeof globalThis.crypto.subtle.importKey !== "function" ||
      typeof globalThis.crypto.subtle.deriveBits !== "function"
    ) {
      throw new Error("WebCrypto PBKDF2 unavailable");
    }
    const chObj = issued && typeof issued === "object" ? issued.challenge : null;
    const params = chObj && typeof chObj === "object" ? chObj.parameters : null;
    if (
      !params ||
      typeof params !== "object" ||
      typeof chObj.signature !== "string" ||
      !/^[0-9a-fA-F]{64,128}$/.test(chObj.signature) ||
      params.algorithm !== "PBKDF2/SHA-256" ||
      !Number.isInteger(params.cost) ||
      params.cost < 1 ||
      params.cost > 20000 ||
      params.keyLength !== 32 ||
      typeof params.keyPrefix !== "string" ||
      params.keyPrefix.length < 1 ||
      params.keyPrefix.length > 32 ||
      !/^[0-9a-fA-F]+$/.test(params.keyPrefix)
    ) {
      throw new Error("invalid PoW challenge parameters");
    }

    const nonceBytes = hexToBytes16(params.nonce);
    const saltBytes = hexToBytes16(params.salt);
    const keyPrefix = params.keyPrefix.toLowerCase();
    const pwBuf = new Uint8Array(20);
    pwBuf.set(nonceBytes, 0);
    const pwView = new DataView(pwBuf.buffer);
    const deadlineMs = Date.now() + 10000;

    for (let counter = 1; counter <= 50000; counter += 1) {
      if ((counter & 7) === 1 && Date.now() > deadlineMs) {
        throw new Error("PoW challenge timed out");
      }
      pwView.setUint32(16, counter, false);
      const key = await globalThis.crypto.subtle.importKey(
        "raw",
        pwBuf,
        { name: "PBKDF2" },
        false,
        ["deriveBits"],
      );
      const digestBuf = await globalThis.crypto.subtle.deriveBits(
        { name: "PBKDF2", salt: saltBytes, iterations: params.cost, hash: "SHA-256" },
        key,
        256,
      );
      const hex = bytesToHex(new Uint8Array(digestBuf));
      if (hex.startsWith(keyPrefix)) {
        return {
          challenge: chObj,
          solution: {
            counter,
            derivedKey: hex,
          },
        };
      }
    }
    throw new Error("PoW challenge could not be solved within bounds");
  }

  async function fetchAndSolvePow(scope, actionKey) {
    if (!globalThis.crypto || !globalThis.crypto.subtle) {
      throw new Error("WebCrypto unavailable");
    }
    const chResp = await ds.fetchSameOrigin(
      "/api/v1/store/pow/challenge" + storeQuery({ scope, action_key: actionKey }),
    );
    if (!chResp.ok) {
      throw new Error("PoW challenge unavailable");
    }
    const ch = await chResp.json();
    if (!ch || typeof ch.session_nonce !== "string" || !ch.session_nonce) {
      throw new Error("missing PoW session nonce");
    }
    const pow = await solveAltchaChallenge(ch);
    return {
      sessionNonce: ch.session_nonce,
      powPayloadB64: btoa(JSON.stringify(pow)),
    };
  }

  // Declarative event delegation (zero inline on* attributes)
  document.addEventListener("click", async (ev) => {
    const refreshBtn = ev.target.closest("#sovret-live-refresh-btn");
    if (refreshBtn) {
      ev.preventDefault();
      await applyInPlaceRefresh(pendingStoreRefresh, pendingCartRefresh);
      return;
    }

    const cartToggle = ev.target.closest("[data-sovret-cart-toggle]");
    if (cartToggle) {
      ev.preventDefault();
      const drawer = document.getElementById("sovret-cart-drawer");
      if (drawer) {
        const open = drawer.getAttribute("data-open") === "true";
        drawer.setAttribute("data-open", open ? "false" : "true");
        drawer.hidden = open;
      }
      return;
    }

    const modeBtn = ev.target.closest("[data-sovret-color-mode-toggle]");
    if (modeBtn) {
      ev.preventDefault();
      const next = root.getAttribute("data-color-mode") === "dark" ? "light" : "dark";
      root.setAttribute("data-color-mode", next);
      try {
        window.sessionStorage.setItem("sovret_color_mode", next);
      } catch {}
      return;
    }

    const qtyBtn = ev.target.closest("[data-sovret-qty-step]");
    if (qtyBtn) {
      ev.preventDefault();
      const step = Number.parseInt(qtyBtn.getAttribute("data-sovret-qty-step") || "0", 10);
      const wrap = qtyBtn.closest("[data-sovret-qty-wrap]");
      const input = wrap ? wrap.querySelector("input[type='number']") : null;
      if (input) {
        const cur = Number.parseInt(input.value || "1", 10) || 1;
        const min = Number.parseInt(input.min || "1", 10) || 1;
        const max = Number.parseInt(input.max || "99", 10) || 99;
        input.value = String(Math.max(min, Math.min(max, cur + step)));
      }
      return;
    }

    const addBtn = ev.target.closest("[data-sovret-add-to-cart]");
    if (addBtn) {
      ev.preventDefault();
      if (addBtn.disabled) return;
      const variantId = addBtn.getAttribute("data-variant-id");
      if (!variantId) return;
      const form = addBtn.closest("form");
      const qtyInput = form ? form.querySelector("input[name='quantity']") : null;
      const quantity = Math.max(1, Number.parseInt(qtyInput ? qtyInput.value : "1", 10) || 1);
      addBtn.disabled = true;
      try {
        const resp = await ds.fetchSameOrigin("/api/v1/store/cart/items" + storeQuery(), {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ lines: [{ variant_id: variantId, quantity }] }),
        });
        if (resp.ok) {
          const body = await resp.json();
          cartVersion = Number(body.cart_version) || cartVersion + 1;
          root.dataset.cartVersion = String(cartVersion);
          await applyInPlaceRefresh(false, true);
          const drawer = document.getElementById("sovret-cart-drawer");
          if (drawer) {
            drawer.hidden = false;
            drawer.setAttribute("data-open", "true");
          }
          if (cartChannel) {
            cartChannel.postMessage({ type: "cart_updated", cart_version: cartVersion });
          }
        }
      } finally {
        addBtn.disabled = false;
      }
      return;
    }

    const actionBtn = ev.target.closest("[data-sovret-workflow-action]");
    if (actionBtn && actionBtn.tagName === "BUTTON" && !actionBtn.closest("form[data-sovret-workflow-form]")) {
      ev.preventDefault();
      const actionKey = actionBtn.getAttribute("data-sovret-workflow-action");
      const statusEl = document.getElementById("sovret-action-status-" + actionKey);
      if (!actionKey) return;
      actionBtn.disabled = true;
      try {
        const { sessionNonce, powPayloadB64 } = await fetchAndSolvePow("action", actionKey);
        const resp = await ds.fetchSameOrigin(
          "/api/v1/store/actions/" + encodeURIComponent(actionKey) + storeQuery(),
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              pow_session_nonce: sessionNonce,
              pow_payload_b64: powPayloadB64,
              payload: {},
            }),
          },
        );
        if (statusEl) {
          statusEl.textContent = resp.ok ? "Request submitted." : "Could not submit action.";
        }
      } catch {
        if (statusEl) statusEl.textContent = "Action failed. Please try again.";
      } finally {
        actionBtn.disabled = false;
      }
    }
  });

  document.addEventListener("submit", async (ev) => {
    const wfForm = ev.target.closest("form[data-sovret-workflow-form]");
    if (!wfForm) return;
    ev.preventDefault();
    const actionKey = wfForm.getAttribute("data-sovret-workflow-form");
    const statusEl = wfForm.querySelector("[data-sovret-form-status]");
    const submitBtn = wfForm.querySelector("button[type='submit']");
    if (!actionKey) return;

    const payload = {};
    const fd = new FormData(wfForm);
    for (const [k, v] of fd.entries()) {
      payload[k] = typeof v === "string" ? v.trim() : "";
    }

    if (submitBtn) submitBtn.disabled = true;
    if (statusEl) statusEl.textContent = "Verifying...";
    try {
      const { sessionNonce, powPayloadB64 } = await fetchAndSolvePow("action", actionKey);
      const resp = await ds.fetchSameOrigin(
        "/api/v1/store/actions/" + encodeURIComponent(actionKey) + storeQuery(),
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            pow_session_nonce: sessionNonce,
            pow_payload_b64: powPayloadB64,
            payload,
          }),
        },
      );
      if (resp.ok) {
        wfForm.reset();
        wfForm.removeAttribute("data-sovret-dirty");
        if (statusEl) statusEl.textContent = "Submitted successfully.";
      } else {
        if (statusEl) statusEl.textContent = "Submission rejected. Please check fields.";
      }
    } catch {
      if (statusEl) statusEl.textContent = "Could not complete submission.";
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  document.addEventListener("input", (ev) => {
    const form = ev.target.closest("form");
    if (form && (form.hasAttribute("data-sovret-workflow-form") || form.id === "sovret-checkout-form")) {
      form.setAttribute("data-sovret-dirty", "true");
    }

    const searchInput = ev.target.closest("[data-sovret-instant-search]");
    if (!searchInput) return;
    const dropdown = document.getElementById("sovret-search-dropdown");
    if (!dropdown) return;

    if (searchTimer) window.clearTimeout(searchTimer);
    const term = searchInput.value.trim();
    if (term.length < 2) {
      dropdown.hidden = true;
      dropdown.replaceChildren();
      return;
    }

    searchTimer = window.setTimeout(async () => {
      try {
        const resp = await ds.fetchSameOrigin(
          "/api/v1/store/search" + storeQuery({ q: term, limit: 6 }),
        );
        if (!resp.ok) return;
        const data = await resp.json();
        dropdown.replaceChildren();
        const hits = Array.isArray(data.hits) ? data.hits : [];
        if (hits.length === 0) {
          dropdown.hidden = true;
          return;
        }
        for (const hit of hits) {
          const a = document.createElement("a");
          a.className = "sovret-search-hit";
          a.href = safeStorePath(hit.custom_path);
          const titleObj = hit.title_i18n || {};
          const title = titleObj.en || Object.values(titleObj)[0] || "Product";
          const titleSpan = document.createElement("span");
          titleSpan.textContent = String(title);
          const priceSpan = document.createElement("span");
          priceSpan.className = "sovret-search-price";
          priceSpan.textContent =
            hit.min_price_minor !== null && hit.min_price_minor !== undefined
              ? (Number(hit.min_price_minor) / 100).toFixed(2) + " " + String(hit.currency || "")
              : "";
          a.append(titleSpan, priceSpan);
          dropdown.appendChild(a);
        }
        dropdown.hidden = false;
      } catch {}
    }, 140);
  });

  // Restore session color-mode preference if toggled
  try {
    const savedMode = window.sessionStorage.getItem("sovret_color_mode");
    if (savedMode === "dark" || savedMode === "light") {
      root.setAttribute("data-color-mode", savedMode);
    }
  } catch {}

  // Progressive scheduled drop countdown (auto-paused when reduced-motion preferred)
  function tickCountdowns() {
    const nodes = document.querySelectorAll("[data-sovret-countdown]");
    if (nodes.length === 0) return;
    const now = Date.now();
    for (const el of nodes) {
      const targetMs = Date.parse(el.getAttribute("data-sovret-countdown") || "");
      if (!Number.isFinite(targetMs)) continue;
      const diffSec = Math.max(0, Math.floor((targetMs - now) / 1000));
      if (diffSec === 0) {
        el.textContent = "Live now";
      } else {
        const d = Math.floor(diffSec / 86400);
        const h = Math.floor((diffSec % 86400) / 3600);
        const m = Math.floor((diffSec % 3600) / 60);
        const s = diffSec % 60;
        el.textContent = d + "d " + h + "h " + m + "m " + (reducedMotion() ? "" : s + "s");
      }
    }
  }
  if (document.querySelector("[data-sovret-countdown]")) {
    tickCountdowns();
    window.setInterval(tickCountdowns, reducedMotion() ? 60000 : 1000);
  }

  window.SovretLive = Object.freeze({
    solveAltchaChallenge,
    safeStorePath,
  });

  connectLiveSocket();
})();

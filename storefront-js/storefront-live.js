/* Sovret Focus-Aware Live Storefront, Cart Sync & Declarative Actions (storefront-live.js)
 * Public AGPL-3.0 auditable client runtime (ADR-027, ADR-032, ADR-035).
 * Strictly same-origin WS/fetch, zero eval, zero innerHTML, zero third-party telemetry.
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
  let toastTimer = null;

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

  function activePreviewQueryExtras() {
    const out = {};
    try {
      const cur = new URLSearchParams(window.location.search || "");
      const tp = cur.get("theme_preview");
      if (tp) out.theme_preview = tp;
      const th = cur.get("theme");
      if (th) out.theme = th;
    } catch {}
    return out;
  }

  function withPreviewNavParams(rawPath) {
    const safe = safeStorePath(rawPath);
    try {
      const cur = new URLSearchParams(window.location.search || "");
      const keepKeys = ["store", "theme_preview", "theme"];
      const hasAny = keepKeys.some((k) => Boolean(cur.get(k)));
      if (!hasAny) return safe;
      const resolved = new URL(safe, window.location.origin);
      for (const k of keepKeys) {
        const val = cur.get(k);
        if (val && !resolved.searchParams.has(k)) {
          resolved.searchParams.set(k, val);
        }
      }
      return resolved.pathname + resolved.search + resolved.hash;
    } catch {
      return safe;
    }
  }

  function safeMediaPath(rawVal) {
    const raw = String(rawVal || "").trim();
    const origin = window.location.origin;
    if (
      !raw.startsWith("/media/") ||
      raw.startsWith("//") ||
      raw.includes("..") ||
      /[\u0000-\u001f\u007f\\]/.test(raw) ||
      !origin ||
      origin === "null"
    ) {
      return null;
    }
    try {
      const resolved = new URL(raw, origin);
      if (
        resolved.origin !== origin ||
        !resolved.pathname.startsWith("/media/") ||
        resolved.pathname.startsWith("//") ||
        resolved.pathname.includes("..")
      ) {
        return null;
      }
      return resolved.pathname + resolved.search;
    } catch {
      return null;
    }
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

  async function extractErrorMessage(resp, fallback) {
    try {
      const errJson = await resp.json();
      if (errJson && typeof errJson === "object") {
        if (typeof errJson.detail === "string" && errJson.detail.trim()) {
          return errJson.detail.trim();
        }
        if (typeof errJson.title === "string" && errJson.title.trim()) {
          return errJson.title.trim();
        }
      }
    } catch {}
    return fallback;
  }

  function updateToastVisibility() {
    const toast = document.getElementById("sovret-live-toast");
    const msgEl = document.getElementById("sovret-live-toast-msg");
    const refreshBtn = document.getElementById("sovret-live-refresh-btn");
    if (!toast || !msgEl) return;

    if (!pendingStoreRefresh && !pendingCartRefresh) {
      toast.hidden = true;
      toast.removeAttribute("data-tone");
      if (refreshBtn) refreshBtn.hidden = false;
      return;
    }

    toast.removeAttribute("data-tone");
    if (refreshBtn) refreshBtn.hidden = false;
    if (pendingStoreRefresh && pendingCartRefresh) {
      msgEl.textContent = "Store items and your cart have been updated";
    } else if (pendingCartRefresh) {
      msgEl.textContent = "Your cart has been updated";
    } else {
      msgEl.textContent = "Store items have been updated";
    }
    toast.hidden = false;
  }

  function showToastMessage(message, isError) {
    const toast = document.getElementById("sovret-live-toast");
    const msgEl = document.getElementById("sovret-live-toast-msg");
    const refreshBtn = document.getElementById("sovret-live-refresh-btn");
    if (!toast || !msgEl) return;

    if (toastTimer) window.clearTimeout(toastTimer);
    msgEl.textContent = String(message || "Something went wrong.");
    toast.setAttribute("data-tone", isError ? "error" : "info");
    if (refreshBtn) refreshBtn.hidden = true;
    toast.hidden = false;
    toastTimer = window.setTimeout(() => {
      toastTimer = null;
      updateToastVisibility();
    }, 4500);
  }

  function setCartDrawerOpen(isOpen) {
    const open = Boolean(isOpen);
    const drawer = document.getElementById("sovret-cart-drawer");
    const backdrop = document.getElementById("sovret-cart-backdrop");
    if (drawer) {
      drawer.setAttribute("data-open", open ? "true" : "false");
      drawer.hidden = !open;
    }
    if (backdrop) {
      backdrop.hidden = !open;
    }
    for (const btn of document.querySelectorAll("[data-sovret-cart-toggle]")) {
      btn.setAttribute("aria-expanded", open ? "true" : "false");
    }
  }

  function setMobileNavOpen(isOpen) {
    const open = Boolean(isOpen);
    const nav = document.getElementById("sovret-mobile-nav");
    if (nav) {
      nav.hidden = !open;
      nav.setAttribute("data-open", open ? "true" : "false");
    }
    for (const btn of document.querySelectorAll("[data-sovret-menu-toggle]")) {
      btn.setAttribute("aria-expanded", open ? "true" : "false");
    }
  }

  function syncCartBadge(drawer, apiBody) {
    const badge = document.getElementById("sovret-cart-count");
    if (!badge) return;
    let total = null;
    if (drawer) {
      const lineEls = drawer.querySelectorAll("[data-sovret-cart-line]");
      if (lineEls.length > 0) {
        total = 0;
        for (const el of lineEls) {
          total += Math.max(0, Number.parseInt(el.getAttribute("data-qty") || "0", 10) || 0);
        }
      } else if (drawer.dataset.itemCount !== undefined && drawer.dataset.itemCount !== "") {
        const parsed = Number.parseInt(drawer.dataset.itemCount, 10);
        if (Number.isFinite(parsed) && parsed >= 0) total = parsed;
      }
    }
    if (total === null && apiBody && Array.isArray(apiBody.items)) {
      total = 0;
      for (const item of apiBody.items) {
        total += Math.max(0, Number(item && item.quantity) || 0);
      }
    }
    if (total !== null) {
      badge.textContent = String(total);
    }
  }

  async function refreshCartDrawer(forceOpen, apiBody) {
    const drawer = document.getElementById("sovret-cart-drawer");
    if (!drawer) {
      syncCartBadge(null, apiBody);
      return;
    }
    const wasOpen = drawer.getAttribute("data-open") === "true" || !drawer.hidden;
    const cartExtras = activePreviewQueryExtras();
    if (root.lang) cartExtras.locale = root.lang;
    const resp = await ds.fetchSameOrigin(
      "/api/v1/store/partials/cart" + storeQuery(cartExtras),
    );
    if (resp.ok) {
      const html = await resp.text();
      if (html) {
        ds.morphById("sovret-cart-drawer", html);
      }
    }
    const nextDrawer = document.getElementById("sovret-cart-drawer");
    if (nextDrawer) {
      if (nextDrawer.dataset.cartVersion) {
        cartVersion = Number.parseInt(nextDrawer.dataset.cartVersion, 10) || cartVersion;
        root.dataset.cartVersion = String(cartVersion);
      }
      setCartDrawerOpen(Boolean(forceOpen || wasOpen));
      syncCartBadge(nextDrawer, apiBody);
    } else {
      syncCartBadge(null, apiBody);
    }
  }

  async function applyInPlaceRefresh(refreshStore, refreshCart, forceOpenCart) {
    const scrollX = window.scrollX;
    const scrollY = window.scrollY;
    const tasks = [];

    if (refreshStore && document.getElementById("sovret-store-grid")) {
      const viewExtras = activePreviewQueryExtras();
      viewExtras.path = window.location.pathname;
      tasks.push(
        ds
          .fetchSameOrigin("/api/v1/store/partials/view" + storeQuery(viewExtras))
          .then((r) => (r.ok ? r.text() : null))
          .then((html) => {
            if (html) {
              ds.morphById("sovret-store-grid", html);
              const grid = document.getElementById("sovret-store-grid");
              if (grid && grid.dataset.catalogEpoch) {
                catalogEpoch = Number.parseInt(grid.dataset.catalogEpoch, 10) || catalogEpoch;
                root.dataset.catalogEpoch = String(catalogEpoch);
              }
              clearPrefetchCache();
            }
          })
          .catch(() => {}),
      );
    }

    if (refreshCart && document.getElementById("sovret-cart-drawer")) {
      tasks.push(refreshCartDrawer(Boolean(forceOpenCart), null).catch(() => {}));
    }

    await Promise.all(tasks);
    pendingStoreRefresh = refreshStore ? false : pendingStoreRefresh;
    pendingCartRefresh = refreshCart ? false : pendingCartRefresh;
    updateToastVisibility();
    window.scrollTo(scrollX, scrollY);
  }

  function applyDynamicStatePatch(stateKey, value) {
    if (!stateKey) return;
    const esc = CSS.escape(stateKey);
    const isEmpty = value === null || value === undefined || value === false || value === "";
    for (const el of document.querySelectorAll('[data-sovret-state-key="' + esc + '"]')) {
      el.hidden = isEmpty;
    }
    for (const el of document.querySelectorAll('[data-sovret-state-text="' + esc + '"]')) {
      if (isEmpty) {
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
      clearPrefetchCache();
      if (data && data.payload && data.payload.state_key) {
        if (!isTabFocused() && !isFormDirty()) {
          applyDynamicStatePatch(data.payload.state_key, data.payload.value);
          return;
        }
      }
      if (!isTabFocused() && !isFormDirty()) {
        void applyInPlaceRefresh(true, false, false);
      } else {
        pendingStoreRefresh = true;
        updateToastVisibility();
      }
    } else if (kind === "cart") {
      const incomingVer = Number(data && data.cart_version) || 0;
      if (incomingVer > 0 && incomingVer <= cartVersion) return;
      if (!isTabFocused() && !isFormDirty()) {
        void applyInPlaceRefresh(false, true, false);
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
        if (msg.catalog_epoch) {
          syncCatalogEpoch(msg.catalog_epoch);
        }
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

  // Color-mode resolution & persistence (light / dark / system_with_toggle / dark_only)
  function resolveEffectiveColorMode() {
    const mode = root.dataset.colorMode || root.getAttribute("data-color-mode") || "light";
    if (mode === "dark" || mode === "dark_only") return "dark";
    if (
      mode === "system_with_toggle" &&
      window.matchMedia &&
      window.matchMedia("(prefers-color-scheme: dark)").matches
    ) {
      return "dark";
    }
    return "light";
  }

  function syncColorModeButtons() {
    const isDark = resolveEffectiveColorMode() === "dark";
    for (const btn of document.querySelectorAll("[data-sovret-color-mode-toggle]")) {
      btn.setAttribute("aria-pressed", isDark ? "true" : "false");
    }
    const mode = root.dataset.colorMode || root.getAttribute("data-color-mode") || "";
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) {
      if (mode === "dark" || mode === "dark_only") meta.setAttribute("content", "dark");
      else if (mode === "light" || mode === "light_only") meta.setAttribute("content", "light");
      else meta.setAttribute("content", "light dark");
    }
  }

  try {
    const initialMode = root.dataset.colorMode || root.getAttribute("data-color-mode") || "";
    if (initialMode !== "dark_only" && window.localStorage) {
      const savedMode = window.localStorage.getItem("sovret_color_mode");
      if (savedMode === "dark" || savedMode === "light") {
        root.dataset.colorMode = savedMode;
      }
    }
  } catch {}
  syncColorModeButtons();

  // PDP gallery image helper (syncs <picture> <source> siblings if present)
  function swapPdpMainImage(srcRaw, altRaw, thumbEl) {
    const safeSrc = safeMediaPath(srcRaw);
    const mainImg = document.getElementById("sovret-pdp-main-img");
    if (!safeSrc || !mainImg) return;
    mainImg.setAttribute("src", safeSrc);
    if (altRaw) mainImg.setAttribute("alt", String(altRaw));

    const parent = mainImg.parentElement;
    if (parent && parent.tagName === "PICTURE") {
      for (const source of Array.from(parent.querySelectorAll("source"))) {
        const mime = (source.getAttribute("type") || "").toLowerCase();
        let overrideSrc = null;
        if (thumbEl) {
          if (mime === "image/jxl") overrideSrc = safeMediaPath(thumbEl.getAttribute("data-jxl-src"));
          else if (mime === "image/avif") overrideSrc = safeMediaPath(thumbEl.getAttribute("data-avif-src"));
          else if (mime === "image/webp") overrideSrc = safeMediaPath(thumbEl.getAttribute("data-webp-src"));
        }
        if (overrideSrc) {
          source.setAttribute("srcset", overrideSrc);
        } else {
          source.remove();
        }
      }
    }
  }

  // PDP variant switcher
  function selectPdpVariant(varBtn) {
    const variantId = varBtn.getAttribute("data-variant-id") || "";
    const priceFormatted = varBtn.getAttribute("data-price-formatted") || "";
    const compareFormatted = varBtn.getAttribute("data-compare-formatted") || "";
    const sku = varBtn.getAttribute("data-sku") || "";
    const stockLabel = varBtn.getAttribute("data-stock-label") || "";
    const sellableAttr = varBtn.getAttribute("data-sellable");
    const isSellable = sellableAttr !== "false" && sellableAttr !== "0";

    for (const b of document.querySelectorAll("[data-sovret-variant-btn]")) {
      const active = b === varBtn;
      if (active) b.setAttribute("aria-current", "true");
      else b.removeAttribute("aria-current");
      b.setAttribute("aria-pressed", active ? "true" : "false");
    }

    const priceEl = document.getElementById("sovret-pdp-price");
    if (priceEl && priceFormatted) priceEl.textContent = priceFormatted;

    const compareEl = document.getElementById("sovret-pdp-compare");
    if (compareEl) {
      if (compareFormatted) {
        compareEl.textContent = compareFormatted;
        compareEl.hidden = false;
      } else {
        compareEl.textContent = "";
        compareEl.hidden = true;
      }
    }

    const skuEl = document.getElementById("sovret-pdp-sku");
    if (skuEl) skuEl.textContent = sku;

    const stockEl = document.getElementById("sovret-pdp-stock");
    if (stockEl && stockLabel) stockEl.textContent = stockLabel;

    const stickyPriceEl = document.getElementById("sovret-sticky-atc-price");
    if (stickyPriceEl && priceFormatted) stickyPriceEl.textContent = priceFormatted;

    const atcButtons = new Set();
    for (const b of document.querySelectorAll(
      "#sovret-pdp-atc, [data-sovret-pdp-atc], .sv-sticky-atc [data-sovret-add-to-cart]",
    )) {
      atcButtons.add(b);
    }
    const pdpScope = varBtn.closest("article, section");
    if (pdpScope) {
      for (const b of pdpScope.querySelectorAll("form [data-sovret-add-to-cart]")) {
        atcButtons.add(b);
      }
    }

    for (const btn of atcButtons) {
      if (variantId) btn.setAttribute("data-variant-id", variantId);
      btn.disabled = !isSellable;
      const priceSpan = btn.querySelector("[data-sovret-atc-price], #sovret-pdp-atc-price");
      if (priceSpan) {
        priceSpan.textContent = isSellable ? priceFormatted : "";
        priceSpan.hidden = !isSellable || !priceFormatted;
      } else {
        const baseLabel = btn.getAttribute("data-atc-label") || "Add to Bag";
        btn.textContent = isSellable
          ? priceFormatted
            ? baseLabel + " \u2014 " + priceFormatted
            : baseLabel
          : stockLabel || "Out of Stock";
      }
    }

    const varImg = varBtn.getAttribute("data-image-src");
    if (varImg) swapPdpMainImage(varImg, varBtn.getAttribute("data-image-alt") || "", varBtn);

    if (sku && window.history && typeof window.history.replaceState === "function") {
      try {
        const u = new URL(currentHref());
        u.searchParams.set("variant", sku);
        const nextUrl = u.pathname + u.search + u.hash;
        window.history.replaceState(
          window.history.state || { sovretSoftNav: true, scrollY: window.scrollY || 0 },
          "",
          nextUrl,
        );
        lastNavPathSearch = u.pathname + u.search;
      } catch {}
    }
  }

  // Prerender activation & soft-nav cookieless pageview beacon (ADR-023)
  function sendPageviewBeacon(pathnameOverride) {
    try {
      if (!navigator || typeof navigator.sendBeacon !== "function") return;
      const pathVal =
        typeof pathnameOverride === "string" && pathnameOverride
          ? pathnameOverride
          : window.location.pathname;
      const payload = JSON.stringify({
        path: pathVal,
        store: storeSlug || undefined,
      });
      const blob = new Blob([payload], { type: "application/json" });
      navigator.sendBeacon("/api/v1/store/pv", blob);
    } catch {}
  }
  if (document.prerendering) {
    document.addEventListener("prerenderingchange", () => sendPageviewBeacon(), { once: true });
  }

  // =========================================================================
  // Instant Soft Navigation (Dioxus Link-style) & Hover HTML + Photo Prefetch
  // =========================================================================
  const MAX_PREFETCH = 24;
  const MAX_HARD_NAV = 64;
  const MAX_PRELOADED_IMAGES = 120;
  const PREFETCH_TTL_MS = 30000;

  const prefetchCache = new Map();
  const hardNavUrls = new Map();
  const inFlightPrefetch = new Map();
  const preloadedImages = new Set();

  let prefetchGeneration = 0;
  let navSeq = 0;
  let lastNavPathSearch = (window.location.pathname || "/") + (window.location.search || "");
  let hoverPrefetchTimer = null;
  let hoverPrefetchKey = null;

  function currentHref() {
    if (window.location.href) return window.location.href;
    const origin = window.location.origin;
    if (!origin || origin === "null") return "http://invalid.local/";
    return (
      origin +
      (window.location.pathname || "/") +
      (window.location.search || "") +
      (window.location.hash || "")
    );
  }

  function clearPrefetchCache() {
    prefetchGeneration += 1;
    prefetchCache.clear();
    hardNavUrls.clear();
    inFlightPrefetch.clear();
  }

  function syncCatalogEpoch(nextEpoch) {
    const n = Number(nextEpoch) || 0;
    if (n > catalogEpoch) {
      catalogEpoch = n;
      root.dataset.catalogEpoch = String(catalogEpoch);
      for (const [k, v] of prefetchCache.entries()) {
        if (v.catalogEpoch > 0 && v.catalogEpoch < catalogEpoch) {
          prefetchCache.delete(k);
        }
      }
      hardNavUrls.clear();
    }
  }

  const HARD_NAV_PREFIXES = [
    "/checkout",
    "/portal",
    "/themes/share",
    "/api",
    "/media",
    "/assets",
    "/.well-known",
    "/auth",
    "/admin",
    "/feeds",
  ];
  const HARD_NAV_EXACT = new Set(["/robots.txt", "/sitemap.xml", "/llms.txt"]);

  function isHardNavPath(pathname) {
    const rawLower = String(pathname || "").toLowerCase();
    let decodedLower;
    try {
      decodedLower = decodeURIComponent(rawLower).toLowerCase();
    } catch {
      return true;
    }
    const candidates = [
      rawLower,
      rawLower.replace(/^\/[a-z]{2}(?:-[a-z0-9]{2,4})?(?=\/|$)/, "") || "/",
      decodedLower,
      decodedLower.replace(/^\/[a-z]{2}(?:-[a-z0-9]{2,4})?(?=\/|$)/, "") || "/",
    ];
    for (const p of candidates) {
      if (HARD_NAV_EXACT.has(p) || p.endsWith(".md")) return true;
      for (const pfx of HARD_NAV_PREFIXES) {
        if (p === pfx || p.startsWith(pfx + "/")) return true;
      }
    }
    return false;
  }

  function currentDocRequiresHardNav() {
    if (root && root.dataset && root.dataset.requiresFullNav === "1") return true;
    if (window.location && isHardNavPath(window.location.pathname)) return true;
    if (docRequiresHardNav(document)) return true;
    return false;
  }

  function resolveSoftNavUrl(rawHref, anchorEl) {
    if (currentDocRequiresHardNav()) return null;
    const origin = window.location.origin;
    if (!origin || origin === "null") return null;
    if (anchorEl) {
      if (
        anchorEl.hasAttribute("download") ||
        anchorEl.hasAttribute("data-sovret-hard-nav") ||
        anchorEl.hasAttribute("data-sovret-variant-btn")
      ) {
        return null;
      }
      const target = (anchorEl.getAttribute("target") || "").trim().toLowerCase();
      if (target && target !== "_self") return null;
    }
    const raw = String(rawHref ?? "").trim();
    if (
      !raw ||
      raw.startsWith("#") ||
      raw.startsWith("//") ||
      /[\u0000-\u001f\u007f\\]/.test(raw)
    ) {
      return null;
    }
    const lower = raw.toLowerCase();
    if (
      lower.startsWith("javascript:") ||
      lower.startsWith("mailto:") ||
      lower.startsWith("tel:") ||
      lower.startsWith("data:") ||
      lower.startsWith("blob:")
    ) {
      return null;
    }
    let resolved;
    try {
      resolved = new URL(raw, currentHref());
    } catch {
      return null;
    }
    if (
      resolved.origin !== origin ||
      (resolved.protocol !== "https:" && resolved.protocol !== "http:") ||
      !resolved.pathname.startsWith("/") ||
      resolved.pathname.startsWith("//")
    ) {
      return null;
    }
    if (isHardNavPath(resolved.pathname)) return null;
    if (resolved.hash && /^#(?:.*&)?k=/i.test(resolved.hash)) return null;
    try {
      const cur = new URL(currentHref());
      if (
        resolved.searchParams.get("theme") !== cur.searchParams.get("theme") ||
        resolved.searchParams.get("theme_preview") !== cur.searchParams.get("theme_preview") ||
        resolved.searchParams.get("store") !== cur.searchParams.get("store")
      ) {
        return null;
      }
    } catch {}
    return resolved;
  }

  function isSoftNavEligible(href, anchorEl) {
    const resolved = resolveSoftNavUrl(href, anchorEl);
    if (!resolved) return false;
    if (
      resolved.pathname === window.location.pathname &&
      resolved.search === window.location.search &&
      resolved.hash
    ) {
      return false;
    }
    return true;
  }

  function safePrefetchMediaUrl(rawVal) {
    const raw = String(rawVal || "").trim();
    const origin = window.location.origin;
    if (
      !raw ||
      raw.startsWith("//") ||
      raw.includes("..") ||
      /[\u0000-\u001f\u007f\\]/.test(raw) ||
      !origin ||
      origin === "null"
    ) {
      return null;
    }
    const lower = raw.toLowerCase();
    if (
      lower.startsWith("javascript:") ||
      lower.startsWith("data:") ||
      lower.startsWith("blob:")
    ) {
      return null;
    }
    try {
      const resolved = new URL(raw, origin);
      if (
        resolved.origin !== origin ||
        (resolved.protocol !== "https:" && resolved.protocol !== "http:") ||
        resolved.pathname.startsWith("//") ||
        resolved.pathname.includes("..")
      ) {
        return null;
      }
      if (
        !resolved.pathname.startsWith("/media/") &&
        !resolved.pathname.startsWith("/theme-assets/")
      ) {
        return null;
      }
      return resolved.pathname + resolved.search;
    } catch {
      return null;
    }
  }

  function firstSafeSrcsetUrl(srcset) {
    const raw = String(srcset || "").trim();
    if (!raw) return null;
    for (const part of raw.split(",")) {
      const tok = part.trim().split(/\s+/)[0];
      const safe = safePrefetchMediaUrl(tok);
      if (safe) return safe;
    }
    return null;
  }

  let detectedPictureMimes = null;

  function detectPreferredPictureMimes() {
    if (detectedPictureMimes !== null) return detectedPictureMimes;
    try {
      for (const pic of document.querySelectorAll("picture")) {
        const picImg = pic.querySelector("img");
        const cur = picImg ? String(picImg.currentSrc || "").toLowerCase() : "";
        if (!cur) continue;
        if (cur.includes(".jxl") || cur.includes("format=jxl")) {
          detectedPictureMimes = ["image/jxl", "image/avif", "image/webp"];
          return detectedPictureMimes;
        }
        const sourceTypes = new Set(
          Array.from(pic.querySelectorAll("source"), (s) =>
            (s.getAttribute("type") || "").trim().toLowerCase(),
          ),
        );
        if (!sourceTypes.has("image/jxl")) continue;
        if (cur.includes(".avif") || cur.includes("format=avif")) {
          detectedPictureMimes = ["image/avif", "image/webp"];
          return detectedPictureMimes;
        }
        if (!sourceTypes.has("image/avif")) continue;
        if (cur.includes(".webp") || cur.includes("format=webp")) {
          detectedPictureMimes = ["image/webp"];
          return detectedPictureMimes;
        }
        detectedPictureMimes = [];
        return detectedPictureMimes;
      }
    } catch {}
    return null;
  }

  function collectMainMediaUrls(mainEl) {
    const urls = [];
    const seen = new Set();
    const preferredMimes = detectPreferredPictureMimes();
    const add = (u) => {
      if (u && !seen.has(u)) {
        seen.add(u);
        urls.push(u);
      }
    };
    for (const pic of mainEl.querySelectorAll("picture")) {
      const sources = Array.from(pic.querySelectorAll("source"));
      if (sources.length > 0 && preferredMimes === null) {
        continue;
      }
      let picked = null;
      if (preferredMimes) {
        for (const wantedMime of preferredMimes) {
          for (const s of sources) {
            const mime = (s.getAttribute("type") || "").trim().toLowerCase();
            if (mime === wantedMime) {
              picked = firstSafeSrcsetUrl(s.getAttribute("srcset"));
              if (picked) break;
            }
          }
          if (picked) break;
        }
      }
      if (!picked) {
        const innerImg = pic.querySelector("img");
        if (innerImg) picked = safePrefetchMediaUrl(innerImg.getAttribute("src"));
      }
      add(picked);
    }
    for (const img of mainEl.querySelectorAll("img")) {
      if (typeof img.closest === "function" && img.closest("picture")) continue;
      add(safePrefetchMediaUrl(img.getAttribute("src")));
    }
    return urls;
  }

  function preloadMediaUrls(urls) {
    if (typeof Image !== "function") return;
    for (const imgUrl of urls) {
      if (preloadedImages.has(imgUrl)) continue;
      if (preloadedImages.size >= MAX_PRELOADED_IMAGES) {
        const oldest = preloadedImages.values().next().value;
        if (oldest !== undefined) preloadedImages.delete(oldest);
      }
      preloadedImages.add(imgUrl);
      const im = new Image();
      im.decoding = "async";
      im.src = imgUrl;
    }
  }

  function findMainEl(rootNode) {
    if (!rootNode || typeof rootNode.querySelector !== "function") return null;
    const byId = rootNode.querySelector("#main-content");
    if (byId && byId.tagName === "MAIN") return byId;
    return rootNode.querySelector("main");
  }

  function readDocHtmlAttr(doc, attrName) {
    const htmlEl =
      (doc.documentElement &&
      typeof doc.documentElement.hasAttribute === "function" &&
      doc.documentElement.hasAttribute(attrName)
        ? doc.documentElement
        : null) || doc.querySelector("html");
    return htmlEl ? htmlEl.getAttribute(attrName) || "" : "";
  }

  function readDocTitle(doc) {
    if (typeof doc.title === "string" && doc.title.trim()) return doc.title.trim();
    const titleEl = doc.querySelector("title");
    return titleEl ? String(titleEl.textContent || "").trim() : "";
  }

  function readDocCatalogEpoch(doc, mainEl) {
    const gridEpochEl = mainEl ? mainEl.querySelector("[data-catalog-epoch]") : null;
    const raw =
      readDocHtmlAttr(doc, "data-catalog-epoch") ||
      (gridEpochEl ? gridEpochEl.getAttribute("data-catalog-epoch") : "") ||
      "";
    const parsed = Number.parseInt(raw, 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
  }

  function getCachedPrefetch(key) {
    const entry = prefetchCache.get(key);
    if (!entry) return null;
    if (Date.now() - entry.fetchedAt > PREFETCH_TTL_MS) {
      prefetchCache.delete(key);
      return null;
    }
    return entry;
  }

  function setCachedPrefetch(key, entry) {
    prefetchCache.delete(key);
    while (prefetchCache.size >= MAX_PREFETCH) {
      const oldest = prefetchCache.keys().next().value;
      if (oldest === undefined) break;
      prefetchCache.delete(oldest);
    }
    prefetchCache.set(key, entry);
  }

  function isHardNavMarked(key) {
    const ts = hardNavUrls.get(key);
    if (!ts) return false;
    if (Date.now() - ts > PREFETCH_TTL_MS) {
      hardNavUrls.delete(key);
      return false;
    }
    return true;
  }

  function markHardNav(key) {
    prefetchCache.delete(key);
    hardNavUrls.delete(key);
    while (hardNavUrls.size >= MAX_HARD_NAV) {
      const oldest = hardNavUrls.keys().next().value;
      if (oldest === undefined) break;
      hardNavUrls.delete(oldest);
    }
    hardNavUrls.set(key, Date.now());
  }

  function docRequiresHardNav(doc) {
    if (readDocHtmlAttr(doc, "data-requires-full-nav") === "1") return true;
    for (const s of doc.querySelectorAll("script[src]")) {
      const src = (s.getAttribute("src") || "").toLowerCase();
      if (
        src.includes("checkout.js") ||
        src.includes("portal.js") ||
        /(?:^|\/)(?:checkout|portal)(?:\.[a-z0-9_-]+)?\.js(?:$|[?#])/.test(src)
      ) {
        return true;
      }
    }
    if (
      doc.querySelector(
        ".sv-sandbox-bar, [data-sovret-sandbox-bar], [data-sovret-private-unlock], #sovret-checkout-form, #sovret-portal-lookup-form, #sovret-portal-unlock-form",
      )
    ) {
      return true;
    }
    const nextStore = readDocHtmlAttr(doc, "data-store-slug");
    if (storeSlug && nextStore && nextStore !== storeSlug) return true;
    const curTheme = root.dataset.theme || "";
    const nextTheme = readDocHtmlAttr(doc, "data-theme");
    if (curTheme && nextTheme && nextTheme !== curTheme) return true;
    return false;
  }

  async function fetchSoftNavEntry(resolved, isUrgent) {
    const key = resolved.pathname + resolved.search;
    if (!isUrgent && navigator && navigator.connection && navigator.connection.saveData) {
      return null;
    }
    const cached = getCachedPrefetch(key);
    if (cached) return cached;
    if (isHardNavMarked(key)) return { hardNav: true };

    const existing = inFlightPrefetch.get(key);
    if (existing) return existing;

    const gen = prefetchGeneration;
    const work = (async () => {
      try {
        const resp = await ds.fetchSameOrigin(key, {
          method: "GET",
          headers: { Accept: "text/html", "X-Sovret-Soft-Nav": "1" },
        });
        const getHdr = (name) =>
          resp && resp.headers && typeof resp.headers.get === "function"
            ? resp.headers.get(name)
            : null;
        if (!resp || resp.status !== 200 || getHdr("x-sovret-requires-full-nav") === "1") {
          if (gen === prefetchGeneration) markHardNav(key);
          return { hardNav: true };
        }
        const ct = getHdr("content-type");
        if (!ct || !ct.toLowerCase().includes("text/html")) {
          if (gen === prefetchGeneration) markHardNav(key);
          return { hardNav: true };
        }

        let finalPathSearch = key;
        if (resp.url) {
          const respResolved = resolveSoftNavUrl(resp.url);
          if (!respResolved) {
            if (gen === prefetchGeneration) markHardNav(key);
            return { hardNav: true };
          }
          finalPathSearch = respResolved.pathname + respResolved.search;
        } else if (resp.redirected) {
          if (gen === prefetchGeneration) markHardNav(key);
          return { hardNav: true };
        }

        const htmlText = await resp.text();
        if (!htmlText) {
          if (gen === prefetchGeneration) markHardNav(key);
          return { hardNav: true };
        }

        const doc = new DOMParser().parseFromString(htmlText, "text/html");
        if (docRequiresHardNav(doc)) {
          if (gen === prefetchGeneration) markHardNav(key);
          return { hardNav: true };
        }
        const mainEl = findMainEl(doc);
        if (!mainEl) {
          if (gen === prefetchGeneration) markHardNav(key);
          return { hardNav: true };
        }

        const entry = {
          title: readDocTitle(doc),
          lang: readDocHtmlAttr(doc, "lang"),
          dir: readDocHtmlAttr(doc, "dir"),
          finalPathSearch,
          catalogEpoch: readDocCatalogEpoch(doc, mainEl),
          htmlText,
          fetchedAt: Date.now(),
        };

        if (entry.catalogEpoch > 0) {
          syncCatalogEpoch(entry.catalogEpoch);
        }
        preloadMediaUrls(collectMainMediaUrls(mainEl));

        if (gen === prefetchGeneration) {
          setCachedPrefetch(key, entry);
          if (finalPathSearch !== key) {
            setCachedPrefetch(finalPathSearch, entry);
          }
        }
        return entry;
      } catch {
        if (gen === prefetchGeneration) markHardNav(key);
        return { hardNav: true };
      } finally {
        if (inFlightPrefetch.get(key) === work) {
          inFlightPrefetch.delete(key);
        }
      }
    })();

    inFlightPrefetch.set(key, work);
    return work;
  }

  function normalizePathname(p) {
    const s = String(p || "/");
    return s.length > 1 && s.endsWith("/") ? s.slice(0, -1) : s;
  }

  function syncActiveNavLinks(targetPathname, nextLang) {
    const normTarget = normalizePathname(targetPathname);
    for (const a of document.querySelectorAll(".sv-nav a, .sv-mobile-links a")) {
      const href = a.getAttribute("href");
      if (!href) continue;
      try {
        const u = new URL(href, currentHref());
        if (u.origin === window.location.origin && normalizePathname(u.pathname) === normTarget) {
          a.setAttribute("aria-current", "page");
        } else {
          a.removeAttribute("aria-current");
        }
      } catch {
        a.removeAttribute("aria-current");
      }
    }
    if (nextLang) {
      const normLang = String(nextLang).trim().toLowerCase();
      for (const a of document.querySelectorAll(".sv-locale-nav a[hreflang]")) {
        const hl = (a.getAttribute("hreflang") || "").trim().toLowerCase();
        if (hl === normLang) a.setAttribute("aria-current", "true");
        else a.removeAttribute("aria-current");
      }
    }
  }

  function closeOverlaysForNav() {
    setCartDrawerOpen(false);
    setMobileNavOpen(false);
    const dropdown = document.getElementById("sovret-search-dropdown");
    if (dropdown) dropdown.hidden = true;
  }

  function scrollAfterNav(resolvedUrl, isPopstate, savedScrollY) {
    if (isPopstate) {
      window.scrollTo(0, Number.isFinite(savedScrollY) ? Math.max(0, savedScrollY) : 0);
      return;
    }
    const hash = resolvedUrl && resolvedUrl.hash ? resolvedUrl.hash : "";
    if (hash.length > 1) {
      let targetId = hash.slice(1);
      try {
        targetId = decodeURIComponent(targetId);
      } catch {}
      const targetEl = document.getElementById(targetId);
      if (targetEl && typeof targetEl.scrollIntoView === "function") {
        targetEl.scrollIntoView();
        return;
      }
    }
    window.scrollTo(0, 0);
  }

  function fallbackHardNav(resolved, isPopstate) {
    if (isPopstate) {
      if (window.location && typeof window.location.reload === "function") {
        window.location.reload();
      }
      return;
    }
    const targetUrl = safeStorePath(resolved.pathname + resolved.search + resolved.hash);
    if (window.location && typeof window.location.assign === "function") {
      window.location.assign(targetUrl);
    }
  }

  function applySoftNavEntry(entry, resolved, opts) {
    const liveMain = findMainEl(document);
    if (!liveMain || !entry || !entry.htmlText) {
      fallbackHardNav(resolved, opts && opts.isPopstate);
      return false;
    }

    const sanitizedBody = ds.parseHtmlFragment(entry.htmlText);
    const sanitizedMain = findMainEl(sanitizedBody);
    if (!sanitizedMain) {
      fallbackHardNav(resolved, opts && opts.isPopstate);
      return false;
    }

    const isPopstate = Boolean(opts && opts.isPopstate);
    const finalUrl = entry.finalPathSearch + (resolved.hash || "");
    const beforeUrl =
      (window.location.pathname || "/") +
      (window.location.search || "") +
      (window.location.hash || "");

    closeOverlaysForNav();

    const imported = Array.from(sanitizedMain.childNodes, (n) => document.importNode(n, true));
    liveMain.replaceChildren(...imported);
    liveMain.removeAttribute("aria-busy");

    if (entry.title) {
      document.title = entry.title;
    }
    if (entry.lang && root.lang !== entry.lang) {
      root.lang = entry.lang;
    }
    if (entry.dir && (entry.dir === "ltr" || entry.dir === "rtl") && root.dir !== entry.dir) {
      root.dir = entry.dir;
    }
    if (entry.catalogEpoch > 0) {
      syncCatalogEpoch(entry.catalogEpoch);
    }

    if (!isPopstate && window.history) {
      try {
        if (finalUrl === beforeUrl && typeof window.history.replaceState === "function") {
          window.history.replaceState({ sovretSoftNav: true, scrollY: 0 }, "", finalUrl);
        } else if (typeof window.history.pushState === "function") {
          window.history.pushState({ sovretSoftNav: true, scrollY: 0 }, "", finalUrl);
        }
      } catch {}
    }

    let newUrl = resolved;
    try {
      newUrl = new URL(finalUrl, currentHref());
    } catch {}
    lastNavPathSearch = newUrl.pathname + newUrl.search;

    syncActiveNavLinks(newUrl.pathname, entry.lang);
    scrollAfterNav(newUrl, isPopstate, opts ? opts.savedScrollY : 0);
    initCountdowns();

    if (pendingStoreRefresh) {
      pendingStoreRefresh = false;
      updateToastVisibility();
    }

    sendPageviewBeacon(newUrl.pathname);
    return true;
  }

  async function softNavigate(resolved, opts) {
    const isPopstate = Boolean(opts && opts.isPopstate);
    const mySeq = ++navSeq;
    const key = resolved.pathname + resolved.search;

    if (!isPopstate && window.history && typeof window.history.replaceState === "function") {
      try {
        window.history.replaceState(
          { sovretSoftNav: true, scrollY: window.scrollY || 0 },
          "",
          currentHref(),
        );
      } catch {}
    }

    if (isHardNavMarked(key)) {
      fallbackHardNav(resolved, isPopstate);
      return;
    }

    const cached = getCachedPrefetch(key);
    if (cached) {
      applySoftNavEntry(cached, resolved, opts);
      return;
    }

    const liveMain = findMainEl(document);
    if (liveMain) liveMain.setAttribute("aria-busy", "true");

    const entry = await fetchSoftNavEntry(resolved, true);
    if (mySeq !== navSeq) return;

    if (liveMain) liveMain.removeAttribute("aria-busy");
    if (!entry || entry.hardNav) {
      fallbackHardNav(resolved, isPopstate);
      return;
    }

    applySoftNavEntry(entry, resolved, opts);
  }

  function findPrefetchAnchor(target) {
    if (!target || typeof target.closest !== "function") return null;
    const directA = target.closest("a[href]");
    if (directA) return directA;
    const card = target.closest(".sv-product-card, .sv-card, .sv-cart-line");
    if (card) {
      return card.querySelector(
        "a.sv-card-link, a.sv-card-media-link, .sv-product-title a, a.sv-cart-line-title, a[href]",
      );
    }
    return null;
  }

  function resolvePrefetchFromTarget(target) {
    const anchor = findPrefetchAnchor(target);
    if (!anchor) return null;
    const rawHref = anchor.getAttribute("href");
    if (!isSoftNavEligible(rawHref, anchor)) return null;
    return resolveSoftNavUrl(rawHref, anchor);
  }

  function cancelHoverPrefetch() {
    if (hoverPrefetchTimer !== null) {
      window.clearTimeout(hoverPrefetchTimer);
      hoverPrefetchTimer = null;
    }
    hoverPrefetchKey = null;
  }

  function handleHoverPrefetch(ev) {
    if (ev.pointerType === "touch") return;
    const resolved = resolvePrefetchFromTarget(ev.target);
    if (!resolved) {
      cancelHoverPrefetch();
      return;
    }
    const key = resolved.pathname + resolved.search;
    if (key === lastNavPathSearch || getCachedPrefetch(key) || isHardNavMarked(key)) {
      cancelHoverPrefetch();
      return;
    }
    if (key === hoverPrefetchKey) return;
    cancelHoverPrefetch();
    hoverPrefetchKey = key;
    hoverPrefetchTimer = window.setTimeout(() => {
      hoverPrefetchTimer = null;
      hoverPrefetchKey = null;
      void fetchSoftNavEntry(resolved, false);
    }, 35);
  }

  function handleHoverLeave(ev) {
    if (hoverPrefetchTimer === null) return;
    const nextResolved = resolvePrefetchFromTarget(ev.relatedTarget);
    if (!nextResolved || nextResolved.pathname + nextResolved.search !== hoverPrefetchKey) {
      cancelHoverPrefetch();
    }
  }

  function handleImmediatePrefetch(ev) {
    if (
      ev.type === "mousedown" &&
      (ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey)
    ) {
      return;
    }
    const resolved = resolvePrefetchFromTarget(ev.target);
    if (!resolved) return;
    cancelHoverPrefetch();
    const key = resolved.pathname + resolved.search;
    if (key === lastNavPathSearch || getCachedPrefetch(key) || isHardNavMarked(key)) return;
    void fetchSoftNavEntry(resolved, false);
  }

  if (!currentDocRequiresHardNav()) {
    document.addEventListener("pointerover", handleHoverPrefetch);
    document.addEventListener("mouseover", handleHoverPrefetch);
    document.addEventListener("pointerout", handleHoverLeave);
    document.addEventListener("mouseout", handleHoverLeave);
    document.addEventListener("focusin", handleImmediatePrefetch);
    document.addEventListener("mousedown", handleImmediatePrefetch);
    document.addEventListener("touchstart", handleImmediatePrefetch, { passive: true });
  }

  if (typeof window.addEventListener === "function") {
    window.addEventListener("popstate", (ev) => {
      const nextPathSearch = (window.location.pathname || "/") + (window.location.search || "");
      if (nextPathSearch === lastNavPathSearch) return;
      const state = ev ? ev.state : null;
      const resolved = resolveSoftNavUrl(currentHref());
      if (!state || !state.sovretSoftNav || !resolved || !findMainEl(document)) {
        if (window.location && typeof window.location.reload === "function") {
          window.location.reload();
        }
        return;
      }
      void softNavigate(resolved, {
        isPopstate: true,
        savedScrollY: Number(state.scrollY) || 0,
      });
    });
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

  async function mutateCart(payload, fallbackError) {
    try {
      const resp = await ds.fetchSameOrigin("/api/v1/store/cart/items" + storeQuery(), {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!resp.ok) {
        showToastMessage(await extractErrorMessage(resp, fallbackError), true);
        return false;
      }
      const body = await resp.json().catch(() => ({}));
      cartVersion = Number(body.cart_version) || cartVersion + 1;
      root.dataset.cartVersion = String(cartVersion);
      await refreshCartDrawer(true, body);
      if (cartChannel) {
        cartChannel.postMessage({ type: "cart_updated", cart_version: cartVersion });
      }
      return true;
    } catch {
      showToastMessage("Network error while updating your bag.", true);
      return false;
    }
  }

  // Declarative event delegation (zero inline on* attributes)
  document.addEventListener("click", async (ev) => {
    const target = ev.target;
    if (!target || typeof target.closest !== "function") return;

    const refreshBtn = target.closest("#sovret-live-refresh-btn");
    if (refreshBtn) {
      ev.preventDefault();
      await applyInPlaceRefresh(pendingStoreRefresh, pendingCartRefresh, false);
      return;
    }

    if (target.closest("#sovret-cart-backdrop, [data-sovret-cart-close]")) {
      ev.preventDefault();
      setCartDrawerOpen(false);
      return;
    }

    const cartToggle = target.closest("[data-sovret-cart-toggle]");
    if (cartToggle) {
      ev.preventDefault();
      const drawer = document.getElementById("sovret-cart-drawer");
      if (drawer) {
        const isOpen = drawer.getAttribute("data-open") === "true" && !drawer.hidden;
        if (!isOpen) setMobileNavOpen(false);
        setCartDrawerOpen(!isOpen);
      }
      return;
    }

    const menuToggle = target.closest("[data-sovret-menu-toggle]");
    if (menuToggle) {
      ev.preventDefault();
      const nav = document.getElementById("sovret-mobile-nav");
      if (nav) {
        const isOpen = !nav.hidden && nav.getAttribute("data-open") === "true";
        if (!isOpen) setCartDrawerOpen(false);
        setMobileNavOpen(!isOpen);
      }
      return;
    }

    const modeBtn = target.closest("[data-sovret-color-mode-toggle]");
    if (modeBtn) {
      ev.preventDefault();
      const currentMode = root.dataset.colorMode || root.getAttribute("data-color-mode") || "";
      if (currentMode === "dark_only") return;
      const next = resolveEffectiveColorMode() === "dark" ? "light" : "dark";
      root.dataset.colorMode = next;
      try {
        if (window.localStorage) {
          window.localStorage.setItem("sovret_color_mode", next);
        }
      } catch {}
      syncColorModeButtons();
      return;
    }

    const thumbBtn = target.closest("[data-sovret-gallery-thumb]");
    if (thumbBtn) {
      ev.preventDefault();
      const imgChild = thumbBtn.querySelector("img");
      const nextSrc =
        thumbBtn.getAttribute("data-src") ||
        thumbBtn.getAttribute("data-image-src") ||
        (imgChild ? imgChild.getAttribute("src") : "") ||
        "";
      const nextAlt =
        thumbBtn.getAttribute("data-alt") ||
        thumbBtn.getAttribute("data-image-alt") ||
        (imgChild ? imgChild.getAttribute("alt") : "") ||
        "";
      swapPdpMainImage(nextSrc, nextAlt, thumbBtn);
      for (const t of document.querySelectorAll("[data-sovret-gallery-thumb]")) {
        if (t === thumbBtn) t.setAttribute("aria-current", "true");
        else t.removeAttribute("aria-current");
      }
      return;
    }

    const variantBtn = target.closest("[data-sovret-variant-btn]");
    if (variantBtn) {
      ev.preventDefault();
      selectPdpVariant(variantBtn);
      return;
    }

    const qtyBtn = target.closest("[data-sovret-qty-step]");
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

    const cartLineCtrl = target.closest(
      "[data-sovret-cart-inc], [data-sovret-cart-dec], [data-sovret-cart-remove]",
    );
    if (cartLineCtrl) {
      ev.preventDefault();
      if (cartLineCtrl.disabled) return;
      const drawer = document.getElementById("sovret-cart-drawer");
      if (!drawer) return;
      const ownLine = cartLineCtrl.closest("[data-sovret-cart-line]");
      const targetVariantId =
        cartLineCtrl.getAttribute("data-variant-id") ||
        (ownLine ? ownLine.getAttribute("data-variant-id") : "") ||
        "";
      if (!targetVariantId) return;

      const updatedLines = [];
      for (const lineEl of drawer.querySelectorAll("[data-sovret-cart-line]")) {
        const vid = lineEl.getAttribute("data-variant-id");
        if (!vid) continue;
        let qty = Math.max(0, Number.parseInt(lineEl.getAttribute("data-qty") || "0", 10) || 0);
        if (vid === targetVariantId) {
          if (cartLineCtrl.hasAttribute("data-sovret-cart-inc")) {
            qty = Math.min(99, qty + 1);
          } else if (cartLineCtrl.hasAttribute("data-sovret-cart-dec")) {
            qty = Math.max(0, qty - 1);
          } else {
            qty = 0;
          }
        }
        if (qty > 0) updatedLines.push({ variant_id: vid, quantity: qty });
      }

      cartLineCtrl.disabled = true;
      try {
        await mutateCart({ mode: "set", lines: updatedLines }, "Could not update your bag.");
      } finally {
        cartLineCtrl.disabled = false;
      }
      return;
    }

    const addBtn = target.closest("[data-sovret-add-to-cart]");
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
        await mutateCart(
          { mode: "add", lines: [{ variant_id: variantId, quantity }] },
          "Could not add item to your bag.",
        );
      } finally {
        addBtn.disabled = false;
      }
      return;
    }

    const actionBtn = target.closest("[data-sovret-workflow-action]");
    if (
      actionBtn &&
      actionBtn.tagName === "BUTTON" &&
      !actionBtn.closest("form[data-sovret-workflow-form]")
    ) {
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
      return;
    }

    // Dismiss search dropdown when clicking outside
    const dropdown = document.getElementById("sovret-search-dropdown");
    if (
      dropdown &&
      !dropdown.hidden &&
      !target.closest("#sovret-search-dropdown") &&
      !target.closest("[data-sovret-instant-search]")
    ) {
      dropdown.hidden = true;
    }

    // Dioxus Link-style instant soft navigation for eligible internal anchors
    const navLink = target.closest("a[href]");
    if (
      !currentDocRequiresHardNav() &&
      navLink &&
      !ev.defaultPrevented &&
      ev.button === 0 &&
      !ev.metaKey &&
      !ev.ctrlKey &&
      !ev.shiftKey &&
      !ev.altKey &&
      window.history &&
      typeof window.history.pushState === "function" &&
      findMainEl(document)
    ) {
      const rawHref = navLink.getAttribute("href");
      if (isSoftNavEligible(rawHref, navLink)) {
        const resolved = resolveSoftNavUrl(rawHref, navLink);
        if (resolved && !isHardNavMarked(resolved.pathname + resolved.search)) {
          ev.preventDefault();
          cancelHoverPrefetch();
          if (
            navLink.closest("#sovret-cart-drawer, #sovret-mobile-nav, #sovret-search-dropdown")
          ) {
            closeOverlaysForNav();
          }
          void softNavigate(resolved, { isPopstate: false });
        }
      }
    }
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape") return;
    setCartDrawerOpen(false);
    setMobileNavOpen(false);
    const dropdown = document.getElementById("sovret-search-dropdown");
    if (dropdown) dropdown.hidden = true;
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
    if (
      form &&
      (form.hasAttribute("data-sovret-workflow-form") || form.id === "sovret-checkout-form")
    ) {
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
          const emptyRow = document.createElement("div");
          emptyRow.className = "sovret-search-empty";
          emptyRow.textContent = "No matches found";
          dropdown.appendChild(emptyRow);
          dropdown.hidden = false;
          return;
        }
        for (const hit of hits) {
          const a = document.createElement("a");
          a.className = "sovret-search-hit";
          a.href = withPreviewNavParams(hit.custom_path);

          const picObj =
            hit.primary_image && typeof hit.primary_image === "object" ? hit.primary_image : null;
          const imgUrl = safeMediaPath(
            (picObj && (picObj.fallback_url || picObj.url)) || hit.primary_image_url,
          );
          if (imgUrl) {
            const jxlUrl = safeMediaPath(picObj && picObj.jxl_url);
            const avifUrl = safeMediaPath(picObj && picObj.avif_url);
            const img = document.createElement("img");
            img.className = "sovret-search-thumb";
            img.setAttribute("src", imgUrl);
            img.setAttribute("alt", "");
            img.setAttribute("width", "40");
            img.setAttribute("height", "40");
            img.setAttribute("loading", "lazy");
            if (jxlUrl || avifUrl) {
              const pic = document.createElement("picture");
              if (jxlUrl) {
                const sJxl = document.createElement("source");
                sJxl.setAttribute("type", "image/jxl");
                sJxl.setAttribute("srcset", jxlUrl);
                pic.appendChild(sJxl);
              }
              if (avifUrl) {
                const sAvif = document.createElement("source");
                sAvif.setAttribute("type", "image/avif");
                sAvif.setAttribute("srcset", avifUrl);
                pic.appendChild(sAvif);
              }
              pic.appendChild(img);
              a.appendChild(pic);
            } else {
              a.appendChild(img);
            }
          }

          const meta = document.createElement("span");
          meta.className = "sovret-search-meta";
          const titleObj = hit.title_i18n || {};
          const title = titleObj.en || Object.values(titleObj)[0] || "Product";
          const titleSpan = document.createElement("span");
          titleSpan.className = "sovret-search-title";
          titleSpan.textContent = String(title);
          meta.appendChild(titleSpan);

          if (hit.brand) {
            const brandSpan = document.createElement("span");
            brandSpan.className = "sovret-search-brand";
            brandSpan.textContent = String(hit.brand);
            meta.appendChild(brandSpan);
          }

          const priceSpan = document.createElement("span");
          priceSpan.className = "sovret-search-price";
          priceSpan.textContent =
            hit.min_price_minor !== null && hit.min_price_minor !== undefined
              ? formatMoney(hit.min_price_minor, hit.currency || "EUR")
              : "";

          a.append(meta, priceSpan);
          dropdown.appendChild(a);
        }
        dropdown.hidden = false;
      } catch {}
    }, 140);
  });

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
  let countdownTimer = null;

  function initCountdowns() {
    if (countdownTimer !== null) {
      if (typeof window.clearInterval === "function") {
        window.clearInterval(countdownTimer);
      }
      countdownTimer = null;
    }
    if (document.querySelector("[data-sovret-countdown]")) {
      tickCountdowns();
      countdownTimer = window.setInterval(tickCountdowns, reducedMotion() ? 60000 : 1000);
    }
  }
  initCountdowns();

  window.SovretLive = Object.freeze({
    solveAltchaChallenge,
    fetchAndSolvePow,
    safeStorePath,
    formatMoney,
    isSoftNavEligible,
  });

  connectLiveSocket();
})();

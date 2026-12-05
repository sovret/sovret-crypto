/* Sovret Focus-Aware Live Storefront, Cart Sync & Declarative Actions (storefront-live.js)
 * Public AGPL-3.0 auditable client runtime (ADR-027, ADR-032, ADR-035).
 * Strictly same-origin WS/fetch, zero eval, zero innerHTML, zero third-party telemetry.
 */
(() => {
  "use strict";

  const ds = window.SovretDatastar;
  if (!ds) return;
  const { t, pickI18n, formatMoney, mkEl, extractApiError, getLang } = ds;
  const tl = (k, fb, v) => t("live." + k, fb, v);
  const byId = (id) => document.getElementById(id);
  const doc = document, win = window;

  const root = doc.documentElement;
  const storeSlug = root.dataset.storeSlug || "";
  let catalogEpoch = Number.parseInt(root.dataset.catalogEpoch || "0", 10) || 0;
  let cartVersion = Number.parseInt(root.dataset.cartVersion || "0", 10) || 0;

  let pendingStoreRefresh = false, pendingCartRefresh = false, refreshInFlight = false;
  let queuedStoreRefresh = false, queuedCartRefresh = false, cartMutationsInFlight = 0;
  let bufferedCartVersion = 0, bufferedCartResync = false, cartMutationRefreshed = false;
  let reconnectDelayMs = 1000, ws = null, searchTimer = null, toastTimer = null;

  const reducedMotion = () => Boolean(win.matchMedia && win.matchMedia("(prefers-reduced-motion: reduce)").matches);
  const isFormDirty = () => {
    const a = doc.activeElement;
    return Boolean((a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) || doc.querySelector("form[data-sovret-dirty='true']"));
  };
  const isTabFocused = () => !doc.hidden && doc.hasFocus();

  function storeQuery(extra) {
    const params = new URLSearchParams();
    if (storeSlug) params.set("store", storeSlug);
    if (extra) for (const [k, v] of Object.entries(extra)) if (v !== undefined && v !== null && v !== "") params.set(k, String(v));
    const qs = params.toString();
    return qs ? "?" + qs : "";
  }

  function safeStorePath(rawVal) {
    const raw = String(rawVal || ""), origin = win.location.origin;
    if (!raw.startsWith("/") || raw.startsWith("//") || /[\u0000-\u001f\u007f\\]/.test(raw) || !origin || origin === "null") return "/";
    try {
      const r = new URL(raw, origin);
      return r.origin === origin && r.pathname.startsWith("/") && !r.pathname.startsWith("//") ? r.pathname + r.search + r.hash : "/";
    } catch { return "/"; }
  }

  function activePreviewQueryExtras() {
    const out = {};
    try {
      const cur = new URLSearchParams(win.location.search || "");
      for (const k of ["theme_preview", "theme"]) { const v = cur.get(k); if (v) out[k] = v; }
    } catch {}
    return out;
  }

  function withPreviewNavParams(rawPath) {
    const safe = safeStorePath(rawPath);
    try {
      const cur = new URLSearchParams(win.location.search || ""), keep = ["store", "theme_preview", "theme", "currency"];
      if (!keep.some((k) => Boolean(cur.get(k)))) return safe;
      const r = new URL(safe, win.location.origin);
      for (const k of keep) { const v = cur.get(k); if (v && !r.searchParams.has(k)) r.searchParams.set(k, v); }
      return r.pathname + r.search + r.hash;
    } catch { return safe; }
  }

  function safeMediaPath(rawVal, allowTheme) {
    const raw = String(rawVal || "").trim(), origin = win.location.origin;
    const okPfx = (p) => p.startsWith("/media/") || (allowTheme && p.startsWith("/theme-assets/"));
    if (!raw || raw.startsWith("//") || raw.includes("..") || /[\u0000-\u001f\u007f\\]/.test(raw) || !origin || origin === "null" || (!allowTheme && !raw.startsWith("/media/")) || /^(?:javascript|data|blob):/i.test(raw)) return null;
    try {
      const r = new URL(raw, origin);
      return r.origin === origin && (r.protocol === "https:" || r.protocol === "http:") && okPfx(r.pathname) && !r.pathname.startsWith("//") && !r.pathname.includes("..") ? r.pathname + r.search : null;
    } catch { return null; }
  }

  function hexToBytes16(hex) {
    if (typeof hex !== "string" || !/^[0-9a-fA-F]{32}$/.test(hex)) throw new Error("invalid 16-byte hex parameter");
    const out = new Uint8Array(16);
    for (let i = 0; i < 16; i += 1) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  const bytesToHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  const extractErrorMessage = async (resp, fallback) => extractApiError(await resp.json().catch(() => ({})), fallback);

  function updateToastVisibility() {
    const toast = byId("sovret-live-toast"), msgEl = byId("sovret-live-toast-msg"), refreshBtn = byId("sovret-live-refresh-btn");
    if (!toast || !msgEl) return;
    toast.removeAttribute("data-tone");
    if (refreshBtn) refreshBtn.hidden = false;
    if (!pendingStoreRefresh && !pendingCartRefresh) { toast.hidden = true; return; }
    msgEl.textContent = pendingStoreRefresh && pendingCartRefresh
      ? tl("store_and_cart_updated", "Store items and your cart have been updated")
      : pendingCartRefresh
        ? tl("cart_updated", "Your cart has been updated")
        : tl("store_updated", "Store items have been updated");
    toast.hidden = false;
  }

  function showToastMessage(message, isError) {
    const toast = byId("sovret-live-toast"), msgEl = byId("sovret-live-toast-msg"), refreshBtn = byId("sovret-live-refresh-btn");
    if (!toast || !msgEl) return;
    if (toastTimer) win.clearTimeout(toastTimer);
    msgEl.textContent = String(message || tl("error_generic", "Something went wrong."));
    toast.setAttribute("data-tone", isError ? "error" : "info");
    if (refreshBtn) refreshBtn.hidden = true;
    toast.hidden = false;
    toastTimer = win.setTimeout(() => { toastTimer = null; updateToastVisibility(); }, 4500);
  }

  function setCartDrawerOpen(isOpen) {
    const open = Boolean(isOpen), drawer = byId("sovret-cart-drawer"), backdrop = byId("sovret-cart-backdrop");
    if (drawer) { drawer.setAttribute("data-open", String(open)); drawer.hidden = !open; }
    if (backdrop) backdrop.hidden = !open;
    for (const btn of doc.querySelectorAll("[data-sovret-cart-toggle]")) btn.setAttribute("aria-expanded", String(open));
  }

  function setMobileNavOpen(isOpen) {
    const open = Boolean(isOpen), nav = byId("sovret-mobile-nav");
    if (nav) { nav.hidden = !open; nav.setAttribute("data-open", String(open)); }
    for (const btn of doc.querySelectorAll("[data-sovret-menu-toggle]")) btn.setAttribute("aria-expanded", String(open));
  }

  function syncCartBadge(drawer, apiBody) {
    const badge = byId("sovret-cart-count");
    if (!badge) return;
    let total = null;
    if (drawer) {
      const lineEls = drawer.querySelectorAll("[data-sovret-cart-line]");
      if (lineEls.length > 0) {
        total = 0;
        for (const el of lineEls) total += Math.max(0, Number.parseInt(el.getAttribute("data-qty") || "0", 10) || 0);
      } else if (drawer.dataset.itemCount !== undefined && drawer.dataset.itemCount !== "") {
        const parsed = Number.parseInt(drawer.dataset.itemCount, 10);
        if (Number.isFinite(parsed) && parsed >= 0) total = parsed;
      }
    }
    if (total === null && apiBody && Array.isArray(apiBody.items)) {
      total = 0;
      for (const item of apiBody.items) total += Math.max(0, Number(item && item.quantity) || 0);
    }
    if (total !== null) badge.textContent = String(total);
  }

  function syncCartVersion(nextVer) {
    const n = Number(nextVer) || 0;
    if (n > cartVersion) { cartVersion = n; root.dataset.cartVersion = String(cartVersion); }
  }

  async function refreshCartDrawer(forceOpen, apiBody) {
    const drawer = byId("sovret-cart-drawer");
    if (!drawer) { syncCartBadge(null, apiBody); return; }
    const wasOpen = drawer.getAttribute("data-open") === "true" || !drawer.hidden;
    const extras = activePreviewQueryExtras(), curLang = getLang();
    if (curLang) extras.locale = curLang;
    const resp = await ds.fetchSameOrigin("/api/v1/store/partials/cart" + storeQuery(extras), { cache: "no-store" });
    if (resp.ok) { const html = await resp.text(); if (html) ds.morphById("sovret-cart-drawer", html); }
    const next = byId("sovret-cart-drawer");
    if (next) {
      if (next.dataset.cartVersion) syncCartVersion(Number.parseInt(next.dataset.cartVersion, 10));
      setCartDrawerOpen(Boolean(forceOpen || wasOpen));
      syncCartBadge(next, apiBody);
    } else syncCartBadge(null, apiBody);
  }

  function syncVacationBanner(sanitizedBody) {
    const incoming = sanitizedBody ? sanitizedBody.querySelector(".sv-vacation-banner") : null;
    const existing = doc.body ? doc.body.querySelector(".sv-vacation-banner") : null;
    if (incoming) {
      const text = String(incoming.textContent || "").trim();
      if (existing) { if (existing.textContent !== text) existing.textContent = text; }
      else if (doc.body) {
        const banner = mkEl("div", { class: "sv-vacation-banner", role: "status" }, text);
        const anchor = doc.querySelector("header.sv-header") || findMainEl(doc);
        if (anchor && anchor.parentNode) anchor.parentNode.insertBefore(banner, anchor);
        else doc.body.prepend(banner);
      }
    } else if (existing) existing.remove();
  }

  async function fetchLiveHtmlMain(allowNotFound) {
    const fetchUrl = new URL((win.location.pathname || "/") + (win.location.search || ""), win.location.origin);
    if (catalogEpoch > 0) fetchUrl.searchParams.set("_live", String(catalogEpoch));
    const resp = await ds.fetchSameOrigin(fetchUrl.pathname + fetchUrl.search, {
      method: "GET",
      cache: "no-store",
      headers: { Accept: "text/html", "X-Sovret-Live-Refresh": "1" },
    });
    const ct = resp && resp.headers && typeof resp.headers.get === "function" ? resp.headers.get("content-type") || "" : "";
    if (!resp || !(resp.ok || (allowNotFound && (resp.status === 404 || resp.status === 410))) || !ct.toLowerCase().includes("text/html")) return null;
    const htmlText = await resp.text();
    if (!htmlText) return null;
    const parsedDoc = new DOMParser().parseFromString(htmlText, "text/html");
    if (docRequiresHardNav(parsedDoc)) return { hardNav: true };
    const sanitizedBody = ds.parseHtmlFragment(htmlText);
    const sanitizedMain = findMainEl(sanitizedBody);
    return sanitizedMain ? { doc: parsedDoc, sanitizedBody, sanitizedMain } : null;
  }

  async function refreshCurrentStoreView() {
    const liveMain = findMainEl(doc);
    if (liveMain && !currentDocRequiresHardNav()) {
      try {
        const res = await fetchLiveHtmlMain(false);
        if (res && !res.hardNav) {
          ds.morphElement(liveMain, res.sanitizedMain);
          syncVacationBanner(res.sanitizedBody);
          const nextTitle = readDocTitle(res.doc);
          if (nextTitle) doc.title = nextTitle;
          const nextEpoch = readDocCatalogEpoch(res.doc, res.sanitizedMain);
          if (nextEpoch > 0) syncCatalogEpoch(nextEpoch);
          clearPrefetchCache();
          initCountdowns();
          return true;
        }
      } catch {}
    }
    if (byId("sovret-store-grid")) {
      const extras = activePreviewQueryExtras(), curLang = getLang();
      extras.path = win.location.pathname;
      if (curLang) extras.locale = curLang;
      const r = await ds.fetchSameOrigin("/api/v1/store/partials/view" + storeQuery(extras), { cache: "no-store" });
      if (r.ok) {
        const html = await r.text();
        if (html) {
          ds.morphById("sovret-store-grid", html);
          const grid = byId("sovret-store-grid");
          if (grid && grid.dataset.catalogEpoch) syncCatalogEpoch(Number.parseInt(grid.dataset.catalogEpoch, 10) || 0);
          clearPrefetchCache();
          return true;
        }
      }
    }
    return false;
  }

  async function applyInPlaceRefresh(refreshStore, refreshCart, forceOpenCart) {
    if (refreshInFlight) {
      if (refreshStore) queuedStoreRefresh = true;
      if (refreshCart) queuedCartRefresh = true;
      return;
    }
    refreshInFlight = true;
    const sx = win.scrollX, sy = win.scrollY;
    try {
      const tasks = [];
      if (refreshStore) tasks.push(refreshCurrentStoreView().catch(() => false));
      if (refreshCart && byId("sovret-cart-drawer")) tasks.push(refreshCartDrawer(Boolean(forceOpenCart), null).catch(() => {}));
      await Promise.all(tasks);
      if (refreshStore && !queuedStoreRefresh) pendingStoreRefresh = false;
      if (refreshCart && !queuedCartRefresh) pendingCartRefresh = false;
      updateToastVisibility();
      win.scrollTo(sx, sy);
    } finally {
      refreshInFlight = false;
      if (queuedStoreRefresh || queuedCartRefresh) {
        const ns = queuedStoreRefresh, nc = queuedCartRefresh;
        queuedStoreRefresh = false;
        queuedCartRefresh = false;
        if (!isTabFocused() && !isFormDirty()) void applyInPlaceRefresh(ns, nc, false);
        else {
          if (ns) pendingStoreRefresh = true;
          if (nc) pendingCartRefresh = true;
          updateToastVisibility();
        }
      }
    }
  }

  function applyDynamicStatePatch(stateKey, value) {
    if (!stateKey) return;
    const esc = CSS.escape(stateKey), isEmpty = value === null || value === undefined || value === false || value === "";
    for (const el of doc.querySelectorAll('[data-sovret-state-key="' + esc + '"]')) el.hidden = isEmpty;
    for (const el of doc.querySelectorAll('[data-sovret-state-text="' + esc + '"]')) {
      el.hidden = isEmpty;
      if (!isEmpty && (typeof value === "string" || typeof value === "number")) el.textContent = String(value);
    }
  }

  const normalizeUuidHex = (raw) => String(raw || "").trim().toLowerCase().replace(/-/g, "");
  function normalizeRemovedPath(raw) {
    const s = String(raw || "").trim();
    if (!s.startsWith("/") || s.startsWith("//") || /[\u0000-\u001f\u007f\\]/.test(s)) return "";
    const clean = s.split(/[?#]/)[0].toLowerCase();
    return clean.length > 1 && clean.endsWith("/") ? clean.slice(0, -1) : clean;
  }

  function stripLocalePrefix(pathname) {
    const norm = normalizeRemovedPath(pathname);
    return norm ? norm.replace(/^\/[a-z]{2,3}(?:-[a-z]{4})?(?:-(?:[a-z]{2}|[0-9]{3}))?(?=\/|$)/, "") || "/" : "";
  }

  const readCustomerCsrfCookie = () => (ds.readCustomerCsrfCookie ? ds.readCustomerCsrfCookie() : "");
  const customerCsrfHeaders = (b) => {
    const h = { ...(b || {}) }, c = readCustomerCsrfCookie();
    if (c) h["X-Sovret-Csrf"] = c;
    return h;
  };

  function pathMatchesRemovedSet(pathname, removedPathSet) {
    if (!removedPathSet || !removedPathSet.size) return false;
    const norm = normalizeRemovedPath(pathname);
    return Boolean(norm && (removedPathSet.has(norm) || removedPathSet.has(stripLocalePrefix(norm))));
  }

  function linkMatchesRemovedPath(href, removedPathSet) {
    if (!href || !removedPathSet || !removedPathSet.size) return false;
    try {
      const u = new URL(href, win.location.origin);
      return u.origin === win.location.origin && pathMatchesRemovedSet(u.pathname, removedPathSet);
    } catch { return false; }
  }

  async function refreshRemovedCurrentPage() {
    pendingStoreRefresh = false;
    updateToastVisibility();
    const liveMain = findMainEl(doc);
    if (liveMain) liveMain.replaceChildren();
    if (doc.querySelector("[data-sovret-cart-line]") && byId("sovret-cart-drawer")) void refreshCartDrawer(false, null).catch(() => {});
    if (!currentDocRequiresHardNav()) {
      try {
        const res = await fetchLiveHtmlMain(true), targetMain = findMainEl(doc);
        if (res && !res.hardNav && targetMain) {
          ds.morphElement(targetMain, res.sanitizedMain);
          const nextTitle = readDocTitle(res.doc);
          if (nextTitle) doc.title = nextTitle;
          clearPrefetchCache();
          return;
        }
      } catch {}
    }
    if (win.location && typeof win.location.reload === "function") win.location.reload();
  }

  function handleItemsRemoved(payload) {
    clearPrefetchCache();
    const removedIdSet = new Set(Array.isArray(payload.product_ids) ? payload.product_ids.map(normalizeUuidHex).filter(Boolean) : []);
    const removedPathSet = new Set(Array.isArray(payload.paths) ? payload.paths.map(normalizeRemovedPath).filter(Boolean) : []);
    if (!removedIdSet.size && !removedPathSet.size) return;

    const pdpEl = removedIdSet.size ? doc.querySelector("[data-sovret-pdp-id]") : null;
    const pdpMatches = Boolean(pdpEl && removedIdSet.has(normalizeUuidHex(pdpEl.getAttribute("data-sovret-pdp-id"))));
    if (pathMatchesRemovedSet(win.location.pathname, removedPathSet) || (pdpMatches && removedPathSet.size > 0)) {
      void refreshRemovedCurrentPage();
      return;
    }

    let removedAny = false;
    if (removedIdSet.size) {
      for (const el of doc.querySelectorAll("[data-product-id]")) {
        if (!removedIdSet.has(normalizeUuidHex(el.getAttribute("data-product-id")))) continue;
        (el.hasAttribute("data-sovret-featured-product") && typeof el.closest === "function" ? el.closest("section") || el : el).remove();
        removedAny = true;
      }
    }
    if (removedPathSet.size) {
      for (const card of doc.querySelectorAll(".sv-product-card, .sv-card, .sv-facet-chip, .sovret-search-hit")) {
        const links = card.tagName === "A" ? [card] : Array.from(card.querySelectorAll("a[href]"));
        if (links.some((a) => linkMatchesRemovedPath(a.getAttribute("href"), removedPathSet))) { card.remove(); removedAny = true; }
      }
    }

    const hasCart = Boolean(doc.querySelector("[data-sovret-cart-line]"));
    if (((removedAny || pdpMatches) && !currentDocRequiresHardNav() || !isTabFocused()) && !isFormDirty()) {
      void applyInPlaceRefresh(true, hasCart, false);
    } else if (hasCart && byId("sovret-cart-drawer") && !isFormDirty()) {
      void refreshCartDrawer(false, null).catch(() => {});
    }
  }

  function handleIncomingLiveEvent(kind, data) {
    if (kind === "store") {
      clearPrefetchCache();
      const pl = data && data.payload;
      if (pl && pl.kind === "items_removed") { handleItemsRemoved(pl); return; }
      if (pl && pl.state_key && !isTabFocused() && !isFormDirty()) { applyDynamicStatePatch(pl.state_key, pl.value); return; }
      if (!isTabFocused() && !isFormDirty()) void applyInPlaceRefresh(true, false, false);
      else { pendingStoreRefresh = true; updateToastVisibility(); }
    } else if (kind === "cart") {
      const incomingVer = Number(data && data.cart_version) || 0, isResync = Boolean(data && data.kind === "resync_required");
      if (!isResync && incomingVer > 0 && incomingVer <= cartVersion) return;
      if (cartMutationsInFlight > 0) {
        if (isResync) bufferedCartResync = true;
        else if (incomingVer > bufferedCartVersion) bufferedCartVersion = incomingVer;
        return;
      }
      if (!isTabFocused() && !isFormDirty()) void applyInPlaceRefresh(false, true, false);
      else { pendingCartRefresh = true; if (!toastTimer) updateToastVisibility(); }
    }
  }

  function connectLiveSocket() {
    if (typeof WebSocket === "undefined" || win.location.pathname.startsWith("/themes/share/")) return;
    const proto = win.location.protocol === "https:" ? "wss:" : "ws:";
    try { ws = new WebSocket(proto + "//" + win.location.host + "/api/v1/store/ws" + storeQuery({ catalog_epoch: catalogEpoch })); } catch { return; }
    ws.addEventListener("open", () => { reconnectDelayMs = 1000; });
    ws.addEventListener("message", (ev) => {
      let msg;
      try { msg = JSON.parse(String(ev.data || "{}")); } catch { return; }
      if (msg.kind === "hello") {
        if (msg.catalog_epoch) syncCatalogEpoch(msg.catalog_epoch);
        if (msg.stale) handleIncomingLiveEvent("store", msg);
      } else if (msg.channel === "store") {
        if (msg.catalog_epoch) syncCatalogEpoch(msg.catalog_epoch);
        handleIncomingLiveEvent("store", msg);
      } else if (msg.channel === "cart") handleIncomingLiveEvent("cart", msg);
    });
    ws.addEventListener("close", () => {
      const wait = Math.min(reconnectDelayMs, 30000);
      reconnectDelayMs = Math.min(reconnectDelayMs * 2, 30000);
      win.setTimeout(connectLiveSocket, wait);
    });
  }

  let cartChannel = null;
  if (typeof BroadcastChannel !== "undefined") {
    try {
      cartChannel = new BroadcastChannel("sovret-cart-sync:" + storeSlug);
      cartChannel.addEventListener("message", (ev) => {
        if (ev.data && ev.data.type === "cart_updated") handleIncomingLiveEvent("cart", { cart_version: ev.data.cart_version });
      });
    } catch { cartChannel = null; }
  }

  function resolveEffectiveColorMode() {
    const mode = root.dataset.colorMode || root.getAttribute("data-color-mode") || "light";
    if (mode === "dark" || mode === "dark_only") return "dark";
    return mode === "system_with_toggle" && win.matchMedia && win.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  function syncColorModeButtons() {
    const isDark = resolveEffectiveColorMode() === "dark";
    for (const btn of doc.querySelectorAll("[data-sovret-color-mode-toggle]")) btn.setAttribute("aria-pressed", String(isDark));
    const mode = root.dataset.colorMode || root.getAttribute("data-color-mode") || "", meta = doc.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute("content", mode === "dark" || mode === "dark_only" ? "dark" : mode === "light" || mode === "light_only" ? "light" : "light dark");
  }

  syncColorModeButtons();

  function swapPdpMainImage(srcRaw, altRaw, thumbEl) {
    const safeSrc = safeMediaPath(srcRaw), mainImg = byId("sovret-pdp-main-img");
    if (!safeSrc || !mainImg) return;
    mainImg.setAttribute("src", safeSrc);
    if (altRaw) mainImg.setAttribute("alt", String(altRaw));
    const parent = mainImg.parentElement;
    if (parent && parent.tagName === "PICTURE") {
      const attrByMime = { "image/jxl": "data-jxl-src", "image/avif": "data-avif-src", "image/webp": "data-webp-src" };
      for (const source of Array.from(parent.querySelectorAll("source"))) {
        const attr = attrByMime[(source.getAttribute("type") || "").toLowerCase()];
        const overrideSrc = thumbEl && attr ? safeMediaPath(thumbEl.getAttribute(attr)) : null;
        if (overrideSrc) source.setAttribute("srcset", overrideSrc);
        else source.remove();
      }
    }
  }

  // PDP variant switcher
  function selectPdpVariant(varBtn) {
    const g = (a) => varBtn.getAttribute(a) || "";
    const variantId = g("data-variant-id"), priceFormatted = g("data-price-formatted"), compareFormatted = g("data-compare-formatted");
    const sku = g("data-sku"), stockLabel = g("data-stock-label"), stockStatus = g("data-stock-status").trim().toLowerCase();
    const lowStockAttr = varBtn.getAttribute("data-low-stock"), sellableAttr = varBtn.getAttribute("data-sellable");
    const isSellable = sellableAttr !== "false" && sellableAttr !== "0";

    for (const b of doc.querySelectorAll("[data-sovret-variant-btn]")) {
      const active = b === varBtn;
      if (active) b.setAttribute("aria-current", "true"); else b.removeAttribute("aria-current");
      b.setAttribute("aria-pressed", String(active));
    }
    const priceEl = byId("sovret-pdp-price");
    if (priceEl && priceFormatted) priceEl.textContent = priceFormatted;
    const compareEl = byId("sovret-pdp-compare");
    if (compareEl) { compareEl.textContent = compareFormatted; compareEl.hidden = !compareFormatted; }
    const skuEl = byId("sovret-pdp-sku");
    if (skuEl) skuEl.textContent = sku;
    const stockEl = byId("sovret-pdp-stock");
    if (stockEl) {
      if (stockLabel) stockEl.textContent = stockLabel;
      const st = stockStatus === "low" || stockStatus === "low_stock" || lowStockAttr === "true" || lowStockAttr === "1" ? "low"
        : stockStatus === "out" || stockStatus === "out_of_stock" || !isSellable ? "out"
        : stockStatus === "in_stock" || stockStatus === "in" ? "in"
        : lowStockAttr === "false" || lowStockAttr === "0" ? ""
        : /\blow\b/i.test(stockLabel) ? "low" : "";
      if (st) stockEl.setAttribute("data-state", st); else stockEl.removeAttribute("data-state");
    }
    const stickyPriceEl = byId("sovret-sticky-atc-price");
    if (stickyPriceEl && priceFormatted) stickyPriceEl.textContent = priceFormatted;

    const atcButtons = new Set(doc.querySelectorAll("#sovret-pdp-atc, [data-sovret-pdp-atc], .sv-sticky-atc [data-sovret-add-to-cart]"));
    const pdpScope = varBtn.closest("article, section");
    if (pdpScope) for (const b of pdpScope.querySelectorAll("form [data-sovret-add-to-cart]")) atcButtons.add(b);
    for (const btn of atcButtons) {
      if (variantId) btn.setAttribute("data-variant-id", variantId);
      btn.disabled = !isSellable;
      const priceSpan = btn.querySelector("[data-sovret-atc-price], #sovret-pdp-atc-price");
      if (priceSpan) { priceSpan.textContent = isSellable ? priceFormatted : ""; priceSpan.hidden = !isSellable || !priceFormatted; }
      else {
        const baseLabel = btn.getAttribute("data-atc-label") || tl("add_to_bag", "Add to Bag");
        btn.textContent = isSellable ? (priceFormatted ? baseLabel + " \u2014 " + priceFormatted : baseLabel) : stockLabel || tl("out_of_stock", "Out of Stock");
      }
    }
    const varImg = g("data-image-src");
    if (varImg) swapPdpMainImage(varImg, g("data-image-alt"), varBtn);
    if (sku && win.history && typeof win.history.replaceState === "function") {
      try {
        const u = new URL(currentHref());
        u.searchParams.set("variant", sku);
        win.history.replaceState(win.history.state || { sovretSoftNav: true, scrollY: win.scrollY || 0 }, "", u.pathname + u.search + stripSecHash(u.hash));
        lastNavPathSearch = u.pathname + u.search;
      } catch {}
    }
  }

  let vipFrag = "";
  const stripSecHash = (h) => {
    const s = String(h || "");
    if (!/(?:^#|&)(?:k|review_token)=/i.test(s)) return s;
    const r = s.slice(1).split("&").filter((x) => !/^(?:k|review_token)=/i.test(x)).join("&");
    return r ? "#" + r : "";
  };
  const consumeVipFragment = () => { const v = vipFrag; vipFrag = ""; return v; };

  function sendPageviewBeacon(pathnameOverride) {
    try {
      if (!navigator || typeof navigator.sendBeacon !== "function") return;
      const pathVal = typeof pathnameOverride === "string" && pathnameOverride ? pathnameOverride : win.location.pathname;
      navigator.sendBeacon("/api/v1/store/pv", new Blob([JSON.stringify({ path: pathVal, store: storeSlug || undefined })], { type: "application/json" }));
    } catch {}
  }
  if (doc.prerendering) doc.addEventListener("prerenderingchange", () => sendPageviewBeacon(), { once: true });

  const MAX_PREFETCH = 24, MAX_HARD_NAV = 64, MAX_PRELOADED_IMAGES = 120, PREFETCH_TTL_MS = 30000;
  const prefetchCache = new Map(), hardNavUrls = new Map(), inFlightPrefetch = new Map(), preloadedImages = new Set();
  let prefetchGeneration = 0, navSeq = 0, lastNavPathSearch = (win.location.pathname || "/") + (win.location.search || ""), hoverPrefetchTimer = null, hoverPrefetchKey = null;

  function currentHref() {
    if (win.location.href) return win.location.href;
    const origin = win.location.origin;
    return !origin || origin === "null" ? "http://invalid.local/" : origin + (win.location.pathname || "/") + (win.location.search || "") + (win.location.hash || "");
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

  const HARD_NAV_PREFIXES = ["/checkout", "/portal", "/b2b", "/pay", "/newsletter", "/unsubscribe", "/themes/share", "/api", "/media", "/assets", "/.well-known", "/auth", "/admin", "/feeds"];
  const HARD_NAV_EXACT = new Set(["/robots.txt", "/sitemap.xml", "/llms.txt"]);

  function isHardNavPath(pathname) {
    const rawLower = String(pathname || "").toLowerCase();
    let decodedLower;
    try { decodedLower = decodeURIComponent(rawLower).toLowerCase(); } catch { return true; }
    if (!normalizeRemovedPath(decodedLower)) return true;
    for (const p of [rawLower, stripLocalePrefix(rawLower), decodedLower, stripLocalePrefix(decodedLower)]) {
      if (!p) continue;
      if (HARD_NAV_EXACT.has(p) || p.endsWith(".md")) return true;
      for (const pfx of HARD_NAV_PREFIXES) if (p === pfx || p.startsWith(pfx + "/")) return true;
    }
    return false;
  }

  function currentDocRequiresHardNav() {
    const loc = win.location;
    return Boolean(
      (root && root.dataset && root.dataset.requiresFullNav === "1") ||
        (loc && (isHardNavPath(loc.pathname) || /[?&]review_token=/i.test(loc.search || "") || /^#(?:.*&)?(?:k|review_token)=/i.test(loc.hash || ""))) ||
        docRequiresHardNav(doc),
    );
  }

  function resolveSoftNavUrl(rawHref, anchorEl) {
    if (currentDocRequiresHardNav()) return null;
    const origin = win.location.origin;
    if (!origin || origin === "null") return null;
    if (anchorEl) {
      if (anchorEl.hasAttribute("download") || anchorEl.hasAttribute("data-sovret-hard-nav") || anchorEl.hasAttribute("data-sovret-variant-btn") || anchorEl.hasAttribute("hreflang")) return null;
      const target = (anchorEl.getAttribute("target") || "").trim().toLowerCase();
      if (target && target !== "_self") return null;
    }
    const raw = String(rawHref ?? "").trim();
    if (!raw || raw.startsWith("#") || raw.startsWith("//") || /[\u0000-\u001f\u007f\\]/.test(raw) || /^(?:javascript|mailto|tel|data|blob):/i.test(raw)) return null;
    let resolved;
    try { resolved = new URL(raw, currentHref()); } catch { return null; }
    if (resolved.origin !== origin || (resolved.protocol !== "https:" && resolved.protocol !== "http:") || !resolved.pathname.startsWith("/") || resolved.pathname.startsWith("//")) return null;
    if (isHardNavPath(resolved.pathname) || resolved.searchParams.has("review_token") || (resolved.hash && /^#(?:.*&)?(?:k|review_token)=/i.test(resolved.hash))) return null;
    try {
      const cur = new URL(currentHref());
      if (resolved.searchParams.get("theme") !== cur.searchParams.get("theme") || resolved.searchParams.get("theme_preview") !== cur.searchParams.get("theme_preview") || resolved.searchParams.get("store") !== cur.searchParams.get("store")) return null;
    } catch {}
    return resolved;
  }

  function isSoftNavEligible(href, anchorEl) {
    const r = resolveSoftNavUrl(href, anchorEl);
    return Boolean(r && !(r.pathname === win.location.pathname && r.search === win.location.search && r.hash));
  }

  function firstSafeSrcsetUrl(srcset) {
    for (const part of String(srcset || "").trim().split(",")) {
      const safe = safeMediaPath(part.trim().split(/\s+/)[0], true);
      if (safe) return safe;
    }
    return null;
  }

  let detectedPictureMimes = null;
  function detectPreferredPictureMimes() {
    if (detectedPictureMimes !== null) return detectedPictureMimes;
    try {
      for (const pic of doc.querySelectorAll("picture")) {
        const cur = String(pic.querySelector("img")?.currentSrc || "").toLowerCase();
        if (!cur) continue;
        if (cur.includes(".jxl") || cur.includes("format=jxl")) return (detectedPictureMimes = ["image/jxl", "image/avif", "image/webp"]);
        const types = new Set(Array.from(pic.querySelectorAll("source"), (s) => (s.getAttribute("type") || "").trim().toLowerCase()));
        if (!types.has("image/jxl")) continue;
        if (cur.includes(".avif") || cur.includes("format=avif")) return (detectedPictureMimes = ["image/avif", "image/webp"]);
        if (!types.has("image/avif")) continue;
        return (detectedPictureMimes = cur.includes(".webp") || cur.includes("format=webp") ? ["image/webp"] : []);
      }
    } catch {}
    return null;
  }

  function collectMainMediaUrls(mainEl) {
    const urls = [], seen = new Set(), preferredMimes = detectPreferredPictureMimes();
    const add = (u) => { if (u && !seen.has(u)) { seen.add(u); urls.push(u); } };
    for (const pic of mainEl.querySelectorAll("picture")) {
      const sources = Array.from(pic.querySelectorAll("source"));
      if (sources.length > 0 && preferredMimes === null) continue;
      let picked = null;
      if (preferredMimes) {
        for (const wanted of preferredMimes) {
          for (const s of sources) if ((s.getAttribute("type") || "").trim().toLowerCase() === wanted && (picked = firstSafeSrcsetUrl(s.getAttribute("srcset")))) break;
          if (picked) break;
        }
      }
      if (!picked) {
        const innerImg = pic.querySelector("img");
        if (innerImg) picked = safeMediaPath(innerImg.getAttribute("src"), true);
      }
      add(picked);
    }
    for (const img of mainEl.querySelectorAll("img")) {
      if (img.closest?.("picture")) continue;
      add(safeMediaPath(img.getAttribute("src"), true));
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
    const m = rootNode?.querySelector?.("#main-content");
    return m && m.tagName === "MAIN" ? m : rootNode?.querySelector?.("main") || null;
  }

  function readDocHtmlAttr(d, attrName) {
    const h = (d.documentElement?.hasAttribute?.(attrName) ? d.documentElement : null) || d.querySelector("html");
    return h ? h.getAttribute(attrName) || "" : "";
  }

  function readDocTitle(d) {
    if (typeof d.title === "string" && d.title.trim()) return d.title.trim();
    return String(d.querySelector("title")?.textContent || "").trim();
  }

  function readDocCatalogEpoch(d, mainEl) {
    const parsed = Number.parseInt(readDocHtmlAttr(d, "data-catalog-epoch") || mainEl?.querySelector("[data-catalog-epoch]")?.getAttribute("data-catalog-epoch") || "", 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
  }

  function lruSet(map, key, val, max) {
    map.delete(key);
    while (map.size >= max) { const o = map.keys().next().value; if (o === undefined) break; map.delete(o); }
    map.set(key, val);
  }

  function getCachedPrefetch(key) {
    const e = prefetchCache.get(key);
    if (!e) return null;
    if (Date.now() - e.fetchedAt > PREFETCH_TTL_MS) { prefetchCache.delete(key); return null; }
    return e;
  }
  const setCachedPrefetch = (key, entry) => lruSet(prefetchCache, key, entry, MAX_PREFETCH);

  function isHardNavMarked(key) {
    const ts = hardNavUrls.get(key);
    if (!ts) return false;
    if (Date.now() - ts > PREFETCH_TTL_MS) { hardNavUrls.delete(key); return false; }
    return true;
  }
  const markHardNav = (key) => { prefetchCache.delete(key); lruSet(hardNavUrls, key, Date.now(), MAX_HARD_NAV); };

  function docRequiresHardNav(d) {
    if (readDocHtmlAttr(d, "data-requires-full-nav") === "1") return true;
    for (const s of d.querySelectorAll("script[src]")) {
      const src = (s.getAttribute("src") || "").toLowerCase();
      if (src.includes("checkout.js") || src.includes("portal.js") || /(?:^|\/)(?:checkout|portal)(?:\.[a-z0-9_-]+)?\.js(?:$|[?#])/.test(src)) return true;
    }
    if (d.querySelector(".sv-sandbox-bar, [data-sovret-sandbox-bar], [data-sovret-private-unlock], #sovret-checkout-form, #sovret-portal-lookup-form, #sovret-portal-unlock-form")) return true;
    const nextStore = readDocHtmlAttr(d, "data-store-slug"), curTheme = root.dataset.theme || "", nextTheme = readDocHtmlAttr(d, "data-theme");
    if ((storeSlug && nextStore && nextStore !== storeSlug) || (curTheme && nextTheme && nextTheme !== curTheme)) return true;
    const curLang = getLang().toLowerCase(), nextLang = readDocHtmlAttr(d, "lang").trim().toLowerCase();
    return Boolean(curLang && nextLang && nextLang !== curLang);
  }

  async function fetchSoftNavEntry(resolved, isUrgent) {
    const key = resolved.pathname + resolved.search;
    if (!isUrgent && navigator?.connection?.saveData) return null;
    const cached = getCachedPrefetch(key);
    if (cached) return cached;
    if (isHardNavMarked(key)) return { hardNav: true };
    const existing = inFlightPrefetch.get(key);
    if (existing) return existing;

    const gen = prefetchGeneration, failHard = () => { if (gen === prefetchGeneration) markHardNav(key); return { hardNav: true }; };
    const work = (async () => {
      try {
        const resp = await ds.fetchSameOrigin(key, { method: "GET", headers: { Accept: "text/html", "X-Sovret-Soft-Nav": "1" } });
        const getHdr = (name) => resp?.headers?.get?.(name) ?? null;
        if (!resp || resp.status !== 200 || getHdr("x-sovret-requires-full-nav") === "1") return failHard();
        const ct = getHdr("content-type");
        if (!ct || !ct.toLowerCase().includes("text/html")) return failHard();
        let finalPathSearch = key;
        if (resp.url) {
          const rr = resolveSoftNavUrl(resp.url);
          if (!rr) return failHard();
          finalPathSearch = rr.pathname + rr.search;
        } else if (resp.redirected) return failHard();

        const htmlText = await resp.text();
        if (!htmlText) return failHard();
        const parsedDoc = new DOMParser().parseFromString(htmlText, "text/html");
        if (docRequiresHardNav(parsedDoc)) return failHard();
        const mainEl = findMainEl(parsedDoc);
        if (!mainEl) return failHard();

        const entry = {
          title: readDocTitle(parsedDoc), lang: readDocHtmlAttr(parsedDoc, "lang"), dir: readDocHtmlAttr(parsedDoc, "dir"),
          finalPathSearch, catalogEpoch: readDocCatalogEpoch(parsedDoc, mainEl), htmlText, fetchedAt: Date.now(),
        };
        if (entry.catalogEpoch > 0) syncCatalogEpoch(entry.catalogEpoch);
        preloadMediaUrls(collectMainMediaUrls(mainEl));
        if (gen === prefetchGeneration) {
          setCachedPrefetch(key, entry);
          if (finalPathSearch !== key) setCachedPrefetch(finalPathSearch, entry);
        }
        return entry;
      } catch { return failHard(); }
      finally { if (inFlightPrefetch.get(key) === work) inFlightPrefetch.delete(key); }
    })();
    inFlightPrefetch.set(key, work);
    return work;
  }

  const normalizePathname = (p) => { const s = String(p || "/"); return s.length > 1 && s.endsWith("/") ? s.slice(0, -1) : s; };

  function syncActiveNavLinks(targetPathname, nextLang) {
    const normTarget = normalizePathname(targetPathname);
    for (const a of doc.querySelectorAll(".sv-nav a, .sv-mobile-links a")) {
      const href = a.getAttribute("href");
      if (!href) continue;
      try {
        const u = new URL(href, currentHref());
        if (u.origin === win.location.origin && normalizePathname(u.pathname) === normTarget) a.setAttribute("aria-current", "page");
        else a.removeAttribute("aria-current");
      } catch { a.removeAttribute("aria-current"); }
    }
    if (nextLang) {
      const nl = String(nextLang).trim().toLowerCase();
      for (const a of doc.querySelectorAll(".sv-locale-nav a[hreflang]")) {
        if ((a.getAttribute("hreflang") || "").trim().toLowerCase() === nl) a.setAttribute("aria-current", "true");
        else a.removeAttribute("aria-current");
      }
    }
  }

  function closeOverlaysForNav() {
    setCartDrawerOpen(false);
    setMobileNavOpen(false);
    const dd = byId("sovret-search-dropdown");
    if (dd) dd.hidden = true;
  }

  function scrollAfterNav(resolvedUrl, isPopstate, savedScrollY) {
    if (isPopstate) { win.scrollTo(0, Number.isFinite(savedScrollY) ? Math.max(0, savedScrollY) : 0); return; }
    const hash = resolvedUrl?.hash || "";
    if (hash.length > 1) {
      let tid = hash.slice(1);
      try { tid = decodeURIComponent(tid); } catch {}
      const el = byId(tid);
      if (el?.scrollIntoView) { el.scrollIntoView(); return; }
    }
    win.scrollTo(0, 0);
  }

  function fallbackHardNav(resolved, isPopstate) {
    if (isPopstate) { win.location?.reload?.(); return; }
    win.location?.assign?.(safeStorePath(resolved.pathname + resolved.search + resolved.hash));
  }

  function applySoftNavEntry(entry, resolved, opts) {
    const liveMain = findMainEl(doc), isPopstate = Boolean(opts?.isPopstate);
    if (!liveMain || !entry?.htmlText) { fallbackHardNav(resolved, isPopstate); return false; }
    const sanitizedMain = findMainEl(ds.parseHtmlFragment(entry.htmlText));
    if (!sanitizedMain) { fallbackHardNav(resolved, isPopstate); return false; }

    const finalUrl = entry.finalPathSearch + stripSecHash(resolved.hash);
    const beforeUrl = (win.location.pathname || "/") + (win.location.search || "") + stripSecHash(win.location.hash);
    closeOverlaysForNav();
    liveMain.replaceChildren(...Array.from(sanitizedMain.childNodes, (n) => doc.importNode(n, true)));
    liveMain.removeAttribute("aria-busy");
    if (entry.title) doc.title = entry.title;
    if (entry.lang && root.lang !== entry.lang) root.lang = entry.lang;
    if ((entry.dir === "ltr" || entry.dir === "rtl") && root.dir !== entry.dir) root.dir = entry.dir;
    if (entry.catalogEpoch > 0) syncCatalogEpoch(entry.catalogEpoch);
    if (!isPopstate && win.history) {
      try {
        if (finalUrl === beforeUrl) win.history.replaceState?.({ sovretSoftNav: true, scrollY: 0 }, "", finalUrl);
        else win.history.pushState?.({ sovretSoftNav: true, scrollY: 0 }, "", finalUrl);
      } catch {}
    }
    let newUrl = resolved;
    try { newUrl = new URL(finalUrl, currentHref()); } catch {}
    lastNavPathSearch = newUrl.pathname + newUrl.search;
    syncActiveNavLinks(newUrl.pathname, entry.lang);
    scrollAfterNav(newUrl, isPopstate, opts ? opts.savedScrollY : 0);
    initCountdowns();
    if (pendingStoreRefresh) { pendingStoreRefresh = false; updateToastVisibility(); }
    sendPageviewBeacon(newUrl.pathname);
    return true;
  }

  async function softNavigate(resolved, opts) {
    const isPopstate = Boolean(opts?.isPopstate), mySeq = ++navSeq, key = resolved.pathname + resolved.search;
    if (!isPopstate && win.history?.replaceState) {
      try { const u = new URL(currentHref()); win.history.replaceState({ sovretSoftNav: true, scrollY: win.scrollY || 0 }, "", u.pathname + u.search + stripSecHash(u.hash)); } catch {}
    }
    if (isHardNavMarked(key)) { fallbackHardNav(resolved, isPopstate); return; }
    const cached = getCachedPrefetch(key);
    if (cached) { applySoftNavEntry(cached, resolved, opts); return; }

    const liveMain = findMainEl(doc);
    liveMain?.setAttribute("aria-busy", "true");
    const entry = await fetchSoftNavEntry(resolved, true);
    if (mySeq !== navSeq) return;
    liveMain?.removeAttribute("aria-busy");
    if (!entry || entry.hardNav) { fallbackHardNav(resolved, isPopstate); return; }
    applySoftNavEntry(entry, resolved, opts);
  }

  function resolvePrefetchFromTarget(target) {
    if (!target?.closest) return null;
    let anchor = target.closest("a[href]");
    if (!anchor) anchor = target.closest(".sv-product-card, .sv-card, .sv-cart-line")?.querySelector("a.sv-card-link, a.sv-card-media-link, .sv-product-title a, a.sv-cart-line-title, a[href]") || null;
    if (!anchor) return null;
    const rawHref = anchor.getAttribute("href");
    return isSoftNavEligible(rawHref, anchor) ? resolveSoftNavUrl(rawHref, anchor) : null;
  }

  function cancelHoverPrefetch() {
    if (hoverPrefetchTimer !== null) { win.clearTimeout(hoverPrefetchTimer); hoverPrefetchTimer = null; }
    hoverPrefetchKey = null;
  }

  function handleHoverPrefetch(ev) {
    if (ev.pointerType === "touch") return;
    const resolved = resolvePrefetchFromTarget(ev.target);
    if (!resolved) { cancelHoverPrefetch(); return; }
    const key = resolved.pathname + resolved.search;
    if (key === lastNavPathSearch || getCachedPrefetch(key) || isHardNavMarked(key)) { cancelHoverPrefetch(); return; }
    if (key === hoverPrefetchKey) return;
    cancelHoverPrefetch();
    hoverPrefetchKey = key;
    hoverPrefetchTimer = win.setTimeout(() => { hoverPrefetchTimer = null; hoverPrefetchKey = null; void fetchSoftNavEntry(resolved, false); }, 35);
  }

  function handleHoverLeave(ev) {
    if (hoverPrefetchTimer === null) return;
    const nextResolved = resolvePrefetchFromTarget(ev.relatedTarget);
    if (!nextResolved || nextResolved.pathname + nextResolved.search !== hoverPrefetchKey) cancelHoverPrefetch();
  }

  function handleImmediatePrefetch(ev) {
    if (ev.type === "mousedown" && (ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey)) return;
    const resolved = resolvePrefetchFromTarget(ev.target);
    if (!resolved) return;
    cancelHoverPrefetch();
    const key = resolved.pathname + resolved.search;
    if (key === lastNavPathSearch || getCachedPrefetch(key) || isHardNavMarked(key)) return;
    void fetchSoftNavEntry(resolved, false);
  }

  if (!currentDocRequiresHardNav()) {
    for (const [evName, fn, opt] of [["pointerover", handleHoverPrefetch], ["mouseover", handleHoverPrefetch], ["pointerout", handleHoverLeave], ["mouseout", handleHoverLeave], ["focusin", handleImmediatePrefetch], ["mousedown", handleImmediatePrefetch], ["touchstart", handleImmediatePrefetch, { passive: true }]]) {
      doc.addEventListener(evName, fn, opt);
    }
  }

  win.addEventListener?.("popstate", (ev) => {
    if ((win.location.pathname || "/") + (win.location.search || "") === lastNavPathSearch) return;
    const state = ev?.state, resolved = resolveSoftNavUrl(currentHref());
    if (!state?.sovretSoftNav || !resolved || !findMainEl(doc)) { win.location?.reload?.(); return; }
    void softNavigate(resolved, { isPopstate: true, savedScrollY: Number(state.scrollY) || 0 });
  });

  async function solveAltchaChallenge(issued) {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle || typeof subtle.importKey !== "function" || typeof subtle.deriveBits !== "function") throw new Error("WebCrypto PBKDF2 unavailable");
    const chObj = issued && typeof issued === "object" ? issued.challenge : null;
    const params = chObj && typeof chObj === "object" ? chObj.parameters : null;
    if (
      !params || typeof params !== "object" || typeof chObj.signature !== "string" || !/^[0-9a-fA-F]{64,128}$/.test(chObj.signature) ||
      params.algorithm !== "PBKDF2/SHA-256" || !Number.isInteger(params.cost) || params.cost < 1 || params.cost > 20000 ||
      params.keyLength !== 32 || typeof params.keyPrefix !== "string" || params.keyPrefix.length < 1 || params.keyPrefix.length > 32 || !/^[0-9a-fA-F]+$/.test(params.keyPrefix)
    ) throw new Error("invalid PoW challenge parameters");

    const nonceBytes = hexToBytes16(params.nonce), saltBytes = hexToBytes16(params.salt), keyPrefix = params.keyPrefix.toLowerCase();
    const pwBuf = new Uint8Array(20), pwView = new DataView(pwBuf.buffer), deadlineMs = Date.now() + 10000;
    pwBuf.set(nonceBytes, 0);
    for (let counter = 1; counter <= 50000; counter += 1) {
      if ((counter & 7) === 1 && Date.now() > deadlineMs) throw new Error("PoW challenge timed out");
      pwView.setUint32(16, counter, false);
      const key = await subtle.importKey("raw", pwBuf, { name: "PBKDF2" }, false, ["deriveBits"]);
      const hex = bytesToHex(new Uint8Array(await subtle.deriveBits({ name: "PBKDF2", salt: saltBytes, iterations: params.cost, hash: "SHA-256" }, key, 256)));
      if (hex.startsWith(keyPrefix)) return { challenge: chObj, solution: { counter, derivedKey: hex } };
    }
    throw new Error("PoW challenge could not be solved within bounds");
  }

  async function fetchAndSolvePow(scope, actionKey) {
    if (!globalThis.crypto || !globalThis.crypto.subtle) throw new Error("WebCrypto unavailable");
    const chResp = await ds.fetchSameOrigin("/api/v1/store/pow/challenge" + storeQuery({ scope, action_key: actionKey }));
    if (!chResp.ok) throw new Error("PoW challenge unavailable");
    const ch = await chResp.json();
    if (!ch || typeof ch.session_nonce !== "string" || !ch.session_nonce) throw new Error("missing PoW session nonce");
    const pow = await solveAltchaChallenge(ch);
    return { sessionNonce: ch.session_nonce, powPayloadB64: btoa(JSON.stringify(pow)), requireQueueToken: Boolean(ch.require_queue_token) };
  }

  const postJson = (path, body) => ds.fetchSameOrigin(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

  async function mutateCart(payload, fallbackError) {
    cartMutationsInFlight += 1;
    try {
      const resp = await postJson("/api/v1/store/cart/items" + storeQuery(), payload);
      if (!resp.ok) { showToastMessage(await extractErrorMessage(resp, fallbackError), true); return false; }
      const body = await resp.json().catch(() => ({})), nextVer = Number(body.cart_version) || 0;
      syncCartVersion(nextVer > 0 ? nextVer : cartVersion + 1);
      bufferedCartResync = false;
      await refreshCartDrawer(true, body);
      cartMutationRefreshed = true;
      if (cartChannel) cartChannel.postMessage({ type: "cart_updated", cart_version: cartVersion });
      return true;
    } catch {
      showToastMessage(tl("cart_network_error", "Network error while updating your bag."), true);
      return false;
    } finally {
      cartMutationsInFlight = Math.max(0, cartMutationsInFlight - 1);
      if (cartMutationsInFlight === 0) {
        const nextVer = bufferedCartVersion, needResync = bufferedCartResync, didRefresh = cartMutationRefreshed;
        bufferedCartVersion = 0; bufferedCartResync = false; cartMutationRefreshed = false;
        if (needResync || nextVer > cartVersion) handleIncomingLiveEvent("cart", needResync ? { kind: "resync_required" } : { cart_version: nextVer });
        else if (didRefresh && pendingCartRefresh) { pendingCartRefresh = false; if (!toastTimer) updateToastVisibility(); }
      }
    }
  }

  doc.addEventListener("click", async (ev) => {
    const target = ev.target;
    if (!target || typeof target.closest !== "function") return;

    if (target.closest("#sovret-live-refresh-btn")) { ev.preventDefault(); await applyInPlaceRefresh(pendingStoreRefresh, pendingCartRefresh, false); return; }
    if (target.closest("#sovret-cart-backdrop, [data-sovret-cart-close]")) { ev.preventDefault(); setCartDrawerOpen(false); return; }

    if (target.closest("[data-sovret-cart-toggle]")) {
      ev.preventDefault();
      const drawer = byId("sovret-cart-drawer");
      if (drawer) {
        const isOpen = drawer.getAttribute("data-open") === "true" && !drawer.hidden;
        if (!isOpen) setMobileNavOpen(false);
        setCartDrawerOpen(!isOpen);
      }
      return;
    }

    if (target.closest("[data-sovret-menu-toggle]")) {
      ev.preventDefault();
      const nav = byId("sovret-mobile-nav");
      if (nav) {
        const isOpen = !nav.hidden && nav.getAttribute("data-open") === "true";
        if (!isOpen) setCartDrawerOpen(false);
        setMobileNavOpen(!isOpen);
      }
      return;
    }

    if (target.closest("[data-sovret-color-mode-toggle]")) {
      ev.preventDefault();
      if ((root.dataset.colorMode || root.getAttribute("data-color-mode") || "") === "dark_only") return;
      const next = resolveEffectiveColorMode() === "dark" ? "light" : "dark";
      root.dataset.colorMode = next;
      try { if (win.localStorage) win.localStorage.setItem("sovret_color_mode", next); } catch {}
      syncColorModeButtons();
      return;
    }

    const thumbBtn = target.closest("[data-sovret-gallery-thumb]");
    if (thumbBtn) {
      ev.preventDefault();
      const ic = thumbBtn.querySelector("img");
      swapPdpMainImage(
        thumbBtn.getAttribute("data-src") || thumbBtn.getAttribute("data-image-src") || (ic && ic.getAttribute("src")) || "",
        thumbBtn.getAttribute("data-alt") || thumbBtn.getAttribute("data-image-alt") || (ic && ic.getAttribute("alt")) || "",
        thumbBtn,
      );
      for (const el of doc.querySelectorAll("[data-sovret-gallery-thumb]")) {
        if (el === thumbBtn) el.setAttribute("aria-current", "true"); else el.removeAttribute("aria-current");
      }
      return;
    }

    const variantBtn = target.closest("[data-sovret-variant-btn]");
    if (variantBtn) { ev.preventDefault(); selectPdpVariant(variantBtn); return; }

    const qtyBtn = target.closest("[data-sovret-qty-step]");
    if (qtyBtn) {
      ev.preventDefault();
      const step = Number.parseInt(qtyBtn.getAttribute("data-sovret-qty-step") || "0", 10);
      const wrap = qtyBtn.closest("[data-sovret-qty-wrap]"), input = wrap && wrap.querySelector("input[type='number']");
      if (input) {
        const cur = Number.parseInt(input.value || "1", 10) || 1, min = Number.parseInt(input.min || "1", 10) || 1, max = Number.parseInt(input.max || "99", 10) || 99;
        input.value = String(Math.max(min, Math.min(max, cur + step)));
      }
      return;
    }

    const cartLineCtrl = target.closest("[data-sovret-cart-inc], [data-sovret-cart-dec], [data-sovret-cart-remove]");
    if (cartLineCtrl) {
      ev.preventDefault();
      if (cartLineCtrl.disabled) return;
      const drawer = byId("sovret-cart-drawer");
      if (!drawer) return;
      const ownLine = cartLineCtrl.closest("[data-sovret-cart-line]");
      const targetVid = cartLineCtrl.getAttribute("data-variant-id") || (ownLine && ownLine.getAttribute("data-variant-id")) || "";
      if (!targetVid) return;
      const updatedLines = [];
      for (const lineEl of drawer.querySelectorAll("[data-sovret-cart-line]")) {
        const vid = lineEl.getAttribute("data-variant-id");
        if (!vid) continue;
        let qty = Math.max(0, Number.parseInt(lineEl.getAttribute("data-qty") || "0", 10) || 0);
        if (vid === targetVid) qty = cartLineCtrl.hasAttribute("data-sovret-cart-inc") ? Math.min(99, qty + 1) : cartLineCtrl.hasAttribute("data-sovret-cart-dec") ? Math.max(0, qty - 1) : 0;
        if (qty > 0) updatedLines.push({ variant_id: vid, quantity: qty });
      }
      cartLineCtrl.disabled = true;
      try { await mutateCart({ mode: "set", lines: updatedLines }, tl("cart_update_error", "Could not update your bag.")); }
      finally { cartLineCtrl.disabled = false; }
      return;
    }

    const addBtn = target.closest("[data-sovret-add-to-cart]");
    if (addBtn) {
      ev.preventDefault();
      if (addBtn.disabled) return;
      const variantId = addBtn.getAttribute("data-variant-id");
      if (!variantId) return;
      const form = addBtn.closest("form"), qtyInput = form && form.querySelector("input[name='quantity']");
      const quantity = Math.max(1, Number.parseInt(qtyInput ? qtyInput.value : "1", 10) || 1);
      addBtn.disabled = true;
      try { await mutateCart({ mode: "add", lines: [{ variant_id: variantId, quantity }] }, tl("cart_add_error", "Could not add item to your bag.")); }
      finally { addBtn.disabled = false; }
      return;
    }

    const actionBtn = target.closest("[data-sovret-workflow-action]");
    if (actionBtn && actionBtn.tagName === "BUTTON" && !actionBtn.closest("form[data-sovret-workflow-form]")) {
      ev.preventDefault();
      const actionKey = actionBtn.getAttribute("data-sovret-workflow-action"), statusEl = byId("sovret-action-status-" + actionKey);
      if (!actionKey) return;
      actionBtn.disabled = true;
      try {
        const { sessionNonce, powPayloadB64 } = await fetchAndSolvePow("action", actionKey);
        const resp = await postJson("/api/v1/store/actions/" + encodeURIComponent(actionKey) + storeQuery(), { pow_session_nonce: sessionNonce, pow_payload_b64: powPayloadB64, payload: {} });
        if (statusEl) statusEl.textContent = resp.ok ? tl("action_submitted", "Request submitted.") : tl("action_error", "Could not submit action.");
      } catch {
        if (statusEl) statusEl.textContent = tl("action_failed", "Action failed. Please try again.");
      } finally { actionBtn.disabled = false; }
      return;
    }

    const vatBtn = target.closest("[data-sovret-ex-vat-toggle]");
    if (vatBtn) {
      ev.preventDefault();
      const nextMode = root.dataset.priceMode === "inc-vat" ? "ex-vat" : "inc-vat";
      root.dataset.priceMode = nextMode;
      try { if (win.sessionStorage) win.sessionStorage.setItem("sovret_b2b_price_mode", nextMode); } catch {}
      for (const b of doc.querySelectorAll("[data-sovret-ex-vat-toggle]")) {
        const isEx = nextMode === "ex-vat", stAttr = (b.dataset.labelStyle || "").trim().toLowerCase();
        const isFull = stAttr === "full" || (stAttr !== "short" && b.textContent.includes(":"));
        b.setAttribute("aria-pressed", String(isEx));
        b.textContent = isFull
          ? (isEx ? tl("prices_ex_vat", "Prices: Ex-VAT") : tl("prices_inc_vat", "Prices: Inc-VAT"))
          : (isEx ? tl("ex_vat", "Ex-VAT") : tl("inc_vat", "Inc-VAT"));
      }
      return;
    }

    const addQuotedBtn = target.closest("[data-sovret-b2b-add-quoted]");
    if (addQuotedBtn) {
      ev.preventDefault();
      let lines = [];
      try { lines = JSON.parse(addQuotedBtn.dataset.quotedLinesJson || "[]"); } catch {}
      if (!Array.isArray(lines) || !lines.length) return;
      addQuotedBtn.disabled = true;
      try { await mutateCart({ mode: "add", lines }, tl("b2b_add_quoted_error", "Could not add quoted items to your bag.")); }
      finally { addQuotedBtn.disabled = false; }
      return;
    }

    const approveBtn = target.closest("[data-sovret-b2b-approve-btn]");
    if (approveBtn) {
      ev.preventDefault();
      const orderId = String(approveBtn.dataset.orderId || "").trim();
      if (!orderId) return;
      const statusEl = doc.querySelector("[data-sovret-b2b-approve-status]");
      approveBtn.disabled = true;
      if (statusEl) statusEl.textContent = tl("b2b_approving", "Approving company order...");
      try {
        const resp = await postJson("/api/v1/store/b2b/orders/" + encodeURIComponent(orderId) + "/approve" + storeQuery(), {});
        const data = await resp.json().catch(() => ({}));
        if (resp.ok) {
          const badge = doc.querySelector('[data-b2b-order-status="' + CSS.escape(orderId) + '"]');
          const stKey = String(data.status || "approved").trim().toLowerCase();
          if (badge) badge.textContent = t("portal.status." + stKey, String(data.status || "approved"));
          approveBtn.textContent = tl("b2b_approved", "Approved");
          if (statusEl) statusEl.textContent = tl("b2b_order_approved", "Order approved.");
        } else {
          approveBtn.disabled = false;
          if (statusEl) statusEl.textContent = extractApiError(data, tl("b2b_approve_error", "Could not approve order."));
        }
      } catch {
        approveBtn.disabled = false;
        if (statusEl) statusEl.textContent = tl("b2b_approve_unavailable", "Could not approve order right now.");
      }
      return;
    }

    const dropdown = byId("sovret-search-dropdown");
    if (dropdown && !dropdown.hidden && !target.closest("#sovret-search-dropdown") && !target.closest("[data-sovret-instant-search]")) dropdown.hidden = true;

    const navLink = target.closest("a[href]");
    if (!currentDocRequiresHardNav() && navLink && !ev.defaultPrevented && ev.button === 0 && !ev.metaKey && !ev.ctrlKey && !ev.shiftKey && !ev.altKey && win.history && typeof win.history.pushState === "function" && findMainEl(doc)) {
      const rawHref = navLink.getAttribute("href");
      if (isSoftNavEligible(rawHref, navLink)) {
        const resolved = resolveSoftNavUrl(rawHref, navLink);
        if (resolved && !isHardNavMarked(resolved.pathname + resolved.search)) {
          ev.preventDefault();
          cancelHoverPrefetch();
          if (navLink.closest("#sovret-cart-drawer, #sovret-mobile-nav, #sovret-search-dropdown")) closeOverlaysForNav();
          void softNavigate(resolved, { isPopstate: false });
        }
      }
    }
  });

  doc.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") closeOverlaysForNav();
  });

  doc.addEventListener("submit", async (ev) => {
    const wfForm = ev.target.closest("form[data-sovret-workflow-form]");
    if (wfForm) {
      ev.preventDefault();
      const actionKey = wfForm.getAttribute("data-sovret-workflow-form");
      if (!actionKey) return;
      const statusEl = wfForm.querySelector("[data-sovret-form-status]"), submitBtn = wfForm.querySelector("button[type='submit']"), payload = {};
      for (const [k, v] of new FormData(wfForm).entries()) payload[k] = typeof v === "string" ? v.trim() : "";
      if (submitBtn) submitBtn.disabled = true;
      if (statusEl) statusEl.textContent = tl("verifying", "Verifying...");
      try {
        const { sessionNonce, powPayloadB64 } = await fetchAndSolvePow("action", actionKey);
        const resp = await postJson("/api/v1/store/actions/" + encodeURIComponent(actionKey) + storeQuery(), { pow_session_nonce: sessionNonce, pow_payload_b64: powPayloadB64, payload });
        if (resp.ok) { wfForm.reset(); wfForm.removeAttribute("data-sovret-dirty"); if (statusEl) statusEl.textContent = tl("submitted_ok", "Submitted successfully."); }
        else if (statusEl) statusEl.textContent = tl("submission_rejected", "Submission rejected. Please check fields.");
      } catch {
        if (statusEl) statusEl.textContent = tl("submission_error", "Could not complete submission.");
      } finally { if (submitBtn) submitBtn.disabled = false; }
      return;
    }

    const wlForm = ev.target.closest("form[data-sovret-waitlist-form]");
    if (wlForm) {
      ev.preventDefault();
      const fd = new FormData(wlForm), vid = String(fd.get("variant_id") || wlForm.dataset.variantId || "").trim();
      if (!vid) return;
      const wlFail = tl("waitlist_failed", "Waitlist failed.");
      try {
        const { sessionNonce, powPayloadB64 } = await fetchAndSolvePow("waitlist");
        const email = String(fd.get("email") || "").trim(), curLang = getLang();
        const r = await postJson("/api/v1/store/waitlist" + storeQuery(), {
          variant_id: vid, pow_session_nonce: sessionNonce, pow_payload_b64: powPayloadB64,
          ...(email ? { email } : {}), ...(curLang ? { locale: curLang } : {}),
        });
        if (r.ok) wlForm.reset();
        showToastMessage(r.ok ? tl("waitlist_joined", "Joined waitlist.") : await extractErrorMessage(r, wlFail), !r.ok);
      } catch { showToastMessage(wlFail, true); }
      return;
    }

    const revForm = ev.target.closest("form[data-sovret-review-form]");
    if (revForm) {
      ev.preventDefault();
      const statusEl = revForm.querySelector("[data-sovret-review-status]"), submitBtn = revForm.querySelector("button[type='submit']");
      const fd = new FormData(revForm), f = (k) => String(fd.get(k) || "").trim();
      const tokenWire = f("token_wire"), rating = Number.parseInt(f("rating") || "5", 10), displayAlias = f("display_alias"), title = f("title"), body = f("body");
      if (!tokenWire || !displayAlias || !title || !body) { if (statusEl) statusEl.textContent = tl("review_fill_fields", "Please fill in all review fields."); return; }
      if (submitBtn) submitBtn.disabled = true;
      if (statusEl) statusEl.textContent = tl("review_submitting", "Submitting verified review...");
      try {
        const resp = await postJson("/api/v1/store/reviews" + storeQuery(), { token_wire: tokenWire, rating: Number.isFinite(rating) ? Math.min(5, Math.max(1, rating)) : 5, display_alias: displayAlias, title, body });
        const data = await resp.json().catch(() => ({}));
        if (resp.ok) { revForm.reset(); if (statusEl) statusEl.textContent = tl("review_published", "Verified review published. Reload to view."); }
        else if (statusEl) statusEl.textContent = extractApiError(data, tl("review_token_error", "Could not verify review token."));
      } catch { if (statusEl) statusEl.textContent = tl("review_error", "Could not submit review right now."); }
      finally { if (submitBtn) submitBtn.disabled = false; }
      return;
    }

    const b2bForm = ev.target.closest("form[data-sovret-b2b-quick-order-form]");
    if (b2bForm) {
      ev.preventDefault();
      const statusEl = b2bForm.querySelector("[data-sovret-b2b-quote-status]"), addBtn = b2bForm.querySelector("[data-sovret-b2b-add-quoted]");
      const submitBtn = b2bForm.querySelector("button[type='submit']"), resultEl = b2bForm.parentElement && b2bForm.parentElement.querySelector("[data-sovret-b2b-quote-result]");
      const lines = [];
      for (const rawLine of String(new FormData(b2bForm).get("sku_lines") || "").split(/\r?\n/)) {
        const parts = rawLine.trim().split(/[\s,;]+/).filter(Boolean), qty = Number.parseInt(parts[1] || "1", 10);
        if (parts[0] && Number.isFinite(qty) && qty > 0) lines.push({ sku: parts[0], quantity: qty });
      }
      if (!lines.length) { if (statusEl) statusEl.textContent = tl("b2b_enter_sku", "Enter at least one SKU and quantity."); return; }
      if (submitBtn) submitBtn.disabled = true;
      if (statusEl) statusEl.textContent = tl("b2b_quoting", "Quoting contract prices...");
      try {
        const resp = await postJson("/api/v1/store/b2b/quick-order/quote" + storeQuery(), { lines }), data = await resp.json().catch(() => ({}));
        if (!resp.ok) { if (statusEl) statusEl.textContent = extractApiError(data, tl("b2b_quote_error", "Could not quote contract prices.")); return; }
        const quotedLines = Array.isArray(data.lines) ? data.lines : [], ccy = String(data.currency || "EUR");
        if (resultEl) {
          resultEl.replaceChildren(
            mkEl("p", { class: "sv-mono" },
              tl("b2b_subtotal_ex_vat", "Subtotal (ex-VAT): {amount}", { amount: formatMoney(data.subtotal_ex_vat_minor || 0, ccy) }) +
                (Number(data.total_savings_vs_retail_minor) > 0 ? tl("b2b_contract_savings", " \u00b7 Contract savings: {amount}", { amount: formatMoney(data.total_savings_vs_retail_minor, ccy) }) : "")),
          );
          resultEl.hidden = false;
        }
        if (addBtn) {
          addBtn.dataset.quotedLinesJson = JSON.stringify(quotedLines.filter((l) => l.variant_id && Number(l.quantity) > 0).map((l) => ({ variant_id: l.variant_id, quantity: Number(l.quantity) })));
          addBtn.hidden = !quotedLines.length;
        }
        if (statusEl) statusEl.textContent = tl("b2b_quoted_lines", "Quoted {count} line(s).", { count: quotedLines.length });
      } catch { if (statusEl) statusEl.textContent = tl("b2b_quote_unreachable", "Could not reach B2B quote service."); }
      finally { if (submitBtn) submitBtn.disabled = false; }
    }
  });

  doc.addEventListener("change", (ev) => {
    const locSel = ev.target && ev.target.closest ? ev.target.closest("[data-sovret-locale-switcher]") : null;
    if (!locSel) return;
    const nextHref = safeStorePath(locSel.value);
    if (nextHref) win.location.assign(nextHref);
  });

  doc.addEventListener("input", (ev) => {
    const form = ev.target.closest("form");
    if (form && (form.hasAttribute("data-sovret-workflow-form") || form.id === "sovret-checkout-form")) form.setAttribute("data-sovret-dirty", "true");
    const searchInput = ev.target.closest("[data-sovret-instant-search]"), dropdown = byId("sovret-search-dropdown");
    if (!searchInput || !dropdown) return;
    if (searchTimer) win.clearTimeout(searchTimer);
    const term = searchInput.value.trim();
    if (term.length < 2) { dropdown.hidden = true; dropdown.replaceChildren(); return; }
    searchTimer = win.setTimeout(async () => {
      try {
        const sp = { q: term, limit: 6, submit: "0" }, curLang = getLang(), activeCurrency = new URLSearchParams(win.location.search || "").get("currency");
        if (curLang) sp.locale = curLang;
        if (activeCurrency) sp.currency = activeCurrency;
        const resp = await ds.fetchSameOrigin("/api/v1/store/search" + storeQuery(sp));
        if (!resp.ok) return;
        const data = await resp.json(), hits = Array.isArray(data.hits) ? data.hits : [];
        dropdown.replaceChildren();
        if (!hits.length) { dropdown.appendChild(mkEl("div", { class: "sovret-search-empty" }, tl("search_no_matches", "No matches found"))); dropdown.hidden = false; return; }
        if (data.rescued_by_jev) dropdown.appendChild(mkEl("div", { class: "sovret-search-empty" }, tl("search_closest_matches", "Showing closest matches")));
        for (const hit of hits) {
          const a = mkEl("a", { class: "sovret-search-hit", href: withPreviewNavParams(hit.custom_path) });
          const picObj = hit.primary_image && typeof hit.primary_image === "object" ? hit.primary_image : null;
          const imgUrl = safeMediaPath((picObj && (picObj.fallback_url || picObj.url)) || hit.primary_image_url);
          if (imgUrl) {
            const jxlUrl = safeMediaPath(picObj && picObj.jxl_url), avifUrl = safeMediaPath(picObj && picObj.avif_url);
            const img = mkEl("img", { class: "sovret-search-thumb", src: imgUrl, alt: "", width: 40, height: 40, loading: "lazy" });
            if (jxlUrl || avifUrl) {
              const pic = mkEl("picture");
              if (jxlUrl) pic.appendChild(mkEl("source", { type: "image/jxl", srcset: jxlUrl }));
              if (avifUrl) pic.appendChild(mkEl("source", { type: "image/avif", srcset: avifUrl }));
              pic.appendChild(img);
              a.appendChild(pic);
            } else a.appendChild(img);
          }
          const meta = mkEl("span", { class: "sovret-search-meta" });
          meta.appendChild(mkEl("span", { class: "sovret-search-title" }, pickI18n(hit.title_i18n, hit.title || tl("product_fallback", "Product"))));
          if (hit.brand) meta.appendChild(mkEl("span", { class: "sovret-search-brand" }, hit.brand));
          a.append(meta, mkEl("span", { class: "sovret-search-price" }, hit.min_price_minor != null ? formatMoney(hit.min_price_minor, hit.currency || "EUR") : ""));
          dropdown.appendChild(a);
        }
        dropdown.hidden = false;
      } catch {}
    }, 140);
  });

  function tickCountdowns() {
    const nodes = doc.querySelectorAll("[data-sovret-countdown]");
    if (!nodes.length) return;
    const now = Date.now();
    for (const el of nodes) {
      const targetMs = Date.parse(el.getAttribute("data-sovret-countdown") || "");
      if (!Number.isFinite(targetMs)) continue;
      const diffSec = Math.max(0, Math.floor((targetMs - now) / 1000));
      if (diffSec === 0) el.textContent = tl("countdown_live", "Live now");
      else {
        const d = Math.floor(diffSec / 86400), h = Math.floor((diffSec % 86400) / 3600), m = Math.floor((diffSec % 3600) / 60), s = diffSec % 60;
        el.textContent = reducedMotion() ? tl("countdown_fmt_reduced", "{d}d {h}h {m}m", { d, h, m }) : tl("countdown_fmt", "{d}d {h}h {m}m {s}s", { d, h, m, s });
      }
    }
  }
  let countdownTimer = null;

  function initCountdowns() {
    if (countdownTimer !== null) { if (typeof win.clearInterval === "function") win.clearInterval(countdownTimer); countdownTimer = null; }
    if (doc.querySelector("[data-sovret-countdown]")) { tickCountdowns(); countdownTimer = win.setInterval(tickCountdowns, reducedMotion() ? 60000 : 1000); }
  }
  const scrubLoc = (ho) => {
    let u;
    try { u = new URL(currentHref()); } catch { return; }
    const h = u.hash || "", nh = stripSecHash(h);
    const fTok = new URLSearchParams(h.slice(1)).get("review_token"), qTok = u.searchParams.get("review_token");
    if (nh === h && qTok === null) return;
    if (/(?:^#|&)k=/i.test(h)) {
      root.dataset.requiresFullNav = "1";
      if (ho && doc.querySelector("[data-sovret-private-unlock]")) vipFrag = h;
    }
    u.searchParams.delete("review_token");
    const tok = String(fTok || qTok || "").trim();
    if (tok && tok.length <= 512 && !/[\u0000-\u001f\u007f]/.test(tok)) {
      root.dataset.requiresFullNav = "1";
      const inp = byId("sv-rev-token");
      if (inp) {
        if (fTok || !inp.value) inp.value = tok;
        const det = inp.closest && inp.closest("details");
        if (det) det.open = true;
      }
    }
    if (win.history && win.history.replaceState) { try { win.history.replaceState(null, "", u.pathname + u.search + nh); } catch {} }
  };
  scrubLoc(true);
  if (win.addEventListener) win.addEventListener("hashchange", () => scrubLoc(false));
  initCountdowns();

  window.SovretLive = Object.freeze({
    solveAltchaChallenge,
    fetchAndSolvePow,
    safeStorePath,
    formatMoney,
    isSoftNavEligible,
    readCustomerCsrfCookie,
    customerCsrfHeaders,
    consumeVipFragment,
  });

  connectLiveSocket();
})();

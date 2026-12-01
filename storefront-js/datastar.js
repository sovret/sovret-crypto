/* Sovret Minimal Declarative Hypermedia & Safe DOM Morpher (datastar.js)
 * Public AGPL-3.0 auditable client runtime (ADR-032).
 * Zero eval / zero new Function (strict CSP `script-src 'self'`).
 */
(() => {
  "use strict";

  // Synchronously apply persisted color-mode before <style> evaluation / first paint (zero FOUC).
  try {
    const htmlEl = typeof document !== "undefined" ? document.documentElement : null;
    if (htmlEl && typeof htmlEl.getAttribute === "function") {
      const initialMode = htmlEl.getAttribute("data-color-mode") || "";
      if (initialMode !== "dark_only" && typeof window !== "undefined" && window.localStorage) {
        const savedMode = window.localStorage.getItem("sovret_color_mode");
        if (savedMode === "dark" || savedMode === "light") {
          htmlEl.setAttribute("data-color-mode", savedMode);
          if (typeof document.querySelector === "function") {
            const meta = document.querySelector('meta[name="color-scheme"]');
            if (meta && typeof meta.setAttribute === "function") {
              meta.setAttribute("content", savedMode);
            }
          }
        }
      }
    }
  } catch {}

  const XHTML_NS = "http://www.w3.org/1999/xhtml";

  function protoGetter(proto, prop) {
    let cur = proto;
    while (cur) {
      const desc = Object.getOwnPropertyDescriptor(cur, prop);
      if (desc && typeof desc.get === "function") return desc.get;
      cur = Object.getPrototypeOf(cur);
    }
    return null;
  }

  function protoSetter(proto, prop) {
    let cur = proto;
    while (cur) {
      const desc = Object.getOwnPropertyDescriptor(cur, prop);
      if (desc && typeof desc.set === "function") return desc.set;
      cur = Object.getPrototypeOf(cur);
    }
    return null;
  }

  const elTagNameGet = protoGetter(Element.prototype, "tagName");
  const elNamespaceGet = protoGetter(Element.prototype, "namespaceURI");
  const elAttributesGet = protoGetter(Element.prototype, "attributes");
  const elIdGet = protoGetter(Element.prototype, "id");
  const elChildrenGet = protoGetter(Element.prototype, "children");
  const elGetAttribute = Element.prototype.getAttribute;
  const elSetAttribute = Element.prototype.setAttribute;
  const elHasAttribute = Element.prototype.hasAttribute;
  const elRemoveAttribute = Element.prototype.removeAttribute;
  const elRemove = Element.prototype.remove;
  const elReplaceWith = Element.prototype.replaceWith;

  const nodeTypeGet = protoGetter(Node.prototype, "nodeType");
  const childNodesGet = protoGetter(Node.prototype, "childNodes");
  const firstChildGet = protoGetter(Node.prototype, "firstChild");
  const nextSiblingGet = protoGetter(Node.prototype, "nextSibling");
  const textContentGet = protoGetter(Node.prototype, "textContent");
  const textContentSet = protoSetter(Node.prototype, "textContent");
  const nodeInsertBefore = Node.prototype.insertBefore;
  const nodeRemoveChild = Node.prototype.removeChild;

  const attrNameGet = typeof Attr !== "undefined" ? protoGetter(Attr.prototype, "name") : null;
  const attrValueGet = typeof Attr !== "undefined" ? protoGetter(Attr.prototype, "value") : null;

  const getTag = (el) => String(elTagNameGet ? elTagNameGet.call(el) : el.tagName).toUpperCase();
  const getNs = (el) => (elNamespaceGet ? elNamespaceGet.call(el) : el.namespaceURI);
  const getAttrs = (el) => Array.from(elAttributesGet ? elAttributesGet.call(el) : el.attributes);
  const getAttrName = (a) => (attrNameGet ? attrNameGet.call(a) : a.name);
  const getAttrVal = (a) => (attrValueGet ? attrValueGet.call(a) : a.value);
  const getId = (el) => (elIdGet ? elIdGet.call(el) : el.id);
  const getChildren = (el) => Array.from(elChildrenGet ? elChildrenGet.call(el) : el.children);
  const getChildNodes = (n) => Array.from(childNodesGet ? childNodesGet.call(n) : n.childNodes);
  const getFirstChild = (n) => (firstChildGet ? firstChildGet.call(n) : n.firstChild);
  const getNextSibling = (n) => (nextSiblingGet ? nextSiblingGet.call(n) : n.nextSibling);
  const getNodeType = (n) => (nodeTypeGet ? nodeTypeGet.call(n) : n.nodeType);
  const getText = (n) => (textContentGet ? textContentGet.call(n) : n.textContent);
  const setText = (n, v) => {
    if (textContentSet) textContentSet.call(n, v);
    else n.textContent = v;
  };

  const BLOCKED_TAGS = new Set([
    "SCRIPT",
    "IFRAME",
    "OBJECT",
    "EMBED",
    "APPLET",
    "SVG",
    "MATH",
    "BASE",
    "META",
    "LINK",
    "NOSCRIPT",
    "STYLE",
    "TEMPLATE",
    "FRAME",
    "FRAMESET",
    "PORTAL",
    "NOEMBED",
    "NOFRAMES",
    "XMP",
    "PLAINTEXT",
  ]);

  const URI_ATTRS = new Set([
    "href",
    "src",
    "action",
    "formaction",
    "poster",
    "data",
    "srcset",
    "imagesrcset",
    "ping",
    "xlink:href",
    "background",
  ]);

  function isSafeUri(val) {
    const norm = String(val ?? "").replace(/[\u0000-\u0020\u007f]+/g, "");
    if (!norm) return true;
    if (norm.includes("\\")) return false;
    const lower = norm.toLowerCase();
    if (
      lower.startsWith("https://") ||
      lower.startsWith("http://") ||
      lower.startsWith("mailto:") ||
      lower.startsWith("#") ||
      lower.startsWith("?")
    ) {
      return true;
    }
    if (lower.startsWith("/")) {
      return !lower.startsWith("//");
    }
    const colonIdx = lower.indexOf(":");
    if (colonIdx === -1) return true;
    const slashIdx = lower.search(/[/?#]/);
    return slashIdx !== -1 && slashIdx < colonIdx;
  }

  function isSafeUriAttr(name, val) {
    const raw = String(val ?? "");
    if (name === "srcset" || name === "imagesrcset") {
      const parts = raw.split(",");
      for (const part of parts) {
        const trimmed = part.replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, "");
        if (!trimmed) return false;
        const urlTok = trimmed.split(/[\u0000-\u0020]+/)[0];
        if (!isSafeUri(urlTok)) return false;
      }
      return true;
    }
    if (name === "ping") {
      const tokens = raw.split(/[\u0000-\u0020]+/).filter(Boolean);
      for (const tok of tokens) {
        if (!isSafeUri(tok)) return false;
      }
      return true;
    }
    return isSafeUri(raw);
  }

  function isSafeStyleAttr(val) {
    const raw = String(val ?? "");
    if (raw.includes("\\")) return false;
    const stripped = raw
      .replace(/\/\*[\s\S]*?(?:\*\/|$)/g, "")
      .replace(/[\u0000-\u0020\u007f]+/g, "")
      .toLowerCase();
    return !(
      stripped.includes("url(") ||
      stripped.includes("@import") ||
      stripped.includes("expression(")
    );
  }

  function isBlockedElement(el) {
    return getNs(el) !== XHTML_NS || BLOCKED_TAGS.has(getTag(el));
  }

  function sanitizeElementAttributes(el) {
    for (const attr of getAttrs(el)) {
      const rawName = getAttrName(attr);
      const name = rawName.toLowerCase();
      const val = getAttrVal(attr);
      if (name.startsWith("on") || name === "srcdoc") {
        elRemoveAttribute.call(el, rawName);
      } else if (name === "style" && !isSafeStyleAttr(val)) {
        elRemoveAttribute.call(el, rawName);
      } else if (URI_ATTRS.has(name) && !isSafeUriAttr(name, val)) {
        elRemoveAttribute.call(el, rawName);
      }
    }
  }

  function sanitizeNodeTree(root) {
    if (getNodeType(root) === Node.ELEMENT_NODE) {
      if (isBlockedElement(root)) {
        elRemove.call(root);
        return false;
      }
      sanitizeElementAttributes(root);
    }
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
    const toRemove = [];
    let el = walker.nextNode();
    while (el) {
      if (isBlockedElement(el)) {
        toRemove.push(el);
      } else {
        sanitizeElementAttributes(el);
      }
      el = walker.nextNode();
    }
    for (const bad of toRemove) {
      elRemove.call(bad);
    }
    return true;
  }

  function parseHtmlFragment(html) {
    const parser = new DOMParser();
    const doc = parser.parseFromString(String(html || ""), "text/html");
    sanitizeNodeTree(doc.body);
    return doc.body;
  }

  function syncAttributes(target, source) {
    for (const attr of getAttrs(target)) {
      const name = getAttrName(attr);
      if (!elHasAttribute.call(source, name)) {
        elRemoveAttribute.call(target, name);
      }
    }
    for (const attr of getAttrs(source)) {
      const name = getAttrName(attr);
      const val = getAttrVal(attr);
      if (elGetAttribute.call(target, name) !== val) {
        elSetAttribute.call(target, name, val);
      }
    }
  }

  function morphKeyOf(el) {
    return (
      getId(el) ||
      elGetAttribute.call(el, "data-morph-key") ||
      elGetAttribute.call(el, "data-product-id")
    );
  }

  function morphChildren(target, source) {
    const existingById = new Map();
    for (const child of getChildren(target)) {
      const key = morphKeyOf(child);
      if (key) existingById.set(key, child);
    }

    const nextNodes = getChildNodes(source);
    let cursor = getFirstChild(target);

    for (const incoming of nextNodes) {
      const incomingType = getNodeType(incoming);
      if (incomingType === Node.TEXT_NODE) {
        if (cursor && getNodeType(cursor) === Node.TEXT_NODE) {
          const nextText = getText(incoming);
          if (getText(cursor) !== nextText) {
            setText(cursor, nextText);
          }
          cursor = getNextSibling(cursor);
        } else {
          nodeInsertBefore.call(target, document.createTextNode(getText(incoming) || ""), cursor);
        }
        continue;
      }

      if (incomingType !== Node.ELEMENT_NODE) {
        continue;
      }

      const key = morphKeyOf(incoming);
      let match = key ? existingById.get(key) : null;

      if (
        !match &&
        cursor &&
        getNodeType(cursor) === Node.ELEMENT_NODE &&
        getTag(cursor) === getTag(incoming)
      ) {
        const curKey = morphKeyOf(cursor);
        if (!curKey && !key) {
          match = cursor;
        }
      }

      if (match) {
        if (match !== cursor) {
          nodeInsertBefore.call(target, match, cursor);
        } else {
          cursor = getNextSibling(cursor);
        }
        morphElementClean(match, incoming);
      } else {
        const cloned = document.importNode(incoming, true);
        nodeInsertBefore.call(target, cloned, cursor);
      }
    }

    while (cursor) {
      const next = getNextSibling(cursor);
      nodeRemoveChild.call(target, cursor);
      cursor = next;
    }
  }

  function morphElementClean(target, source) {
    const targetTag = getTag(target);
    if (targetTag !== getTag(source)) {
      elReplaceWith.call(target, document.importNode(source, true));
      return;
    }
    syncAttributes(target, source);
    if (targetTag === "INPUT" || targetTag === "TEXTAREA" || targetTag === "SELECT") {
      if (document.activeElement !== target) {
        if ("value" in source && target.value !== source.value) {
          target.value = source.value;
        }
        if ("checked" in source && target.checked !== source.checked) {
          target.checked = source.checked;
        }
      }
      return;
    }
    morphChildren(target, source);
  }

  function morphElement(target, source) {
    if (!target || !source) return;
    if (getNodeType(target) !== Node.ELEMENT_NODE || getNodeType(source) !== Node.ELEMENT_NODE) {
      return;
    }
    if (!sanitizeNodeTree(source)) return;
    morphElementClean(target, source);
  }

  function morphById(elementId, fragmentHtml) {
    const target = document.getElementById(elementId);
    if (!target) return false;
    const body = parseHtmlFragment(fragmentHtml);
    const incoming = body.querySelector("#" + CSS.escape(elementId)) || body.firstElementChild;
    if (!incoming) return false;
    morphElementClean(target, incoming);
    return true;
  }

  async function fetchSameOrigin(url, options) {
    const origin = window.location.origin;
    if (!origin || origin === "null") {
      throw new Error("opaque origin blocked by Sovret JS-Proof runtime");
    }
    const raw = String(url || "");
    if (!raw || raw.includes("\\")) {
      throw new Error("invalid request URL blocked by Sovret JS-Proof runtime");
    }
    const resolved = new URL(raw, origin);
    if (
      resolved.origin !== origin ||
      (resolved.protocol !== "https:" && resolved.protocol !== "http:") ||
      !resolved.pathname.startsWith("/") ||
      resolved.pathname.startsWith("//")
    ) {
      throw new Error("cross-origin request blocked by Sovret JS-Proof runtime");
    }
    if (options && options.redirect !== undefined && options.redirect !== "error") {
      throw new Error("redirect override blocked by Sovret JS-Proof runtime");
    }
    if (options && options.credentials !== undefined && options.credentials !== "same-origin") {
      throw new Error("credentials override blocked by Sovret JS-Proof runtime");
    }
    return fetch(resolved.href, {
      ...(options || {}),
      credentials: "same-origin",
      redirect: "error",
    });
  }

  window.SovretDatastar = Object.freeze({
    version: "1.0.0",
    morphById,
    morphElement,
    parseHtmlFragment,
    fetchSameOrigin,
  });
})();

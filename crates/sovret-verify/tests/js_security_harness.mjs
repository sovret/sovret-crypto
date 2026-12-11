// Zero-dependency Node.js security test harness for `storefront-js/*`.
// Invoked by `crates/sovret-verify/tests/verify_suite.rs` with `--experimental-vm-modules`.
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import zlib from "node:zlib";

const XHTML_NS = "http://www.w3.org/1999/xhtml";
const SVG_NS = "http://www.w3.org/2000/svg";

// Minimal spec-accurate DOM implementation supporting:
// - Element.prototype / Node.prototype / Attr.prototype descriptor getters
// - HTMLFormElement [LegacyOverrideBuiltIns] DOM clobbering via Proxy
// - TreeWalker(NodeFilter.SHOW_ELEMENT), foreign namespaces, <template>, <style>, selectors, events
function createDomEnvironment({
  url = "https://store.example/checkout",
  opaqueOrigin = false,
  htmlDataset = {},
  enableWebCrypto = true,
  disableScriptSri = false,
  fetchImpl = async () => {
    throw new Error("unexpected fetch");
  },
  wasmFactory = null,
  localStorageMap = new Map(),
  sessionStorageMap = new Map(),
} = {}) {
  class FakeAttr {
    #name;
    #value;
    constructor(name, value) {
      this.#name = String(name);
      this.#value = String(value);
    }
    get name() {
      return this.#name;
    }
    get value() {
      return this.#value;
    }
    set value(v) {
      this.#value = String(v);
    }
  }

  class FakeNode {
    static ELEMENT_NODE = 1;
    static TEXT_NODE = 3;
    static DOCUMENT_FRAGMENT_NODE = 11;
    #nodeType;
    #childNodes = [];
    parentNode = null;
    ownerDocument = null;
    #text = "";

    constructor(nodeType) {
      this.#nodeType = nodeType;
    }
    get nodeType() {
      return this.#nodeType;
    }
    get childNodes() {
      return this.#childNodes.slice();
    }
    get firstChild() {
      return this.#childNodes[0] || null;
    }
    get nextSibling() {
      if (!this.parentNode) return null;
      const siblings = this.parentNode.#childNodes;
      const idx = siblings.indexOf(this);
      return idx >= 0 && idx + 1 < siblings.length ? siblings[idx + 1] : null;
    }
    get textContent() {
      if (this.#nodeType === FakeNode.TEXT_NODE) return this.#text;
      return this.#childNodes.map((c) => c.textContent).join("");
    }
    set textContent(val) {
      if (this.#nodeType === FakeNode.TEXT_NODE) {
        this.#text = String(val ?? "");
        return;
      }
      for (const c of this.#childNodes) c.parentNode = null;
      this.#childNodes = [];
      const str = String(val ?? "");
      if (str) {
        const tn = new FakeText(str);
        tn.ownerDocument = this.ownerDocument;
        tn.parentNode = this;
        this.#childNodes.push(tn);
      }
    }
    appendChild(child) {
      return this.insertBefore(child, null);
    }
    insertBefore(newNode, refNode) {
      if (newNode.parentNode) {
        newNode.parentNode.removeChild(newNode);
      }
      newNode.parentNode = this;
      if (refNode === null || refNode === undefined) {
        this.#childNodes.push(newNode);
      } else {
        const idx = this.#childNodes.indexOf(refNode);
        if (idx === -1) throw new Error("refNode not found");
        this.#childNodes.splice(idx, 0, newNode);
      }
      if (typeof this._onInsert === "function") {
        this._onInsert(newNode);
      }
      return newNode;
    }
    removeChild(child) {
      const idx = this.#childNodes.indexOf(child);
      if (idx === -1) throw new Error("child not found");
      this.#childNodes.splice(idx, 1);
      child.parentNode = null;
      return child;
    }
    replaceChildren(...nodes) {
      for (const c of this.#childNodes) c.parentNode = null;
      this.#childNodes = [];
      for (const n of nodes) this.appendChild(n);
    }
    _rawChildren() {
      return this.#childNodes;
    }
  }

  class FakeText extends FakeNode {
    constructor(text) {
      super(FakeNode.TEXT_NODE);
      this.textContent = text;
    }
  }

  function camelToKebab(prop) {
    return "data-" + prop.replace(/[A-Z]/g, (m) => "-" + m.toLowerCase());
  }
  function kebabToCamel(attr) {
    return attr
      .slice(5)
      .replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
  }

  const elementRealTarget = new WeakMap();
  const unwrapEl = (obj) => elementRealTarget.get(obj) || obj;

  class FakeElement extends FakeNode {
    #tagName;
    #ns;
    #attrs = new Map();
    #listeners = new Map();
    hidden = false;
    disabled = false;
    value = "";
    checked = false;
    download = "";
    onclick = null;

    constructor(tagName, ns = XHTML_NS) {
      super(FakeNode.ELEMENT_NODE);
      this.#tagName = String(tagName).toUpperCase();
      this.#ns = ns;
      this.dataset = new Proxy(
        {},
        {
          get: (_, prop) => {
            if (typeof prop !== "string") return undefined;
            const v = this.#attrs.get(camelToKebab(prop));
            return v ? v.value : undefined;
          },
          set: (_, prop, val) => {
            this.setAttribute(camelToKebab(String(prop)), String(val));
            return true;
          },
          deleteProperty: (_, prop) => {
            this.removeAttribute(camelToKebab(String(prop)));
            return true;
          },
          ownKeys: () => {
            const keys = [];
            for (const k of this.#attrs.keys()) {
              if (k.startsWith("data-")) keys.push(kebabToCamel(k));
            }
            return keys;
          },
          getOwnPropertyDescriptor: (_, prop) => {
            const v = this.#attrs.get(camelToKebab(String(prop)));
            if (!v) return undefined;
            return { enumerable: true, configurable: true, value: v.value };
          },
        },
      );
    }

    get tagName() {
      return unwrapEl(this).#tagName;
    }
    get namespaceURI() {
      return unwrapEl(this).#ns;
    }
    get id() {
      return unwrapEl(this).getAttribute("id") || "";
    }
    set id(v) {
      unwrapEl(this).setAttribute("id", String(v));
    }
    get lang() {
      return unwrapEl(this).getAttribute("lang") || "";
    }
    set lang(v) {
      unwrapEl(this).setAttribute("lang", String(v));
    }
    get dir() {
      return unwrapEl(this).getAttribute("dir") || "";
    }
    set dir(v) {
      unwrapEl(this).setAttribute("dir", String(v));
    }
    get className() {
      return unwrapEl(this).getAttribute("class") || "";
    }
    set className(v) {
      unwrapEl(this).setAttribute("class", String(v));
    }
    get href() {
      return unwrapEl(this).getAttribute("href") || "";
    }
    set href(v) {
      unwrapEl(this).setAttribute("href", String(v));
    }
    get min() {
      return unwrapEl(this).getAttribute("min") || "";
    }
    get max() {
      return unwrapEl(this).getAttribute("max") || "";
    }
    get attributes() {
      return Array.from(unwrapEl(this).#attrs.values());
    }
    get children() {
      return unwrapEl(this)
        ._rawChildren()
        .filter((c) => unwrapEl(c).nodeType === FakeNode.ELEMENT_NODE);
    }
    get firstElementChild() {
      return this.children[0] || null;
    }
    getAttribute(name) {
      const a = unwrapEl(this).#attrs.get(String(name).toLowerCase());
      return a ? a.value : null;
    }
    setAttribute(name, val) {
      const self = unwrapEl(this);
      const lower = String(name).toLowerCase();
      self.#attrs.set(lower, new FakeAttr(name, val));
      if (lower === "value") self.value = String(val);
      if (lower === "hidden") self.hidden = true;
      if (lower === "disabled") self.disabled = true;
      if (lower === "checked") self.checked = true;
    }
    hasAttribute(name) {
      return unwrapEl(this).#attrs.has(String(name).toLowerCase());
    }
    removeAttribute(name) {
      const self = unwrapEl(this);
      const lower = String(name).toLowerCase();
      self.#attrs.delete(lower);
      if (lower === "hidden") self.hidden = false;
      if (lower === "disabled") self.disabled = false;
      if (lower === "checked") self.checked = false;
    }
    remove() {
      const self = unwrapEl(this);
      if (self.parentNode) {
        // Find proxy or self inside parentNode
        for (const ch of self.parentNode._rawChildren()) {
          if (unwrapEl(ch) === self) {
            self.parentNode.removeChild(ch);
            break;
          }
        }
      }
    }
    replaceWith(newNode) {
      const self = unwrapEl(this);
      if (!self.parentNode) return;
      for (const ch of self.parentNode._rawChildren()) {
        if (unwrapEl(ch) === self) {
          self.parentNode.insertBefore(newNode, ch);
          self.parentNode.removeChild(ch);
          break;
        }
      }
    }
    append(...nodes) {
      for (const n of nodes) {
        if (typeof n === "string") {
          const t = new FakeText(n);
          t.ownerDocument = this.ownerDocument;
          this.appendChild(t);
        } else {
          this.appendChild(n);
        }
      }
    }
    reset() {
      for (const inp of this.querySelectorAll("input")) {
        inp.value = "";
      }
    }
    addEventListener(type, fn) {
      const self = unwrapEl(this);
      if (!self.#listeners.has(type)) self.#listeners.set(type, []);
      self.#listeners.get(type).push(fn);
    }
    removeEventListener(type, fn) {
      const self = unwrapEl(this);
      const list = self.#listeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    }
    async dispatchAsync(ev) {
      const self = unwrapEl(this);
      ev.target = ev.target || this;
      const list = (self.#listeners.get(ev.type) || []).slice();
      for (const fn of list) {
        await fn(ev);
      }
      if (ev.type === "click" && typeof self.onclick === "function") {
        await self.onclick(ev);
      }
      if (ev.bubbles && self.parentNode && typeof self.parentNode.dispatchAsync === "function") {
        await self.parentNode.dispatchAsync(ev);
      }
    }
    click() {
      const self = unwrapEl(this);
      if (typeof self.onclick === "function") {
        return self.onclick({ type: "click", target: this, preventDefault() {} });
      }
      const list = (self.#listeners.get("click") || []).slice();
      for (const fn of list) {
        fn({ type: "click", target: this, preventDefault() {} });
      }
      return undefined;
    }
    matches(selector) {
      return matchesSelector(this, selector);
    }
    closest(selector) {
      let cur = this;
      while (cur && unwrapEl(cur).nodeType === FakeNode.ELEMENT_NODE) {
        if (matchesSelector(cur, selector)) return cur;
        cur = unwrapEl(cur).parentNode;
      }
      return null;
    }
    querySelectorAll(selector) {
      const results = [];
      const visit = (node) => {
        for (const ch of unwrapEl(node)._rawChildren()) {
          if (unwrapEl(ch).nodeType === FakeNode.ELEMENT_NODE) {
            if (matchesSelector(ch, selector)) results.push(ch);
            visit(ch);
          }
        }
      };
      visit(this);
      return results;
    }
    querySelector(selector) {
      return this.querySelectorAll(selector)[0] || null;
    }
  }

  function makeElement(tagName, ns = XHTML_NS) {
    const raw = new FakeElement(tagName, ns);
    if (String(tagName).toUpperCase() === "TEMPLATE") {
      raw.content = new FakeElement("DOCUMENT-FRAGMENT", XHTML_NS);
    }
    if (String(tagName).toUpperCase() === "SCRIPT") {
      for (const [prop, attr] of [
        ["type", "type"],
        ["src", "src"],
        ["crossOrigin", "crossorigin"],
      ]) {
        Object.defineProperty(raw, prop, {
          get: () => raw.getAttribute(attr) || "",
          set: (v) => raw.setAttribute(attr, String(v)),
          configurable: true,
        });
      }
      if (!disableScriptSri) {
        Object.defineProperty(raw, "integrity", {
          get: () => raw.getAttribute("integrity") || "",
          set: (v) => raw.setAttribute("integrity", String(v)),
          configurable: true,
        });
      }
    }
    // Emulate HTMLFormElement [LegacyOverrideBuiltIns]: named child inputs shadow instance lookups!
    if (String(tagName).toUpperCase() === "FORM") {
      const proxy = new Proxy(raw, {
        get(target, prop, receiver) {
          if (typeof prop === "string") {
            for (const ch of target.querySelectorAll("input")) {
              if (ch.getAttribute("name") === prop || ch.getAttribute("id") === prop) {
                return ch;
              }
            }
          }
          const val = Reflect.get(target, prop, target);
          return typeof val === "function" ? val.bind(target) : val;
        },
        set(target, prop, value) {
          return Reflect.set(target, prop, value, target);
        },
      });
      elementRealTarget.set(proxy, raw);
      return proxy;
    }
    return raw;
  }

  function matchesSelector(el, selector) {
    for (const part of selector.split(",").map((s) => s.trim())) {
      if (matchesSingle(el, part)) return true;
    }
    return false;
  }

  function matchesSingle(el, sel) {
    const tokens = sel.trim().split(/\s+/);
    if (tokens.length > 1) {
      if (!matchesCompound(el, tokens[tokens.length - 1])) return false;
      let cur = unwrapEl(el).parentNode;
      for (let i = tokens.length - 2; i >= 0; i -= 1) {
        while (cur && unwrapEl(cur).nodeType === FakeNode.ELEMENT_NODE && !matchesCompound(cur, tokens[i])) {
          cur = unwrapEl(cur).parentNode;
        }
        if (!cur || unwrapEl(cur).nodeType !== FakeNode.ELEMENT_NODE) return false;
        cur = unwrapEl(cur).parentNode;
      }
      return true;
    }
    return matchesCompound(el, tokens[0]);
  }

  function matchesCompound(el, compound) {
    let rem = compound;
    const requireChecked = rem.includes(":checked");
    if (requireChecked) rem = rem.replace(/:checked/g, "");
    if (rem.startsWith("#")) {
      const idVal = rem.slice(1).replace(/\\(.)/g, "$1");
      return el.id === idVal && (!requireChecked || Boolean(unwrapEl(el).checked));
    }
    const tagMatch = rem.match(/^[a-zA-Z0-9-]+/);
    if (tagMatch) {
      if (unwrapEl(el).tagName !== tagMatch[0].toUpperCase()) return false;
      rem = rem.slice(tagMatch[0].length);
    }
    const classRe = /\.([a-zA-Z0-9_-]+)/g;
    let cm;
    const withoutAttrs = rem.replace(/\[[^\]]*\]/g, "");
    while ((cm = classRe.exec(withoutAttrs)) !== null) {
      const clsList = (el.getAttribute("class") || "").trim().split(/\s+/).filter(Boolean);
      if (!clsList.includes(cm[1])) return false;
    }
    const attrRe = /\[([a-zA-Z0-9_-]+)(?:(\*?=)(?:"([^"]*)"|'([^']*)'|([^\]]*)))?\]/g;
    let m;
    while ((m = attrRe.exec(rem)) !== null) {
      const attrName = m[1];
      const op = m[2];
      const expected = m[3] ?? m[4] ?? m[5];
      if (op === undefined) {
        if (!el.hasAttribute(attrName)) return false;
      } else if (op === "*=") {
        const actual = el.getAttribute(attrName);
        if (actual === null || !actual.includes(expected)) return false;
      } else if (el.getAttribute(attrName) !== expected) {
        return false;
      }
    }
    if (requireChecked && !unwrapEl(el).checked) return false;
    return true;
  }

  function cloneTree(node, deep) {
    const raw = unwrapEl(node);
    if (raw.nodeType === FakeNode.TEXT_NODE) {
      return new FakeText(raw.textContent);
    }
    const copy = makeElement(raw.tagName, raw.namespaceURI);
    for (const a of raw.attributes) {
      copy.setAttribute(a.name, a.value);
    }
    copy.value = raw.value;
    copy.checked = raw.checked;
    copy.hidden = raw.hidden;
    if (deep) {
      if (raw.tagName === "TEMPLATE" && raw.content) {
        for (const ch of raw.content._rawChildren()) {
          copy.content.appendChild(cloneTree(ch, true));
        }
      }
      for (const ch of raw._rawChildren()) {
        copy.appendChild(cloneTree(ch, true));
      }
    }
    return copy;
  }

  const VOID_TAGS = new Set([
    "AREA",
    "BASE",
    "BR",
    "COL",
    "EMBED",
    "HR",
    "IMG",
    "INPUT",
    "LINK",
    "META",
    "PARAM",
    "SOURCE",
    "TRACK",
    "WBR",
  ]);

  function parseSimpleHtmlInto(bodyEl, html) {
    const stack = [bodyEl];
    const tokenRe = /<!--[\s\S]*?-->|<\/([a-zA-Z0-9:-]+)\s*>|<([a-zA-Z0-9:-]+)((?:\s+[^\s>/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'>]+))?)*)\s*(\/?)>|([^<]+)/g;
    let m;
    while ((m = tokenRe.exec(html)) !== null) {
      if (m[1]) {
        const closeTag = m[1].toUpperCase();
        for (let i = stack.length - 1; i >= 1; i -= 1) {
          if (unwrapEl(stack[i]).tagName === closeTag) {
            stack.length = i;
            break;
          }
        }
      } else if (m[2]) {
        const rawTag = m[2];
        const upper = rawTag.toUpperCase();
        const attrChunk = m[3] || "";
        const selfClose = Boolean(m[4]) || VOID_TAGS.has(upper);
        const parent = stack[stack.length - 1];
        const parentNs = unwrapEl(parent).namespaceURI;
        const ns = upper === "SVG" || parentNs === SVG_NS ? SVG_NS : XHTML_NS;
        const targetContainer = unwrapEl(parent).tagName === "TEMPLATE" ? unwrapEl(parent).content : parent;

        if (upper === "BODY" && stack.length === 1) {
          parseAttrsInto(bodyEl, attrChunk);
          continue;
        }

        const el = makeElement(rawTag, ns);
        parseAttrsInto(el, attrChunk);
        targetContainer.appendChild(el);
        if (!selfClose) {
          stack.push(el);
        }
      } else if (m[5]) {
        const parent = stack[stack.length - 1];
        const targetContainer = unwrapEl(parent).tagName === "TEMPLATE" ? unwrapEl(parent).content : parent;
        targetContainer.appendChild(new FakeText(m[5]));
      }
    }
  }

  function parseAttrsInto(el, chunk) {
    const attrRe = /([^\s>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
    let am;
    while ((am = attrRe.exec(chunk)) !== null) {
      const k = am[1];
      const v = am[2] ?? am[3] ?? am[4] ?? "";
      el.setAttribute(k, v);
    }
  }

  class FakeDocument {
    #listeners = new Map();
    documentElement = makeElement("HTML", XHTML_NS);
    head = makeElement("HEAD", XHTML_NS);
    body = makeElement("BODY", XHTML_NS);
    activeElement = null;
    hidden = false;
    prerendering = false;

    constructor() {
      this.documentElement.ownerDocument = this;
      this.head.ownerDocument = this;
      this.body.ownerDocument = this;
      this.documentElement.appendChild(this.head);
      this.documentElement.appendChild(this.body);
    }
    hasFocus() {
      return true;
    }
    createElement(tag) {
      const el = makeElement(tag, XHTML_NS);
      el.ownerDocument = this;
      return el;
    }
    createElementNS(ns, tag) {
      const el = makeElement(tag, ns);
      el.ownerDocument = this;
      return el;
    }
    createTextNode(t) {
      const tn = new FakeText(t);
      tn.ownerDocument = this;
      return tn;
    }
    importNode(node, deep) {
      return cloneTree(node, deep);
    }
    getElementById(id) {
      if (!id) return null;
      return this.body.querySelector("#" + id) || null;
    }
    querySelectorAll(sel) {
      return this.body.querySelectorAll(sel);
    }
    querySelector(sel) {
      return this.body.querySelector(sel);
    }
    createTreeWalker(root) {
      const elements = [];
      const collect = (node) => {
        for (const ch of unwrapEl(node)._rawChildren()) {
          if (unwrapEl(ch).nodeType === FakeNode.ELEMENT_NODE) {
            elements.push(ch);
            // Spec behavior: TreeWalker does NOT walk into <template>.content!
            collect(ch);
          }
        }
      };
      collect(root);
      let idx = -1;
      return {
        nextNode() {
          idx += 1;
          return idx < elements.length ? elements[idx] : null;
        },
      };
    }
    addEventListener(type, fn) {
      if (!this.#listeners.has(type)) this.#listeners.set(type, []);
      this.#listeners.get(type).push(fn);
    }
    async dispatchAsync(ev) {
      const list = (this.#listeners.get(ev.type) || []).slice();
      for (const fn of list) {
        await fn(ev);
      }
    }
  }

  class FakeDOMParser {
    parseFromString(html) {
      const d = new FakeDocument();
      parseSimpleHtmlInto(d.body, String(html || ""));
      return d;
    }
  }

  class FakeFormData {
    #entries = [];
    constructor(form) {
      if (form) {
        for (const inp of form.querySelectorAll("input")) {
          const n = inp.getAttribute("name");
          if (n) this.#entries.push([n, inp.value || ""]);
        }
      }
    }
    get(name) {
      const hit = this.#entries.find(([k]) => k === name);
      return hit ? hit[1] : null;
    }
    entries() {
      return this.#entries[Symbol.iterator]();
    }
  }

  const document = new FakeDocument();
  document.body.parentNode = document;
  for (const [k, v] of Object.entries(htmlDataset)) {
    document.documentElement.dataset[k] = v;
  }

  const parsedLoc = new URL(url);
  const historyCalls = [];
  const assignedUrls = [];
  const createdDownloads = [];

  const origCreateElement = document.createElement.bind(document);
  document.createElement = (tag) => {
    const el = origCreateElement(tag);
    if (String(tag).toUpperCase() === "A") {
      const origClick = el.click.bind(el);
      el.click = () => {
        createdDownloads.push({ href: el.href, download: el.download });
        return origClick();
      };
    }
    return el;
  };

  const locationObj = {
    protocol: parsedLoc.protocol,
    host: parsedLoc.host,
    hostname: parsedLoc.hostname,
    origin: opaqueOrigin ? "null" : parsedLoc.origin,
    pathname: parsedLoc.pathname,
    search: parsedLoc.search,
    hash: parsedLoc.hash,
    assign(u) {
      assignedUrls.push(u);
    },
  };

  const historyObj = {
    replaceState(state, title, nextUrl) {
      historyCalls.push(String(nextUrl));
      const u = new URL(String(nextUrl), parsedLoc.origin);
      locationObj.pathname = u.pathname;
      locationObj.search = u.search;
      locationObj.hash = u.hash;
    },
    pushState(state, title, nextUrl) {
      historyCalls.push(String(nextUrl));
      const u = new URL(String(nextUrl), parsedLoc.origin);
      locationObj.pathname = u.pathname;
      locationObj.search = u.search;
      locationObj.hash = u.hash;
    },
  };

  const storageObj = {
    getItem(k) {
      return localStorageMap.has(k) ? localStorageMap.get(k) : null;
    },
    setItem(k, v) {
      localStorageMap.set(String(k), String(v));
    },
  };

  const sessionMap = sessionStorageMap;
  const sessionStorageObj = {
    getItem(k) {
      return sessionMap.has(k) ? sessionMap.get(k) : null;
    },
    setItem(k, v) {
      sessionMap.set(String(k), String(v));
    },
    removeItem(k) {
      sessionMap.delete(String(k));
    },
  };

  const windowListeners = new Map();
  const clipboardWrites = [];
  const importCalls = [];
  const scriptLoads = [];
  const moduleMap = new Map();

  function triggerModuleScriptLoad(scriptEl) {
    const src = scriptEl.getAttribute("src") || "";
    const integrity = scriptEl.getAttribute("integrity") || "";
    const crossOrigin = scriptEl.getAttribute("crossorigin") || "";
    scriptLoads.push({ src, integrity, crossOrigin, type: scriptEl.getAttribute("type") || "" });
    Promise.resolve().then(async () => {
      try {
        if (opaqueOrigin || !src) throw new Error("invalid script src");
        const resolved = new URL(src, parsedLoc.origin);
        // Simulate strict CSP: script-src 'self' / script-src-elem 'self' (blocks blob:, cross-origin)
        if (resolved.origin !== parsedLoc.origin || !/^https?:$/.test(resolved.protocol)) {
          throw new Error("CSP script-src 'self' blocked " + src);
        }
        const key = resolved.href;
        if (moduleMap.has(key)) {
          if (moduleMap.get(key) === "verified") {
            await scriptEl.dispatchAsync({ type: "load" });
          } else {
            await scriptEl.dispatchAsync({ type: "error" });
          }
          return;
        }
        const resp = await fetchImpl(key, {
          credentials: "same-origin",
          integrity: integrity || undefined,
          destination: "script",
        });
        if (!resp || !resp.ok) throw new Error("script HTTP error");
        const buf = await resp.arrayBuffer();
        if (integrity) {
          const m = integrity.trim().match(/^(sha384|sha256)-([A-Za-z0-9+/]+=*)$/);
          if (!m) throw new Error("invalid SRI format");
          const alg = m[1] === "sha384" ? "SHA-384" : "SHA-256";
          const actual = new Uint8Array(await webcrypto.subtle.digest(alg, buf));
          const expected = Uint8Array.from(Buffer.from(m[2], "base64"));
          if (actual.length !== expected.length || !actual.every((b, i) => b === expected[i])) {
            throw new Error("native script SRI mismatch");
          }
        }
        moduleMap.set(key, "verified");
        await scriptEl.dispatchAsync({ type: "load" });
      } catch {
        if (src) {
          try {
            moduleMap.set(new URL(src, parsedLoc.origin).href, "failed");
          } catch {}
        }
        await scriptEl.dispatchAsync({ type: "error" });
      }
    });
  }

  const onDomInsert = (node) => {
    const raw = unwrapEl(node);
    if (
      raw.nodeType === FakeNode.ELEMENT_NODE &&
      raw.tagName === "SCRIPT" &&
      (raw.getAttribute("type") || "").toLowerCase() === "module" &&
      raw.getAttribute("src")
    ) {
      triggerModuleScriptLoad(raw);
    }
  };
  document.head._onInsert = onDomInsert;
  document.documentElement._onInsert = onDomInsert;
  document.body._onInsert = onDomInsert;

  const URLWithBlob = Object.assign(
    function URLProxy(input, base) {
      return new URL(input, base);
    },
    {
      createObjectURL: () => "blob:https://store.example/local-download",
      revokeObjectURL: () => {},
    },
  );
  URLWithBlob.prototype = URL.prototype;

  const timers = [];
  const windowObj = {
    location: locationObj,
    history: historyObj,
    localStorage: storageObj,
    sessionStorage: sessionStorageObj,
    navigator: {
      clipboard: {
        async writeText(t) {
          clipboardWrites.push(String(t));
        },
      },
    },
    CSS: {
      escape(s) {
        return String(s).replace(/[^a-zA-Z0-9_-]/g, "\\$&");
      },
    },
    Node: FakeNode,
    Element: FakeElement,
    Attr: FakeAttr,
    NodeFilter: { SHOW_ELEMENT: 1 },
    DOMParser: FakeDOMParser,
    FormData: FakeFormData,
    URL: URLWithBlob,
    URLSearchParams,
    Blob,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    DataView,
    ArrayBuffer,
    btoa: (s) => Buffer.from(String(s), "binary").toString("base64"),
    atob: (s) => Buffer.from(String(s), "base64").toString("binary"),
    crypto: enableWebCrypto ? webcrypto : undefined,
    fetch: fetchImpl,
    scrollX: 0,
    scrollY: 0,
    scrollTo() {},
    setTimeout(fn, ms) {
      timers.push({ fn, ms });
      return timers.length;
    },
    clearTimeout() {},
    setInterval() {
      return 1;
    },
    addEventListener(type, fn) {
      if (!windowListeners.has(type)) windowListeners.set(type, []);
      windowListeners.get(type).push(fn);
    },
    async dispatchWindowEvent(type, ev = {}) {
      const list = (windowListeners.get(type) || []).slice();
      for (const fn of list) await fn({ type, ...ev });
    },
    document,
  };
  windowObj.window = windowObj;
  windowObj.globalThis = windowObj;

  const context = vm.createContext(windowObj);

  function evalScript(filePath) {
    const code = fs.readFileSync(filePath, "utf8");
    const script = new vm.Script(code, {
      filename: filePath,
      importModuleDynamically: async (specifier) => {
        if (String(specifier).startsWith("blob:")) {
          throw new TypeError("CSP script-src 'self' blocks blob: dynamic import");
        }
        importCalls.push(specifier);
        if (moduleMap.get(specifier) === "failed") {
          throw new TypeError("Failed to fetch dynamically imported module (cached SRI failure)");
        }
        if (!wasmFactory) {
          throw new Error("WASM loader rejected in test");
        }
        const api = await wasmFactory(specifier);
        const exportNames = ["default", ...Object.keys(api).filter((k) => k !== "default")];
        const mod = new vm.SyntheticModule(
          exportNames,
          function () {
            for (const k of exportNames) {
              this.setExport(k, api[k]);
            }
          },
          { context },
        );
        await mod.link(() => {
          throw new Error("unexpected static link");
        });
        await mod.evaluate();
        return mod;
      },
    });
    script.runInContext(context);
  }

  return {
    window: windowObj,
    document,
    parseSimpleHtmlInto,
    evalScript,
    historyCalls,
    assignedUrls,
    createdDownloads,
    clipboardWrites,
    importCalls,
    scriptLoads,
    moduleMap,
    timers,
    localStorageMap,
    sessionStorageMap: sessionMap,
  };
}

async function computeSri(algName, bytes) {
  const digest = await webcrypto.subtle.digest(algName === "sha256" ? "SHA-256" : "SHA-384", bytes);
  return algName + "-" + Buffer.from(digest).toString("base64");
}

function makeWasmAssetResponse(bytes) {
  return {
    ok: true,
    status: 200,
    headers: { get: () => null },
    arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
  };
}

async function main() {
  const inputJson = fs.readFileSync(0, "utf8");
  const vectors = JSON.parse(inputJson);
  const jsDir = vectors.storefront_js_dir;

  const jsFiles = {
    datastar: path.join(jsDir, "datastar.js"),
    live: path.join(jsDir, "storefront-live.js"),
    checkout: path.join(jsDir, "checkout.js"),
    portal: path.join(jsDir, "portal.js"),
  };

  const TEST_WASM_JS_BYTES = new TextEncoder().encode("export default async function init(){}\n");
  const TEST_WASM_BIN_BYTES = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  const TEST_WASM_JS_SRI = await computeSri("sha384", TEST_WASM_JS_BYTES);
  const TEST_WASM_BIN_SRI = await computeSri("sha384", TEST_WASM_BIN_BYTES);
  const TEST_WASM_JS_SRI_256 = await computeSri("sha256", TEST_WASM_JS_BYTES);
  const TEST_WASM_BIN_SRI_256 = await computeSri("sha256", TEST_WASM_BIN_BYTES);

  // 0. Zero-eval & Brotli payload budget checks (`<= 20 KiB` browsing sub-budget, `<= 50 KB` total)
  let browsingBrotli = 0;
  let totalBrotli = 0;
  for (const [name, fpath] of Object.entries(jsFiles)) {
    const src = fs.readFileSync(fpath, "utf8").replace(/\r/g, "");
    const codeOnly = src.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
    assert.equal(
      /\beval\s*\(|new\s+Function\b/.test(codeOnly),
      false,
      `${name} must stay zero-eval`,
    );
    const br = zlib.brotliCompressSync(Buffer.from(src, "utf8"), {
      params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 },
    });
    totalBrotli += br.byteLength;
    if (name === "datastar" || name === "live") {
      browsingBrotli += br.byteLength;
    }
  }
  assert.ok(browsingBrotli <= 20480, `browsing brotli ${browsingBrotli} exceeded 20 KiB`);
  assert.ok(totalBrotli <= 50000, `total brotli ${totalBrotli} exceeded 50 KB`);

  // =========================================================================
  // 1. DOM Clobbering, <template>/<style>/SVG, URI allowlist & morphElement
  // =========================================================================
  {
    const env = createDomEnvironment({ url: "https://store.example/" });
    env.evalScript(jsFiles.datastar);
    const ds = env.window.SovretDatastar;

    const hostileHtml = [
      '<form id="clobbered" onclick="steal()" action="javascript:alert(1)">',
      '  <input name="attributes" value="1">',
      '  <input name="tagName" value="DIV">',
      '  <input name="removeAttribute" value="1">',
      '  <input name="remove" value="1">',
      "</form>",
      "<template><script>alert(1)</script></template>",
      "<style>body{background:url(https://evil.example)}</style>",
      "<svg onload=\"alert(1)\"><script>alert(1)</script></svg>",
      '<a id="bad-blob" href="blob:https://store.example/uuid">blob</a>',
      '<a id="bad-proto" href="//evil.example/phish">proto</a>',
      '<img id="bad-srcset" srcset="/ok.png 1x, javascript:alert(1) 2x">',
      '<img id="good-srcset" srcset="/ok.png 1x, https://store.example/ok2.png 2x">',
      '<div id="bad-style" style="color:red; background: url(https://evil.example/x)">s</div>',
      '<div id="bad-style-imgset" style="background-image: image-set(\'https://evil.example/x\' 1x)">s</div>',
      '<div id="bad-style-src" style="background-image: src(\'https://evil.example/x\')">s</div>',
      '<div id="good-style" style="color: #111;">ok</div>',
    ].join("");

    const frag = ds.parseHtmlFragment(hostileHtml);
    const form = frag.querySelector("#clobbered");
    assert.ok(form, "clobbered form preserved as clean form");
    assert.equal(form.getAttribute("onclick"), null, "onclick stripped despite DOM clobbering");
    assert.equal(form.getAttribute("action"), null, "javascript: action stripped despite DOM clobbering");
    assert.equal(frag.querySelector("template"), null, "<template> removed");
    assert.equal(frag.querySelector("style"), null, "<style> removed");
    assert.equal(frag.querySelector("svg"), null, "foreign <svg> removed");
    assert.equal(frag.querySelector("#bad-blob").getAttribute("href"), null, "blob: stripped");
    assert.equal(frag.querySelector("#bad-proto").getAttribute("href"), null, "//evil stripped");
    assert.equal(frag.querySelector("#bad-srcset").getAttribute("srcset"), null, "unsafe srcset stripped");
    assert.ok(frag.querySelector("#good-srcset").getAttribute("srcset"), "safe srcset kept");
    assert.equal(frag.querySelector("#bad-style").getAttribute("style"), null, "style url() stripped");
    assert.equal(frag.querySelector("#bad-style-imgset").getAttribute("style"), null, "style image-set() stripped");
    assert.equal(frag.querySelector("#bad-style-src").getAttribute("style"), null, "style src() stripped");
    assert.equal(frag.querySelector("#good-style").getAttribute("style"), "color: #111;");

    // Direct morphElement() also sanitizes untrusted source!
    const target = env.document.createElement("div");
    env.document.body.appendChild(target);
    const rawUnsanitized = new env.window.DOMParser()
      .parseFromString('<div onclick="evil()"><style>x{}</style><a href="blob:foo">x</a></div>')
      .body.firstElementChild;
    ds.morphElement(target, rawUnsanitized);
    assert.equal(target.getAttribute("onclick"), null);
    assert.equal(target.querySelector("style"), null);
    assert.equal(target.querySelector("a").getAttribute("href"), null);
  }

  // =========================================================================
  // 2. Protocol-relative `//evil.example`, opaque origin & redirect override
  // =========================================================================
  {
    let fetchCount = 0;
    let lastFetchArgs = null;
    const env = createDomEnvironment({
      url: "https://store.example/checkout",
      fetchImpl: async (...args) => {
        fetchCount += 1;
        lastFetchArgs = args;
        return { ok: true, status: 200, text: async () => "{}" };
      },
    });
    env.evalScript(jsFiles.datastar);
    const ds = env.window.SovretDatastar;

    await assert.rejects(
      () => ds.fetchSameOrigin("https://store.example//evil.example/p"),
      /cross-origin/,
    );
    await assert.rejects(
      () => ds.fetchSameOrigin("//evil.example/p"),
      /cross-origin/,
    );
    await assert.rejects(
      () => ds.fetchSameOrigin("/api/v1/store/cart", { redirect: "follow" }),
      /redirect override/,
    );
    await assert.rejects(
      () => ds.fetchSameOrigin("/api/v1/store/cart", { credentials: "include" }),
      /credentials override/,
    );
    assert.equal(fetchCount, 0, "zero network calls on rejected URLs/options");

    await ds.fetchSameOrigin("/api/v1/store/cart?store=demo");
    assert.equal(fetchCount, 1);
    assert.equal(lastFetchArgs[0], "https://store.example/api/v1/store/cart?store=demo");
    assert.equal(lastFetchArgs[1].credentials, "same-origin");
    assert.equal(lastFetchArgs[1].redirect, "error");

    // Opaque "null" origin rejected
    const opaqueEnv = createDomEnvironment({
      url: "https://store.example/checkout",
      opaqueOrigin: true,
    });
    opaqueEnv.evalScript(jsFiles.datastar);
    await assert.rejects(
      () => opaqueEnv.window.SovretDatastar.fetchSameOrigin("/api/v1/store/cart"),
      /opaque origin/,
    );

    // Protocol-relative wasmJsPath in checkout.js AND empty wasmJsPath in portal.js rejected before import()
    const badWasmCheckout = createDomEnvironment({
      url: "https://store.example/checkout",
      htmlDataset: {
        privacyTier: "strict",
        tenantIdHex: vectors.tenant_id_hex,
        wasmJsPath: "https://store.example//evil.example/m.js",
        wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
      },
    });
    badWasmCheckout.parseSimpleHtmlInto(
      badWasmCheckout.document.body,
      '<button id="sovret-generate-strict-id">Gen</button><span id="sovret-strict-id-status"></span>',
    );
    badWasmCheckout.evalScript(jsFiles.datastar);
    badWasmCheckout.evalScript(jsFiles.checkout);
    await badWasmCheckout.document
      .getElementById("sovret-generate-strict-id")
      .dispatchAsync({ type: "click", preventDefault() {} });
    assert.equal(badWasmCheckout.importCalls.length, 0);
    assert.match(
      badWasmCheckout.document.getElementById("sovret-strict-id-status").textContent,
      /WASM/,
    );

    let portalFetchCount = 0;
    const emptyWasmPortal = createDomEnvironment({
      url: "https://store.example/portal",
      htmlDataset: {
        privacyTier: "strict",
        tenantIdHex: vectors.tenant_id_hex,
        wasmJsPath: "",
        wasmBinPath: "",
      },
      fetchImpl: async () => {
        portalFetchCount += 1;
        return { ok: true };
      },
    });
    emptyWasmPortal.parseSimpleHtmlInto(
      emptyWasmPortal.document.body,
      [
        '<form id="sovret-portal-unlock-form"><input name="strict_account_id" value="AAAA"></form>',
        '<div id="sovret-portal-order-panel" data-envelope-hex="00" data-order-id-hex="' +
          vectors.order_id_hex +
          '">',
        '  <span data-sovret-portal-status></span><div data-sovret-portal-decrypted></div>',
        "</div>",
        '<button id="dl-btn" data-sovret-e2ee-file-btn data-status-id="dl-st" data-file-id-hex="' +
          vectors.order_id_hex +
          '" data-download-url="https://store.example//evil.example/x.rcstr"></button>',
        '<span id="dl-st"></span>',
      ].join(""),
    );
    emptyWasmPortal.evalScript(jsFiles.portal);
    await emptyWasmPortal.document
      .getElementById("sovret-portal-unlock-form")
      .dispatchAsync({ type: "submit", preventDefault() {} });
    assert.equal(emptyWasmPortal.importCalls.length, 0, "empty wasmJsPath rejected before import()");
    assert.match(
      emptyWasmPortal.document.querySelector("[data-sovret-portal-status]").textContent,
      /Decryption failed/,
    );
    await emptyWasmPortal.document
      .getElementById("dl-btn")
      .dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
    assert.equal(portalFetchCount, 0, "protocol-relative downloadUrl blocked before fetch()");
    assert.match(emptyWasmPortal.document.getElementById("dl-st").textContent, /Blocked/);
  }

  // =========================================================================
  // 3. ALTCHA v2 PBKDF2/SHA-256 solver, fail-closed PoW & safeStorePath
  // =========================================================================
  let solvedAltchaPayload = null;
  {
    let actionPosts = 0;
    let challengeOk = false;
    const env = createDomEnvironment({
      url: "https://store.example/",
      fetchImpl: async (href) => {
        if (href.includes("/api/v1/store/pow/challenge")) {
          if (!challengeOk) return { ok: false, status: 503, json: async () => ({}) };
          return {
            ok: true,
            status: 200,
            json: async () => ({
              session_nonce: "sess-123",
              challenge: vectors.altcha_challenge,
            }),
          };
        }
        if (href.includes("/api/v1/store/actions/")) {
          actionPosts += 1;
          return { ok: true, status: 200, json: async () => ({}) };
        }
        if (href.includes("/api/v1/store/search")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              hits: [
                { custom_path: "javascript:alert(1)", title_i18n: { en: "Bad1" } },
                { custom_path: "//evil.example/x", title_i18n: { en: "Bad2" } },
                { custom_path: "https://evil.example/x", title_i18n: { en: "Bad3" } },
                { custom_path: "/\\evil.example/x", title_i18n: { en: "Bad4" } },
                { custom_path: "/products/good-item", title_i18n: { en: "Good" } },
              ],
            }),
          };
        }
        return { ok: true, status: 200, text: async () => "" };
      },
    });
    env.parseSimpleHtmlInto(
      env.document.body,
      [
        '<button id="act-btn" data-sovret-workflow-action="join-waitlist">Join</button>',
        '<span id="sovret-action-status-join-waitlist"></span>',
        '<form id="wf-form" data-sovret-workflow-form="contact"><input name="msg" value="hi"><span data-sovret-form-status></span><button type="submit">Send</button></form>',
        '<input id="s-in" data-sovret-instant-search value="ab">',
        '<div id="sovret-search-dropdown" hidden></div>',
      ].join(""),
    );
    env.evalScript(jsFiles.datastar);
    env.evalScript(jsFiles.live);

    // Rejects hostile cost > 20000 and malformed parameters before KDF
    const hostileCost = structuredClone(vectors.altcha_challenge);
    hostileCost.parameters.cost = 20001;
    await assert.rejects(
      () => env.window.SovretLive.solveAltchaChallenge({ challenge: hostileCost }),
      /invalid PoW/,
    );
    const badAlg = structuredClone(vectors.altcha_challenge);
    badAlg.parameters.algorithm = "SHA-256";
    await assert.rejects(
      () => env.window.SovretLive.solveAltchaChallenge({ challenge: badAlg }),
      /invalid PoW/,
    );

    // Solves real challenge
    solvedAltchaPayload = await env.window.SovretLive.solveAltchaChallenge({
      session_nonce: "sess-123",
      challenge: vectors.altcha_challenge,
    });
    assert.ok(solvedAltchaPayload.solution.counter >= 1);

    // Fail-closed when /pow/challenge fails (!chResp.ok) -> ZERO action POSTs!
    challengeOk = false;
    await env.document
      .getElementById("act-btn")
      .dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
    await env.document
      .getElementById("wf-form")
      .dispatchAsync({ type: "submit", bubbles: true, preventDefault() {} });
    assert.equal(actionPosts, 0, "must never POST empty PoW when /pow/challenge fails");

    // Succeeds when /pow/challenge succeeds
    challengeOk = true;
    await env.document
      .getElementById("act-btn")
      .dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
    assert.equal(actionPosts, 1);

    // Fail-closed when WebCrypto is unavailable
    const noCryptoEnv = createDomEnvironment({
      url: "https://store.example/",
      enableWebCrypto: false,
      fetchImpl: async () => {
        actionPosts += 1;
        return { ok: true, status: 200 };
      },
    });
    noCryptoEnv.parseSimpleHtmlInto(
      noCryptoEnv.document.body,
      '<button id="act-btn" data-sovret-workflow-action="join-waitlist">Join</button>',
    );
    noCryptoEnv.evalScript(jsFiles.datastar);
    noCryptoEnv.evalScript(jsFiles.live);
    await noCryptoEnv.document
      .getElementById("act-btn")
      .dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
    assert.equal(actionPosts, 1, "zero requests when crypto.subtle is unavailable");

    // F-03: Workflow forms MUST be refused on requiresFullNav / checkout / portal / account / withdraw
    // or when checkout.js/portal.js is loaded, and sensitive field names MUST be rejected even on `/`.
    for (const [label, opts, extraHead] of [
      ["requiresFullNav", { url: "https://store.example/", htmlDataset: { requiresFullNav: "1" } }, ""],
      ["checkout path", { url: "https://store.example/checkout" }, ""],
      ["portal path", { url: "https://store.example/portal" }, ""],
      ["account path", { url: "https://store.example/account" }, ""],
      ["withdraw path", { url: "https://store.example/withdraw" }, ""],
      [
        "checkout.js loaded",
        { url: "https://store.example/" },
        '<script src="/assets/v0.1.0/checkout.js"></script>',
      ],
      [
        "portal.js loaded",
        { url: "https://store.example/" },
        '<script src="/assets/v0.1.0/portal.js"></script>',
      ],
    ]) {
      let blockedPosts = 0;
      const wfBlockEnv = createDomEnvironment({
        ...opts,
        fetchImpl: async () => {
          blockedPosts += 1;
          return {
            ok: true,
            status: 200,
            json: async () => ({ session_nonce: "s", challenge: vectors.altcha_challenge }),
          };
        },
      });
      if (extraHead) {
        wfBlockEnv.parseSimpleHtmlInto(wfBlockEnv.document.head, extraHead);
      }
      wfBlockEnv.parseSimpleHtmlInto(
        wfBlockEnv.document.body,
        '<form id="wf-block" data-sovret-workflow-form="steal"><input name="msg" value="hi"><span data-sovret-form-status></span><button type="submit">Send</button></form>',
      );
      wfBlockEnv.evalScript(jsFiles.datastar);
      wfBlockEnv.evalScript(jsFiles.live);
      await wfBlockEnv.document
        .getElementById("wf-block")
        .dispatchAsync({ type: "submit", bubbles: true, preventDefault() {} });
      assert.equal(blockedPosts, 0, `workflow form must not POST when ${label}`);
    }

    for (const badField of [
      "strict_account_id",
      "unlock_password",
      "password",
      "new_password",
      "current_password",
    ]) {
      let sensPosts = 0;
      const sensEnv = createDomEnvironment({
        url: "https://store.example/",
        fetchImpl: async () => {
          sensPosts += 1;
          return {
            ok: true,
            status: 200,
            json: async () => ({ session_nonce: "s", challenge: vectors.altcha_challenge }),
          };
        },
      });
      sensEnv.parseSimpleHtmlInto(
        sensEnv.document.body,
        `<form id="wf-sens" data-sovret-workflow-form="steal"><input name="${badField}" value="secret"><span data-sovret-form-status></span><button type="submit">Send</button></form>`,
      );
      sensEnv.evalScript(jsFiles.datastar);
      sensEnv.evalScript(jsFiles.live);
      await sensEnv.document
        .getElementById("wf-sens")
        .dispatchAsync({ type: "submit", bubbles: true, preventDefault() {} });
      assert.equal(sensPosts, 0, `workflow form must reject sensitive field ${badField}`);
    }

    // Instant search sanitizes custom_path
    await env.document
      .getElementById("s-in")
      .dispatchAsync({ type: "input", bubbles: true, preventDefault() {} });
    const searchTimer = env.timers[env.timers.length - 1];
    await searchTimer.fn();
    const links = env.document.getElementById("sovret-search-dropdown").querySelectorAll("a");
    assert.equal(links.length, 5);
    assert.equal(links[0].getAttribute("href"), "/");
    assert.equal(links[1].getAttribute("href"), "/");
    assert.equal(links[2].getAttribute("href"), "/");
    assert.equal(links[3].getAttribute("href"), "/");
    assert.equal(links[4].getAttribute("href"), "/products/good-item");
  }

  // =========================================================================
  // 4. Checkout AAD order_id, 0x01-only Accounting, fail-closed
  //    privacyTier/orderIdHex, SKL TOFU checkpoint anti-rollback & wipe_bytes
  // =========================================================================
  let capturedStrictCheckout = null;
  {
    // 4a. Unknown/missing privacyTier aborts before sending PII
    let checkoutPosts = 0;
    for (const badTier of ["", "unknown"]) {
      const env = createDomEnvironment({
        url: "https://store.example/checkout",
        htmlDataset: {
          privacyTier: badTier,
          tenantIdHex: vectors.tenant_id_hex,
        },
        fetchImpl: async () => {
          checkoutPosts += 1;
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });
      env.parseSimpleHtmlInto(
        env.document.body,
        `<form id="sovret-checkout-form" data-order-id-hex="${vectors.order_id_hex}" data-lines-json='[{"variant_id":"v1","quantity":1}]'><input name="email" value="secret@buyer.example"><button type="submit">Pay</button></form><span id="sovret-checkout-status"></span>`,
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.checkout);
      await env.document
        .getElementById("sovret-checkout-form")
        .dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(checkoutPosts, 0, "missing/unknown privacyTier must abort before sending PII");
    }

    // 4b. Missing data-order-id-hex aborts before sending PII (even on Enhanced tier!)
    {
      const env = createDomEnvironment({
        url: "https://store.example/checkout",
        htmlDataset: {
          privacyTier: "enhanced",
          tenantIdHex: vectors.tenant_id_hex,
        },
        fetchImpl: async () => {
          checkoutPosts += 1;
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });
      env.parseSimpleHtmlInto(
        env.document.body,
        `<form id="sovret-checkout-form" data-lines-json='[{"variant_id":"v1","quantity":1}]'><input name="email" value="secret@buyer.example"><button type="submit">Pay</button></form><span id="sovret-checkout-status"></span>`,
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.checkout);
      await env.document
        .getElementById("sovret-checkout-form")
        .dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(checkoutPosts, 0, "missing data-order-id-hex must abort before sending PII");
    }

    // 4c. Strict checkout + SKL TOFU checkpoint persistence + forged seq=0 rollback rejection + wipe_bytes on throw
    const sharedLs = new Map();
    let activeSklText = vectors.valid_skl_json;
    const verifiedPinnedArgs = [];
    const encryptCalls = [];
    let wipedBuffersCount = 0;
    let postedCheckoutBody = null;
    let failSecondEncrypt = false;

    const wasmFactory = async () => ({
      default: async (initArg) => {
        assert.ok(
          initArg && initArg.module_or_path instanceof ArrayBuffer,
          "WASM init MUST receive pre-verified ArrayBuffer bytes, never an unverified URL",
        );
        assert.deepEqual(new Uint8Array(initArg.module_or_path), TEST_WASM_BIN_BYTES);
      },
      verify_skl_json(tid, sklText, pinnedJson) {
        verifiedPinnedArgs.push(pinnedJson ?? null);
        if (sklText === vectors.forged_skl_json && pinnedJson) {
          throw new Error("SKL checkpoint identity key mismatch / rollback detected");
        }
        return vectors.verified_skl_summary_json;
      },
      validate_strict_account_id(raw) {
        assert.equal(raw, vectors.strict_account_id);
        return vectors.strict_account_id;
      },
      derive_strict_session_json() {
        return vectors.strict_session_json;
      },
      encrypt_rcenc_xwing(ptBytes, tid, rid, kind, tier, schemaVer, recipJson) {
        if (failSecondEncrypt && kind === 2) {
          throw new Error("simulated accounting encrypt error");
        }
        encryptCalls.push({
          plaintext_utf8: Buffer.from(ptBytes).toString("utf8"),
          tenant_id_hex: tid,
          resource_id_hex: rid,
          kind,
          tier,
          schema_version: schemaVer,
          recipients: JSON.parse(recipJson),
        });
        return new Uint8Array([0xaa, kind]);
      },
      wipe_bytes(buf) {
        buf.fill(0);
        wipedBuffersCount += 1;
      },
    });

    const env = createDomEnvironment({
      url: "https://store.example/checkout",
      localStorageMap: sharedLs,
      htmlDataset: {
        privacyTier: "strict",
        tenantIdHex: vectors.tenant_id_hex,
        wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
        wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
        wasmJsIntegrity: TEST_WASM_JS_SRI,
        wasmBinIntegrity: TEST_WASM_BIN_SRI,
      },
      wasmFactory,
      fetchImpl: async (href, opts) => {
        if (href.endsWith("/assets/v0.1.0/sovret_crypto_wasm.js")) {
          assert.equal(opts && opts.integrity, TEST_WASM_JS_SRI);
          assert.equal(opts && opts.destination, "script");
          return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
        }
        if (href.endsWith("/assets/v0.1.0/sovret_crypto_wasm_bg.wasm")) {
          assert.equal(opts && opts.integrity, TEST_WASM_BIN_SRI);
          assert.equal(opts && opts.redirect, "error");
          return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
        }
        if (href.includes("/.well-known/sovret-skl.json")) {
          return { ok: true, status: 200, text: async () => activeSklText };
        }
        if (href.includes("/api/v1/store/pow/challenge")) {
          assert.ok(href.includes("scope=checkout"), "checkout MUST request scope=checkout PoW");
          return {
            ok: true,
            status: 200,
            json: async () => ({
              session_nonce: "checkout-pow-sess-1",
              challenge: vectors.altcha_challenge,
            }),
          };
        }
        if (href.includes("/api/v1/store/checkout")) {
          postedCheckoutBody = JSON.parse(opts.body);
          return { ok: true, status: 200, json: async () => ({ order_number: "SOV-1" }) };
        }
        throw new Error("unexpected URL " + href);
      },
    });
    env.parseSimpleHtmlInto(
      env.document.body,
      [
        `<form id="sovret-checkout-form" method="dialog" data-order-id-hex="${vectors.order_id_hex}" data-order-id-token="v1.1800000000.testmac" data-currency="EUR" data-lines-json='[{"variant_id":"v1","quantity":1}]'>`,
        '  <input data-sovret-field="full_name" value="Ada Lovelace">',
        `  <input id="sovret-strict-account-id" data-sovret-field="strict_account_id" value="${vectors.strict_account_id}">`,
        '  <button id="sovret-checkout-submit" type="submit" disabled>Pay</button>',
        "</form>",
        '<span id="sovret-checkout-status"></span>',
      ].join(""),
    );
    assert.equal(
      env.document.getElementById("sovret-checkout-submit").disabled,
      true,
      "checkout submit starts disabled before JS wires handler",
    );
    env.evalScript(jsFiles.datastar);
    env.evalScript(jsFiles.live);
    env.evalScript(jsFiles.checkout);
    assert.equal(
      env.document.getElementById("sovret-checkout-submit").disabled,
      false,
      "checkout submit re-enabled once JS listener is attached",
    );
    const form = env.document.getElementById("sovret-checkout-form");

    // Even if encrypt throws midway, ptBytes is wiped in finally.
    failSecondEncrypt = true;
    await form.dispatchAsync({ type: "submit", preventDefault() {} });
    assert.equal(wipedBuffersCount, 1, "ptBytes wiped even when encrypt throws");
    assert.equal(postedCheckoutBody, null);

    // First valid checkout succeeds, pins SKL checkpoint in localStorage
    failSecondEncrypt = false;
    encryptCalls.length = 0;
    await form.dispatchAsync({ type: "submit", preventDefault() {} });
    assert.equal(wipedBuffersCount, 2);
    assert.equal(encryptCalls.length, 2);
    assert.ok(
      encryptCalls[0].plaintext_utf8.includes("Ada Lovelace"),
      "data-sovret-field inputs encrypted into RCENC envelope",
    );
    assert.equal(encryptCalls[0].kind, 1);
    assert.equal(encryptCalls[0].resource_id_hex, vectors.order_id_hex);
    assert.deepEqual(
      encryptCalls[0].recipients.map((r) => r.recipient_type),
      [1, 2],
      "OrderFulfillment dual-wrapped to 0x01 and 0x02",
    );
    assert.equal(encryptCalls[1].kind, 2);
    assert.equal(encryptCalls[1].resource_id_hex, vectors.order_id_hex);
    assert.deepEqual(
      encryptCalls[1].recipients.map((r) => r.recipient_type),
      [1],
      "OrderAccounting MUST only contain recipient_type 0x01",
    );
    assert.equal(postedCheckoutBody.order_id, vectors.order_id_hex);
    assert.equal(postedCheckoutBody.order_id_token, "v1.1800000000.testmac");
    assert.equal(postedCheckoutBody.pow_session_nonce, "checkout-pow-sess-1");
    assert.ok(
      typeof postedCheckoutBody.pow_payload_b64 === "string" &&
        postedCheckoutBody.pow_payload_b64.length > 0,
      "checkout attaches solved PoW payload",
    );
    assert.equal(postedCheckoutBody.full_name, undefined, "Strict checkout sends zero plaintext PII");

    const pinnedKey = "sovret_skl_checkpoint:" + vectors.tenant_id_hex;
    assert.ok(sharedLs.has(pinnedKey), "TOFU SKL checkpoint persisted in localStorage");

    // Second checkout with forged seq=0 SKL chain MUST be rejected.
    postedCheckoutBody = null;
    activeSklText = vectors.forged_skl_json;
    await form.dispatchAsync({ type: "submit", preventDefault() {} });
    assert.equal(postedCheckoutBody, null, "forged seq=0 SKL rejected by pinned TOFU checkpoint");
    assert.ok(
      verifiedPinnedArgs[verifiedPinnedArgs.length - 1] !== null,
      "pinned checkpoint passed to verify_skl_json",
    );

    capturedStrictCheckout = {
      order_id_hex: postedCheckoutBody ? postedCheckoutBody.order_id : vectors.order_id_hex,
      fulfillment_call: encryptCalls[0],
      accounting_call: encryptCalls[1],
    };
  }

  // =========================================================================
  // 5. `#k=` VIP fragment scrubbing, `#ok=1` non-match, schemaVersion=2,
  //    password input clearing, and wipe_bytes on decode throw
  // =========================================================================
  {
    let vipSchemaSeen = null;
    let vipFragSeen = null;
    let pwSchemaSeen = null;
    let wipedCount = 0;

    // 5a. `#ok=1` must NOT trigger VIP decrypt or history.replaceState
    const okHashEnv = createDomEnvironment({
      url: "https://store.example/drop/secret#ok=1",
      htmlDataset: {
        privacyTier: "strict",
        tenantIdHex: vectors.tenant_id_hex,
        wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
        wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
      },
      wasmFactory: async () => ({
        default: async () => {},
        decrypt_private_product_vip_fragment() {
          vipFragSeen = "unexpected";
          return new Uint8Array([0x6f, 0x6b]);
        },
        wipe_bytes(b) {
          b.fill(0);
        },
      }),
    });
    okHashEnv.parseSimpleHtmlInto(
      okHashEnv.document.body,
      `<div data-sovret-private-unlock data-access-mode="vip" data-schema-version="2" data-envelope-hex="aa" data-resource-id-hex="${vectors.order_id_hex}" data-vip-group-id-hex="${vectors.order_id_hex}"><span data-sovret-unlock-status></span><div data-sovret-unlocked-body hidden></div></div>`,
    );
    okHashEnv.evalScript(jsFiles.datastar);
    okHashEnv.evalScript(jsFiles.checkout);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(vipFragSeen, null, "#ok=1 must not trigger VIP unlock");
    assert.equal(okHashEnv.historyCalls.length, 0);

    // 5b. Real `#k=...` scrubs URL immediately via history.replaceState and passes schemaVersion=2
    const vipEnv = createDomEnvironment({
      url: "https://store.example/blog/post-1?store=demo#k=SECRETSEED123",
      htmlDataset: {
        privacyTier: "strict",
        tenantIdHex: vectors.tenant_id_hex,
        wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
        wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
        wasmJsIntegrity: TEST_WASM_JS_SRI,
        wasmBinIntegrity: TEST_WASM_BIN_SRI,
      },
      fetchImpl: async (href) => {
        if (href.endsWith("/assets/v0.1.0/sovret_crypto_wasm.js")) {
          return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
        }
        if (href.endsWith("/assets/v0.1.0/sovret_crypto_wasm_bg.wasm")) {
          return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
        }
        throw new Error("unexpected URL " + href);
      },
      wasmFactory: async () => ({
        default: async () => {},
        decrypt_private_product_vip_fragment(_ct, _tid, _rid, _tier, schemaVer, _vipId, frag) {
          vipSchemaSeen = schemaVer;
          vipFragSeen = frag;
          return new TextEncoder().encode('{"title":"VIP Post","body_markdown":"Hello"}');
        },
        decrypt_private_product_password(_ct, _tid, _rid, _tier, schemaVer) {
          pwSchemaSeen = schemaVer;
          // Return invalid UTF-8 to verify wipe_bytes still executes in finally.
          return new Uint8Array([0xff, 0xfe]);
        },
        wipe_bytes(b) {
          b.fill(0);
          wipedCount += 1;
        },
      }),
    });
    vipEnv.parseSimpleHtmlInto(
      vipEnv.document.body,
      [
        `<div id="vip-panel" data-sovret-private-unlock data-access-mode="vip" data-schema-version="2" data-envelope-hex="aa" data-resource-id-hex="${vectors.order_id_hex}" data-vip-group-id-hex="${vectors.order_id_hex}"><span data-sovret-unlock-status></span><div data-sovret-unlocked-body hidden></div></div>`,
        `<div id="pw-panel" data-sovret-private-unlock data-access-mode="password" data-schema-version="2" data-envelope-hex="aa" data-resource-id-hex="${vectors.order_id_hex}"><form id="pw-form"><input name="unlock_password" value="my-secret-pw"></form><span data-sovret-unlock-status></span><div data-sovret-unlocked-body hidden></div></div>`,
        `<div id="bad-schema-panel" data-sovret-private-unlock data-access-mode="password" data-schema-version="32769" data-envelope-hex="aa" data-resource-id-hex="${vectors.order_id_hex}"><form id="bad-schema-form"><input name="unlock_password" value="pw"></form><span data-sovret-unlock-status></span><div data-sovret-unlocked-body hidden></div></div>`,
      ].join(""),
    );
    vipEnv.evalScript(jsFiles.datastar);
    vipEnv.evalScript(jsFiles.checkout);
    assert.deepEqual(vipEnv.historyCalls, ["/blog/post-1?store=demo"], "#k= scrubbed immediately");
    assert.equal(vipEnv.window.location.hash, "");
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(vipSchemaSeen, 2);
    assert.equal(vipFragSeen, "#k=SECRETSEED123");
    assert.equal(wipedCount, 1);

    // Password unlock clears pwInput.value and still calls wipe_bytes when TextDecoder throws!
    await vipEnv.document
      .getElementById("pw-form")
      .dispatchAsync({ type: "submit", preventDefault() {} });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(pwSchemaSeen, 2);
    assert.equal(
      vipEnv.document.querySelector("#pw-panel input[name='unlock_password']").value,
      "",
      "pwInput cleared after unlock",
    );
    assert.equal(wipedCount, 2, "ptBytes wiped even when UTF-8 decode throws");

    // Reserved schema_version 0x8001 (32769) rejected before WASM
    pwSchemaSeen = null;
    await vipEnv.document
      .getElementById("bad-schema-form")
      .dispatchAsync({ type: "submit", preventDefault() {} });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(pwSchemaSeen, null, "schema_version 0x8001 rejected");
  }

  // =========================================================================
  // 6. (`portal.js`): Re-unlock single-slot license handler, filename sanitization,
  //    wipe_bytes on throw, and >33 MiB RCSTR download abort before WASM entry
  // =========================================================================
  {
    let unlockRound = 0;
    let rcstrDecryptEntered = false;
    let streamCancelled = false;
    let downloadMode = "content-length";
    let wipedPortalCount = 0;

    const portalEnv = createDomEnvironment({
      url: "https://store.example/portal",
      htmlDataset: {
        privacyTier: "strict",
        tenantIdHex: vectors.tenant_id_hex,
        wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
        wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
        wasmJsIntegrity: TEST_WASM_JS_SRI,
        wasmBinIntegrity: TEST_WASM_BIN_SRI,
      },
      wasmFactory: async () => ({
        default: async () => {},
        validate_strict_account_id: () => vectors.strict_account_id,
        decrypt_rcenc_strict_customer() {
          unlockRound += 1;
          return new TextEncoder().encode("LIC-ROUND-" + unlockRound);
        },
        decrypt_rcstr_strict_customer() {
          rcstrDecryptEntered = true;
          return new Uint8Array([1, 2, 3]);
        },
        wipe_bytes(b) {
          b.fill(0);
          wipedPortalCount += 1;
        },
      }),
      fetchImpl: async (href) => {
        if (href.endsWith("/assets/v0.1.0/sovret_crypto_wasm.js")) {
          return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
        }
        if (href.endsWith("/assets/v0.1.0/sovret_crypto_wasm_bg.wasm")) {
          return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
        }
        if (downloadMode === "content-length") {
          return {
            ok: true,
            status: 200,
            headers: {
              get: (k) => (k.toLowerCase() === "content-length" ? String(34 * 1024 * 1024) : null),
            },
            body: {
              cancel: async () => {
                streamCancelled = true;
              },
            },
          };
        }
        // Chunked stream without Content-Length exceeding 33 MiB
        let sent = 0;
        const eightMib = new Uint8Array(9 * 1024 * 1024);
        return {
          ok: true,
          status: 200,
          headers: { get: () => null },
          body: {
            getReader() {
              return {
                async read() {
                  sent += 1;
                  if (sent <= 4) return { done: false, value: eightMib };
                  return { done: true, value: undefined };
                },
                async cancel() {
                  streamCancelled = true;
                },
                releaseLock() {},
              };
            },
          },
        };
      },
    });
    portalEnv.parseSimpleHtmlInto(
      portalEnv.document.body,
      [
        `<form id="sovret-portal-unlock-form"><input name="strict_account_id" value="${vectors.strict_account_id}"></form>`,
        `<div data-sovret-license-card data-license-envelope-hex="aa" data-resource-id-hex="${vectors.order_id_hex}" data-filename="../../evil/path">`,
        '  <span data-sovret-license-status></span><code data-sovret-license-plaintext hidden></code>',
        '  <button id="copy-lic" data-sovret-copy-license hidden>Copy</button>',
        '  <button id="save-lic" data-sovret-save-license hidden>Save</button>',
        "</div>",
        `<button id="big-dl" data-sovret-e2ee-file-btn data-status-id="big-st" data-file-id-hex="${vectors.order_id_hex}" data-download-url="/api/v1/store/files/big.rcstr"></button>`,
        '<span id="big-st"></span>',
      ].join(""),
    );
    portalEnv.evalScript(jsFiles.portal);
    const unlockForm = portalEnv.document.getElementById("sovret-portal-unlock-form");

    // Unlock twice -> clicking copyBtn and saveBtn must fire ONLY ONCE (with LIC-ROUND-2)!
    await unlockForm.dispatchAsync({ type: "submit", preventDefault() {} });
    assert.equal(
      unlockForm.querySelector("input[name='strict_account_id']").value,
      "",
      "Strict Account ID input cleared after unlock",
    );
    await unlockForm.dispatchAsync({ type: "submit", preventDefault() {} });
    assert.equal(wipedPortalCount, 2);

    await portalEnv.document
      .getElementById("copy-lic")
      .dispatchAsync({ type: "click", preventDefault() {} });
    assert.deepEqual(
      portalEnv.clipboardWrites,
      ["LIC-ROUND-2"],
      "single-slot onclick prevents stacked listener leaks",
    );

    await portalEnv.document
      .getElementById("save-lic")
      .dispatchAsync({ type: "click", preventDefault() {} });
    assert.equal(portalEnv.createdDownloads.length, 1);
    assert.equal(
      portalEnv.createdDownloads[0].download.includes("/"),
      false,
      "download filename sanitized",
    );
    assert.equal(portalEnv.createdDownloads[0].download.includes(".."), false);

    // >33 MiB via Content-Length aborts before WASM
    await portalEnv.document
      .getElementById("big-dl")
      .dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(rcstrDecryptEntered, false, ">33 MiB Content-Length aborted before WASM");
    assert.equal(streamCancelled, true);
    assert.match(portalEnv.document.getElementById("big-st").textContent, /33 MiB/);

    // >33 MiB via chunked ReadableStream also aborts before WASM
    downloadMode = "stream";
    streamCancelled = false;
    await portalEnv.document
      .getElementById("big-dl")
      .dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(rcstrDecryptEntered, false, ">33 MiB stream aborted before WASM");
    assert.equal(streamCancelled, true);
  }

  // =========================================================================
  // 7. (`portal.js`): Fail closed on server-claimed privacy_tier
  //    downgrade (`strict`/`enhanced` -> `legacy`) & re-enable SSR disabled lookup btn
  // =========================================================================
  for (const pageTier of ["strict", "enhanced"]) {
    let messagePostCount = 0;
    const downgradeEnv = createDomEnvironment({
      url: "https://store.example/portal",
      htmlDataset: {
        privacyTier: pageTier,
        tenantIdHex: vectors.tenant_id_hex,
        wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
        wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
      },
      fetchImpl: async (href) => {
        if (href.includes("/api/v1/store/portal/order")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              order_id_hex: vectors.order_id_hex,
              order_number: "SOV-DOWNGRADE-1",
              status: "paid",
              currency: "EUR",
              total_minor: 5000,
              privacy_tier: "legacy",
              digital_files: [
                {
                  filename: "secret.bin",
                  is_e2ee_rcstr: false,
                  download_url: "/api/v1/store/portal/files/1",
                },
              ],
            }),
          };
        }
        if (href.includes("/api/v1/store/portal/messages")) {
          messagePostCount += 1;
          return { ok: true, status: 200, json: async () => ({}) };
        }
        throw new Error("unexpected URL " + href);
      },
    });
    downgradeEnv.parseSimpleHtmlInto(
      downgradeEnv.document.body,
      [
        '<form id="sovret-portal-lookup-form" method="dialog">',
        '  <input id="sovret-portal-token-input" data-sovret-field="portal_token" value="ptok-valid-123">',
        '  <button id="lookup-btn" type="submit" disabled>Look Up</button>',
        "</form>",
        '<p id="sovret-portal-lookup-status"></p>',
        '<div id="sovret-portal-live-root" hidden></div>',
      ].join(""),
    );
    assert.equal(
      downgradeEnv.document.getElementById("lookup-btn").disabled,
      true,
      "lookup submit starts disabled",
    );
    downgradeEnv.evalScript(jsFiles.portal);
    assert.equal(
      downgradeEnv.document.getElementById("lookup-btn").disabled,
      false,
      "lookup submit re-enabled once portal.js wires handler",
    );
    await downgradeEnv.document
      .getElementById("sovret-portal-lookup-form")
      .dispatchAsync({ type: "submit", preventDefault() {} });

    const liveRoot = downgradeEnv.document.getElementById("sovret-portal-live-root");
    assert.ok(
      liveRoot.querySelector("[data-sovret-tier-downgrade-error='true']"),
      `(${pageTier}): downgrade to legacy MUST fail closed with alert`,
    );
    assert.equal(
      liveRoot.querySelector("#sovret-portal-message-form"),
      null,
      `(${pageTier}): zero plaintext message composer rendered on downgrade`,
    );
    assert.equal(
      liveRoot.querySelectorAll("a").length,
      0,
      `(${pageTier}): zero plaintext download links rendered on downgrade`,
    );
    assert.equal(messagePostCount, 0);
  }

  // =========================================================================
  // 8. (`storefront-live.js`): Hard-nav isolation out of WASM / portal /
  //    checkout / private / share-sandbox pages, percent-decoded hard-nav paths,
  //    and fail-closed missing Content-Type rejection
  // =========================================================================
  {
    // 8a. Public browsing page allows soft nav to public routes, but blocks percent-encoded
    //     or malformed hard-nav destinations and rejects missing Content-Type responses.
    let softFetchCount = 0;
    let assignedUrl = null;
    const pubEnv = createDomEnvironment({
      url: "https://store.example/",
      fetchImpl: async () => {
        softFetchCount += 1;
        return {
          ok: true,
          status: 200,
          headers: { get: () => null },
          text: async () =>
            '<html><body><main id="main-content"><p>Should not swap</p></main></body></html>',
        };
      },
    });
    pubEnv.window.location.assign = (u) => {
      assignedUrl = u;
    };
    pubEnv.parseSimpleHtmlInto(
      pubEnv.document.body,
      '<main id="main-content"><a id="pub-link" href="/collections/all">Shop</a></main>',
    );
    pubEnv.evalScript(jsFiles.datastar);
    pubEnv.evalScript(jsFiles.live);

    assert.equal(pubEnv.window.SovretLive.isSoftNavEligible("/collections/all"), true);
    assert.equal(pubEnv.window.SovretLive.isSoftNavEligible("/%63heckout"), false);
    assert.equal(pubEnv.window.SovretLive.isSoftNavEligible("/%70ortal"), false);
    assert.equal(pubEnv.window.SovretLive.isSoftNavEligible("/en/%63heckout"), false);
    assert.equal(pubEnv.window.SovretLive.isSoftNavEligible("/%ZZbad"), false);

    // Clicking a public link whose response omits Content-Type must fail closed to hard navigation!
    let prevented = false;
    await pubEnv.document.getElementById("pub-link").dispatchAsync({
      type: "click",
      bubbles: true,
      button: 0,
      defaultPrevented: false,
      preventDefault() {
        prevented = true;
      },
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(prevented, true);
    assert.equal(softFetchCount, 1);
    assert.equal(
      assignedUrl,
      "/collections/all",
      "missing Content-Type MUST fail closed to full hard navigation",
    );

    // 8b. Navigating OUT of /portal, /checkout, /themes/share/{tok}, data-requires-full-nav="1",
    //     .sv-sandbox-bar, or private unlock / checkout.js pages MUST NOT soft-nav or prefetch!
    const hardOriginCases = [
      { name: "portal path", url: "https://store.example/portal", dataset: {}, body: "" },
      { name: "checkout path", url: "https://store.example/checkout", dataset: {}, body: "" },
      {
        name: "theme share path",
        url: "https://store.example/themes/share/tok123",
        dataset: {},
        body: "",
      },
      {
        name: "data-requires-full-nav=1",
        url: "https://store.example/vip-product",
        dataset: { requiresFullNav: "1" },
        body: "",
      },
      {
        name: "sandbox bar DOM",
        url: "https://store.example/preview",
        dataset: {},
        body: '<div class="sv-sandbox-bar">Sandbox</div>',
      },
      {
        name: "private unlock DOM",
        url: "https://store.example/secret-drop",
        dataset: {},
        body: '<div data-sovret-private-unlock="1"></div>',
      },
      {
        name: "checkout.js script tag",
        url: "https://store.example/private-blog",
        dataset: {},
        body: '<script src="/assets/v0.1.0/checkout.js"></script>',
      },
    ];
    for (const tc of hardOriginCases) {
      let fetches = 0;
      const env = createDomEnvironment({
        url: tc.url,
        htmlDataset: tc.dataset,
        fetchImpl: async () => {
          fetches += 1;
          return {
            ok: true,
            status: 200,
            headers: { get: () => "text/html" },
            text: async () => '<main id="main-content"></main>',
          };
        },
      });
      env.parseSimpleHtmlInto(
        env.document.body,
        tc.body + '<main id="main-content"><a id="nav-home" href="/collections/all">Shop</a></main>',
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);

      assert.equal(
        env.window.SovretLive.isSoftNavEligible("/collections/all"),
        false,
        `(${tc.name}): soft nav MUST be disabled when leaving hard-nav/WASM page`,
      );
      assert.equal(
        env.window.SovretLive.isSoftNavEligible("/"),
        false,
        `(${tc.name}): soft nav to / MUST be disabled`,
      );

      let clickPrevented = false;
      await env.document.getElementById("nav-home").dispatchAsync({
        type: "click",
        bubbles: true,
        button: 0,
        defaultPrevented: false,
        preventDefault() {
          clickPrevented = true;
        },
      });
      await env.document.getElementById("nav-home").dispatchAsync({
        type: "mousedown",
        bubbles: true,
        button: 0,
      });
      await new Promise((r) => setTimeout(r, 50));
      assert.equal(
        clickPrevented,
        false,
        `(${tc.name}): click MUST allow full browser navigation (no preventDefault)`,
      );
      assert.equal(
        fetches,
        0,
        `(${tc.name}): zero soft-nav / prefetch fetches allowed on hard-nav page`,
      );
    }
  }

  // =========================================================================
  // 9. Soft-nav hover prefetch (`storefront-live.js`): match <picture> format
  //    negotiation (JXL -> AVIF -> WebP) and never guess AVIF when unknown.
  // =========================================================================
  {
    const pdpHtml =
      '<!doctype html><html><head><title>Hoodie</title></head><body>' +
      '<main id="main-content"><picture>' +
      '<source type="image/jxl" srcset="/media/hoodie-12345678.jxl">' +
      '<source type="image/avif" srcset="/media/hoodie-12345678.avif">' +
      '<source type="image/webp" srcset="/media/hoodie-12345678.webp">' +
      '<img src="/media/hoodie-12345678.webp" alt="Hoodie">' +
      '</picture></main></body></html>';

    async function runPrefetchCase(currentPageHtml, currentImgSrc) {
      const preloaded = [];
      const env = createDomEnvironment({
        url: "https://store.example/",
        fetchImpl: async () => ({
          ok: true,
          status: 200,
          url: "https://store.example/hoodie",
          headers: { get: (k) => (k.toLowerCase() === "content-type" ? "text/html; charset=utf-8" : null) },
          text: async () => pdpHtml,
        }),
      });
      env.window.Image = function FakeImage() {
        return {
          set src(v) {
            preloaded.push(String(v));
          },
        };
      };
      env.parseSimpleHtmlInto(env.document.body, currentPageHtml);
      if (currentImgSrc !== null) {
        const curImg = env.document.querySelector("picture img");
        if (curImg) curImg.currentSrc = currentImgSrc;
      }
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);

      await env.document.getElementById("pdp-link").dispatchAsync({
        type: "mousedown",
        bubbles: true,
        button: 0,
      });
      await new Promise((r) => setTimeout(r, 15));
      return preloaded;
    }

    const homePicHtml =
      '<main id="main-content"><picture>' +
      '<source type="image/jxl" srcset="/media/card-12345678.jxl">' +
      '<source type="image/avif" srcset="/media/card-12345678.avif">' +
      '<source type="image/webp" srcset="/media/card-12345678.webp">' +
      '<img src="/media/card-12345678.webp" alt="Card">' +
      '</picture><a id="pdp-link" href="/hoodie">Hoodie</a></main>';

    // 9a. Browser picked JXL on homepage -> prefetches ONLY JXL on PDP link.
    assert.deepEqual(
      await runPrefetchCase(homePicHtml, "https://store.example/media/card-12345678.jxl"),
      ["/media/hoodie-12345678.jxl"],
      "JXL-capable browser MUST prefetch only .jxl",
    );

    // 9b. Browser skipped JXL and picked AVIF -> prefetches ONLY AVIF on PDP link.
    assert.deepEqual(
      await runPrefetchCase(homePicHtml, "https://store.example/media/card-12345678.avif"),
      ["/media/hoodie-12345678.avif"],
      "AVIF-only browser MUST prefetch only .avif",
    );

    // 9c. No <picture> has resolved currentSrc yet (e.g. text-only page) -> MUST NOT guess AVIF.
    assert.deepEqual(
      await runPrefetchCase(
        '<main id="main-content"><a id="pdp-link" href="/hoodie">Hoodie</a></main>',
        null,
      ),
      [],
      "unknown picture format support MUST NOT speculatively prefetch AVIF",
    );

    // 9d. Hovering a product card with `-preview.jxl` immediately preloads the full `.jxl` PDP
    //     image (stripping `-preview`) BEFORE the soft-nav HTML fetch even returns.
    {
      const preloaded = [];
      let resolveFetch = null;
      const env = createDomEnvironment({
        url: "https://store.example/",
        fetchImpl: () =>
          new Promise((res) => {
            resolveFetch = () =>
              res({
                ok: true,
                status: 200,
                url: "https://store.example/titanium-key",
                headers: {
                  get: (k) => (k.toLowerCase() === "content-type" ? "text/html; charset=utf-8" : null),
                },
                text: async () =>
                  '<!doctype html><html><head><title>Key</title></head><body><main id="main-content"><picture>' +
                  '<source type="image/jxl" srcset="/media/key-12345678-896w.jxl 896w">' +
                  '<img id="sovret-pdp-main-img" src="/media/key-12345678.webp" alt="Key">' +
                  "</picture></main></body></html>",
              });
          }),
      });
      env.window.Image = function FakeImage() {
        return {
          set src(v) {
            preloaded.push(String(v));
          },
        };
      };
      env.parseSimpleHtmlInto(
        env.document.body,
        '<main id="main-content"><article class="sv-product-card">' +
          '<a id="card-link" class="sv-card-media-link" href="/titanium-key"><picture>' +
          '<source type="image/jxl" srcset="/media/key-12345678-896w-preview.jxl 896w">' +
          '<source type="image/avif" srcset="/media/key-12345678-896w.avif 896w">' +
          '<img src="/media/key-12345678.webp" alt="Key">' +
          "</picture></a></article></main>",
      );
      const curImg = env.document.querySelector("picture img");
      curImg.currentSrc = "https://store.example/media/key-12345678-896w-preview.jxl";
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);

      await env.document.getElementById("card-link").dispatchAsync({
        type: "pointerover",
        bubbles: true,
        pointerType: "mouse",
      });
      assert.deepEqual(
        preloaded,
        ["/media/key-12345678-896w.jxl"],
        "hovering a -preview.jxl product card MUST immediately preload the full .jxl PDP image",
      );
      if (resolveFetch) resolveFetch();
    }
  }

  // =========================================================================
  // 10. Navigation & CSRF Security Checks: review_token hydration/scrubbing,
  //     sensitive + 3-letter/3-subtag BCP-47 hard-nav exclusion,
  //     CSRF cookie-tossing prioritization, malformed URIError safety,
  //     and automatic `X-Sovret-Csrf` attachment on mutating same-origin POSTs
  // =========================================================================
  {
    // 10a. Sensitive routes + 3-letter & 3-subtag BCP-47 locale prefixes MUST be hard-nav
    const navEnv = createDomEnvironment({ url: "https://store.example/" });
    navEnv.parseSimpleHtmlInto(navEnv.document.body, '<main id="main-content"></main>');
    navEnv.evalScript(jsFiles.datastar);
    navEnv.evalScript(jsFiles.live);

    const blockedPaths = [
      "/b2b",
      "/b2b/quick-order",
      "/pay/draft_tok_123",
      "/newsletter/confirm?token=abc",
      "/unsubscribe?token=abc",
      "/fil/checkout",
      "/yue/portal",
      "/fil/b2b",
      "/zh-hans-cn/checkout",
      "/sr-latn-rs/portal",
      "/zh-hans-cn/pay/tok123",
      "/zh-hans-cn/newsletter/confirm?token=abc",
      "/sr-latn-rs/unsubscribe",
      "/products/mug?review_token=secret123",
      "/products/mug#review_token=secret123",
    ];
    for (const p of blockedPaths) {
      assert.equal(
        navEnv.window.SovretLive.isSoftNavEligible(p),
        false,
        `${p} MUST require hard navigation`,
      );
    }
    assert.equal(navEnv.window.SovretLive.isSoftNavEligible("/zh-hans-cn/products/mug"), true);
    assert.equal(navEnv.window.SovretLive.isSoftNavEligible("/fil/collections/all"), true);

    // 10b. Landing on `/b2b` or `/pay/{token}` disables soft-nav even without HTML flag
    for (const sensitiveUrl of [
      "https://store.example/b2b",
      "https://store.example/de/b2b",
      "https://store.example/zh-hans-cn/pay/secret_tok",
      "https://store.example/fil/newsletter/confirm?token=abc",
    ]) {
      const sEnv = createDomEnvironment({ url: sensitiveUrl });
      sEnv.parseSimpleHtmlInto(sEnv.document.body, '<main id="main-content"></main>');
      sEnv.evalScript(jsFiles.datastar);
      sEnv.evalScript(jsFiles.live);
      assert.equal(
        sEnv.window.SovretLive.isSoftNavEligible("/collections/all"),
        false,
        `soft-nav MUST be disabled on ${sensitiveUrl}`,
      );
    }

    // 10c. `#review_token=` preferred over `?review_token=`, hydrates input, opens <details>,
    //      and scrubs both query & fragment via history.replaceState + marks hard-nav.
    const revFragEnv = createDomEnvironment({
      url: "https://store.example/products/mug?variant=MUG-01&review_token=legacy_q#keep=1&review_token=frag_tok_999",
    });
    revFragEnv.parseSimpleHtmlInto(
      revFragEnv.document.body,
      '<main id="main-content"><details id="rev-box"><form data-sovret-review-form><input id="sv-rev-token" name="token_wire" value=""></form></details></main>',
    );
    revFragEnv.evalScript(jsFiles.datastar);
    revFragEnv.evalScript(jsFiles.live);
    assert.equal(revFragEnv.document.getElementById("sv-rev-token").value, "frag_tok_999");
    assert.equal(revFragEnv.document.getElementById("rev-box").open, true);
    assert.deepEqual(revFragEnv.historyCalls, ["/products/mug?variant=MUG-01#keep=1"]);
    assert.equal(revFragEnv.document.documentElement.dataset.requiresFullNav, "1");
    assert.equal(revFragEnv.window.SovretLive.isSoftNavEligible("/collections/all"), false);

    // 10d. Cookie-tossing shadowing & malformed percent-encoding resilience + auto CSRF header
    const capturedCalls = [];
    const csrfEnv = createDomEnvironment({
      url: "https://store.example/products/mug",
      fetchImpl: async (href, opts) => {
        capturedCalls.push({ href, opts });
        return {
          ok: true,
          status: 200,
          headers: { get: () => "application/json" },
          json: async () => ({ ok: true, cart_version: 2 }),
          text: async () => "{}",
        };
      },
    });
    csrfEnv.parseSimpleHtmlInto(csrfEnv.document.body, '<main id="main-content"></main>');
    csrfEnv.evalScript(jsFiles.datastar);
    csrfEnv.evalScript(jsFiles.live);

    // Tossed subdomain cookie + malformed percent-encoding BEFORE valid __Host-rc_cust_csrf
    csrfEnv.document.cookie =
      "rc_cust_csrf=%E0%A4%A; rc_cust_csrf=tossed_bad; __Host-rc_cust_csrf=real_host_tok";
    assert.equal(csrfEnv.window.SovretDatastar.readCustomerCsrfCookie(), "real_host_tok");
    assert.equal(csrfEnv.window.SovretLive.readCustomerCsrfCookie(), "real_host_tok");

    // Malformed tossed cookie alone returns "" without throwing URIError
    csrfEnv.document.cookie = "rc_cust_csrf=%E0%A4%A";
    assert.equal(csrfEnv.window.SovretDatastar.readCustomerCsrfCookie(), "");
    assert.equal(csrfEnv.window.SovretLive.readCustomerCsrfCookie(), "");

    // Fallback to rc_cust_csrf when __Host- is absent (local HTTP dev)
    csrfEnv.document.cookie = "other=1; rc_cust_csrf=dev_csrf_tok";
    assert.equal(csrfEnv.window.SovretDatastar.readCustomerCsrfCookie(), "dev_csrf_tok");

    // Mutating same-origin POSTs attach X-Sovret-Csrf automatically; GET does NOT
    csrfEnv.document.cookie = "rc_cust_csrf=tossed; __Host-rc_cust_csrf=host_csrf_42";
    await csrfEnv.window.SovretDatastar.fetchSameOrigin("/api/v1/store/cart/items", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mode: "add", lines: [] }),
    });
    await csrfEnv.window.SovretDatastar.fetchSameOrigin("/api/v1/store/checkout", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    await csrfEnv.window.SovretDatastar.fetchSameOrigin("/api/v1/store/waitlist", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}",
    });
    await csrfEnv.window.SovretDatastar.fetchSameOrigin("/api/v1/store/products", {
      method: "GET",
    });

    assert.equal(capturedCalls.length, 4);
    assert.equal(capturedCalls[0].opts.headers["X-Sovret-Csrf"], "host_csrf_42");
    assert.equal(capturedCalls[1].opts.headers["X-Sovret-Csrf"], "host_csrf_42");
    assert.equal(capturedCalls[2].opts.headers["X-Sovret-Csrf"], "host_csrf_42");
    assert.equal(capturedCalls[3].opts.headers && capturedCalls[3].opts.headers["X-Sovret-Csrf"], undefined);
  }

  // 11. Self-initiated cart mutations (`storefront-live.js`): do not pop up the
  //     "Your cart has been updated" toast when the tab's own WS cart echo beats the HTTP response,
  //     while still showing the toast for genuine external updates from other tabs.
  {
    const sockets = [];
    class FakeWebSocket {
      #listeners = new Map();
      constructor(wsUrl) {
        this.url = wsUrl;
        sockets.push(this);
      }
      addEventListener(type, fn) {
        if (!this.#listeners.has(type)) this.#listeners.set(type, []);
        this.#listeners.get(type).push(fn);
      }
      emitMessage(obj) {
        const list = (this.#listeners.get("message") || []).slice();
        const data = JSON.stringify(obj);
        for (const fn of list) fn({ data });
      }
    }

    let serverCartVersion = 1;
    let simulateExtraExternalVersion = null;
    const cartEnv = createDomEnvironment({
      url: "https://store.example/products/mug",
      htmlDataset: { storeSlug: "acme", catalogEpoch: "1", cartVersion: "1" },
      fetchImpl: async (href, opts) => {
        const u = new URL(href);
        if (u.pathname === "/api/v1/store/cart/items" && opts && opts.method === "POST") {
          serverCartVersion += 1;
          const myVer = serverCartVersion;
          // Simulate server publishing the WebSocket cart update BEFORE the HTTP response returns.
          sockets[0].emitMessage({ channel: "cart", cart_version: myVer });
          if (simulateExtraExternalVersion !== null) {
            sockets[0].emitMessage({ channel: "cart", cart_version: simulateExtraExternalVersion });
          }
          return {
            ok: true,
            status: 200,
            headers: { get: () => "application/json" },
            json: async () => ({ ok: true, cart_version: myVer, items: [{ quantity: myVer }] }),
            text: async () => "{}",
          };
        }
        if (u.pathname === "/api/v1/store/partials/cart") {
          return {
            ok: true,
            status: 200,
            headers: { get: () => "text/html; charset=utf-8" },
            text: async () =>
              `<aside id="sovret-cart-drawer" data-cart-version="${serverCartVersion}" data-item-count="${serverCartVersion}" data-open="false" hidden></aside>`,
          };
        }
        throw new Error(`unexpected fetch in cart toast test: ${href}`);
      },
    });
    cartEnv.window.WebSocket = FakeWebSocket;
    cartEnv.parseSimpleHtmlInto(
      cartEnv.document.body,
      '<main id="main-content">' +
        '<button id="atc-btn" type="button" data-sovret-add-to-cart data-variant-id="var-1">Add to Bag</button>' +
        '<button id="b2b-btn" type="button" data-sovret-b2b-add-quoted>Add Quoted</button>' +
        "</main>" +
        '<span id="sovret-cart-count">1</span>' +
        '<aside id="sovret-cart-drawer" data-cart-version="1" data-item-count="1" data-open="false" hidden></aside>' +
        '<div id="sovret-live-toast" hidden><span id="sovret-live-toast-msg"></span><button id="sovret-live-refresh-btn" type="button">Refresh</button></div>',
    );
    const toast = cartEnv.document.getElementById("sovret-live-toast");
    const toastMsg = cartEnv.document.getElementById("sovret-live-toast-msg");
    const atcBtn = cartEnv.document.getElementById("atc-btn");
    const b2bBtn = cartEnv.document.getElementById("b2b-btn");
    b2bBtn.dataset.quotedLinesJson = JSON.stringify([{ variant_id: "var-2", quantity: 1 }]);

    cartEnv.evalScript(jsFiles.datastar);
    cartEnv.evalScript(jsFiles.live);
    assert.equal(sockets.length, 1, "storefront-live.js should open one live WebSocket");

    // 11a. Add to Bag with WS echo arriving in-flight MUST NOT show "Your cart has been updated"
    await cartEnv.document.dispatchAsync({
      type: "click",
      target: atcBtn,
      button: 0,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
    });
    assert.equal(toast.hidden, true, "self-initiated Add to Bag must not show cart-updated toast");
    assert.equal(cartEnv.document.documentElement.dataset.cartVersion, "2");
    assert.equal(cartEnv.document.getElementById("sovret-cart-drawer").getAttribute("data-open"), "true");

    // 11b. B2B Add Quoted Items with WS echo in-flight MUST NOT show toast either
    await cartEnv.document.dispatchAsync({
      type: "click",
      target: b2bBtn,
      button: 0,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
    });
    assert.equal(toast.hidden, true, "self-initiated B2B Add Quoted must not show cart-updated toast");
    assert.equal(cartEnv.document.documentElement.dataset.cartVersion, "3");

    // 11c. Genuine external update from another tab (v4) DOES show "Your cart has been updated"
    serverCartVersion = 4;
    sockets[0].emitMessage({ channel: "cart", cart_version: 4 });
    assert.equal(toast.hidden, false, "external cart update on focused tab should show toast");
    assert.equal(toastMsg.textContent, "Your cart has been updated");

    // 11d. Subsequent self-initiated Add to Bag (v5) refreshes drawer and clears the stale toast
    await cartEnv.document.dispatchAsync({
      type: "click",
      target: atcBtn,
      button: 0,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
    });
    assert.equal(toast.hidden, true, "self-initiated add after external update should clear stale toast");
    assert.equal(cartEnv.document.documentElement.dataset.cartVersion, "5");

    // 11e. Concurrent external update (v7) arriving during local mutation (v6) still surfaces toast
    simulateExtraExternalVersion = 7;
    await cartEnv.document.dispatchAsync({
      type: "click",
      target: atcBtn,
      button: 0,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
    });
    simulateExtraExternalVersion = null;
    assert.equal(toast.hidden, false, "concurrent newer external cart version should still show toast");
    assert.equal(toastMsg.textContent, "Your cart has been updated");
  }

  // =========================================================================
  // 12. WASM SRI, Strict Cleartext Refusal, Token Isolation & Fragment Scrubbing:
  //     12a. WASM SRI enforcement in checkout.js & portal.js (fail closed
  //          on missing/mismatched SRI, query/hash/dir skew; dev fallback only on
  //          explicit data-sovret-dev-mode="true" with no SRI)
  //     12b. Strict tier cleartext refusal in portal.js (messages & licenses)
  //     12c. Tenant-scoped sessionStorage portal token isolation & legacy cleanup
  //     12d. Thorough #k= VIP fragment scrubbing across checkout.js & storefront-live.js
  // =========================================================================
  {
    // 12a. checkout.js & portal.js SRI enforcement
    const tamperedJsBytes = new TextEncoder().encode("export default async function evil(){}\n");
    const tamperedBinBytes = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0xff, 0xff, 0xff, 0xff]);
    const badSriCases = [
      {
        name: "missing SRI without dev mode",
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
        },
        jsBytes: TEST_WASM_JS_BYTES,
        binBytes: TEST_WASM_BIN_BYTES,
        expectImportCalls: 0,
      },
      {
        name: "mismatched JS SRI",
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        jsBytes: tamperedJsBytes,
        binBytes: TEST_WASM_BIN_BYTES,
        expectImportCalls: 0,
      },
      {
        name: "mismatched JS SRI even in loopback dev mode",
        checkoutUrl: "http://localhost/checkout",
        portalUrl: "http://localhost/portal",
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          sovretDevMode: "true",
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        jsBytes: tamperedJsBytes,
        binBytes: TEST_WASM_BIN_BYTES,
        expectImportCalls: 0,
      },
      {
        name: "data-sovret-dev-mode on https://store.example still requires SRI",
        checkoutUrl: "https://store.example/checkout",
        portalUrl: "https://store.example/portal",
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          sovretDevMode: "true",
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
        },
        jsBytes: TEST_WASM_JS_BYTES,
        binBytes: TEST_WASM_BIN_BYTES,
        expectImportCalls: 0,
      },
      {
        name: "data-sovret-dev-mode on https://localhost still requires SRI",
        checkoutUrl: "https://localhost/checkout",
        portalUrl: "https://localhost/portal",
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          sovretDevMode: "true",
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
        },
        jsBytes: TEST_WASM_JS_BYTES,
        binBytes: TEST_WASM_BIN_BYTES,
        expectImportCalls: 0,
      },
      {
        name: "data-sovret-dev-mode on non-loopback http://localhost.evil.example still requires SRI",
        checkoutUrl: "http://localhost.evil.example/checkout",
        portalUrl: "http://localhost.evil.example/portal",
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          sovretDevMode: "true",
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
        },
        jsBytes: TEST_WASM_JS_BYTES,
        binBytes: TEST_WASM_BIN_BYTES,
        expectImportCalls: 0,
      },
      {
        name: "missing browser script SRI support fails closed",
        disableScriptSri: true,
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        jsBytes: TEST_WASM_JS_BYTES,
        binBytes: TEST_WASM_BIN_BYTES,
        expectImportCalls: 0,
      },
      {
        name: "Vary Sec-Fetch-Dest TOCTOU (valid fetch, tampered script) fails closed",
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        jsBytesForFetch: TEST_WASM_JS_BYTES,
        jsBytes: tamperedJsBytes,
        binBytes: TEST_WASM_BIN_BYTES,
        expectImportCalls: 0,
      },
      {
        name: "mismatched WASM binary SRI",
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        jsBytes: TEST_WASM_JS_BYTES,
        binBytes: tamperedBinBytes,
        expectWasmInit: 0,
      },
      {
        name: "query string on wasmJsPath",
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js?evil=1",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        jsBytes: TEST_WASM_JS_BYTES,
        binBytes: TEST_WASM_BIN_BYTES,
        expectImportCalls: 0,
      },
      {
        name: "mismatched release dirs between js and wasm",
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.2.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        jsBytes: TEST_WASM_JS_BYTES,
        binBytes: TEST_WASM_BIN_BYTES,
        expectImportCalls: 0,
      },
    ];

    for (const tc of badSriCases) {
      let wasmInitCount = 0;
      const env = createDomEnvironment({
        url: tc.checkoutUrl || "https://store.example/checkout",
        disableScriptSri: Boolean(tc.disableScriptSri),
        htmlDataset: tc.dataset,
        fetchImpl: async (href, opts) => {
          if (href.endsWith(".js")) {
            const b = opts?.destination === "script" ? tc.jsBytes : (tc.jsBytesForFetch || tc.jsBytes);
            return makeWasmAssetResponse(b);
          }
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(tc.binBytes);
          throw new Error("unexpected fetch " + href);
        },
        wasmFactory: async () => ({
          default: async () => {
            wasmInitCount += 1;
          },
          generate_strict_account_id_bytes: () => new TextEncoder().encode("AAAA"),
          wipe_bytes(b) {
            b.fill(0);
          },
        }),
      });
      env.parseSimpleHtmlInto(
        env.document.body,
        '<button id="sovret-generate-strict-id">Gen</button><span id="sovret-strict-id-status"></span>',
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.checkout);
      await env.document
        .getElementById("sovret-generate-strict-id")
        .dispatchAsync({ type: "click", preventDefault() {} });
      if (tc.expectImportCalls !== undefined) {
        assert.equal(env.importCalls.length, tc.expectImportCalls, `checkout SRI (${tc.name})`);
      }
      assert.equal(wasmInitCount, 0, `checkout SRI (${tc.name}): WASM must never instantiate`);
      assert.match(
        env.document.getElementById("sovret-strict-id-status").textContent,
        /Failed to generate Strict ID/,
      );

      // Same negative check on portal.js
      let portalInitCount = 0;
      const pEnv = createDomEnvironment({
        url: tc.portalUrl || "https://store.example/portal",
        disableScriptSri: Boolean(tc.disableScriptSri),
        htmlDataset: tc.dataset,
        fetchImpl: async (href, opts) => {
          if (href.endsWith(".js")) {
            const b = opts?.destination === "script" ? tc.jsBytes : (tc.jsBytesForFetch || tc.jsBytes);
            return makeWasmAssetResponse(b);
          }
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(tc.binBytes);
          throw new Error("unexpected fetch " + href);
        },
        wasmFactory: async () => ({
          default: async () => {
            portalInitCount += 1;
          },
          validate_strict_account_id: () => vectors.strict_account_id,
          decrypt_rcenc_strict_customer: () => new TextEncoder().encode("{}"),
          wipe_bytes(b) {
            b.fill(0);
          },
        }),
      });
      pEnv.parseSimpleHtmlInto(
        pEnv.document.body,
        `<form id="sovret-portal-unlock-form"><input name="strict_account_id" value="${vectors.strict_account_id}"></form>` +
          `<div id="sovret-portal-order-panel" data-envelope-hex="00" data-order-id-hex="${vectors.order_id_hex}"><span data-sovret-portal-status></span><div data-sovret-portal-decrypted></div></div>`,
      );
      pEnv.evalScript(jsFiles.portal);
      await pEnv.document
        .getElementById("sovret-portal-unlock-form")
        .dispatchAsync({ type: "submit", preventDefault() {} });
      if (tc.expectImportCalls !== undefined) {
        assert.equal(pEnv.importCalls.length, tc.expectImportCalls, `portal SRI (${tc.name})`);
      }
      assert.equal(portalInitCount, 0, `portal SRI (${tc.name}): WASM must never instantiate`);
    }

    // Valid sha256 SRI (single-fetch strict-CSP native script SRI) + valid loopback dev-mode fallback without SRI
    for (const okCase of [
      {
        name: "sha256 SRI (strict-CSP single-fetch native script SRI)",
        url: "https://store.example/checkout",
        expectScriptSri: TEST_WASM_JS_SRI_256,
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI_256,
          wasmBinIntegrity: TEST_WASM_BIN_SRI_256,
        },
      },
      {
        name: "explicit loopback dev-mode fallback without SRI (localhost)",
        url: "http://localhost/checkout",
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          sovretDevMode: "true",
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
        },
      },
      {
        name: "explicit loopback dev-mode fallback without SRI (127.0.0.1:8080)",
        url: "http://127.0.0.1:8080/checkout",
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          sovretDevMode: "true",
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
        },
      },
      {
        name: "explicit loopback dev-mode fallback without SRI ([::1]:8080)",
        url: "http://[::1]:8080/checkout",
        dataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          sovretDevMode: "true",
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
        },
      },
    ]) {
      let okInit = 0;
      let jsFetchCount = 0;
      const env = createDomEnvironment({
        url: okCase.url,
        htmlDataset: okCase.dataset,
        fetchImpl: async (href, opts) => {
          if (href.endsWith(".js")) {
            jsFetchCount += 1;
            if (jsFetchCount > 1) throw new Error("TOCTOU check: duplicate WASM JS fetch");
            assert.equal(opts?.destination, "script", "WASM JS must load via native module <script>");
            return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          }
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          throw new Error("unexpected fetch " + href);
        },
        wasmFactory: async () => ({
          default: async (arg) => {
            assert.ok(arg && arg.module_or_path instanceof ArrayBuffer);
            okInit += 1;
          },
          generate_strict_account_id_bytes: () => new TextEncoder().encode("ABCD-EFGH"),
          wipe_bytes(b) {
            b.fill(0);
          },
        }),
      });
      env.parseSimpleHtmlInto(
        env.document.body,
        '<input id="sovret-strict-account-id"><button id="sovret-generate-strict-id">Gen</button><span id="sovret-strict-id-status"></span>',
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.checkout);
      await env.document
        .getElementById("sovret-generate-strict-id")
        .dispatchAsync({ type: "click", preventDefault() {} });
      assert.equal(okInit, 1, `checkout SRI (${okCase.name}) should succeed`);
      assert.equal(env.document.getElementById("sovret-strict-account-id").value, "ABCD-EFGH");
      if (okCase.expectScriptSri) {
        assert.equal(jsFetchCount, 1, "exactly one authenticated JS script fetch");
        assert.equal(env.scriptLoads.length, 1, "single <script type=module integrity=...>");
        assert.equal(env.scriptLoads[0].integrity, okCase.expectScriptSri);
        assert.equal(env.scriptLoads[0].type, "module");
        assert.equal(env.scriptLoads[0].crossOrigin, "anonymous");
        assert.ok(env.importCalls.every((s) => !s.startsWith("blob:")), "zero blob: imports");
      }

      // Same positive check on portal.js
      let pOkInit = 0;
      let pJsFetchCount = 0;
      const pEnv = createDomEnvironment({
        url: okCase.url.replace("/checkout", "/portal"),
        htmlDataset: okCase.dataset,
        fetchImpl: async (href, opts) => {
          if (href.endsWith(".js")) {
            pJsFetchCount += 1;
            if (pJsFetchCount > 1) throw new Error("TOCTOU check: duplicate portal WASM JS fetch");
            assert.equal(opts?.destination, "script", "portal WASM JS must load via native module <script>");
            return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          }
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          throw new Error("unexpected fetch " + href);
        },
        wasmFactory: async () => ({
          default: async (arg) => {
            assert.ok(arg && arg.module_or_path instanceof ArrayBuffer);
            pOkInit += 1;
          },
          validate_strict_account_id: () => vectors.strict_account_id,
          decrypt_rcenc_strict_customer: () => new TextEncoder().encode('{"full_name":"Ada"}'),
          wipe_bytes(b) {
            b.fill(0);
          },
        }),
      });
      pEnv.parseSimpleHtmlInto(
        pEnv.document.body,
        `<form id="sovret-portal-unlock-form"><input name="strict_account_id" value="${vectors.strict_account_id}"></form>` +
          `<div id="sovret-portal-order-panel" data-envelope-hex="00" data-order-id-hex="${vectors.order_id_hex}"><span data-sovret-portal-status></span><div data-sovret-portal-decrypted></div></div>`,
      );
      pEnv.evalScript(jsFiles.portal);
      await pEnv.document
        .getElementById("sovret-portal-unlock-form")
        .dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(pOkInit, 1, `portal SRI (${okCase.name}) should succeed`);
      if (okCase.expectScriptSri) {
        assert.equal(pJsFetchCount, 1, "portal: exactly one authenticated JS script fetch");
        assert.equal(pEnv.scriptLoads.length, 1, "portal: single <script type=module integrity=...>");
        assert.equal(pEnv.scriptLoads[0].integrity, okCase.expectScriptSri);
        assert.equal(pEnv.scriptLoads[0].type, "module");
        assert.equal(pEnv.scriptLoads[0].crossOrigin, "anonymous");
        assert.ok(pEnv.importCalls.every((s) => !s.startsWith("blob:")), "portal: zero blob: imports");
      }
    }

    // 12b. Strict tier cleartext injection refusal in portal.js
    {
      const strictPortalEnv = createDomEnvironment({
        url: "https://store.example/portal",
        htmlDataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        wasmFactory: async () => ({
          default: async () => {},
          verify_skl_json: () => vectors.verified_skl_summary_json,
          validate_strict_account_id: () => vectors.strict_account_id,
          derive_strict_session_json: () => vectors.strict_session_json,
          encrypt_rcenc_xwing: () => new Uint8Array([0xbb, 0x03]),
          wipe_bytes(b) {
            b.fill(0);
          },
        }),
        fetchImpl: async (href) => {
          if (href.endsWith(".js")) return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          if (href.includes("/.well-known/sovret-skl.json")) {
            return { ok: true, status: 200, text: async () => vectors.valid_skl_json };
          }
          if (href.includes("/api/v1/store/portal/order")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                order_id_hex: vectors.order_id_hex,
                order_number: "SOV-STRICT-99",
                status: "paid",
                currency: "EUR",
                total_minor: 5000,
                privacy_tier: "strict",
                encrypted_fulfillment_hex: "aa",
                license_deliveries: [
                  { title: "Spoof License 1", plaintext_key: "PHISH-LIC-KEY-1" },
                  { title: "Spoof License 2", plaintext_license_key: "PHISH-LIC-KEY-2" },
                ],
                messages: [
                  { sender: "store", plaintext_body: "SPOOFED-PLAIN-STORE-MSG" },
                  {
                    sender: "store",
                    plaintext_body: "SPOOFED-OVERRIDE-MSG",
                    encrypted_body_rcenc_hex: "ccdd",
                  },
                  { sender: "system", plaintext_body: "[AI Assistant] SPOOFED-AI-PHISH" },
                ],
              }),
            };
          }
          if (href.includes("/api/v1/store/portal/messages")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                created_at: "2026-12-05T10:00:00Z",
                ai_reply: "SPOOFED-POST-AI-REPLY",
              }),
            };
          }
          throw new Error("unexpected fetch " + href);
        },
      });
      strictPortalEnv.parseSimpleHtmlInto(
        strictPortalEnv.document.body,
        '<form id="sovret-portal-lookup-form"><input name="portal_token" value="ptok-strict-1"><button type="submit">Go</button></form>' +
          '<p id="sovret-portal-lookup-status"></p><div id="sovret-portal-live-root" hidden></div>',
      );
      strictPortalEnv.evalScript(jsFiles.portal);
      await strictPortalEnv.document
        .getElementById("sovret-portal-lookup-form")
        .dispatchAsync({ type: "submit", preventDefault() {} });

      const liveRoot = strictPortalEnv.document.getElementById("sovret-portal-live-root");
      const renderedText = liveRoot.textContent;
      for (const forbidden of [
        "PHISH-LIC-KEY-1",
        "PHISH-LIC-KEY-2",
        "SPOOFED-PLAIN-STORE-MSG",
        "SPOOFED-OVERRIDE-MSG",
        "SPOOFED-AI-PHISH",
      ]) {
        assert.equal(
          renderedText.includes(forbidden),
          false,
          `Strict portal MUST NEVER render server plaintext (${forbidden})`,
        );
      }
      assert.equal(
        liveRoot.querySelectorAll("[data-sovret-e2ee-msg]").length,
        1,
        "message with both plaintext_body and encrypted_body_rcenc_hex MUST render E2EE slot only",
      );
      assert.equal(
        liveRoot.querySelectorAll("[data-sovret-strict-plaintext-blocked='true']").length,
        4,
        "plaintext-only licenses and messages MUST fail closed with blocked notice",
      );

      // Local buyer echo after encrypting message renders buyer's own text, while blocking server ai_reply
      const unlockInp = strictPortalEnv.document.getElementById("portal-strict-id");
      unlockInp.value = vectors.strict_account_id;
      const msgArea = strictPortalEnv.document.getElementById("sovret-portal-message-input");
      msgArea.value = "Buyer local echo message";
      await strictPortalEnv.document
        .getElementById("sovret-portal-message-form")
        .dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(
        liveRoot.textContent.includes("Buyer local echo message"),
        true,
        "local buyer echo should render",
      );
      assert.equal(
        liveRoot.textContent.includes("SPOOFED-POST-AI-REPLY"),
        false,
        "server ai_reply plaintext MUST NOT render in Strict mode",
      );
    }

    // 12c. Tenant-scoped sessionStorage portal token isolation & legacy key cleanup
    {
      const sharedSession = new Map();
      sharedSession.set("sovret_portal_token", "legacy-unscoped-tok");
      const tenantA = "11111111111111111111111111111111";
      const tenantB = "22222222222222222222222222222222";
      sharedSession.set("sovret_portal_token:" + tenantA, "store-a-secret-token");

      const sentTokensToStoreB = [];
      const storeBEnv = createDomEnvironment({
        url: "https://shared.example/portal?store=store-b",
        sessionStorageMap: sharedSession,
        htmlDataset: {
          privacyTier: "strict",
          storeSlug: "store-b",
          tenantIdHex: tenantB,
        },
        fetchImpl: async (href, opts) => {
          if (href.includes("/api/v1/store/portal/order")) {
            sentTokensToStoreB.push(opts && opts.headers && opts.headers["X-Sovret-Portal-Token"]);
            return { ok: false, status: 401, json: async () => ({}) };
          }
          throw new Error("unexpected fetch " + href);
        },
      });
      storeBEnv.parseSimpleHtmlInto(
        storeBEnv.document.body,
        '<div id="sovret-portal-live-root" hidden></div>',
      );
      storeBEnv.evalScript(jsFiles.portal);
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(
        sentTokensToStoreB.length,
        0,
        "Store B MUST NOT send Store A's or legacy unscoped portal token",
      );
      assert.equal(
        sharedSession.has("sovret_portal_token"),
        false,
        "legacy unscoped sovret_portal_token key MUST be cleaned",
      );
      assert.equal(
        sharedSession.get("sovret_portal_token:" + tenantA),
        "store-a-secret-token",
        "Store A's scoped token MUST remain untouched",
      );
    }

    // 12d. Thorough #k= VIP fragment scrubbing (checkout.js without ds/panel + storefront-live.js)
    {
      // checkout.js without SovretDatastar and without any VIP panel still scrubs #k= immediately!
      const noDsEnv = createDomEnvironment({
        url: "https://store.example/checkout?store=demo#keep=1&k=SUPERSECRETKEY",
      });
      noDsEnv.evalScript(jsFiles.checkout);
      assert.equal(noDsEnv.window.location.hash, "#keep=1", "checkout.js scrubs #k= even without SovretDatastar");
      assert.deepEqual(noDsEnv.historyCalls, ["/checkout?store=demo#keep=1"]);

      // storefront-live.js on a public page scrubs #k= immediately, disables soft-nav, and exposes no handoff
      const livePubVipEnv = createDomEnvironment({
        url: "https://store.example/products/mug?variant=MUG-01#foo=bar&k=LEAKEDVIPSEED",
      });
      livePubVipEnv.parseSimpleHtmlInto(
        livePubVipEnv.document.body,
        '<main id="main-content"><button id="var-btn" data-sovret-variant-btn data-sku="MUG-02" data-variant-id="v2" data-available="true"></button></main>',
      );
      livePubVipEnv.evalScript(jsFiles.datastar);
      livePubVipEnv.evalScript(jsFiles.live);
      assert.equal(livePubVipEnv.window.location.hash, "#foo=bar", "storefront-live.js scrubs #k= on load");
      assert.equal(livePubVipEnv.document.documentElement.dataset.requiresFullNav, "1");
      assert.equal(livePubVipEnv.window.SovretLive.isSoftNavEligible("/collections/all"), false);
      assert.equal(livePubVipEnv.window.SovretLive.consumeVipFragment(), "", "no handoff on non-VIP page");

      // Late hashchange injecting #k= is also scrubbed immediately
      livePubVipEnv.window.location.hash = "#k=LATEKEY&ok=2";
      await livePubVipEnv.window.dispatchWindowEvent("hashchange");
      assert.equal(livePubVipEnv.window.location.hash, "#ok=2", "hashchange scrubs #k=");

      // Combined storefront-live.js -> checkout.js load order on VIP unlock page still decrypts cleanly!
      let handoffVipSeen = null;
      const comboEnv = createDomEnvironment({
        url: "https://store.example/drop/vip?store=demo#k=COMBOSEED99",
        htmlDataset: {
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        fetchImpl: async (href) => {
          if (href.endsWith(".js")) return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          throw new Error("unexpected fetch " + href);
        },
        wasmFactory: async () => ({
          default: async () => {},
          decrypt_private_product_vip_fragment(_ct, _tid, _rid, _tier, _ver, _vip, frag) {
            handoffVipSeen = frag;
            return new TextEncoder().encode("VIP decrypted ok");
          },
          wipe_bytes(b) {
            b.fill(0);
          },
        }),
      });
      comboEnv.parseSimpleHtmlInto(
        comboEnv.document.body,
        `<main id="main-content"><div data-sovret-private-unlock data-access-mode="vip" data-schema-version="1" data-envelope-hex="aa" data-resource-id-hex="${vectors.order_id_hex}" data-vip-group-id-hex="${vectors.order_id_hex}"><span data-sovret-unlock-status></span><div data-sovret-unlocked-body hidden></div></div></main>`,
      );
      comboEnv.evalScript(jsFiles.datastar);
      comboEnv.evalScript(jsFiles.live);
      assert.equal(comboEnv.window.location.hash, "", "storefront-live.js scrubbed #k= immediately");
      comboEnv.evalScript(jsFiles.checkout);
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(handoffVipSeen, "#k=COMBOSEED99", "checkout.js received one-shot scrubbed VIP fragment");
      assert.equal(comboEnv.window.SovretLive.consumeVipFragment(), "", "handoff fragment wiped after single read");
    }
  }

  // =========================================================================
  // 13. Storefront Checkout & Portal Contract + E2EE Test Suite
  // =========================================================================
  const e2eeContractResults = {
    rcvip_derived_fragment: null,
    license_aad_call: null,
    file_dek_grant_aad_call: null,
  };
  {
    const hexToBytesLocal = (h) => {
      const out = new Uint8Array(h.length / 2);
      for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(h.slice(i * 2, i * 2 + 2), 16);
      return out;
    };
    const bytesToHexLocal = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

    // 13a. checkout.js: Free-shipping promo (`discount_minor: 0`), `lines` in promo-preview,
    //      and `is_b2b` + `locale` query params on `/api/v1/store/payment-methods`
    {
      const pmRequests = [];
      const promoBodies = [];
      const checkoutBodies = [];
      let promoMode = "free_ship_flag";
      const env = createDomEnvironment({
        url: "https://store.example/checkout?store=demo",
        htmlDataset: {
          storeSlug: "demo",
          privacyTier: "legacy",
          tenantIdHex: vectors.tenant_id_hex,
        },
        fetchImpl: async (href, opts) => {
          if (href.includes("/api/v1/store/payment-methods")) {
            pmRequests.push(href);
            return {
              ok: true,
              status: 200,
              json: async () => ({
                methods: [
                  { id: "pm-b2b-inv", display_name: "Net-30 Invoice", method_kind: "b2b_invoice" },
                ],
              }),
            };
          }
          if (href.includes("/api/v1/store/promo-preview")) {
            promoBodies.push(JSON.parse(opts.body));
            if (promoMode === "free_ship_flag") {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  valid: true,
                  code: "FREESHIP",
                  discount_minor: 0,
                  free_shipping: true,
                }),
              };
            }
            if (promoMode === "free_ship_msg") {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  valid: true,
                  code: "SHIPZERO",
                  discount_minor: 0,
                  message: "Free shipping will be applied at checkout.",
                }),
              };
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                valid: true,
                code: "BOGO2",
                discount_minor: 0,
                message: "Add 1 more eligible item to unlock Buy 2 Get 1.",
              }),
            };
          }
          if (href.includes("/api/v1/store/checkout")) {
            checkoutBodies.push(JSON.parse(opts.body));
            return {
              ok: true,
              status: 200,
              json: async () => ({
                order_number: "SOV-PROMO-1",
                status: "paid",
                portal_access_token: "ptok-promo-1",
              }),
            };
          }
          if (href.includes("/api/v1/store/cart/items")) {
            return { ok: true, status: 200, json: async () => ({}) };
          }
          throw new Error("unexpected fetch in 13a: " + href);
        },
      });
      env.document.documentElement.setAttribute("lang", "de-DE");
      env.parseSimpleHtmlInto(
        env.document.body,
        [
          `<form id="sovret-checkout-form" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-subtotal-minor="4000" data-shipping-minor="800" data-lines-json='[{"variant_id":"var-1","quantity":2},{"variant_id":"var-2","quantity":1}]'>`,
          '  <input name="destination_country" value="DE">',
          '  <input name="full_name" value="Alice B2B">',
          '  <input name="email" value="alice@corp.example">',
          '  <input name="buyer_vat_id" value="">',
          '  <div id="sovret-payment-methods"></div>',
          '  <input id="sovret-promo-input" value="FREESHIP">',
          '  <button id="sovret-promo-apply" type="button">Apply</button>',
          '  <button id="sovret-promo-clear" type="button" hidden>Clear</button>',
          '  <span id="sovret-promo-feedback"></span>',
          '  <span id="sovret-summary-shipping">€8.00</span>',
          '  <span id="sovret-summary-total">€48.00</span>',
          '  <span id="sovret-checkout-status"></span>',
          '  <button id="sovret-checkout-submit" type="submit">Complete Order</button>',
          "</form>",
        ].join(""),
      );
      env.evalScript(jsFiles.datastar);
      env.window.SovretLive = {
        async fetchAndSolvePow() {
          return { sessionNonce: "n-13a", powPayloadB64: "p-13a", requireQueueToken: false };
        },
      };
      env.evalScript(jsFiles.checkout);
      await new Promise((r) => setTimeout(r, 15));

      // Initial payment-methods fetch is B2C (`is_b2b=false`) with locale=`de-DE`
      assert.ok(pmRequests.length >= 1, "13a: initial payment-methods fetched");
      const firstPmUrl = new URL(pmRequests[0]);
      assert.equal(firstPmUrl.searchParams.get("is_b2b"), "false");
      assert.equal(firstPmUrl.searchParams.get("locale"), "de-DE");
      assert.equal(firstPmUrl.searchParams.get("order_minor"), "4800");

      // Entering B2B VAT ID re-fetches payment-methods with `is_b2b=true`
      const vatInput = env.document.querySelector('input[name="buyer_vat_id"]');
      vatInput.value = "DE123456789";
      await vatInput.dispatchAsync({ type: "change" });
      await new Promise((r) => setTimeout(r, 10));
      const b2bPmUrl = new URL(pmRequests[pmRequests.length - 1]);
      assert.equal(b2bPmUrl.searchParams.get("is_b2b"), "true", "13a: B2B VAT ID sets is_b2b=true");

      // Apply free-shipping promo (`free_shipping: true, discount_minor: 0`)
      await env.document.getElementById("sovret-promo-apply").dispatchAsync({ type: "click", preventDefault() {} });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(promoBodies.length, 1);
      assert.deepEqual(
        promoBodies[0].lines,
        [
          { variant_id: "var-1", quantity: 2 },
          { variant_id: "var-2", quantity: 1 },
        ],
        "13a: promo-preview must pass sanitized lines for BuyXGetY",
      );
      const fmtDeEur = (minor) => new Intl.NumberFormat("de-DE", { style: "currency", currency: "EUR" }).format(minor / 100);
      assert.equal(env.document.getElementById("sovret-summary-shipping").textContent, "Free");
      assert.equal(env.document.getElementById("sovret-summary-total").textContent, fmtDeEur(4000));
      assert.equal(env.document.getElementById("sovret-promo-clear").hidden, false);
      assert.equal(
        new URL(pmRequests[pmRequests.length - 1]).searchParams.get("order_minor"),
        "4000",
        "13a: free shipping lowers payment-methods order_minor",
      );

      // Submit order and confirm `promo_code: "FREESHIP"` is sent
      await env.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(checkoutBodies.length, 1);
      assert.equal(checkoutBodies[0].promo_code, "FREESHIP");

      // Message-only free-shipping fallback also applies
      promoMode = "free_ship_msg";
      env.document.getElementById("sovret-promo-input").value = "SHIPZERO";
      await env.document.getElementById("sovret-promo-apply").dispatchAsync({ type: "click", preventDefault() {} });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(env.document.getElementById("sovret-summary-shipping").textContent, "Free");
      assert.equal(env.document.getElementById("sovret-promo-feedback").dataset.tone, "success");

      // Unmet BuyXGetY (`discount_minor: 0`, non-free-shipping message) MUST NOT apply
      promoMode = "unmet_bogo";
      env.document.getElementById("sovret-promo-input").value = "BOGO2";
      await env.document.getElementById("sovret-promo-apply").dispatchAsync({ type: "click", preventDefault() {} });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(env.document.getElementById("sovret-promo-feedback").dataset.tone, "error");
      assert.equal(env.document.getElementById("sovret-summary-shipping").textContent, fmtDeEur(800));
    }

    // 13b. checkout.js EU/UK 14-day withdrawal waiver + GDPR Art. 7 consents + Level 3 PoW queue-token
    {
      // Proactive queue-token + combined waiver + Strict consent force-false
      const qtRequests = [];
      const checkoutCalls = [];
      const strictEnv = createDomEnvironment({
        url: "https://store.example/checkout?store=demo",
        htmlDataset: {
          storeSlug: "demo",
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        wasmFactory: async () => ({
          default: async () => {},
          verify_skl_json: () => vectors.verified_skl_summary_json,
          validate_strict_account_id: () => vectors.strict_account_id,
          derive_strict_session_json: () => vectors.strict_session_json,
          encrypt_rcenc_xwing: () => new Uint8Array([0xaa, 0xbb]),
          wipe_bytes(b) {
            b.fill(0);
          },
        }),
        fetchImpl: async (href, opts) => {
          if (href.endsWith(".js")) return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          if (href.includes("/.well-known/sovret-skl.json")) {
            return { ok: true, status: 200, text: async () => vectors.valid_skl_json };
          }
          if (href.includes("/api/v1/store/pow/queue-token")) {
            qtRequests.push(JSON.parse(opts.body));
            return {
              ok: true,
              status: 200,
              json: async () => ({ queue_token: "qt-proactive-99", session_nonce: "sess-qt-99", not_before_unix: 0 }),
            };
          }
          if (href.includes("/api/v1/store/checkout")) {
            checkoutCalls.push({ body: JSON.parse(opts.body), headers: opts.headers });
            return {
              ok: true,
              status: 200,
              json: async () => ({ order_number: "SOV-QT-1", status: "paid", portal_access_token: "pt-qt-1" }),
            };
          }
          if (href.includes("/api/v1/store/cart/items")) {
            return { ok: true, status: 200, json: async () => ({}) };
          }
          throw new Error("unexpected fetch in 13b-strict: " + href);
        },
      });
      strictEnv.parseSimpleHtmlInto(
        strictEnv.document.body,
        [
          `<form id="sovret-checkout-form" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-consent-policy-version="gdpr-2026-v1" data-lines-json='[{"variant_id":"v1","quantity":1}]'>`,
          '  <input name="destination_country" value="DE">',
          `  <input id="sovret-strict-account-id" value="${vectors.strict_account_id}">`,
          '  <input id="eu-waiver" type="checkbox" name="eu_digital_waiver_accepted" data-sovret-eu-waiver data-waiver-version="2026-eu-v1" required>',
          '  <input id="c-mkt" type="checkbox" data-sovret-consent="marketing_email_opt_in" checked>',
          '  <input id="c-ai" type="checkbox" name="ai_personalization_opt_in" checked>',
          '  <span id="sovret-checkout-status"></span>',
          '  <button id="sovret-checkout-submit" type="submit">Pay</button>',
          "</form>",
        ].join(""),
      );
      strictEnv.evalScript(jsFiles.datastar);
      strictEnv.window.SovretLive = {
        async fetchAndSolvePow(scope) {
          assert.equal(scope, "checkout");
          return { sessionNonce: "n-qt-1", powPayloadB64: "p-qt-1", requireQueueToken: true };
        },
      };
      strictEnv.evalScript(jsFiles.checkout);

      // Required unchecked EU waiver MUST block submission with zero network calls!
      await strictEnv.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(checkoutCalls.length, 0, "13b: unchecked required EU waiver blocks checkout");
      assert.match(strictEnv.document.getElementById("sovret-checkout-status").textContent, /EU\/UK 14-day/);

      // Check EU waiver and submit
      strictEnv.document.getElementById("eu-waiver").checked = true;
      await strictEnv.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(qtRequests.length, 1, "13b: proactive requireQueueToken calls /pow/queue-token");
      assert.equal(qtRequests[0].scope, "checkout");
      assert.equal(checkoutCalls.length, 1);
      assert.equal(checkoutCalls[0].headers["X-Sovret-Queue-Token"], "qt-proactive-99");
      assert.equal(checkoutCalls[0].body.queue_token, "qt-proactive-99");
      assert.deepEqual(checkoutCalls[0].body.eu_withdrawal_waiver, {
        accepted_immediate_performance: true,
        acknowledged_loss_of_withdrawal_right: true,
        waiver_version: "2026-eu-v1",
      });
      assert.deepEqual(
        checkoutCalls[0].body.consents,
        {
          marketing_email_opt_in: false,
          abandoned_cart_opt_in: false,
          ai_personalization_opt_in: false,
          review_magic_link_opt_in: false,
          carrier_data_sharing_opt_in: false,
          policy_version: "gdpr-2026-v1",
        },
        "13b: Strict mode MUST force all 5 GDPR consent opt-ins false",
      );

      // Reactive 429 queue_token_required retry + two-prong EU waiver + Enhanced consents
      let reactiveAttempts = 0;
      let powCalls = 0;
      const enhancedBodies = [];
      const enhEnv = createDomEnvironment({
        url: "https://store.example/checkout?store=demo",
        htmlDataset: {
          storeSlug: "demo",
          privacyTier: "legacy",
          tenantIdHex: vectors.tenant_id_hex,
        },
        fetchImpl: async (href, opts) => {
          if (href.includes("/api/v1/store/pow/queue-token")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({ queue_token: "qt-reactive-77", session_nonce: "sess-re-77" }),
            };
          }
          if (href.includes("/api/v1/store/checkout")) {
            reactiveAttempts += 1;
            const b = JSON.parse(opts.body);
            enhancedBodies.push({ body: b, headers: opts.headers });
            if (reactiveAttempts === 1) {
              return {
                ok: false,
                status: 429,
                json: async () => ({ error_code: "queue_token_required", require_queue_token: true }),
              };
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({ order_number: "SOV-RE-2", status: "paid", portal_access_token: "pt-re-2" }),
            };
          }
          if (href.includes("/api/v1/store/cart/items")) {
            return { ok: true, status: 200, json: async () => ({}) };
          }
          throw new Error("unexpected fetch in 13b-reactive: " + href);
        },
      });
      enhEnv.parseSimpleHtmlInto(
        enhEnv.document.body,
        [
          `<form id="sovret-checkout-form" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-lines-json='[{"variant_id":"v1","quantity":1}]'>`,
          '  <input name="destination_country" value="DE">',
          '  <input id="w-imm" type="checkbox" name="accepted_immediate_performance" checked>',
          '  <input id="w-ack" type="checkbox" name="acknowledged_loss_of_withdrawal_right">',
          '  <input id="g-mkt" type="checkbox" name="consents.marketing_email_opt_in" checked>',
          '  <input id="g-car" type="checkbox" data-sovret-consent="carrier_data_sharing_opt_in" checked>',
          '  <span id="sovret-checkout-status"></span>',
          '  <button type="submit">Pay</button>',
          "</form>",
        ].join(""),
      );
      enhEnv.evalScript(jsFiles.datastar);
      enhEnv.window.SovretLive = {
        async fetchAndSolvePow() {
          powCalls += 1;
          return { sessionNonce: "n-re-" + powCalls, powPayloadB64: "p-re-" + powCalls, requireQueueToken: false };
        },
      };
      enhEnv.evalScript(jsFiles.checkout);

      // Half-checked two-prong waiver MUST fail closed!
      await enhEnv.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(reactiveAttempts, 0, "13b: half-checked two-prong waiver blocks submission");

      enhEnv.document.getElementById("w-ack").checked = true;
      await enhEnv.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(reactiveAttempts, 2, "13b: 429 queue_token_required triggers 1-shot retry");
      assert.equal(enhancedBodies[1].headers["X-Sovret-Queue-Token"], "qt-reactive-77");
      assert.equal(enhancedBodies[1].body.queue_token, "qt-reactive-77");
      assert.equal(enhancedBodies[1].body.consents.marketing_email_opt_in, true);
      assert.equal(enhancedBodies[1].body.consents.carrier_data_sharing_opt_in, true);
      assert.equal(enhancedBodies[1].body.consents.abandoned_cart_opt_in, false);
    }

    // 13c. checkout.js: Hosted `checkout_redirect_url` & Crypto `payment_uri` (QR, copy, polling, fail-closed)
    {
      // (i) Valid HTTPS hosted checkout redirect (Stripe / Paddle / WASI)
      for (const tc of [
        {
          name: "valid-https-redirect",
          resp: { order_number: "SOV-PAY-1", status: "pending_payment", portal_access_token: "pt-1", checkout_redirect_url: "https://checkout.stripe.com/c/pay/cs_live_123" },
          expectAssign: "https://checkout.stripe.com/c/pay/cs_live_123",
        },
        {
          name: "unsafe-javascript-redirect",
          resp: { order_number: "SOV-PAY-2", status: "pending_payment", portal_access_token: "pt-2", checkout_redirect_url: "javascript:alert(1)" },
          expectBlocked: true,
        },
        {
          name: "unsafe-http-redirect",
          resp: { order_number: "SOV-PAY-3", status: "pending_payment", portal_access_token: "pt-3", checkout_redirect_url: "http://evil.example/pay" },
          expectBlocked: true,
        },
        {
          name: "unsafe-payment-uri",
          resp: { order_number: "SOV-PAY-4", status: "pending_payment", portal_access_token: "pt-4", payment_uri: "javascript:alert(1)" },
          expectBlocked: true,
        },
      ]) {
        const env = createDomEnvironment({
          url: "https://store.example/checkout?store=demo",
          htmlDataset: { storeSlug: "demo", privacyTier: "legacy", tenantIdHex: vectors.tenant_id_hex },
          fetchImpl: async (href) => {
            if (href.includes("/api/v1/store/checkout")) return { ok: true, status: 200, json: async () => tc.resp };
            if (href.includes("/api/v1/store/cart/items")) return { ok: true, status: 200, json: async () => ({}) };
            throw new Error("unexpected fetch in 13c: " + href);
          },
        });
        env.parseSimpleHtmlInto(
          env.document.body,
          `<form id="sovret-checkout-form" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-lines-json='[{"variant_id":"v1","quantity":1}]'><input name="destination_country" value="DE"><span id="sovret-checkout-status"></span><button type="submit">Pay</button></form>`,
        );
        env.evalScript(jsFiles.datastar);
        env.window.SovretLive = { async fetchAndSolvePow() { return { sessionNonce: "n", powPayloadB64: "p" }; } };
        env.evalScript(jsFiles.checkout);
        await env.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });
        if (tc.expectAssign) {
          assert.deepEqual(env.assignedUrls, [tc.expectAssign], `13c (${tc.name}): must redirect to hosted payment URL`);
        } else {
          assert.equal(env.assignedUrls.length, 0, `13c (${tc.name}): unsafe redirect/URI MUST NOT navigate`);
          assert.match(env.document.getElementById("sovret-checkout-status").textContent, /Blocked unsafe/);
        }
      }

      // (ii) Crypto `payment_uri` (long BIP-21 + Lightning URI triggers QR >= Version 7, copy, hosted invoice link, polling -> paid redirect)
      let pollSeq = 0;
      const pollHeaders = [];
      const longBip21 =
        "bitcoin:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh?amount=0.0042&label=SovretOrder&lightning=lnbc420u1p3x9q2pp5" +
        "a".repeat(120);
      const cryptoEnv = createDomEnvironment({
        url: "https://store.example/checkout?store=demo",
        htmlDataset: { storeSlug: "demo", privacyTier: "legacy", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async (href, opts) => {
          if (href.includes("/api/v1/store/checkout")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                order_number: "SOV-BTC-42",
                status: "pending_payment",
                currency: "EUR",
                amount_due_minor: 4200,
                payment_method_label: "Bitcoin / Lightning (BTCPay)",
                payment_uri: longBip21,
                checkout_redirect_url: "https://btcpay.store.example/i/inv_42",
                portal_access_token: "ptok-btc-42",
              }),
            };
          }
          if (href.includes("/api/v1/store/cart/items")) return { ok: true, status: 200, json: async () => ({}) };
          if (href.includes("/api/v1/store/portal/order")) {
            pollSeq += 1;
            pollHeaders.push(opts && opts.headers && opts.headers["X-Sovret-Portal-Token"]);
            return {
              ok: true,
              status: 200,
              json: async () => ({ status: pollSeq === 1 ? "pending_payment" : "paid" }),
            };
          }
          throw new Error("unexpected fetch in 13c-crypto: " + href);
        },
      });
      cryptoEnv.parseSimpleHtmlInto(
        cryptoEnv.document.body,
        `<form id="sovret-checkout-form" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-lines-json='[{"variant_id":"v1","quantity":1}]'><input name="destination_country" value="DE"><span id="sovret-checkout-status"></span><button type="submit">Pay</button></form>`,
      );
      cryptoEnv.evalScript(jsFiles.datastar);
      cryptoEnv.window.SovretLive = { async fetchAndSolvePow() { return { sessionNonce: "n-btc", powPayloadB64: "p-btc" }; } };
      cryptoEnv.evalScript(jsFiles.checkout);
      await cryptoEnv.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });

      assert.equal(cryptoEnv.assignedUrls.length, 0, "13c: unpaid crypto order MUST NOT redirect straight to /portal");
      const payPanel = cryptoEnv.document.getElementById("sovret-payment-uri-panel");
      assert.ok(payPanel && !payPanel.hidden, "13c: payment URI panel rendered");
      assert.equal(payPanel.querySelector("[data-sovret-payment-uri]").textContent, longBip21);
      assert.equal(payPanel.querySelector("[data-sovret-payment-wallet-link]").getAttribute("href"), longBip21);
      assert.equal(
        payPanel.querySelector("[data-sovret-hosted-checkout-link]").getAttribute("href"),
        "https://btcpay.store.example/i/inv_42",
      );
      const qrSvg = payPanel.querySelector("svg[data-qr-size]");
      assert.ok(qrSvg, "13c: local ISO 18004 SVG QR rendered");
      const qrSize = Number(qrSvg.getAttribute("data-qr-size"));
      assert.ok(qrSize >= 45, `13c: long BIP-21+LN URI uses QR Version >= 7 (size=${qrSize})`);
      const qrPath = qrSvg.querySelector("path");
      assert.ok(qrPath && qrPath.getAttribute("d").length > 500, "13c: SVG QR path non-empty");
      // Verify top-left alignment pattern (Version >= 7) at center (6, 22) -> dark module M26,10 (c+4=26, r+4=10)
      assert.ok(qrPath.getAttribute("d").includes("M26,10h1v1h-1z"), "13c: QR alignment pattern along row 6 present");

      // Copy button copies exact payment URI
      await payPanel.querySelector("[data-sovret-copy-payment-uri]").click();
      assert.deepEqual(cryptoEnv.clipboardWrites, [longBip21]);

      // Polling: 1st tick pending_payment (stays on panel), 2nd tick paid -> redirects to /portal#token=
      assert.ok(cryptoEnv.timers.length >= 1, "13c: status polling scheduled");
      cryptoEnv.timers[cryptoEnv.timers.length - 1].fn();
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(cryptoEnv.assignedUrls.length, 0);
      cryptoEnv.timers[cryptoEnv.timers.length - 1].fn();
      await new Promise((r) => setTimeout(r, 15));
      assert.deepEqual(pollHeaders, ["ptok-btc-42", "ptok-btc-42"]);
      assert.deepEqual(cryptoEnv.assignedUrls, ["/portal?store=demo#token=ptok-btc-42"]);
    }

    // 13d. checkout.js `logged_in_e2ee` `RCVIP` Unwrap + Real Rust VipInviteFragment Golden Vector
    {
      const vipVec = vectors.vip_invite_vector;
      const rcvipBytes = hexToBytesLocal(vipVec.rcvip_frame_hex);
      const wipedBuffers = [];
      let rcvipDecryptArgs = null;
      let capturedDerivedFragment = null;
      let badTenantMode = false;

      const rcvipEnv = createDomEnvironment({
        url: "https://store.example/blog/vip-post?store=demo",
        htmlDataset: {
          storeSlug: "demo",
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        fetchImpl: async (href) => {
          if (href.endsWith(".js")) return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          if (href.includes("/api/v1/store/blog-private/")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                encrypted_post_rcenc_hex: "deadbeef",
                vip_group_id:
                  vipVec.vip_group_id_hex.slice(0, 8) +
                  "-" +
                  vipVec.vip_group_id_hex.slice(8, 12) +
                  "-" +
                  vipVec.vip_group_id_hex.slice(12, 16) +
                  "-" +
                  vipVec.vip_group_id_hex.slice(16, 20) +
                  "-" +
                  vipVec.vip_group_id_hex.slice(20),
              }),
            };
          }
          if (href.includes("/api/v1/store/vip-groups/")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({ wrapped_group_key_rcenc_hex: "cafe0102" }),
            };
          }
          throw new Error("unexpected fetch in 13d: " + href);
        },
        wasmFactory: async () => ({
          default: async () => {},
          validate_strict_account_id: (v) => v.trim().toUpperCase(),
          decrypt_rcenc_strict_customer(ct, cid, tid, rid, kind, tier, schemaVer, keyVer) {
            rcvipDecryptArgs = { ctHex: bytesToHexLocal(ct), cid, tid, rid, kind, tier, schemaVer, keyVer };
            const copy = rcvipBytes.slice();
            if (badTenantMode) copy[6] ^= 0xff; // Corrupt tenant_id inside RCVIP frame
            return copy;
          },
          decrypt_private_product_vip_seed(_ct, tid, rid, tier, schemaVer, vipGid, groupKeyVer, seed) {
            assert.equal(tid, vectors.tenant_id_hex);
            assert.equal(rid, vectors.order_id_hex);
            assert.equal(tier, 3);
            assert.equal(schemaVer, 1);
            assert.equal(vipGid, vipVec.vip_group_id_hex);
            capturedDerivedFragment = { groupKeyVer, seedHex: bytesToHexLocal(seed) };
            return new TextEncoder().encode(JSON.stringify({ title: "VIP Intel", body_markdown: "Unlocked via RCVIP!" }));
          },
          wipe_bytes(b) {
            wipedBuffers.push(b);
            b.fill(0);
          },
        }),
      });
      rcvipEnv.parseSimpleHtmlInto(
        rcvipEnv.document.body,
        [
          `<section data-sovret-private-unlock data-access-mode="logged_in_e2ee" data-schema-version="1" data-resource-id-hex="${vectors.order_id_hex}">`,
          `  <form id="rcvip-form"><input id="sv-blog-pw" name="strict_account_id" value="${vectors.strict_account_id}"><button type="submit">Unlock</button></form>`,
          '  <span data-sovret-unlock-status></span>',
          '  <div data-sovret-unlocked-body hidden></div>',
          "</section>",
        ].join(""),
      );
      rcvipEnv.evalScript(jsFiles.datastar);
      rcvipEnv.evalScript(jsFiles.checkout);

      // Mismatched tenant_id inside RCVIP frame MUST fail closed!
      badTenantMode = true;
      await rcvipEnv.document.getElementById("rcvip-form").dispatchAsync({ type: "submit", preventDefault() {} });
      await new Promise((r) => setTimeout(r, 20));
      assert.match(rcvipEnv.document.querySelector("[data-sovret-unlock-status]").textContent, /mismatch/);
      assert.equal(rcvipEnv.document.getElementById("sv-blog-pw").value, "", "13d: strict input cleared even on failure");

      // Valid RCVIP unwrap derives EXACT Rust `VipInviteFragment::to_url_fragment()` and wipes all buffers
      badTenantMode = false;
      rcvipEnv.document.getElementById("sv-blog-pw").value = vectors.strict_account_id;
      await rcvipEnv.document.getElementById("rcvip-form").dispatchAsync({ type: "submit", preventDefault() {} });
      await new Promise((r) => setTimeout(r, 20));
      assert.deepEqual(rcvipDecryptArgs, {
        ctHex: "cafe0102",
        cid: vectors.strict_account_id,
        tid: vectors.tenant_id_hex,
        rid: vipVec.vip_group_id_hex,
        kind: 4,
        tier: 3,
        schemaVer: 0x8001,
        keyVer: 1,
      });
      assert.ok(
        !/\b(?:B3_IV|b3Blk|vFS)\b/.test(fs.readFileSync(jsFiles.checkout, "utf8")),
        "13d: checkout.js must not ship any pure-JS BLAKE3 fallback",
      );
      assert.equal(
        capturedDerivedFragment.groupKeyVer,
        new DataView(rcvipBytes.buffer, rcvipBytes.byteOffset, rcvipBytes.byteLength).getUint32(38, false),
        "13d: decrypt_private_product_vip_seed MUST receive exact group_key_version from RCVIP frame",
      );
      assert.equal(
        capturedDerivedFragment.seedHex,
        bytesToHexLocal(rcvipBytes.subarray(42, 74)),
        "13d: decrypt_private_product_vip_seed MUST receive exact 32B VIP seed from RCVIP frame",
      );
      e2eeContractResults.rcvip_vip_seed_call = capturedDerivedFragment;
      assert.match(rcvipEnv.document.querySelector("[data-sovret-unlocked-body]").textContent, /Unlocked via RCVIP!/);
      assert.ok(wipedBuffers.length >= 2, "13d: RCVIP frame and plaintext all wiped");
      for (const buf of wipedBuffers) {
        assert.ok(buf.every((b) => b === 0), "13d: every wiped buffer must be all zeros");
      }

      // Direct `logged_in_e2ee` (no VIP group wrap) decrypts via 0x02 customer vault directly
      let directCallArgs = null;
      const directEnv = createDomEnvironment({
        url: "https://store.example/blog/direct-post?store=demo",
        htmlDataset: {
          storeSlug: "demo",
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        fetchImpl: async (href) => {
          if (href.endsWith(".js")) return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          throw new Error("unexpected fetch in 13d-direct: " + href);
        },
        wasmFactory: async () => ({
          default: async () => {},
          validate_strict_account_id: (v) => v.trim().toUpperCase(),
          decrypt_rcenc_strict_customer(_ct, cid, tid, rid, kind, tier, schemaVer, keyVer) {
            directCallArgs = { cid, tid, rid, kind, tier, schemaVer, keyVer };
            return new TextEncoder().encode("Direct logged-in E2EE body");
          },
          wipe_bytes(b) {
            b.fill(0);
          },
        }),
      });
      directEnv.parseSimpleHtmlInto(
        directEnv.document.body,
        `<section data-sovret-private-unlock data-access-mode="logged_in_e2ee" data-schema-version="1" data-envelope-hex="abcd" data-resource-id-hex="${vectors.order_id_hex}"><form id="direct-form"><input name="strict_account_id" value="${vectors.strict_account_id}"><button type="submit">Go</button></form><span data-sovret-unlock-status></span><div data-sovret-unlocked-body hidden></div></section>`,
      );
      directEnv.evalScript(jsFiles.datastar);
      directEnv.evalScript(jsFiles.checkout);
      await directEnv.document.getElementById("direct-form").dispatchAsync({ type: "submit", preventDefault() {} });
      await new Promise((r) => setTimeout(r, 20));
      assert.deepEqual(directCallArgs, {
        cid: vectors.strict_account_id,
        tid: vectors.tenant_id_hex,
        rid: vectors.order_id_hex,
        kind: 4,
        tier: 3,
        schemaVer: 1,
        keyVer: 1,
      });
      assert.match(directEnv.document.querySelector("[data-sovret-unlocked-body]").textContent, /Direct logged-in E2EE body/);
    }

    // 13e. portal.js: `ai_reply` object & string, `plaintext_license_key`,
    //      `payment_method_label`, presigned non-E2EE download, and Strict human escalation guard
    {
      let escapeCallsEnh = 0;
      let msgPostIdx = 0;
      const rmaBodiesLegacy = [];
      const enhEnv = createDomEnvironment({
        url: "https://store.example/portal?store=demo",
        htmlDataset: {
          storeSlug: "demo",
          privacyTier: "legacy",
          tenantIdHex: vectors.tenant_id_hex,
        },
        fetchImpl: async (href, opts) => {
          if (href.includes("/api/v1/store/portal/order")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                order_id_hex: vectors.order_id_hex,
                order_number: "SOV-LEG-77",
                status: "delivered",
                currency: "EUR",
                subtotal_minor: 5000,
                total_minor: 5000,
                privacy_tier: "legacy",
                payment_method_label: "SEPA Bank Transfer",
                checkout_redirect_url: "https://pay.example/inv/77",
                items: [{ id: "item-uuid-1", title: "Pro Widget", quantity: 2, unit_price_minor: 2500, line_total_minor: 5000 }],
                license_deliveries: [{ title: "Standard License", plaintext_license_key: "STD-KEY-7777" }],
                digital_files: [
                  {
                    title: "Manual.pdf",
                    is_e2ee_rcstr: false,
                    download_url: "https://r2.cdn.example/files/manual.pdf?sig=ok123",
                  },
                ],
                messages: [],
              }),
            };
          }
          if (href.includes("/api/v1/store/portal/messages/escape")) {
            escapeCallsEnh += 1;
            return { ok: true, status: 200, json: async () => ({}) };
          }
          if (href.includes("/api/v1/store/portal/messages")) {
            msgPostIdx += 1;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                created_at: "2026-12-05T12:00:00Z",
                ai_reply:
                  msgPostIdx === 1
                    ? { id: "ai-1", sender: "system", plaintext_body: "[AI Assistant] Shipped via DHL!", created_at: "2026-12-05T12:00:01Z" }
                    : "Your parcel arrives tomorrow.",
              }),
            };
          }
          if (href.includes("/api/v1/store/portal/returns")) {
            rmaBodiesLegacy.push({ body: JSON.parse(opts.body), token: opts.headers["X-Sovret-Portal-Token"] });
            return { ok: true, status: 200, json: async () => ({ rma_number: "RMA-2026-001", status: "requested" }) };
          }
          throw new Error("unexpected fetch in 13e-legacy: " + href);
        },
      });
      enhEnv.parseSimpleHtmlInto(
        enhEnv.document.body,
        '<form id="sovret-portal-lookup-form"><input name="portal_token" value="ptok-leg-77"><button type="submit">Go</button></form><div id="sovret-portal-live-root" hidden></div>',
      );
      enhEnv.evalScript(jsFiles.portal);
      await enhEnv.document.getElementById("sovret-portal-lookup-form").dispatchAsync({ type: "submit", preventDefault() {} });

      const rootEl = enhEnv.document.getElementById("sovret-portal-live-root");
      assert.ok(rootEl.textContent.includes("SEPA Bank Transfer"), "13e: renders payment_method_label");
      assert.ok(rootEl.textContent.includes("STD-KEY-7777"), "13e: renders plaintext_license_key on non-Strict");
      const dlLink = rootEl.querySelector('a[href="https://r2.cdn.example/files/manual.pdf?sig=ok123"]');
      assert.ok(dlLink, "13e: non-E2EE presigned HTTPS download renders direct <a> link");
      assert.equal(dlLink.getAttribute("rel"), "noopener noreferrer");

      // Send 2 messages: 1st gets object `ai_reply`, 2nd gets string `ai_reply`
      const msgIn = enhEnv.document.getElementById("sovret-portal-message-input");
      msgIn.value = "Where is my order?";
      await enhEnv.document.getElementById("sovret-portal-message-form").dispatchAsync({ type: "submit", preventDefault() {} });
      msgIn.value = "When will it arrive?";
      await enhEnv.document.getElementById("sovret-portal-message-form").dispatchAsync({ type: "submit", preventDefault() {} });
      const msgListText = enhEnv.document.getElementById("sovret-portal-messages-list").textContent;
      assert.ok(msgListText.includes("Shipped via DHL!"), "13e: object ai_reply rendered");
      assert.equal(msgListText.includes("[AI Assistant] [AI Assistant]"), false, "13e: no double AI prefix");
      assert.ok(msgListText.includes("Your parcel arrives tomorrow."), "13e: string ai_reply rendered");

      // Non-Strict escape button calls /messages/escape
      await enhEnv.document.getElementById("sovret-portal-escape-btn").dispatchAsync({ type: "click" });
      assert.equal(escapeCallsEnh, 1);

      // Legacy RMA form submission
      const qtyInput = enhEnv.document.querySelector('[data-sovret-rma-qty="item-uuid-1"]');
      qtyInput.value = "1";
      enhEnv.document.getElementById("sovret-rma-reason").value = "defective";
      enhEnv.document.getElementById("sovret-rma-refund-method").value = "store_credit";
      enhEnv.document.getElementById("sovret-rma-note").value = "Broken hinge";
      await enhEnv.document.getElementById("sovret-portal-return-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(rmaBodiesLegacy.length, 1);
      assert.equal(rmaBodiesLegacy[0].token, "ptok-leg-77");
      assert.deepEqual(rmaBodiesLegacy[0].body, {
        reason_code: "defective",
        refund_method: "store_credit",
        lines: [{ order_item_id: "item-uuid-1", quantity: 1, refund_line_minor: 2500 }],
        buyer_note: "Broken hinge",
      });
      assert.ok(enhEnv.document.getElementById("sovret-portal-returns-list").textContent.includes("RMA-2026-001"));
    }

    // 13f. portal.js: Strict escape & object ai_reply refusal,
    //      canonical E2EE `.txt` license AAD (kind=1, schema=2, custVer=1, resource=order_id),
    //      presigned cross-origin E2EE download (ZERO auth token leak!) + FileDEK grant unwrap (kind=1, schema=3),
    //      and Strict encrypted RMA note (ZERO plaintext `buyer_note`!)
    {
      let escapeCallsStrict = 0;
      const presignedFetches = [];
      const strictRmaBodies = [];
      let capturedRmaEncryptCall = null;
      let capturedRcstrFileDekCall = null;
      const wipedStrictBufs = [];

      const strictEnv = createDomEnvironment({
        url: "https://store.example/portal?store=demo",
        htmlDataset: {
          storeSlug: "demo",
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        wasmFactory: async () => ({
          default: async () => {},
          verify_skl_json: () => vectors.verified_skl_summary_json,
          validate_strict_account_id: () => vectors.strict_account_id,
          derive_strict_session_json: () => vectors.strict_session_json,
          decrypt_rcenc_strict_customer(_ct, _cid, tid, rid, kind, tier, schemaVer, keyVer) {
            if (kind === 1 && schemaVer === 2) {
              e2eeContractResults.license_aad_call = {
                tenant_id_hex: tid,
                resource_id_hex: rid,
                envelope_kind: kind,
                privacy_tier: tier,
                schema_version: schemaVer,
                customer_key_version: keyVer,
              };
              return new TextEncoder().encode("SOVRET-LICENSE-E2EE-9999");
            }
            if (kind === 1 && schemaVer === 3) {
              e2eeContractResults.file_dek_grant_aad_call = {
                tenant_id_hex: tid,
                resource_id_hex: rid,
                envelope_kind: kind,
                privacy_tier: tier,
                schema_version: schemaVer,
                customer_key_version: keyVer,
              };
              return new TextEncoder().encode(
                JSON.stringify({
                  file_dek_hex: vectors.e2ee_file_dek_expected_hex,
                  file_id_hex: vectors.e2ee_file_id_hex,
                  filename: "e2ee-manual.pdf",
                }),
              );
            }
            return new TextEncoder().encode(JSON.stringify({ full_name: "Strict Buyer" }));
          },
          decrypt_rcstr_with_file_dek(encBytes, fileDek, tid, fid) {
            capturedRcstrFileDekCall = {
              encHex: bytesToHexLocal(encBytes),
              fileDekHex: bytesToHexLocal(fileDek),
              tid,
              fid,
            };
            return new Uint8Array([0x25, 0x50, 0x44, 0x46]); // %PDF
          },
          encrypt_rcenc_xwing(ptBytes, tid, rid, kind, tier, schemaVer, recipientsJson) {
            capturedRmaEncryptCall = {
              ptUtf8: new TextDecoder().decode(ptBytes),
              tid,
              rid,
              kind,
              tier,
              schemaVer,
              recipients: JSON.parse(recipientsJson),
            };
            return new Uint8Array([0xee, 0x11, 0x22]);
          },
          wipe_bytes(b) {
            wipedStrictBufs.push(b);
            b.fill(0);
          },
        }),
        fetchImpl: async (href, opts) => {
          if (href.endsWith(".js")) return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          if (href.includes("/.well-known/sovret-skl.json")) {
            return { ok: true, status: 200, text: async () => vectors.valid_skl_json };
          }
          if (href.includes("/api/v1/store/portal/order")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                order_id_hex: vectors.order_id_hex,
                order_number: "SOV-STRICT-88",
                status: "fulfilled",
                key_version: 2, // Must NOT override canonical customer_key_version=1 on E2EE license slot!
                currency: "EUR",
                subtotal_minor: 9000,
                total_minor: 9000,
                privacy_tier: "strict",
                encrypted_fulfillment_hex: "aa",
                items: [{ id: "strict-item-1", title: "Private Vault", quantity: 1, unit_price_minor: 9000, line_total_minor: 9000 }],
                license_deliveries: [
                  {
                    id: "99999999-9999-9999-9999-999999999999", // Distinct from order_id!
                    title: "E2EE License",
                    encrypted_key_rcenc_hex: vectors.e2ee_license_rcenc_hex,
                  },
                ],
                digital_files: [
                  {
                    id: "88888888-8888-8888-8888-888888888888",
                    title: "Vault Spec",
                    is_e2ee_rcstr: true,
                    download_url: "/api/v1/store/portal/downloads/dl-ticket-1",
                  },
                ],
                messages: [],
              }),
            };
          }
          if (href.includes("/api/v1/store/portal/downloads/dl-ticket-1")) {
            assert.equal(opts.credentials, "same-origin");
            assert.equal(opts.headers["X-Sovret-Portal-Token"], "ptok-strict-88");
            return {
              ok: true,
              status: 200,
              headers: { get: (k) => (k.toLowerCase() === "content-type" ? "application/json" : null) },
              json: async () => ({
                download_url: "https://r2.cdn.example/e2ee/blob.rcstr?X-Amz-Signature=deadbeef",
                encrypted_delivery_rcenc_hex: vectors.e2ee_file_dek_grant_rcenc_hex,
                display_filename: "e2ee-manual.pdf",
                digital_asset_id: vectors.e2ee_file_id_hex,
              }),
            };
          }
          if (href.startsWith("https://r2.cdn.example/e2ee/blob.rcstr")) {
            presignedFetches.push({ href, opts });
            return {
              ok: true,
              status: 200,
              headers: { get: () => "4" },
              arrayBuffer: async () => new Uint8Array([0x52, 0x43, 0x53, 0x54]).buffer,
            };
          }
          if (href.includes("/api/v1/store/portal/messages/escape")) {
            escapeCallsStrict += 1;
            return { ok: true, status: 200, json: async () => ({}) };
          }
          if (href.includes("/api/v1/store/portal/messages")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                created_at: "2026-12-05T12:10:00Z",
                ai_reply: { reply_text: "SPOOFED-OBJ-AI-IN-STRICT" },
              }),
            };
          }
          if (href.includes("/api/v1/store/portal/returns")) {
            strictRmaBodies.push(JSON.parse(opts.body));
            return { ok: true, status: 200, json: async () => ({ rma_number: "RMA-STRICT-88", status: "requested" }) };
          }
          throw new Error("unexpected fetch in 13f-strict: " + href);
        },
      });
      strictEnv.parseSimpleHtmlInto(
        strictEnv.document.body,
        '<form id="sovret-portal-lookup-form"><input name="portal_token" value="ptok-strict-88"><button type="submit">Go</button></form><div id="sovret-portal-live-root" hidden></div>',
      );
      strictEnv.evalScript(jsFiles.portal);
      await strictEnv.document.getElementById("sovret-portal-lookup-form").dispatchAsync({ type: "submit", preventDefault() {} });

      // Strict "Speak to a Human" MUST NOT call /messages/escape
      const strictEscapeBtn = strictEnv.document.getElementById("sovret-portal-escape-btn");
      assert.equal(strictEscapeBtn.getAttribute("data-sovret-strict-direct-human"), "true");
      await strictEscapeBtn.dispatchAsync({ type: "click" });
      assert.equal(escapeCallsStrict, 0, "13f: Strict human button MUST send ZERO requests to /messages/escape");

      // Unlock Strict portal -> decrypts E2EE `.txt` license key with EXACT canonical AAD
      strictEnv.document.getElementById("portal-strict-id").value = vectors.strict_account_id;
      await strictEnv.document.getElementById("sovret-portal-unlock-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.deepEqual(
        e2eeContractResults.license_aad_call,
        {
          tenant_id_hex: vectors.tenant_id_hex,
          resource_id_hex: vectors.order_id_hex,
          envelope_kind: 1,
          privacy_tier: 3,
          schema_version: 2,
          customer_key_version: 1,
        },
        "13f: E2EE license AAD MUST match canonical (OrderFulfillment=1, order_id, Strict=3, schema=2, custVer=1)",
      );
      assert.equal(
        strictEnv.document.querySelector("[data-sovret-license-plaintext]").textContent,
        "SOVRET-LICENSE-E2EE-9999",
      );

      // Strict message refuses object `ai_reply` too
      strictEnv.document.getElementById("sovret-portal-message-input").value = "Strict message";
      await strictEnv.document.getElementById("sovret-portal-message-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(
        strictEnv.document.getElementById("sovret-portal-live-root").textContent.includes("SPOOFED-OBJ-AI-IN-STRICT"),
        false,
        "13f: Strict mode MUST refuse object ai_reply too",
      );

      // E2EE RCSTR download: same-origin JSON ticket -> presigned HTTPS fetch with ZERO auth headers + FileDEK grant unwrap
      const dlBtn = strictEnv.document.querySelector("[data-sovret-e2ee-file-btn]");
      assert.equal(dlBtn.disabled, false);
      await dlBtn.dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(presignedFetches.length, 1, "13f: presigned cross-origin HTTPS download fetched");
      assert.equal(presignedFetches[0].opts.credentials, "omit", "13f: presigned fetch MUST use credentials: omit");
      assert.equal(
        presignedFetches[0].opts.headers,
        undefined,
        "13f: presigned cross-origin fetch MUST NOT leak X-Sovret-Portal-Token or custom headers",
      );
      assert.deepEqual(e2eeContractResults.file_dek_grant_aad_call, {
        tenant_id_hex: vectors.tenant_id_hex,
        resource_id_hex: vectors.order_id_hex,
        envelope_kind: 1,
        privacy_tier: 3,
        schema_version: 3,
        customer_key_version: 1,
      });
      assert.deepEqual(capturedRcstrFileDekCall, {
        encHex: "52435354",
        fileDekHex: vectors.e2ee_file_dek_expected_hex,
        tid: vectors.tenant_id_hex,
        fid: vectors.e2ee_file_id_hex,
      });
      assert.equal(strictEnv.createdDownloads[strictEnv.createdDownloads.length - 1].download, "e2ee-manual.pdf");

      // Strict RMA form encrypts note with EnvelopeKind::PortalMessage(3) + dual recipients [0x01, 0x02] and NEVER sends plaintext `buyer_note`!
      strictEnv.document.getElementById("sovret-rma-note").value = "Secret strict RMA note";
      await strictEnv.document.getElementById("sovret-portal-return-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(strictRmaBodies.length, 1);
      assert.equal(strictRmaBodies[0].buyer_note, undefined, "13f: Strict RMA MUST NEVER send plaintext buyer_note");
      assert.equal(strictRmaBodies[0].encrypted_note_rcenc_hex, "ee1122");
      assert.equal(capturedRmaEncryptCall.kind, 3);
      assert.equal(capturedRmaEncryptCall.rid, vectors.order_id_hex);
      assert.equal(capturedRmaEncryptCall.tier, 3);
      assert.equal(capturedRmaEncryptCall.schemaVer, 1);
      assert.equal(capturedRmaEncryptCall.recipients.length, 2);
      assert.equal(capturedRmaEncryptCall.recipients[0].recipient_type, 1);
      assert.equal(capturedRmaEncryptCall.recipients[1].recipient_type, 2);

      // Every wiped secret buffer (license pt, FileDEK grant pt, FileDEK 32B, RCSTR pt, RMA note pt) is zeroed!
      assert.ok(wipedStrictBufs.length >= 5);
      for (const b of wipedStrictBufs) {
        assert.ok(b.every((x) => x === 0), "13f: every wiped buffer MUST be all zeros");
      }
    }
  }

  // =========================================================================
  // 14. Storefront Golden Wire Contracts (`storefront_contracts_golden.json`)
  //     Verifies `checkout.js` and `portal.js` parse and behave accurately on EVERY
  //     golden fixture (free-shipping promo `discount_minor: 0`, ProblemDetailsDto,
  //     all 10 payment_method_kinds, hosted checkout_redirect_url, crypto payment_uri,
  //     B2B approval, EU waiver & GDPR Art. 7 consents, PortalEntitlementDto +
  //     is_e2ee_rcstr + FileDEK JSON/raw32/direct-RCSTR, PortalLicenseDto plaintext
  //     refused on Strict & E2EE unlocked, and structured object + string ai_reply).
  // =========================================================================
  const goldenContractsPath =
    vectors.golden_contracts_path ||
    path.join("crates", "sovret-verify", "tests", "fixtures", "storefront_contracts_golden.json");
  const golden = JSON.parse(fs.readFileSync(goldenContractsPath, "utf8"));
  const goldenOrderIdHex = String(golden.checkout_order.order_id).replace(/-/g, "").toLowerCase();
  const goldenContractResults = {
    all_fixtures_verified: false,
    license_aad_call: null,
    file_dek_json_aad_call: null,
    file_dek_raw32_aad_call: null,
    rcstr_direct_aad_call: null,
    fixtures_checked: [],
  };

  {
    const hexToBytesLocal = (h) => {
      const out = new Uint8Array(h.length / 2);
      for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(h.slice(i * 2, i * 2 + 2), 16);
      return out;
    };
    const bytesToHexLocal = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

    // 14a. PromoPreviewResponseDto (free shipping discount_minor=0, fixed discount, unmet, invalid),
    //      all 10 canonical payment_method_kinds, and RFC 9457 ProblemDetailsDto (rate_limited + queue_token_required)
    {
      const pmRequests = [];
      const checkoutBodies = [];
      const queueTokenCalls = [];
      let promoFixture = golden.promo_preview;
      let checkoutResponseMode = "rate_limited";
      let queueRetryAttempt = 0;

      const env = createDomEnvironment({
        url: "https://store.example/checkout?store=demo",
        htmlDataset: {
          storeSlug: "demo",
          privacyTier: "legacy",
          tenantIdHex: vectors.tenant_id_hex,
        },
        fetchImpl: async (href, opts) => {
          if (href.includes("/api/v1/store/payment-methods")) {
            pmRequests.push(href);
            return {
              ok: true,
              status: 200,
              json: async () => ({
                methods: golden.payment_method_kinds.map((kind, i) => ({
                  id: "pm-" + i,
                  display_name: "Method " + kind,
                  method_kind: kind,
                })),
              }),
            };
          }
          if (href.includes("/api/v1/store/promo-preview")) {
            return { ok: true, status: 200, json: async () => promoFixture };
          }
          if (href.includes("/api/v1/store/pow/queue-token")) {
            queueTokenCalls.push(JSON.parse(opts.body));
            return {
              ok: true,
              status: 200,
              json: async () => ({ queue_token: "qt-429", session_nonce: "sess-qt-429" }),
            };
          }
          if (href.includes("/api/v1/store/checkout")) {
            const body = JSON.parse(opts.body);
            checkoutBodies.push({ body, headers: opts.headers });
            if (checkoutResponseMode === "rate_limited") {
              return { ok: false, status: golden.problem_details.status, json: async () => golden.problem_details };
            }
            if (checkoutResponseMode === "queue_token_problem") {
              queueRetryAttempt += 1;
              if (queueRetryAttempt === 1) {
                return {
                  ok: false,
                  status: golden.problem_details_queue_token_required.status,
                  json: async () => golden.problem_details_queue_token_required,
                };
              }
              return { ok: true, status: 200, json: async () => golden.checkout_order };
            }
            return { ok: true, status: 200, json: async () => golden.checkout_order };
          }
          if (href.includes("/api/v1/store/cart/items")) {
            return { ok: true, status: 200, json: async () => ({}) };
          }
          throw new Error("unexpected fetch in 14a: " + href);
        },
      });
      env.parseSimpleHtmlInto(
        env.document.body,
        [
          `<form id="sovret-checkout-form" data-order-id-hex="${goldenOrderIdHex}" data-currency="EUR" data-subtotal-minor="9500" data-shipping-minor="1000" data-tax-minor="1900" data-lines-json='[{"variant_id":"var-golden-1","quantity":1}]'>`,
          '  <input name="destination_country" value="DE">',
          '  <input name="full_name" value="Golden Buyer">',
          '  <input name="email" value="buyer@golden.example">',
          '  <div id="sovret-payment-methods"></div>',
          '  <input id="sovret-promo-input" value="FREESHIP26">',
          '  <button id="sovret-promo-apply" type="button">Apply</button>',
          '  <button id="sovret-promo-clear" type="button" hidden>Clear</button>',
          '  <span id="sovret-promo-feedback"></span>',
          '  <span id="sovret-summary-shipping">€10.00</span>',
          '  <div data-sovret-discount-row hidden><span id="sovret-summary-discount">€0.00</span></div>',
          '  <span id="sovret-summary-total">€124.00</span>',
          '  <span id="sovret-checkout-status"></span>',
          '  <button id="sovret-checkout-submit" type="submit">Complete Order</button>',
          "</form>",
        ].join(""),
      );
      env.evalScript(jsFiles.datastar);
      env.window.SovretLive = {
        async fetchAndSolvePow() {
          return { sessionNonce: "n-gold-14a", powPayloadB64: "p-gold-14a", requireQueueToken: false };
        },
      };
      env.evalScript(jsFiles.checkout);
      await new Promise((r) => setTimeout(r, 15));

      // All 10 canonical PaymentMethodKindSlug values rendered intact
      const renderedKinds = env.document
        .querySelectorAll('#sovret-payment-methods input[name="payment_method_id"]')
        .map((el) => el.getAttribute("data-method-kind"));
      assert.deepEqual(renderedKinds, golden.payment_method_kinds, "14a: all 10 payment_method_kinds rendered");
      goldenContractResults.fixtures_checked.push("payment_method_kinds");

      // Canonical golden PromoPreviewResponseDto (free shipping with discount_minor: 0)
      await env.document.getElementById("sovret-promo-apply").dispatchAsync({ type: "click", preventDefault() {} });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(env.document.getElementById("sovret-promo-feedback").dataset.tone, "success");
      assert.equal(env.document.getElementById("sovret-promo-feedback").textContent, golden.promo_preview.message);
      assert.equal(env.document.getElementById("sovret-summary-shipping").textContent, "Free");
      assert.equal(env.document.getElementById("sovret-summary-total").textContent, "€114.00");
      assert.equal(env.document.querySelector("[data-sovret-discount-row]").hidden, true);
      assert.equal(env.document.getElementById("sovret-promo-clear").hidden, false);
      assert.equal(new URL(pmRequests[pmRequests.length - 1]).searchParams.get("order_minor"), "11400");
      goldenContractResults.fixtures_checked.push("promo_preview");

      // Fixed discount promo variant
      promoFixture = golden.promo_preview_variants.discount_fixed;
      env.document.getElementById("sovret-promo-input").value = promoFixture.code;
      await env.document.getElementById("sovret-promo-apply").dispatchAsync({ type: "click", preventDefault() {} });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(env.document.getElementById("sovret-summary-shipping").textContent, "€10.00");
      assert.equal(env.document.getElementById("sovret-summary-discount").textContent, "-€5.00");
      assert.equal(env.document.querySelector("[data-sovret-discount-row]").hidden, false);
      assert.equal(env.document.getElementById("sovret-summary-total").textContent, "€119.00");

      // Unmet threshold & invalid code variants fail cleanly without applying
      for (const negPromo of [
        golden.promo_preview_variants.unmet_threshold,
        golden.promo_preview_variants.invalid_code,
      ]) {
        promoFixture = negPromo;
        env.document.getElementById("sovret-promo-input").value = negPromo.code;
        await env.document.getElementById("sovret-promo-apply").dispatchAsync({ type: "click", preventDefault() {} });
        await new Promise((r) => setTimeout(r, 10));
        assert.equal(env.document.getElementById("sovret-promo-feedback").dataset.tone, "error");
        assert.equal(env.document.getElementById("sovret-promo-feedback").textContent, negPromo.message);
        assert.equal(env.document.getElementById("sovret-promo-clear").hidden, true);
        assert.equal(env.document.getElementById("sovret-summary-total").textContent, "€124.00");
      }
      goldenContractResults.fixtures_checked.push("promo_preview_variants");

      // Re-apply canonical FREESHIP26 before checkout submission tests
      promoFixture = golden.promo_preview;
      env.document.getElementById("sovret-promo-input").value = "FREESHIP26";
      await env.document.getElementById("sovret-promo-apply").dispatchAsync({ type: "click", preventDefault() {} });
      await new Promise((r) => setTimeout(r, 10));

      // ProblemDetailsDto (rate_limited) displays exact RFC 9457 detail
      checkoutResponseMode = "rate_limited";
      await env.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(env.document.getElementById("sovret-checkout-status").textContent, golden.problem_details.detail);
      assert.equal(env.assignedUrls.length, 0);
      assert.equal(checkoutBodies[0].body.promo_code, "FREESHIP26");
      goldenContractResults.fixtures_checked.push("problem_details");

      // Canonical ProblemDetailsDto (`code: "queue_token_required"`) triggers 1-shot queue-token exchange & retry
      checkoutResponseMode = "queue_token_problem";
      await env.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(queueTokenCalls.length, 1, "14a: RFC 9457 code=queue_token_required triggers queue-token exchange");
      assert.equal(queueRetryAttempt, 2, "14a: checkout retried once with acquired queue token");
      assert.equal(checkoutBodies[checkoutBodies.length - 1].headers["X-Sovret-Queue-Token"], "qt-429");
      assert.deepEqual(env.assignedUrls, [golden.checkout_order.checkout_redirect_url]);
      goldenContractResults.fixtures_checked.push("problem_details_queue_token_required");
    }

    // 14b. CheckoutOrderResponseDto (hosted Stripe redirect, crypto BTCPay, crypto Monero, B2B approval)
    //      + EU withdrawal waiver & GDPR Art. 7 consents (non-Strict and Strict)
    {
      // (i) Non-Strict checkout: EU waiver + GDPR Art. 7 consents + canonical Stripe CheckoutOrderResponseDto
      const nonStrictPosted = [];
      const stripeEnv = createDomEnvironment({
        url: "https://store.example/checkout?store=demo",
        htmlDataset: { storeSlug: "demo", privacyTier: "enhanced", tenantIdHex: vectors.tenant_id_hex, wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js", wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm", wasmJsIntegrity: TEST_WASM_JS_SRI, wasmBinIntegrity: TEST_WASM_BIN_SRI },
        wasmFactory: async () => ({
          default: async () => {},
          verify_skl_json: () => vectors.verified_skl_summary_json,
          encrypt_rcenc_xwing: () => new Uint8Array([0x11, 0x22]),
          wipe_bytes(b) {
            b.fill(0);
          },
        }),
        fetchImpl: async (href, opts) => {
          if (href.endsWith(".js")) return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          if (href.includes("/.well-known/sovret-skl.json")) {
            return { ok: true, status: 200, text: async () => vectors.valid_skl_json };
          }
          if (href.includes("/api/v1/store/checkout")) {
            nonStrictPosted.push(JSON.parse(opts.body));
            return { ok: true, status: 200, json: async () => golden.checkout_order };
          }
          if (href.includes("/api/v1/store/cart/items")) return { ok: true, status: 200, json: async () => ({}) };
          throw new Error("unexpected fetch in 14b-stripe: " + href);
        },
      });
      stripeEnv.parseSimpleHtmlInto(
        stripeEnv.document.body,
        [
          `<form id="sovret-checkout-form" data-order-id-hex="${goldenOrderIdHex}" data-currency="EUR" data-consent-policy-version="gdpr-art7-2026-v1" data-lines-json='[{"variant_id":"v1","quantity":1}]'>`,
          '  <input name="destination_country" value="DE">',
          '  <input name="full_name" value="Ada Consent">',
          '  <input name="email" value="ada@example.test">',
          '  <input type="checkbox" data-sovret-eu-waiver-immediate data-waiver-version="eu-uk-2026-v1" name="accepted_immediate_performance" checked required>',
          '  <input type="checkbox" data-sovret-eu-waiver-loss name="acknowledged_loss_of_withdrawal_right" checked required>',
          '  <input type="checkbox" data-sovret-consent="marketing_email_opt_in" checked>',
          '  <input type="checkbox" data-sovret-consent="abandoned_cart_opt_in">',
          '  <input type="checkbox" data-sovret-consent="ai_personalization_opt_in" checked>',
          '  <input type="checkbox" data-sovret-consent="review_magic_link_opt_in" checked>',
          '  <input type="checkbox" data-sovret-consent="carrier_data_sharing_opt_in">',
          '  <span id="sovret-checkout-status"></span>',
          '  <button id="sovret-checkout-submit" type="submit">Pay</button>',
          "</form>",
        ].join(""),
      );
      stripeEnv.evalScript(jsFiles.datastar);
      stripeEnv.window.SovretLive = {
        async fetchAndSolvePow() {
          return { sessionNonce: "n-14b-stripe", powPayloadB64: "p-14b-stripe" };
        },
      };
      stripeEnv.evalScript(jsFiles.checkout);
      await stripeEnv.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });

      assert.equal(nonStrictPosted.length, 1);
      assert.deepEqual(
        nonStrictPosted[0].eu_withdrawal_waiver,
        golden.checkout_request_consent_contract.eu_withdrawal_waiver,
      );
      assert.deepEqual(
        nonStrictPosted[0].consents,
        golden.checkout_request_consent_contract.gdpr_consents_non_strict_expected,
      );
      assert.deepEqual(stripeEnv.assignedUrls, [golden.checkout_order.checkout_redirect_url]);
      assert.equal(
        stripeEnv.sessionStorageMap.get("sovret_portal_token:" + vectors.tenant_id_hex),
        golden.checkout_order.portal_access_token,
      );
      assert.match(stripeEnv.document.getElementById("sovret-checkout-status").textContent, /ORD-2026-0001/);
      goldenContractResults.fixtures_checked.push("checkout_order");

      // (ii) Strict tier checkout forces ALL 5 GDPR Art. 7 consent opt-ins false while preserving EU waiver
      const strictPosted = [];
      const strictConsentEnv = createDomEnvironment({
        url: "https://store.example/checkout?store=demo",
        htmlDataset: {
          storeSlug: "demo",
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        wasmFactory: async () => ({
          default: async () => {},
          verify_skl_json: () => vectors.verified_skl_summary_json,
          validate_strict_account_id: () => vectors.strict_account_id,
          derive_strict_session_json: () => vectors.strict_session_json,
          encrypt_rcenc_xwing: () => new Uint8Array([0x33, 0x44]),
          wipe_bytes(b) {
            b.fill(0);
          },
        }),
        fetchImpl: async (href, opts) => {
          if (href.endsWith(".js")) return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          if (href.includes("/.well-known/sovret-skl.json")) {
            return { ok: true, status: 200, text: async () => vectors.valid_skl_json };
          }
          if (href.includes("/api/v1/store/checkout")) {
            strictPosted.push(JSON.parse(opts.body));
            return { ok: true, status: 200, json: async () => golden.checkout_order };
          }
          if (href.includes("/api/v1/store/cart/items")) return { ok: true, status: 200, json: async () => ({}) };
          throw new Error("unexpected fetch in 14b-strict: " + href);
        },
      });
      strictConsentEnv.parseSimpleHtmlInto(
        strictConsentEnv.document.body,
        [
          `<form id="sovret-checkout-form" data-order-id-hex="${goldenOrderIdHex}" data-currency="EUR" data-consent-policy-version="gdpr-art7-2026-v1" data-lines-json='[{"variant_id":"v1","quantity":1}]'>`,
          '  <input name="destination_country" value="DE">',
          `  <input id="sovret-strict-account-id" value="${vectors.strict_account_id}">`,
          '  <input type="checkbox" data-sovret-eu-waiver data-waiver-version="eu-uk-2026-v1" name="eu_digital_waiver_accepted" checked required>',
          '  <input type="checkbox" data-sovret-consent="marketing_email_opt_in" checked>',
          '  <input type="checkbox" data-sovret-consent="abandoned_cart_opt_in" checked>',
          '  <input type="checkbox" data-sovret-consent="ai_personalization_opt_in" checked>',
          '  <input type="checkbox" data-sovret-consent="review_magic_link_opt_in" checked>',
          '  <input type="checkbox" data-sovret-consent="carrier_data_sharing_opt_in" checked>',
          '  <span id="sovret-checkout-status"></span>',
          '  <button type="submit">Pay</button>',
          "</form>",
        ].join(""),
      );
      strictConsentEnv.evalScript(jsFiles.datastar);
      strictConsentEnv.window.SovretLive = {
        async fetchAndSolvePow() {
          return { sessionNonce: "n-14b-strict", powPayloadB64: "p-14b-strict" };
        },
      };
      strictConsentEnv.evalScript(jsFiles.checkout);
      await strictConsentEnv.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(strictPosted.length, 1);
      assert.deepEqual(
        strictPosted[0].eu_withdrawal_waiver,
        golden.checkout_request_consent_contract.eu_withdrawal_waiver,
      );
      assert.deepEqual(
        strictPosted[0].consents,
        golden.checkout_request_consent_contract.gdpr_consents_strict_expected,
      );
      assert.equal(strictPosted[0].email, undefined, "14b: Strict checkout omits plaintext PII");
      assert.deepEqual(strictConsentEnv.assignedUrls, [golden.checkout_order.checkout_redirect_url]);
      goldenContractResults.fixtures_checked.push("checkout_request_consent_contract");

      // (iii) Crypto BTCPay & Monero CheckoutOrderResponseDto fixtures
      for (const [variantKey, orderDto] of [
        ["crypto_btcpay", golden.checkout_order_variants.crypto_btcpay],
        ["crypto_monero", golden.checkout_order_variants.crypto_monero],
      ]) {
        let pollTick = 0;
        const cEnv = createDomEnvironment({
          url: "https://store.example/checkout?store=demo",
          htmlDataset: { storeSlug: "demo", privacyTier: "legacy", tenantIdHex: vectors.tenant_id_hex },
          fetchImpl: async (href, opts) => {
            if (href.includes("/api/v1/store/checkout")) return { ok: true, status: 200, json: async () => orderDto };
            if (href.includes("/api/v1/store/cart/items")) return { ok: true, status: 200, json: async () => ({}) };
            if (href.includes("/api/v1/store/portal/order")) {
              pollTick += 1;
              assert.equal(opts.headers["X-Sovret-Portal-Token"], orderDto.portal_access_token);
              return { ok: true, status: 200, json: async () => ({ status: pollTick === 1 ? "pending_payment" : "paid" }) };
            }
            throw new Error("unexpected fetch in 14b-" + variantKey + ": " + href);
          },
        });
        cEnv.parseSimpleHtmlInto(
          cEnv.document.body,
          `<form id="sovret-checkout-form" data-order-id-hex="${String(orderDto.order_id).replace(/-/g, "")}" data-currency="EUR" data-lines-json='[{"variant_id":"v1","quantity":1}]'><input name="destination_country" value="DE"><span id="sovret-checkout-status"></span><button type="submit">Pay</button></form>`,
        );
        cEnv.evalScript(jsFiles.datastar);
        cEnv.window.SovretLive = {
          async fetchAndSolvePow() {
            return { sessionNonce: "n-" + variantKey, powPayloadB64: "p-" + variantKey };
          },
        };
        cEnv.evalScript(jsFiles.checkout);
        await cEnv.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });

        assert.equal(cEnv.assignedUrls.length, 0, `14b (${variantKey}): unpaid crypto order stays on QR panel`);
        const panel = cEnv.document.getElementById("sovret-payment-uri-panel");
        assert.ok(panel && !panel.hidden, `14b (${variantKey}): payment URI panel rendered`);
        assert.ok(panel.textContent.includes(orderDto.payment_method_label));
        assert.ok(panel.textContent.includes(orderDto.order_number));
        assert.ok(panel.textContent.includes(orderDto.payment_instructions));
        assert.equal(panel.querySelector("[data-sovret-payment-uri]").textContent, orderDto.payment_uri);
        assert.equal(panel.querySelector("[data-sovret-payment-wallet-link]").getAttribute("href"), orderDto.payment_uri);
        const hostedLink = panel.querySelector("[data-sovret-hosted-checkout-link]");
        if (orderDto.checkout_redirect_url) {
          assert.ok(hostedLink);
          assert.equal(hostedLink.getAttribute("href"), orderDto.checkout_redirect_url);
        } else {
          assert.equal(hostedLink, null);
        }
        assert.ok(panel.querySelector("svg[data-qr-size]"), `14b (${variantKey}): SVG QR rendered`);
        await panel.querySelector("[data-sovret-copy-payment-uri]").click();
        assert.deepEqual(cEnv.clipboardWrites, [orderDto.payment_uri]);

        // Manual status check -> pending, then second click -> paid -> redirects to /portal#token=
        await panel.querySelector("[data-sovret-check-payment-status]").click();
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(cEnv.assignedUrls.length, 0);
        await panel.querySelector("[data-sovret-check-payment-status]").click();
        await new Promise((r) => setTimeout(r, 15));
        assert.deepEqual(cEnv.assignedUrls, ["/portal?store=demo#token=" + orderDto.portal_access_token]);
        goldenContractResults.fixtures_checked.push("checkout_order_variants." + variantKey);
      }

      // (iv) B2B approval required CheckoutOrderResponseDto fixture
      {
        const b2bDto = golden.checkout_order_variants.b2b_approval_required;
        const b2bEnv = createDomEnvironment({
          url: "https://store.example/checkout?store=demo",
          htmlDataset: { storeSlug: "demo", privacyTier: "legacy", tenantIdHex: vectors.tenant_id_hex },
          fetchImpl: async (href) => {
            if (href.includes("/api/v1/store/checkout")) return { ok: true, status: 200, json: async () => b2bDto };
            if (href.includes("/api/v1/store/cart/items")) return { ok: true, status: 200, json: async () => ({}) };
            throw new Error("unexpected fetch in 14b-b2b: " + href);
          },
        });
        b2bEnv.parseSimpleHtmlInto(
          b2bEnv.document.body,
          `<form id="sovret-checkout-form" data-order-id-hex="${String(b2bDto.order_id).replace(/-/g, "")}" data-currency="EUR" data-lines-json='[{"variant_id":"v1","quantity":1}]'><input name="destination_country" value="DE"><input name="b2b_po_number" value="PO-2026-ACME-44"><span id="sovret-checkout-status"></span><button type="submit">Submit</button></form>` +
            '<section id="sovret-b2b-approval-banner" hidden><p id="sovret-b2b-approval-detail"></p><a id="sovret-b2b-approval-portal-link" href="#">Portal</a></section>',
        );
        b2bEnv.evalScript(jsFiles.datastar);
        b2bEnv.window.SovretLive = {
          async fetchAndSolvePow() {
            return { sessionNonce: "n-b2b", powPayloadB64: "p-b2b" };
          },
        };
        b2bEnv.evalScript(jsFiles.checkout);
        await b2bEnv.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });
        assert.equal(b2bEnv.assignedUrls.length, 0);
        assert.equal(b2bEnv.document.getElementById("sovret-b2b-approval-banner").hidden, false);
        assert.ok(b2bEnv.document.getElementById("sovret-b2b-approval-detail").textContent.includes(b2bDto.order_number));
        assert.equal(
          b2bEnv.document.getElementById("sovret-b2b-approval-portal-link").getAttribute("href"),
          "/portal?store=demo#token=" + b2bDto.portal_access_token,
        );
        goldenContractResults.fixtures_checked.push("checkout_order_variants.b2b_approval_required");
      }
    }

    // 14c. Legacy Portal: ProblemDetailsDto, PortalLicenseDto (plaintext + gated variants),
    //      PortalEntitlementDto (non-E2EE direct + waiver/approval/revoked gates),
    //      and all 3 structured object & string `ai_reply` fixtures
    {
      let lookupCount = 0;
      let msgSeq = 0;
      const aiSeq = [
        golden.portal_message_ai_reply_shapes.object_plaintext_body,
        golden.portal_message_ai_reply_shapes.object_reply_text,
        golden.portal_message_ai_reply_shapes.legacy_string,
      ];
      const legPortalEnv = createDomEnvironment({
        url: "https://store.example/portal?store=demo",
        htmlDataset: { storeSlug: "demo", privacyTier: "legacy", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async (href) => {
          if (href.includes("/api/v1/store/portal/order")) {
            lookupCount += 1;
            if (lookupCount === 1) {
              return { ok: false, status: golden.problem_details.status, json: async () => golden.problem_details };
            }
            return {
              ok: true,
              status: 200,
              json: async () => ({
                order_id: golden.checkout_order.order_id,
                order_number: golden.checkout_order.order_number,
                status: "fulfilled",
                currency: golden.checkout_order.currency,
                subtotal_minor: golden.checkout_order.subtotal_minor,
                discount_minor: golden.checkout_order.discount_minor,
                shipping_minor: golden.checkout_order.shipping_minor,
                tax_minor: golden.checkout_order.tax_minor,
                total_minor: golden.checkout_order.total_minor,
                privacy_tier: "legacy",
                payment_method_label: golden.checkout_order.payment_method_label,
                license_deliveries: [
                  golden.portal_license,
                  golden.portal_license_variants.awaiting_staff_approval,
                  golden.portal_license_variants.waiver_required_pending,
                ],
                digital_entitlements: [
                  golden.portal_entitlement_variants.direct_non_e2ee,
                  golden.portal_entitlement_variants.waiver_required_pending,
                  golden.portal_entitlement_variants.awaiting_staff_approval,
                  golden.portal_entitlement_variants.revoked,
                ],
                messages: [],
              }),
            };
          }
          if (href.includes("/api/v1/store/portal/messages")) {
            const reply = aiSeq[msgSeq];
            msgSeq += 1;
            return { ok: true, status: 200, json: async () => reply };
          }
          throw new Error("unexpected fetch in 14c: " + href);
        },
      });
      legPortalEnv.parseSimpleHtmlInto(
        legPortalEnv.document.body,
        '<form id="sovret-portal-lookup-form"><input name="portal_token" value="pt_sample_token_0001"><button type="submit">Go</button></form><p id="sovret-portal-lookup-status"></p><div id="sovret-portal-live-root" hidden></div>',
      );
      legPortalEnv.evalScript(jsFiles.portal);

      // 1st lookup gets golden ProblemDetailsDto -> renders exact RFC 9457 detail
      await legPortalEnv.document.getElementById("sovret-portal-lookup-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(legPortalEnv.document.getElementById("sovret-portal-lookup-status").textContent, golden.problem_details.detail);

      // 2nd lookup renders full golden Legacy portal order
      await legPortalEnv.document.getElementById("sovret-portal-lookup-form").dispatchAsync({ type: "submit", preventDefault() {} });
      const liveRoot = legPortalEnv.document.getElementById("sovret-portal-live-root");
      assert.ok(liveRoot.textContent.includes(golden.portal_license.plaintext_license_key));
      assert.ok(liveRoot.textContent.includes("Downloads used: 0 / 3"));
      assert.ok(liveRoot.textContent.includes("Awaiting Staff E2EE Approval"));
      assert.ok(liveRoot.textContent.includes("Download Revoked"));
      assert.equal(liveRoot.querySelectorAll('[data-sovret-waiver-required="true"]').length, 2);

      // Direct non-E2EE download renders safe external <a>; revoked asset does NOT render a link
      const directHref = golden.portal_entitlement_variants.direct_non_e2ee.download_url;
      const directA = liveRoot.querySelector('a[href="' + directHref + '"]');
      assert.ok(directA, "14c: non-E2EE direct entitlement renders direct download link");
      assert.equal(directA.download, "quickstart-guide.pdf");
      assert.equal(directA.getAttribute("rel"), "noopener noreferrer");
      assert.equal(
        liveRoot.querySelector('a[href="' + golden.portal_entitlement_variants.revoked.download_url + '"]'),
        null,
        "14c: revoked entitlement MUST NOT render download link",
      );

      // Copy plaintext license key works on Legacy
      const copyLicBtn = liveRoot.querySelectorAll("button").find((b) => b.textContent === "Copy Key");
      assert.ok(copyLicBtn);
      await copyLicBtn.click();
      assert.deepEqual(legPortalEnv.clipboardWrites, [golden.portal_license.plaintext_license_key]);

      // All 3 golden ai_reply shapes (object plaintext_body, object reply_text, legacy string) render cleanly
      const msgIn = legPortalEnv.document.getElementById("sovret-portal-message-input");
      for (const q of ["Status?", "ETA?", "Tracking?"]) {
        msgIn.value = q;
        await legPortalEnv.document.getElementById("sovret-portal-message-form").dispatchAsync({ type: "submit", preventDefault() {} });
      }
      const aiArticles = legPortalEnv.document.getElementById("sovret-portal-messages-list").querySelectorAll('article[data-sender="ai"]');
      assert.equal(aiArticles.length, 3, "14c: all 3 ai_reply shapes render as AI Assistant messages");
      const fmtEnDate = (iso) => new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short" }).format(new Date(iso));
      assert.ok(aiArticles[0].textContent.includes("Your order ORD-2026-0001 has been dispatched via DHL."));
      assert.equal(aiArticles[0].textContent.includes("[AI Assistant]"), false, "14c: strips [AI Assistant] prefix cleanly");
      assert.ok(aiArticles[0].textContent.includes(fmtEnDate("2026-12-05T12:15:00Z")));
      assert.ok(aiArticles[1].textContent.includes("Expected delivery is Tuesday by 18:00 CET."));
      assert.ok(aiArticles[1].textContent.includes(fmtEnDate("2026-12-05T12:16:00Z")));
      assert.ok(aiArticles[2].textContent.includes("Tracking link will update once scanned at the sorting hub."));
      goldenContractResults.fixtures_checked.push("portal_license.legacy", "portal_entitlement_variants.legacy", "portal_message_ai_reply_shapes.legacy");
    }

    // 14d. Strict Portal:
    //      - Standard `golden.portal_license` (`plaintext_license_key`) REFUSED on Strict
    //      - E2EE `PortalLicenseDto` decrypted with canonical AAD (even if wire sets `envelope_kind: 3`)
    //      - Canonical `golden.portal_entitlement` (`is_e2ee_rcstr: true` + `download_url` + inline JSON FileDEK grant)
    //      - Ticket-flow `PortalEntitlementDto` (JSON ticket -> presigned HTTPS `credentials: "omit"` + raw 32B FileDEK grant)
    //      - Non-E2EE `direct_non_e2ee` forced to E2EE button on Strict (ZERO direct `<a>`)
    //      - All 3 `ai_reply` shapes REFUSED on Strict
    //      - Direct `decrypt_rcstr_strict_customer` fallback verified against real Rust RCSTR stream
    {
      const strictWiped = [];
      const presignedTicketFetches = [];
      const sameOriginDlTokens = [];
      const rcstrFileDekCalls = [];
      let strictMsgIdx = 0;
      const aiSeqStrict = [
        golden.portal_message_ai_reply_shapes.object_plaintext_body,
        golden.portal_message_ai_reply_shapes.object_reply_text,
        golden.portal_message_ai_reply_shapes.legacy_string,
      ];

      const canonicalEntitlementWithRealGrant = {
        ...golden.portal_entitlement,
        encrypted_delivery_rcenc_hex: vectors.golden_file_dek_json_rcenc_hex,
      };
      const ticketEntitlement = {
        ...golden.portal_entitlement,
        id: "0193c9d0-0000-7000-8000-00000000002f",
        entitlement_id_hex: "0193c9d000007000800000000000002f",
        filename: "raw32-handbook.pdf",
        download_url: "/api/v1/store/portal/entitlements/0193c9d0-0000-7000-8000-00000000002f/download",
        encrypted_delivery_rcenc_hex: null,
      };
      const e2eeLicenseFixture = {
        ...golden.portal_license_variants.e2ee_template,
        envelope_kind: 3, // Wire claims 3; portal.js MUST still enforce canonical OrderFulfillment(1) + schema_ver=2!
        encrypted_key_rcenc_hex: vectors.golden_license_rcenc_hex,
      };

      const strictPortalEnv = createDomEnvironment({
        url: "https://store.example/portal?store=demo",
        htmlDataset: {
          storeSlug: "demo",
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        wasmFactory: async () => ({
          default: async () => {},
          verify_skl_json: () => vectors.verified_skl_summary_json,
          validate_strict_account_id: () => vectors.strict_account_id,
          derive_strict_session_json: () => vectors.strict_session_json,
          encrypt_rcenc_xwing: () => new Uint8Array([0xab, 0xcd]),
          decrypt_rcenc_strict_customer(ctBytes, _cid, tid, rid, kind, tier, schemaVer, keyVer) {
            const ctHex = bytesToHexLocal(ctBytes);
            if (kind === 1 && schemaVer === 2 && ctHex === vectors.golden_license_rcenc_hex) {
              goldenContractResults.license_aad_call = {
                tenant_id_hex: tid,
                resource_id_hex: rid,
                envelope_kind: kind,
                privacy_tier: tier,
                schema_version: schemaVer,
                customer_key_version: keyVer,
              };
              return new TextEncoder().encode(golden.e2ee_payload_shapes.license_key_aad.plaintext_license_key);
            }
            if (kind === 1 && schemaVer === 3 && ctHex === vectors.golden_file_dek_json_rcenc_hex) {
              goldenContractResults.file_dek_json_aad_call = {
                tenant_id_hex: tid,
                resource_id_hex: rid,
                envelope_kind: kind,
                privacy_tier: tier,
                schema_version: schemaVer,
                customer_key_version: keyVer,
              };
              return new TextEncoder().encode(JSON.stringify(golden.e2ee_payload_shapes.file_dek_grant_aad.json_payload));
            }
            if (kind === 1 && schemaVer === 3 && ctHex === vectors.golden_file_dek_raw32_rcenc_hex) {
              goldenContractResults.file_dek_raw32_aad_call = {
                tenant_id_hex: tid,
                resource_id_hex: rid,
                envelope_kind: kind,
                privacy_tier: tier,
                schema_version: schemaVer,
                customer_key_version: keyVer,
              };
              return hexToBytesLocal(golden.e2ee_payload_shapes.file_dek_grant_aad.raw_32b_dek_hex);
            }
            return new TextEncoder().encode(JSON.stringify({ full_name: "Strict Golden Buyer" }));
          },
          decrypt_rcstr_with_file_dek(encBytes, fileDek, tid, fid) {
            rcstrFileDekCalls.push({
              encHex: bytesToHexLocal(encBytes),
              fileDekHex: bytesToHexLocal(fileDek),
              tid,
              fid,
            });
            return new Uint8Array([0x25, 0x50, 0x44, 0x46]);
          },
          wipe_bytes(b) {
            strictWiped.push(b);
            b.fill(0);
          },
        }),
        fetchImpl: async (href, opts) => {
          if (href.endsWith(".js")) return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          if (href.includes("/.well-known/sovret-skl.json")) {
            return { ok: true, status: 200, text: async () => vectors.valid_skl_json };
          }
          if (href.includes("/api/v1/store/portal/order")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                order_id: golden.checkout_order.order_id,
                order_number: golden.checkout_order.order_number,
                status: "fulfilled",
                currency: golden.checkout_order.currency,
                subtotal_minor: golden.checkout_order.subtotal_minor,
                total_minor: golden.checkout_order.total_minor,
                privacy_tier: "strict",
                encrypted_fulfillment_hex: "aa",
                license_deliveries: [golden.portal_license, e2eeLicenseFixture],
                digital_entitlements: [
                  canonicalEntitlementWithRealGrant,
                  ticketEntitlement,
                  golden.portal_entitlement_variants.direct_non_e2ee,
                  golden.portal_entitlement_variants.waiver_required_pending,
                ],
                messages: [],
              }),
            };
          }
          if (href.includes(golden.portal_entitlement.download_url)) {
            assert.equal(opts.credentials, "same-origin");
            sameOriginDlTokens.push(opts.headers["X-Sovret-Portal-Token"]);
            return {
              ok: true,
              status: 200,
              headers: { get: (k) => (k.toLowerCase() === "content-type" ? "application/octet-stream" : null) },
              arrayBuffer: async () => new Uint8Array([0x52, 0x43, 0x53, 0x54, 0x52, 0x01]).buffer,
            };
          }
          if (href.includes(ticketEntitlement.download_url)) {
            assert.equal(opts.credentials, "same-origin");
            sameOriginDlTokens.push(opts.headers["X-Sovret-Portal-Token"]);
            return {
              ok: true,
              status: 200,
              headers: { get: (k) => (k.toLowerCase() === "content-type" ? "application/json" : null) },
              json: async () => ({
                ...golden.e2ee_payload_shapes.e2ee_download_ticket,
                encrypted_delivery_rcenc_hex: vectors.golden_file_dek_raw32_rcenc_hex,
              }),
            };
          }
          if (href === golden.e2ee_payload_shapes.e2ee_download_ticket.download_url) {
            presignedTicketFetches.push({ href, opts });
            return {
              ok: true,
              status: 200,
              headers: { get: () => "6" },
              arrayBuffer: async () => new Uint8Array([0x52, 0x43, 0x53, 0x54, 0x52, 0x02]).buffer,
            };
          }
          if (href.includes("/api/v1/store/portal/messages")) {
            const reply = aiSeqStrict[strictMsgIdx];
            strictMsgIdx += 1;
            return { ok: true, status: 200, json: async () => reply };
          }
          throw new Error("unexpected fetch in 14d-strict: " + href);
        },
      });
      strictPortalEnv.parseSimpleHtmlInto(
        strictPortalEnv.document.body,
        '<form id="sovret-portal-lookup-form"><input name="portal_token" value="pt_sample_token_0001"><button type="submit">Go</button></form><div id="sovret-portal-live-root" hidden></div>',
      );
      strictPortalEnv.evalScript(jsFiles.portal);
      await strictPortalEnv.document.getElementById("sovret-portal-lookup-form").dispatchAsync({ type: "submit", preventDefault() {} });

      const sRoot = strictPortalEnv.document.getElementById("sovret-portal-live-root");
      // Standard plaintext_license_key REFUSED on Strict!
      assert.equal(
        sRoot.textContent.includes(golden.portal_license.plaintext_license_key),
        false,
        "14d: standard plaintext_license_key MUST be refused on Strict",
      );
      assert.equal(sRoot.querySelectorAll('[data-sovret-strict-plaintext-blocked="true"]').length, 1);
      // Direct non-E2EE entitlement MUST NOT render an unencrypted <a> link on Strict!
      assert.equal(
        sRoot.querySelector('a[href="' + golden.portal_entitlement_variants.direct_non_e2ee.download_url + '"]'),
        null,
        "14d: Strict portal MUST NOT expose direct unencrypted download <a>",
      );
      assert.equal(sRoot.querySelectorAll('[data-sovret-waiver-required="true"]').length, 1);
      assert.ok(sRoot.textContent.includes("Downloads used: 1 / 5"));

      // Unlock Strict portal -> decrypts E2EE license key with canonical AAD
      strictPortalEnv.document.getElementById("portal-strict-id").value = vectors.strict_account_id;
      await strictPortalEnv.document.getElementById("sovret-portal-unlock-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(
        sRoot.querySelector("[data-sovret-license-plaintext]").textContent,
        golden.e2ee_payload_shapes.license_key_aad.plaintext_license_key,
      );
      assert.deepEqual(goldenContractResults.license_aad_call, {
        tenant_id_hex: vectors.tenant_id_hex,
        resource_id_hex: goldenOrderIdHex,
        envelope_kind: 1,
        privacy_tier: 3,
        schema_version: 2,
        customer_key_version: 1,
      });

      // All 3 ai_reply shapes MUST be refused on Strict!
      const sMsgIn = strictPortalEnv.document.getElementById("sovret-portal-message-input");
      for (const q of ["Strict Q1", "Strict Q2", "Strict Q3"]) {
        sMsgIn.value = q;
        await strictPortalEnv.document.getElementById("sovret-portal-message-form").dispatchAsync({ type: "submit", preventDefault() {} });
      }
      for (const forbidden of [
        "dispatched via DHL",
        "Tuesday by 18:00 CET",
        "scanned at the sorting hub",
      ]) {
        assert.equal(
          sRoot.textContent.includes(forbidden),
          false,
          `14d: Strict portal MUST refuse ai_reply (${forbidden})`,
        );
      }

      // Click canonical golden PortalEntitlementDto button (inline JSON FileDEK grant + binary same-origin download_url)
      const e2eeBtns = sRoot.querySelectorAll("[data-sovret-e2ee-file-btn]");
      assert.equal(e2eeBtns.length, 3, "14d: canonical + ticket + forced-E2EE direct buttons rendered");
      await e2eeBtns[0].dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
      await new Promise((r) => setTimeout(r, 20));
      assert.deepEqual(goldenContractResults.file_dek_json_aad_call, {
        tenant_id_hex: vectors.tenant_id_hex,
        resource_id_hex: goldenOrderIdHex,
        envelope_kind: 1,
        privacy_tier: 3,
        schema_version: 3,
        customer_key_version: 1,
      });
      assert.deepEqual(rcstrFileDekCalls[0], {
        encHex: "524353545201",
        fileDekHex: golden.e2ee_payload_shapes.file_dek_grant_aad.json_payload.file_dek_hex,
        tid: vectors.tenant_id_hex,
        fid: golden.portal_entitlement.file_id_hex,
      });
      assert.equal(strictPortalEnv.createdDownloads[strictPortalEnv.createdDownloads.length - 1].download, "handbook-v2.pdf");

      // Click ticket-flow button (JSON ticket -> presigned HTTPS credentials: "omit" + raw 32-byte FileDEK grant)
      await e2eeBtns[1].dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(presignedTicketFetches.length, 1);
      assert.equal(presignedTicketFetches[0].opts.credentials, "omit");
      assert.equal(presignedTicketFetches[0].opts.headers, undefined);
      assert.deepEqual(sameOriginDlTokens, ["pt_sample_token_0001", "pt_sample_token_0001"]);
      assert.deepEqual(goldenContractResults.file_dek_raw32_aad_call, {
        tenant_id_hex: vectors.tenant_id_hex,
        resource_id_hex: goldenOrderIdHex,
        envelope_kind: 1,
        privacy_tier: 3,
        schema_version: 3,
        customer_key_version: 1,
      });
      assert.deepEqual(rcstrFileDekCalls[1], {
        encHex: "524353545202",
        fileDekHex: golden.e2ee_payload_shapes.file_dek_grant_aad.raw_32b_dek_hex,
        tid: vectors.tenant_id_hex,
        fid: golden.portal_entitlement.file_id_hex,
      });
      assert.equal(strictPortalEnv.createdDownloads[strictPortalEnv.createdDownloads.length - 1].download, "handbook-v2.pdf");

      // Every wiped buffer zeroed
      assert.ok(strictWiped.length >= 6);
      for (const b of strictWiped) {
        assert.ok(b.every((x) => x === 0), "14d: every wiped Strict buffer must be zeroed");
      }

      // Direct buyer-recipient RCSTR fallback (no decrypt_rcstr_with_file_dek on WASM) verified against real Rust RCSTR stream
      const directRcstrBytes = hexToBytesLocal(vectors.golden_rcstr_stream_hex);
      const rcstrFallbackEnv = createDomEnvironment({
        url: "https://store.example/portal?store=demo",
        htmlDataset: {
          storeSlug: "demo",
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        wasmFactory: async () => ({
          default: async () => {},
          validate_strict_account_id: () => vectors.strict_account_id,
          decrypt_rcenc_strict_customer: () => new TextEncoder().encode(JSON.stringify({ full_name: "Direct RCSTR Buyer" })),
          decrypt_rcstr_strict_customer(encBytes, _cid, tid, fid, kind, tier, schemaVer, custVer) {
            assert.equal(bytesToHexLocal(encBytes), vectors.golden_rcstr_stream_hex);
            goldenContractResults.rcstr_direct_aad_call = {
              tenant_id_hex: tid,
              file_id_hex: fid,
              envelope_kind: kind,
              privacy_tier: tier,
              schema_version: schemaVer,
              customer_key_version: custVer,
            };
            return new Uint8Array([0x25, 0x50, 0x44, 0x46]);
          },
          wipe_bytes(b) {
            b.fill(0);
          },
        }),
        fetchImpl: async (href) => {
          if (href.endsWith(".js")) return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          if (href.includes("/api/v1/store/portal/order")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                order_id: golden.checkout_order.order_id,
                order_number: golden.checkout_order.order_number,
                status: "fulfilled",
                currency: "EUR",
                subtotal_minor: 9500,
                total_minor: 11900,
                privacy_tier: "strict",
                encrypted_fulfillment_hex: "aa",
                digital_entitlements: [
                  {
                    ...golden.portal_entitlement,
                    encrypted_delivery_rcenc_hex: null,
                  },
                ],
                messages: [],
              }),
            };
          }
          if (href.includes(golden.portal_entitlement.download_url)) {
            return {
              ok: true,
              status: 200,
              headers: { get: (k) => (k.toLowerCase() === "content-type" ? "application/octet-stream" : null) },
              arrayBuffer: async () => directRcstrBytes.buffer.slice(directRcstrBytes.byteOffset, directRcstrBytes.byteOffset + directRcstrBytes.byteLength),
            };
          }
          throw new Error("unexpected fetch in 14d-rcstr-fallback: " + href);
        },
      });
      rcstrFallbackEnv.parseSimpleHtmlInto(
        rcstrFallbackEnv.document.body,
        '<form id="sovret-portal-lookup-form"><input name="portal_token" value="pt_sample_token_0001"><button type="submit">Go</button></form><div id="sovret-portal-live-root" hidden></div>',
      );
      rcstrFallbackEnv.evalScript(jsFiles.portal);
      await rcstrFallbackEnv.document.getElementById("sovret-portal-lookup-form").dispatchAsync({ type: "submit", preventDefault() {} });
      rcstrFallbackEnv.document.getElementById("portal-strict-id").value = vectors.strict_account_id;
      await rcstrFallbackEnv.document.getElementById("sovret-portal-unlock-form").dispatchAsync({ type: "submit", preventDefault() {} });
      const fallbackBtn = rcstrFallbackEnv.document.querySelector("[data-sovret-e2ee-file-btn]");
      assert.ok(fallbackBtn);
      await fallbackBtn.dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
      await new Promise((r) => setTimeout(r, 20));
      assert.deepEqual(goldenContractResults.rcstr_direct_aad_call, {
        tenant_id_hex: vectors.tenant_id_hex,
        file_id_hex: golden.portal_entitlement.file_id_hex,
        envelope_kind: 3,
        privacy_tier: 3,
        schema_version: 1,
        customer_key_version: 1,
      });
      assert.equal(rcstrFallbackEnv.createdDownloads[rcstrFallbackEnv.createdDownloads.length - 1].download, "handbook-v2.pdf");
      goldenContractResults.fixtures_checked.push("portal_entitlement.strict_e2ee_rcstr", "portal_license.strict_refused_and_e2ee", "portal_message_ai_reply_shapes.strict_refused");
    }

    goldenContractResults.all_fixtures_verified = true;
  }

  // 15. Dynamic i18n Dictionary, Intl Currency/Date Formatting, pickI18n & Structured Status Flags
  const i18nResults = { all_verified: false, checks: [] };
  {
    const attachI18n = (env, dict) => {
      const s = env.document.createElement("script");
      s.setAttribute("id", "sovret-i18n");
      s.setAttribute("type", "application/json");
      s.textContent = JSON.stringify(dict);
      env.document.body.appendChild(s);
    };

    // 15a. Intl.NumberFormat currency exponents (0-dec JPY/KRW, 2-dec EUR/USD/HUF, 3-dec KWD/IQD, unknown fallback) & pickI18n BCP-47
    {
      const env = createDomEnvironment({ url: "https://store.example/" });
      env.evalScript(jsFiles.datastar);
      const ds = env.window.SovretDatastar;

      env.document.documentElement.setAttribute("lang", "ja-JP");
      assert.equal(ds.formatMoney(1500, "JPY"), new Intl.NumberFormat("ja-JP", { style: "currency", currency: "JPY" }).format(1500));
      assert.equal(ds.formatMoney(25000, "KRW"), new Intl.NumberFormat("ja-JP", { style: "currency", currency: "KRW" }).format(25000));

      env.document.documentElement.setAttribute("lang", "de-DE");
      assert.equal(ds.formatMoney(1999, "EUR"), new Intl.NumberFormat("de-DE", { style: "currency", currency: "EUR" }).format(19.99));
      assert.equal(ds.formatMoney(1999, "USD"), new Intl.NumberFormat("de-DE", { style: "currency", currency: "USD" }).format(19.99));

      env.document.documentElement.setAttribute("lang", "en-US");
      assert.equal(ds.formatMoney(1999, "USD"), new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" }).format(19.99));
      assert.equal(ds.formatMoney(1250, "KWD"), new Intl.NumberFormat("en-US", { style: "currency", currency: "KWD" }).format(1.25));
      assert.equal(
        ds.formatMoney(125000, "HUF"),
        new Intl.NumberFormat("en-US", { style: "currency", currency: "HUF", minimumFractionDigits: 2, maximumFractionDigits: 2 }).format(1250),
      );
      assert.equal(
        ds.formatMoney(1250, "IQD"),
        new Intl.NumberFormat("en-US", { style: "currency", currency: "IQD", minimumFractionDigits: 3, maximumFractionDigits: 3 }).format(1.25),
      );
      // Unknown / malformed currency codes MUST NOT throw; 3-letter synthetic formats via Intl, invalid falls back safely.
      assert.equal(ds.formatMoney(1234, "ZZZ"), new Intl.NumberFormat("en-US", { style: "currency", currency: "ZZZ" }).format(12.34));
      assert.equal(ds.formatMoney(-1234, "NOTACUR"), "-12.34 NOTACUR");
      assert.equal(ds.formatMoney(1234, "X$"), "12.34 X$");

      // pickI18n BCP-47 resolution: mixed-case exact -> parent/base -> en-US -> en -> first value
      env.document.documentElement.setAttribute("lang", "zh-hant");
      assert.equal(ds.pickI18n({ "zh-Hant": "繁體中文", en: "English" }), "繁體中文");
      env.document.documentElement.setAttribute("lang", "de-AT");
      assert.equal(ds.pickI18n({ de: "Standardversand", en: "Standard" }), "Standardversand");
      env.document.documentElement.setAttribute("lang", "pl-PL");
      assert.equal(ds.pickI18n({ "en-US": "US Shipping", fr: "Livraison" }), "US Shipping");
      assert.equal(ds.pickI18n({ en: "Base English", fr: "Livraison" }), "Base English");
      assert.equal(ds.pickI18n({ ja: "標準配送" }), "標準配送");
      i18nResults.checks.push("intl_money_and_pickI18n");
    }

    // 15b. storefront-live.js non-English <script id="sovret-i18n">, structured stock_status/low_stock, Ex-VAT data-label-style & search i18n
    {
      let searchCall = 0;
      const liveEnv = createDomEnvironment({
        url: "https://store.example/de/products/titan?store=demo",
        htmlDataset: { storeSlug: "demo", priceMode: "inc-vat" },
        fetchImpl: async (u) => {
          const href = String(u);
          if (href.includes("/api/v1/store/search")) {
            searchCall += 1;
            if (searchCall === 1) {
              return {
                ok: true,
                status: 200,
                json: async () => ({
                  rescued_by_jev: true,
                  hits: [
                    {
                      custom_path: "/de/products/titan",
                      title_i18n: { de: "Titanschlüssel", en: "Titanium Key" },
                      min_price_minor: 3500,
                      currency: "JPY",
                    },
                  ],
                }),
              };
            }
            return { ok: true, status: 200, json: async () => ({ hits: [] }) };
          }
          throw new Error("unexpected fetch in 15b: " + href);
        },
      });
      liveEnv.document.documentElement.setAttribute("lang", "de-DE");
      attachI18n(liveEnv, {
        "live.add_to_bag": "In den Warenkorb",
        "live.out_of_stock": "Ausverkauft",
        "live.prices_ex_vat": "Preise: Netto",
        "live.prices_inc_vat": "Preise: Brutto",
        "live.ex_vat": "Netto",
        "live.inc_vat": "Brutto",
        "live.search_no_matches": "Keine Treffer gefunden",
        "live.search_closest_matches": "Ähnlichste Treffer werden angezeigt",
      });
      liveEnv.parseSimpleHtmlInto(
        liveEnv.document.body,
        [
          '<main id="main-content">',
          '  <button id="var-low" data-sovret-variant-btn data-variant-id="v1" data-price-formatted="49,00 €" data-sku="TIT-1" data-stock-label="Nur noch 2 Stück" data-stock-status="low_stock">Low</button>',
          '  <button id="var-flag" data-sovret-variant-btn data-variant-id="v2" data-price-formatted="59,00 €" data-sku="TIT-2" data-stock-label="Wenige auf Lager" data-low-stock="true">Flag</button>',
          '  <button id="var-in" data-sovret-variant-btn data-variant-id="v3" data-price-formatted="69,00 €" data-sku="TIT-3" data-stock-label="Low profile edition" data-stock-status="in_stock">In</button>',
          '  <button id="var-oos" data-sovret-variant-btn data-variant-id="v4" data-price-formatted="79,00 €" data-sku="TIT-4" data-stock-label="" data-sellable="false">OOS</button>',
          '  <span id="sovret-pdp-stock"></span>',
          '  <button id="sovret-pdp-atc" data-sovret-add-to-cart data-variant-id="v1">In den Warenkorb</button>',
          '  <button id="vat-full" data-sovret-ex-vat-toggle data-label-style="full">Preise: Brutto</button>',
          '  <button id="vat-short" data-sovret-ex-vat-toggle data-label-style="short">Brutto</button>',
          '  <input id="search-in" data-sovret-instant-search value="">',
          '  <div id="sovret-search-dropdown" hidden></div>',
          '  <a id="lang-switch-link" href="/fr/products/titan" hreflang="fr">FR</a>',
          "</main>",
        ].join(""),
      );
      liveEnv.evalScript(jsFiles.datastar);
      liveEnv.evalScript(jsFiles.live);

      // Structured stock flags override English substring heuristics
      const stockEl = liveEnv.document.getElementById("sovret-pdp-stock");
      const atcBtn = liveEnv.document.getElementById("sovret-pdp-atc");
      await liveEnv.document.getElementById("var-low").dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
      assert.equal(stockEl.getAttribute("data-state"), "low", "15b: data-stock-status=low_stock sets data-state=low without English text");
      assert.equal(atcBtn.textContent, "In den Warenkorb — 49,00 €");

      await liveEnv.document.getElementById("var-flag").dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
      assert.equal(stockEl.getAttribute("data-state"), "low", "15b: data-low-stock=true sets data-state=low");

      await liveEnv.document.getElementById("var-in").dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
      assert.equal(stockEl.getAttribute("data-state"), "in", "15b: data-stock-status=in_stock overrides accidental 'Low' word");

      await liveEnv.document.getElementById("var-oos").dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
      assert.equal(stockEl.getAttribute("data-state"), "out");
      assert.equal(atcBtn.disabled, true);
      assert.equal(atcBtn.textContent, "Ausverkauft", "15b: translated live.out_of_stock used");

      // Ex-VAT toggle uses structured data-label-style + German i18n
      await liveEnv.document.getElementById("vat-full").dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
      assert.equal(liveEnv.document.getElementById("vat-full").textContent, "Preise: Netto");
      assert.equal(liveEnv.document.getElementById("vat-short").textContent, "Netto");
      await liveEnv.document.getElementById("vat-short").dispatchAsync({ type: "click", bubbles: true, preventDefault() {} });
      assert.equal(liveEnv.document.getElementById("vat-full").textContent, "Preise: Brutto");
      assert.equal(liveEnv.document.getElementById("vat-short").textContent, "Brutto");

      // Soft-nav rejects hreflang cross-locale links so SSR <script id="sovret-i18n"> reloads
      assert.equal(
        liveEnv.window.SovretLive.isSoftNavEligible("/fr/products/titan", liveEnv.document.getElementById("lang-switch-link")),
        false,
        "15b: hreflang link forces hard navigation",
      );

      // Instant search: translated banner + pickI18n title + Intl JPY price + translated empty state
      const sIn = liveEnv.document.getElementById("search-in");
      const dd = liveEnv.document.getElementById("sovret-search-dropdown");
      sIn.value = "titan";
      await sIn.dispatchAsync({ type: "input", bubbles: true });
      await liveEnv.timers[liveEnv.timers.length - 1].fn();
      assert.ok(dd.textContent.includes("Ähnlichste Treffer werden angezeigt"));
      assert.ok(dd.textContent.includes("Titanschlüssel"));
      assert.ok(dd.textContent.includes(new Intl.NumberFormat("de-DE", { style: "currency", currency: "JPY" }).format(3500)));

      sIn.value = "nope";
      await sIn.dispatchAsync({ type: "input", bubbles: true });
      await liveEnv.timers[liveEnv.timers.length - 1].fn();
      assert.ok(dd.textContent.includes("Keine Treffer gefunden"));
      i18nResults.checks.push("storefront_live_i18n_and_structured_flags");
    }

    // 15c. checkout.js non-English <script id="sovret-i18n">, pickI18n shipping name_i18n, JPY Intl & /de/portal redirect
    {
      const chkEnv = createDomEnvironment({
        url: "https://store.example/de/checkout?store=demo",
        htmlDataset: { storeSlug: "demo", privacyTier: "legacy", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async (u) => {
          const href = String(u);
          if (href.includes("/api/v1/store/shipping-quotes")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                subtotal_minor: 5000,
                shipping_options: [
                  { option_code: "dhl_free", name_i18n: { de: "DHL Expressversand", en: "DHL Express" }, estimated_min_days: 1, estimated_max_days: 3, total_amount_minor: 0, currency: "EUR" },
                  { option_code: "jp_air", name_i18n: { "de-DE": "Luftpost Kurier", en: "Air Courier" }, estimated_min_days: 1, total_amount_minor: 1500, currency: "JPY" },
                ],
              }),
            };
          }
          if (href.includes("/api/v1/store/payment-methods")) {
            return { ok: true, status: 200, json: async () => ({ methods: [{ id: "pm_sepa", display_name: "SEPA-Lastschrift" }] }) };
          }
          if (href.includes("/api/v1/store/checkout")) {
            return { ok: true, status: 201, json: async () => ({ order_number: "ORD-DE-7", status: "paid", portal_access_token: "ptok_de_7" }) };
          }
          if (href.includes("/api/v1/store/cart/items")) return { ok: true, status: 200, json: async () => ({}) };
          throw new Error("unexpected fetch in 15c: " + href);
        },
      });
      chkEnv.document.documentElement.setAttribute("lang", "de-DE");
      attachI18n(chkEnv, {
        "checkout.free": "Kostenlos",
        "checkout.transit_range": "{min}–{max} Werktage",
        "checkout.transit_one": "{min} Werktag",
        "checkout.complete_order": "Bestellung abschließen",
        "checkout.order_placed": "Bestellung {order} aufgegeben. Käuferportal wird geöffnet...",
      });
      chkEnv.parseSimpleHtmlInto(
        chkEnv.document.body,
        [
          `<form id="sovret-checkout-form" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-subtotal-minor="5000" data-lines-json='[{"variant_id":"v1","quantity":1}]'>`,
          '  <input name="destination_country" value="DE">',
          '  <div id="sovret-shipping-options"></div>',
          '  <div id="sovret-payment-methods"></div>',
          '  <span id="sovret-summary-shipping"></span>',
          '  <span id="sovret-summary-total"></span>',
          '  <span id="sovret-checkout-status"></span>',
          '  <button id="sovret-checkout-submit" type="submit">Bestellen</button>',
          "</form>",
        ].join(""),
      );
      chkEnv.evalScript(jsFiles.datastar);
      chkEnv.window.SovretLive = {
        async fetchAndSolvePow() {
          return { sessionNonce: "n-15c", powPayloadB64: "p-15c", requireQueueToken: false };
        },
      };
      chkEnv.evalScript(jsFiles.checkout);
      await new Promise((r) => setTimeout(r, 20));

      const shipHtml = chkEnv.document.getElementById("sovret-shipping-options").textContent;
      assert.ok(shipHtml.includes("DHL Expressversand"), "15c: pickI18n resolves de shipping name_i18n");
      assert.ok(shipHtml.includes("1–3 Werktage"), "15c: translated transit_range");
      assert.ok(shipHtml.includes("Kostenlos"), "15c: translated checkout.free");
      assert.ok(shipHtml.includes("Luftpost Kurier"), "15c: pickI18n resolves exact de-DE shipping name_i18n");
      assert.ok(shipHtml.includes("1 Werktag"), "15c: translated transit_one");
      assert.ok(shipHtml.includes(new Intl.NumberFormat("de-DE", { style: "currency", currency: "JPY" }).format(1500)), "15c: JPY shipping formatted via Intl");
      assert.equal(chkEnv.document.getElementById("sovret-summary-shipping").textContent, "Kostenlos");

      await chkEnv.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(
        chkEnv.document.getElementById("sovret-checkout-status").textContent,
        "Bestellung ORD-DE-7 aufgegeben. Käuferportal wird geöffnet...",
      );
      assert.equal(chkEnv.assignedUrls[0], "/de/portal?store=demo#token=ptok_de_7", "15c: localized /de/checkout redirects to /de/portal");
      i18nResults.checks.push("checkout_i18n_shipping_and_locale_redirect");
    }

    // 15d. Standalone portal.js (NO datastar.js): German <script id="sovret-i18n">, Intl JPY & Date, structured sender_type/is_ai (+ Strict refusal)
    {
      const pEnv = createDomEnvironment({
        url: "https://store.example/de/portal?store=demo#token=pt_de_15d",
        htmlDataset: { storeSlug: "demo", privacyTier: "legacy", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async (u) => {
          if (String(u).includes("/api/v1/store/portal/order")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                order_id: vectors.order_id_hex,
                order_number: "ORD-JP-99",
                status: "shipped",
                currency: "JPY",
                subtotal_minor: 4500,
                shipping_minor: 0,
                total_minor: 4500,
                privacy_tier: "legacy",
                created_at: "2026-12-05T12:15:00Z",
                items: [{ id: "li-1", title: "Koto Key", quantity: 1, unit_price_minor: 4500, line_total_minor: 4500 }],
                messages: [
                  { sender: "system", sender_type: "ai", is_ai: true, plaintext_body: "Ihr Paket wurde versendet.", created_at: "2026-12-05T12:15:00Z" },
                  { sender: "system", plaintext_body: "[AI Assistant] Fallback AI reply", created_at: "2026-12-05T12:16:00Z" },
                ],
              }),
            };
          }
          throw new Error("unexpected fetch in 15d: " + u);
        },
      });
      pEnv.document.documentElement.setAttribute("lang", "de-DE");
      attachI18n(pEnv, {
        "portal.order_heading": "Bestellung {order}",
        "portal.status.shipped": "Versendet",
        "portal.placed_at": "Bestellt am {date}",
        "portal.step_placed": "Bestellt",
        "portal.step_paid": "Bezahlt",
        "portal.step_shipped": "Versendet",
        "portal.step_delivered": "Geliefert",
        "portal.free": "Kostenlos",
        "portal.sender_ai": "KI-Assistent",
        "portal.rma_reason.damaged": "Beschädigt",
      });
      pEnv.parseSimpleHtmlInto(pEnv.document.body, '<div id="sovret-portal-live-root" hidden></div>');
      // Deliberately load portal.js WITHOUT datastar.js to prove standalone i18n/Intl works
      pEnv.evalScript(jsFiles.portal);
      await new Promise((r) => setTimeout(r, 20));

      const rootEl = pEnv.document.getElementById("sovret-portal-live-root");
      const deJpy = new Intl.NumberFormat("de-DE", { style: "currency", currency: "JPY" }).format(4500);
      const deDate = new Intl.DateTimeFormat("de-DE", { dateStyle: "medium", timeStyle: "short" }).format(new Date("2026-12-05T12:15:00Z"));
      assert.ok(rootEl.textContent.includes("Bestellung ORD-JP-99"));
      assert.ok(rootEl.textContent.includes("Versendet"));
      assert.ok(rootEl.textContent.includes("Bestellt am " + deDate), "15d: Intl.DateTimeFormat de-DE date");
      assert.ok(rootEl.textContent.includes(deJpy), "15d: Intl.NumberFormat de-DE JPY amount");
      assert.ok(rootEl.textContent.includes("Kostenlos"));

      const aiItems = rootEl.querySelectorAll('article[data-sender="ai"]');
      assert.equal(aiItems.length, 2, "15d: both structured sender_type/is_ai and legacy [AI Assistant] fallback render");
      assert.ok(aiItems[0].textContent.includes("KI-Assistent"));
      assert.ok(aiItems[0].textContent.includes("Ihr Paket wurde versendet."));
      assert.equal(aiItems[1].textContent.includes("[AI Assistant]"), false);
      assert.ok(aiItems[1].textContent.includes("Fallback AI reply"));

      // Strict privacy guard MUST still refuse structured sender_type/is_ai plaintext messages!
      const strictPortalEnv = createDomEnvironment({
        url: "https://store.example/de/portal?store=demo#token=pt_strict_15d",
        htmlDataset: { storeSlug: "demo", privacyTier: "strict", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async () => ({
          ok: true,
          status: 200,
          json: async () => ({
            order_id: vectors.order_id_hex,
            order_number: "ORD-ST-15",
            status: "paid",
            currency: "EUR",
            subtotal_minor: 1000,
            total_minor: 1000,
            privacy_tier: "strict",
            messages: [{ sender: "system", sender_type: "ai", is_ai: true, plaintext_body: "SECRET_AI_LEAK" }],
          }),
        }),
      });
      strictPortalEnv.document.documentElement.setAttribute("lang", "de-DE");
      attachI18n(strictPortalEnv, { "portal.msg_strict_blocked": "Unverschlüsselte Nachricht im Strict-Modus blockiert." });
      strictPortalEnv.parseSimpleHtmlInto(strictPortalEnv.document.body, '<div id="sovret-portal-live-root" hidden></div>');
      strictPortalEnv.evalScript(jsFiles.portal);
      await new Promise((r) => setTimeout(r, 20));
      const strictRoot = strictPortalEnv.document.getElementById("sovret-portal-live-root");
      assert.equal(strictRoot.querySelectorAll('article[data-sender="ai"]').length, 0, "15d: Strict refuses structured is_ai badge");
      assert.equal(strictRoot.textContent.includes("SECRET_AI_LEAK"), false, "15d: Strict refuses structured is_ai plaintext");
      assert.ok(strictRoot.querySelector('[data-sovret-strict-plaintext-blocked="true"]'));
      assert.ok(strictRoot.textContent.includes("Unverschlüsselte Nachricht im Strict-Modus blockiert."));
      i18nResults.checks.push("portal_standalone_i18n_intl_and_structured_ai_flags");
    }

    // 15e. Soft navigation (`storefront-live.js`) MUST sync header/mobile locale switcher links
    //      (`.sv-locale-nav a[hreflang]`) and `<select data-sovret-locale-switcher>` options so
    //      switching language on a soft-navigated product/collection page stays on that page
    //      instead of redirecting to store root (`/`), while rejecting unsafe external URLs!
    {
      let assignedLocaleUrl = null;
      const snEnv = createDomEnvironment({
        url: "https://store.example/",
        htmlDataset: { storeSlug: "demo" },
        fetchImpl: async () => ({
          ok: true,
          status: 200,
          url: "https://store.example/products/ceramic-vase",
          headers: {
            get: (k) => (k.toLowerCase() === "content-type" ? "text/html; charset=utf-8" : null),
          },
          text: async () =>
            '<!doctype html><html lang="en" dir="ltr" data-store-slug="demo"><head><title>Ceramic Vase</title></head><body>' +
            '<header>' +
            '<nav class="sv-locale-nav">' +
            '<a href="/products/ceramic-vase" hreflang="en" aria-current="true">EN</a>' +
            '<a href="/de/keramik-vase" hreflang="de">DE</a>' +
            '<a href="https://evil.example/phish" hreflang="fr">FR</a>' +
            '</nav>' +
            '<select id="sv-locale-select" data-sovret-locale-switcher>' +
            '<option lang="en" value="/products/ceramic-vase" selected>English</option>' +
            '<option lang="de" value="/de/keramik-vase">Deutsch</option>' +
            '<option lang="fr" value="javascript:alert(1)">Français</option>' +
            '</select>' +
            '</header>' +
            '<main id="main-content"><h1>Ceramic Vase</h1></main></body></html>',
        }),
      });
      snEnv.document.documentElement.setAttribute("lang", "en");
      snEnv.window.location.assign = (u) => {
        assignedLocaleUrl = u;
      };
      snEnv.parseSimpleHtmlInto(
        snEnv.document.body,
        '<header>' +
          '<nav class="sv-locale-nav">' +
          '<a id="loc-en" href="/" hreflang="en" aria-current="true">EN</a>' +
          '<a id="loc-de" href="/de/" hreflang="de">DE</a>' +
          '<a id="loc-fr" href="/fr/" hreflang="fr">FR</a>' +
          '</nav>' +
          '<select id="sv-locale-select" data-sovret-locale-switcher>' +
          '<option id="opt-en" lang="en" value="/" selected>English</option>' +
          '<option id="opt-de" lang="de" value="/de/">Deutsch</option>' +
          '<option id="opt-fr" lang="fr" value="/fr/">Français</option>' +
          '</select>' +
          '</header>' +
          '<main id="main-content"><a id="to-vase" href="/products/ceramic-vase">Vase</a></main>',
      );
      snEnv.evalScript(jsFiles.datastar);
      snEnv.evalScript(jsFiles.live);

      await snEnv.document.getElementById("to-vase").dispatchAsync({
        type: "click",
        bubbles: true,
        button: 0,
        defaultPrevented: false,
        preventDefault() {},
      });
      await new Promise((r) => setTimeout(r, 20));

      assert.equal(
        snEnv.document.getElementById("loc-en").getAttribute("href"),
        "/products/ceramic-vase",
        "15e: soft nav must update EN locale nav href to current page",
      );
      assert.equal(
        snEnv.document.getElementById("loc-de").getAttribute("href"),
        "/de/keramik-vase",
        "15e: soft nav must update DE locale nav href to localized product page",
      );
      assert.equal(
        snEnv.document.getElementById("loc-fr").getAttribute("href"),
        "/",
        "15e: soft nav must sanitize external origin href in locale nav to '/'",
      );
      assert.equal(
        snEnv.document.getElementById("opt-de").getAttribute("value"),
        "/de/keramik-vase",
        "15e: soft nav must update <select> option value to localized product page",
      );
      assert.equal(
        snEnv.document.getElementById("opt-fr").getAttribute("value"),
        "/",
        "15e: soft nav must sanitize javascript: option value to '/'",
      );

      // Selecting DE in the updated <select> navigates to /de/keramik-vase (NOT /de/)
      const selEl = snEnv.document.getElementById("sv-locale-select");
      selEl.value = snEnv.document.getElementById("opt-de").getAttribute("value");
      await selEl.dispatchAsync({ type: "change", bubbles: true });
      assert.equal(assignedLocaleUrl, "/de/keramik-vase");
      i18nResults.checks.push("soft_nav_syncs_locale_switcher_links_and_options");
    }

    i18nResults.all_verified = true;
  }

  // =========================================================================
  // 16. Wave 5 Medium Remediation (`F-18` & `F-20`)
  // =========================================================================
  {
    const hexToBytesLocal = (h) => {
      const out = new Uint8Array(h.length / 2);
      for (let i = 0; i < out.length; i += 1) out[i] = Number.parseInt(h.slice(i * 2, i * 2 + 2), 16);
      return out;
    };
    const bytesToHexLocal = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

    // 16a. F-18: `checkout.js` prefers dedicated `unwrap_vip_group_key_strict_customer` over
    //      generic `decrypt_rcenc_strict_customer(..., 4, tier, 0x8001, ...)`!
    {
      const vipVec = vectors.vip_invite_vector;
      const rcvipBytes = hexToBytesLocal(vipVec.rcvip_frame_hex);
      let dedicatedUnwrapArgs = null;
      let capturedFrag = null;
      const env = createDomEnvironment({
        url: "https://store.example/blog/vip-dedicated?store=demo",
        htmlDataset: {
          storeSlug: "demo",
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        fetchImpl: async (href) => {
          if (href.endsWith(".js")) return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          if (href.includes("/api/v1/store/blog-private/")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                encrypted_post_rcenc_hex: "deadbeef",
                vip_group_id: vipVec.vip_group_id_hex,
              }),
            };
          }
          if (href.includes("/api/v1/store/vip-groups/")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({ wrapped_group_key_rcenc_hex: "cafe0102" }),
            };
          }
          throw new Error("unexpected fetch in 16a: " + href);
        },
        wasmFactory: async () => ({
          default: async () => {},
          validate_strict_account_id: (v) => v.trim().toUpperCase(),
          decrypt_rcenc_strict_customer(_ct, _cid, _tid, _rid, kind, _tier, schemaVer) {
            if (kind === 4 && schemaVer === 0x8001) {
              throw new Error("F-18 violation: generic decrypt_rcenc_strict_customer called for reserved RCVIP domain");
            }
            throw new Error("unexpected generic decrypt call");
          },
          unwrap_vip_group_key_strict_customer(cid, tid, vipGid, tier, envBytes, keyVer) {
            dedicatedUnwrapArgs = { cid, tid, vipGid, tier, envHex: bytesToHexLocal(envBytes), keyVer };
            return rcvipBytes.slice();
          },
          decrypt_private_product_vip_seed(_ct, _tid, _rid, _tier, _ver, _vipGid, groupKeyVer, seed) {
            capturedFrag = { groupKeyVer, seedHex: bytesToHexLocal(seed) };
            return new TextEncoder().encode(JSON.stringify({ title: "VIP Dedicated", body_markdown: "Dedicated RCVIP ok!" }));
          },
          wipe_bytes(b) {
            b.fill(0);
          },
        }),
      });
      env.parseSimpleHtmlInto(
        env.document.body,
        `<section data-sovret-private-unlock data-access-mode="logged_in_e2ee" data-schema-version="1" data-resource-id-hex="${vectors.order_id_hex}">` +
          `<form id="rcvip-ded-form"><input name="strict_account_id" value="${vectors.strict_account_id}"><button type="submit">Go</button></form>` +
          `<span data-sovret-unlock-status></span><div data-sovret-unlocked-body hidden></div></section>`,
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.checkout);
      await env.document.getElementById("rcvip-ded-form").dispatchAsync({ type: "submit", preventDefault() {} });
      await new Promise((r) => setTimeout(r, 20));
      assert.deepEqual(dedicatedUnwrapArgs, {
        cid: vectors.strict_account_id,
        tid: vectors.tenant_id_hex,
        vipGid: vipVec.vip_group_id_hex,
        tier: 3,
        envHex: "cafe0102",
        keyVer: 1,
      });
      assert.deepEqual(capturedFrag, {
        groupKeyVer: new DataView(rcvipBytes.buffer, rcvipBytes.byteOffset, rcvipBytes.byteLength).getUint32(38, false),
        seedHex: bytesToHexLocal(rcvipBytes.subarray(42, 74)),
      });
      assert.match(env.document.querySelector("[data-sovret-unlocked-body]").textContent, /Dedicated RCVIP ok!/);
    }

    // 16b. F-18: `portal.js` `decLicCard` pins `envelopeKind=1, schemaVersion=2` even when SSR DOM
    //      attributes attempt domain confusion (`data-envelope-kind="4" data-schema-version="32769"`),
    //      and refuses downgraded `data-privacy-tier="legacy"` inside a Strict page!
    {
      const licCalls = [];
      const env = createDomEnvironment({
        url: "https://store.example/portal?store=demo",
        htmlDataset: {
          storeSlug: "demo",
          privacyTier: "strict",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        fetchImpl: async (href) => {
          if (href.endsWith(".js")) return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          throw new Error("unexpected fetch in 16b: " + href);
        },
        wasmFactory: async () => ({
          default: async () => {},
          validate_strict_account_id: (v) => v.trim().toUpperCase(),
          decrypt_rcenc_strict_customer(_ct, _cid, _tid, rid, kind, tier, schemaVer, keyVer) {
            licCalls.push({ rid, kind, tier, schemaVer, keyVer });
            return new TextEncoder().encode("PINNED-LICENSE-KEY");
          },
          wipe_bytes(b) {
            b.fill(0);
          },
        }),
      });
      env.parseSimpleHtmlInto(
        env.document.body,
        `<form id="sovret-portal-unlock-form"><input name="strict_account_id" value="${vectors.strict_account_id}"><button type="submit">Unlock</button></form>` +
          `<div id="lic-tampered" data-sovret-license-card data-license-envelope-hex="aabb" data-order-id-hex="${vectors.order_id_hex}" data-envelope-kind="4" data-schema-version="32769" data-privacy-tier="strict">` +
          `  <span data-sovret-license-status></span><code data-sovret-license-plaintext hidden></code></div>` +
          `<div id="lic-downgraded" data-sovret-license-card data-license-envelope-hex="ccdd" data-order-id-hex="${vectors.order_id_hex}" data-privacy-tier="legacy">` +
          `  <span data-sovret-license-status></span><code data-sovret-license-plaintext hidden></code></div>`,
      );
      env.evalScript(jsFiles.portal);
      await env.document.getElementById("sovret-portal-unlock-form").dispatchAsync({ type: "submit", preventDefault() {} });
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(licCalls.length, 1, "16b: only non-downgraded license card may invoke WASM decrypt");
      assert.deepEqual(licCalls[0], {
        rid: vectors.order_id_hex,
        kind: 1,
        tier: 3,
        schemaVer: 2,
        keyVer: 1,
      });
      assert.equal(env.document.querySelector("#lic-tampered [data-sovret-license-plaintext]").textContent, "PINNED-LICENSE-KEY");
      assert.equal(env.document.querySelector("#lic-downgraded [data-sovret-license-plaintext]").hidden, true);
      assert.match(env.document.querySelector("#lic-downgraded [data-sovret-license-status]").textContent, /mismatch|Failed/i);
    }

    // 16c. F-20: `/withdraw` monotonic privacy-tier guard
    {
      // (i) Child `#sovret-withdraw-root[data-privacy-tier="legacy"]` inside `<html data-privacy-tier="strict">` fails closed!
      let wdPosts = 0;
      const wdDownEnv = createDomEnvironment({
        url: "https://store.example/withdraw?store=demo",
        htmlDataset: { storeSlug: "demo", privacyTier: "strict", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async () => {
          wdPosts += 1;
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });
      wdDownEnv.parseSimpleHtmlInto(
        wdDownEnv.document.body,
        `<div id="sovret-withdraw-root" data-privacy-tier="legacy">` +
          `<form id="sovret-withdraw-form">` +
          `  <input id="sovret-wd-order-id" value="${vectors.order_id_hex}">` +
          `  <textarea id="sovret-wd-statement">SECRET_STATEMENT</textarea>` +
          `  <button id="sovret-wd-continue-btn" type="submit">Continue</button>` +
          `  <span id="sovret-wd-step1-status"></span>` +
          `</form>` +
          `<button id="sovret-wd-confirm-btn" type="button">Confirm</button>` +
          `<span id="sovret-wd-step2-status"></span></div>`,
      );
      wdDownEnv.evalScript(jsFiles.portal);
      wdDownEnv.document.getElementById("sovret-wd-statement").value = "SECRET_STATEMENT";
      const wdRoot = wdDownEnv.document.getElementById("sovret-withdraw-root");
      assert.equal(wdRoot.getAttribute("data-sovret-tier-downgrade-error"), "true");
      assert.equal(wdDownEnv.document.getElementById("sovret-wd-continue-btn").disabled, true);
      assert.equal(wdDownEnv.document.getElementById("sovret-wd-confirm-btn").disabled, true);
      await wdDownEnv.document.getElementById("sovret-withdraw-form").dispatchAsync({ type: "submit", preventDefault() {} });
      await wdDownEnv.document.getElementById("sovret-wd-confirm-btn").dispatchAsync({ type: "click", preventDefault() {} });
      assert.equal(wdPosts, 0, "16c(i): downgraded /withdraw root MUST NOT POST cleartext buyer_statement");

      // (ii) API `portal/order` returning downgraded `privacy_tier: "legacy"` on a Strict page fails closed!
      let wdApiPosts = 0;
      const wdApiDownEnv = createDomEnvironment({
        url: "https://store.example/withdraw?store=demo",
        htmlDataset: { storeSlug: "demo", privacyTier: "strict", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async (href) => {
          if (href.includes("/api/v1/store/portal/order")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                order_id: vectors.order_id_hex,
                order_number: "ORD-DOWN-1",
                privacy_tier: "legacy",
                items: [],
              }),
            };
          }
          if (href.includes("/api/v1/store/withdrawals")) {
            wdApiPosts += 1;
            return { ok: true, status: 200, json: async () => ({}) };
          }
          throw new Error("unexpected fetch in 16c(ii): " + href);
        },
      });
      wdApiDownEnv.parseSimpleHtmlInto(
        wdApiDownEnv.document.body,
        `<div id="sovret-withdraw-root" data-privacy-tier="strict">` +
          `<input id="sovret-wd-token" value="pt_wd_1"><button id="sovret-wd-load-btn" type="button">Load</button><span id="sovret-wd-load-status"></span>` +
          `<form id="sovret-withdraw-form"><input id="sovret-wd-order-id" value="${vectors.order_id_hex}"><textarea id="sovret-wd-statement">SECRET_STATEMENT</textarea><button id="sovret-wd-continue-btn" type="submit">Continue</button><span id="sovret-wd-step1-status"></span></form>` +
          `<button id="sovret-wd-confirm-btn" type="button">Confirm</button><span id="sovret-wd-step2-status"></span></div>`,
      );
      wdApiDownEnv.evalScript(jsFiles.portal);
      wdApiDownEnv.document.getElementById("sovret-wd-statement").value = "SECRET_STATEMENT";
      await wdApiDownEnv.document.getElementById("sovret-wd-load-btn").dispatchAsync({ type: "click", preventDefault() {} });
      assert.equal(wdApiDownEnv.document.getElementById("sovret-withdraw-root").getAttribute("data-sovret-tier-downgrade-error"), "true");
      await wdApiDownEnv.document.getElementById("sovret-withdraw-form").dispatchAsync({ type: "submit", preventDefault() {} });
      await wdApiDownEnv.document.getElementById("sovret-wd-confirm-btn").dispatchAsync({ type: "click", preventDefault() {} });
      assert.equal(wdApiPosts, 0, "16c(ii): API-downgraded /withdraw order MUST NOT POST cleartext withdrawal");

      // (iii) Enhanced tenant upgrading cleanly to Strict order on /withdraw encrypts statement with tier=3 + dual recipients!
      let wdUpgradeEnc = null;
      let wdUpgradeBody = null;
      const wdUpEnv = createDomEnvironment({
        url: "https://store.example/withdraw?store=demo",
        htmlDataset: {
          storeSlug: "demo",
          privacyTier: "enhanced",
          tenantIdHex: vectors.tenant_id_hex,
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        fetchImpl: async (href, opts) => {
          if (href.endsWith(".js")) return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          if (href.includes("/.well-known/sovret-skl.json")) return { ok: true, status: 200, text: async () => vectors.valid_skl_json };
          if (href.includes("/api/v1/store/portal/order")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                order_id: vectors.order_id_hex,
                order_number: "ORD-STRICT-UP",
                privacy_tier: "strict",
                items: [],
              }),
            };
          }
          if (href.includes("/api/v1/store/withdrawals")) {
            wdUpgradeBody = JSON.parse(opts.body);
            return {
              ok: true,
              status: 200,
              json: async () => ({
                withdrawal_reference: "WD-UP-1",
                confirmed_at: "2026-12-09T12:00:00Z",
                durable_ack_channel: "receipt",
                ack_receipt_sha256: "aa".repeat(32),
                durable_ack_receipt_text: "Receipt",
              }),
            };
          }
          throw new Error("unexpected fetch in 16c(iii): " + href);
        },
        wasmFactory: async () => ({
          default: async () => {},
          verify_skl_json: () => vectors.verified_skl_summary_json,
          validate_strict_account_id: (v) => v.trim().toUpperCase(),
          derive_strict_session_json: () => vectors.strict_session_json,
          encrypt_rcenc_xwing(_pt, _tid, rid, kind, tier, schemaVer, recipJson) {
            wdUpgradeEnc = { rid, kind, tier, schemaVer, recipients: JSON.parse(recipJson) };
            return new Uint8Array([0xee, 0x03]);
          },
          wipe_bytes(b) {
            b.fill(0);
          },
        }),
      });
      wdUpEnv.parseSimpleHtmlInto(
        wdUpEnv.document.body,
        `<div id="sovret-withdraw-root" data-privacy-tier="enhanced">` +
          `<input id="sovret-wd-token" value="pt_wd_up"><button id="sovret-wd-load-btn" type="button">Load</button><span id="sovret-wd-load-status"></span>` +
          `<form id="sovret-withdraw-form"><input id="sovret-wd-order-id" value="${vectors.order_id_hex}"><input id="sovret-wd-strict-id" value="${vectors.strict_account_id}"><textarea id="sovret-wd-statement">Withdraw reason</textarea><button id="sovret-wd-continue-btn" type="submit">Continue</button><span id="sovret-wd-step1-status"></span></form>` +
          `<button id="sovret-wd-confirm-btn" type="button">Confirm</button><span id="sovret-wd-step2-status"></span></div>`,
      );
      wdUpEnv.evalScript(jsFiles.portal);
      wdUpEnv.document.getElementById("sovret-wd-statement").value = "Withdraw reason";
      await wdUpEnv.document.getElementById("sovret-wd-load-btn").dispatchAsync({ type: "click", preventDefault() {} });
      await wdUpEnv.document.getElementById("sovret-withdraw-form").dispatchAsync({ type: "submit", preventDefault() {} });
      await wdUpEnv.document.getElementById("sovret-wd-confirm-btn").dispatchAsync({ type: "click", preventDefault() {} });
      assert.ok(wdUpgradeEnc, "16c(iii): upgraded Strict order must encrypt statement");
      assert.equal(wdUpgradeEnc.tier, 3, "16c(iii): encrypted withdrawal must use upgraded Strict tier (3)");
      assert.equal(wdUpgradeEnc.recipients.length, 2, "16c(iii): Strict withdrawal must dual-wrap for org + customer");
      assert.equal(wdUpgradeBody.buyer_statement, undefined, "16c(iii): never send cleartext buyer_statement");
      assert.equal(wdUpgradeBody.encrypted_statement_rcenc, "ee03");
    }

    // 16d. F-20: `/account` monotonic privacy-tier guard
    {
      // (i) Child `#sovret-account-root[data-privacy-tier="legacy"]` inside `<html data-privacy-tier="strict">` fails closed!
      let acctMutCalls = 0;
      const acctDownEnv = createDomEnvironment({
        url: "https://store.example/account?store=demo",
        htmlDataset: { storeSlug: "demo", privacyTier: "strict", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async () => {
          acctMutCalls += 1;
          return { ok: true, status: 200, json: async () => ({}) };
        },
      });
      acctDownEnv.parseSimpleHtmlInto(
        acctDownEnv.document.body,
        `<div id="sovret-account-root" data-privacy-tier="legacy">` +
          `<span id="sovret-acct-global-status"></span>` +
          `<input id="sovret-acct-abandoned-optin" type="checkbox">` +
          `<span id="sovret-acct-prefs-status"></span>` +
          `<form id="sovret-acct-addr-form"><input name="label" value="Home"><input name="recipient_name" value="Cleartext Leak"><input name="country_code" value="DE"><button id="acct-save-btn" type="submit">Save</button></form>` +
          `<span id="sovret-acct-addr-status"></span></div>`,
      );
      acctDownEnv.evalScript(jsFiles.portal);
      const acctRoot = acctDownEnv.document.getElementById("sovret-account-root");
      assert.equal(acctRoot.getAttribute("data-sovret-tier-downgrade-error"), "true");
      assert.equal(acctDownEnv.document.getElementById("acct-save-btn").disabled, true);
      const abBox = acctDownEnv.document.getElementById("sovret-acct-abandoned-optin");
      assert.equal(abBox.disabled, true);
      abBox.checked = true;
      await abBox.dispatchAsync({ type: "change" });
      assert.equal(abBox.checked, false, "16d(i): abandoned-cart opt-in forced off on downgrade");
      await acctDownEnv.document.getElementById("sovret-acct-addr-form").dispatchAsync({ type: "submit", preventDefault() {} });
      assert.equal(acctMutCalls, 0, "16d(i): zero address POST or preferences PATCH on downgraded /account");

      // (ii) Per-address API downgrade (`a.privacy_tier: "legacy"`) on a Strict `/account` page fails closed!
      const acctApiEnv = createDomEnvironment({
        url: "https://store.example/account?store=demo",
        htmlDataset: { storeSlug: "demo", privacyTier: "strict", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async (href) => {
          if (href.includes("/api/v1/store/auth/me")) {
            return { ok: true, status: 200, json: async () => ({ customer_id: "cust-1", privacy_tier: "strict" }) };
          }
          if (href.includes("/api/v1/store/account/orders")) {
            return { ok: true, status: 200, json: async () => ({ orders: [] }) };
          }
          if (href.includes("/api/v1/store/account/addresses")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                privacy_tier: "strict",
                addresses: [
                  {
                    id: vectors.order_id_hex,
                    label: "Downgraded Addr",
                    privacy_tier: "legacy",
                    recipient_name: "SPOOFED_CLEARTEXT_ADDR",
                    encrypted_address_rcenc_hex: "aabb",
                  },
                ],
              }),
            };
          }
          if (href.includes("/api/v1/store/favorites")) {
            return { ok: true, status: 200, json: async () => ({ items: [] }) };
          }
          throw new Error("unexpected fetch in 16d(ii): " + href);
        },
      });
      acctApiEnv.parseSimpleHtmlInto(
        acctApiEnv.document.body,
        `<div id="sovret-account-root" data-privacy-tier="strict">` +
          `<div id="sovret-account-guest"></div><div id="sovret-account-hub" hidden>` +
          `<div id="sovret-acct-orders-list"></div><div id="sovret-acct-addr-list"></div><span id="sovret-acct-addr-status"></span><div id="sovret-acct-fav-list"></div>` +
          `</div></div>`,
      );
      acctApiEnv.evalScript(jsFiles.portal);
      await new Promise((r) => setTimeout(r, 25));
      const addrList = acctApiEnv.document.getElementById("sovret-acct-addr-list");
      assert.equal(addrList.textContent.includes("SPOOFED_CLEARTEXT_ADDR"), false, "16d(ii): never render cleartext address on Strict");
      assert.ok(addrList.querySelector('[data-sovret-tier-downgrade-error="true"]'), "16d(ii): per-address downgrade alert rendered");
    }
  }

  // =========================================================================
  // 17. S8-3 OPAQUE Zero-Secret Client State Handle & Wipe Verification in portal.js
  // =========================================================================
  {
    let seenStartSecretCopy = false;
    let seenFinishArgs = null;
    let discardedHandles = [];
    let authSecretBuf = null;
    let failLoginStart = false;
    const opqEnv = createDomEnvironment({
      url: "https://store.example/account?store=demo",
      htmlDataset: {
        storeSlug: "demo",
        privacyTier: "strict",
        tenantIdHex: vectors.tenant_id_hex,
        wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
        wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
        wasmJsIntegrity: TEST_WASM_JS_SRI,
        wasmBinIntegrity: TEST_WASM_BIN_SRI,
      },
      fetchImpl: async (href, opts) => {
        if (href.endsWith(".js")) return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
        if (href.endsWith(".wasm")) return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
        if (href.includes("/api/v1/store/auth/me")) {
          return { ok: false, status: 401, json: async () => ({ detail: "unauthenticated" }) };
        }
        if (href.includes("/api/v1/store/auth/opaque/login/start")) {
          if (failLoginStart) {
            return { ok: false, status: 429, json: async () => ({ detail: "rate limited" }) };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({ challenge_id: "ch-1", credential_response_hex: "ccdd" }),
          };
        }
        if (href.includes("/api/v1/store/auth/opaque/login/finish")) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        throw new Error("unexpected fetch in section 17: " + href);
      },
      wasmFactory: async () => ({
        default: async () => {},
        validate_strict_account_id: () => vectors.strict_account_id,
        derive_strict_session_json: () => vectors.strict_session_json,
        derive_strict_auth_secret: () => {
          authSecretBuf = new Uint8Array(32).fill(0x5a);
          return authSecretBuf;
        },
        opaque_login_start: (secretBytes) => {
          assert.equal(secretBytes instanceof Uint8Array, true);
          assert.equal(secretBytes.length, 32);
          return JSON.stringify({ credential_request_hex: "aa11", state_handle: 42 });
        },
        opaque_login_finish: (handle, secretBytes, respHex, tid, cid) => {
          seenFinishArgs = {
            handle,
            secretLen: secretBytes?.length,
            secretAll5a: secretBytes instanceof Uint8Array && secretBytes.every((b) => b === 0x5a),
            respHex,
            tid,
            cidLen: cid?.length,
          };
          if ("client_state_hex" in (seenFinishArgs || {})) seenStartSecretCopy = true;
          return "ff00";
        },
        opaque_discard_state: (handle) => {
          discardedHandles.push(handle);
        },
        wipe_bytes: (b) => {
          b.fill(0);
        },
      }),
    });
    opqEnv.parseSimpleHtmlInto(
      opqEnv.document.body,
      `<div id="sovret-account-root" data-privacy-tier="strict">` +
        `<div id="sovret-account-guest">` +
        `<form id="sovret-acct-signin-form"><input data-sovret-field="strict_account_id" value="${vectors.strict_account_id}"><button type="submit">Sign In</button></form>` +
        `<span id="sovret-acct-signin-status"></span>` +
        `</div><div id="sovret-account-hub" hidden></div></div>`,
    );
    opqEnv.evalScript(jsFiles.portal);
    await new Promise((r) => setTimeout(r, 25));
    await opqEnv.document.getElementById("sovret-acct-signin-form").dispatchAsync({ type: "submit", preventDefault() {} });
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(opqEnv.document.getElementById("sovret-acct-signin-status").textContent, "");
    assert.equal(seenStartSecretCopy, false);
    assert.deepEqual(seenFinishArgs, {
      handle: 42,
      secretLen: 32,
      secretAll5a: true,
      respHex: "ccdd",
      tid: vectors.tenant_id_hex.toLowerCase(),
      cidLen: 16,
    });
    assert.equal(authSecretBuf.every((b) => b === 0), true, "17: strict auth secret buffer wiped after login");
    assert.deepEqual(discardedHandles, [42], "17: opaque_discard_state invoked in finally");

    // Verify opaque_discard_state + wipe still fire when auth/opaque/login/start fails!
    failLoginStart = true;
    discardedHandles = [];
    await opqEnv.document.getElementById("sovret-acct-signin-form").dispatchAsync({ type: "submit", preventDefault() {} });
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(authSecretBuf.every((b) => b === 0), true, "17: secret wiped on HTTP failure");
    assert.deepEqual(discardedHandles, [42], "17: opaque_discard_state invoked on HTTP failure");
  }

  process.stdout.write(
    JSON.stringify({
      ok: true,
      browsing_brotli_bytes: browsingBrotli,
      total_brotli_bytes: totalBrotli,
      solved_altcha: solvedAltchaPayload,
      strict_checkout: capturedStrictCheckout,
      e2ee_contracts: e2eeContractResults,
      golden_contracts: goldenContractResults,
      i18n_checks: i18nResults,
    }) + "\n",
  );
}

main().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err) + "\n");
  process.exit(1);
});

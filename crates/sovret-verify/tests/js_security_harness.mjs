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
  consoleObj = undefined,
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
      return unwrapEl(this).#nodeType;
    }
    get childNodes() {
      return unwrapEl(this).#childNodes.slice();
    }
    get firstChild() {
      return unwrapEl(this).#childNodes[0] || null;
    }
    get nextSibling() {
      const self = unwrapEl(this);
      if (!self.parentNode) return null;
      const siblings = unwrapEl(self.parentNode).#childNodes;
      let idx = siblings.indexOf(this);
      if (idx === -1) idx = siblings.findIndex((s) => unwrapEl(s) === self);
      return idx >= 0 && idx + 1 < siblings.length ? siblings[idx + 1] : null;
    }
    get textContent() {
      const self = unwrapEl(this);
      if (self.#nodeType === FakeNode.TEXT_NODE) return self.#text;
      return self.#childNodes.map((c) => c.textContent).join("");
    }
    set textContent(val) {
      const self = unwrapEl(this);
      if (self.#nodeType === FakeNode.TEXT_NODE) {
        self.#text = String(val ?? "");
        return;
      }
      for (const c of self.#childNodes) c.parentNode = null;
      self.#childNodes = [];
      const str = String(val ?? "");
      if (str) {
        const tn = new FakeText(str);
        tn.ownerDocument = self.ownerDocument;
        tn.parentNode = this;
        self.#childNodes.push(tn);
      }
    }
    appendChild(child) {
      return this.insertBefore(child, null);
    }
    insertBefore(newNode, refNode) {
      const self = unwrapEl(this);
      if (unwrapEl(newNode)._isFragment) {
        const kids = unwrapEl(newNode)._rawChildren().slice();
        for (const k of kids) {
          this.insertBefore(k, refNode);
        }
        return newNode;
      }
      if (newNode.parentNode) {
        newNode.parentNode.removeChild(newNode);
      }
      newNode.parentNode = this;
      if (refNode === null || refNode === undefined) {
        self.#childNodes.push(newNode);
      } else {
        let idx = self.#childNodes.indexOf(refNode);
        if (idx === -1) idx = self.#childNodes.findIndex((s) => unwrapEl(s) === unwrapEl(refNode));
        if (idx === -1) throw new Error("refNode not found");
        self.#childNodes.splice(idx, 0, newNode);
      }
      if (typeof self._onInsert === "function") {
        self._onInsert(newNode);
      }
      return newNode;
    }
    get isConnected() {
      let cur = unwrapEl(this);
      while (cur) {
        if (
          cur === document ||
          cur === document.documentElement ||
          cur === document.body ||
          cur === document.head
        ) {
          return true;
        }
        cur = cur.parentNode ? unwrapEl(cur.parentNode) : null;
      }
      return false;
    }
    removeChild(child) {
      const self = unwrapEl(this);
      let idx = self.#childNodes.indexOf(child);
      if (idx === -1) idx = self.#childNodes.findIndex((s) => unwrapEl(s) === unwrapEl(child));
      if (idx === -1) throw new Error("child not found");
      self.#childNodes.splice(idx, 1);
      child.parentNode = null;
      return child;
    }
    replaceChildren(...nodes) {
      const self = unwrapEl(this);
      for (const c of self.#childNodes) c.parentNode = null;
      self.#childNodes = [];
      for (const n of nodes) this.appendChild(n);
    }
    _rawChildren() {
      return unwrapEl(this).#childNodes;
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
    selected = false;
    download = "";
    onclick = null;
    style = {
      setProperty(k, v) {
        this[k] = String(v);
      },
    };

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
    get parentElement() {
      const p = unwrapEl(this).parentNode;
      return p && unwrapEl(p).nodeType === FakeNode.ELEMENT_NODE ? p : null;
    }
    get classList() {
      const self = unwrapEl(this);
      const tokens = () =>
        (self.getAttribute("class") || "")
          .split(/\s+/)
          .filter(Boolean);
      const save = (arr) => self.setAttribute("class", arr.join(" "));
      return {
        contains: (c) => tokens().includes(c),
        add: (...cs) => {
          const t = tokens();
          for (const c of cs) if (c && !t.includes(c)) t.push(c);
          save(t);
        },
        remove: (...cs) => save(tokens().filter((c) => !cs.includes(c))),
        toggle: (c, force) => {
          const t = tokens();
          const has = t.includes(c);
          const next = force === undefined ? !has : Boolean(force);
          if (next && !has) t.push(c);
          if (!next && has) t.splice(t.indexOf(c), 1);
          save(t);
          return next;
        },
      };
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
      if (lower === "selected") self.selected = true;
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
      if (lower === "selected") self.selected = false;
    }
    get innerHTML() {
      const self = unwrapEl(this);
      const root = self.tagName === "TEMPLATE" && self.content ? self.content : self;
      return serializeChildren(root);
    }
    set innerHTML(val) {
      const self = unwrapEl(this);
      const root = self.tagName === "TEMPLATE" && self.content ? self.content : self;
      root.replaceChildren();
      parseSimpleHtmlInto(root, String(val ?? ""));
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
    cloneNode(deep) {
      return cloneTree(this, deep);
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
      raw.content._isFragment = true;
    }
    if (String(tagName).toUpperCase() === "SELECT") {
      let explicitValue;
      Object.defineProperty(raw, "options", {
        get: () => raw.querySelectorAll("option"),
        set: () => {},
        configurable: true,
      });
      Object.defineProperty(raw, "selectedIndex", {
        get: () => {
          const opts = raw.querySelectorAll("option");
          const idx = opts.findIndex((o) => o.selected);
          return idx >= 0 ? idx : opts.length > 0 ? 0 : -1;
        },
        set: (idx) => {
          explicitValue = undefined;
          const n = Number(idx);
          const opts = raw.querySelectorAll("option");
          opts.forEach((o, i) => {
            o.selected = i === n;
          });
        },
        configurable: true,
      });
      Object.defineProperty(raw, "value", {
        get: () => {
          if (explicitValue !== undefined) return explicitValue;
          const opts = raw.querySelectorAll("option");
          const hit = opts.find((o) => o.selected) || opts[0];
          return hit ? (hit.getAttribute("value") ?? hit.textContent) : "";
        },
        set: (v) => {
          const str = String(v);
          const opts = raw.querySelectorAll("option");
          const match = opts.find((o) => (o.getAttribute("value") ?? o.textContent) === str);
          if (match) {
            explicitValue = undefined;
            for (const o of opts) o.selected = o === match;
          } else {
            explicitValue = str;
          }
        },
        configurable: true,
      });
    }
    if (String(tagName).toUpperCase() === "TEXTAREA") {
      let dirtyVal = false;
      let curVal = "";
      Object.defineProperty(raw, "value", {
        get: () => (dirtyVal ? curVal : raw.textContent),
        set: (v) => {
          dirtyVal = true;
          curVal = String(v);
        },
        configurable: true,
      });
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
    if (raw.tagName !== "SELECT") {
      copy.value = raw.value;
    }
    copy.checked = raw.checked;
    copy.selected = raw.selected;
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

  function escapeHtmlText(str) {
    return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function escapeHtmlAttr(str) {
    return String(str).replace(/&/g, "&amp;").replace(/"/g, "&quot;");
  }

  function decodeHtmlEntities(str) {
    return String(str)
      .replace(/&quot;/g, '"')
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&amp;/g, "&");
  }

  function serializeChildren(node) {
    return unwrapEl(node)
      ._rawChildren()
      .map((ch) => serializeNode(ch))
      .join("");
  }

  function serializeNode(node) {
    const raw = unwrapEl(node);
    if (raw.nodeType === FakeNode.TEXT_NODE) {
      return escapeHtmlText(raw.textContent);
    }
    const tag = raw.tagName.toLowerCase();
    let attrs = "";
    for (const a of raw.attributes) {
      attrs += ` ${a.name}="${escapeHtmlAttr(a.value)}"`;
    }
    if (VOID_TAGS.has(raw.tagName)) {
      return `<${tag}${attrs}>`;
    }
    const inner =
      raw.tagName === "TEMPLATE" && raw.content ? serializeChildren(raw.content) : serializeChildren(raw);
    return `<${tag}${attrs}>${inner}</${tag}>`;
  }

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
        el.ownerDocument = bodyEl.ownerDocument;
        parseAttrsInto(el, attrChunk);
        targetContainer.appendChild(el);
        if (!selfClose) {
          stack.push(el);
        }
      } else if (m[5]) {
        const parent = stack[stack.length - 1];
        const targetContainer = unwrapEl(parent).tagName === "TEMPLATE" ? unwrapEl(parent).content : parent;
        const tn = new FakeText(decodeHtmlEntities(m[5]));
        tn.ownerDocument = bodyEl.ownerDocument;
        targetContainer.appendChild(tn);
      }
    }
  }

  function parseAttrsInto(el, chunk) {
    const attrRe = /([^\s>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
    let am;
    while ((am = attrRe.exec(chunk)) !== null) {
      const k = am[1];
      const v = decodeHtmlEntities(am[2] ?? am[3] ?? am[4] ?? "");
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
      return this.documentElement.querySelector("#" + id) || null;
    }
    querySelectorAll(sel) {
      return this.documentElement.querySelectorAll(sel);
    }
    querySelector(sel) {
      return this.documentElement.querySelector(sel);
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
    removeEventListener(type, fn) {
      const list = this.#listeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    }
    _listenerCount(type) {
      return (this.#listeners.get(type) || []).length;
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
        for (const inp of form.querySelectorAll("input, textarea, select")) {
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

  class FakeEvent {
    constructor(type, init = {}) {
      this.type = String(type);
      this.bubbles = Boolean(init?.bubbles);
      this.cancelable = Boolean(init?.cancelable);
      this.defaultPrevented = false;
    }
    preventDefault() {
      this.defaultPrevented = true;
    }
    stopPropagation() {}
  }

  class FakeCustomEvent extends FakeEvent {
    constructor(type, init = {}) {
      super(type, init);
      this.detail = init?.detail !== undefined ? init.detail : null;
    }
  }

  const timers = [];
  const intervals = [];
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
    Event: FakeEvent,
    CustomEvent: FakeCustomEvent,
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
      const entry = { id: timers.length + 1, fn, ms, cleared: false };
      timers.push(entry);
      return entry.id;
    },
    clearTimeout(id) {
      const entry = timers.find((t) => t.id === id);
      if (entry) entry.cleared = true;
    },
    setInterval(fn, ms) {
      const entry = { id: intervals.length + 1, fn, ms, cleared: false };
      intervals.push(entry);
      return entry.id;
    },
    clearInterval(id) {
      const entry = intervals.find((t) => t.id === id);
      if (entry) entry.cleared = true;
    },
    addEventListener(type, fn) {
      if (!windowListeners.has(type)) windowListeners.set(type, []);
      windowListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = windowListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    dispatchEvent(ev) {
      const list = (windowListeners.get(ev.type) || []).slice();
      for (const fn of list) fn(ev);
      return !ev.defaultPrevented;
    },
    async dispatchWindowEvent(type, ev = {}) {
      const list = (windowListeners.get(type) || []).slice();
      for (const fn of list) await fn({ type, ...ev });
    },
    ...(consoleObj !== undefined ? { console: consoleObj } : {}),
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
    vmRun: (code) => vm.runInContext(code, context),
    historyCalls,
    assignedUrls,
    createdDownloads,
    clipboardWrites,
    importCalls,
    scriptLoads,
    moduleMap,
    timers,
    intervals,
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
    assert.equal(
      /\bdebugger\b/.test(codeOnly),
      false,
      `${name} must stay zero-debugger`,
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
    assert.equal(
      Object.prototype.hasOwnProperty.call(postedCheckoutBody, "strict_notification_email"),
      false,
      "Strict checkout omits strict_notification_email when input is absent",
    );

    // Optional strict_notification_email: blank/whitespace MUST omit key; non-empty MUST appear
    // strictly on top-level POST payload and NEVER inside RCENC buyer plaintext.
    const notifInput = env.document.createElement("input");
    notifInput.setAttribute("id", "co-strict-notif-email");
    notifInput.setAttribute("type", "email");
    notifInput.setAttribute("data-sovret-field", "strict_notification_email");
    notifInput.value = "   ";
    form.appendChild(notifInput);

    postedCheckoutBody = null;
    encryptCalls.length = 0;
    await form.dispatchAsync({ type: "submit", preventDefault() {} });
    assert.ok(postedCheckoutBody, "Strict checkout succeeds with blank optional notification email");
    assert.equal(
      Object.prototype.hasOwnProperty.call(postedCheckoutBody, "strict_notification_email"),
      false,
      "Strict checkout omits strict_notification_email when blank/whitespace",
    );

    notifInput.value = "  buyer@privacy.example  ";
    postedCheckoutBody = null;
    encryptCalls.length = 0;
    await form.dispatchAsync({ type: "submit", preventDefault() {} });
    assert.ok(postedCheckoutBody, "Strict checkout succeeds with optional notification email");
    assert.equal(
      postedCheckoutBody.strict_notification_email,
      "buyer@privacy.example",
      "Strict checkout sends trimmed strict_notification_email at top level",
    );
    assert.equal(postedCheckoutBody.email, undefined, "Strict checkout never sets top-level email");
    assert.equal(encryptCalls.length, 2);
    assert.equal(
      encryptCalls[0].plaintext_utf8.includes("buyer@privacy.example"),
      false,
      "strict_notification_email MUST NOT be placed inside fulfillment RCENC plaintext",
    );
    assert.equal(
      encryptCalls[1].plaintext_utf8.includes("buyer@privacy.example"),
      false,
      "strict_notification_email MUST NOT be placed inside accounting RCENC plaintext",
    );
    notifInput.remove();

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
          '  <input data-sovret-field="strict_notification_email" value="ignored-on-enhanced@example.test">',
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
      assert.equal(
        Object.prototype.hasOwnProperty.call(nonStrictPosted[0], "strict_notification_email"),
        false,
        "Non-Strict checkout MUST NOT emit strict_notification_email",
      );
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

  // =========================================================================
  // 18. PDP Variant-to-Image Switching & URL Sanitization (storefront-live.js)
  // =========================================================================
  {
    const pdpEnv = createDomEnvironment({ url: "https://store.example/products/lamp" });
    pdpEnv.parseSimpleHtmlInto(
      pdpEnv.document.body,
      `<main id="main-content">` +
        `<picture id="pdp-pic">` +
        `<source id="src-jxl" type="image/jxl" srcset="/media/lamp-brass.jxl">` +
        `<source id="src-avif" type="image/avif" srcset="/media/lamp-brass.avif">` +
        `<source id="src-webp" type="image/webp" srcset="/media/lamp-brass.webp">` +
        `<img id="sovret-pdp-main-img" data-sovret-pdp-main-img="1" src="/media/lamp-brass.webp" alt="Brass Lamp">` +
        `</picture>` +
        `<div class="sv-pdp-thumbs">` +
        `<button id="thumb-brass" type="button" data-sovret-gallery-thumb data-src="/media/lamp-brass.webp" data-jxl-src="/media/lamp-brass.jxl" data-avif-src="/media/lamp-brass.avif" data-webp-src="/media/lamp-brass.webp" data-alt="Brass" data-media-id="media-brass" data-variant-id="var-brass" aria-current="true" class="sv-thumb is-active"></button>` +
        `<button id="thumb-onyx" type="button" data-sovret-gallery-thumb data-src="/media/lamp-onyx.webp" data-jxl-src="/media/lamp-onyx.jxl" data-avif-src="/media/lamp-onyx.avif" data-webp-src="/media/lamp-onyx.webp" data-alt="Onyx" data-media-id="media-onyx" data-variant-id="var-onyx" class="sv-thumb"></button>` +
        `</div>` +
        `<a id="btn-onyx" href="?variant=LMP-O" data-sovret-variant-btn data-variant-id="var-onyx" data-sku="LMP-O" data-price-formatted="€59.00" data-stock-label="In stock" data-sellable="true" data-variant-media-id="media-onyx" data-variant-image-url="/media/lamp-onyx.webp">Onyx</a>` +
        `<a id="btn-direct" href="?variant=LMP-C" data-sovret-variant-btn data-variant-id="var-chrome" data-sku="LMP-C" data-price-formatted="€65.00" data-stock-label="In stock" data-sellable="true" data-variant-image-url="/theme-assets/sleek/lamp-chrome.webp">Chrome</a>` +
        `<a id="btn-evil" href="?variant=LMP-X" data-sovret-variant-btn data-variant-id="var-evil" data-sku="LMP-X" data-variant-image-url="javascript:alert(1)">Evil</a>` +
        `<a id="btn-cross" href="?variant=LMP-Y" data-sovret-variant-btn data-variant-id="var-cross" data-sku="LMP-Y" data-variant-image-url="https://evil.example/x.webp">Cross</a>` +
        `<a id="btn-trav" href="?variant=LMP-Z" data-sovret-variant-btn data-variant-id="var-trav" data-sku="LMP-Z" data-variant-image-url="/media/../secret.webp">Trav</a>` +
        `<a id="btn-enc-trav" href="?variant=LMP-T" data-sovret-variant-btn data-variant-id="var-enc-trav" data-sku="LMP-T" data-variant-image-url="/media/%2e%2e/other.webp">EncTrav</a>` +
        `<a id="btn-dbl-trav" href="?variant=LMP-D" data-sovret-variant-btn data-variant-id="var-dbl-trav" data-sku="LMP-D" data-variant-image-url="/media/%252e%252e/other.webp">DblTrav</a>` +
        `<a id="btn-svg" href="?variant=LMP-S" data-sovret-variant-btn data-variant-id="var-svg" data-sku="LMP-S" data-variant-image-url="/theme-assets/icon.svg">Svg</a>` +
        `<a id="btn-enc-svg" href="?variant=LMP-S2" data-sovret-variant-btn data-variant-id="var-enc-svg" data-sku="LMP-S2" data-variant-image-url="/theme-assets/icon.%73vg">EncSvg</a>` +
        `<a id="btn-html" href="?variant=LMP-H" data-sovret-variant-btn data-variant-id="var-html" data-sku="LMP-H" data-variant-image-url="/media/payload.html">Html</a>` +
        `<a id="btn-js" href="?variant=LMP-JS" data-sovret-variant-btn data-variant-id="var-js" data-sku="LMP-JS" data-variant-image-url="/media/app.mjs">Js</a>` +
        `<a id="btn-jxl" href="?variant=LMP-J" data-sovret-variant-btn data-variant-id="var-jxl" data-sku="LMP-J" data-variant-image-url="/media/photo.jxl">Jxl</a>` +
        `<a id="btn-jxl-q" href="?variant=LMP-JQ" data-sovret-variant-btn data-variant-id="var-jxl-q" data-sku="LMP-JQ" data-variant-image-url="/media/photo?format=jxl">JxlQ</a>` +
        `<select id="var-sel" data-sovret-variant-select>` +
        `<option id="opt-brass" value="LMP-B" data-variant-id="var-brass" data-sku="LMP-B" data-price-formatted="€49.00" data-variant-media-id="media-brass" data-variant-image-url="/media/lamp-brass.webp">Brass</option>` +
        `<option id="opt-onyx" value="LMP-O" data-variant-id="var-onyx" data-sku="LMP-O" data-price-formatted="€59.00" data-variant-media-id="media-onyx" data-variant-image-url="/media/lamp-onyx.webp">Onyx</option>` +
        `</select>` +
        `<input id="var-radio" type="radio" data-sovret-variant-radio data-variant-id="var-onyx" data-sku="LMP-O" data-variant-media-id="media-onyx" data-variant-image-url="/media/lamp-onyx.webp">` +
        `</main>`,
    );
    pdpEnv.evalScript(jsFiles.datastar);
    pdpEnv.evalScript(jsFiles.live);

    const mainImg = pdpEnv.document.getElementById("sovret-pdp-main-img");
    const srcJxl = pdpEnv.document.getElementById("src-jxl");
    const srcAvif = pdpEnv.document.getElementById("src-avif");
    const srcWebp = pdpEnv.document.getElementById("src-webp");
    const thumbBrass = pdpEnv.document.getElementById("thumb-brass");
    const thumbOnyx = pdpEnv.document.getElementById("thumb-onyx");
    const click = async (id) => {
      await pdpEnv.document.dispatchAsync({
        type: "click",
        target: pdpEnv.document.getElementById(id),
        button: 0,
        preventDefault() {},
      });
    };

    // 18a. Swatch button click switches main img, <picture> sources, and active gallery thumb
    await click("btn-onyx");
    assert.equal(mainImg.getAttribute("src"), "/media/lamp-onyx.webp", "18a: swatch click updates main img src");
    assert.equal(srcJxl.getAttribute("srcset"), "/media/lamp-onyx.jxl", "18a: swatch click updates jxl source");
    assert.equal(srcAvif.getAttribute("srcset"), "/media/lamp-onyx.avif", "18a: swatch click updates avif source");
    assert.equal(srcWebp.getAttribute("srcset"), "/media/lamp-onyx.webp", "18a: swatch click updates webp source");
    assert.equal(thumbOnyx.getAttribute("aria-current"), "true", "18a: onyx thumb marked aria-current");
    assert.equal(thumbOnyx.classList.contains("is-active"), true, "18a: onyx thumb gets is-active");
    assert.equal(thumbBrass.getAttribute("aria-current"), null, "18a: brass thumb aria-current cleared");
    assert.equal(thumbBrass.classList.contains("is-active"), false, "18a: brass thumb is-active cleared");

    // 18b. <select data-sovret-variant-select> change switches back to Brass
    const sel = pdpEnv.document.getElementById("var-sel");
    sel.options = sel.querySelectorAll("option");
    sel.selectedIndex = 0;
    await pdpEnv.document.dispatchAsync({ type: "change", target: sel });
    assert.equal(mainImg.getAttribute("src"), "/media/lamp-brass.webp", "18b: select change updates main img src");
    assert.equal(thumbBrass.getAttribute("aria-current"), "true", "18b: brass thumb marked aria-current");
    assert.equal(thumbOnyx.getAttribute("aria-current"), null, "18b: onyx thumb cleared");

    // 18c. Radio input change switches to Onyx
    await pdpEnv.document.dispatchAsync({ type: "change", target: pdpEnv.document.getElementById("var-radio") });
    assert.equal(mainImg.getAttribute("src"), "/media/lamp-onyx.webp", "18c: radio change updates main img src");
    assert.equal(thumbOnyx.getAttribute("aria-current"), "true", "18c: onyx thumb marked aria-current");

    // 18d. Direct /theme-assets/ URL with no matching gallery thumb updates src & clears stale <source>s/thumbs
    await click("btn-direct");
    assert.equal(mainImg.getAttribute("src"), "/theme-assets/sleek/lamp-chrome.webp", "18d: safe /theme-assets/ URL applied");
    assert.equal(pdpEnv.document.getElementById("pdp-pic").querySelectorAll("source").length, 0, "18d: stale <source> elements cleared");
    assert.equal(thumbOnyx.getAttribute("aria-current"), null, "18d: stale thumb highlight cleared");

    // 18e. Hostile/non-raster URLs (javascript:, cross-origin, traversal, encoded traversal,
    // active extensions .svg/.html/.mjs, and .jxl/format=jxl on <img src>) MUST be ignored
    for (const badId of [
      "btn-evil",
      "btn-cross",
      "btn-trav",
      "btn-enc-trav",
      "btn-dbl-trav",
      "btn-svg",
      "btn-enc-svg",
      "btn-html",
      "btn-js",
      "btn-jxl",
      "btn-jxl-q",
    ]) {
      await click(badId);
      assert.equal(
        mainImg.getAttribute("src"),
        "/theme-assets/sleek/lamp-chrome.webp",
        `18e: hostile URL on ${badId} must not mutate main img src`,
      );
    }
  }

  // =========================================================================
  // 19. Structured Multi-Field Shipping Address E2EE (checkout.js) & Separate
  //     Labeled Portal Display + Legacy Fallback (portal.js)
  // =========================================================================
  {
    const encryptedPayloads = [];
    let strictPosted = null;
    const coEnv = createDomEnvironment({
      url: "https://store.example/checkout",
      htmlDataset: {
        tenantIdHex: vectors.tenant_id_hex,
        privacyTier: "strict",
        wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
        wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
        wasmJsIntegrity: TEST_WASM_JS_SRI,
        wasmBinIntegrity: TEST_WASM_BIN_SRI,
      },
      wasmFactory: async () => ({
        default: async () => {},
        verify_skl_json: () => vectors.verified_skl_summary_json,
        validate_strict_account_id: (s) => s.trim().toUpperCase(),
        derive_strict_session_json: () => vectors.strict_session_json,
        encrypt_rcenc_xwing: (pt) => {
          encryptedPayloads.push(JSON.parse(new TextDecoder().decode(pt)));
          return new Uint8Array([0x52, 0x43, 0x45, 0x4e, 0x43, 0x01]);
        },
        wipe_bytes: (u8) => {
          if (u8 && typeof u8.fill === "function") u8.fill(0);
        },
      }),
      fetchImpl: async (href, opts) => {
        if (href.endsWith("/assets/v0.1.0/sovret_crypto_wasm.js")) {
          return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
        }
        if (href.endsWith("/assets/v0.1.0/sovret_crypto_wasm_bg.wasm")) {
          return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
        }
        if (href.includes("/.well-known/sovret-skl.json")) {
          return { ok: true, status: 200, text: async () => "{}" };
        }
        if (href.includes("/api/v1/store/pow/challenge")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              session_nonce: "addr-pow-sess-1",
              challenge: vectors.altcha_challenge,
            }),
          };
        }
        if (href.includes("/api/v1/store/checkout")) {
          strictPosted = JSON.parse(opts.body);
          return { ok: true, status: 200, json: async () => ({ order_number: "SOV-ADDR-1" }) };
        }
        throw new Error("unexpected URL in test 19a: " + href);
      },
    });
    coEnv.parseSimpleHtmlInto(
      coEnv.document.body,
      [
        `<form id="sovret-checkout-form" method="dialog" data-order-id-hex="${vectors.order_id_hex}" data-order-id-token="v1.1800000000.testmac" data-currency="EUR" data-lines-json='[{"variant_id":"v1","quantity":1}]'>`,
        '  <input data-sovret-field="full_name" value="Ada Lovelace">',
        '  <input data-sovret-field="street" value="Hauptstr. 12">',
        '  <input data-sovret-field="street_line2" value="Apt 4B">',
        '  <input data-sovret-field="postal_code" value="10115">',
        '  <input data-sovret-field="city" value="Berlin">',
        '  <input data-sovret-field="state_region" value="BE">',
        '  <select name="destination_country"><option value="DE" selected>Germany</option></select>',
        `  <input id="sovret-strict-account-id" data-sovret-field="strict_account_id" value="${vectors.strict_account_id}">`,
        '  <button id="sovret-checkout-submit" type="submit" disabled>Pay</button>',
        "</form>",
        '<span id="sovret-checkout-status"></span>',
      ].join(""),
    );
    coEnv.evalScript(jsFiles.datastar);
    coEnv.evalScript(jsFiles.live);
    coEnv.evalScript(jsFiles.checkout);
    await coEnv.document.getElementById("sovret-checkout-form").dispatchAsync({
      type: "submit",
      preventDefault() {},
    });
    assert.equal(encryptedPayloads.length, 2, "19a: both fulfillment and accounting envelopes sealed");
    assert.deepEqual(
      encryptedPayloads[0].shipping_address,
      {
        street_line1: "Hauptstr. 12",
        street_line2: "Apt 4B",
        postal_code: "10115",
        city: "Berlin",
        state_region: "BE",
        country_code: "DE",
      },
      "19a: E2EE envelope carries structured shipping_address fields",
    );
    for (const piiKey of ["full_name", "street", "street_line2", "postal_code", "city", "state_region", "shipping_address"]) {
      assert.equal(
        Object.prototype.hasOwnProperty.call(strictPosted, piiKey),
        false,
        `19a: Strict POST must NOT leak cleartext ${piiKey}`,
      );
    }
    assert.equal(strictPosted.destination_country, "DE", "19a: destination_country kept for shipping/VAT");

    // 19b. portal.js expands structured shipping_address into separate labeled rows (no raw JSON!)
    const testPortalRender = async (decryptedObj, label) => {
      const pEnv = createDomEnvironment({
        url: "https://store.example/portal",
        htmlDataset: {
          tenantIdHex: vectors.tenant_id_hex,
          privacyTier: "strict",
          wasmJsPath: "/assets/v0.1.0/sovret_crypto_wasm.js",
          wasmBinPath: "/assets/v0.1.0/sovret_crypto_wasm_bg.wasm",
          wasmJsIntegrity: TEST_WASM_JS_SRI,
          wasmBinIntegrity: TEST_WASM_BIN_SRI,
        },
        wasmFactory: async () => ({
          default: async () => {},
          validate_strict_account_id: (s) => s.trim().toUpperCase(),
          decrypt_rcenc_strict_customer: () =>
            new TextEncoder().encode(JSON.stringify(decryptedObj)),
          wipe_bytes: (u8) => {
            if (u8 && typeof u8.fill === "function") u8.fill(0);
          },
        }),
        fetchImpl: async (href) => {
          if (href.endsWith("/assets/v0.1.0/sovret_crypto_wasm.js")) {
            return makeWasmAssetResponse(TEST_WASM_JS_BYTES);
          }
          if (href.endsWith("/assets/v0.1.0/sovret_crypto_wasm_bg.wasm")) {
            return makeWasmAssetResponse(TEST_WASM_BIN_BYTES);
          }
          throw new Error("unexpected URL in test 19b: " + href);
        },
      });
      pEnv.parseSimpleHtmlInto(
        pEnv.document.body,
        `<article id="sovret-portal-order-panel" data-envelope-hex="0102" data-order-id-hex="${vectors.order_id_hex}" data-key-version="1" data-privacy-tier="strict">` +
          `<form id="sovret-portal-unlock-form"><input id="portal-strict-id" data-sovret-field="strict_account_id" value="${vectors.strict_account_id}"><button type="submit">Unlock</button></form>` +
          `<span data-sovret-portal-status></span><div data-sovret-portal-decrypted hidden></div>` +
          `</article>`,
      );
      pEnv.evalScript(jsFiles.portal);
      await pEnv.document.getElementById("sovret-portal-unlock-form").dispatchAsync({
        type: "submit",
        preventDefault() {},
      });
      const out = pEnv.document.querySelector("[data-sovret-portal-decrypted]");
      assert.equal(out.hidden, false, `${label}: decrypted panel revealed`);
      const rows = Array.from(out.querySelectorAll(".sv-kv-row")).map((row) => [
        row.querySelector("dt")?.textContent,
        row.querySelector("dd")?.textContent,
      ]);
      return { rows, text: out.textContent };
    };

    const structuredRes = await testPortalRender(encryptedPayloads[0], "19b-structured");
    assert.equal(structuredRes.text.includes('{"street_line1"'), false, "19b: never dumps raw JSON object");
    assert.deepEqual(
      structuredRes.rows,
      [
        ["Full Name", "Ada Lovelace"],
        ["Street Address", "Hauptstr. 12"],
        ["Address Line 2", "Apt 4B"],
        ["Postal Code", "10115"],
        ["City", "Berlin"],
        ["State / Region", "BE"],
        ["Country", "DE"],
      ],
      "19b: renders separate labeled rows for each address field",
    );

    // 19c. portal.js legacy flat + legacy single-string shipping_address compatibility
    const legacyStrRes = await testPortalRender(
      { full_name: "Legacy Buyer", shipping_address: "12 St James's Square, SW1Y 4LB London, GB" },
      "19c-legacy-string",
    );
    assert.deepEqual(
      legacyStrRes.rows,
      [
        ["Full Name", "Legacy Buyer"],
        ["Shipping Address", "12 St James's Square, SW1Y 4LB London, GB"],
      ],
      "19c: legacy single-string shipping_address still renders cleanly",
    );
  }

  // =========================================================================
  // 20. Storefront DevTools Self-XSS Console Warning (Zero console.error, Zero debugger)
  // =========================================================================
  {
    const logCalls = [];
    const errorCalls = [];
    const warnCalls = [];
    const mockConsole = {
      log(...args) {
        assert.equal(this, mockConsole, "20a: console.log must stay bound to console");
        logCalls.push(args);
      },
      error(...args) {
        errorCalls.push(args);
      },
      warn(...args) {
        warnCalls.push(args);
      },
    };
    const env = createDomEnvironment({
      url: "https://store.example/",
      consoleObj: mockConsole,
    });
    env.evalScript(jsFiles.datastar);
    env.evalScript(jsFiles.live);

    assert.equal(errorCalls.length, 0, "20a: Self-XSS warning must never emit console.error");
    assert.equal(warnCalls.length, 0, "20a: Self-XSS warning must never emit console.warn");
    assert.equal(logCalls.length, 2, "20a: Self-XSS warning emits 2 styled console.log lines");
    assert.match(String(logCalls[0][0] || ""), /^%cHold Up!/, "20a: headline uses %c Hold Up!");
    assert.match(String(logCalls[0][1] || ""), /color:#ef4444/, "20a: headline is styled red");
    assert.match(String(logCalls[0][1] || ""), /font-size:48px/, "20a: headline is large 48px");
    assert.match(
      String(logCalls[1][0] || ""),
      /^%c.*paste.*Self-XSS.*account.*keys/i,
      "20a: warning tells user not to paste code and names Self-XSS risk",
    );
    assert.match(String(logCalls[1][1] || ""), /font-size:16px/, "20a: body warning is 16px");

    // 20b. Restricted/throwing console must never break Storefront boot.
    const throwingEnv = createDomEnvironment({
      url: "https://store.example/",
      consoleObj: {
        log() {
          throw new Error("console disabled");
        },
      },
    });
    throwingEnv.evalScript(jsFiles.datastar);
    throwingEnv.evalScript(jsFiles.live);
    assert.equal(
      typeof throwingEnv.window.SovretLive?.safeStorePath,
      "function",
      "20b: SovretLive still initializes when console.log throws",
    );
  }

  // =========================================================================
  // 21. Storefront Advanced Opt-Out Flags & SSR Demo Cart Shipping Bar
  // =========================================================================
  {
    const makeWsClass = (sockets) =>
      class FakeAdvWebSocket {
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
      };

    // 21a. Both data-no-ws-store="1" AND data-no-ws-cart="1" -> never open a WebSocket.
    {
      const sockets = [];
      const env = createDomEnvironment({
        url: "https://store.example/",
        htmlDataset: {
          storeSlug: "acme",
          catalogEpoch: "1",
          cartVersion: "1",
          noWsStore: "1",
          noWsCart: "1",
        },
      });
      env.window.WebSocket = makeWsClass(sockets);
      env.parseSimpleHtmlInto(env.document.body, '<main id="main-content"></main>');
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);
      assert.equal(
        sockets.length,
        0,
        "21a: data-no-ws-store=1 + data-no-ws-cart=1 MUST NOT open a WebSocket",
      );
    }

    // 21b. data-no-ws-store="1" ignores store & hello/stale WS events while still handling cart WS events.
    {
      const sockets = [];
      const env = createDomEnvironment({
        url: "https://store.example/",
        htmlDataset: {
          storeSlug: "acme",
          catalogEpoch: "1",
          cartVersion: "1",
          noWsStore: "1",
        },
      });
      env.window.WebSocket = makeWsClass(sockets);
      env.parseSimpleHtmlInto(
        env.document.body,
        '<main id="main-content"><article id="prod-1" data-product-id="11111111111111111111111111111111"></article></main>' +
          '<aside id="sovret-cart-drawer" data-cart-version="1" data-item-count="0" data-open="false" hidden></aside>' +
          '<div id="sovret-live-toast" hidden><span id="sovret-live-toast-msg"></span><button id="sovret-live-refresh-btn" type="button">Refresh</button></div>',
      );
      const toast = env.document.getElementById("sovret-live-toast");
      const toastMsg = env.document.getElementById("sovret-live-toast-msg");
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);
      assert.equal(sockets.length, 1, "21b: WS still opens when only store live updates are disabled");

      sockets[0].emitMessage({ kind: "hello", stale: true, catalog_epoch: 5 });
      assert.equal(toast.hidden, true, "21b: hello/stale MUST be ignored when data-no-ws-store=1");
      assert.equal(
        env.document.documentElement.dataset.catalogEpoch,
        "1",
        "21b: catalogEpoch MUST NOT bump when data-no-ws-store=1",
      );

      sockets[0].emitMessage({
        channel: "store",
        catalog_epoch: 6,
        payload: { kind: "items_removed", product_ids: ["11111111111111111111111111111111"] },
      });
      assert.equal(toast.hidden, true, "21b: store WS channel MUST be ignored when data-no-ws-store=1");
      assert.ok(
        env.document.getElementById("prod-1"),
        "21b: store items_removed MUST NOT mutate DOM when data-no-ws-store=1",
      );

      sockets[0].emitMessage({ channel: "cart", cart_version: 2 });
      assert.equal(toast.hidden, false, "21b: cart WS channel MUST still be handled when only noWsStore=1");
      assert.equal(toastMsg.textContent, "Your cart has been updated");
    }

    // 21c. data-no-ws-cart="1" ignores cart WS events while still handling store & hello/stale WS events.
    {
      const sockets = [];
      const env = createDomEnvironment({
        url: "https://store.example/",
        htmlDataset: {
          storeSlug: "acme",
          catalogEpoch: "1",
          cartVersion: "1",
          noWsCart: "1",
        },
      });
      env.window.WebSocket = makeWsClass(sockets);
      env.parseSimpleHtmlInto(
        env.document.body,
        '<main id="main-content"></main>' +
          '<aside id="sovret-cart-drawer" data-cart-version="1" data-item-count="0" data-open="false" hidden></aside>' +
          '<div id="sovret-live-toast" hidden><span id="sovret-live-toast-msg"></span><button id="sovret-live-refresh-btn" type="button">Refresh</button></div>',
      );
      const toast = env.document.getElementById("sovret-live-toast");
      const toastMsg = env.document.getElementById("sovret-live-toast-msg");
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);
      assert.equal(sockets.length, 1, "21c: WS still opens when only cart live updates are disabled");

      sockets[0].emitMessage({ channel: "cart", cart_version: 2 });
      sockets[0].emitMessage({ channel: "cart", kind: "resync_required" });
      assert.equal(toast.hidden, true, "21c: cart WS channel MUST be ignored when data-no-ws-cart=1");

      sockets[0].emitMessage({ channel: "store", catalog_epoch: 3 });
      assert.equal(env.document.documentElement.dataset.catalogEpoch, "3");
      assert.equal(toast.hidden, false, "21c: store WS channel MUST still be handled when only noWsCart=1");
      assert.equal(toastMsg.textContent, "Store updated");

      toast.hidden = true;
      sockets[0].emitMessage({ kind: "hello", stale: true, catalog_epoch: 4 });
      assert.equal(env.document.documentElement.dataset.catalogEpoch, "4");
      assert.equal(toast.hidden, false, "21c: hello/stale MUST still be handled when only noWsCart=1");
    }

    // 21d. data-no-img-prefetch="1" blocks hover/focus/mousedown predictive preloading while click navigation still works.
    {
      const preloaded = [];
      const fetchedUrls = [];
      const env = createDomEnvironment({
        url: "https://store.example/",
        htmlDataset: { noImgPrefetch: "1" },
        fetchImpl: async (href) => {
          fetchedUrls.push(String(href));
          return {
            ok: true,
            status: 200,
            url: "https://store.example/hoodie",
            headers: { get: (k) => (k.toLowerCase() === "content-type" ? "text/html; charset=utf-8" : null) },
            text: async () =>
              '<!doctype html><html><head><title>Hoodie</title></head><body><main id="main-content">' +
              '<img id="sovret-pdp-main-img" src="/media/hoodie-12345678.webp" alt="Hoodie">' +
              "</main></body></html>",
          };
        },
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
        '<main id="main-content">' +
          '<article class="sv-product-card">' +
          '<a id="card-link" href="/hoodie"><picture>' +
          '<source type="image/jxl" srcset="/media/card-12345678-preview.jxl">' +
          '<img src="/media/card-12345678.webp" alt="Card">' +
          "</picture></a></article>" +
          '<button id="preload-btn" type="button" data-sovret-preload-img="/media/hero-12345678.webp">Hero</button>' +
          '<a id="lookbook-eye" class="sv-lookbook-eye" href="/media/look-12345678.webp">Look</a>' +
          "</main>",
      );
      const curImg = env.document.querySelector("picture img");
      curImg.currentSrc = "https://store.example/media/card-12345678-preview.jxl";
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);

      const cardLink = env.document.getElementById("card-link");
      const preloadBtn = env.document.getElementById("preload-btn");
      const lookbookEye = env.document.getElementById("lookbook-eye");
      for (const [el, ev] of [
        [cardLink, { type: "pointerover", bubbles: true, pointerType: "mouse" }],
        [cardLink, { type: "mouseover", bubbles: true }],
        [cardLink, { type: "mousedown", bubbles: true, button: 0 }],
        [cardLink, { type: "focusin", bubbles: true }],
        [preloadBtn, { type: "pointerover", bubbles: true, pointerType: "mouse" }],
        [lookbookEye, { type: "pointerover", bubbles: true, pointerType: "mouse" }],
      ]) {
        await el.dispatchAsync(ev);
      }
      await new Promise((r) => setTimeout(r, 25));
      assert.deepEqual(
        preloaded,
        [],
        "21d: data-no-img-prefetch=1 MUST block all new Image() predictive preloads",
      );
      assert.deepEqual(
        fetchedUrls,
        [],
        "21d: data-no-img-prefetch=1 MUST block predictive hover/mousedown page fetches",
      );
      assert.equal(
        env.document.head.querySelectorAll('link[rel="prefetch"]').length,
        0,
        "21d: data-no-img-prefetch=1 MUST block lookbook prefetch links",
      );

      // Normal link click navigation MUST still work cleanly.
      await env.document.dispatchAsync({
        type: "click",
        target: cardLink,
        button: 0,
        defaultPrevented: false,
        preventDefault() {
          this.defaultPrevented = true;
        },
      });
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(fetchedUrls.length, 1, "21d: click navigation MUST still fetch target page");
      assert.equal(env.document.title, "Hoodie", "21d: click soft-nav MUST still swap page title");
      assert.deepEqual(preloaded, [], "21d: even during click soft-nav, nl() MUST NOT preload Image()");
    }

    // 21e. SSR Demo Cart Complimentary Shipping Bar (`io()`).
    {
      async function runDemoShipCase(labelText, priceMinor) {
        const env = createDomEnvironment({
          url: "https://store.example/",
          htmlDataset: { theme: "sleek" },
        });
        env.document.body.dataset.demoStore = "1";
        env.parseSimpleHtmlInto(
          env.document.body,
          '<main id="main-content">' +
            `<button id="dm-atc" type="button" data-sovret-add-to-cart data-variant-id="dm-1" data-demo-title="Ceramic Vase" data-demo-price-minor="${priceMinor}" data-demo-currency="EUR">Add</button>` +
            "</main>" +
            '<span id="sovret-cart-count">0</span>' +
            '<aside id="sovret-cart-drawer" data-open="false" hidden>' +
            '<div class="sv-drawer-head"><h2>Bag <span class="sv-mono">(0)</span></h2></div>' +
            `<div class="sv-drawer-shipping"><p class="sv-drawer-shipping-label">${labelText}</p><div class="sv-progress"><span id="dm-ship" data-dm-ship style="width: 72%;"></span></div></div>` +
            '<div class="sv-drawer-body">' +
            '<p data-dm-empty>Empty</p>' +
            '<ul data-dm-list hidden></ul>' +
            '<template id="sv-dm-row"><li class="sv-cart-line" data-sovret-cart-line><img alt=""><span data-dm-ph></span><span class="sv-cart-line-title"></span><span class="sv-cart-line-meta"></span><span data-dm-qty></span><button type="button" data-sovret-cart-remove>Remove</button><span class="sv-cart-line-total"></span></li></template>' +
            "</div>" +
            '<div data-dm-foot hidden><strong></strong></div>' +
            "</aside>",
        );
        const ship = env.document.getElementById("dm-ship");
        ship.style.width = "72%";
        env.evalScript(jsFiles.datastar);
        env.evalScript(jsFiles.live);

        const initialWidth = ship.style.width;
        const clickTarget = async (target) =>
          env.document.dispatchAsync({
            type: "click",
            target,
            button: 0,
            defaultPrevented: false,
            preventDefault() {
              this.defaultPrevented = true;
            },
          });

        const atc = env.document.getElementById("dm-atc");
        await clickTarget(atc);
        const afterOne = ship.style.width;
        await clickTarget(atc);
        const afterTwo = ship.style.width;
        await clickTarget(atc);
        const afterThree = ship.style.width;
        const rmBtn = env.document.querySelector("[data-sovret-cart-remove]");
        await clickTarget(rmBtn);
        const afterRemove = ship.style.width;
        return { initialWidth, afterOne, afterTwo, afterThree, afterRemove };
      }

      const eur150 = await runDemoShipCase("Complimentary tracked shipping on orders over €150", 7500);
      assert.deepEqual(
        eur150,
        {
          initialWidth: "0%",
          afterOne: "50%",
          afterTwo: "100%",
          afterThree: "100%",
          afterRemove: "0%",
        },
        "21e: EUR €150 shipping bar MUST start at 0%, update to 50%/100%, cap at 100%, and reset to 0% on remove",
      );

      const usdDec = await runDemoShipCase("Free shipping over $75.50", 3775);
      assert.equal(usdDec.initialWidth, "0%", "21e: decimal threshold starts at 0%");
      assert.equal(usdDec.afterOne, "50%", "21e: $37.75 / $75.50 = 50%");
      assert.equal(usdDec.afterTwo, "100%", "21e: $75.50 / $75.50 = 100%");

      const comma1k = await runDemoShipCase("Free shipping over $1,000", 50000);
      assert.equal(comma1k.afterOne, "50%", "21e: $500 / $1,000 = 50%");

      const fallback = await runDemoShipCase("Complimentary shipping on qualifying orders", 7500);
      assert.equal(fallback.initialWidth, "0%", "21e: fallback label starts at 0%");
      assert.equal(fallback.afterOne, "50%", "21e: fallback threshold defaults to 15000 minor (50%)");
    }
  }

  // =========================================================================
  // 22. Wave 5 JS Optimizations, Demo Color Mode, Hydrated Localization & B2B
  // =========================================================================
  {
    // -----------------------------------------------------------------------
    // 22a. datastar.js Wave 5 APIs & Demo Color Mode (#102, #107, #128)
    // -----------------------------------------------------------------------
    {
      // 22a(i). SovretDatastar.sanitizeNode(el) strips <script>, onclick, javascript: URLs in-place
      const env = createDomEnvironment({ url: "https://store.example/" });
      env.evalScript(jsFiles.datastar);
      const ds = env.window.SovretDatastar;

      const parsed = new env.window.DOMParser().parseFromString(
        '<div id="san-root" onclick="evil()" style="background:url(https://evil.example/a)">' +
          "<script>alert(1)</script>" +
          '<iframe src="https://evil.example/f"></iframe>' +
          '<svg onload="alert(2)"><script>alert(3)</script></svg>' +
          '<a id="bad-js-link" href="javascript:alert(4)" onmouseover="pwn()">Bad</a>' +
          '<a id="bad-ws-js" href="  JaVa\tScRiPt:alert(5)">Obfuscated</a>' +
          '<img id="bad-js-img" src="javascript:void(0)" onerror="pwn()">' +
          '<form id="bad-js-form" action="javascript:alert(6)"><button id="bad-btn" formaction="javascript:alert(7)">Go</button></form>' +
          '<a id="good-link" href="/products/vase">Safe</a>' +
          '<span id="good-text">Hello</span>' +
          "</div>",
        "text/html",
      );
      const sanRoot = parsed.body.querySelector("#san-root");
      assert.equal(ds.sanitizeNode(sanRoot), true, "22a: sanitizeNode returns true for safe root element");
      assert.equal(sanRoot.getAttribute("onclick"), null, "22a: root onclick stripped in-place");
      assert.equal(sanRoot.getAttribute("style"), null, "22a: unsafe style url() stripped in-place");
      assert.equal(sanRoot.querySelector("script"), null, "22a: <script> stripped in-place");
      assert.equal(sanRoot.querySelector("iframe"), null, "22a: <iframe> stripped in-place");
      assert.equal(sanRoot.querySelector("svg"), null, "22a: <svg> stripped in-place");
      assert.equal(sanRoot.querySelector("#bad-js-link").getAttribute("href"), null, "22a: javascript: href stripped");
      assert.equal(sanRoot.querySelector("#bad-js-link").getAttribute("onmouseover"), null, "22a: onmouseover stripped");
      assert.equal(sanRoot.querySelector("#bad-ws-js").getAttribute("href"), null, "22a: whitespace-obfuscated javascript: href stripped");
      assert.equal(sanRoot.querySelector("#bad-js-img").getAttribute("src"), null, "22a: javascript: img src stripped");
      assert.equal(sanRoot.querySelector("#bad-js-img").getAttribute("onerror"), null, "22a: onerror stripped");
      assert.equal(sanRoot.querySelector("#bad-js-form").getAttribute("action"), null, "22a: javascript: form action stripped");
      assert.equal(sanRoot.querySelector("#bad-btn").getAttribute("formaction"), null, "22a: javascript: formaction stripped");
      assert.equal(sanRoot.querySelector("#good-link").getAttribute("href"), "/products/vase", "22a: safe relative href preserved");
      assert.equal(sanRoot.querySelector("#good-text").textContent, "Hello", "22a: safe child preserved");

      const hostWrap = env.document.createElement("div");
      const forbiddenRoot = env.document.createElement("script");
      forbiddenRoot.textContent = "alert(9)";
      hostWrap.appendChild(forbiddenRoot);
      assert.equal(ds.sanitizeNode(forbiddenRoot), false, "22a: sanitizeNode returns false on forbidden root <script>");
      assert.equal(forbiddenRoot.parentNode, null, "22a: forbidden root <script> detached in-place");
      assert.equal(ds.sanitizeNode(null), false, "22a: sanitizeNode(null) returns false");
    }

    {
      // 22a(ii). SovretDatastar.reloadI18n() refreshes SovretDatastar.t() after #sovret-i18n textContent changes
      const env = createDomEnvironment({ url: "https://store.example/" });
      env.parseSimpleHtmlInto(
        env.document.head,
        '<script id="sovret-i18n" type="application/json">{"live.greet":"Hello {name}","checkout.pay":"Pay Now"}</script>',
      );
      env.evalScript(jsFiles.datastar);
      const ds = env.window.SovretDatastar;

      assert.equal(ds.t("live.greet", "Fallback", { name: "Ada" }), "Hello Ada", "22a: initial i18n lookup");
      assert.equal(ds.t("checkout.pay", "Fallback"), "Pay Now", "22a: initial checkout key");

      const i18nEl = env.document.getElementById("sovret-i18n");
      i18nEl.textContent = '{"live.greet":"Hallo {name}","checkout.pay":"Jetzt zahlen"}';
      assert.equal(
        ds.t("live.greet", "Fallback", { name: "Ada" }),
        "Hello Ada",
        "22a: dictionary remains cached until reloadI18n() is called",
      );

      const reloaded = ds.reloadI18n();
      assert.equal(reloaded["live.greet"], "Hallo {name}", "22a: reloadI18n() returns refreshed dictionary");
      assert.equal(ds.t("live.greet", "Fallback", { name: "Ada" }), "Hallo Ada", "22a: t() reflects updated #sovret-i18n");
      assert.equal(ds.t("checkout.pay", "Fallback"), "Jetzt zahlen", "22a: t() reflects updated checkout key");

      ds.reloadI18n({ "live.greet": "Bonjour {name}" });
      assert.equal(ds.t("live.greet", "Fallback", { name: "Ada" }), "Bonjour Ada", "22a: reloadI18n(plainObj) applies direct dict");

      ds.reloadI18n(["not-a-plain-object"]);
      assert.equal(
        ds.t("live.greet", "Fallback", { name: "Ada" }),
        "Hallo Ada",
        "22a: reloadI18n(array) ignores non-plain object and re-parses #sovret-i18n",
      );
    }

    {
      // 22a(iii). SovretDatastar.morphElement(live, inc, true) preserves unfocused form controls while morphing text/labels/locale blocks
      const env = createDomEnvironment({ url: "https://store.example/checkout" });
      env.parseSimpleHtmlInto(
        env.document.body,
        '<form id="co-morph-form">' +
          '<h2 id="co-h2">Checkout</h2>' +
          '<label id="lbl-name" for="f-name">Full Name</label>' +
          '<input id="f-name" type="text" placeholder="Enter name" value="Initial">' +
          '<label id="lbl-agree"><input id="f-agree" type="checkbox"> Agree to terms</label>' +
          '<textarea id="f-note" placeholder="Delivery note">Initial note</textarea>' +
          '<select id="f-country" name="destination_country">' +
          '<option value="DE" selected>Germany</option>' +
          '<option value="FR">France</option>' +
          '<option value="JP">Japan</option>' +
          "</select>" +
          '<div id="en-only-block">US/EN Shipping Policy</div>' +
          "</form>",
      );
      env.evalScript(jsFiles.datastar);
      const ds = env.window.SovretDatastar;

      const liveForm = env.document.getElementById("co-morph-form");
      const nameInp = env.document.getElementById("f-name");
      const agreeCb = env.document.getElementById("f-agree");
      const noteTa = env.document.getElementById("f-note");
      const countrySel = env.document.getElementById("f-country");

      // Simulate user edits while NO control has focus (`document.activeElement === null`)
      env.document.activeElement = null;
      nameInp.value = "Ada Lovelace";
      agreeCb.checked = true;
      noteTa.value = "Leave by courtyard door";
      countrySel.selectedIndex = 1; // FR
      assert.equal(countrySel.value, "FR");

      const incDoc = new env.window.DOMParser().parseFromString(
        '<form id="co-morph-form">' +
          '<h2 id="co-h2">Kasse</h2>' +
          '<label id="lbl-name" for="f-name">Vollständiger Name</label>' +
          '<input id="f-name" type="text" placeholder="Namen eingeben" value="">' +
          '<label id="lbl-agree"><input id="f-agree" type="checkbox"> Bedingungen akzeptieren</label>' +
          '<textarea id="f-note" placeholder="Lieferhinweis"></textarea>' +
          '<select id="f-country" name="destination_country">' +
          '<option value="JP">Japan</option>' +
          '<option value="DE" selected>Deutschland</option>' +
          '<option value="FR">Frankreich</option>' +
          "</select>" +
          '<div id="de-only-block" onclick="evil()"><script>alert(1)</script>Hinweis zur USt.</div>' +
          "</form>",
        "text/html",
      );
      const incForm = incDoc.body.querySelector("#co-morph-form");

      ds.morphElement(liveForm, incForm, true);

      // Unfocused form values & selection preserved
      assert.equal(nameInp.value, "Ada Lovelace", "22a: preserveInputs keeps unfocused INPUT.value");
      assert.equal(agreeCb.checked, true, "22a: preserveInputs keeps unfocused CHECKBOX.checked");
      assert.equal(noteTa.value, "Leave by courtyard door", "22a: preserveInputs keeps unfocused TEXTAREA.value");
      assert.equal(countrySel.value, "FR", "22a: preserveInputs keeps SELECT.value across reordered options");
      assert.equal(countrySel.selectedIndex, 2, "22a: preserveInputs updates SELECT.selectedIndex to matching option");
      assert.equal(
        countrySel.querySelector('option[value="FR"]').selected,
        true,
        "22a: preserveInputs keeps <option value=FR>.selected === true",
      );
      assert.equal(
        countrySel.querySelector('option[value="DE"]').selected,
        false,
        "22a: preserveInputs does NOT let incoming DE selected override user FR choice",
      );

      // Localized headings, labels, placeholders, option labels, and locale-only blocks updated & sanitized
      assert.equal(liveForm.querySelector("#co-h2").textContent, "Kasse", "22a: heading morphed");
      assert.equal(liveForm.querySelector("#lbl-name").textContent, "Vollständiger Name", "22a: label morphed");
      assert.equal(nameInp.getAttribute("placeholder"), "Namen eingeben", "22a: input placeholder morphed");
      assert.equal(noteTa.getAttribute("placeholder"), "Lieferhinweis", "22a: textarea placeholder morphed");
      assert.equal(
        countrySel.querySelector('option[value="DE"]').textContent,
        "Deutschland",
        "22a: DE option text morphed",
      );
      assert.equal(
        countrySel.querySelector('option[value="FR"]').textContent,
        "Frankreich",
        "22a: FR option text morphed",
      );
      assert.equal(liveForm.querySelector("#en-only-block"), null, "22a: old locale-only block removed");
      const deBlock = liveForm.querySelector("#de-only-block");
      assert.ok(deBlock, "22a: new locale-only block inserted");
      assert.equal(deBlock.textContent, "Hinweis zur USt.", "22a: locale-only block text morphed");
      assert.equal(deBlock.getAttribute("onclick"), null, "22a: preserveInputs morph still strips onclick");
      assert.equal(liveForm.querySelector("script"), null, "22a: preserveInputs morph still strips <script>");

      // Contrast: default preserveInputs (false/omitted) still updates unfocused INPUT.value & CHECKBOX.checked
      const resetDoc = new env.window.DOMParser().parseFromString(
        '<form id="co-morph-form">' +
          '<input id="f-name" type="text" value="ServerReset">' +
          '<label id="lbl-agree"><input id="f-agree" type="checkbox"></label>' +
          "</form>",
        "text/html",
      );
      ds.morphElement(liveForm, resetDoc.body.querySelector("#co-morph-form"));
      assert.equal(nameInp.value, "ServerReset", "22a: default morphElement still updates unfocused INPUT.value");
      assert.equal(agreeCb.checked, false, "22a: default morphElement still updates unfocused CHECKBOX.checked");
    }

    {
      // 22a(iv). formatMoney caches Intl.NumberFormat across repeated calls
      const env = createDomEnvironment({ url: "https://store.example/" });
      env.document.documentElement.lang = "de-DE";
      let nfConstructions = 0;
      const OrigNF = env.vmRun("Intl.NumberFormat");
      env.window.Intl = Object.assign(Object.create(env.vmRun("Intl")), {
        NumberFormat: function TrackedNumberFormat(...args) {
          nfConstructions += 1;
          return new OrigNF(...args);
        },
      });
      env.evalScript(jsFiles.datastar);
      const ds = env.window.SovretDatastar;

      const eur1 = ds.formatMoney(1999, "EUR");
      const eur2 = ds.formatMoney(4500, "EUR");
      const eur3 = ds.formatMoney(100, "EUR");
      assert.equal(nfConstructions, 1, "22a: repeated formatMoney(EUR) reuses cached Intl.NumberFormat");
      assert.equal(eur1, new Intl.NumberFormat("de-DE", { style: "currency", currency: "EUR" }).format(19.99));
      assert.notEqual(eur1, eur2);
      assert.ok(eur3.length > 0);

      ds.formatMoney(2500, "USD");
      ds.formatMoney(7500, "USD");
      assert.equal(nfConstructions, 2, "22a: distinct currency creates & caches a second Intl.NumberFormat");

      // HUF override constructs base + overridden fraction digits on miss, then 0 on cache hits
      ds.formatMoney(1500, "HUF");
      const afterFirstHuf = nfConstructions;
      ds.formatMoney(2500, "HUF");
      ds.formatMoney(3500, "HUF");
      assert.equal(nfConstructions, afterFirstHuf, "22a: HUF formatter cached across repeated calls");

      // Locale switch creates a distinct cache entry and reuses it
      env.document.documentElement.lang = "en-US";
      ds.formatMoney(1999, "EUR");
      const afterEnEur = nfConstructions;
      ds.formatMoney(2999, "EUR");
      assert.equal(nfConstructions, afterEnEur, "22a: locale-scoped Intl.NumberFormat cached");
    }

    {
      // 22a(v). Color-mode boot guard (#107): light_only & dark_only never overridden; /themes/demo/sleek defaults to light
      const runColorModeBoot = ({ url, theme, colorMode, storageEntries = [], prefersDark = false }) => {
        const ls = new Map(storageEntries);
        const env = createDomEnvironment({
          url,
          htmlDataset: { theme, colorMode },
          localStorageMap: ls,
        });
        env.window.matchMedia = (q) => ({ matches: prefersDark && q.includes("prefers-color-scheme: dark") });
        env.parseSimpleHtmlInto(
          env.document.head,
          `<meta name="color-scheme" content="${colorMode === "dark_only" ? "dark" : colorMode === "light_only" ? "light" : "light dark"}">`,
        );
        env.parseSimpleHtmlInto(
          env.document.body,
          '<button id="cm-toggle" type="button" data-sovret-color-mode-toggle>Mode</button>',
        );
        env.evalScript(jsFiles.datastar);
        env.evalScript(jsFiles.live);
        return env;
      };

      // light_only NEVER overridden by global OR demo-scoped localStorage="dark"
      for (const testUrl of ["https://store.example/", "https://store.example/themes/demo/classic95"]) {
        const loEnv = runColorModeBoot({
          url: testUrl,
          theme: "classic95",
          colorMode: "light_only",
          storageEntries: [
            ["sovret_color_mode", "dark"],
            ["sovret_color_mode:classic95", "dark"],
          ],
          prefersDark: true,
        });
        assert.equal(
          loEnv.document.documentElement.getAttribute("data-color-mode"),
          "light_only",
          `22a: light_only must NEVER be overridden on ${testUrl}`,
        );
        assert.equal(
          loEnv.document.querySelector('meta[name="color-scheme"]').getAttribute("content"),
          "light",
          `22a: light_only meta color-scheme stays light on ${testUrl}`,
        );
        await loEnv.document.dispatchAsync({
          type: "click",
          target: loEnv.document.getElementById("cm-toggle"),
          button: 0,
          preventDefault() {},
        });
        assert.equal(
          loEnv.document.documentElement.getAttribute("data-color-mode"),
          "light_only",
          "22a: toggle click ignored for light_only",
        );
      }

      // dark_only NEVER overridden by global OR demo-scoped localStorage="light"
      for (const testUrl of ["https://store.example/", "https://store.example/themes/demo/royal"]) {
        const doEnv = runColorModeBoot({
          url: testUrl,
          theme: "royal",
          colorMode: "dark_only",
          storageEntries: [
            ["sovret_color_mode", "light"],
            ["sovret_color_mode:royal", "light"],
          ],
          prefersDark: false,
        });
        assert.equal(
          doEnv.document.documentElement.getAttribute("data-color-mode"),
          "dark_only",
          `22a: dark_only must NEVER be overridden on ${testUrl}`,
        );
        assert.equal(
          doEnv.document.querySelector('meta[name="color-scheme"]').getAttribute("content"),
          "dark",
          `22a: dark_only meta color-scheme stays dark on ${testUrl}`,
        );
        await doEnv.document.dispatchAsync({
          type: "click",
          target: doEnv.document.getElementById("cm-toggle"),
          button: 0,
          preventDefault() {},
        });
        assert.equal(
          doEnv.document.documentElement.getAttribute("data-color-mode"),
          "dark_only",
          "22a: toggle click ignored for dark_only",
        );
      }

      // /themes/demo/sleek with system_with_toggle ignores global sovret_color_mode="dark" and OS dark mode, defaulting to "light"
      const sleekDefaultEnv = runColorModeBoot({
        url: "https://store.example/themes/demo/sleek",
        theme: "sleek",
        colorMode: "system_with_toggle",
        storageEntries: [["sovret_color_mode", "dark"]],
        prefersDark: true,
      });
      assert.equal(
        sleekDefaultEnv.document.documentElement.getAttribute("data-color-mode"),
        "light",
        "22a: /themes/demo/sleek system_with_toggle defaults to light despite global dark preference",
      );
      assert.equal(
        sleekDefaultEnv.document.querySelector('meta[name="color-scheme"]').getAttribute("content"),
        "light",
        "22a: /themes/demo/sleek meta color-scheme defaults to light",
      );

      // Clicking Mode toggle on /themes/demo/sleek persists ONLY under demo-scoped sovret_color_mode:sleek
      await sleekDefaultEnv.document.dispatchAsync({
        type: "click",
        target: sleekDefaultEnv.document.getElementById("cm-toggle"),
        button: 0,
        preventDefault() {},
      });
      assert.equal(sleekDefaultEnv.document.documentElement.getAttribute("data-color-mode"), "dark");
      assert.equal(sleekDefaultEnv.localStorageMap.get("sovret_color_mode:sleek"), "dark");
      assert.equal(
        sleekDefaultEnv.localStorageMap.get("sovret_color_mode"),
        "dark",
        "22a: demo toggle uses demo-scoped key without touching unrelated global key",
      );

      // /themes/demo/sleek WITH saved sovret_color_mode:sleek="dark" boots into "dark"
      const sleekSavedEnv = runColorModeBoot({
        url: "https://store.example/themes/demo/sleek",
        theme: "sleek",
        colorMode: "system_with_toggle",
        storageEntries: [["sovret_color_mode:sleek", "dark"]],
        prefersDark: false,
      });
      assert.equal(
        sleekSavedEnv.document.documentElement.getAttribute("data-color-mode"),
        "dark",
        "22a: /themes/demo/sleek respects demo-scoped sovret_color_mode:sleek=dark",
      );
      assert.equal(
        sleekSavedEnv.document.querySelector('meta[name="color-scheme"]').getAttribute("content"),
        "dark",
        "22a: /themes/demo/sleek meta color-scheme set to dark when demo-scoped key saved",
      );
    }

    // -----------------------------------------------------------------------
    // 22b. storefront-live.js Hot-Path, Single-Parse, Visibility WS & Countdown (#103)
    // -----------------------------------------------------------------------
    {
      // 22b(i). Cached full-nav check: hovering/clicking does NOT call querySelectorAll("script[src]") again after boot
      const env = createDomEnvironment({
        url: "https://store.example/",
        htmlDataset: { storeSlug: "acme", catalogEpoch: "1" },
        fetchImpl: async () => ({
          ok: true,
          status: 200,
          url: "https://store.example/about",
          headers: { get: (k) => (k.toLowerCase() === "content-type" ? "text/html" : null) },
          text: async () => '<html><head><title>About</title></head><body><main id="main-content"><p>About</p></main></body></html>',
        }),
      });
      env.window.PointerEvent = function FakePointerEvent() {};
      env.parseSimpleHtmlInto(
        env.document.head,
        '<script src="/assets/v0.1.0/datastar.js"></script><script src="/assets/v0.1.0/storefront-live.js"></script>',
      );
      env.parseSimpleHtmlInto(
        env.document.body,
        '<main id="main-content">' +
          '<article class="sv-product-card"><a id="hp-link" href="/about">About</a></article>' +
          '<button id="hp-btn" type="button">Plain Button</button>' +
          "</main>",
      );

      let scriptSrcQueries = 0;
      const origRootQsa = env.document.documentElement.querySelectorAll.bind(env.document.documentElement);
      env.document.documentElement.querySelectorAll = (sel) => {
        if (String(sel).includes("script[src]")) scriptSrcQueries += 1;
        return origRootQsa(sel);
      };
      const origDocQsa = env.document.querySelectorAll.bind(env.document);
      env.document.querySelectorAll = (sel) => {
        if (String(sel).includes("script[src]")) scriptSrcQueries += 1;
        return origDocQsa(sel);
      };

      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);
      assert.equal(scriptSrcQueries, 1, "22b: boot scans script[src] exactly once");
      assert.equal(
        env.document._listenerCount("mouseover"),
        0,
        "22b: when PointerEvent exists, no duplicate legacy mouseover listener registered",
      );

      scriptSrcQueries = 0;
      const hpLink = env.document.getElementById("hp-link");
      const hpBtn = env.document.getElementById("hp-btn");
      for (let i = 0; i < 4; i += 1) {
        await hpLink.dispatchAsync({ type: "pointerover", bubbles: true, pointerType: "mouse" });
        await hpLink.dispatchAsync({ type: "pointerout", bubbles: true, relatedTarget: hpBtn });
        await hpLink.dispatchAsync({ type: "focusin", bubbles: true });
        await hpBtn.dispatchAsync({ type: "click", bubbles: true, button: 0, preventDefault() {} });
        assert.equal(env.window.SovretLive.isSoftNavEligible("/about", hpLink), true);
      }
      assert.equal(
        scriptSrcQueries,
        0,
        "22b: hovering, focusing, clicking, and eligibility checks MUST NOT re-query script[src] after boot",
      );
    }

    {
      // 22b(ii). Visibility-aware WebSocket: deferred while hidden, opens on visibilitychange, caps retries cleanly
      const sockets = [];
      class FakeVisWebSocket {
        #listeners = new Map();
        constructor(wsUrl) {
          this.url = wsUrl;
          this.readyState = 0; // CONNECTING
          this.closed = false;
          sockets.push(this);
        }
        addEventListener(type, fn) {
          if (!this.#listeners.has(type)) this.#listeners.set(type, []);
          this.#listeners.get(type).push(fn);
        }
        close() {
          this.closed = true;
          this.readyState = 3;
        }
        emit(type, ev = {}) {
          if (type === "open") this.readyState = 1;
          if (type === "close") this.readyState = 3;
          for (const fn of (this.#listeners.get(type) || []).slice()) fn(ev);
        }
      }

      const env = createDomEnvironment({
        url: "https://store.example/",
        htmlDataset: { storeSlug: "acme", catalogEpoch: "1", cartVersion: "1" },
      });
      env.window.WebSocket = FakeVisWebSocket;
      env.document.hidden = true;
      env.parseSimpleHtmlInto(env.document.body, '<main id="main-content"></main>');
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);

      assert.equal(sockets.length, 0, "22b: WS MUST NOT open while document.hidden === true");

      // Become visible -> opens WS immediately
      env.document.hidden = false;
      await env.document.dispatchAsync({ type: "visibilitychange" });
      assert.equal(sockets.length, 1, "22b: WS opens once visibilitychange flips document.hidden = false");

      // Hide while CONNECTING -> closes pending socket cleanly
      env.document.hidden = true;
      await env.document.dispatchAsync({ type: "visibilitychange" });
      assert.equal(sockets[0].closed, true, "22b: hiding tab closes still-connecting socket");

      // Become visible again -> opens fresh socket and test reconnect cap (<= 8 retries, backoff capped at 30s)
      env.document.hidden = false;
      await env.document.dispatchAsync({ type: "visibilitychange" });
      assert.equal(sockets.length, 2, "22b: WS opens fresh socket on return to visible");

      const reconnectDelays = [];
      let curSock = sockets[sockets.length - 1];
      for (let attempt = 0; attempt < 12; attempt += 1) {
        const beforeTimers = env.timers.length;
        curSock.emit("close");
        const nextTimers = env.timers.slice(beforeTimers).filter((t) => !t.cleared);
        if (!nextTimers.length) break;
        const t = nextTimers[nextTimers.length - 1];
        reconnectDelays.push(t.ms);
        t.fn();
        curSock = sockets[sockets.length - 1];
      }
      assert.equal(reconnectDelays.length, 8, "22b: WS reconnect retries capped cleanly at 8 attempts");
      assert.equal(reconnectDelays[0], 1000, "22b: first WS reconnect delay is 1000ms");
      assert.equal(Math.max(...reconnectDelays), 30000, "22b: WS exponential backoff caps at 30000ms");

      // Extra close after cap schedules zero timers
      const timerCountAtCap = env.timers.length;
      curSock.emit("close");
      assert.equal(env.timers.length, timerCountAtCap, "22b: no timer scheduled once retry cap reached");

      // Returning online resets retry counter and opens a socket again
      const sockCountBeforeOnline = sockets.length;
      await env.window.dispatchWindowEvent("online");
      assert.equal(sockets.length, sockCountBeforeOnline + 1, "22b: online event resets retry cap and reconnects");
    }

    {
      // 22b(iii). Cached countdown: skips DOM updates while hidden, avoids per-tick QSA, clears interval on expiry
      const env = createDomEnvironment({ url: "https://store.example/" });
      const startEpoch = Date.parse("2027-01-15T08:00:00Z");
      let fakeNow = startEpoch;
      env.window.__getNow = () => fakeNow;
      env.vmRun("Date.now = () => globalThis.__getNow();");

      env.document.hidden = true;
      env.parseSimpleHtmlInto(
        env.document.body,
        '<main id="main-content">' +
          '<span id="cd-1" data-sovret-countdown="2027-01-15T08:01:05Z" data-countdown-expired="Drop Ended">init</span>' +
          "</main>",
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);

      const cdEl = env.document.getElementById("cd-1");
      assert.equal(cdEl.textContent, "init", "22b: countdown skips initial DOM update while document.hidden === true");
      assert.equal(env.intervals.length, 1, "22b: countdown registers single interval");
      assert.equal(env.intervals[0].ms, 1000, "22b: countdown interval runs at 1000ms");
      assert.equal(env.intervals[0].cleared, false);

      // Firing interval while still hidden MUST skip DOM mutation
      env.intervals[0].fn();
      assert.equal(cdEl.textContent, "init", "22b: countdown tick skips DOM update while document.hidden === true");

      // Spy querySelectorAll to prove ticks reuse cached countdown list
      let countdownQsa = 0;
      const origQsa = env.document.querySelectorAll.bind(env.document);
      env.document.querySelectorAll = (sel) => {
        if (String(sel).includes("data-sovret-countdown")) countdownQsa += 1;
        return origQsa(sel);
      };

      // Flip visible -> immediate refresh on visibilitychange
      env.document.hidden = false;
      await env.document.dispatchAsync({ type: "visibilitychange" });
      assert.equal(cdEl.textContent, "01:05", "22b: visibilitychange refreshes countdown immediately");
      assert.equal(countdownQsa, 0, "22b: visibilitychange tick reuses cached countdown array");

      // Advance 5 seconds and fire interval
      fakeNow += 5000;
      env.intervals[0].fn();
      assert.equal(cdEl.textContent, "01:00", "22b: countdown updates cleanly while visible");
      assert.equal(countdownQsa, 0, "22b: interval tick reuses cached countdown array");

      // Advance past expiry -> renders expired label and clears interval automatically
      fakeNow += 70_000;
      env.intervals[0].fn();
      assert.equal(cdEl.textContent, "Drop Ended", "22b: countdown renders data-countdown-expired once expired");
      assert.equal(
        env.intervals[0].cleared,
        true,
        "22b: countdown automatically calls clearInterval once all countdowns expire",
      );
    }

    {
      // 22b(iv). Single-parse soft-nav nd()/cn(): caches sanitized <main> HTML (no <head>), swaps cleanly
      const fetchedPaths = [];
      const pages = {
        "/products/mug":
          '<!doctype html><html lang="en"><head>' +
          "<title>Ceramic Mug</title>" +
          '<meta name="description" content="HEAD_SENTINEL_NEVER_CACHE">' +
          "<style>.head-sentinel-css{color:red}</style>" +
          "<script>window.__headXss=1</script>" +
          "</head><body>" +
          '<header class="sv-header">HEADER_SENTINEL_NEVER_CACHE</header>' +
          '<main id="main-content">' +
          '<h1 id="mug-h1" onclick="evil()">Ceramic Mug</h1>' +
          "<script>window.__mainXss=1</script>" +
          '<a id="mug-bad" href="javascript:alert(1)">Unsafe</a>' +
          '<p id="mug-desc">Hand-thrown stoneware</p>' +
          '<a id="go-bowl" href="/products/bowl">Bowl</a>' +
          "</main></body></html>",
        "/products/bowl":
          '<!doctype html><html lang="en"><head><title>Serving Bowl</title></head><body>' +
          '<main id="main-content"><h1 id="bowl-h1">Serving Bowl</h1><a id="go-mug" href="/products/mug">Back to Mug</a></main>' +
          "</body></html>",
      };

      const env = createDomEnvironment({
        url: "https://store.example/",
        htmlDataset: { storeSlug: "acme", catalogEpoch: "1" },
        fetchImpl: async (href) => {
          const u = new URL(href);
          fetchedPaths.push(u.pathname);
          const body = pages[u.pathname];
          if (!body) throw new Error("unexpected URL in 22b(iv): " + href);
          return {
            ok: true,
            status: 200,
            url: u.href,
            headers: { get: (k) => (k.toLowerCase() === "content-type" ? "text/html; charset=utf-8" : null) },
            text: async () => body,
          };
        },
      });
      env.parseSimpleHtmlInto(
        env.document.body,
        '<main id="main-content"><a id="nav-mug" href="/products/mug">Ceramic Mug</a></main>',
      );

      let parseCalls = 0;
      const origParse = env.window.DOMParser.prototype.parseFromString;
      env.window.DOMParser.prototype.parseFromString = function trackedParse(...args) {
        parseCalls += 1;
        return origParse.apply(this, args);
      };

      const templateHtmlWrites = [];
      const origCreateEl = env.document.createElement.bind(env.document);
      env.document.createElement = (tag) => {
        const el = origCreateEl(tag);
        if (String(tag).toUpperCase() === "TEMPLATE") {
          const protoDesc = Object.getOwnPropertyDescriptor(env.window.Element.prototype, "innerHTML");
          Object.defineProperty(el, "innerHTML", {
            get() {
              return protoDesc.get.call(this);
            },
            set(v) {
              templateHtmlWrites.push(String(v));
              return protoDesc.set.call(this, v);
            },
            configurable: true,
          });
        }
        return el;
      };

      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);

      const clickNav = async (id) => {
        await env.document.dispatchAsync({
          type: "click",
          target: env.document.getElementById(id),
          button: 0,
          defaultPrevented: false,
          preventDefault() {
            this.defaultPrevented = true;
          },
        });
        await new Promise((r) => setTimeout(r, 15));
      };

      await clickNav("nav-mug");
      assert.equal(parseCalls, 1, "22b: soft-nav parses incoming HTML exactly ONCE (no double DOMParser)");
      assert.equal(templateHtmlWrites.length, 1, "22b: cn() instantiates cached sanitized <main> HTML via <template>");
      const cachedMainHtml = templateHtmlWrites[0];
      assert.equal(cachedMainHtml.includes("HEAD_SENTINEL_NEVER_CACHE"), false, "22b: cache MUST NOT include <head>");
      assert.equal(cachedMainHtml.includes("head-sentinel-css"), false, "22b: cache MUST NOT include <head> <style>");
      assert.equal(cachedMainHtml.includes("HEADER_SENTINEL_NEVER_CACHE"), false, "22b: cache MUST NOT include <header>");
      assert.equal(/<script|onclick|javascript:/i.test(cachedMainHtml), false, "22b: cached <main> HTML is pre-sanitized");
      assert.ok(cachedMainHtml.includes("Hand-thrown stoneware"), "22b: cached <main> HTML contains safe body content");

      assert.equal(env.document.title, "Ceramic Mug", "22b: title swapped cleanly");
      assert.equal(env.window.location.pathname, "/products/mug", "22b: URL updated cleanly");
      assert.equal(env.document.getElementById("mug-h1").textContent, "Ceramic Mug");
      assert.equal(env.document.getElementById("mug-h1").getAttribute("onclick"), null, "22b: onclick stripped");
      assert.equal(env.document.getElementById("mug-bad").getAttribute("href"), null, "22b: javascript: href stripped");
      assert.equal(env.document.querySelectorAll("script").length, 0, "22b: zero <script> in swapped main");

      // Navigate to /products/bowl, then back to cached /products/mug -> zero re-fetch and zero extra DOMParser call!
      await clickNav("go-bowl");
      assert.equal(parseCalls, 2);
      assert.equal(env.document.getElementById("bowl-h1").textContent, "Serving Bowl");

      await clickNav("go-mug");
      assert.deepEqual(
        fetchedPaths,
        ["/products/mug", "/products/bowl"],
        "22b: revisiting cached route does NOT re-fetch",
      );
      assert.equal(parseCalls, 2, "22b: cache hit performs ZERO DOMParser calls");
      assert.equal(templateHtmlWrites.length, 3, "22b: cache hit swaps via cached <main> HTML template");
      assert.equal(env.document.getElementById("mug-h1").textContent, "Ceramic Mug");
      assert.equal(env.document.getElementById("mug-desc").textContent, "Hand-thrown stoneware");
    }

    // -----------------------------------------------------------------------
    // 22c. Hydrated Localization (Whole Store + Checkout) (#103, #124)
    // -----------------------------------------------------------------------
    {
      // 22c(i). Whole store WITH data-hydrate-i18n-store="1"
      const localeResponses = {
        "/ar/products/vase":
          '<!doctype html><html lang="ar" dir="rtl" data-store-slug="acme" data-catalog-epoch="2">' +
          '<head><title>مزهرية سيراميك</title><script id="sovret-i18n" type="application/json">{"live.add_to_bag":"أضف إلى الحقيبة"}</script></head>' +
          "<body>" +
          '<div class="sv-announcement-bar" onclick="evil()"><script>alert(1)</script>شحن مجاني</div>' +
          '<header class="sv-header">' +
          '<nav class="sv-locale-nav"><a id="loc-en" hreflang="en" href="/products/vase">EN</a><a id="loc-ar" hreflang="ar" href="/ar/products/vase">العربية</a></nav>' +
          '<select id="loc-sw" data-sovret-locale-switcher><option value="/products/vase">EN</option><option value="/ar/products/vase" selected>AR</option><option value="/de/products/vase">DE</option></select>' +
          '<span id="hdr-brand">متجر أكمي</span>' +
          "</header>" +
          '<main id="main-content"><h1 id="p-title">مزهرية سيراميك</h1></main>' +
          '<footer class="sv-footer"><p id="ftr-copy">جميع الحقوق محفوظة</p></footer>' +
          "</body></html>",
        "/de/products/vase":
          '<!doctype html><html lang="de" dir="ltr" data-store-slug="acme" data-catalog-epoch="3">' +
          '<head><title>Keramikvase</title><script id="sovret-i18n" type="application/json">{"live.add_to_bag":"In den Warenkorb"}</script></head>' +
          "<body>" +
          '<div class="sv-vacation-banner">Betriebsferien bis Montag</div>' +
          '<header class="sv-header">' +
          '<nav class="sv-locale-nav"><a id="loc-en" hreflang="en" href="/products/vase">EN</a><a id="loc-ar" hreflang="ar" href="/ar/products/vase">العربية</a></nav>' +
          '<select id="loc-sw" data-sovret-locale-switcher><option value="/products/vase">EN</option><option value="/ar/products/vase">AR</option><option value="/de/products/vase" selected>DE</option></select>' +
          '<span id="hdr-brand">Acme Laden</span>' +
          "</header>" +
          '<main id="main-content"><h1 id="p-title">Keramikvase</h1></main>' +
          '<footer class="sv-footer"><p id="ftr-copy">Alle Rechte vorbehalten</p></footer>' +
          "</body></html>",
      };

      const env = createDomEnvironment({
        url: "https://store.example/products/vase",
        htmlDataset: { storeSlug: "acme", catalogEpoch: "1", hydrateI18nStore: "1" },
        fetchImpl: async (href) => {
          const u = new URL(href);
          const html = localeResponses[u.pathname];
          if (!html) throw new Error("unexpected URL in 22c(i): " + href);
          return {
            ok: true,
            status: 200,
            url: u.href,
            headers: { get: (k) => (k.toLowerCase() === "content-type" ? "text/html; charset=utf-8" : null) },
            text: async () => html,
          };
        },
      });
      env.document.documentElement.lang = "en";
      env.document.documentElement.dir = "ltr";
      env.parseSimpleHtmlInto(
        env.document.head,
        '<script id="sovret-i18n" type="application/json">{"live.add_to_bag":"Add to Bag"}</script>',
      );
      env.parseSimpleHtmlInto(
        env.document.body,
        '<div class="sv-vacation-banner">Summer closure</div>' +
          '<header class="sv-header">' +
          '<nav class="sv-locale-nav"><a id="loc-en" hreflang="en" href="/products/vase">EN</a><a id="loc-ar" hreflang="ar" href="/ar/products/vase">العربية</a></nav>' +
          '<select id="loc-sw" data-sovret-locale-switcher><option value="/products/vase" selected>EN</option><option value="/ar/products/vase">AR</option><option value="/de/products/vase">DE</option></select>' +
          '<span id="hdr-brand">Acme Store</span>' +
          "</header>" +
          '<main id="main-content"><h1 id="p-title">Ceramic Vase</h1></main>' +
          '<footer class="sv-footer"><p id="ftr-copy">All rights reserved</p></footer>',
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);

      const localeEvents = [];
      env.window.addEventListener("sovret:locale-changed", (ev) =>
        localeEvents.push({ lang: ev.detail?.lang, dir: ev.detail?.dir }),
      );

      // Click locale link -> hydrated RTL swap without location.assign
      const arClickEv = {
        type: "click",
        target: env.document.getElementById("loc-ar"),
        button: 0,
        defaultPrevented: false,
        preventDefault() {
          this.defaultPrevented = true;
        },
      };
      await env.document.dispatchAsync(arClickEv);
      await new Promise((r) => setTimeout(r, 15));

      assert.equal(arClickEv.defaultPrevented, true, "22c(i): locale link click intercepted for hydrated swap");
      assert.equal(env.assignedUrls.length, 0, "22c(i): whole-store hydrated localization MUST NOT call location.assign");
      assert.equal(env.document.documentElement.lang, "ar", "22c(i): html lang updated to ar");
      assert.equal(env.document.documentElement.dir, "rtl", "22c(i): html dir updated to rtl");
      assert.equal(env.document.title, "مزهرية سيراميك", "22c(i): document title updated");
      assert.equal(
        env.window.SovretDatastar.t("live.add_to_bag", "fallback"),
        "أضف إلى الحقيبة",
        "22c(i): #sovret-i18n swapped and reloaded",
      );
      assert.equal(env.document.getElementById("hdr-brand").textContent, "متجر أكمي", "22c(i): header morphed");
      assert.equal(env.document.getElementById("p-title").textContent, "مزهرية سيراميك", "22c(i): #main-content morphed");
      assert.equal(env.document.getElementById("ftr-copy").textContent, "جميع الحقوق محفوظة", "22c(i): footer morphed");
      assert.equal(env.document.querySelector(".sv-vacation-banner"), null, "22c(i): locale-only .sv-vacation-banner removed");
      const annBar = env.document.querySelector(".sv-announcement-bar");
      assert.ok(annBar, "22c(i): locale-only .sv-announcement-bar inserted");
      assert.equal(annBar.textContent, "شحن مجاني", "22c(i): inserted .sv-announcement-bar text matches");
      assert.equal(annBar.getAttribute("onclick"), null, "22c(i): inserted .sv-announcement-bar sanitized (no onclick)");
      assert.equal(annBar.querySelector("script"), null, "22c(i): inserted .sv-announcement-bar sanitized (no <script>)");
      assert.equal(env.window.location.pathname, "/ar/products/vase", "22c(i): URL updated via pushState");
      assert.ok(env.historyCalls.includes("/ar/products/vase"), "22c(i): pushState recorded new locale URL");
      assert.deepEqual(localeEvents, [{ lang: "ar", dir: "rtl" }], "22c(i): dispatched sovret:locale-changed");

      // Change [data-sovret-locale-switcher] -> hydrated DE swap (removes announcement, inserts vacation banner)
      const locSw = env.document.getElementById("loc-sw");
      locSw.value = "/de/products/vase";
      await env.document.dispatchAsync({ type: "change", target: locSw });
      await new Promise((r) => setTimeout(r, 15));

      assert.equal(env.assignedUrls.length, 0, "22c(i): switcher hydrated localization MUST NOT call location.assign");
      assert.equal(env.document.documentElement.lang, "de");
      assert.equal(env.document.documentElement.dir, "ltr");
      assert.equal(env.window.SovretDatastar.t("live.add_to_bag", "fallback"), "In den Warenkorb");
      assert.equal(env.document.querySelector(".sv-announcement-bar"), null, "22c(i): .sv-announcement-bar removed on DE");
      assert.equal(
        env.document.querySelector(".sv-vacation-banner")?.textContent,
        "Betriebsferien bis Montag",
        "22c(i): .sv-vacation-banner inserted on DE",
      );
      assert.equal(env.window.location.pathname, "/de/products/vase");
      assert.deepEqual(
        localeEvents,
        [
          { lang: "ar", dir: "rtl" },
          { lang: "de", dir: "ltr" },
        ],
        "22c(i): second sovret:locale-changed dispatched",
      );
    }

    {
      // 22c(ii). Default store (NO data-hydrate-i18n-store): uses standard navigation (location.assign / browser link)
      let fetches = 0;
      const env = createDomEnvironment({
        url: "https://store.example/products/vase",
        htmlDataset: { storeSlug: "acme" },
        fetchImpl: async () => {
          fetches += 1;
          throw new Error("default store locale change must not fetch");
        },
      });
      env.parseSimpleHtmlInto(
        env.document.body,
        '<header class="sv-header">' +
          '<nav class="sv-locale-nav"><a id="def-loc-de" hreflang="de" href="/de/products/vase">DE</a></nav>' +
          '<select id="def-loc-sw" data-sovret-locale-switcher><option value="/products/vase" selected>EN</option><option value="/de/products/vase">DE</option></select>' +
          "</header>" +
          '<main id="main-content"><h1>Vase</h1></main>',
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);

      const sw = env.document.getElementById("def-loc-sw");
      sw.value = "/de/products/vase";
      await env.document.dispatchAsync({ type: "change", target: sw });
      assert.deepEqual(env.assignedUrls, ["/de/products/vase"], "22c(ii): default store switcher calls location.assign");
      assert.equal(fetches, 0, "22c(ii): zero hydrated fetches on default store");

      const linkEv = {
        type: "click",
        target: env.document.getElementById("def-loc-de"),
        button: 0,
        defaultPrevented: false,
        preventDefault() {
          this.defaultPrevented = true;
        },
      };
      await env.document.dispatchAsync(linkEv);
      assert.equal(linkEv.defaultPrevented, false, "22c(ii): default store hreflang click falls through to standard navigation");
      assert.equal(fetches, 0);
    }

    {
      // 22c(iii). Checkout (#sovret-checkout-form, default ON): morphs with preserveInputs=true & checkout.js reacts to sovret:locale-changed
      const deCheckoutHtml =
        '<!doctype html><html lang="de" dir="ltr" data-store-slug="acme">' +
        '<head><title>Kasse</title><script id="sovret-i18n" type="application/json">' +
        '{"checkout.complete_order":"Jetzt kaufen","checkout.free":"Kostenlos"}' +
        "</script></head><body>" +
        '<header class="sv-header">' +
        '<nav class="sv-locale-nav"><a id="co-loc-en" hreflang="en" href="/checkout">EN</a><a id="co-loc-de" hreflang="de" href="/de/checkout">DE</a></nav>' +
        '<select id="co-loc-sw" data-sovret-locale-switcher><option value="/checkout">EN</option><option value="/de/checkout" selected>DE</option></select>' +
        "</header>" +
        '<main id="main-content">' +
        `<form id="sovret-checkout-form" method="dialog" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-subtotal-minor="4900" data-shipping-minor="0" data-lines-json='[{"variant_id":"v1","quantity":1}]'>` +
        '  <h1 id="co-heading">Kasse</h1>' +
        '  <label id="co-lbl-name" for="co-name">Vollständiger Name</label>' +
        '  <input id="co-name" data-sovret-field="full_name" placeholder="Ihr Name" value="">' +
        '  <input id="co-email" name="email" value="">' +
        '  <input id="co-agree" type="checkbox">' +
        '  <select id="co-country" name="destination_country"><option value="DE" selected>Deutschland</option><option value="FR">Frankreich</option></select>' +
        '  <span id="sovret-summary-subtotal" data-minor="4900">49,00 €</span>' +
        '  <span id="sovret-summary-shipping">Kostenlos</span>' +
        '  <span id="sovret-summary-total">49,00 €</span>' +
        '  <button id="sovret-checkout-submit" type="submit" disabled>Jetzt kaufen</button>' +
        "</form></main></body></html>";

      const env = createDomEnvironment({
        url: "https://store.example/checkout",
        htmlDataset: { storeSlug: "acme", privacyTier: "legacy" },
        fetchImpl: async (href) => {
          const u = new URL(href);
          if (u.pathname === "/de/checkout") {
            return {
              ok: true,
              status: 200,
              url: u.href,
              headers: { get: (k) => (k.toLowerCase() === "content-type" ? "text/html; charset=utf-8" : null) },
              text: async () => deCheckoutHtml,
            };
          }
          throw new Error("unexpected URL in 22c(iii): " + href);
        },
      });
      env.document.documentElement.lang = "en";
      env.document.documentElement.dir = "ltr";
      env.parseSimpleHtmlInto(
        env.document.head,
        '<script id="sovret-i18n" type="application/json">{"checkout.complete_order":"Complete Order","checkout.free":"Free"}</script>',
      );
      env.parseSimpleHtmlInto(
        env.document.body,
        '<header class="sv-header">' +
          '<nav class="sv-locale-nav"><a id="co-loc-en" hreflang="en" href="/checkout">EN</a><a id="co-loc-de" hreflang="de" href="/de/checkout">DE</a></nav>' +
          '<select id="co-loc-sw" data-sovret-locale-switcher><option value="/checkout" selected>EN</option><option value="/de/checkout">DE</option></select>' +
          "</header>" +
          '<main id="main-content">' +
          `<form id="sovret-checkout-form" method="dialog" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-subtotal-minor="4900" data-shipping-minor="0" data-lines-json='[{"variant_id":"v1","quantity":1}]'>` +
          '  <h1 id="co-heading">Checkout</h1>' +
          '  <label id="co-lbl-name" for="co-name">Full Name</label>' +
          '  <input id="co-name" data-sovret-field="full_name" placeholder="Your name" value="">' +
          '  <input id="co-email" name="email" value="">' +
          '  <input id="co-agree" type="checkbox">' +
          '  <select id="co-country" name="destination_country"><option value="DE" selected>Germany</option><option value="FR">France</option></select>' +
          '  <span id="sovret-summary-subtotal" data-minor="4900">€49.00</span>' +
          '  <span id="sovret-summary-shipping">Free</span>' +
          '  <span id="sovret-summary-total">€49.00</span>' +
          '  <button id="sovret-checkout-submit" type="submit" disabled>Complete Order</button>' +
          "</form></main>",
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);
      env.evalScript(jsFiles.checkout);

      const submitBtn = env.document.getElementById("sovret-checkout-submit");
      assert.equal(submitBtn.disabled, false, "22c(iii): checkout.js enables submit on boot");

      // Shopper types into checkout inputs & chooses France (unfocused)
      const coName = env.document.getElementById("co-name");
      const coEmail = env.document.getElementById("co-email");
      const coAgree = env.document.getElementById("co-agree");
      const coCountry = env.document.getElementById("co-country");
      coName.value = "Grace Hopper";
      coEmail.value = "grace@navy.example";
      coAgree.checked = true;
      coCountry.selectedIndex = 1; // FR

      const coSw = env.document.getElementById("co-loc-sw");
      coSw.value = "/de/checkout";
      await env.document.dispatchAsync({ type: "change", target: coSw });
      await new Promise((r) => setTimeout(r, 15));

      assert.equal(env.assignedUrls.length, 0, "22c(iii): checkout hydrated localization is ON by default (no reload)");
      assert.equal(env.document.documentElement.lang, "de");
      assert.equal(env.window.location.pathname, "/de/checkout");

      // Typed checkout inputs & selected country MUST survive intact
      assert.equal(coName.value, "Grace Hopper", "22c(iii): checkout INPUT full_name preserved");
      assert.equal(coEmail.value, "grace@navy.example", "22c(iii): checkout INPUT email preserved");
      assert.equal(coAgree.checked, true, "22c(iii): checkout CHECKBOX preserved");
      assert.equal(coCountry.value, "FR", "22c(iii): checkout SELECT country value preserved");
      assert.equal(coCountry.selectedIndex, 1, "22c(iii): checkout SELECT selectedIndex preserved");

      // Labels, placeholders, options, and checkout.js JS-driven summary/submit updated to German!
      assert.equal(env.document.getElementById("co-lbl-name").textContent, "Vollständiger Name");
      assert.equal(coName.getAttribute("placeholder"), "Ihr Name");
      assert.equal(coCountry.querySelector('option[value="FR"]').textContent, "Frankreich");
      assert.equal(env.document.getElementById("sovret-summary-shipping").textContent, "Kostenlos");
      const expectedDeEur = new Intl.NumberFormat("de", { style: "currency", currency: "EUR" }).format(49);
      assert.equal(env.document.getElementById("sovret-summary-subtotal").textContent, expectedDeEur);
      assert.equal(env.document.getElementById("sovret-summary-total").textContent, expectedDeEur);
      assert.equal(submitBtn.disabled, false, "22c(iii): checkout.js re-enables submit after sovret:locale-changed");
      assert.equal(
        submitBtn.textContent,
        "Jetzt kaufen — " + expectedDeEur,
        "22c(iii): checkout.js re-renders submit CTA label & total on sovret:locale-changed",
      );

      // Clicking a locale link (.sv-locale-nav a[hreflang]) on checkout ALSO uses hydrated localization without wiping inputs
      const enCheckoutHtml =
        '<!doctype html><html lang="en" dir="ltr" data-store-slug="acme">' +
        '<head><title>Checkout</title><script id="sovret-i18n" type="application/json">' +
        '{"checkout.complete_order":"Complete Order","checkout.free":"Free"}' +
        "</script></head><body>" +
        '<header class="sv-header"><nav class="sv-locale-nav"><a id="co-loc-en" hreflang="en" href="/checkout">EN</a></nav></header>' +
        '<main id="main-content">' +
        `<form id="sovret-checkout-form" method="dialog" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-subtotal-minor="4900" data-shipping-minor="0" data-lines-json='[{"variant_id":"v1","quantity":1}]'>` +
        '  <h1 id="co-heading">Checkout</h1>' +
        '  <label id="co-lbl-name" for="co-name">Full Name</label>' +
        '  <input id="co-name" data-sovret-field="full_name" placeholder="Your name" value="">' +
        '  <input id="co-email" name="email" value="">' +
        '  <input id="co-agree" type="checkbox">' +
        '  <select id="co-country" name="destination_country"><option value="DE" selected>Germany</option><option value="FR">France</option></select>' +
        '  <span id="sovret-summary-subtotal" data-minor="4900">€49.00</span>' +
        '  <span id="sovret-summary-shipping">Free</span>' +
        '  <span id="sovret-summary-total">€49.00</span>' +
        '  <button id="sovret-checkout-submit" type="submit" disabled>Complete Order</button>' +
        "</form></main></body></html>";
      const origFetchCo = env.window.fetch;
      env.window.fetch = async (href, opts) => {
        const u = new URL(href);
        if (u.pathname === "/checkout") {
          return {
            ok: true,
            status: 200,
            url: u.href,
            headers: { get: (k) => (k.toLowerCase() === "content-type" ? "text/html; charset=utf-8" : null) },
            text: async () => enCheckoutHtml,
          };
        }
        return origFetchCo(href, opts);
      };
      const coLinkEv = {
        type: "click",
        target: env.document.getElementById("co-loc-en"),
        button: 0,
        defaultPrevented: false,
        preventDefault() {
          this.defaultPrevented = true;
        },
      };
      await env.document.dispatchAsync(coLinkEv);
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(coLinkEv.defaultPrevented, true, "22c(iii): checkout locale link click uses hydrated swap");
      assert.equal(env.assignedUrls.length, 0);
      assert.equal(coName.value, "Grace Hopper", "22c(iii): checkout link swap preserves typed INPUT");
      assert.equal(coCountry.value, "FR", "22c(iii): checkout link swap preserves SELECT");
      assert.equal(env.document.getElementById("sovret-summary-shipping").textContent, "Free");
      assert.equal(submitBtn.disabled, false);
    }

    {
      // 22c(iv). Checkout WITH data-no-hydrate-i18n-checkout="1" falls back to full navigation
      let fetches = 0;
      const env = createDomEnvironment({
        url: "https://store.example/checkout",
        htmlDataset: { storeSlug: "acme", noHydrateI18nCheckout: "1" },
        fetchImpl: async () => {
          fetches += 1;
          throw new Error("opted-out checkout locale change must not fetch");
        },
      });
      env.parseSimpleHtmlInto(
        env.document.body,
        '<header class="sv-header">' +
          '<nav class="sv-locale-nav"><a id="co-optout-de" hreflang="de" href="/de/checkout">DE</a></nav>' +
          '<select id="co-optout-sw" data-sovret-locale-switcher><option value="/checkout" selected>EN</option><option value="/de/checkout">DE</option></select>' +
          "</header>" +
          '<main id="main-content"><form id="sovret-checkout-form"></form></main>',
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);

      const sw = env.document.getElementById("co-optout-sw");
      sw.value = "/de/checkout";
      await env.document.dispatchAsync({ type: "change", target: sw });
      assert.deepEqual(env.assignedUrls, ["/de/checkout"], "22c(iv): checkout opt-out switcher uses location.assign");
      assert.equal(fetches, 0);

      const linkEv = {
        type: "click",
        target: env.document.getElementById("co-optout-de"),
        button: 0,
        defaultPrevented: false,
        preventDefault() {
          this.defaultPrevented = true;
        },
      };
      await env.document.dispatchAsync(linkEv);
      assert.equal(linkEv.defaultPrevented, false, "22c(iv): checkout opt-out hreflang click uses full navigation");
      assert.equal(fetches, 0);
    }

    // -----------------------------------------------------------------------
    // 22d. checkout.js Visibility-Paused 4s Payment-Status Polling (#104)
    // -----------------------------------------------------------------------
    {
      const pollResponses = [{ status: "pending_payment" }, { status: "paid" }];
      let pollFetches = 0;
      const env = createDomEnvironment({
        url: "https://store.example/checkout?store=demo",
        htmlDataset: { storeSlug: "demo", privacyTier: "legacy" },
        fetchImpl: async (href, opts) => {
          if (href.includes("/api/v1/store/checkout")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                order_number: "SOV-VIS-9",
                status: "pending_payment",
                currency: "EUR",
                amount_due_minor: 2500,
                payment_uri: "bitcoin:bc1qvisibilitytest00000000000000000000?amount=0.001",
                portal_access_token: "ptok-vis-9",
              }),
            };
          }
          if (href.includes("/api/v1/store/cart/items")) {
            return { ok: true, status: 200, json: async () => ({}) };
          }
          if (href.includes("/api/v1/store/portal/order")) {
            assert.equal(opts.headers["X-Sovret-Portal-Token"], "ptok-vis-9");
            const next = pollResponses[pollFetches] || { status: "pending_payment" };
            pollFetches += 1;
            return { ok: true, status: 200, json: async () => next };
          }
          throw new Error("unexpected URL in 22d: " + href);
        },
      });
      env.parseSimpleHtmlInto(
        env.document.body,
        `<form id="sovret-checkout-form" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-lines-json='[{"variant_id":"v1","quantity":1}]'>` +
          '<input name="destination_country" value="DE"><span id="sovret-checkout-status"></span><button type="submit">Pay</button></form>',
      );
      env.evalScript(jsFiles.datastar);
      env.window.SovretLive = {
        async fetchAndSolvePow() {
          return { sessionNonce: "n-vis", powPayloadB64: "p-vis" };
        },
      };
      env.evalScript(jsFiles.checkout);

      await env.document.getElementById("sovret-checkout-form").dispatchAsync({
        type: "submit",
        preventDefault() {},
      });

      assert.equal(env.document._listenerCount("visibilitychange"), 1, "22d: polling attaches visibilitychange listener");
      const first4s = env.timers.filter((t) => t.ms === 4000 && !t.cleared);
      assert.equal(first4s.length, 1, "22d: initial 4000ms payment poll timer scheduled");

      // Hide tab BEFORE timer fires -> timer MUST skip fetch and schedule no follow-up poll
      env.document.hidden = true;
      const beforeHiddenTick = env.timers.length;
      first4s[0].fn();
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(pollFetches, 0, "22d: checkout.js skips payment-status poll while document.hidden === true");
      assert.equal(
        env.timers.slice(beforeHiddenTick).filter((t) => t.ms === 4000 && !t.cleared).length,
        0,
        "22d: no follow-up 4000ms timer scheduled while tab remains hidden",
      );

      // Flip visible -> visibilitychange immediately polls (pending_payment) and reschedules 4000ms timer
      env.document.hidden = false;
      const beforeVisibleEv = env.timers.length;
      await env.document.dispatchAsync({ type: "visibilitychange" });
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(pollFetches, 1, "22d: visibilitychange (hidden=false) polls immediately");
      assert.equal(env.assignedUrls.length, 0, "22d: pending_payment keeps shopper on payment panel");
      const second4s = env.timers.slice(beforeVisibleEv).filter((t) => t.ms === 4000 && !t.cleared);
      assert.equal(second4s.length, 1, "22d: reschedules 4000ms timer after pending_payment poll");

      // Hide again and fire scheduled timer -> still skipped
      env.document.hidden = true;
      second4s[0].fn();
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(pollFetches, 1, "22d: subsequent poll timer skipped while document.hidden === true");

      // Return visible -> immediate poll returns paid -> redirects to portal & cleans up visibilitychange listener
      env.document.hidden = false;
      await env.document.dispatchAsync({ type: "visibilitychange" });
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(pollFetches, 2, "22d: second visibilitychange immediately polls and receives paid");
      assert.deepEqual(env.assignedUrls, ["/portal?store=demo#token=ptok-vis-9"]);
      assert.equal(
        env.document._listenerCount("visibilitychange"),
        0,
        "22d: visibilitychange listener cleanly removed once polling terminates",
      );
    }

    // -----------------------------------------------------------------------
    // 22e. portal.js B2B Handlers & Datastar Dedup (#122, #129)
    // -----------------------------------------------------------------------
    {
      const b2bRequests = [];
      const env = createDomEnvironment({
        url: "https://store.example/b2b?store=acme",
        htmlDataset: { storeSlug: "acme", privacyTier: "legacy" },
        fetchImpl: async (href, opts = {}) => {
          const u = new URL(href);
          b2bRequests.push({
            pathname: u.pathname,
            search: u.search,
            method: opts.method || "GET",
            headers: opts.headers || {},
            body: opts.body ? JSON.parse(opts.body) : null,
          });
          if (u.pathname === "/api/v1/store/b2b/orders/ord-b2b-1/approve") {
            return { ok: true, status: 200, json: async () => ({ status: "approved" }) };
          }
          if (u.pathname === "/api/v1/store/b2b/orders/ord-b2b-2/approve") {
            return { ok: false, status: 403, json: async () => ({ detail: "Approver role required" }) };
          }
          if (u.pathname === "/api/v1/store/b2b/quick-order/quote") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                currency: "EUR",
                subtotal_ex_vat_minor: 12000,
                total_savings_vs_retail_minor: 3000,
                lines: [
                  { variant_id: "var-a", quantity: 2 },
                  { variant_id: "var-b", quantity: 3 },
                ],
              }),
            };
          }
          if (u.pathname === "/api/v1/store/cart/items") {
            return { ok: true, status: 200, json: async () => ({ cart_version: 2, items: [] }) };
          }
          if (u.pathname === "/api/v1/store/portal/order") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                order_id: vectors.order_id_hex,
                order_number: "SOV-B2B-100",
                status: "paid",
                privacy_tier: "legacy",
                currency: "EUR",
                created_at: "2026-10-01T10:00:00Z",
                subtotal_minor: 12000,
                shipping_minor: 0,
                total_minor: 12000,
                items: [{ title: "Bulk Cable", quantity: 2, unit_price_minor: 6000, line_total_minor: 12000 }],
                messages: [
                  { sender: "buyer", plaintext_body: "First note", created_at: "2026-10-01T11:00:00Z" },
                  { sender: "store", plaintext_body: "Second note", created_at: "2026-10-01T12:00:00Z" },
                ],
              }),
            };
          }
          throw new Error("unexpected URL in 22e: " + href);
        },
      });
      env.document.documentElement.lang = "en-US";
      env.document.cookie = "__Host-rc_cust_csrf=csrf-b2b-42";

      let i18nParseCalls = 0;
      let nfCalls = 0;
      let dtfCalls = 0;
      const origJsonParse = env.vmRun("JSON.parse");
      env.window.__trackedParse = (s, reviver) => {
        if (typeof s === "string" && s.includes("live.b2b_approving")) {
          i18nParseCalls += 1;
        }
        return origJsonParse(s, reviver);
      };
      env.vmRun("JSON.parse = globalThis.__trackedParse;");

      const OrigNF = env.vmRun("Intl.NumberFormat");
      const OrigDTF = env.vmRun("Intl.DateTimeFormat");
      env.window.Intl = Object.assign(Object.create(env.vmRun("Intl")), {
        NumberFormat: function TrackedNF(...args) {
          nfCalls += 1;
          return new OrigNF(...args);
        },
        DateTimeFormat: function TrackedDTF(...args) {
          dtfCalls += 1;
          return new OrigDTF(...args);
        },
      });

      env.parseSimpleHtmlInto(
        env.document.head,
        '<script id="sovret-i18n" type="application/json">' +
          '{"live.b2b_approving":"Approving...","live.b2b_approved":"Approved ✓","live.b2b_order_approved":"Order approved.","live.b2b_quoting":"Quoting...","live.b2b_subtotal_ex_vat":"Subtotal ex-VAT: {amount}","live.b2b_contract_savings":" (Save {amount})","live.b2b_quoted_lines":"{count} line(s) quoted","portal.status.approved":"Approved Status"}' +
          "</script>",
      );
      env.parseSimpleHtmlInto(
        env.document.body,
        '<main id="main-content">' +
          '<span data-b2b-order-status="ord-b2b-1">Awaiting Approval</span>' +
          '<button id="b2b-approve-ok" type="button" data-sovret-b2b-approve-btn data-order-id="ord-b2b-1">Approve</button>' +
          '<button id="b2b-approve-err" type="button" data-sovret-b2b-approve-btn data-order-id="ord-b2b-2">Approve 2</button>' +
          '<span data-sovret-b2b-approve-status></span>' +
          '<section class="sv-b2b-qo-wrap">' +
          '  <form id="b2b-qo-form" data-sovret-b2b-quick-order-form>' +
          '    <textarea id="b2b-sku-ta" name="sku_lines">SKU-A 2\nSKU-B, 3\nSKU-ZERO 0</textarea>' +
          '    <button id="b2b-qo-submit" type="submit">Quote</button>' +
          '    <span data-sovret-b2b-quote-status></span>' +
          '    <button id="b2b-add-quoted" type="button" data-sovret-b2b-add-quoted hidden>Add Quoted</button>' +
          "  </form>" +
          '  <div data-sovret-b2b-quote-result hidden></div>' +
          "</section>" +
          '<form id="sovret-portal-lookup-form"><input name="portal_token" value="ptok-b2b-1"><button type="submit" disabled>Lookup</button></form>' +
          '<span id="sovret-portal-lookup-status"></span>' +
          '<div id="sovret-portal-live-root" hidden></div>' +
          "</main>",
      );

      // Load all 3 scripts as rendered on `/b2b` (datastar.js + storefront-live.js + portal.js)
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);
      env.evalScript(jsFiles.portal);

      // 1. Click [data-sovret-b2b-approve-btn] -> single POST (zero double-POST) with X-Sovret-Csrf
      const approveOkBtn = env.document.getElementById("b2b-approve-ok");
      await env.document.dispatchAsync({
        type: "click",
        target: approveOkBtn,
        button: 0,
        preventDefault() {},
      });
      await new Promise((r) => setTimeout(r, 15));

      assert.equal(b2bRequests.length, 1, "22e: B2B approve triggers exactly 1 POST (zero double-POST)");
      assert.equal(b2bRequests[0].pathname, "/api/v1/store/b2b/orders/ord-b2b-1/approve");
      assert.equal(b2bRequests[0].method, "POST");
      assert.equal(b2bRequests[0].headers["X-Sovret-Csrf"], "csrf-b2b-42", "22e: SovretDatastar.fetchSameOrigin attaches CSRF");
      assert.equal(
        env.document.querySelector('[data-b2b-order-status="ord-b2b-1"]').textContent,
        "Approved Status",
        "22e: B2B order status updated via portal.status.*",
      );
      assert.equal(approveOkBtn.textContent, "Approved ✓");
      assert.equal(approveOkBtn.disabled, true);
      assert.equal(env.document.querySelector("[data-sovret-b2b-approve-status]").textContent, "Order approved.");

      // Error case re-enables button and surfaces detail
      const approveErrBtn = env.document.getElementById("b2b-approve-err");
      await env.document.dispatchAsync({
        type: "click",
        target: approveErrBtn,
        button: 0,
        preventDefault() {},
      });
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(b2bRequests.length, 2);
      assert.equal(approveErrBtn.disabled, false, "22e: failed B2B approve re-enables button");
      assert.equal(env.document.querySelector("[data-sovret-b2b-approve-status]").textContent, "Approver role required");

      // 2. Submit form[data-sovret-b2b-quick-order-form] -> single POST, filters zero qty, renders quote & reveals add-quoted
      const qoForm = env.document.getElementById("b2b-qo-form");
      await env.document.dispatchAsync({
        type: "submit",
        target: qoForm,
        preventDefault() {},
      });
      await new Promise((r) => setTimeout(r, 15));

      assert.equal(b2bRequests.length, 3, "22e: B2B quick-order quote triggers exactly 1 POST (zero double-POST)");
      assert.equal(b2bRequests[2].pathname, "/api/v1/store/b2b/quick-order/quote");
      assert.equal(b2bRequests[2].headers["X-Sovret-Csrf"], "csrf-b2b-42");
      assert.deepEqual(
        b2bRequests[2].body,
        {
          lines: [
            { sku: "SKU-A", quantity: 2 },
            { sku: "SKU-B", quantity: 3 },
          ],
        },
        "22e: quick-order parses SKU lines and filters non-positive quantities",
      );

      const qoResult = env.document.querySelector("[data-sovret-b2b-quote-result]");
      assert.equal(qoResult.hidden, false, "22e: quote result revealed");
      const fmt120 = new Intl.NumberFormat("en-US", { style: "currency", currency: "EUR" }).format(120);
      const fmt30 = new Intl.NumberFormat("en-US", { style: "currency", currency: "EUR" }).format(30);
      assert.equal(
        qoResult.textContent,
        `Subtotal ex-VAT: ${fmt120} (Save ${fmt30})`,
        "22e: quote renders ex-VAT subtotal and contract savings via SovretDatastar.formatMoney",
      );

      const addQuotedBtn = env.document.getElementById("b2b-add-quoted");
      assert.equal(addQuotedBtn.hidden, false, "22e: add-quoted button revealed");
      assert.equal(
        addQuotedBtn.dataset.quotedLinesJson,
        JSON.stringify([
          { variant_id: "var-a", quantity: 2 },
          { variant_id: "var-b", quantity: 3 },
        ]),
      );
      assert.equal(env.document.querySelector("[data-sovret-b2b-quote-status]").textContent, "2 line(s) quoted");
      assert.equal(env.document.getElementById("b2b-qo-submit").disabled, false, "22e: quote submit re-enabled");

      // Clicking add-quoted (owned by storefront-live.js) posts once to cart/items
      await env.document.dispatchAsync({
        type: "click",
        target: addQuotedBtn,
        button: 0,
        preventDefault() {},
      });
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(b2bRequests.length, 4, "22e: add-quoted triggers exactly 1 cart/items POST");
      assert.equal(b2bRequests[3].pathname, "/api/v1/store/cart/items");
      assert.deepEqual(b2bRequests[3].body, {
        mode: "add",
        lines: [
          { variant_id: "var-a", quantity: 2 },
          { variant_id: "var-b", quantity: 3 },
        ],
      });

      // 3. Render multi-row portal order with 3 timestamps -> confirm single #sovret-i18n parse & cached Intl formatters
      await env.document.getElementById("sovret-portal-lookup-form").dispatchAsync({
        type: "submit",
        preventDefault() {},
      });
      await new Promise((r) => setTimeout(r, 15));

      assert.equal(
        i18nParseCalls,
        1,
        "22e: #sovret-i18n parsed ONCE across datastar.js + storefront-live.js + portal.js",
      );
      assert.equal(
        nfCalls,
        1,
        "22e: Intl.NumberFormat constructed ONCE across B2B quote & multi-row portal order (delegated to SovretDatastar)",
      );
      assert.equal(
        dtfCalls,
        1,
        "22e: Intl.DateTimeFormat constructed ONCE across order created_at & multiple message timestamps",
      );
    }
  }

  // =========================================================================
  // 23. All-Theme Soft-Nav: Fabric Eye/Navbar Header Sync, Live Cart Count,
  //     XSS Stripping, On-Demand Widget <style> Sync & Persistent Vinyl Dock
  // =========================================================================
  {
    // 23a. Fabric Home <-> PDP (via a.sv-lookbook-eye) <-> Collection (via navbar)
    //      soft-navs without reload, swaps header & floating-bag, preserves cart count,
    //      and strips XSS from incoming <header> / #sovret-floating-bag.
    {
      const baseCss = "body{color:#111}.sv-header-hidden-home{height:0}.sv-hdr-ml{display:flex}";
      const fabricHomeHtml =
        `<!doctype html><html lang="en" data-theme="fabric" data-store-slug="demo-fabric" data-catalog-epoch="1"><head><title>ATELIER FORM</title><style>${baseCss}</style></head>` +
        '<body class="store-theme-root" data-header-hide-home="true" data-demo-store="1">' +
        '<header class="sv-header sv-header-hidden-home"><nav class="sv-sr-only"><a href="/themes/demo/fabric/">ATELIER FORM</a></nav></header>' +
        '<button id="sovret-floating-bag" type="button" class="sv-floating-bag" onclick="alert(2)" hidden>Bag (<span id="sovret-cart-count" data-sovret-cart-count>0</span>)</button>' +
        '<main id="main-content"><article class="sv-product-card"><a id="eye-link" class="sv-lookbook-act sv-lookbook-eye" href="/themes/demo/fabric/products/fb-01">Eye</a></article></main>' +
        "</body></html>";
      const fabricPdpHtml =
        `<!doctype html><html lang="en" data-theme="fabric" data-store-slug="demo-fabric" data-catalog-epoch="1"><head><title>FB-01 — ATELIER FORM</title><style>${baseCss}</style></head>` +
        '<body class="store-theme-root" data-header-hide-home="true" data-demo-store="1">' +
        '<header class="sv-header" data-color-scheme="primary" onclick="alert(1)"><script>window.__xss=1</script><div class="sv-hdr-ml"><nav class="sv-nav sv-hdr-ml-nav"><a id="nav-home" href="/themes/demo/fabric/">Home</a><a id="nav-shop" href="/themes/demo/fabric/collections/all">Shop</a></nav><button type="button" class="sv-hdr-ml-bag">Bag (<span id="sovret-cart-count" data-sovret-cart-count>0</span>)</button></div></header>' +
        '<main id="main-content"><h1>Ripstop Trail Low</h1></main>' +
        "</body></html>";
      const fabricColHtml =
        `<!doctype html><html lang="en" data-theme="fabric" data-store-slug="demo-fabric" data-catalog-epoch="1"><head><title>All Products — ATELIER FORM</title><style>${baseCss}</style></head>` +
        '<body class="store-theme-root" data-header-hide-home="true" data-demo-store="1">' +
        '<header class="sv-header" data-color-scheme="primary"><div class="sv-hdr-ml"><nav class="sv-nav sv-hdr-ml-nav"><a id="nav-home" href="/themes/demo/fabric/">Home</a><a id="nav-shop" href="/themes/demo/fabric/collections/all">Shop</a></nav><button type="button" class="sv-hdr-ml-bag">Bag (<span id="sovret-cart-count" data-sovret-cart-count>0</span>)</button></div></header>' +
        '<main id="main-content"><h1>All Products</h1><a id="col-eye" class="sv-lookbook-act sv-lookbook-eye" href="/themes/demo/fabric/products/fb-01">Eye</a></main>' +
        "</body></html>";

      const env = createDomEnvironment({
        url: "https://store.example/themes/demo/fabric",
        htmlDataset: { theme: "fabric", storeSlug: "demo-fabric", catalogEpoch: "1" },
        fetchImpl: async (url) => {
          const u = new URL(url);
          const body = u.pathname.endsWith("/products/fb-01")
            ? fabricPdpHtml
            : u.pathname.endsWith("/collections/all")
              ? fabricColHtml
              : fabricHomeHtml;
          return {
            ok: true,
            status: 200,
            url,
            headers: new Map([["content-type", "text/html; charset=utf-8"]]),
            text: async () => body,
          };
        },
      });
      let reloads = 0;
      env.window.location.reload = () => {
        reloads += 1;
      };
      const st = env.document.createElement("style");
      st.textContent = baseCss;
      env.document.head.appendChild(st);
      env.document.body.setAttribute("data-header-hide-home", "true");
      env.document.body.setAttribute("data-demo-store", "1");
      env.parseSimpleHtmlInto(
        env.document.body,
        '<header class="sv-header sv-header-hidden-home"><nav class="sv-sr-only"><a href="/themes/demo/fabric/">ATELIER FORM</a></nav></header>' +
          '<button id="sovret-floating-bag" type="button" class="sv-floating-bag">Bag (<span id="sovret-cart-count" data-sovret-cart-count>3</span>)</button>' +
          '<main id="main-content"><article class="sv-product-card"><a id="eye-link" class="sv-lookbook-act sv-lookbook-eye" href="/themes/demo/fabric/products/fb-01">Eye</a></article></main>',
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);
      env.document.getElementById("sovret-cart-count").textContent = "3";
      env.document.getElementById("sovret-floating-bag").hidden = false;

      const clickEl = async (el) => {
        let prevented = false;
        await env.document.dispatchAsync({
          type: "click",
          target: el,
          button: 0,
          preventDefault() {
            prevented = true;
          },
        });
        await new Promise((r) => setTimeout(r, 20));
        return prevented;
      };

      assert.equal(await clickEl(env.document.getElementById("eye-link")), true, "23a: Fabric Eye icon MUST soft-nav");
      assert.equal(env.assignedUrls.length + reloads, 0, "23a: Fabric Home -> PDP MUST NOT hard-reload");
      assert.equal(env.window.location.pathname, "/themes/demo/fabric/products/fb-01");
      assert.equal(env.document.querySelector(".sv-header-hidden-home"), null, "23a: Fabric PDP header MUST appear");
      assert.ok(env.document.querySelector(".sv-hdr-ml"), "23a: Fabric PDP minimal_links header mounted");
      assert.equal(env.document.getElementById("sovret-floating-bag"), null, "23a: floating bag removed on PDP");
      assert.equal(env.document.getElementById("sovret-cart-count").textContent, "3", "23a: cart count preserved");
      assert.equal(env.document.querySelector("header.sv-header").getAttribute("onclick"), null, "23a: header XSS onclick stripped");
      assert.equal(env.document.querySelector("header.sv-header script"), null, "23a: header XSS script stripped");

      assert.equal(await clickEl(env.document.getElementById("nav-shop")), true, "23a: Fabric navbar Shop MUST soft-nav");
      assert.equal(env.assignedUrls.length + reloads, 0, "23a: Fabric PDP -> Collection MUST NOT hard-reload");
      assert.equal(env.document.getElementById("nav-shop").getAttribute("aria-current"), "page");

      assert.equal(await clickEl(env.document.getElementById("nav-home")), true, "23a: Fabric navbar Home MUST soft-nav");
      assert.equal(env.assignedUrls.length + reloads, 0, "23a: Fabric Collection -> Home MUST NOT hard-reload");
      assert.ok(env.document.querySelector(".sv-header-hidden-home"), "23a: Fabric Home header MUST hide again");
      const fb = env.document.getElementById("sovret-floating-bag");
      assert.ok(fb && !fb.hidden, "23a: floating bag restored & visible when cart count > 0");
      assert.equal(fb.getAttribute("onclick"), null, "23a: floating bag XSS onclick stripped");
      assert.equal(env.document.getElementById("sovret-cart-count").textContent, "3", "23a: cart count preserved back on Home");
    }

    // 23b. Forge / Classic95 on-demand widget <head><style> sync without reload
    {
      const forgeBase = "body{background:#0b0f14}";
      const forgePdpCss =
        forgeBase +
        "\n/* Widget: audio_sample_strip */\n.sv-w-audio-list{display:grid}.sv-vinyl-dock{position:fixed}\n/* Widget: pricing_tiers */\n.sv-w-tiers{display:grid}";
      const forgeHomeCss = forgePdpCss + "\n/* Widget: bento_showcase */\n.sv-w-bento{display:grid}";
      const env = createDomEnvironment({
        url: "https://store.example/themes/demo/forge/collections/all",
        htmlDataset: { theme: "forge", storeSlug: "demo-forge", catalogEpoch: "1" },
        fetchImpl: async (url) => {
          const u = new URL(url);
          const html = u.pathname.endsWith("/products/slate")
            ? `<!doctype html><html lang="en" data-theme="forge" data-store-slug="demo-forge"><head><title>Slate</title><style>${forgePdpCss}</style></head><body><header class="sv-header"><nav class="sv-nav"><a id="fg-home" href="/themes/demo/forge/">Home</a></nav></header><main id="main-content"><div data-sovret-audio-bar="1"></div></main></body></html>`
            : `<!doctype html><html lang="en" data-theme="forge" data-store-slug="demo-forge"><head><title>Forge Home</title><style>${forgeHomeCss}</style></head><body><header class="sv-header"><nav class="sv-nav"><a id="fg-home" href="/themes/demo/forge/">Home</a></nav></header><main id="main-content"><div class="sv-w-bento">Bento</div></main></body></html>`;
          return {
            ok: true,
            status: 200,
            url,
            headers: new Map([["content-type", "text/html; charset=utf-8"]]),
            text: async () => html,
          };
        },
      });
      let reloads = 0;
      env.window.location.reload = () => {
        reloads += 1;
      };
      const st = env.document.createElement("style");
      st.textContent = forgeBase;
      env.document.head.appendChild(st);
      env.parseSimpleHtmlInto(
        env.document.body,
        '<header class="sv-header"><nav class="sv-nav"><a id="fg-home" href="/themes/demo/forge/">Home</a></nav></header><main id="main-content"><a id="fg-pdp" href="/themes/demo/forge/products/slate">Slate</a></main>',
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);

      await env.document.dispatchAsync({ type: "click", target: env.document.getElementById("fg-pdp"), button: 0, preventDefault() {} });
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(env.assignedUrls.length + reloads, 0, "23b: Forge Collection -> PDP MUST NOT hard-reload");
      assert.ok(st.textContent.includes(".sv-w-audio-list") && st.textContent.includes(".sv-w-tiers"), "23b: PDP widget CSS synced");

      await env.document.dispatchAsync({ type: "click", target: env.document.getElementById("fg-home"), button: 0, preventDefault() {} });
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(env.assignedUrls.length + reloads, 0, "23b: Forge PDP -> Home MUST NOT hard-reload");
      assert.ok(st.textContent.includes(".sv-w-bento"), "23b: Home bento_showcase CSS synced");
    }

    // 23c. Deco persistent vinyl dock preserves .sv-vinyl-dock CSS when navigating Home -> PDP while playing
    {
      const decoBase = "body{background:#fbf8f2}";
      const decoHomeCss = decoBase + "\n/* Widget: audio_sample_strip */\n.sv-vinyl-deck{position:relative}.sv-vinyl-dock{position:fixed}";
      const env = createDomEnvironment({
        url: "https://store.example/themes/demo/deco",
        htmlDataset: { theme: "deco", storeSlug: "demo-deco", catalogEpoch: "1" },
        fetchImpl: async (url) => ({
          ok: true,
          status: 200,
          url,
          headers: new Map([["content-type", "text/html; charset=utf-8"]]),
          text: async () =>
            `<!doctype html><html lang="en" data-theme="deco" data-store-slug="demo-deco"><head><title>Art 1</title><style>${decoBase}</style></head><body><header class="sv-header"></header><main id="main-content"><h1>Art 1</h1></main></body></html>`,
        }),
      });
      let reloads = 0;
      env.window.location.reload = () => {
        reloads += 1;
      };
      env.vmRun("globalThis.Audio = class FakeAudio { pause(){} play(){ return Promise.resolve(); } };");
      const st = env.document.createElement("style");
      st.textContent = decoHomeCss;
      env.document.head.appendChild(st);
      env.parseSimpleHtmlInto(
        env.document.body,
        '<header class="sv-header"></header>' +
          '<main id="main-content">' +
          '<a id="art-link" href="/themes/demo/deco/products/art-1">Art 1</a>' +
          '<div data-sovret-vinyl-player="1" data-persist="1" data-audio-src="/theme-assets/deco/eclipse.mp3"><button id="v-play" type="button" data-sovret-vinyl-toggle>Play</button></div>' +
          '<aside id="sv-vd" class="sv-vinyl-dock" hidden></aside>' +
          "</main>",
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);

      await env.document.dispatchAsync({ type: "click", target: env.document.getElementById("v-play"), button: 0, preventDefault() {} });
      const dock = env.document.getElementById("sv-vd");
      assert.equal(dock.parentNode, env.document.body, "23c: persistent vinyl dock hoisted to body");
      assert.equal(dock.isConnected, true, "23c: persistent vinyl dock isConnected");

      await env.document.dispatchAsync({ type: "click", target: env.document.getElementById("art-link"), button: 0, preventDefault() {} });
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(env.assignedUrls.length + reloads, 0, "23c: Deco Home -> PDP MUST NOT hard-reload");
      assert.ok(st.textContent.includes(".sv-vinyl-dock"), "23c: Deco Home -> PDP while playing MUST preserve .sv-vinyl-dock CSS");
    }
  }

  // =========================================================================
  // 24. Checkout Hardening: Double-Submit Guards, Strict Autocomplete Gate,
  //     Fetch Race Protection, QR v15-v40, Clipboard try/catch, Polling Cap & Portal #token=
  // =========================================================================
  {
    // 24a & 24b: Concurrent checkout submit & promo preview double-submit guards
    {
      let checkoutCalls = 0;
      let promoCalls = 0;
      let resolveCheckout;
      let resolvePromo;
      const env = createDomEnvironment({
        url: "https://store.example/checkout?store=demo",
        htmlDataset: { storeSlug: "demo", privacyTier: "legacy", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async (href) => {
          if (href.includes("/api/v1/store/checkout")) {
            checkoutCalls += 1;
            await new Promise((r) => {
              resolveCheckout = r;
            });
            return {
              ok: true,
              status: 200,
              json: async () => ({ order_number: "SOV-DBL-1", status: "paid", portal_access_token: "ptok-dbl-1" }),
            };
          }
          if (href.includes("/api/v1/store/promo-preview")) {
            promoCalls += 1;
            await new Promise((r) => {
              resolvePromo = r;
            });
            return {
              ok: true,
              status: 200,
              json: async () => ({ valid: true, code: "SAVE10", discount_minor: 500 }),
            };
          }
          if (href.includes("/api/v1/store/cart/items")) {
            return { ok: true, status: 200, json: async () => ({}) };
          }
          throw new Error("unexpected fetch in 24a/b: " + href);
        },
      });
      env.parseSimpleHtmlInto(
        env.document.body,
        `<form id="sovret-checkout-form" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-subtotal-minor="2000" data-lines-json='[{"variant_id":"v1","quantity":1}]'>` +
          '<input name="destination_country" value="DE">' +
          '<input id="sovret-promo-input" value="SAVE10">' +
          '<button id="sovret-promo-apply" type="button">Apply</button>' +
          '<button id="sovret-promo-clear" type="button" hidden>Clear</button>' +
          '<span id="sovret-promo-feedback"></span>' +
          '<span id="sovret-checkout-status"></span>' +
          '<button id="sovret-checkout-submit" type="submit">Pay</button>' +
          "</form>",
      );
      env.evalScript(jsFiles.datastar);
      env.window.SovretLive = {
        async fetchAndSolvePow() {
          return { sessionNonce: "n-dbl", powPayloadB64: "p-dbl" };
        },
      };
      env.evalScript(jsFiles.checkout);

      // 24b: Fire two Enter keydowns concurrently on promo input -> only 1 promo-preview fetch
      const promoInput = env.document.getElementById("sovret-promo-input");
      const p1 = promoInput.dispatchAsync({ type: "keydown", key: "Enter", preventDefault() {} });
      const p2 = promoInput.dispatchAsync({ type: "keydown", key: "Enter", preventDefault() {} });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(promoCalls, 1, "24b: concurrent promo Enter presses MUST NOT fire duplicate promo-preview requests");
      resolvePromo();
      await Promise.all([p1, p2]);
      await new Promise((r) => setTimeout(r, 10));

      // 24a: Fire two concurrent checkout form submits -> only 1 checkout POST
      const form = env.document.getElementById("sovret-checkout-form");
      const s1 = form.dispatchAsync({ type: "submit", preventDefault() {} });
      const s2 = form.dispatchAsync({ type: "submit", preventDefault() {} });
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(checkoutCalls, 1, "24a: concurrent checkout submits MUST NOT fire duplicate POST /checkout");
      resolveCheckout();
      await Promise.all([s1, s2]);
    }

    // 24c: Strict-tier defense-in-depth blocks address autocomplete + non-strict race guard
    {
      let strictAutoCalls = 0;
      const strictEnv = createDomEnvironment({
        url: "https://store.example/checkout?store=demo",
        htmlDataset: { storeSlug: "demo", privacyTier: "strict", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async (href) => {
          if (href.includes("/api/v1/store/address-autocomplete")) {
            strictAutoCalls += 1;
            return { ok: true, status: 200, json: async () => ({ suggestions: [{ label: "123 Secret St", street: "123 Secret St" }] }) };
          }
          throw new Error("unexpected fetch in 24c-strict: " + href);
        },
      });
      strictEnv.parseSimpleHtmlInto(
        strictEnv.document.body,
        `<form id="sovret-checkout-form" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-lines-json='[{"variant_id":"v1","quantity":1}]'>` +
          '<input id="co-street" data-address-autocomplete="1" list="sovret-addr-suggestions" value="">' +
          '<datalist id="sovret-addr-suggestions"></datalist>' +
          '<select id="co-country" name="destination_country"><option value="DE" selected>DE</option></select>' +
          "</form>",
      );
      strictEnv.evalScript(jsFiles.datastar);
      strictEnv.evalScript(jsFiles.checkout);
      const street = strictEnv.document.getElementById("co-street");
      street.value = "123 Main Street";
      await street.dispatchAsync({ type: "input" });
      for (const tm of strictEnv.timers.slice()) {
        if (!tm.cleared) tm.fn();
      }
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(strictAutoCalls, 0, "24c: Strict checkout MUST NEVER call /api/v1/store/address-autocomplete even if DOM has data-address-autocomplete=1");

      // Non-strict autocomplete out-of-order response race: earlier query must NOT overwrite newer query
      const resolvers = {};
      const legacyEnv = createDomEnvironment({
        url: "https://store.example/checkout?store=demo",
        htmlDataset: { storeSlug: "demo", privacyTier: "enhanced", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async (href) => {
          if (href.includes("/api/v1/store/address-autocomplete")) {
            const q = new URL(href).searchParams.get("q");
            await new Promise((r) => {
              resolvers[q] = r;
            });
            return {
              ok: true,
              status: 200,
              json: async () => ({ suggestions: [{ label: "Match for " + q, street: q }] }),
            };
          }
          throw new Error("unexpected fetch in 24c-race: " + href);
        },
      });
      legacyEnv.parseSimpleHtmlInto(
        legacyEnv.document.body,
        `<form id="sovret-checkout-form" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-lines-json='[{"variant_id":"v1","quantity":1}]'>` +
          '<input id="co-street" data-address-autocomplete="1" list="sovret-addr-suggestions" value="">' +
          '<datalist id="sovret-addr-suggestions"></datalist>' +
          '<select id="co-country" name="destination_country"><option value="DE" selected>DE</option></select>' +
          "</form>",
      );
      legacyEnv.evalScript(jsFiles.datastar);
      legacyEnv.evalScript(jsFiles.checkout);
      const sInp = legacyEnv.document.getElementById("co-street");
      sInp.value = "Old St";
      await sInp.dispatchAsync({ type: "input" });
      legacyEnv.timers[legacyEnv.timers.length - 1].fn();
      sInp.value = "New Ave";
      await sInp.dispatchAsync({ type: "input" });
      legacyEnv.timers[legacyEnv.timers.length - 1].fn();
      await new Promise((r) => setTimeout(r, 10));
      // Resolve newer first, then older stale response
      resolvers["New Ave"]();
      await new Promise((r) => setTimeout(r, 10));
      resolvers["Old St"]();
      await new Promise((r) => setTimeout(r, 10));
      const opts = legacyEnv.document.getElementById("sovret-addr-suggestions").querySelectorAll("option");
      assert.equal(opts.length, 1);
      assert.equal(opts[0].getAttribute("value"), "Match for New Ave", "24c: stale address-autocomplete response MUST NOT overwrite newer suggestions");
    }

    // 24d: Shipping quotes (KZ) & payment methods (FX) concurrent fetch race guards
    {
      const shipResolvers = {};
      const pmResolvers = {};
      const env = createDomEnvironment({
        url: "https://store.example/checkout?store=demo",
        htmlDataset: { storeSlug: "demo", privacyTier: "legacy", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async (href, opts) => {
          if (href.includes("/api/v1/store/shipping-quotes")) {
            const body = JSON.parse(opts.body);
            const c = body.destination_country;
            await new Promise((r) => {
              (shipResolvers[c] ||= []).push(r);
            });
            return {
              ok: true,
              status: 200,
              json: async () => ({
                shipping_options: [{ option_code: "ship_" + c, name: "Ship " + c, total_amount_minor: c === "US" ? 1500 : 500, currency: "EUR" }],
              }),
            };
          }
          if (href.includes("/api/v1/store/payment-methods")) {
            const c = new URL(href).searchParams.get("country");
            await new Promise((r) => {
              (pmResolvers[c] ||= []).push(r);
            });
            return {
              ok: true,
              status: 200,
              json: async () => ({ methods: [{ id: "pm_" + c, display_name: "Pay " + c }] }),
            };
          }
          throw new Error("unexpected fetch in 24d: " + href);
        },
      });
      const flushAll = (map, key) => {
        for (const fn of (map[key] || []).splice(0)) fn();
      };
      env.parseSimpleHtmlInto(
        env.document.body,
        `<form id="sovret-checkout-form" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-subtotal-minor="3000" data-lines-json='[{"variant_id":"v1","quantity":1}]'>` +
          '<select id="co-country" name="destination_country"><option value="DE" selected>DE</option><option value="US">US</option></select>' +
          '<div id="sovret-shipping-options"></div>' +
          '<div id="sovret-payment-methods"></div>' +
          '<span id="sovret-summary-shipping"></span><span id="sovret-summary-total"></span>' +
          "</form>",
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.checkout);
      await new Promise((r) => setTimeout(r, 10));
      // Switch country DE -> US while DE shipping-quotes is still in flight
      const sel = env.document.getElementById("co-country");
      sel.value = "US";
      const chgPromise = sel.dispatchAsync({ type: "change" });
      await new Promise((r) => setTimeout(r, 10));
      // Resolve US shipping first, then stale DE shipping
      flushAll(shipResolvers, "US");
      await new Promise((r) => setTimeout(r, 10));
      flushAll(shipResolvers, "DE");
      await new Promise((r) => setTimeout(r, 10));
      // Resolve all payment-methods requests (US then any DE)
      flushAll(pmResolvers, "US");
      await new Promise((r) => setTimeout(r, 10));
      flushAll(pmResolvers, "DE");
      await chgPromise;
      await new Promise((r) => setTimeout(r, 10));
      const shipInput = env.document.querySelector('#sovret-shipping-options input[name="shipping_option_code"]');
      assert.equal(shipInput && shipInput.value, "ship_US", "24d: stale DE shipping quote MUST NOT overwrite newer US quote");
      const pmInput = env.document.querySelector('#sovret-payment-methods input[name="payment_method_id"]');
      assert.equal(pmInput && pmInput.value, "pm_US", "24d: stale DE payment methods MUST NOT overwrite newer US payment methods");

      // Direct FX race: trigger DE payment-methods, then US payment-methods, resolve US first then stale DE
      const vatInp = env.document.createElement("input");
      vatInp.setAttribute("name", "buyer_vat_id");
      env.document.getElementById("sovret-checkout-form").appendChild(vatInp);
      sel.value = "DE";
      const deChg = sel.dispatchAsync({ type: "change" });
      await new Promise((r) => setTimeout(r, 5));
      flushAll(shipResolvers, "DE");
      await new Promise((r) => setTimeout(r, 10));
      // DE payment-methods is now in flight; switch to US and resolve US shipping + US payment-methods first
      sel.value = "US";
      const usChg = sel.dispatchAsync({ type: "change" });
      await new Promise((r) => setTimeout(r, 5));
      flushAll(shipResolvers, "US");
      await new Promise((r) => setTimeout(r, 10));
      flushAll(pmResolvers, "US");
      await new Promise((r) => setTimeout(r, 10));
      // Now resolve the stale DE payment-methods response AFTER US finished
      flushAll(pmResolvers, "DE");
      await Promise.all([deChg, usChg]);
      await new Promise((r) => setTimeout(r, 10));
      const pmAfterRace = env.document.querySelector('#sovret-payment-methods input[name="payment_method_id"]');
      assert.equal(pmAfterRace && pmAfterRace.value, "pm_US", "24d: delayed stale DE payment-methods MUST NOT overwrite newer US payment methods");
    }

    // 24e: Long >1,200B BIP-21+BOLT-11 QR (v25+), clipboard rejection try/catch, and 90-tick polling cap
    {
      const hugeUri = "bitcoin:bc1qlongroutehint00000000000000000000?amount=0.05&lightning=lnbc1" + "q".repeat(1220);
      let pollCount = 0;
      const env = createDomEnvironment({
        url: "https://store.example/checkout?store=demo",
        htmlDataset: { storeSlug: "demo", privacyTier: "legacy", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async (href) => {
          if (href.includes("/api/v1/store/checkout")) {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                order_number: "SOV-QR-90",
                status: "pending_payment",
                currency: "EUR",
                amount_due_minor: 5000,
                payment_uri: hugeUri,
                portal_access_token: "ptok-qr-90",
              }),
            };
          }
          if (href.includes("/api/v1/store/cart/items")) return { ok: true, status: 200, json: async () => ({}) };
          if (href.includes("/api/v1/store/portal/order")) {
            pollCount += 1;
            return { ok: true, status: 200, json: async () => ({ status: "pending_payment" }) };
          }
          throw new Error("unexpected fetch in 24e: " + href);
        },
      });
      // Force clipboard.writeText rejection to verify try/catch handles it cleanly without unhandled rejection
      env.vmRun("navigator.clipboard.writeText = () => Promise.reject(new Error('clipboard denied'));");
      env.parseSimpleHtmlInto(
        env.document.body,
        `<form id="sovret-checkout-form" data-order-id-hex="${vectors.order_id_hex}" data-currency="EUR" data-lines-json='[{"variant_id":"v1","quantity":1}]'>` +
          '<input name="destination_country" value="DE"><span id="sovret-checkout-status"></span><button type="submit">Pay</button></form>',
      );
      env.evalScript(jsFiles.datastar);
      env.window.SovretLive = {
        async fetchAndSolvePow() {
          return { sessionNonce: "n-qr90", powPayloadB64: "p-qr90" };
        },
      };
      env.evalScript(jsFiles.checkout);
      await env.document.getElementById("sovret-checkout-form").dispatchAsync({ type: "submit", preventDefault() {} });

      const panel = env.document.getElementById("sovret-payment-uri-panel");
      const qrSvg = panel.querySelector("svg[data-qr-size]");
      assert.ok(qrSvg, "24e: >1,200B BIP-21+LN URI MUST render SVG QR (beyond v14)");
      assert.ok(Number(qrSvg.getAttribute("data-qr-size")) >= 117, "24e: >1,200B URI uses QR v25+ (>=117x117)");

      // Copy button handles rejected clipboard without throwing and updates status text
      await panel.querySelector("[data-sovret-copy-payment-uri]").click();
      const pollStatus = panel.querySelector("[data-sovret-payment-poll-status]");
      assert.match(pollStatus.textContent, /copy/i, "24e: clipboard failure shows fallback copy status text");

      // Drive all 90 auto-poll ticks
      for (let tick = 0; tick < 90; tick += 1) {
        const active = env.timers.filter((t) => t.ms === 4000 && !t.cleared);
        assert.equal(active.length, 1, `24e: expected 1 active 4s timer at tick ${tick}`);
        active[0].cleared = true;
        active[0].fn();
        await new Promise((r) => setImmediate(r));
      }
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(pollCount, 90, "24e: auto-polling executes 90 ticks");
      assert.equal(
        env.timers.filter((t) => t.ms === 4000 && !t.cleared).length,
        0,
        "24e: auto-polling stops scheduling after 90 ticks",
      );
      assert.equal(env.document._listenerCount("visibilitychange"), 0, "24e: visibilitychange cleaned up at 90-tick cap");
      assert.match(pollStatus.textContent, /paused.*Check/i, "24e: 90-tick cap informs buyer polling paused & prompts Check");

      // Manual Check button STILL works after 90-tick auto-poll cap
      await panel.querySelector("[data-sovret-check-payment-status]").click();
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(pollCount, 91, "24e: manual Check still polls after 90-tick cap");
    }

    // 24f: portal.js immediately strips #token= on load (preserving + & other hash params, surviving replaceState throw) & on hashchange
    {
      const env = createDomEnvironment({
        url: "https://store.example/portal?store=demo#keep=1&token=tok%2Bplus%2F1&z=2",
        htmlDataset: { storeSlug: "demo", privacyTier: "legacy", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async (href, opts) => {
          if (href.includes("/api/v1/store/portal/order")) {
            assert.equal(opts.headers["X-Sovret-Portal-Token"], "tok+plus/1");
            return { ok: true, status: 200, json: async () => ({ order_number: "ORD-TOK-1", status: "paid", items: [] }) };
          }
          throw new Error("unexpected fetch in 24f: " + href);
        },
      });
      env.parseSimpleHtmlInto(env.document.body, '<div id="sovret-portal-live-root" hidden></div>');
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.portal);
      assert.equal(env.historyCalls[0], "/portal?store=demo#keep=1&z=2", "24f: portal.js strips #token= immediately while preserving other hash params");
      assert.equal(env.sessionStorageMap.get("sovret_portal_token:" + vectors.tenant_id_hex), "tok+plus/1", "24f: token with '+' persisted cleanly to sessionStorage");
      // Subsequent hashchange with #TOKEN= is also scrubbed
      env.window.location.hash = "#TOKEN=leaked_later";
      await env.window.dispatchWindowEvent("hashchange");
      assert.equal(env.window.location.hash, "", "24f: hashchange scrubs subsequent #TOKEN= fragment");

      // Throwing history.replaceState MUST NOT crash portal.js boot or token persistence
      const throwEnv = createDomEnvironment({
        url: "https://store.example/portal?store=demo#token=tok-throw-1",
        htmlDataset: { storeSlug: "demo", privacyTier: "legacy", tenantIdHex: vectors.tenant_id_hex },
        fetchImpl: async (href, opts) => {
          if (href.includes("/api/v1/store/portal/order")) {
            assert.equal(opts.headers["X-Sovret-Portal-Token"], "tok-throw-1");
            return { ok: true, status: 200, json: async () => ({ order_number: "ORD-THROW-1", status: "paid", items: [] }) };
          }
          throw new Error("unexpected fetch in 24f-throw: " + href);
        },
      });
      throwEnv.window.history.replaceState = () => {
        throw new Error("SecurityError");
      };
      throwEnv.parseSimpleHtmlInto(throwEnv.document.body, '<div id="sovret-portal-live-root" hidden></div>');
      throwEnv.evalScript(jsFiles.datastar);
      throwEnv.evalScript(jsFiles.portal);
      assert.equal(throwEnv.sessionStorageMap.get("sovret_portal_token:" + vectors.tenant_id_hex), "tok-throw-1", "24f: portal.js survives replaceState SecurityError");
    }

    // 24g: storefront-live.js review submission (no TDZ ReferenceError on rating) & drawer category preview (no shadowed pickI18n TypeError)
    {
      const reviewPayloads = [];
      let drawerFetches = 0;
      const env = createDomEnvironment({
        url: "https://store.example/de/products/mug?store=demo",
        htmlDataset: { storeSlug: "demo", catalogEpoch: "1", cartVersion: "1" },
        fetchImpl: async (href, opts) => {
          if (href.includes("/api/v1/store/reviews")) {
            assert.equal(opts.method, "POST");
            reviewPayloads.push(JSON.parse(opts.body));
            return { ok: true, status: 200, json: async () => ({ ok: true }) };
          }
          if (href.includes("/api/v1/store/collections/ceramic-ware")) {
            drawerFetches += 1;
            return {
              ok: true,
              status: 200,
              json: async () => ({
                currency: "EUR",
                total_count: 5,
                items: [
                  {
                    custom_path: "/products/steel-mug",
                    title_i18n: { de: "Stahlbecher", en: "Steel Mug" },
                    brand: "Nordic Studio",
                    primary_image: { fallback_url: "/media/mug-thumb.webp" },
                    variants: [{ price_minor: 2400, currency: "EUR", stock_status: "in_stock" }],
                  },
                  {
                    custom_path: "/products/locked-item",
                    title_i18n: { en: "Secret Item" },
                    is_locked_private: true,
                    variants: [{ price_minor: 9900, currency: "EUR", stock_status: "in_stock" }],
                  },
                  {
                    custom_path: "/products/sold-out-cup",
                    title_i18n: { en: "Clay Cup" },
                    brand: "Atelier",
                    variants: [{ price_minor: 1800, currency: "EUR", stock_status: "out_of_stock" }],
                  },
                ],
              }),
            };
          }
          throw new Error("unexpected fetch in 24g: " + href);
        },
      });
      env.document.documentElement.setAttribute("lang", "de");
      env.parseSimpleHtmlInto(
        env.document.body,
        '<script id="sovret-i18n" type="application/json">{"live.review_published":"Review published!","live.review_submitting":"Submitting...","live.out_of_stock":"Out of Stock","live.search_view_all":"View all ({count})"}</script>' +
          '<form id="rev-form" data-sovret-review-form>' +
          '  <input name="token_wire" value="test-tok-1">' +
          '  <input name="rating" value="4">' +
          '  <input name="display_alias" value="Ada">' +
          '  <input name="title" value="Solid build">' +
          '  <textarea name="body">Keeps coffee hot for hours.</textarea>' +
          '  <span id="rev-status" data-sovret-review-status></span>' +
          '  <button type="submit">Post review</button>' +
          '</form>' +
          '<nav id="sovret-mobile-nav" data-locale-prefix="/de" data-view-all-label="Explore">' +
          '  <button id="drawer-cat-btn" type="button" data-sovret-drawer-cat="ceramic-ware" data-drawer-label="Ceramics" aria-expanded="false">Ceramics</button>' +
          '  <div id="sovret-drawer-subpanel" hidden>' +
          '    <a id="sovret-drawer-sub-cta" href="#"></a>' +
          '    <div id="sovret-drawer-sub-list"></div>' +
          '  </div>' +
          '</nav>',
      );
      env.evalScript(jsFiles.datastar);
      env.evalScript(jsFiles.live);

      // Submit verified review form -> must POST with parsed rating (4) and update status (no TDZ ReferenceError)
      const revForm = env.document.getElementById("rev-form");
      revForm.querySelector('textarea[name="body"]').value = "Keeps coffee hot for hours.";
      await revForm.dispatchAsync({ type: "submit", bubbles: true, preventDefault() {} });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(reviewPayloads.length, 1, "24g: review form submission MUST POST to /api/v1/store/reviews");
      assert.deepEqual(reviewPayloads[0], {
        token_wire: "test-tok-1",
        rating: 4,
        display_alias: "Ada",
        title: "Solid build",
        body: "Keeps coffee hot for hours.",
      });
      assert.equal(
        env.document.getElementById("rev-status").textContent,
        "Review published!",
        "24g: review status MUST update to published message after submission",
      );

      // Click drawer category -> must fetch collection, invoke pickI18n without TypeError, and render cards
      const catBtn = env.document.getElementById("drawer-cat-btn");
      await catBtn.dispatchAsync({ type: "click", bubbles: true, button: 0, preventDefault() {} });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(drawerFetches, 1, "24g: clicking [data-sovret-drawer-cat] MUST fetch collection preview");
      const subList = env.document.getElementById("sovret-drawer-sub-list");
      const cards = subList.querySelectorAll("a.sv-drawer-prod-card");
      assert.equal(cards.length, 2, "24g: drawer subpanel MUST render 2 visible product cards (filtering locked private items)");
      assert.equal(cards[0].getAttribute("href"), "/de/products/steel-mug?store=demo");
      assert.equal(cards[0].querySelector(".sv-drawer-prod-title").textContent, "Stahlbecher", "24g: drawer card MUST localize title_i18n via pickI18n");
      assert.match(cards[0].querySelector(".sv-drawer-prod-sub").textContent, /Nordic Studio/);
      assert.equal(cards[1].querySelector(".sv-drawer-prod-title").textContent, "Clay Cup");
      assert.match(cards[1].querySelector(".sv-drawer-prod-sub").textContent, /Out of Stock/);
      assert.equal(subList.querySelectorAll(".sv-drawer-prod-skel").length, 0, "24g: loading skeletons MUST be replaced once items render");
      const moreLink = subList.querySelector("a.sv-drawer-sub-more");
      assert.ok(moreLink, "24g: View all link MUST render when total_count > rendered items");
      assert.equal(moreLink.textContent, "View all (5)");
    }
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

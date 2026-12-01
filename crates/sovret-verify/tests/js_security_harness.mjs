// Zero-dependency Node.js security regression harness for `storefront-js/*` (S5-2).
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
// - Element.prototype / Node.prototype / Attr.prototype descriptor getters (H-1)
// - HTMLFormElement [LegacyOverrideBuiltIns] DOM clobbering via Proxy (H-1)
// - TreeWalker(NodeFilter.SHOW_ELEMENT), foreign namespaces, <template>, <style>, selectors, events
function createDomEnvironment({
  url = "https://store.example/checkout",
  opaqueOrigin = false,
  htmlDataset = {},
  enableWebCrypto = true,
  fetchImpl = async () => {
    throw new Error("unexpected fetch");
  },
  wasmFactory = null,
  localStorageMap = new Map(),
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
    if (rem.startsWith("#")) {
      const idVal = rem.slice(1).replace(/\\(.)/g, "$1");
      return el.id === idVal;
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
    body = makeElement("BODY", XHTML_NS);
    activeElement = null;
    hidden = false;
    prerendering = false;

    constructor() {
      this.documentElement.ownerDocument = this;
      this.body.ownerDocument = this;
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

  const sessionMap = new Map();
  const sessionStorageObj = {
    getItem(k) {
      return sessionMap.has(k) ? sessionMap.get(k) : null;
    },
    setItem(k, v) {
      sessionMap.set(String(k), String(v));
    },
  };

  const clipboardWrites = [];
  const importCalls = [];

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
        importCalls.push(specifier);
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
    timers,
    localStorageMap,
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
  // 1. H-1: DOM Clobbering, <template>/<style>/SVG, URI allowlist & morphElement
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
  // 2. H-2: Protocol-relative `//evil.example`, opaque origin & redirect override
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
  // 3. C-2 + H-3: ALTCHA v2 PBKDF2/SHA-256 solver, fail-closed PoW & safeStorePath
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

    // H-3: Instant search sanitizes custom_path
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
  // 4. C-1 + H-4 + M-1: Checkout AAD order_id, 0x01-only Accounting, fail-closed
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
      default: async (binHref) => {
        assert.equal(binHref, "https://store.example/assets/v0.1.0/sovret_crypto_wasm_bg.wasm");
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
      },
      wasmFactory,
      fetchImpl: async (href, opts) => {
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
      "HIGH-6: checkout submit starts disabled before JS wires handler",
    );
    env.evalScript(jsFiles.datastar);
    env.evalScript(jsFiles.live);
    env.evalScript(jsFiles.checkout);
    assert.equal(
      env.document.getElementById("sovret-checkout-submit").disabled,
      false,
      "HIGH-6: checkout submit re-enabled once JS listener is attached",
    );
    const form = env.document.getElementById("sovret-checkout-form");

    // M-1: even if encrypt throws midway, ptBytes is wiped in finally!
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
      "HIGH-6: data-sovret-field inputs encrypted into RCENC envelope",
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
      "HIGH-4: checkout attaches solved PoW payload",
    );
    assert.equal(postedCheckoutBody.full_name, undefined, "Strict checkout sends zero plaintext PII");

    const pinnedKey = "sovret_skl_checkpoint:" + vectors.tenant_id_hex;
    assert.ok(sharedLs.has(pinnedKey), "TOFU SKL checkpoint persisted in localStorage");

    // H-4: Second checkout with forged seq=0 SKL chain MUST be rejected!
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
  // 5. H-5 + M-1: `#k=` VIP fragment scrubbing, `#ok=1` non-match, schemaVersion=2,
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
          // Return invalid UTF-8 to verify M-1 wipe_bytes still executes in finally!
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
  // 6. M-1 (`portal.js`): Re-unlock single-slot license handler, filename sanitization,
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
      fetchImpl: async () => {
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
  // 7. HIGH-5 + HIGH-6 (`portal.js`): Fail closed on server-claimed privacy_tier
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
      "HIGH-6: lookup submit starts disabled",
    );
    downgradeEnv.evalScript(jsFiles.portal);
    assert.equal(
      downgradeEnv.document.getElementById("lookup-btn").disabled,
      false,
      "HIGH-6: lookup submit re-enabled once portal.js wires handler",
    );
    await downgradeEnv.document
      .getElementById("sovret-portal-lookup-form")
      .dispatchAsync({ type: "submit", preventDefault() {} });

    const liveRoot = downgradeEnv.document.getElementById("sovret-portal-live-root");
    assert.ok(
      liveRoot.querySelector("[data-sovret-tier-downgrade-error='true']"),
      `HIGH-5 (${pageTier}): downgrade to legacy MUST fail closed with alert`,
    );
    assert.equal(
      liveRoot.querySelector("#sovret-portal-message-form"),
      null,
      `HIGH-5 (${pageTier}): zero plaintext message composer rendered on downgrade`,
    );
    assert.equal(
      liveRoot.querySelectorAll("a").length,
      0,
      `HIGH-5 (${pageTier}): zero plaintext download links rendered on downgrade`,
    );
    assert.equal(messagePostCount, 0);
  }

  // =========================================================================
  // 8. MEDIUM-2 (`storefront-live.js`): Hard-nav isolation out of WASM / portal /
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
        `MEDIUM-2 (${tc.name}): soft nav MUST be disabled when leaving hard-nav/WASM page`,
      );
      assert.equal(
        env.window.SovretLive.isSoftNavEligible("/"),
        false,
        `MEDIUM-2 (${tc.name}): soft nav to / MUST be disabled`,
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
        `MEDIUM-2 (${tc.name}): click MUST allow full browser navigation (no preventDefault)`,
      );
      assert.equal(
        fetches,
        0,
        `MEDIUM-2 (${tc.name}): zero soft-nav / prefetch fetches allowed on hard-nav page`,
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
  }

  process.stdout.write(
    JSON.stringify({
      ok: true,
      browsing_brotli_bytes: browsingBrotli,
      total_brotli_bytes: totalBrotli,
      solved_altcha: solvedAltchaPayload,
      strict_checkout: capturedStrictCheckout,
    }) + "\n",
  );
}

main().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err) + "\n");
  process.exit(1);
});

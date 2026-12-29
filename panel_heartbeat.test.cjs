"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

const PANEL_HTML_PATH = path.join(__dirname, "panel.html");
const PANEL_HTML = fs.readFileSync(PANEL_HTML_PATH, "utf8");

function extractPanelScript(html, panelToken = "") {
  const source = panelToken ? html.replace("__AGY_PANEL_TOKEN__", panelToken) : html;
  const match = source.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(match, "panel.html must contain an inline <script> block");
  return match[1];
}

function createClassList(el) {
  const tokens = () => (el.className ? String(el.className).trim().split(/\s+/).filter(Boolean) : []);
  const write = set => { el.className = [...set].join(" "); };
  return {
    add(...names) {
      const set = new Set(tokens());
      for (const n of names) if (n) set.add(n);
      write(set);
    },
    remove(...names) {
      const set = new Set(tokens());
      for (const n of names) set.delete(n);
      write(set);
    },
    toggle(name, force) {
      const set = new Set(tokens());
      const next = force === undefined ? !set.has(name) : !!force;
      if (next) set.add(name);
      else set.delete(name);
      write(set);
      return next;
    },
    contains(name) {
      return tokens().includes(name);
    }
  };
}

function createElement(tag = "div", id = "") {
  const listeners = new Map();
  const attrs = new Map();
  let innerHtmlAssignments = 0;
  const el = {
    tagName: String(tag).toUpperCase(),
    id,
    className: "",
    textContent: "",
    hidden: false,
    disabled: false,
    checked: false,
    value: "",
    title: "",
    type: "",
    isConnected: true,
    clientWidth: 640,
    clientHeight: 240,
    offsetWidth: 640,
    offsetHeight: 240,
    style: {
      setProperty(k, v) { this[k] = String(v); },
      removeProperty(k) { delete this[k]; }
    },
    dataset: {},
    children: [],
    get firstChild() {
      return this.children[0] || null;
    },
    get innerHTML() {
      return "";
    },
    set innerHTML(_v) {
      innerHtmlAssignments++;
      throw new Error("innerHTML assignment is forbidden in panel.html");
    },
    get innerHtmlAssignments() {
      return innerHtmlAssignments;
    },
    append(...nodes) {
      for (const child of nodes) {
        if (child !== undefined && child !== null) this.children.push(child);
      }
    },
    prepend(...nodes) {
      const valid = nodes.filter(child => child !== undefined && child !== null);
      this.children.unshift(...valid);
    },
    replaceChildren(...nodes) {
      this.children = [];
      this.append(...nodes);
    },
    click() {
      if (typeof this.onclick === "function") this.onclick({ target: this });
    },
    setAttribute(k, v) {
      attrs.set(k, String(v));
      if (k === "class") this.className = String(v);
    },
    getAttribute(k) {
      return attrs.has(k) ? attrs.get(k) : null;
    },
    removeAttribute(k) {
      attrs.delete(k);
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
    dispatchEvent(event) {
      const set = listeners.get(event.type);
      if (!set) return;
      for (const fn of [...set]) fn(event);
    },
    focus() {},
    closest() { return null; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    getBoundingClientRect() {
      return { left: 0, top: 0, width: this.clientWidth, height: this.clientHeight, right: this.clientWidth, bottom: this.clientHeight };
    }
  };
  el.classList = createClassList(el);
  return el;
}

function walkNodes(node, visit) {
  if (!node || typeof node !== "object") return;
  visit(node);
  if (Array.isArray(node.children)) {
    for (const child of node.children) walkNodes(child, visit);
  }
}

function findNodes(root, predicate) {
  const out = [];
  walkNodes(root, n => {
    if (predicate(n)) out.push(n);
  });
  return out;
}

function collectText(node) {
  if (node === null || node === undefined) return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  let out = node.textContent ? String(node.textContent) : "";
  if (Array.isArray(node.children)) {
    for (const child of node.children) {
      const part = collectText(child);
      if (part) out += (out ? " " : "") + part;
    }
  }
  return out;
}

async function flushMicrotasks(rounds = 8) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
  }
}

function createPanelSandbox(initialPayload, nowMs = Date.parse("2026-12-19T16:38:00+08:00")) {
  const elements = new Map();
  function getEl(id) {
    if (!elements.has(id)) elements.set(id, createElement("div", id));
    return elements.get(id);
  }

  const windowListeners = new Map();
  const docListeners = new Map();
  const addListener = (map, type, fn) => {
    if (!map.has(type)) map.set(type, new Set());
    map.get(type).add(fn);
  };
  const emitListener = (map, type, event = {}) => {
    const set = map.get(type);
    if (!set) return;
    for (const fn of [...set]) fn({ type, ...event });
  };

  const plotEl = createElement("div", "plot");
  const document = {
    visibilityState: "visible",
    documentElement: { style: {}, clientWidth: 1080 },
    body: { offsetHeight: 800 },
    getElementById: getEl,
    createElement: tag => createElement(tag),
    createElementNS: (_ns, tag) => createElement(tag),
    querySelector: sel => (sel === "#dashboard .plot" ? plotEl : null),
    querySelectorAll: () => [],
    addEventListener: (type, fn) => addListener(docListeners, type, fn),
    removeEventListener: (type, fn) => docListeners.get(type)?.delete(fn)
  };

  const parentObj = {
    postMessage(msg) {
      if (msg.method === "ui/initialize") {
        queueMicrotask(() => {
          emitListener(windowListeners, "message", {
            source: parentObj,
            origin: "https://host.test",
            data: { jsonrpc: "2.0", id: msg.id, result: { hostContext: { theme: "light" } } }
          });
        });
        return;
      }
      if (msg.method === "tools/call") {
        queueMicrotask(() => {
          emitListener(windowListeners, "message", {
            source: parentObj,
            origin: "https://host.test",
            data: { jsonrpc: "2.0", id: msg.id, result: { structuredContent: initialPayload } }
          });
        });
      }
    }
  };

  class FakeDate extends Date {
    constructor(...args) {
      if (args.length === 0) super(nowMs);
      else super(...args);
    }
    static now() {
      return nowMs;
    }
  }

  class FakeResizeObserver {
    observe() {}
    disconnect() {}
  }

  const sandbox = {
    console,
    Date: FakeDate,
    Math,
    Number,
    String,
    Boolean,
    Array,
    Object,
    Map,
    Set,
    Promise,
    Error,
    RegExp,
    Intl,
    JSON,
    URL,
    queueMicrotask,
    navigator: { language: "zh-CN", languages: ["zh-CN"] },
    document,
    parent: parentObj,
    ResizeObserver: FakeResizeObserver,
    performance: { now: () => 0 },
    requestAnimationFrame: () => 1,
    cancelAnimationFrame: () => {},
    setTimeout: () => 1,
    clearTimeout: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
    addEventListener: (type, fn) => addListener(windowListeners, type, fn),
    removeEventListener: (type, fn) => windowListeners.get(type)?.delete(fn)
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;

  const script = extractPanelScript(PANEL_HTML, "a".repeat(64));
  vm.runInNewContext(script, sandbox, { filename: "panel.html" });
  return { sandbox, getEl };
}

const NOW = Date.parse("2026-12-19T16:38:00+08:00");
const MIN = 60_000;
const HOUR = 60 * MIN;

function makeBasePayload(members, opts = {}) {
  const start = NOW - 6 * HOUR;
  const reset = start + 168 * HOUR;
  return {
    local: {
      server: "https://family.test",
      state: "sent",
      scope: { cli: true },
      sent: NOW - 2 * MIN,
      intervalSeconds: 300,
      version: "0.4.22",
      autoUpgrade: true
    },
    report: {
      group: "心跳测试组",
      now: NOW,
      uploadAllowed: true,
      pools: [
        {
          name: "Gemini",
          start,
          reset,
          read: NOW - 2 * MIN,
          used: 18.5,
          observations: opts.observations || [
            { at: start + 30 * MIN, used: 4.0, usd: 12.0 },
            { at: start + 3 * HOUR, used: 11.2, usd: 34.0 },
            { at: NOW - 2 * MIN, used: 18.5, usd: 56.0 }
          ]
        }
      ],
      members
    },
    personal: []
  };
}

test("evidence online member with empty usage renders green online dot, relative time, and 待核验 instead of 本周暂无上报", async () => {
  const payload = makeBasePayload([
    {
      name: "老成员",
      you: true,
      online: true,
      lastSeen: NOW - 1 * MIN,
      clientState: "sent",
      usage: [
        {
          pool: "Gemini",
          at: NOW - 2 * MIN,
          input: 20,
          output: 30,
          cache: 6,
          timelineSource: "buckets",
          timeline: [
            { at: NOW - 5 * HOUR, usd: 10, deltaUsd: 10 },
            { at: NOW - 2 * MIN, usd: 56, deltaUsd: 46 }
          ]
        }
      ]
    },
    {
      name: "新成员小雪",
      online: true,
      lastSeen: NOW - 2 * MIN,
      clientState: "evidence",
      usage: []
    },
    {
      name: "离线成员老周",
      online: false,
      lastSeen: NOW - 3 * HOUR,
      clientState: "offline",
      usage: []
    }
  ]);

  const { getEl } = createPanelSandbox(payload, NOW);
  await flushMicrotasks();

  const memberItems = getEl("members").children;
  assert.equal(memberItems.length, 3);

  // Evidence member row
  const evRow = memberItems[1];
  const evText = collectText(evRow);
  assert.match(evText, /新成员小雪/);
  assert.match(evText, /2 分钟前/);
  assert.match(evText, /在线 · 待核验/);
  assert.doesNotMatch(evText, /本周暂无上报/);

  const evOnlineDots = findNodes(evRow, n => n.classList.contains("mem-presence-dot") && n.classList.contains("online"));
  assert.equal(evOnlineDots.length, 1, "evidence online member must show green online dot");
  const evPresence = findNodes(evRow, n => n.classList.contains("mem-presence"));
  assert.equal(evPresence.length, 1);
  assert.match(evPresence[0].title, /\d{2}\/\d{2} \d{2}:\d{2}/, "presence tooltip must show formatted exact date");

  // Offline member row
  const offRow = memberItems[2];
  const offText = collectText(offRow);
  assert.match(offText, /离线成员老周/);
  assert.match(offText, /3 小时前/);
  const offDots = findNodes(offRow, n => n.classList.contains("mem-presence-dot") && n.classList.contains("offline"));
  assert.equal(offDots.length, 1, "offline member must show gray offline dot");
  const offPresence = findNodes(offRow, n => n.classList.contains("mem-presence"));
  assert.equal(offPresence.length, 1);
  assert.match(offPresence[0].title, /\d{2}\/\d{2} \d{2}:\d{2}/);
});

test("$0 online member with in-range lastSeen is excluded from stacked area chart but rendered in heartbeat-svg with member palette color", async () => {
  const payload = makeBasePayload([
    {
      name: "消费甲",
      you: true,
      online: true,
      lastSeen: NOW - 2 * MIN,
      clientState: "sent",
      usage: [
        {
          pool: "Gemini",
          at: NOW - 2 * MIN,
          input: 16,
          output: 20,
          cache: 4,
          timelineSource: "buckets",
          timeline: [
            { at: NOW - 5 * HOUR, usd: 12, deltaUsd: 12 },
            { at: NOW - 2 * MIN, usd: 40, deltaUsd: 28 }
          ]
        }
      ]
    },
    {
      name: "消费乙",
      online: true,
      lastSeen: NOW - 5 * MIN,
      clientState: "sent",
      usage: [
        {
          pool: "Gemini",
          at: NOW - 5 * MIN,
          input: 8,
          output: 6,
          cache: 2,
          timelineSource: "buckets",
          timeline: [
            { at: NOW - 4 * HOUR, usd: 6, deltaUsd: 6 },
            { at: NOW - 5 * MIN, usd: 16, deltaUsd: 10 }
          ]
        }
      ]
    },
    {
      name: "零消费在线丙",
      online: true,
      lastSeen: NOW - 2 * HOUR,
      clientState: "evidence",
      usage: [{ pool: "Gemini", at: NOW - 2 * HOUR, input: 0, output: 0, cache: 0 }]
    },
    {
      name: "越界成员丁",
      online: true,
      lastSeen: NOW + 10 * MIN, // outside [first, last]
      clientState: "evidence",
      usage: []
    },
    {
      name: "仅查看戊",
      viewOnly: true,
      online: true,
      lastSeen: NOW - 1 * HOUR,
      clientState: "evidence",
      usage: []
    }
  ]);

  const { getEl } = createPanelSandbox(payload, NOW);
  await flushMicrotasks();

  const trendRoot = getEl("familyTrend");
  const trendText = collectText(trendRoot);
  assert.match(trendText, /2 人堆叠/);
  assert.doesNotMatch(trendText, /零消费在线丙|越界成员丁|仅查看戊/);

  // Color rank: 消费甲 -> --member-0, 消费乙 -> --member-1, 零消费在线丙 -> --member-2, 越界成员丁 -> --member-3, 仅查看戊 -> --member-4
  const hbSvgs = findNodes(trendRoot, n => n.tagName === "SVG" && n.classList.contains("heartbeat-svg"));
  assert.equal(hbSvgs.length, 1, "expected exactly one heartbeat-svg");
  const rects = findNodes(hbSvgs[0], n => n.tagName === "RECT");
  assert.ok(rects.length > 0, "expected heartbeat rect ticks");

  for (const r of rects) {
    const w = Number(r.getAttribute("width"));
    assert.ok(w > 0 && w <= 4, `heartbeat rect width ${w} must satisfy 0 < w <= 4`);
  }

  const fills = new Set(rects.map(r => r.getAttribute("fill")));
  assert.ok(fills.has("var(--member-2)"), "zero-spend online member with in-range lastSeen must appear in heartbeat-svg with its palette color");
  assert.ok(!fills.has("var(--member-3)"), "member with out-of-range lastSeen must not be drawn out of bounds in heartbeat-svg");
  assert.ok(!fills.has("var(--member-4)"), "viewOnly member must not appear in heartbeat-svg");
});

test("legacy server omitting online, lastSeen, clientState degrades gracefully to 本周暂无上报 without presence dots", async () => {
  const payload = makeBasePayload([
    {
      name: "旧版活跃",
      you: true,
      usage: [{ pool: "Gemini", at: NOW - 2 * MIN, input: 10, output: 15, cache: 5 }]
    },
    {
      name: "旧版空上报",
      usage: []
    }
  ]);

  const { getEl } = createPanelSandbox(payload, NOW);
  await flushMicrotasks();

  const memberItems = getEl("members").children;
  assert.equal(memberItems.length, 2);

  const legacyEmptyRow = memberItems[1];
  const text = collectText(legacyEmptyRow);
  assert.match(text, /本周暂无上报/);
  assert.doesNotMatch(text, /在线 · 待核验|离线/);

  const presenceEls = findNodes(getEl("members"), n => n.classList.contains("mem-presence") || n.classList.contains("mem-presence-dot"));
  assert.equal(presenceEls.length, 0, "legacy server response must not render online/offline presence dots");
});

test("malicious member.name and clientState are rendered strictly via textContent without innerHTML injection", async () => {
  const xssName = `<img src=x onerror="window.__xss=1">`;
  const xssState = `<script>window.__xss=2</script>`;
  const payload = makeBasePayload([
    {
      name: xssName,
      online: true,
      lastSeen: NOW - 30_000,
      clientState: xssState,
      usage: []
    }
  ]);

  const { sandbox, getEl } = createPanelSandbox(payload, NOW);
  await flushMicrotasks();

  assert.equal(sandbox.__xss, undefined, "no script execution allowed");
  const membersRoot = getEl("members");
  assert.equal(membersRoot.children.length, 1);
  const strongs = findNodes(membersRoot.children[0], n => n.tagName === "STRONG");
  assert.equal(strongs[0].textContent, xssName);
  assert.equal(collectText(membersRoot.children[0]).includes("刚刚"), true);
  // Fake element throws on any innerHTML setter; verify zero assignments across tree
  const anyInnerHtml = findNodes(membersRoot, n => n.innerHtmlAssignments > 0);
  assert.equal(anyInnerHtml.length, 0);
});

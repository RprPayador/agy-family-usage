"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

const PANEL_HTML_PATH = path.join(__dirname, "panel.html");
const PANEL_HTML = fs.readFileSync(PANEL_HTML_PATH, "utf8");

// --- PR #68: Online heartbeat fields & decoupled presence/evidence rendering ---
(() => {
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
      name: "左侧越界成员丁",
      online: false,
      lastSeen: NOW - 8 * HOUR, // strictly < first (NOW - 6*HOUR), must remain excluded
      clientState: "evidence",
      usage: []
    },
    {
      name: "右侧实时心跳戊",
      online: true,
      lastSeen: NOW + 10 * MIN, // > last (NOW - 5*MIN), must clamp to rightmost bin without overflowing canvas
      clientState: "evidence",
      usage: []
    },
    {
      name: "仅查看己",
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
  assert.doesNotMatch(trendText, /零消费在线丙|左侧越界成员丁|右侧实时心跳戊|仅查看己/);

  // Color rank: 消费甲 -> --member-0, 消费乙 -> --member-1, 零消费在线丙 -> --member-2, 左侧越界成员丁 -> --member-3, 右侧实时心跳戊 -> --member-4, 仅查看己 -> --member-5
  const hbSvgs = findNodes(trendRoot, n => n.tagName === "SVG" && n.classList.contains("heartbeat-svg"));
  assert.equal(hbSvgs.length, 1, "expected exactly one heartbeat-svg");
  const svgW = Number(hbSvgs[0].getAttribute("width"));
  const rects = findNodes(hbSvgs[0], n => n.tagName === "RECT");
  assert.ok(rects.length > 0, "expected heartbeat rect ticks");

  for (const r of rects) {
    const x = Number(r.getAttribute("x"));
    const w = Number(r.getAttribute("width"));
    assert.ok(w > 0 && w <= 4, `heartbeat rect width ${w} must satisfy 0 < w <= 4`);
    assert.ok(x >= 0 && x + w <= svgW + 0.5, `heartbeat rect [${x}, ${x + w}] must stay within SVG width ${svgW}`);
  }

  const fills = new Set(rects.map(r => r.getAttribute("fill")));
  assert.ok(fills.has("var(--member-2)"), "zero-spend online member with in-range lastSeen must appear in heartbeat-svg with its palette color");
  assert.ok(!fills.has("var(--member-3)"), "member with lastSeen < first must not be drawn in heartbeat-svg");
  assert.ok(fills.has("var(--member-4)"), "online member with real-time lastSeen > last must clamp to rightmost bin and be drawn");
  assert.ok(!fills.has("var(--member-5)"), "viewOnly member must not appear in heartbeat-svg");

  // Verify 右侧实时心跳戊 is placed at the rightmost bin (largest x among all member rects)
  const memberRects = rects.filter(r => r.getAttribute("data-member-idx") !== null);
  const maxX = Math.max(...memberRects.map(r => Number(r.getAttribute("x"))));
  const rightClampedRects = rects.filter(r => r.getAttribute("fill") === "var(--member-4)");
  assert.equal(rightClampedRects.length, 1, "expected one right-clamped heartbeat tick for 右侧实时心跳戊");
  assert.equal(Number(rightClampedRects[0].getAttribute("x")), maxX, "right-clamped heartbeat tick must sit in the rightmost bin");
});

test("zero-spend group with no observations still renders heartbeat-svg for online evidence members and handles empty-grid interactions safely", async () => {
  const payload = {
    local: { server: "https://family.test", state: "sent", scope: { cli: true }, sent: NOW - 60_000, intervalSeconds: 300, version: "0.4.20" },
    report: {
      group: "零消费测试组",
      now: NOW,
      uploadAllowed: true,
      pools: [
        {
          name: "Gemini",
          start: NOW - 6 * HOUR,
          reset: NOW + 162 * HOUR,
          observations: [],
          usageTimeline: []
        }
      ],
      members: [
        {
          name: "在线核验甲",
          you: true,
          online: true,
          lastSeen: NOW - 2 * MIN,
          clientState: "evidence",
          usage: []
        },
        {
          name: "历史过期乙",
          online: false,
          lastSeen: NOW - 12 * HOUR, // < pool.start, must be excluded
          clientState: "offline",
          usage: []
        },
        {
          name: "仅查看丙",
          viewOnly: true,
          online: true,
          lastSeen: NOW - 1 * MIN,
          clientState: "evidence",
          usage: []
        }
      ]
    },
    personal: []
  };

  const { getEl } = createPanelSandbox(payload, NOW);
  await flushMicrotasks();

  const trendRoot = getEl("familyTrend");
  const cards = findNodes(trendRoot, n => n.classList.contains("trend-card"));
  assert.equal(cards.length, 1, "zero-spend group with online evidence member must render .trend-card");
  const hbSvgs = findNodes(trendRoot, n => n.tagName === "SVG" && n.classList.contains("heartbeat-svg"));
  assert.equal(hbSvgs.length, 1, "zero-spend group with online evidence member must render .heartbeat-svg");

  const rects = findNodes(hbSvgs[0], n => n.tagName === "RECT");
  assert.equal(rects.length, 1, "only online in-cycle evidence member should render a heartbeat tick");
  assert.equal(rects[0].getAttribute("fill"), "var(--member-0)");
  const w = Number(rects[0].getAttribute("width"));
  assert.ok(w > 0 && w <= 4, `heartbeat rect width ${w} must satisfy 0 < w <= 4`);

  // Hover & keyboard interactions must not throw when main chart grid is absent
  const hbStage = findNodes(trendRoot, n => n.classList.contains("heartbeat-stage"))[0];
  assert.ok(hbStage, "expected .heartbeat-stage");
  assert.doesNotThrow(() => {
    hbStage.onpointermove({ clientX: Number(rects[0].getAttribute("x")) + 1 });
    hbStage.onkeydown({ key: "Home", preventDefault() {} });
    hbStage.onkeydown({ key: "End", preventDefault() {} });
    hbStage.onkeydown({ key: "Escape", preventDefault() {} });
    hbStage.onpointerleave();
  });
});

test("zero-spend group with single heartbeat timestamp (first === last) maps to center bin without error", async () => {
  const onlyTs = NOW - 3 * MIN;
  const payload = {
    local: { server: "https://family.test", state: "sent", scope: { cli: true }, sent: NOW - 60_000, intervalSeconds: 300, version: "0.4.20" },
    report: {
      group: "单点心跳组",
      now: 0,
      uploadAllowed: true,
      pools: [
        {
          name: "Gemini",
          observations: [],
          usageTimeline: []
        }
      ],
      members: [
        {
          name: "单点在线甲",
          you: true,
          online: true,
          lastSeen: onlyTs,
          clientState: "evidence",
          usage: []
        }
      ]
    },
    personal: []
  };

  const { getEl } = createPanelSandbox(payload, NOW);
  await flushMicrotasks();

  const trendRoot = getEl("familyTrend");
  const hbSvgs = findNodes(trendRoot, n => n.tagName === "SVG" && n.classList.contains("heartbeat-svg"));
  assert.equal(hbSvgs.length, 1, "single-timestamp heartbeat must render .heartbeat-svg");
  const rects = findNodes(hbSvgs[0], n => n.tagName === "RECT");
  assert.equal(rects.length, 1, "expected exactly one centered heartbeat tick");
  const svgW = Number(hbSvgs[0].getAttribute("width"));
  const x = Number(rects[0].getAttribute("x"));
  const w = Number(rects[0].getAttribute("width"));
  assert.ok(w > 0 && w <= 4, `heartbeat rect width ${w} must satisfy 0 < w <= 4`);
  assert.ok(Math.abs((x + w / 2) - svgW / 2) < svgW * 0.15, `single-timestamp tick x=${x} should sit near center of width=${svgW}`);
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

})();

// --- PR #72: Adaptive multi-lane heartbeat strip, alignment & hover/keyboard interaction ---
(() => {
function extractPanelScript(html) {
  const match = html.match(/<script>([\s\S]*?)<\/script>/);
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

function matchesSimpleSelector(el, sel) {
  if (!el || typeof el !== "object" || !el.tagName) return false;
  const s = sel.trim();
  if (s.startsWith(".")) {
    return el.classList.contains(s.slice(1));
  }
  if (s.startsWith("#")) {
    return el.id === s.slice(1);
  }
  if (s.includes(".")) {
    const [tag, cls] = s.split(".");
    return el.tagName.toLowerCase() === tag.toLowerCase() && el.classList.contains(cls);
  }
  return el.tagName.toLowerCase() === s.toLowerCase();
}

function queryAllTree(root, selector) {
  const parts = selector.trim().split(/\s+/);
  const out = [];
  const walk = node => {
    if (!node || typeof node !== "object" || !Array.isArray(node.children)) return;
    for (const child of node.children) {
      if (typeof child !== "object" || !child) continue;
      if (parts.length === 1 && matchesSimpleSelector(child, parts[0])) {
        out.push(child);
      }
      walk(child);
    }
  };
  if (parts.length === 1) {
    walk(root);
    return out;
  }
  let current = [root];
  for (const part of parts) {
    const next = [];
    for (const node of current) {
      for (const found of queryAllTree(node, part)) {
        if (!next.includes(found)) next.push(found);
      }
    }
    current = next;
  }
  return current;
}

function collectText(node) {
  if (node === null || node === undefined) return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (node.children && node.children.length) {
    return (node.textContent || "") + node.children.map(collectText).join("");
  }
  return node.textContent || "";
}

function createElement(tag = "div", id = "", defaultW = 520) {
  const attrs = new Map();
  const listeners = new Map();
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
    tabIndex: -1,
    isConnected: true,
    parentNode: null,
    _defaultW: defaultW,
    _defaultH: 142,
    style: {
      setProperty(k, v) { this[k] = String(v); },
      removeProperty(k) { delete this[k]; }
    },
    dataset: {},
    children: [],
    get firstChild() {
      return this.children.length ? this.children[0] : null;
    },
    get clientWidth() {
      if (this.style.width && String(this.style.width).endsWith("px")) {
        return parseFloat(this.style.width) || this._defaultW;
      }
      return this._defaultW;
    },
    get clientHeight() {
      if (this.style.height && String(this.style.height).endsWith("px")) {
        return parseFloat(this.style.height) || this._defaultH;
      }
      return this._defaultH;
    },
    get offsetWidth() {
      return (this.classList.contains("chart-tip") || this.classList.contains("heartbeat-tip")) ? 176 : this.clientWidth;
    },
    get offsetHeight() {
      return this.clientHeight;
    },
    append(...nodes) {
      for (const child of nodes) {
        if (child === undefined || child === null) continue;
        if (typeof child === "object") child.parentNode = this;
        this.children.push(child);
      }
    },
    prepend(...nodes) {
      for (let i = nodes.length - 1; i >= 0; i--) {
        const child = nodes[i];
        if (child === undefined || child === null) continue;
        if (typeof child === "object") child.parentNode = this;
        this.children.unshift(child);
      }
    },
    remove() {
      if (!this.parentNode) return;
      const idx = this.parentNode.children.indexOf(this);
      if (idx >= 0) this.parentNode.children.splice(idx, 1);
      this.parentNode = null;
    },
    replaceChildren(...nodes) {
      for (const ch of this.children) {
        if (typeof ch === "object" && ch) ch.parentNode = null;
      }
      this.children = [];
      this.textContent = "";
      this.append(...nodes);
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
    click() {
      if (typeof this.onclick === "function") this.onclick({ type: "click", target: this });
    },
    focus() {},
    closest() { return null; },
    querySelector(sel) {
      return queryAllTree(this, sel)[0] || null;
    },
    querySelectorAll(sel) {
      return queryAllTree(this, sel);
    },
    getBoundingClientRect() {
      return {
        left: 0,
        top: 0,
        width: this.clientWidth,
        height: this.clientHeight,
        right: this.clientWidth,
        bottom: this.clientHeight
      };
    }
  };
  el.classList = createClassList(el);
  return el;
}

function loadPanelContext(stageWidth = 520) {
  const elements = new Map();
  const getEl = id => {
    if (!elements.has(id)) elements.set(id, createElement("div", id, stageWidth));
    return elements.get(id);
  };
  const doc = {
    visibilityState: "visible",
    documentElement: { style: {}, clientWidth: 1080 },
    body: { offsetHeight: 800 },
    getElementById: getEl,
    createElement: tag => createElement(tag, "", stageWidth),
    createElementNS: (_ns, tag) => createElement(tag, "", stageWidth),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener() {},
    removeEventListener() {}
  };
  const ctx = {
    console,
    Date,
    Math,
    Number,
    String,
    Array,
    Object,
    Map,
    Set,
    JSON,
    URL,
    Promise,
    Error,
    RegExp,
    Intl,
    document: doc,
    navigator: { clipboard: { writeText: async () => {} } },
    performance: { now: () => 0 },
    location: { protocol: "http:", origin: "http://127.0.0.1:18499", href: "http://127.0.0.1:18499/" },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    ResizeObserver: class { observe() {} unobserve() {} disconnect() {} },
    setTimeout: () => 1,
    clearTimeout() {},
    setInterval: () => 1,
    clearInterval() {},
    requestAnimationFrame: cb => { cb(); return 1; },
    cancelAnimationFrame() {},
    queueMicrotask: fn => Promise.resolve().then(fn),
    fetch: async () => ({ ok: true, status: 200, json: async () => ({}), text: async () => "" }),
    postMessage() {},
    addEventListener() {},
    removeEventListener() {}
  };
  ctx.window = ctx;
  ctx.self = ctx;
  ctx.parent = ctx;
  ctx.globalThis = ctx;

  const script = new vm.Script(extractPanelScript(PANEL_HTML), { filename: "panel.html" });
  script.runInNewContext(ctx);
  return ctx;
}

function buildConcurrentFixture(memberCount, options = {}) {
  const minute = 60_000;
  const hour = 60 * minute;
  const now = Date.parse("2026-12-20T18:00:00+08:00");
  const start = now - 24 * hour;
  const reset = start + 168 * hour;
  const activeSlotAt = start + 6 * hour;
  const idleObsAt = start + 18 * hour;

  const members = [];
  for (let i = 0; i < memberCount; i++) {
    const delta = 1.25 + i * 0.4;
    members.push({
      name: `成员${i + 1}`,
      you: i === 0,
      usage: [{
        pool: "Gemini",
        at: now - 5 * minute,
        input: delta * 0.5,
        output: delta * 0.5,
        cache: 0,
        timelineSource: "buckets",
        timeline: [
          { at: start + 2 * hour, usd: delta * 0.5, deltaUsd: delta * 0.5 },
          { at: activeSlotAt, usd: delta * 1.5, deltaUsd: delta },
          { at: now - 5 * minute, usd: delta * 2.0, deltaUsd: delta * 0.5 }
        ]
      }]
    });
  }

  const observations = [
    { at: start, used: 0, usd: 0 },
    { at: activeSlotAt, used: 18.5, usd: 15.0 },
    { at: idleObsAt, used: 22.0, usd: 18.0 },
    { at: now - 5 * minute, used: 31.2, usd: 25.0 }
  ];

  const pool = {
    name: "Gemini",
    start,
    reset,
    read: now - 5 * minute,
    used: 31.2,
    observations
  };
  const family = {
    group: "多成员测试组",
    now,
    pools: [pool],
    members
  };
  return { family, pool, start, now, activeSlotAt, idleObsAt, ...options };
}

test("computeHeartbeatLayout scales monotonically for 1/4/6/8+ members with positive lane height", () => {
  const ctx = loadPanelContext();
  assert.equal(typeof ctx.computeHeartbeatLayout, "function", "computeHeartbeatLayout must be defined");

  const l0 = ctx.computeHeartbeatLayout(0);
  const l1 = ctx.computeHeartbeatLayout(1);
  const l4 = ctx.computeHeartbeatLayout(4);
  const l6 = ctx.computeHeartbeatLayout(6);
  const l8 = ctx.computeHeartbeatLayout(8);
  const l20 = ctx.computeHeartbeatLayout(20);
  const l50 = ctx.computeHeartbeatLayout(50);

  for (const layout of [l0, l1, l4, l6, l8, l20, l50]) {
    assert.equal(Number.isInteger(layout.stageH), true, `stageH must be integer (got ${layout.stageH})`);
    assert.ok(layout.stageH >= 14, `stageH must be >= 14 (got ${layout.stageH})`);
    assert.ok(layout.obsBandH >= 4, `obsBandH must be >= 4 (got ${layout.obsBandH})`);
  }

  assert.equal(l1.stageH, 20);
  assert.equal(l4.stageH, 40);
  assert.equal(l6.stageH, 56);
  assert.equal(l8.stageH, 72);
  assert.ok(l1.stageH < l4.stageH && l4.stageH < l6.stageH && l6.stageH < l8.stageH, "stageH must grow monotonically for 1, 4, 6, 8 members");

  for (const layout of [l1, l4, l6, l8, l20, l50]) {
    assert.ok(layout.laneH >= 1.5, `laneH must be >= 1.5 for ${layout.memberCount} members (got ${layout.laneH})`);
    const lastLaneBottom = layout.padTop + layout.memberCount * layout.laneH + Math.max(0, layout.memberCount - 1) * layout.laneGap;
    assert.ok(lastLaneBottom <= layout.obsTop + 0.01, `member lanes (${lastLaneBottom}) must not overlap obsBand (${layout.obsTop})`);
  }
});

test("6 and 8 concurrent members render distinct lanes without color collision or negative rect heights", () => {
  for (const memberCount of [1, 4, 6, 8]) {
    const ctx = loadPanelContext(560);
    const { family, pool } = buildConcurrentFixture(memberCount);
    const host = ctx.document.createElement("div");
    const colorMap = ctx.resolveMemberColors(family, new Set([pool.name]));

    ctx.renderFamilyTrendChart(host, family, pool, colorMap);

    const hbStage = host.querySelector(".heartbeat-stage");
    assert.ok(hbStage, `heartbeat-stage should render for ${memberCount} members`);

    const expectedLayout = ctx.computeHeartbeatLayout(memberCount);
    assert.equal(hbStage.style.height, `${expectedLayout.stageH}px`, `stage height should match computeHeartbeatLayout(${memberCount})`);

    const hbSvg = hbStage.querySelector("svg");
    assert.ok(hbSvg, "heartbeat-svg should render");
    assert.equal(hbSvg.getAttribute("height"), String(expectedLayout.stageH));
    assert.equal(hbSvg.getAttribute("viewBox"), `0 0 560 ${expectedLayout.stageH}`);

    const allRects = hbSvg.querySelectorAll("rect");
    assert.ok(allRects.length >= memberCount, `expected at least ${memberCount} rect ticks`);

    const memberRects = allRects.filter(r => r.getAttribute("data-member-idx") !== null);
    const distinctLaneIndices = new Set(memberRects.map(r => r.getAttribute("data-member-idx")));
    assert.equal(distinctLaneIndices.size, memberCount, `all ${memberCount} members must map to distinct lane indices (no 6-color palette collision)`);

    // Verify every single rect has strictly positive height >= 1.5 and width in (0, 4]
    for (const r of allRects) {
      const w = parseFloat(r.getAttribute("width"));
      const h = parseFloat(r.getAttribute("height"));
      assert.ok(w > 0 && w <= 4, `rect width ${w} must satisfy 0 < w <= 4`);
      assert.ok(h >= 1.5, `rect height ${h} must be >= 1.5 (no 0.1px squash or -0.9 negative height)`);
    }

    // Verify concurrent bin at activeSlotAt has all memberCount distinct y-coordinates
    const byX = new Map();
    for (const r of memberRects) {
      const x = r.getAttribute("x");
      if (!byX.has(x)) byX.set(x, []);
      byX.get(x).push(r);
    }
    const maxConcurrentBin = Math.max(...[...byX.values()].map(arr => arr.length));
    assert.equal(maxConcurrentBin, memberCount, `concurrent bin must render all ${memberCount} members simultaneously`);
  }
});

test("heartbeat plotL/plotR aligns with main trend chart padL/padR and uses <line> for tracks and cursor", () => {
  const ctx = loadPanelContext(600);
  const { family, pool } = buildConcurrentFixture(6);
  const host = ctx.document.createElement("div");
  const colorMap = ctx.resolveMemberColors(family, new Set([pool.name]));

  ctx.renderFamilyTrendChart(host, family, pool, colorMap);

  const trendSvg = host.querySelector(".svg-stage svg");
  const hbSvg = host.querySelector(".heartbeat-stage svg");
  assert.ok(trendSvg && hbSvg, "both trend SVG and heartbeat SVG must render");

  const gridLine = trendSvg.querySelector("line.chart-grid");
  assert.ok(gridLine, "trend chart should render horizontal grid line");
  const mainPadL = parseFloat(gridLine.getAttribute("x1"));
  const mainRightX = parseFloat(gridLine.getAttribute("x2"));

  const tracks = hbSvg.querySelectorAll("line.heartbeat-lane-track");
  assert.equal(tracks.length, 6, "should render one <line> lane track per member");
  for (const track of tracks) {
    assert.equal(track.tagName, "LINE");
    assert.ok(Math.abs(parseFloat(track.getAttribute("x1")) - mainPadL) <= 0.2, "track x1 must align with main chart padL");
    assert.ok(Math.abs(parseFloat(track.getAttribute("x2")) - mainRightX) <= 0.2, "track x2 must align with main chart W - padR");
  }

  const cursor = hbSvg.querySelector("line.heartbeat-cursor");
  assert.ok(cursor, "hover/keyboard cursor must be a <line class='heartbeat-cursor'>");
  assert.equal(cursor.tagName, "LINE");

  for (const rect of hbSvg.querySelectorAll("rect")) {
    const w = parseFloat(rect.getAttribute("width"));
    assert.ok(w > 0 && w <= 4, `every <rect> in heartbeat-svg must have width in (0, 4], got ${w}`);
  }
});

test("system observation ticks render in both active and idle bins with high visibility (> 0.3 opacity)", () => {
  const ctx = loadPanelContext(560);
  const { family, pool } = buildConcurrentFixture(4);
  const host = ctx.document.createElement("div");
  const colorMap = ctx.resolveMemberColors(family, new Set([pool.name]));

  ctx.renderFamilyTrendChart(host, family, pool, colorMap);

  const hbSvg = host.querySelector(".heartbeat-stage svg");
  const obsTicks = hbSvg.querySelectorAll("rect.heartbeat-obs-tick");
  assert.ok(obsTicks.length >= 3, `expected observation ticks in active and idle bins, got ${obsTicks.length}`);

  const memberXs = new Set(
    hbSvg.querySelectorAll("rect")
      .filter(r => r.getAttribute("data-member-idx") !== null)
      .map(r => Math.round(parseFloat(r.getAttribute("x"))))
  );

  let hasConcurrentObs = false;
  let hasIdleObs = false;
  for (const tick of obsTicks) {
    const opacity = parseFloat(tick.getAttribute("opacity"));
    const w = parseFloat(tick.getAttribute("width"));
    const h = parseFloat(tick.getAttribute("height"));
    assert.ok(opacity > 0.5, `obs tick opacity ${opacity} must exceed baseline 0.3`);
    assert.ok(w >= 1.2 && w <= 2.4, `obs tick width ${w} must be clamped in [1.2, 2.4]`);
    assert.ok(h >= 3 && h <= 4, `obs tick height ${h} must be within [3, 4]`);

    const roundedX = Math.round(parseFloat(tick.getAttribute("x")));
    if (memberXs.has(roundedX) || memberXs.has(roundedX - 1) || memberXs.has(roundedX + 1)) {
      hasConcurrentObs = true;
    } else {
      hasIdleObs = true;
    }
  }
  assert.equal(hasConcurrentObs, true, "obs tick must also render in bins that have active member ticks");
  assert.equal(hasIdleObs, true, "obs tick must render in idle bins without member activity");
});

test("pointer and keyboard interactions update heartbeat tooltip, ARIA slider, cursor, and main trend readout", () => {
  const ctx = loadPanelContext(560);
  const { family, pool } = buildConcurrentFixture(4);
  const host = ctx.document.createElement("div");
  const colorMap = ctx.resolveMemberColors(family, new Set([pool.name]));

  ctx.renderFamilyTrendChart(host, family, pool, colorMap);

  const hbStage = host.querySelector(".heartbeat-stage");
  const hbTip = hbStage.querySelector(".heartbeat-tip");
  const cursor = hbStage.querySelector("line.heartbeat-cursor");
  const readout = host.querySelector(".trend-readout");
  assert.ok(hbStage && hbTip && cursor && readout);

  assert.equal(hbStage.tabIndex, 0);
  assert.equal(hbStage.getAttribute("role"), "slider");
  assert.equal(hbStage.getAttribute("aria-valuemin"), "1");
  assert.ok(Number(hbStage.getAttribute("aria-valuemax")) >= 40);
  assert.equal(hbTip.hidden, true);
  assert.equal(cursor.getAttribute("opacity"), "0");

  const initialReadout = collectText(readout);

  // Pointer move over an active member tick's x coordinate
  const activeRect = hbStage.querySelectorAll("rect").find(r => r.getAttribute("data-member-idx") === "0");
  assert.ok(activeRect, "should find active member rect");
  const activeX = parseFloat(activeRect.getAttribute("x")) + parseFloat(activeRect.getAttribute("width")) / 2;
  hbStage.onpointermove({ clientX: activeX });
  assert.equal(hbTip.hidden, false, "pointermove must show heartbeat tooltip");
  assert.notEqual(cursor.getAttribute("opacity"), "0", "pointermove must show vertical cursor line");
  assert.ok(Number(hbStage.getAttribute("aria-valuenow")) >= 1);
  assert.ok((hbStage.getAttribute("aria-valuetext") || "").length > 0);
  const activeTipText = collectText(hbTip);
  assert.match(activeTipText, /\d{2}\/\d{2} \d{2}:\d{2}/, "tooltip header should show formatted time range");
  assert.match(activeTipText, /成员\d/, "tooltip should display active member names");
  assert.match(activeTipText, /\+\$/, "tooltip should display member delta USD");

  // Main chart readout should sync to the hovered timestamp
  const syncedReadout = collectText(readout);
  assert.notEqual(syncedReadout, initialReadout, "main trend readout should sync on heartbeat hover");

  // Keyboard navigation: Home -> ArrowRight -> End -> Escape
  let prevented = 0;
  const keyEv = key => ({ key, preventDefault() { prevented++; } });

  hbStage.onkeydown(keyEv("Home"));
  assert.equal(hbStage.getAttribute("aria-valuenow"), "1");
  assert.equal(hbTip.hidden, false);

  hbStage.onkeydown(keyEv("ArrowRight"));
  assert.equal(hbStage.getAttribute("aria-valuenow"), "2");

  hbStage.onkeydown(keyEv("End"));
  assert.equal(hbStage.getAttribute("aria-valuenow"), hbStage.getAttribute("aria-valuemax"));

  hbStage.onkeydown(keyEv("Escape"));
  assert.equal(hbTip.hidden, true, "Escape must hide heartbeat tooltip");
  assert.equal(cursor.getAttribute("opacity"), "0", "Escape must hide vertical cursor line");
  assert.equal(collectText(readout), initialReadout, "Escape must restore main trend readout to latest point");
  assert.ok(prevented >= 4, "keyboard navigation keys should call preventDefault");
});

})();

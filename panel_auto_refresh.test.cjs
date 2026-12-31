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
    append(...nodes) {
      for (const child of nodes) {
        if (child !== undefined && child !== null) this.children.push(child);
      }
    },
    replaceChildren(...nodes) {
      this.children = [];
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

function makeReportPayload(groupName, used = 37.25, nowMs = Date.parse("2026-12-19T16:38:00+08:00")) {
  const minute = 60_000;
  const hour = 60 * minute;
  const start = nowMs - 24 * hour;
  const reset = start + 168 * hour;
  return {
    local: {
      server: "https://family.test",
      state: "sent",
      scope: { cli: true },
      sent: nowMs - 2 * minute,
      intervalSeconds: 300,
      version: "0.4.21",
      autoUpgrade: true
    },
    report: {
      group: groupName,
      now: nowMs,
      uploadAllowed: true,
      pools: [
        { name: "Gemini", start, reset, read: nowMs - 2 * minute, used }
      ],
      members: [
        {
          name: "测试成员",
          you: true,
          usage: [
            { pool: "Gemini", input: 10, output: 12, cache: 2, at: nowMs - 2 * minute, unpriced: 0, incomplete: false }
          ]
        }
      ]
    },
    personal: [
      {
        pool: "Gemini",
        start,
        reset,
        partial: false,
        buckets: [
          { at: nowMs - 5 * minute, model: "gemini-2.5-pro", input: 100, output: 200, cache: 50, requests: 3, usd: 0.01 }
        ]
      }
    ]
  };
}

async function flushMicrotasks(rounds = 8) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
  }
}

function createPanelHarness(options = {}) {
  const {
    initialPayload = makeReportPayload("晴空家庭", 37.25),
    panelToken = "a".repeat(64),
    startTime = Date.parse("2026-12-19T16:38:00+08:00")
  } = options;

  let currentTime = startTime;
  let nextTimerId = 1;
  const timers = new Map();

  function scheduleTimer(fn, delay, repeat) {
    const id = nextTimerId++;
    const ms = Math.max(0, Number(delay) || 0);
    timers.set(id, { id, fn, delay: ms, nextAt: currentTime + ms, repeat });
    return id;
  }

  function clearScheduledTimer(id) {
    timers.delete(id);
  }

  async function advanceTime(ms) {
    const target = currentTime + ms;
    while (true) {
      let earliest = null;
      for (const timer of timers.values()) {
        if (timer.nextAt <= target && (!earliest || timer.nextAt < earliest.nextAt || (timer.nextAt === earliest.nextAt && timer.id < earliest.id))) {
          earliest = timer;
        }
      }
      if (!earliest) break;
      currentTime = earliest.nextAt;
      if (earliest.repeat) {
        earliest.nextAt = currentTime + Math.max(1, earliest.delay);
      } else {
        timers.delete(earliest.id);
      }
      earliest.fn();
      await flushMicrotasks();
    }
    currentTime = target;
    await flushMicrotasks();
  }

  const elements = new Map();
  function getEl(id) {
    if (!elements.has(id)) elements.set(id, createElement("div", id));
    return elements.get(id);
  }

  const windowListeners = new Map();
  const docListeners = new Map();

  function addListener(map, type, fn) {
    if (!map.has(type)) map.set(type, new Set());
    map.get(type).add(fn);
  }
  function removeListener(map, type, fn) {
    map.get(type)?.delete(fn);
  }
  function emitListener(map, type, event = {}) {
    const set = map.get(type);
    if (!set) return;
    for (const fn of [...set]) fn({ type, ...event });
  }

  let visibilityState = "visible";
  const plotEl = createElement("div", "plot");

  const document = {
    get visibilityState() { return visibilityState; },
    documentElement: { style: {}, clientWidth: 1080 },
    body: { offsetHeight: 800 },
    getElementById: getEl,
    createElement: tag => createElement(tag),
    createElementNS: (_ns, tag) => createElement(tag),
    querySelector: sel => (sel === "#dashboard .plot" ? plotEl : null),
    querySelectorAll: () => [],
    addEventListener: (type, fn) => addListener(docListeners, type, fn),
    removeEventListener: (type, fn) => removeListener(docListeners, type, fn)
  };

  const actions = [];
  const pendingCalls = [];
  let currentPayload = initialPayload;
  let customToolHandler = null;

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
        const clonedParams = JSON.parse(JSON.stringify(msg.params));
        actions.push(clonedParams);
        const replyResult = result => {
          emitListener(windowListeners, "message", {
            source: parentObj,
            origin: "https://host.test",
            data: { jsonrpc: "2.0", id: msg.id, result }
          });
        };
        const replyError = error => {
          emitListener(windowListeners, "message", {
            source: parentObj,
            origin: "https://host.test",
            data: { jsonrpc: "2.0", id: msg.id, error }
          });
        };
        if (customToolHandler) {
          customToolHandler({ msg, params: clonedParams, replyResult, replyError, pendingCalls });
          return;
        }
        queueMicrotask(() => {
          replyResult({ structuredContent: currentPayload });
        });
      }
    }
  };

  class FakeDate extends Date {
    constructor(...args) {
      if (args.length === 0) super(currentTime);
      else super(...args);
    }
    static now() {
      return currentTime;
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
    performance: { now: () => currentTime - startTime },
    requestAnimationFrame: fn => scheduleTimer(fn, 16, false),
    cancelAnimationFrame: id => clearScheduledTimer(id),
    setTimeout: (fn, delay) => scheduleTimer(fn, delay, false),
    clearTimeout: id => clearScheduledTimer(id),
    setInterval: (fn, delay) => scheduleTimer(fn, delay, true),
    clearInterval: id => clearScheduledTimer(id),
    addEventListener: (type, fn) => addListener(windowListeners, type, fn),
    removeEventListener: (type, fn) => removeListener(windowListeners, type, fn)
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;

  const script = extractPanelScript(PANEL_HTML, panelToken);
  vm.runInNewContext(script, sandbox, { filename: "panel.html" });

  return {
    sandbox,
    actions,
    pendingCalls,
    getEl,
    setPayload(payload) {
      currentPayload = payload;
    },
    setToolHandler(fn) {
      customToolHandler = fn;
    },
    setVisibility(state) {
      visibilityState = state;
      emitListener(docListeners, "visibilitychange", {});
    },
    emitFocus() {
      emitListener(windowListeners, "focus", {});
    },
    emitPageshow() {
      emitListener(windowListeners, "pageshow", {});
    },
    emitTeardown(id = 9999) {
      emitListener(windowListeners, "message", {
        source: parentObj,
        origin: "https://host.test",
        data: { jsonrpc: "2.0", id, method: "ui/resource-teardown" }
      });
    },
    advanceTime,
    flushMicrotasks,
    get activeTimerCount() {
      return timers.size;
    }
  };
}

const ACTION_CONTROLS = ["refresh", "syncNow", "join", "leaveYes", "autoUpgradeToggle", "checkUpgrade"];

test("visible polling sends tokenless read-only status after one interval and updates DOM", async () => {
  const h = createPanelHarness({
    initialPayload: makeReportPayload("初始家庭", 37.25),
    panelToken: "b".repeat(64)
  });
  await h.flushMicrotasks();

  assert.equal(h.actions.length, 1);
  assert.deepEqual(h.actions[0], { name: "family_panel_action", arguments: { op: "status" } });
  assert.equal(h.getEl("group").textContent, "初始家庭");

  // Advancing less than one polling cycle must not trigger an extra status call.
  await h.advanceTime(59_000);
  assert.equal(h.actions.length, 1);

  // Advancing past one full 60s cycle triggers exactly one silent read-only status call without panelToken.
  h.setPayload(makeReportPayload("轮询更新家庭", 52.0));
  await h.advanceTime(1_000);
  assert.equal(h.actions.length, 2);
  assert.deepEqual(h.actions[1], { name: "family_panel_action", arguments: { op: "status" } });
  assert.equal(Object.hasOwn(h.actions[1].arguments, "panelToken"), false);
  assert.equal(h.getEl("group").textContent, "轮询更新家庭");

  h.emitTeardown();
  await h.flushMicrotasks();
});

test("hidden tab suppresses background polling across multiple intervals", async () => {
  const h = createPanelHarness();
  await h.flushMicrotasks();
  assert.equal(h.actions.length, 1);

  h.setVisibility("hidden");
  await h.advanceTime(180_000);
  assert.equal(h.actions.length, 1, "no polling requests should fire while document is hidden");

  h.emitTeardown();
  await h.flushMicrotasks();
});

test("visibility recovery enforces cooldown throttling and coalesces visibilitychange/focus/pageshow bursts", async () => {
  const h = createPanelHarness({ initialPayload: makeReportPayload("家庭 A") });
  await h.flushMicrotasks();
  assert.equal(h.actions.length, 1);

  // Switch hidden -> visible within the 15s cooldown window: must skip.
  h.setVisibility("hidden");
  await h.advanceTime(5_000);
  h.setVisibility("visible");
  h.emitFocus();
  h.emitPageshow();
  await h.flushMicrotasks();
  assert.equal(h.actions.length, 1, "must skip visibility catch-up inside cooldown window");

  // Switch hidden -> visible after exceeding cooldown window: burst events coalesce into a single status call.
  h.setVisibility("hidden");
  await h.advanceTime(15_000);
  h.setPayload(makeReportPayload("家庭 B"));
  h.setVisibility("visible");
  h.emitFocus();
  h.emitPageshow();
  await h.flushMicrotasks();

  assert.equal(h.actions.length, 2);
  assert.deepEqual(h.actions[1], { name: "family_panel_action", arguments: { op: "status" } });
  assert.equal(Object.hasOwn(h.actions[1].arguments, "panelToken"), false);
  assert.equal(h.getEl("group").textContent, "家庭 B");

  // Immediate follow-up focus/pageshow right after refresh must be throttled.
  h.emitFocus();
  h.emitPageshow();
  await h.flushMicrotasks();
  assert.equal(h.actions.length, 2);

  h.emitTeardown();
  await h.flushMicrotasks();
});

test("dual-lock keeps actionControls enabled during silent refresh and requestGen drops stale background response", async () => {
  const token = "c".repeat(64);
  const h = createPanelHarness({
    initialPayload: makeReportPayload("初始家庭"),
    panelToken: token
  });
  await h.flushMicrotasks();
  assert.equal(h.actions.length, 1);

  // Switch to deferred responder so we can control completion order.
  const deferred = [];
  h.setToolHandler(call => {
    deferred.push(call);
  });

  // Trigger a silent background refresh via polling cycle.
  await h.advanceTime(60_000);
  assert.equal(deferred.length, 1);
  assert.deepEqual(deferred[0].params.arguments, { op: "status" });
  assert.equal(Object.hasOwn(deferred[0].params.arguments, "panelToken"), false);

  // All 6 actionControls must remain enabled while background silent refresh is in flight.
  for (const id of ACTION_CONTROLS) {
    assert.equal(h.getEl(id).disabled, false, `control #${id} must stay enabled during silent refresh`);
  }

  // Trigger foreground sync while silent refresh is still pending.
  h.getEl("syncNow").onclick();
  await h.flushMicrotasks();
  assert.equal(deferred.length, 2, "foreground action must not be blocked by autoRefreshing");
  assert.deepEqual(deferred[1].params.arguments, { op: "sync", panelToken: token });
  for (const id of ACTION_CONTROLS) {
    assert.equal(h.getEl(id).disabled, true, `control #${id} must be disabled during foreground act()`);
  }

  // Foreground sync completes FIRST with newer data.
  deferred[1].replyResult({ structuredContent: makeReportPayload("最新前台同步家庭", 64.5) });
  await h.flushMicrotasks();
  assert.equal(h.getEl("group").textContent, "最新前台同步家庭");
  for (const id of ACTION_CONTROLS) {
    assert.equal(h.getEl(id).disabled, false, `control #${id} must re-enable after foreground act()`);
  }

  // Stale silent background refresh completes LATER with older data: must be discarded via requestGen.
  deferred[0].replyResult({ structuredContent: makeReportPayload("迟到旧轮询家庭", 12.0) });
  await h.flushMicrotasks();
  assert.equal(h.getEl("group").textContent, "最新前台同步家庭", "stale silent refresh must not overwrite newer foreground result");

  h.emitTeardown();
  await h.flushMicrotasks();
});

test("silent refresh communication error and missing data.local preserve rendered report without clearing screen", async () => {
  const h = createPanelHarness({
    initialPayload: makeReportPayload("稳定报表家庭", 41.0)
  });
  await h.flushMicrotasks();
  assert.equal(h.getEl("group").textContent, "稳定报表家庭");
  assert.equal(h.getEl("family").hidden, false);
  assert.equal(h.getEl("personal").hidden, false);
  const stateBeforeError = h.getEl("state").textContent;

  // 1. Communication error during silent refresh.
  h.setToolHandler(call => {
    queueMicrotask(() => call.replyError({ code: -32000, message: "transient network error" }));
  });
  await h.advanceTime(60_000);
  assert.equal(h.actions.length, 2);
  assert.equal(h.getEl("family").hidden, false, "#family must remain visible after silent error");
  assert.equal(h.getEl("personal").hidden, false, "#personal must remain visible after silent error");
  assert.equal(h.getEl("group").textContent, "稳定报表家庭");
  assert.equal(h.getEl("state").textContent, stateBeforeError);

  // 2. Response missing data.local during silent refresh.
  h.setToolHandler(call => {
    queueMicrotask(() => call.replyResult({ structuredContent: {} }));
  });
  await h.advanceTime(60_000);
  assert.equal(h.actions.length, 3);
  assert.equal(h.getEl("family").hidden, false, "#family must remain visible when data.local is missing");
  assert.equal(h.getEl("personal").hidden, false, "#personal must remain visible when data.local is missing");
  assert.equal(h.getEl("group").textContent, "稳定报表家庭");

  // 3. Recovery on next silent refresh succeeds cleanly.
  h.setToolHandler(null);
  h.setPayload(makeReportPayload("恢复后最新家庭", 45.0));
  await h.advanceTime(60_000);
  assert.equal(h.actions.length, 4);
  assert.equal(h.getEl("group").textContent, "恢复后最新家庭");

  h.emitTeardown();
  await h.flushMicrotasks();
});

test("static security & read-only guardrails: no innerHTML and protocol version synced with main.go", () => {
  assert.equal(PANEL_HTML.includes("innerHTML"), false, "panel.html must never use innerHTML");
  const mainGo = fs.readFileSync(path.join(__dirname, "main.go"), "utf8");
  const versionMatch = mainGo.match(/^var\s+version\s*=\s*"([^"]+)"/m);
  assert.ok(versionMatch, 'main.go must declare var version = "..."');
  const expectedVersion = versionMatch[1];
  const initMatch = PANEL_HTML.match(/request\("ui\/initialize",\s*\{\s*appInfo:\s*\{[^}]*version:\s*"([^"]+)"/);
  assert.ok(initMatch, "panel.html must declare appInfo.version in ui/initialize");
  assert.equal(
    initMatch[1],
    expectedVersion,
    `panel.html ui/initialize appInfo.version (${initMatch[1]}) must match main.go version (${expectedVersion})`
  );
});

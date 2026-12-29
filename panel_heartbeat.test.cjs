"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

const PANEL_HTML_PATH = path.join(__dirname, "panel.html");
const PANEL_HTML = fs.readFileSync(PANEL_HTML_PATH, "utf8");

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

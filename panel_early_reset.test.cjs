const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

function loadPanelPureHelpers() {
  const html = fs.readFileSync(path.join(__dirname, "panel.html"), "utf8");
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, "panel.html must contain an inline <script> block");
  const script = scriptMatch[1];

  // Extract pure helper definitions from panel.html without booting DOM/host messaging.
  const startMarker = "function layoutEarlyResetBadges(";
  const endMarker = "const auditNames =";
  const startIdx = script.indexOf(startMarker);
  const endIdx = script.indexOf(endMarker);
  assert.ok(startIdx >= 0 && endIdx > startIdx, "expected helper block markers in panel.html");

  const slice = script.slice(startIdx, endIdx);
  const sandbox = {
    Map,
    Set,
    Array,
    Number,
    Math,
    Date,
    Object,
    String,
    Boolean,
    navigator: { userAgent: "node-test", platform: "linux" },
    document: { documentElement: { style: {} } },
    parent: { postMessage: () => {} },
    addEventListener: () => {},
    make: () => ({ style: {}, append() {} })
  };
  vm.createContext(sandbox);
  vm.runInContext(
    `${slice}\n;globalThis.__exports = { layoutEarlyResetBadges, poolEarlyResetMarkers, hasPoolEarlyReset, resolvePoolCycleScope, reportedPoolAmount, cycleScopeByPool };`,
    sandbox
  );
  return { html, ...sandbox.__exports };
}

test("poolEarlyResetMarkers deduplicates, sorts, filters invalid timestamps, and falls back to earlyResetAt", () => {
  const { poolEarlyResetMarkers, hasPoolEarlyReset } = loadPanelPureHelpers();
  const t1 = Date.parse("2026-12-15T08:00:00Z");
  const t2 = Date.parse("2026-12-17T10:00:00Z");

  assert.deepEqual(
    Array.from(poolEarlyResetMarkers({ earlyResets: [t2, 0, -5, 86400000, t1, t2, "bad", NaN] })),
    [t1, t2]
  );
  assert.deepEqual(
    Array.from(poolEarlyResetMarkers({ earlyResets: [], earlyResetAt: t1 })),
    [t1]
  );
  assert.deepEqual(
    Array.from(poolEarlyResetMarkers({ earlyResetAt: 1000 })),
    []
  );

  assert.equal(hasPoolEarlyReset(null), false);
  assert.equal(hasPoolEarlyReset({ earlyResetCount: 0, earlyResets: [] }), false);
  assert.equal(hasPoolEarlyReset({ earlyResetCount: 1 }), true);
  assert.equal(hasPoolEarlyReset({ earlyResetAt: t1 }), true);
  assert.equal(hasPoolEarlyReset({ earlyResets: [t2] }), true);
});

test("reportedPoolAmount separates post-reset and full-cycle (includePreReset) USD, tokens, and partial flags", () => {
  const { reportedPoolAmount } = loadPanelPureHelpers();
  const family = {
    members: [
      {
        name: "林尘",
        usage: [{
          pool: "Gemini",
          input: 10,
          output: 20,
          cache: 5,
          totalTokens: 1_000_000,
          estimatedTokens: false,
          preReset: { input: 40, output: 50, cache: 10, incomplete: false, unpriced: 0 },
          preResetTokens: 3_500_000,
          preResetEstimatedTokens: true
        }]
      },
      {
        name: "阿澄",
        usage: [{
          pool: "Gemini",
          input: 0,
          output: 0,
          cache: 0,
          preReset: { input: 12, output: 8, cache: 0, inputTokens: 400_000, outputTokens: 100_000, cacheTokens: 50_000, unpriced: 1 }
        }]
      },
      { name: "予安", viewOnly: true, usage: [] }
    ]
  };

  // Post-reset only (used for whole-window valuation & bias checks):
  const post = reportedPoolAmount(family, "Gemini");
  assert.equal(post.amount, 35);
  assert.equal(post.tokens, 1_000_000);
  assert.equal(post.estimatedTokens, false);
  assert.equal(post.partial, true); // 阿澄 has $0 post-reset spend
  assert.equal(post.tracked, 2);
  assert.equal(post.missingMembers, 1);

  // Full-cycle (includePreReset: true):
  const full = reportedPoolAmount(family, "Gemini", { includePreReset: true });
  assert.equal(full.amount, 155); // 35 + 100 + 20
  assert.equal(full.tokens, 5_050_000); // 1_000_000 + 3_500_000 + 550_000
  assert.equal(full.estimatedTokens, true);
  assert.equal(full.partial, true); // preReset.unpriced: 1 propagates partial
  assert.equal(full.tracked, 2);
  assert.equal(full.missingMembers, 0);

  // Clean full-cycle without partial flags:
  const cleanFamily = {
    members: [{
      name: "小林",
      usage: [{
        pool: "Gemini",
        input: 5,
        output: 5,
        cache: 0,
        totalTokens: 200_000,
        preReset: { input: 10, output: 10, cache: 0 },
        preResetTokens: 300_000,
        preResetEstimatedTokens: false
      }]
    }]
  };
  const cleanFull = reportedPoolAmount(cleanFamily, "Gemini", { includePreReset: true });
  assert.equal(cleanFull.amount, 30);
  assert.equal(cleanFull.tokens, 500_000);
  assert.equal(cleanFull.estimatedTokens, false);
  assert.equal(cleanFull.partial, false);
});

test("layoutEarlyResetBadges clamps narrow containers, flips at right edge, and avoids collisions", () => {
  const { layoutEarlyResetBadges } = loadPanelPureHelpers();
  const makeBadge = (width = 110, height = 16) => ({
    offsetWidth: width,
    offsetHeight: height,
    style: {}
  });

  // 1. Narrow container with right-edge marker flips left and clamps inside [4, stageW - bw - 4].
  const narrowBadge = makeBadge(120, 16);
  layoutEarlyResetBadges(220, [{ el: narrowBadge, x: 205 }]);
  const narrowLeft = parseFloat(narrowBadge.style.left);
  assert.ok(narrowLeft >= 4, `expected left >= 4, got ${narrowLeft}`);
  assert.ok(narrowLeft + 120 <= 216, `expected right <= 216, got ${narrowLeft + 120}`);
  assert.equal(narrowBadge.style.top, "2.0px");

  // 2. Dense nearby markers in narrow container stack vertically onto distinct rows without overlapping.
  const b1 = makeBadge(100, 16);
  const b2 = makeBadge(100, 16);
  const b3 = makeBadge(100, 16);
  layoutEarlyResetBadges(180, [
    { el: b2, x: 92 },
    { el: b1, x: 80 },
    { el: b3, x: 98 }
  ]);
  const tops = [b1, b2, b3].map(b => parseFloat(b.style.top));
  assert.equal(new Set(tops).size, 3, `expected 3 distinct stacked rows, got ${tops}`);
  for (const b of [b1, b2, b3]) {
    const left = parseFloat(b.style.left);
    assert.ok(left >= 4 && left + 100 <= 176, `badge out of bounds: left=${left}`);
  }
});

test("panel.html maintains zero innerHTML security invariant", () => {
  const { html } = loadPanelPureHelpers();
  assert.equal(/\.innerHTML\b/.test(html), false, "panel.html must never use innerHTML");
});

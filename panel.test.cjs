const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const path = require("node:path");
const {test} = require("node:test");
const {chromium, webkit} = require("playwright");

const minute = 60_000;
const hour = 60 * minute;
const now = Date.parse("2026-12-19T16:38:00+08:00");
const start = now - 112 * hour - 38 * minute;
const reset = start + 168 * hour;
const local = {server:"https://family.test", state:"sent", scope:{cli:true}, sent:now - 2 * minute, intervalSeconds:300, version:"0.3.4"};
const models = ["gemini-4-neon", "gemini-4-carbon", "claude-opus-5-5", "gemini-4-hydrogen"];
const usage = (pool, input, output, cache) => ({pool, input, output, cache, at:local.sent, unpriced:0, incomplete:false});
const report = {
  group:"晴空家庭", now, uploadAllowed:true,
  pools:[
    {name:"Gemini", reset, read:local.sent, used:37.25},
    {name:"Claude & GPT", reset:reset+12*hour, read:local.sent, used:82.5}
  ],
  members:[
    {name:"小林", you:true, usage:[usage("Gemini", 12.49, 15.81, 1.55), usage("Claude & GPT", 6.33, 5.66, 2)]},
    {name:"阿澄", usage:[usage("Gemini", 7.84, 6.35, 2.12), {...usage("Claude & GPT", 10.52, 3.75, .18), incomplete:true}]},
    {name:"子墨", usage:[usage("Gemini", 3.50, 1.35, 1)]},
    {name:"予安", viewOnly:true, usage:[]}
  ]
};
const bucket = (at, model, input, output, cache, requests) => ({at, model, input, output, cache, requests, usd:(input*2+output*12+cache*.2)/1e6});
const cycle = (buckets, partial=false) => ({pool:"Gemini", start, reset, partial, buckets});

function sample() {
  const personal = [cycle([]), {pool:"Claude & GPT", start:start+12*hour, reset:reset+12*hour, partial:true, buckets:[]}];
  for (let at=start; at<=now; at+=5*minute) {
    const index = (at-start)/(5*minute);
    const pool = index%7 === 0 ? 1 : 0;
    if (at < personal[pool].start || index%288 < 76 || index%11 < 4) continue;
    const count = Math.round((1 + Math.cos(index/9)) * (1 + Math.sin(index/48)) * 3);
    if (count) personal[pool].buckets.push(bucket(at, models[pool ? 2 : index%6 < 3 ? 0 : index%6 < 5 ? 1 : 3], count*712, count*215, count*(index%400+1289), count));
  }
  return {local, report, personal};
}

async function openPanel(context, engine, initial, options = {}) {
  const { useMessagePort = false, panelToken = "" } = options;
  const browser = await (engine === "webkit" ? webkit : chromium).launch({headless:true});
  context.after(() => browser.close());
  const page = await browser.newPage({viewport:{width:1080, height:920}, colorScheme:"light", timezoneId:"Asia/Shanghai", offline:true});
  page.setDefaultTimeout(3500);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("request", request => errors.push(request.url()));
  context.after(() => assert.deepEqual(errors, []));
  await page.setContent(`<style>*{border:0;margin:0}iframe{width:100%;display:block}</style><iframe sandbox="allow-scripts"></iframe>`);
  let html = await fs.readFile(path.join(__dirname, "panel.html"), "utf8");
  if (panelToken) html = html.replace("__AGY_PANEL_TOKEN__", panelToken);
  await page.evaluate(({html, initial, useMessagePort}) => {
    window.data = initial;
    window.nextError = null;
    window.actions = [];
    window.wildcardMessages = [];
    const panel = document.querySelector("iframe");
    let channel = null;
    const handleMessage = (msg, reply) => {
      const {method, params, id} = msg;
      if (method === "ui/notifications/size-changed") panel.height = params.height;
      if (method === "tools/call") actions.push(params);
      if (id == null) return;
      if (method === "ui/initialize") {
        if (useMessagePort) {
          channel = new MessageChannel();
          channel.port1.onmessage = e => handleMessage(e.data, payload => channel.port1.postMessage(payload));
          channel.port1.start();
          panel.contentWindow.postMessage({jsonrpc:"2.0", id, result:{}}, "*", [channel.port2]);
        } else {
          reply({jsonrpc:"2.0", id, result:{}});
        }
        return;
      }
      if (window.nextError) {
        const error = window.nextError;
        window.nextError = null;
        reply({jsonrpc:"2.0", id, error});
        return;
      }
      reply({jsonrpc:"2.0", id, result:{structuredContent:window.data}});
    };
    addEventListener("message", event => {
      window.wildcardMessages.push(event.data);
      handleMessage(event.data, payload => panel.contentWindow.postMessage(payload, "*"));
    });
    panel.srcdoc = html;
  }, {html, initial, useMessagePort});
  const frame = page.frameLocator("iframe");
  const find = selector => frame.locator(selector);
  const button = name => frame.getByRole("button", {name, exact:true});
  const next = data => page.evaluate(data => window.data = data, data);
  const refresh = async data => {
    await next(data);
    await find("#refresh").click();
    await find("#refresh:enabled").waitFor();
  };
  async function capture(name, width, colorScheme) {
    await page.setViewportSize({width, height:920});
    await page.emulateMedia({colorScheme});
    const size = await find("body").evaluate(async body => {
      await document.fonts.ready;
      await new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)));
      return [body.scrollWidth, body.clientWidth];
    });
    assert.equal(size[0], size[1], `${name} at ${width}px fits without horizontal scrolling`);
    assert.deepEqual(errors, []);
    if (process.env.ARTIFACT_DIR) {
      await fs.mkdir(process.env.ARTIFACT_DIR, {recursive:true});
      await page.locator("iframe").screenshot({path:path.join(process.env.ARTIFACT_DIR, `${engine}-${name}.png`)});
    }
  }
  await find("#state").filter({hasNotText:/正在/}).waitFor({state:"attached"});
  return {page, find, button, next, refresh, capture};
}

for (const engine of process.env.BROWSER ? [process.env.BROWSER] : ["chromium", "webkit"]) {
  test(`${engine} personal totals, five-minute buckets, filters and gaps`, async context => {
    const current = now - 3*minute;
    const personal = [cycle([
      bucket(start-1, "old", 8000, 1, 1, 1),
      bucket(start, models[0], 10, 20, 30, 4),
      bucket(now-73*minute, models[0], 11, 21, 31, 5),
      bucket(current, models[0], 12, 22, 32, 6),
      bucket(current, models[1], 13, 23, 33, 7),
      bucket(now+1, "future", 8000, 1, 1, 1),
      bucket(reset, "next", 8000, 1, 1, 1)
    ], true)];
    const data = {local, report, personal};
    const {find, button, refresh, capture} = await openPanel(context, engine, data);
    assert.match(await find("main").innerText(), /我的用量/, "shows personal usage in the panel");
    const totals = () => find("#totals strong").allInnerTexts();
    assert.deepEqual(await totals(), ["258","46","86","126","22"]);
    assert.match(await find("#personal").innerText(), /部分覆盖/);
    await button("1 小时").click();
    assert.deepEqual(await totals(), ["135","25","45","65","13"]);
    const last = find("#bars > :last-child");
    await last.hover();
    const tip = find('[role="tooltip"]');
    await tip.waitFor();
    assert.match(await tip.innerText(), /16:35/);
    for (const exact of ["135","25","45","65","13", models[0], models[1]]) assert.ok((await tip.innerText()).includes(exact));
    await find("#bars > :first-child").hover();
    assert.match(await tip.innerText(), /无记录/);
    await find("#bars").press("End");
    assert.match(await tip.innerText(), /16:35/);
    await find("#bars").press("Escape");
    assert.ok(await tip.isHidden());
    await find("#models button").filter({hasText:models[0]}).click();
    assert.deepEqual(await totals(), ["66","12","22","32","6"]);
    assert.equal(await button("清除模型筛选").innerText(), models[0]);
    await button("请求数").click();
    await refresh(data);
    assert.deepEqual(await totals(), ["66","12","22","32","6"]);
    await button("清除模型筛选").click();
    assert.deepEqual(await totals(), ["135","25","45","65","13"]);
    await button("6 小时").click();
    assert.deepEqual(await totals(), ["198","36","66","96","18"]);
    await refresh({...data, personal:[cycle([personal[0].buckets[1]])]});
    assert.match(await find("#personal").innerText(), /所选时段/);
    await button("本周期").click();
    assert.deepEqual(await totals(), ["60","10","20","30","4"]);
    await capture("sparse", 320, "light");
  });

  test(`${engine} family quotas, pool selection, chart and responsive layouts`, async context => {
    const data = sample();
    const {find, button, capture, refresh} = await openPanel(context, engine, data);
    assert.match(await find("#pools").innerText(), /62.75%/);
    assert.match(await find("#pools").innerText(), /17.5%/);
    assert.match(await find("#members").innerText(), /\$43.84/);
    assert.equal(await find("#familyDashboard").isVisible(), true);
    assert.equal(await find("#memberChart .member-bar").count(), 4);
    assert.match(await find("#memberAudit").innerText(), /可核验|已核验/);
    assert.match(await find("#pools").innerText(), /本期成员合计/);
    assert.match(await find("#members").innerText(), /无需上报/);
    assert.match(await find("header").innerText(), /每 5 分钟自动同步/);
    await capture("desktop", 1080, "light");
    await find("#models button").first().hover();
    assert.ok(await find("#bars .dim").count());
    await find("#group").hover();
    assert.equal(await find("#bars .dim").count(), 0);
    await capture("sidebar", 360, "dark");
    await button("24 小时").click();
    await button("按类型").click();
    await capture("types", 420, "light");
    await find("#bars > :has(i)").first().hover();
    assert.match(await find("#tip").innerText(), /非缓存输入.*输出含思考.*缓存读取/s);
    await button("Gemini").click();
    assert.doesNotMatch(await find("#models").innerText(), /claude/);
    await button("请求数").click();
    await capture("requests", 280, "dark");
    await find("#models button").first().click();
    await capture("filtered", 320, "light");
    await button("清除模型筛选").click();
    await button("全部").click();
    await button("按模型").click();
    await capture("wide", 930, "dark");
    await find("#bars > :has(i)").nth(2).hover();
    await find('[role=tooltip]').waitFor();
    assert.match(await find('[role=tooltip]').innerText(), /Token/);
    await capture("hover", 930, "dark");
    await refresh({local, report, limits:{Gemini:{reset, estimate:100, capacityX:20}}});
    assert.match(await find("#pools").innerText(), /整窗 20×/);
    assert.match(await find("#pools").innerText(), /剩余 12.55×/);
    assert.match(await find("#pools").innerText(), /\$100\.00/);
    assert.match(await find("#pools").innerText(), /\$62\.75/);
    await refresh({local, report, limits:{Gemini:{reset, capacityX:20}}});
    assert.match(await find("#pools").innerText(), /本地估算/);
    assert.match(await find("#pools").innerText(), /\$139\.62/);
    assert.match(await find("#pools").innerText(), /\$87\.61/);
    await refresh({local, report});
    assert.match(await find("#pools").innerText(), /本地估算/);
    await refresh({local, report, limits:{Gemini:{reset:reset-1, estimate:100, capacityX:20}}});
    assert.doesNotMatch(await find(".pool").first().innerText(), /整窗|约余/);
  });

  test(`${engine} estimates complete, partial and model-priced evidence without zero defaults`, async context => {
    const {find, refresh} = await openPanel(context, engine, {local, report});
    const partialReport = {
      ...report,
      pools:[{...report.pools[0], used:50, estimate:0}],
      members:[
        {name:"已计价", usage:[{pool:"Gemini", input:4, output:6, cache:0}]},
        {name:"缺失成员", usage:[]}
      ]
    };
    await refresh({local, report:partialReport});
    assert.match(await find(".pool").first().innerText(), /本地估算/);
    assert.match(await find(".pool").first().innerText(), /部分证据/);
    assert.match(await find(".pool").first().innerText(), /至少 \$20\.00/);

    const modelReport = {
      ...report,
      pools:[{...report.pools[0], used:55, estimate:0}],
      members:[{name:"按模型计价", usage:[{pool:"Gemini", models:[
        {model:"gemini-4-carbon", input:2, output:0, cache:0},
        {model:"gemini-4-neon", input:0, output:9, cache:0}
      ]}]}]
    };
    await refresh({local, report:modelReport});
    assert.match(await find(".pool").first().innerText(), /至少 \$20\.00/);

    const noEvidence = {
      ...report,
      pools:[{...report.pools[0], used:40, estimate:0}],
      members:[{name:"只有百分比", usage:[]}]
    };
    await refresh({local, report:noEvidence, personal:[cycle([])]});
    assert.match(await find(".pool").first().innerText(), /缺少证据/);
    assert.doesNotMatch(await find(".pool").first().innerText(), /\$0\.00|至少/);

    await refresh({local, report:partialReport, limits:{Gemini:{reset, estimate:0, capacityX:0}}});
    assert.match(await find(".pool").first().innerText(), /本地估算/);
    assert.doesNotMatch(await find(".pool").first().innerText(), /整窗 0×|\$0\.00/);
  });

  test(`${engine} pools start independently and honor host theme and read-only membership`, async context => {
    const second = {...cycle([]), pool:"Claude & GPT", start:start+12*hour, reset:reset+12*hour};
    second.buckets = [
      bucket(start, models[2], 9999, 0, 0, 1),
      bucket(second.start, models[2], 2, 3, 4, 2)
    ];
    const data = {
      local:{...local,state:"view-only",scope:{}},
      report:{...report,uploadAllowed:false},
      personal:[cycle([bucket(start, models[0], 1, 2, 3, 1)]),second]
    };
    const {page, find, button, refresh, capture} = await openPanel(context, engine, data);
    assert.match(await find("header").innerText(), /仅查看/);
    const total = () => find("#totals strong").first().innerText();
    assert.equal(await total(), "15");
    await button("Claude & GPT").click();
    assert.equal(await total(), "9");
    await button("Gemini").click();
    assert.equal(await total(), "6");
    await button("全部").click();
    await page.evaluate(() => {
      document.querySelector("iframe").contentWindow.postMessage({
        jsonrpc:"2.0",method:"ui/notifications/host-context-changed",params:{theme:"dark"}
      }, "*");
    });
    await find("html[style*='dark']").waitFor({state:"attached"});
    const expired = {...report.pools[1],reset:now,estimate:90};
    await refresh({...data,report:{...data.report,pools:[expired],members:[{name:"小林",usage:[{...usage("Gemini",0,0,0),unpriced:1}]}]}});
    assert.doesNotMatch(await find("#family").innerText(), /17\.5%|\$90|\$0\.00/);
    await capture("read-only", 390, "light");
  });

  test(`${engine} absent, incomplete and expired data never invent usage`, async context => {
    const {find, refresh, capture} = await openPanel(context, engine, {local, report});
    assert.match(await find("#personal").innerText(), /暂无/);
    assert.equal(await find("#bars > *").count(), 0);
    const missing = {...report, pools:[{name:"Gemini", reset}], members:[
      {name:"<img src=x>", usage:[{pool:"Gemini", at:now, input:9, unpriced:2}]},
      {name:"很长的昵称".repeat(8), usage:null}
    ]};
    await refresh({local, report:missing, personal:[cycle([{at:now, model:"bad", input:1, requests:1}]), {...cycle([]), reset:now}]});
    assert.doesNotMatch(await find("main").innerText(), /NaN|\$0\.00|100%|Invalid Date/);
    assert.equal(await find("#members img").count(), 0);
    assert.equal(await find("#totals strong:visible").count(), 0);
    await capture("empty", 320, "light");
    await refresh({local, report:missing, personal:[{...cycle([bucket(now-5*minute,"previous",1,2,3,4)]),reset:now}]});
    assert.doesNotMatch(await find("main").innerText(), /previous/);
    await refresh({local, reportState:"identity"});
    assert.ok(await find("#setup").isVisible());
    assert.ok(await find("#personal").isHidden());
    assert.ok(await find("#members").isHidden());
  });

  test(`${engine} join starts through the host, refresh is read-only, leave requires consent`, async context => {
    const off = {local:{state:"off"}};
    const {page, find, next, capture} = await openPanel(context, engine, off);
    const invite = "https://family.test/#" + "c".repeat(80);
    await find("#invite").fill(invite);
    assert.equal(await find("#address").innerText(), "服务地址 https://family.test/");
    await capture("join", 360, "light");
    await next(sample());
    await find("#join").click();
    await find("#membership").waitFor();
    assert.equal(await find("#invite").inputValue(), "");
    await find("#refresh").click();
    await find("#leave").click();
    await find("#leaveNo").click();
    assert.ok(await find("#leaveConfirm").isHidden());
    await find("#leave").click();
    await next(off);
    await find("#leaveYes").click();
    await find("#setup").waitFor();
    assert.ok(await find("#personal").isHidden());
    await next({local:{state:"invite"}});
    await find("#invite").fill("invalid");
    await find("#invite").press("Enter");
    await find("#state").filter({hasText:"邀请无效"}).waitFor();
    assert.equal(await find("#invite").inputValue(), "");
    const actions = await page.evaluate(() => window.actions);
    assert.ok(actions.every(action => action.name === "family_panel_action"));
    assert.deepEqual(actions.map(action => action.arguments), [{op:"status"}, {op:"join",invite}, {op:"status"}, {op:"leave",consent:true}, {op:"join",invite:"invalid"}]);
  });

  test(`${engine} renders stacked member area, colored heartbeat, soft limits and 30m timelines cleanly at 380px and wide`, async context => {
    const t0 = start;
    const obs = [0, 8, 16, 28, 36, 42, 42, 48, 55, 62].map((used, i) => ({
      at: t0 + (i < 6 ? i * 3 : (18 + (i - 6) * 3)) * hour,
      used,
      usd: Number((used * 1.45).toFixed(2))
    }));
    const mkTl = (scale) => obs.map((o, i) => ({
      at: o.at,
      usd: Number((o.usd * scale).toFixed(2)),
      deltaUsd: i === 0 ? 0 : Number(((o.usd - obs[i - 1].usd) * scale).toFixed(2)),
      totalTokens: Math.round(o.usd * scale * 1_600_000),
      windowPct: Number((o.used * scale).toFixed(1))
    }));
    const richReport = {
      group: "Ultra 旗舰家庭",
      now,
      uploadAllowed: true,
      pools: [{
        name: "Gemini",
        start: t0,
        reset,
        read: now - 5 * minute,
        used: 62,
        capacityX: 20,
        estimate: 145.0,
        quotaSource: "vps-gcp-agy",
        observations: obs
      }],
      members: [
        {
          name: "林尘", you: true, quotaLimitX: 5, quotaLimitPct: 25,
          usage: [{
            pool: "Gemini", at: now - 2 * minute, input: 16, output: 24, cache: 5,
            totalTokens: 72_000_000, windowPct: 31.0, sharePct: 50.0,
            timelineSource: "buckets", timeline: mkTl(0.5),
            quotaLimitX: 5, quotaLimitPct: 25, quotaLimitUsedPct: 124, overQuotaLimit: true,
            unpriced: 0, incomplete: false
          }]
        },
        {
          name: "苏砚", quotaLimitX: 6, quotaLimitPct: 30,
          usage: [{
            pool: "Gemini", at: now - 2 * minute, input: 10, output: 14, cache: 3,
            totalTokens: 43_000_000, windowPct: 18.6, sharePct: 30.0,
            timelineSource: "buckets", timeline: mkTl(0.3),
            quotaLimitX: 6, quotaLimitPct: 30, quotaLimitUsedPct: 62, overQuotaLimit: false,
            unpriced: 0, incomplete: false
          }]
        },
        {
          name: "周凯",
          usage: [{
            pool: "Gemini", at: now - 2 * minute, input: 6, output: 9, cache: 3,
            totalTokens: 28_000_000, windowPct: 12.4, sharePct: 20.0,
            timelineSource: "buckets", timeline: mkTl(0.2),
            unpriced: 0, incomplete: false
          }]
        }
      ],
      limits: { Gemini: { reset, capacityX: 20, estimate: 145.0 } }
    };
    const {find, capture} = await openPanel(context, engine, {local: {...local, version: "0.4.3"}, report: richReport, personal: sample().personal});
    assert.match(await find("#pools").innerText(), /20× Ultra/);
    assert.match(await find("#pools").innerText(), /\$145\.00/);
    assert.match(await find("#familyTrend").innerText(), /3 人堆叠/);
    assert.match(await find("#familyTrend").innerText(), /成员采样心跳/);
    assert.ok(await find("#familyTrend svg path").count() >= 4);
    assert.ok(await find("#familyTrend .heartbeat-svg rect").count() >= 3);
    assert.match(await find("#members").innerText(), /超限 · 上限 5×/);
    assert.ok(await find("#members .mem-win-limit-mark.over").count() >= 1);
    assert.ok(await find("#members .mem-tl svg path").count() >= 2);
    const assertCrispChartSvgs = async (width, label) => {
      await capture(label, width, "light");
      const stage = find("#familyTrend .svg-stage");
      const box = await stage.boundingBox();
      assert.ok(box && box.width > 180, `${label}: trend stage rendered`);
      await stage.hover({ position: { x: Math.round(box.width * 0.55), y: Math.round(box.height * 0.5) } });
      await find("#familyTrend .chart-tip").waitFor({ state: "visible" });
      const metrics = await find("main").evaluate(root => {
        const svgs = [...root.querySelectorAll("#familyTrend svg, #members .mem-tl svg")];
        return svgs.map(svg => {
          const rect = svg.getBoundingClientRect();
          const vb = (svg.getAttribute("viewBox") || "").trim().split(/\s+/).map(Number);
          const circles = [...svg.querySelectorAll("circle")]
            .filter(c => c.getAttribute("opacity") !== "0")
            .map(c => {
              const r = c.getBoundingClientRect();
              return { w: r.width, h: r.height, ratio: r.height > 0 ? r.width / r.height : 0 };
            });
          const texts = [...svg.querySelectorAll("text")].map(t => {
            const r = t.getBoundingClientRect();
            return { text: t.textContent, left: r.left, right: r.right, svgLeft: rect.left, svgRight: rect.right };
          });
          const hbRects = svg.classList.contains("heartbeat-svg")
            ? [...svg.querySelectorAll("rect")].map(r => r.getBoundingClientRect().width)
            : [];
          return {
            cls: svg.getAttribute("class") || "chart",
            par: svg.getAttribute("preserveAspectRatio"),
            vbW: vb[2], vbH: vb[3],
            rectW: rect.width, rectH: rect.height,
            circles, texts, hbRects
          };
        });
      });
      assert.ok(metrics.length >= 4, `${label}: expected trend, heartbeat, and member timeline SVGs`);
      for (const m of metrics) {
        assert.notEqual(m.par, "none", `${label} ${m.cls}: must not use preserveAspectRatio="none"`);
        assert.ok(Math.abs(m.vbW - m.rectW) <= 2, `${label} ${m.cls}: viewBox width ${m.vbW} matches rendered ${m.rectW}`);
        assert.ok(Math.abs(m.vbH - m.rectH) <= 2, `${label} ${m.cls}: viewBox height ${m.vbH} matches rendered ${m.rectH}`);
        const distortion = Math.abs((m.vbW / m.vbH) / (m.rectW / m.rectH) - 1);
        assert.ok(distortion <= 0.03, `${label} ${m.cls}: aspect distortion ${distortion} <= 3%`);
        for (const c of m.circles) {
          assert.ok(c.ratio >= 0.95 && c.ratio <= 1.05, `${label} ${m.cls}: hover dot is round (w=${c.w}, h=${c.h}, ratio=${c.ratio})`);
        }
        for (const t of m.texts) {
          assert.ok(t.left >= t.svgLeft - 2 && t.right <= t.svgRight + 2, `${label} ${m.cls}: axis text "${t.text}" fits inside SVG bounds`);
        }
        for (const w of m.hbRects) {
          assert.ok(w > 0 && w <= 4, `${label} heartbeat tick width ${w} stays crisp`);
        }
      }
    };
    await assertCrispChartSvgs(1600, "v6-ultrawide-1600-light");
    await assertCrispChartSvgs(380, "v6-sidebar-380-light");
    await assertCrispChartSvgs(1600, "v6-ultrawide-resize-back");
    await capture("v6-sidebar-380-dark", 380, "dark");
    await capture("v6-wide-light", 1040, "light");
  });

  test(`${engine} renders 5h session quota, untriggered pools, and view-only server personal fallback`, async context => {
    const t0 = start;
    const tl = [
      { at: t0, usd: 0, deltaUsd: 0, inputTokens: 0, outputTokens: 0, cacheTokens: 0, totalTokens: 0 },
      { at: t0 + 30 * minute, usd: 12.5, deltaUsd: 12.5, inputTokens: 1_000_000, outputTokens: 200_000, cacheTokens: 20_000_000, totalTokens: 21_200_000 },
      { at: t0 + 60 * minute, usd: 25.0, deltaUsd: 12.5, inputTokens: 2_000_000, outputTokens: 400_000, cacheTokens: 40_000_000, totalTokens: 42_400_000 }
    ];
    const viewOnlyReport = {
      group: "Ultra-Test",
      now,
      uploadAllowed: true,
      pools: [
        {
          name: "Gemini",
          start: t0,
          reset,
          read: now - 2 * minute,
          used: 10.33,
          sessionUsed: 14.92,
          sessionReset: now + 11 * minute,
          capacityX: 20,
          estimate: 1714.53,
          quotaSource: "agy-cli",
          observations: [{ at: t0, used: 0, usd: 0 }, { at: now - 2 * minute, used: 10.33, usd: 25.0 }]
        },
        {
          name: "Claude & GPT",
          used: 0,
          sessionUsed: 0,
          read: now - 2 * minute,
          reset: 0,
          capacityX: 20,
          quotaSource: "agy-cli"
        }
      ],
      members: [
        {
          name: "095", you: true,
          usage: [{
            pool: "Gemini", at: now - 2 * minute, input: 10, output: 8, cache: 7,
            inputTokens: 2_000_000, outputTokens: 400_000, cacheTokens: 40_000_000, totalTokens: 42_400_000,
            windowPct: 1.46, sharePct: 100, timelineSource: "buckets", timeline: tl,
            unpriced: 0, incomplete: false,
            models: [
              { model: "gemini-4-neon", input: 9.5, output: 7.5, cache: 6.8, inputTokens: 1_900_000, outputTokens: 380_000, cacheTokens: 39_000_000, unpriced: 0, incomplete: false },
              { model: "gemini-4-hydrogen", input: 0.5, output: 0.5, cache: 0.2, inputTokens: 100_000, outputTokens: 20_000, cacheTokens: 1_000_000, unpriced: 0, incomplete: false }
            ]
          }]
        }
      ],
      limits: { Gemini: { reset, capacityX: 20, estimate: 1714.53 } }
    };
    const {find} = await openPanel(context, engine, {
      local: { ...local, state: "view-only", scope: { cli: false, desktop: false, gateway: false }, version: "0.4.4" },
      report: viewOnlyReport,
      personal: []
    });
    const poolsText = await find("#pools").innerText();
    assert.match(poolsText, /89\.67%/);
    assert.match(poolsText, /5h 额度.*85\.08%/);
    assert.match(poolsText, /AGY 读数/);
    assert.match(poolsText, /Claude & GPT/);
    assert.match(poolsText, /尚未触发/);
    const personalText = await find("#personal").innerText();
    assert.match(personalText, /来自家庭报表/);
    assert.match(personalText, /42\.4M/);
    assert.match(personalText, /gemini-4-neon/);
    assert.match(personalText, /\$25\.00/);
    assert.doesNotMatch(personalText, /暂无可核验/);
    assert.equal(await find("#bars > *").count(), 2);
  });

  test(`${engine} always shows full-window valuation with restrained bias badges and frontend fallbacks`, async context => {
    const basePool = {
      name: "Gemini",
      start,
      reset,
      read: now - 2 * minute,
      used: 18.824673,
      capacityX: 20,
      quotaSource: "agy-cli"
    };
    const oneMember = [{ name: "小林", you: true, usage: [usage("Gemini", 150.0, 220.0, 28.33)] }];

    // 1. aligned: clean official estimate, zero bias badges
    const {find, refresh, capture} = await openPanel(context, engine, {
      local: { ...local, version: "0.4.12" },
      report: {
        group: "Ultra-Estimate",
        now,
        uploadAllowed: true,
        pools: [{ ...basePool, estimate: 2116.5, estimateBasis: "aligned", estimateBias: "normal", estimateNote: "" }],
        members: oneMember
      },
      personal: []
    });
    const alignedPool = find(".pool").first();
    assert.match(await alignedPool.innerText(), /≈ \$2116\.50/);
    assert.match(await alignedPool.innerText(), /官方对齐/);
    assert.equal(await alignedPool.locator(".est-bias").count(), 0);
    assert.doesNotMatch(await alignedPool.innerText(), /待计价估值|缺少证据/);

    // 2. recovered: concrete dollar amount + low bias badge (server-provided meta)
    await refresh({
      local: { ...local, version: "0.4.12" },
      report: {
        group: "Ultra-Estimate",
        now,
        uploadAllowed: true,
        pools: [{ ...basePool, estimate: 2116.5, reason: "recovered", estimateBasis: "recovered", estimateBias: "low", estimateNote: "可能偏低 · 额度回升" }],
        members: oneMember
      },
      personal: []
    });
    assert.match(await alignedPool.innerText(), /≈ \$2116\.50/);
    assert.equal(await alignedPool.locator('.est-bias[data-bias="low"]').innerText(), "可能偏低 · 额度回升");
    assert.doesNotMatch(await alignedPool.innerText(), /待计价估值|缺少证据/);

    // 3. recovered + stale/waiting: concrete dollar amount + low bias badge mentioning unsynced members
    await refresh({
      local: { ...local, version: "0.4.12" },
      report: {
        group: "Ultra-Estimate",
        now,
        uploadAllowed: true,
        pools: [{ ...basePool, estimate: 2116.5, reason: "recovered", coverage: "partial", issues: ["stale", "waiting"] }],
        members: [...oneMember, { name: "阿澄", usage: [] }]
      },
      personal: []
    });
    assert.match(await alignedPool.innerText(), /≈ \$2116\.50/);
    assert.match(await alignedPool.locator('.est-bias[data-bias="low"]').innerText(), /可能偏低.*额度回升.*成员未同步/);
    assert.doesNotMatch(await alignedPool.innerText(), /待计价估值|缺少证据/);

    // 4. live_total + quotaBehindUsage: high bias badge
    await refresh({
      local: { ...local, version: "0.4.12" },
      report: {
        group: "Ultra-Estimate",
        now,
        uploadAllowed: true,
        pools: [{
          ...basePool,
          used: 20,
          estimate: 2450,
          quotaBehindUsage: true,
          quotaLagSeconds: 720,
          estimateBasis: "live_total",
          estimateBias: "high",
          estimateNote: "可能偏高 · 额度落后于用量"
        }],
        members: [{ name: "小林", you: true, usage: [usage("Gemini", 200, 250, 40)] }]
      },
      personal: []
    });
    assert.match(await alignedPool.innerText(), /≈ \$2450\.00/);
    assert.equal(await alignedPool.locator('.est-bias[data-bias="high"]').innerText(), "可能偏高 · 额度落后于用量");
    await capture("estimate-bias-narrow", 340, "light");

    // 5. cycle_history / prior_cycle / plan_history: uncertain reference badge (including used=0 and waiting used)
    await refresh({
      local: { ...local, version: "0.4.12" },
      report: {
        group: "Ultra-Estimate",
        now,
        uploadAllowed: true,
        pools: [
          { ...basePool, name: "Gemini", used: 10, estimate: 1920, estimateBasis: "cycle_history", estimateBias: "uncertain", estimateNote: "参考估值 · 沿用本周期历史读数" },
          { ...basePool, name: "Claude & GPT", used: 0, estimate: 1850, estimateBasis: "prior_cycle", estimateBias: "uncertain", estimateNote: "参考估值 · 沿用上周期" },
          { name: "GPT", reset, read: now - 2 * minute, estimate: 1700, estimateBasis: "plan_history", estimateBias: "uncertain", estimateNote: "参考估值 · 沿用历史同档估值" }
        ],
        members: oneMember
      },
      personal: []
    });
    const p0 = find(".pool").nth(0);
    const p1 = find(".pool").nth(1);
    const p2 = find(".pool").nth(2);
    assert.match(await p0.innerText(), /≈ \$1920\.00/);
    assert.equal(await p0.locator('.est-bias[data-bias="uncertain"]').innerText(), "参考估值 · 沿用本周期历史读数");
    assert.match(await p1.innerText(), /≈ \$1850\.00/);
    assert.equal(await p1.locator('.est-bias[data-bias="uncertain"]').innerText(), "参考估值 · 沿用上周期");
    assert.match(await p2.innerText(), /≈ \$1700\.00/);
    assert.equal(await p2.locator('.est-bias[data-bias="uncertain"]').innerText(), "参考估值 · 沿用历史同档估值");
    assert.doesNotMatch(await find("#pools").innerText(), /NaN|待计价估值|尚未触发/);

    // 6. Legacy server omitting estimate & estimateNote: pure frontend fallback priorities 2, 3, 4
    await refresh({
      local: { ...local, version: "0.4.12" },
      report: {
        group: "Ultra-Legacy",
        now,
        uploadAllowed: true,
        pools: [
          // Priority 2: used > 0 && atRead > 0 (recovered -> low)
          { ...basePool, name: "Gemini", used: 25, atRead: 420, estimate: 0, reason: "recovered" },
          // Priority 3: used > 0 && totalUSD > 0 + quotaBehindUsage -> high
          { ...basePool, name: "Claude & GPT", used: 20, atRead: 0, estimate: 0, quotaBehindUsage: true },
          // Priority 4: used === 0 but observations has used > 0 && usd > 0 -> cycle_history uncertain
          {
            ...basePool,
            name: "GPT",
            used: 0,
            atRead: 0,
            estimate: 0,
            observations: [
              { at: start + hour, used: 10, usd: 180 },
              { at: start + 2 * hour, used: 25, usd: 475 }
            ]
          }
        ],
        members: [
          { name: "小林", you: true, usage: [usage("Gemini", 200, 200, 50), usage("Claude & GPT", 200, 250, 40)] }
        ]
      },
      personal: []
    });
    assert.match(await p0.innerText(), /\$1680\.00/);
    assert.equal(await p0.locator('.est-bias[data-bias="low"]').innerText(), "可能偏低 · 额度回升");
    assert.match(await p1.innerText(), /\$2450\.00/);
    assert.equal(await p1.locator('.est-bias[data-bias="high"]').innerText(), "可能偏高 · 额度落后于用量");
    assert.match(await p2.innerText(), /\$1900\.00/);
    assert.equal(await p2.locator('.est-bias[data-bias="uncertain"]').innerText(), "参考估值 · 沿用历史读数");
    assert.doesNotMatch(await find("#pools").innerText(), /待计价估值/);
    for (const poolCard of [p0, p1, p2]) {
      assert.doesNotMatch(await poolCard.locator(".pool-stat").nth(1).innerText(), /待计价估值|缺少证据/);
    }

    // 7. All-zero no-data fallback: untriggered vs active-no-evidence, never $0.00 / NaN / 待计价估值
    await refresh({
      local: { ...local, version: "0.4.12" },
      report: {
        group: "Ultra-Empty",
        now,
        uploadAllowed: true,
        pools: [
          { name: "Gemini", used: 0, reset: 0, read: now - 2 * minute, estimate: 0 },
          { name: "Claude & GPT", used: 0, reset, read: now - 2 * minute, estimate: 0, observations: [] }
        ],
        members: [{ name: "小林", you: true, usage: [] }]
      },
      personal: []
    });
    assert.match(await find(".pool").nth(0).innerText(), /尚未触发/);
    assert.match(await find(".pool").nth(1).innerText(), /缺少证据/);
    assert.doesNotMatch(await find("#pools").innerText(), /\$0\.00|NaN|待计价估值/);
  });

  test(`${engine} renders clear Chinese guidance for every quota:* diagnostic state`, async context => {
    const cases = [
      ["quota:no_exe", /未找到 agy\.exe/],
      ["quota:timeout", /超时.*代理|HTTP_PROXY/],
      ["quota:exec_err", /执行 agy usage 失败.*代理|agy login/],
      ["quota:parse_err", /无法解析|状态异常/],
      ["quota:email_mismatch", /Google 账号.*不一致/],
      ["quota:no_reset", /未检测到已激活的共享周额度周期/],
      ["quota:unknown_future", /目前没有可核验的共享周额度读数/]
    ];
    const {find, refresh} = await openPanel(context, engine, {
      local: { ...local, state: cases[0][0], version: "0.4.8" },
      report,
      personal: []
    });
    for (const [state, pattern] of cases) {
      await refresh({ local: { ...local, state, version: "0.4.8" }, report, personal: [] });
      const text = await find("#state").innerText();
      assert.match(text, pattern, `state ${state} shows clear Chinese guidance`);
      assert.doesNotMatch(text, /C:\\|@/, `state ${state} contains zero PII`);
    }
  });

  test(`${engine} surfaces unpriced model names and counts clearly in member cards and model breakdown`, async context => {
    const unpricedReport = {
      group: "Ultra-Unpriced",
      now,
      uploadAllowed: true,
      pools: [{
        name: "Gemini",
        start,
        reset,
        read: now - 2 * minute,
        used: 24.5,
        capacityX: 20,
        estimate: 1200,
        quotaSource: "agy-cli"
      }],
      members: [
        {
          name: "林尘",
          you: true,
          usage: [{
            pool: "Gemini",
            at: now - 2 * minute,
            input: 12.0,
            output: 18.0,
            cache: 2.0,
            inputTokens: 2_500_000,
            outputTokens: 600_000,
            cacheTokens: 10_000_000,
            totalTokens: 13_100_000,
            unpriced: 3,
            incomplete: false,
            models: [
              { model: "gemini-4-neon", input: 12.0, output: 18.0, cache: 2.0, inputTokens: 2_000_000, outputTokens: 500_000, cacheTokens: 10_000_000, unpriced: 0 },
              { model: "gemini-future-x", input: 0, output: 0, cache: 0, inputTokens: 500_000, outputTokens: 100_000, cacheTokens: 0, unpriced: 3 }
            ]
          }]
        },
        {
          name: "旧版成员",
          usage: [{
            pool: "Gemini",
            at: now - 3 * minute,
            input: 2.0,
            output: 3.0,
            cache: 0.5,
            unpriced: 7,
            incomplete: false,
            models: [
              { model: "gemini-4-neon", input: 2.0, output: 3.0, cache: 0.5, unpriced: 0 }
            ]
          }]
        }
      ]
    };
    const {find, capture} = await openPanel(context, engine, {
      local: { ...local, state: "view-only", scope: {}, version: "0.4.18" },
      report: unpricedReport,
      personal: []
    });
    const m0 = find("#members > li").nth(0);
    const m1 = find("#members > li").nth(1);
    assert.match(await m0.innerText(), /未定价 ×3/);
    assert.match(await m0.innerText(), /gemini-future-x ×3/);
    assert.equal(await m0.locator(".tag.warning").getAttribute("title"), "未定价：gemini-future-x ×3");
    assert.match(await m1.innerText(), /未定价 ×7/);
    assert.match(await m1.innerText(), /未上报模型名/);
    assert.equal(await m1.locator(".tag.warning").getAttribute("title"), "未定价 7 笔（未上报模型名）");
    const modelsText = await find("#models").innerText();
    assert.match(modelsText, /gemini-4-neon/);
    assert.match(modelsText, /gemini-future-x/);
    assert.match(modelsText, /未定价 ×3/);
    assert.doesNotMatch(await find("main").innerText(), /\$0\.00|NaN/);
    await capture("unpriced-models", 420, "light");
  });

  test(`${engine} handles early-reset pool start, excludes $0 members from stacked chart, and aligns personal view`, async context => {
    const earlyStart = now - 4 * hour - 30 * minute;
    const earlyReset = now + 53 * hour;
    const obs = [
      { at: earlyStart + 15 * minute, used: 0.4, usd: 8.0 },
      { at: earlyStart + 2 * hour, used: 2.5, usd: 28.5 },
      { at: now - 5 * minute, used: 4.92, usd: 56.56 }
    ];
    const earlyReport = {
      group: "Ultra-EarlyReset",
      now,
      uploadAllowed: true,
      pools: [{
        name: "Gemini",
        start: earlyStart,
        reset: earlyReset,
        read: now - 2 * minute,
        used: 4.92,
        capacityX: 20,
        estimate: 1150.0,
        quotaSource: "agy-cli",
        observations: obs
      }],
      members: [
        {
          name: "095", you: true,
          usage: [{
            pool: "Gemini", at: now - 2 * minute, input: 14.0, output: 19.19, cache: 6.0,
            inputTokens: 6_600_000, outputTokens: 680_000, cacheTokens: 110_000_000, totalTokens: 117_280_000,
            windowPct: 1.77, sharePct: 69.29, timelineSource: "buckets",
            timeline: [
              { at: earlyStart, usd: 0, deltaUsd: 0, totalTokens: 0, windowPct: 0 },
              { at: earlyStart + 2 * hour, usd: 20.0, deltaUsd: 20.0, totalTokens: 60_000_000, windowPct: 0.9 },
              { at: now - 5 * minute, usd: 39.19, deltaUsd: 19.19, totalTokens: 117_280_000, windowPct: 1.77 }
            ],
            models: [
              { model: "gemini-4-neon", input: 10.0, output: 15.19, cache: 5.0, inputTokens: 5_000_000, outputTokens: 500_000, cacheTokens: 90_000_000, unpriced: 0 },
              { model: "gemini-4-helium", input: 4.0, output: 4.0, cache: 1.0, inputTokens: 1_600_000, outputTokens: 180_000, cacheTokens: 20_000_000, unpriced: 0 }
            ],
            unpriced: 0, incomplete: false
          }]
        },
        {
          name: "阿澄",
          usage: [{
            pool: "Gemini", at: now - 2 * minute, input: 6.0, output: 9.37, cache: 2.0,
            totalTokens: 38_000_000, windowPct: 0.78, sharePct: 30.71, timelineSource: "buckets",
            timeline: [
              { at: earlyStart, usd: 0, deltaUsd: 0, totalTokens: 0, windowPct: 0 },
              { at: earlyStart + 2 * hour, usd: 8.5, deltaUsd: 8.5, totalTokens: 18_000_000, windowPct: 0.38 },
              { at: now - 5 * minute, usd: 17.37, deltaUsd: 8.87, totalTokens: 38_000_000, windowPct: 0.78 }
            ],
            unpriced: 0, incomplete: false
          }]
        },
        {
          name: "子墨",
          usage: [{
            pool: "Gemini", at: now - 2 * minute, input: 0, output: 0, cache: 0,
            windowPct: 0, sharePct: 0,
            timeline: [
              { at: earlyStart + 10 * minute, usd: 164.2, totalTokens: 118_000_000, windowPct: 7.4 },
              { at: now - 5 * minute, usd: 164.2, totalTokens: 118_000_000, windowPct: 7.4 }
            ],
            unpriced: 0, incomplete: false
          }]
        },
        { name: "予安", viewOnly: true, usage: [] }
      ],
      limits: { Gemini: { reset: earlyReset, capacityX: 20, estimate: 1150.0 } }
    };
    const earlyPersonal = [{
      pool: "Gemini",
      start: earlyStart,
      reset: earlyReset,
      partial: false,
      buckets: [
        bucket(earlyStart - 30 * minute, "gemini-4-neon", 99999, 9999, 99999, 9),
        bucket(earlyStart + 30 * minute, "gemini-4-neon", 100, 200, 300, 3),
        bucket(now - 20 * minute, "gemini-4-helium", 40, 50, 60, 2)
      ]
    }];

    const {find, button, refresh, capture} = await openPanel(context, engine, {
      local: { ...local, state: "view-only", scope: {}, version: "0.4.19" },
      report: earlyReport,
      personal: earlyPersonal
    });
    const poolsText = await find("#pools").innerText();
    assert.match(poolsText, /12\/19 12:08 → 12\/21 21:38/);
    assert.match(poolsText, /\$56\.56/);

    // Stacked trend must include only the 2 active members (excluding $0 member with stale pre-reset timeline).
    const trendText = await find("#familyTrend").innerText();
    assert.match(trendText, /2 人堆叠/);
    assert.match(trendText, /全组 \$56\.56/);
    assert.doesNotMatch(trendText, /子墨|164\.20|220\.76/);

    // Only the 2 spending members render a mini timeline; $0 member must not render stale $164.20 curve.
    assert.equal(await find("#members .mem-tl").count(), 2);
    assert.match(await find("#members .mem-tl .chart-x-axis").first().innerText(), /12\/19 12:08/);

    // Personal view uses local 5-minute buckets starting at earlyStart and excludes pre-earlyStart bucket.
    assert.ok(await find("#fromReport").isHidden());
    assert.match(await find("#range").innerText(), /12\/19 12:08 – 12\/19 16:38/);
    assert.deepEqual(await find("#totals strong").allInnerTexts(), ["750", "140", "250", "360", "5"]);
    await button("1 小时").click();
    assert.deepEqual(await find("#totals strong").allInnerTexts(), ["150", "40", "50", "60", "2"]);
    await button("本周期").click();
    await capture("early-reset-sidebar", 360, "light");
    await capture("early-reset-wide", 1080, "light");

    // Empty post-reset personal buckets show early-reset range without falling back to pre-reset data.
    await refresh({
      local: { ...local, version: "0.4.20" },
      report: earlyReport,
      personal: [{ pool: "Gemini", start: earlyStart, reset: earlyReset, partial: false, buckets: [] }]
    });
    assert.match(await find("#range").innerText(), /12\/19 12:08 – 12\/19 16:38/);
    assert.match(await find("#personal").innerText(), /本周期暂无可核验的个人用量明细/);
  });

  test(`${engine} keeps rendered report with non-destructive banner on transient offline refresh, while fresh open and auth errors stay strict`, async context => {
    // 1. Fresh open returning offline still shows offline state with family/personal hidden.
    const freshOffline = await openPanel(context, engine, {
      local: { ...local, version: "0.4.20" },
      reportState: "offline",
      personal: []
    });
    assert.equal(await freshOffline.find("#state").innerText(), "家庭服务暂时无法连接。");
    assert.ok(await freshOffline.find("#family").isHidden());
    assert.ok(await freshOffline.find("#personal").isHidden());

    // 2. Valid rendered report -> transient offline refresh preserves rendered data + shows warning banner.
    const validData = sample();
    const {find, refresh, capture} = await openPanel(context, engine, validData);
    assert.ok(await find("#family").isVisible());
    assert.ok(await find("#personal").isVisible());
    assert.match(await find("#pools").innerText(), /62\.75%/);
    assert.match(await find("#members").innerText(), /\$43\.84/);

    await refresh({
      local: { ...local, version: "0.4.20" },
      reportState: "offline",
      personal: []
    });
    assert.ok(await find("#family").isVisible(), "family view must remain visible on transient offline refresh");
    assert.ok(await find("#personal").isVisible(), "personal view must remain visible on transient offline refresh");
    assert.match(await find("#pools").innerText(), /62\.75%/);
    assert.match(await find("#members").innerText(), /\$43\.84/);
    assert.equal(await find("#state.stale-warn").isVisible(), true);
    assert.match(await find("#state").innerText(), /家庭服务暂时无法连接.*保留上次/);
    await capture("transient-offline-sidebar", 360, "light");
    await capture("transient-offline-wide", 1080, "light");

    // 3. Subsequent successful refresh clears the stale warning banner.
    await refresh(validData);
    assert.equal(await find("#state.stale-warn").count(), 0);
    assert.ok(await find("#family").isVisible());

    // 4. Auth revocation ("denied") MUST wipe previously rendered report immediately and show setup.
    await refresh({
      local: { ...local, version: "0.4.20" },
      reportState: "denied",
      personal: []
    });
    assert.ok(await find("#setup").isVisible());
    assert.ok(await find("#family").isHidden());
    assert.ok(await find("#personal").isHidden());
  });

  test(`${engine} allows join, sync, and leave with panelToken in standard opaque-origin sandbox without MessagePort`, async context => {
    const token = "b".repeat(64);
    const off = { local: { state: "off" } };
    const { page, find, next } = await openPanel(context, engine, off, { useMessagePort: false, panelToken: token });
    assert.ok(await find("#setup").isVisible());
    const invite = "https://family.test/#" + "d".repeat(80);
    await next(sample());
    await find("#invite").fill(invite);
    await find("#join").click();
    await find("#membership").waitFor();
    await find("#syncNow").click();
    await find("#syncNow:enabled").waitFor();
    await find("#refresh").click();
    await find("#refresh:enabled").waitFor();
    await find("#leave").click();
    await next(off);
    await find("#leaveYes").click();
    await find("#setup").waitFor();
    const args = await page.evaluate(() => window.actions.map(a => a.arguments));
    assert.deepEqual(args, [
      { op: "status" },
      { op: "join", invite, panelToken: token },
      { op: "sync", panelToken: token },
      { op: "status" },
      { op: "leave", consent: true, panelToken: token }
    ]);
  });

  test(`${engine} locks onto MessagePort when host provides MessageChannel and attaches panelToken to write actions only`, async context => {
    const token = "a".repeat(64);
    const off = { local: { state: "off" } };
    const { page, find, next } = await openPanel(context, engine, off, { useMessagePort: true, panelToken: token });
    const invite = "https://family.test/#" + "e".repeat(80);
    await next(sample());
    await find("#invite").fill(invite);
    await find("#join").click();
    await find("#membership").waitFor();
    await find("#syncNow").click();
    await find("#syncNow:enabled").waitFor();
    await find("#refresh").click();
    await find("#refresh:enabled").waitFor();
    await find("#leave").click();
    await next(off);
    await find("#leaveYes").click();
    await find("#setup").waitFor();
    const args = await page.evaluate(() => window.actions.map(a => a.arguments));
    assert.deepEqual(args, [
      { op: "status" },
      { op: "join", invite, panelToken: token },
      { op: "sync", panelToken: token },
      { op: "status" },
      { op: "leave", consent: true, panelToken: token }
    ]);
    const sentText = JSON.stringify(await page.evaluate(() => window.wildcardMessages));
    assert.ok(!sentText.includes("e".repeat(64)), "invite secret must not use wildcard postMessage when MessagePort is locked");
  });

  test(`${engine} shows clear session-expiry guidance when write action fails with -32001`, async context => {
    const token = "c".repeat(64);
    const { page, find } = await openPanel(context, engine, sample(), { useMessagePort: false, panelToken: token });
    await find("#family").waitFor();
    await page.evaluate(() => {
      window.nextError = { code: -32001, message: "Unauthorized panel action" };
    });
    await find("#syncNow").click();
    await find("#syncNow:enabled").waitFor();
    const stateText = await find("#state").innerText();
    assert.match(stateText, /会话令牌已失效/);
    assert.match(stateText, /重新打开|刷新面板/);
    assert.ok(await find("#family").isVisible(), "existing report should remain visible on -32001");
  });

  test(`${engine} displays server autoUpgrade:false notice, local opt-out toggle, and manual upgrade flow cleanly`, async context => {
    const token = "d".repeat(64);
    const base = sample();

    // 1. Default ON: toggle checked, no disabled badge, button reads "检查更新".
    const { page, find, next, refresh, capture } = await openPanel(context, engine, {
      ...base,
      local: { ...local, version: "0.4.21", autoUpgrade: true, serverAutoUpgrade: true }
    }, { panelToken: token });
    assert.equal(await find("#autoUpgradeToggle").isChecked(), true);
    assert.equal(await find("#autoUpgradeBadge").isHidden(), true);
    assert.equal(await find("#checkUpgrade").innerText(), "检查更新");

    // 2. Server policy autoUpgrade:false via local.serverAutoUpgrade -> clear admin-disabled notice.
    await refresh({
      ...base,
      local: { ...local, version: "0.4.21", autoUpgrade: true, serverAutoUpgrade: false }
    });
    assert.match(await find("#version").innerText(), /已关闭静默自动升级/);
    assert.equal(await find("#autoUpgradeBadge").isVisible(), true);
    assert.match(await find("#autoUpgradeBadge").innerText(), /服务端已关闭静默自动升级/);

    // Manual check when server disabled & omitted update -> clear status without hiding report.
    await next({
      local: { ...local, version: "0.4.21", autoUpgrade: true, serverAutoUpgrade: false, upgradeResult: "server-disabled" },
      personal: []
    });
    await find("#checkUpgrade").click();
    await find("#checkUpgrade:enabled").waitFor();
    assert.match(await find("#state").innerText(), /服务端已关闭静默自动升级/);
    assert.ok(await find("#family").isVisible(), "manual upgrade check must keep rendered report visible");

    // 3. Server policy autoUpgrade:false also honored directly from report.autoUpgrade === false.
    await refresh({
      ...base,
      local: { ...local, version: "0.4.21", autoUpgrade: true },
      report: { ...report, autoUpgrade: false }
    });
    assert.match(await find("#autoUpgradeBadge").innerText(), /服务端已关闭静默自动升级/);

    // 4. Server defaults ON, user turns OFF local silent auto-upgrade switch.
    await refresh({
      ...base,
      local: { ...local, version: "0.4.21", autoUpgrade: true, serverAutoUpgrade: true }
    });
    await next({
      local: { ...local, version: "0.4.21", autoUpgrade: false, serverAutoUpgrade: true, availableUpdate: "0.4.22" },
      personal: []
    });
    await find("#autoUpgradeToggle").uncheck();
    await find("#autoUpgradeToggle:enabled").waitFor();
    assert.equal(await find("#autoUpgradeToggle").isChecked(), false);
    assert.match(await find("#version").innerText(), /已关闭本机静默自动更新/);
    assert.match(await find("#version").innerText(), /发现新版本 0\.4\.22/);
    assert.match(await find("#autoUpgradeBadge").innerText(), /待手动升级 0\.4\.22/);
    assert.equal(await find("#checkUpgrade").innerText(), "立即升级 0.4.22");
    assert.ok(await find("#family").isVisible(), "toggling local switch must preserve rendered report");
    await capture("auto-upgrade-local-off-sidebar", 360, "light");
    await capture("auto-upgrade-local-off-wide", 1080, "dark");

    // 4b. Admin targeted upgrade (manualTarget:true) with local switch OFF shows targeted notice.
    await refresh({
      ...base,
      local: { ...local, version: "0.4.21", autoUpgrade: false, serverAutoUpgrade: false, availableUpdate: "0.4.22", manualTarget: true }
    });
    assert.match(await find("#version").innerText(), /管理员已定向推送 0\.4\.22/);
    assert.equal(await find("#autoUpgradeBadge").isVisible(), true);
    assert.match(await find("#autoUpgradeBadge").innerText(), /管理员定向推送 0\.4\.22（本机已关闭自动更新）/);
    assert.equal(await find("#checkUpgrade").innerText(), "立即升级 0.4.22");

    // 5. Explicit manual upgrade click installs signed update while keeping local switch OFF.
    await next({
      local: { ...local, version: "0.4.21", autoUpgrade: false, serverAutoUpgrade: true, update: "0.4.22", upgradeResult: "installed" },
      personal: []
    });
    await find("#checkUpgrade").click();
    await find("#checkUpgrade:enabled").waitFor();
    assert.match(await find("#state").innerText(), /已下载并安装新版本 0\.4\.22/);
    assert.match(await find("#version").innerText(), /已下载 0\.4\.22/);
    assert.equal(await find("#autoUpgradeToggle").isChecked(), false);

    // 6. Unauthorized (-32001) on toggle reverts checkbox cleanly.
    await page.evaluate(() => {
      window.nextError = { code: -32001, message: "Unauthorized panel action" };
    });
    await find("#autoUpgradeToggle").click();
    await find("#state").filter({ hasText: /会话令牌已失效/ }).waitFor();
    await find("#autoUpgradeToggle:enabled").waitFor();
    assert.equal(await find("#autoUpgradeToggle").isChecked(), false, "failed toggle must revert checkbox");
    assert.match(await find("#state").innerText(), /会话令牌已失效/);

    const actions = await page.evaluate(() => window.actions.map(a => a.arguments));
    assert.deepEqual(actions.filter(a => a.op === "set-auto-upgrade" || a.op === "upgrade"), [
      { op: "upgrade", panelToken: token },
      { op: "set-auto-upgrade", autoUpgrade: false, panelToken: token },
      { op: "upgrade", panelToken: token },
      { op: "set-auto-upgrade", autoUpgrade: true, panelToken: token }
    ]);
  });

  test(`${engine} renders warning/anomaly audit labels, update-failed notice, model-level retained partial flag, and autoUpgrade fallback`, async context => {
    const base = sample();
    const auditAndRetainedReport = {
      ...report,
      pools: [
        { ...report.pools[0], used: 50, estimate: 0, audit: { status: "warning", samples: 4, signals: [{ kind: "gap", detail: "存在未解释消耗" }] } },
        { ...report.pools[1], used: 40, estimate: 0, audit: { status: "anomaly", samples: 2, signals: [] } }
      ],
      members: [
        {
          name: "保留模型成员",
          you: true,
          usage: [{
            pool: "Gemini",
            at: local.sent,
            models: [
              { model: "gemini-4-neon", input: 4, output: 6, cache: 0, retained: true }
            ]
          }]
        }
      ]
    };

    // 1. audit warning/anomaly + update-failed message + model.retained partial evidence + report.autoUpgrade omitted with local.serverAutoUpgrade omitted (defaults ON)
    const { find, refresh, capture } = await openPanel(context, engine, {
      ...base,
      local: { ...local, state: "update-failed", update: "failed", version: "0.4.22" },
      report: auditAndRetainedReport
    });

    const poolsText = await find("#pools").innerText();
    assert.match(poolsText, /反向校验：异常告警 · 4 个样本 · 1 个异常信号/);
    assert.match(poolsText, /反向校验：异常告警 · 2 个样本/);
    assert.doesNotMatch(poolsText, /状态未知/);

    const stateText = await find("#state").innerText();
    assert.ok(stateText.trim().length > 0, "update-failed must render a non-empty state message");
    assert.match(stateText, /插件自动升级失败/);

    // Model-level retained:true on fallback model summation marks partial coverage ("部分证据").
    const firstPoolText = await find(".pool").first().innerText();
    assert.match(firstPoolText, /\$10\.00/);
    assert.match(firstPoolText, /部分证据/);

    // Verify amountFlags & pricedAmount directly on model.retained === true.
    const modelRetainedEval = await find("main").evaluate(() => ({
      flagFalse: amountFlags({ model: "m", input: 1, output: 1, cache: 0 }),
      flagTrue: amountFlags({ model: "m", input: 1, output: 1, cache: 0, retained: true }),
      priced: pricedAmount({ pool: "Gemini", models: [{ model: "m", input: 4, output: 6, cache: 0, retained: true }] })
    }));
    assert.equal(Boolean(modelRetainedEval.flagFalse), false);
    assert.equal(modelRetainedEval.flagTrue, true);
    assert.deepEqual(modelRetainedEval.priced, { amount: 10, partial: true });

    // report.autoUpgrade omitted + local.serverAutoUpgrade omitted -> defaults ON (not misreported as disabled).
    assert.equal(await find("#autoUpgradeBadge").isHidden(), true);
    assert.doesNotMatch(await find("#version").innerText(), /已关闭静默自动升级/);
    await capture("audit-warning-update-failed", 1080, "light");

    // 2. report.autoUpgrade omitted + local.serverAutoUpgrade === false -> safely falls back to server-disabled.
    await refresh({
      ...base,
      local: { ...local, state: "sent", version: "0.4.22", autoUpgrade: true, serverAutoUpgrade: false },
      report: auditAndRetainedReport
    });
    assert.equal(await find("#autoUpgradeBadge").isVisible(), true);
    assert.match(await find("#autoUpgradeBadge").innerText(), /服务端已关闭静默自动升级/);

    // 3. report.autoUpgrade === true takes precedence over stale local.serverAutoUpgrade === false.
    await refresh({
      ...base,
      local: { ...local, state: "sent", version: "0.4.22", autoUpgrade: true, serverAutoUpgrade: false },
      report: { ...auditAndRetainedReport, autoUpgrade: true }
    });
    assert.equal(await find("#autoUpgradeBadge").isHidden(), true);
    assert.doesNotMatch(await find("#version").innerText(), /已关闭静默自动升级/);
  });

  test(`${engine} storage and restart-required never reveal invite setup screen`, async context => {
    const { find, refresh } = await openPanel(context, engine, {
      local: { state: "storage", scope: { cli: false, desktop: false } },
      personal: []
    });
    assert.equal(await find("#setup").isHidden(), true, "storage state must not reveal invite/join form");
    assert.equal(await find("#family").isHidden(), true);
    assert.equal(await find("#personal").isHidden(), true);
    assert.match(await find("#state").innerText(), /无法读取本机授权.*重启 Antigravity/);

    await refresh({
      local: { state: "restart-required", version: "0.4.22", installedVersion: "0.4.23", scope: { cli: false, desktop: false } },
      reportState: "restart-required",
      personal: []
    });
    assert.equal(await find("#setup").isHidden(), true, "restart-required state must not reveal invite/join form");
    assert.equal(await find("#family").isHidden(), true);
    assert.equal(await find("#personal").isHidden(), true);
    assert.match(await find("#state").innerText(), /0\.4\.23.*0\.4\.22.*重启 Antigravity/);
  });

  test(`${engine} renders online evidence members, zero-spend heartbeat ticks, and offline presence across narrow and wide viewports`, async context => {
    const t0 = now - 6 * hour;
    const tReset = t0 + 168 * hour;
    const hbReport = {
      group: "心跳观测家庭",
      now,
      uploadAllowed: true,
      pools: [
        {
          name: "Gemini",
          start: t0,
          reset: tReset,
          read: now - 2 * minute,
          used: 12.4,
          capacityX: 20,
          estimate: 1200.0,
          quotaSource: "agy-cli",
          observations: [
            { at: t0 + 30 * minute, used: 2.1, usd: 15.0 },
            { at: t0 + 3 * hour, used: 7.5, usd: 42.0 },
            { at: now - 2 * minute, used: 12.4, usd: 68.0 }
          ]
        }
      ],
      members: [
        {
          name: "林岚",
          you: true,
          online: true,
          lastSeen: now - 2 * minute,
          clientState: "sent",
          usage: [
            {
              pool: "Gemini",
              at: now - 2 * minute,
              input: 20.0,
              output: 24.0,
              cache: 4.0,
              totalTokens: 52_000_000,
              windowPct: 4.0,
              sharePct: 70.6,
              timelineSource: "buckets",
              timeline: [
                { at: t0 + 30 * minute, usd: 12.0, deltaUsd: 12.0 },
                { at: t0 + 3 * hour, usd: 30.0, deltaUsd: 18.0 },
                { at: now - 2 * minute, usd: 48.0, deltaUsd: 18.0 }
              ]
            }
          ]
        },
        {
          name: "阿澄",
          online: true,
          lastSeen: now - 5 * minute,
          clientState: "sent",
          usage: [
            {
              pool: "Gemini",
              at: now - 5 * minute,
              input: 8.0,
              output: 10.0,
              cache: 2.0,
              totalTokens: 21_000_000,
              windowPct: 1.67,
              sharePct: 29.4,
              timelineSource: "buckets",
              timeline: [
                { at: t0 + 30 * minute, usd: 3.0, deltaUsd: 3.0 },
                { at: t0 + 3 * hour, usd: 12.0, deltaUsd: 9.0 },
                { at: now - 5 * minute, usd: 20.0, deltaUsd: 8.0 }
              ]
            }
          ]
        },
        {
          name: "新成员小雪",
          online: true,
          lastSeen: now - 2 * hour,
          clientState: "evidence",
          usage: []
        },
        {
          name: "零消费待命",
          online: true,
          lastSeen: now - 90 * minute,
          clientState: "sent",
          usage: [{ pool: "Gemini", at: now - 90 * minute, input: 0, output: 0, cache: 0 }]
        },
        {
          name: "离线老周",
          online: false,
          lastSeen: now - 4 * hour,
          clientState: "offline",
          usage: []
        },
        { name: "仅查看管理员", viewOnly: true, usage: [] }
      ]
    };

    const { find, capture } = await openPanel(context, engine, {
      local: { ...local, state: "sent", version: "0.4.22" },
      report: hbReport,
      personal: []
    });

    // Stacked area chart still counts only the 2 spending members.
    const trendText = await find("#familyTrend").innerText();
    assert.match(trendText, /2 人堆叠/);
    assert.doesNotMatch(trendText, /新成员小雪|零消费待命|离线老周|仅查看管理员/);

    // Heartbeat SVG includes ticks for zero-spend / evidence members and keeps every rect crisp (<= 4px).
    const hbCheck = await find("#familyTrend .heartbeat-svg").evaluate(svg => {
      const rects = [...svg.querySelectorAll("rect")];
      return {
        widths: rects.map(r => r.getBoundingClientRect().width),
        fills: [...new Set(rects.map(r => r.getAttribute("fill")))]
      };
    });
    assert.ok(hbCheck.widths.length > 0, "expected heartbeat rects");
    for (const w of hbCheck.widths) {
      assert.ok(w > 0 && w <= 4, `heartbeat rect width ${w} must stay <= 4`);
    }
    assert.ok(hbCheck.fills.includes("var(--member-2)"), "evidence member must render heartbeat tick in its palette color");
    assert.ok(hbCheck.fills.includes("var(--member-3)"), "zero-spend online member must render heartbeat tick in its palette color");

    // Member rows: evidence member shows online dot, relative time, and 在线 · 待核验 (not 本周暂无上报).
    const evRow = find("#members > li").nth(2);
    const evText = await evRow.innerText();
    assert.match(evText, /新成员小雪/);
    assert.match(evText, /2 小时前/);
    assert.match(evText, /在线 · 待核验/);
    assert.doesNotMatch(evText, /本周暂无上报/);
    assert.equal(await evRow.locator(".mem-presence-dot.online").count(), 1);
    assert.match(await evRow.locator(".mem-presence").getAttribute("title"), /\d{2}\/\d{2} \d{2}:\d{2}/);

    // Offline member shows gray offline dot and relative lastSeen time.
    const offRow = find("#members > li").nth(4);
    const offText = await offRow.innerText();
    assert.match(offText, /离线老周/);
    assert.match(offText, /4 小时前/);
    assert.equal(await offRow.locator(".mem-presence-dot.offline").count(), 1);
    assert.match(await offRow.locator(".mem-presence").getAttribute("title"), /\d{2}\/\d{2} \d{2}:\d{2}/);

    await capture("heartbeat-presence-sidebar-380", 380, "light");
    await capture("heartbeat-presence-wide-1080", 1080, "light");
  });

  test(`${engine} renders adaptive 8-member heartbeat lanes aligned with trend chart and supports hover/keyboard tooltip`, async context => {
    const t0 = start;
    const activeSlotAt = t0 + 6 * hour;
    const idleObsAt = t0 + 18 * hour;
    const memberNames = ["陈明", "林雪", "周凯", "苏晴", "赵宇", "许诺", "唐薇", "沈默"];
    const members = memberNames.map((name, idx) => {
      const delta = 1.4 + idx * 0.35;
      return {
        name,
        you: idx === 0,
        usage: [{
          pool: "Gemini",
          at: now - 2 * minute,
          input: delta * 0.6,
          output: delta * 0.4,
          cache: 0.2,
          totalTokens: 12_000_000 + idx * 1_000_000,
          timelineSource: "buckets",
          timeline: [
            { at: t0 + 2 * hour, usd: delta * 0.5, deltaUsd: delta * 0.5 },
            { at: activeSlotAt, usd: delta * 1.6, deltaUsd: delta * 1.1 },
            { at: now - 2 * minute, usd: delta * 2.2, deltaUsd: delta * 0.6 }
          ],
          unpriced: 0,
          incomplete: false
        }]
      };
    });
    const eightMemberReport = {
      group: "8人并发家庭",
      now,
      uploadAllowed: true,
      pools: [{
        name: "Gemini",
        start: t0,
        reset,
        read: now - 2 * minute,
        used: 44.5,
        capacityX: 20,
        estimate: 280.0,
        observations: [
          { at: t0, used: 0, usd: 0 },
          { at: activeSlotAt, used: 22.0, usd: 24.0 },
          { at: idleObsAt, used: 31.0, usd: 32.0 },
          { at: now - 2 * minute, used: 44.5, usd: 48.0 }
        ]
      }],
      members
    };

    const { find, capture } = await openPanel(context, engine, {
      local: { ...local, version: "0.4.23" },
      report: eightMemberReport,
      personal: sample().personal
    });

    const assertHeartbeatAtWidth = async (width, label) => {
      await capture(label, width, "light");
      const stats = await find("main").evaluate(root => {
        const trendSvg = root.querySelector("#familyTrend .svg-stage svg");
        const hbStage = root.querySelector("#familyTrend .heartbeat-stage");
        const hbSvg = hbStage?.querySelector("svg.heartbeat-svg");
        if (!trendSvg || !hbStage || !hbSvg) return null;
        const gridLine = trendSvg.querySelector("line.chart-grid");
        const tracks = [...hbSvg.querySelectorAll("line.heartbeat-lane-track")];
        const rects = [...hbSvg.querySelectorAll("rect")].map(r => {
          const box = r.getBoundingClientRect();
          return {
            w: box.width,
            h: box.height,
            memberIdx: r.getAttribute("data-member-idx"),
            isObs: r.classList.contains("heartbeat-obs-tick"),
            opacity: parseFloat(r.getAttribute("opacity") || "1")
          };
        });
        const vb = (hbSvg.getAttribute("viewBox") || "").trim().split(/\s+/).map(Number);
        const svgRect = hbSvg.getBoundingClientRect();
        return {
          stageH: hbStage.getBoundingClientRect().height,
          vbW: vb[2],
          vbH: vb[3],
          rectW: svgRect.width,
          rectH: svgRect.height,
          mainX1: parseFloat(gridLine.getAttribute("x1")),
          mainX2: parseFloat(gridLine.getAttribute("x2")),
          trackCount: tracks.length,
          trackX1: tracks[0] ? parseFloat(tracks[0].getAttribute("x1")) : -1,
          trackX2: tracks[0] ? parseFloat(tracks[0].getAttribute("x2")) : -1,
          hasCursorLine: Boolean(hbSvg.querySelector("line.heartbeat-cursor")),
          rects
        };
      });
      assert.ok(stats, `${label}: trend and heartbeat SVGs must render`);
      assert.equal(stats.trackCount, 8, `${label}: expected 8 lane tracks`);
      assert.equal(stats.hasCursorLine, true, `${label}: expected <line class="heartbeat-cursor">`);
      assert.ok(stats.stageH >= 70, `${label}: adaptive 8-member stage height (${stats.stageH}) must expand`);
      assert.ok(Math.abs(stats.vbW - stats.rectW) <= 2, `${label}: hb viewBox width matches rendered`);
      assert.ok(Math.abs(stats.vbH - stats.rectH) <= 2, `${label}: hb viewBox height matches rendered`);
      const distortion = Math.abs((stats.vbW / stats.vbH) / (stats.rectW / stats.rectH) - 1);
      assert.ok(distortion <= 0.03, `${label}: hb aspect distortion ${distortion} <= 3%`);
      assert.ok(Math.abs(stats.trackX1 - stats.mainX1) <= 0.5, `${label}: heartbeat plotL aligns with main padL`);
      assert.ok(Math.abs(stats.trackX2 - stats.mainX2) <= 0.5, `${label}: heartbeat plotR aligns with main padR`);

      const distinctLanes = new Set(stats.rects.filter(r => r.memberIdx !== null).map(r => r.memberIdx));
      assert.equal(distinctLanes.size, 8, `${label}: all 8 concurrent members must render in distinct lanes`);
      const obsRects = stats.rects.filter(r => r.isObs);
      assert.ok(obsRects.length >= 3, `${label}: system observation ticks must render`);
      for (const r of obsRects) {
        assert.ok(r.opacity > 0.5, `${label}: obs tick opacity ${r.opacity} must exceed 0.3`);
      }
      for (const r of stats.rects) {
        assert.ok(r.w > 0 && r.w <= 4, `${label}: heartbeat rect width ${r.w} must be in (0, 4]`);
        assert.ok(r.h >= 1.4, `${label}: heartbeat rect height ${r.h} must stay positive and visible`);
      }
    };

    await assertHeartbeatAtWidth(1600, "v7-heartbeat-8m-1600-light");
    await assertHeartbeatAtWidth(380, "v7-heartbeat-8m-380-light");
    await assertHeartbeatAtWidth(1040, "v7-heartbeat-8m-1040-light");

    // Hover over an active member tick and verify tooltip + main readout sync
    const hbStage = find("#familyTrend .heartbeat-stage");
    const hoverTarget = await find("main").evaluate(root => {
      const stage = root.querySelector("#familyTrend .heartbeat-stage");
      const stageBox = stage.getBoundingClientRect();
      const firstMemberTick = stage.querySelector('rect[data-member-idx="0"]');
      const tickBox = firstMemberTick.getBoundingClientRect();
      return {
        x: Math.round(tickBox.left - stageBox.left + tickBox.width / 2),
        y: Math.round(stageBox.height / 2)
      };
    });
    const initialReadout = await find("#familyTrend .trend-readout").innerText();
    await hbStage.hover({ position: hoverTarget });
    const hbTip = find("#familyTrend .heartbeat-tip");
    await hbTip.waitFor({ state: "visible" });
    const tipText = await hbTip.innerText();
    assert.match(tipText, /陈明/, "heartbeat tooltip should list active member");
    assert.match(tipText, /\+\$/, "heartbeat tooltip should show member delta USD");
    const syncedReadout = await find("#familyTrend .trend-readout").innerText();
    assert.notEqual(syncedReadout, initialReadout, "heartbeat hover should sync main trend readout");

    // Keyboard navigation and Escape dismiss
    await hbStage.focus();
    await hbStage.press("Home");
    assert.equal(await hbStage.getAttribute("aria-valuenow"), "1");
    await hbStage.press("ArrowRight");
    assert.equal(await hbStage.getAttribute("aria-valuenow"), "2");
    await hbStage.press("Escape");
    assert.equal(await hbTip.isHidden(), true, "Escape should hide heartbeat tooltip");
  });

  test(`${engine} renders full/post early-reset toggle, markers, preReset merge, and single-point charts`, async context => {
    const cycleStart = now - 96 * hour;
    const earlyAt = now - 24 * hour;
    const earlyReset = cycleStart + 168 * hour;
    const postObsAt = now - 15 * minute;

    const fullEarlyReport = {
      group: "Ultra-FullEarlyReset",
      now,
      uploadAllowed: true,
      pools: [{
        name: "Gemini",
        start: earlyAt,
        cycleStart,
        reset: earlyReset,
        read: now - 2 * minute,
        used: 6.4,
        capacityX: 20,
        estimate: 1200.0,
        quotaSource: "agy-cli",
        earlyResetCount: 1,
        earlyResetAt: earlyAt,
        earlyResets: [earlyAt],
        // Post-reset has ONLY 1 observation to verify single-point centered rendering!
        observations: [
          { at: postObsAt, used: 6.4, usd: 15.0 }
        ],
        cycleObservations: [
          { at: cycleStart + 12 * hour, used: 22.0, usd: 60.0 },
          { at: earlyAt - 2 * hour, used: 58.0, usd: 140.0 },
          { at: postObsAt, used: 6.4, usd: 155.0 }
        ],
        usageTimeline: [
          { at: postObsAt, usd: 15.0, deltaUsd: 15.0, totalTokens: 1_500_000 }
        ],
        cycleUsageTimeline: [
          { at: cycleStart + 12 * hour, usd: 60.0, deltaUsd: 60.0, totalTokens: 6_000_000 },
          { at: earlyAt - 2 * hour, usd: 140.0, deltaUsd: 80.0, totalTokens: 14_000_000 },
          { at: postObsAt, usd: 155.0, deltaUsd: 15.0, totalTokens: 15_500_000 }
        ]
      }],
      members: [
        {
          name: "林尘",
          you: true,
          usage: [{
            pool: "Gemini",
            at: now - 2 * minute,
            input: 6.0,
            output: 7.0,
            cache: 2.0,
            totalTokens: 1_500_000,
            windowPct: 1.25,
            sharePct: 100.0,
            unpriced: 2,
            incomplete: false,
            overlap: false,
            retained: false,
            models: [
              { model: "gemini-4-neon", input: 6.0, output: 7.0, cache: 2.0, unpriced: 0 },
              { model: "gemini-future-a", input: 0, output: 0, cache: 0, unpriced: 2 }
            ],
            // Single post-reset timeline point
            timelineSource: "buckets",
            timeline: [
              { at: postObsAt, usd: 15.0, deltaUsd: 15.0, totalTokens: 1_500_000, windowPct: 1.25 }
            ],
            preReset: {
              input: 60.0,
              output: 20.0,
              cache: 20.0,
              unpriced: 3,
              incomplete: true,
              overlap: true,
              retained: true,
              models: [
                { model: "gemini-future-a", input: 0, output: 0, cache: 0, unpriced: 1 },
                { model: "gemini-future-b", input: 0, output: 0, cache: 0, unpriced: 2 }
              ]
            },
            preResetTokens: 8_500_000,
            preResetEstimatedTokens: true,
            cycleTimeline: [
              { at: cycleStart + 12 * hour, usd: 45.0, deltaUsd: 45.0, totalTokens: 4_000_000, windowPct: 3.75 },
              { at: earlyAt - 2 * hour, usd: 100.0, deltaUsd: 55.0, totalTokens: 8_500_000, windowPct: 8.33 },
              { at: postObsAt, usd: 115.0, deltaUsd: 15.0, totalTokens: 10_000_000, windowPct: 1.25 }
            ]
          }]
        },
        {
          name: "阿澄",
          usage: [{
            pool: "Gemini",
            at: now - 2 * minute,
            input: 0,
            output: 0,
            cache: 0,
            totalTokens: 0,
            preReset: { input: 20.0, output: 15.0, cache: 5.0 },
            preResetTokens: 4_000_000,
            cycleTimeline: [
              { at: cycleStart + 12 * hour, usd: 15.0, deltaUsd: 15.0, totalTokens: 1_500_000 },
              { at: earlyAt - 2 * hour, usd: 40.0, deltaUsd: 25.0, totalTokens: 4_000_000 }
            ]
          }]
        }
      ]
    };

    const { page, find, button, capture } = await openPanel(context, engine, {
      local: { ...local, version: "0.4.23" },
      report: fullEarlyReport,
      personal: []
    });

    // 1. Default view is 全周期: pool card shows merged total ($155.00, ≈ 14M tokens) and cycleStart range.
    const poolText = await find("#pools").innerText();
    assert.match(poolText, /\$155\.00/);
    assert.match(poolText, /≈ 14M tokens/);
    assert.match(poolText, /12\/15 16:38 → 12\/22 16:38/);
    // Valuation remains official $1200.00 (not inflated by preReset).
    assert.match(poolText, /\$1200\.00/);

    // 2. Trend chart defaults to 全周期 with early-reset line + badge.
    assert.equal(await button("全周期").getAttribute("aria-pressed"), "true");
    assert.equal(await button("仅重置后").getAttribute("aria-pressed"), "false");
    assert.equal(await find("#familyTrend .early-reset-line").count(), 1);
    assert.equal(await find("#familyTrend .early-reset-badge").count(), 1);
    assert.match(await find("#familyTrend .early-reset-badge").innerText(), /官方提前重置/);
    assert.match(await find("#familyTrend").innerText(), /2 人堆叠/);

    // 3. Member bars & member cards merge preReset USD, tokens, unpriced counts/models, anomaly badges, and .mem-win-fill segments.
    const chartText = await find("#memberChart").innerText();
    assert.match(chartText, /\$115\.00/);
    assert.match(chartText, /\$40\.00/);
    const m0 = find("#members > li").nth(0);
    const m0Text = await m0.innerText();
    assert.match(m0Text, /\$115\.00/);
    assert.match(m0Text, /≈ 10M tokens/);
    assert.match(m0Text, /未定价 ×5/);
    assert.match(m0Text, /部分覆盖/);
    assert.match(m0Text, /可能重叠/);
    assert.match(m0Text, /保留较高记录/);
    const unpricedTag = m0.locator(".mem-ident .tag.warning", { hasText: "未定价 ×5" });
    assert.equal(await unpricedTag.getAttribute("title"), "未定价：gemini-future-a ×3、gemini-future-b ×2");

    // .mem-win-fill segments reflect merged input=66, output=27, cache=22 (total=115 => input ~57.39%).
    const fullSegWidths = await m0.locator(".mem-win-fill > i").evaluateAll(els => els.map(el => parseFloat(el.style.width)));
    assert.equal(fullSegWidths.length, 3);
    assert.ok(fullSegWidths[0] > 55 && fullSegWidths[0] < 60, `expected merged input % ~57.4%, got ${fullSegWidths}`);

    // Member mini timeline renders early-reset line & badge in full mode.
    assert.equal(await m0.locator(".mem-tl .early-reset-line").count(), 1);
    assert.equal(await m0.locator(".mem-tl .early-reset-badge").count(), 1);

    await capture("early-reset-full-wide", 1080, "light");
    await capture("early-reset-full-narrow", 360, "light");

    // 4. Switch to 仅重置后: trend, memberChart, member cards, .mem-win-fill, and single-point charts update synchronously.
    await button("仅重置后").click();
    assert.equal(await button("全周期").getAttribute("aria-pressed"), "false");
    assert.equal(await button("仅重置后").getAttribute("aria-pressed"), "true");

    // No early-reset markers in post mode.
    assert.equal(await find("#familyTrend .early-reset-line").count(), 0);
    assert.equal(await find("#familyTrend .early-reset-badge").count(), 0);
    assert.equal(await find("#members .mem-tl .early-reset-line").count(), 0);

    // Single-point trend chart renders centered circle and single centered X-axis tick.
    assert.equal(await find("#familyTrend .chart-x-axis > span").count(), 1);
    assert.ok((await find("#familyTrend .svg-stage svg circle").count()) >= 1);

    // Member bars & member card drop preReset numbers/anomalies and update .mem-win-fill (input=6/15=40%).
    const postChartText = await find("#memberChart").innerText();
    assert.match(postChartText, /\$15\.00/);
    assert.doesNotMatch(postChartText, /\$115\.00|\$40\.00/);

    const m0Post = find("#members > li").nth(0);
    const m0PostText = await m0Post.innerText();
    assert.match(m0PostText, /\$15\.00/);
    assert.match(m0PostText, /1\.5M tokens/);
    assert.match(m0PostText, /未定价 ×2/);
    assert.doesNotMatch(m0PostText, /可能重叠|保留较高记录/);
    const postSegWidths = await m0Post.locator(".mem-win-fill > i").evaluateAll(els => els.map(el => parseFloat(el.style.width)));
    assert.ok(Math.abs(postSegWidths[0] - 40) < 0.5, `expected post-reset input % 40%, got ${postSegWidths}`);

    // Single-point member mini timeline still renders with circle marker.
    assert.equal(await m0Post.locator(".mem-tl").count(), 1);
    assert.ok((await m0Post.locator(".mem-tl svg circle").count()) >= 1);

    // window.actions protocol contract remains intact (initial status only).
    const actions = await page.evaluate(() => window.actions);
    assert.equal(actions.length, 1);
    assert.equal(actions[0].arguments.op, "status");

    await capture("early-reset-post-wide", 1080, "light");
    await capture("early-reset-post-narrow", 360, "light");
  });
}

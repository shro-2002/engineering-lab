// engineering-lab dashboard. No dependencies. Untrusted strings are only ever set via textContent
// or SVG attributes; innerHTML is never used (see tests/test_dashboard.py).
"use strict";

const SVG_NS = "http://www.w3.org/2000/svg";
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
const CHART = { width: 360, height: 150, left: 44, right: 10, top: 10, bottom: 24 };

function el(tag, attrs = {}, text) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  if (text !== undefined) node.textContent = text;
  return node;
}

function svgEl(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, String(value));
  return node;
}

const pct = (v) => (v === null || v === undefined ? "no data" : `${(v * 100).toFixed(1)}%`);
const ms = (v) => (v === null || v === undefined ? "no data" : `${Math.round(v)} ms`);

async function loadJson(path) {
  const response = await fetch(path, { cache: "no-store" });
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return response.json();
}

function ciCell(conclusion, hasWorkflows) {
  if (!conclusion) return el("span", { class: "status" }, hasWorkflows ? "no runs" : "no CI");
  const cls = conclusion === "success" ? "good" : conclusion === "failure" ? "critical" : "warning";
  return el("span", { class: `status ${cls}` }, conclusion);
}

function severityCell(vulns) {
  const wrap = el("div", { class: "sev" });
  if (!vulns || !vulns.scanned_packages) {
    wrap.append(el("span", { class: "muted" }, vulns ? "nothing pinned to scan" : "no data"));
    return wrap;
  }
  const counts = vulns.by_severity || {};
  const total = SEVERITIES.reduce((sum, s) => sum + (counts[s] || 0), 0);
  if (!total) {
    wrap.append(el("span", { class: "status good" }, "0 advisories"));
    return wrap;
  }
  const bar = el("div", { class: "sev-bar", role: "img",
    "aria-label": SEVERITIES.map((s) => `${counts[s] || 0} ${s.toLowerCase()}`).join(", ") });
  for (const s of SEVERITIES) {
    if (!counts[s]) continue;
    const segment = el("span", { class: s, title: `${counts[s]} ${s}` });
    segment.style.flex = String(counts[s]); // CSSOM write: allowed under style-src 'self'
    bar.append(segment);
  }
  const label = SEVERITIES.filter((s) => counts[s]).map((s) => `${counts[s]} ${s[0]}`).join(" · ");
  wrap.append(bar, el("span", { class: "sev-label" }, label));
  return wrap;
}

function testsCell(tests) {
  if (!tests) return el("span", { class: "muted" }, "not allowlisted");
  if (!["passed", "failed"].includes(tests.status)) return el("span", { class: "status warning" }, tests.status);
  const cls = tests.status === "passed" ? "good" : "critical";
  return el("span", { class: `status ${cls}` }, `${tests.passed}/${tests.tests} · ${tests.duration_s}s`);
}

function renderRegressions(regressions, insufficientCount) {
  const list = document.getElementById("regressions");
  list.replaceChildren();
  if (!regressions.length) {
    const item = el("li", { class: "none" });
    item.append(el("strong", {}, "None detected"),
      el("span", { class: "muted" }, `${insufficientCount} metric(s) still lack enough history to judge.`));
    list.append(item);
    return;
  }
  for (const r of regressions) {
    const item = el("li", { class: r.severity });
    item.append(el("strong", {}, `${r.repo}: ${r.metric}`),
      el("span", {}, `${r.detail}: ${r.baseline} → ${r.current}`));
    list.append(item);
  }
}

function renderTable(trends, latest, onSelect) {
  const body = document.querySelector("#repos tbody");
  body.replaceChildren();
  const byRepo = Object.fromEntries((latest.repos || []).map((r) => [r.repo, r]));
  const names = Object.keys(trends.repos).sort((a, b) => a.localeCompare(b, "en", { sensitivity: "base" }));
  for (const repo of names) {
    const w = trends.repos[repo].windows;
    const obs = byRepo[repo] || {};
    const row = el("tr", { "data-repo": repo, "aria-selected": "false" });
    const button = el("button", { class: "repo-btn", type: "button" }, repo);
    button.addEventListener("click", () => onSelect(repo));
    const name = el("td");
    name.append(button);
    const ci = el("td");
    ci.append(ciCell(obs.ci && obs.ci.conclusion, obs.ci && obs.ci.has_workflows));
    const hasDeploy = obs.deployment && obs.deployment.url;
    const avail = hasDeploy ? [w["7"], w["30"], w["90"]].map((x) => pct(x.availability)).join(" / ") : "no deployment";
    const sev = el("td");
    sev.append(severityCell(obs.vulnerabilities));
    const tests = el("td", { class: "num" });
    tests.append(testsCell(obs.tests));
    const health = obs.health || {};
    row.append(name, ci, el("td", { class: "num" }, avail),
      el("td", { class: "num" }, hasDeploy ? ms(w["7"].latency_p50_ms) : "–"), sev, tests,
      el("td", { class: "num" }, health.community_score === undefined ? "no data" : `${health.community_score}%`));
    body.append(row);
  }
}

function dateRange(endIso, days) {
  const end = new Date(`${endIso}T00:00:00Z`);
  return Array.from({ length: days }, (_, i) => {
    const d = new Date(end);
    d.setUTCDate(end.getUTCDate() - (days - 1 - i));
    return d.toISOString().slice(0, 10);
  });
}

function showTooltip(event, text) {
  const tip = document.getElementById("tooltip");
  tip.textContent = text;
  tip.hidden = false;
  tip.style.left = `${Math.min(event.clientX + 12, window.innerWidth - 270)}px`;
  tip.style.top = `${event.clientY + 12}px`;
}

function hideTooltip() {
  document.getElementById("tooltip").hidden = true;
}

function chart({ title, subtitle, dates, values, format, kind, max, failedDates = new Set() }) {
  const fig = el("figure");
  const cap = el("figcaption", {}, title);
  cap.append(el("small", {}, subtitle));
  fig.append(cap);
  const { width, height, left, right, top, bottom } = CHART;
  const svg = svgEl("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": `${title}. ${subtitle}` });
  const known = values.filter((v) => v !== null && v !== undefined);
  const yMax = max ?? Math.max(1, ...known) * 1.1;
  const plotW = width - left - right;
  const plotH = height - top - bottom;
  const x = (i) => left + (dates.length === 1 ? plotW / 2 : (i / (dates.length - 1)) * plotW);
  const y = (v) => top + plotH - (v / yMax) * plotH;
  for (const tick of [0, yMax / 2, yMax]) {
    svg.append(svgEl("line", { class: "gridline", x1: left, x2: width - right, y1: y(tick), y2: y(tick) }));
    const label = svgEl("text", { x: left - 6, y: y(tick) + 4, "text-anchor": "end" });
    label.textContent = format(tick, true);
    svg.append(label);
  }
  [0, dates.length - 1].forEach((i) => {
    const t = svgEl("text", { x: x(i), y: height - 6, "text-anchor": i ? "end" : "start" });
    t.textContent = dates[i].slice(5);
    svg.append(t);
  });
  if (kind === "bar") {
    const barW = Math.min(18, Math.max(2, plotW / dates.length - 2));
    values.forEach((v, i) => {
      if (v === null || v === undefined) return;
      svg.append(svgEl("rect", { class: failedDates.has(dates[i]) ? "bar failed" : "bar", x: x(i) - barW / 2,
        y: y(v), width: barW, height: Math.max(1, y(0) - y(v)), rx: Math.min(2, barW / 2) }));
    });
  } else {
    let segment = [];
    const flush = () => {
      if (segment.length > 1) svg.append(svgEl("path", { class: "line", d: `M${segment.join("L")}` }));
      segment = [];
    };
    values.forEach((v, i) => {
      if (v === null || v === undefined) return flush();
      segment.push(`${x(i).toFixed(1)},${y(v).toFixed(1)}`);
      svg.append(svgEl("circle", { class: "dot", cx: x(i), cy: y(v), r: known.length < 15 ? 4 : 2 }));
    });
    flush();
  }
  const cross = svgEl("line", { class: "crosshair", y1: top, y2: top + plotH, visibility: "hidden" });
  svg.append(cross);
  const slot = plotW / Math.max(1, dates.length - 1);
  dates.forEach((d, i) => {
    const hit = svgEl("rect", { class: "hit", x: x(i) - slot / 2, y: top, width: Math.max(slot, 8), height: plotH });
    hit.addEventListener("mousemove", (event) => {
      cross.setAttribute("x1", x(i));
      cross.setAttribute("x2", x(i));
      cross.setAttribute("visibility", "visible");
      const v = values[i];
      showTooltip(event, `${d}: ${v === null || v === undefined ? "not measured" : format(v)}`);
    });
    hit.addEventListener("mouseleave", () => { cross.setAttribute("visibility", "hidden"); hideTooltip(); });
    svg.append(hit);
  });
  fig.append(svg);
  return fig;
}

function renderDetail(repo, trends) {
  document.querySelectorAll("#repos tbody tr").forEach((row) => {
    row.setAttribute("aria-selected", String(row.dataset.repo === repo));
  });
  document.getElementById("detail-h").textContent = `History: ${repo}`;
  const series = trends.series[repo] || [];
  const dates = dateRange(trends.end_date, 90).filter((d) => d >= (series[0] ? series[0].date : trends.end_date));
  const byDate = Object.fromEntries(series.map((row) => [row.date, row]));
  const pick = (key) => dates.map((d) => (byDate[d] ? byDate[d][key] : null));
  const failed = new Set(series.filter((row) => row.test_status === "failed").map((row) => row.date));
  document.getElementById("detail-note").textContent =
    `${series.length} daily observation(s) since ${dates[0]}. Gaps are days without a measurement; nothing is interpolated.`;
  const charts = [];
  if (series.some((row) => row.availability !== null)) {
    charts.push(chart({ title: "Deployment availability", subtitle: "share of probe samples healthy, per day",
      dates, values: pick("availability"), kind: "bar", max: 1, format: (v) => `${Math.round(v * 100)}%` }));
    charts.push(chart({ title: "Response latency (p50)", subtitle: "median of healthy probe samples, ms",
      dates, values: pick("latency_p50_ms"), kind: "line", format: (v) => `${Math.round(v)} ms` }));
  }
  charts.push(chart({ title: "Known advisories", subtitle: "OSV advisories, aliases merged",
    dates, values: pick("advisories"), kind: "line", format: (v) => `${Math.round(v)}` }));
  if (series.some((row) => row.test_duration_s !== null && row.test_duration_s !== undefined)) {
    charts.push(chart({ title: "Test suite duration", subtitle: "seconds per run; red bars = failing run",
      dates, values: pick("test_duration_s"), kind: "bar", failedDates: failed,
      format: (v) => `${v.toFixed(1)} s` }));
  }
  document.getElementById("charts").replaceChildren(...charts);
}

async function main() {
  const meta = document.getElementById("meta");
  try {
    const [trends, latest] = await Promise.all([loadJson("analytics/trends.json"), loadJson("observations/latest.json")]);
    const insufficient = Object.values(trends.repos).reduce((n, r) => n + r.insufficient_data.length, 0);
    meta.textContent = `Latest measurement ${latest.measured_at} (${latest.trigger}). ` +
      `${trends.observation_days} day(s) of history across ${Object.keys(trends.repos).length} repositories.`;
    renderRegressions(trends.regressions, insufficient);
    const select = (repo) => renderDetail(repo, trends);
    renderTable(trends, latest, select);
    const firstDeployed = (latest.repos || []).find((r) => r.deployment && r.deployment.url);
    select(firstDeployed ? firstDeployed.repo : Object.keys(trends.repos)[0]);
  } catch (error) {
    meta.textContent = `Could not load measurements: ${error.message}`;
  }
}

main();

#include "wintrace/report_generator.hpp"
#include "wintrace/json_utils.hpp"

#include <algorithm>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <sstream>
#include <stdexcept>

namespace wintrace {

namespace {

std::string fmt_f(double v, int p = 2) {
    if (!std::isfinite(v)) return "0.00";
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(p) << v;
    return oss.str();
}

std::string html_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '&':  out += "&amp;"; break;
            case '<':  out += "&lt;"; break;
            case '>':  out += "&gt;"; break;
            case '"':  out += "&quot;"; break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

std::string serialize_series_json(const std::vector<TelemetryEvent>& events) {
    std::map<std::string, std::vector<const TelemetryEvent*>> by_proc;
    int64_t t0 = 0;
    for (const auto& ev : events) {
        if (t0 == 0 || (ev.epoch_ms > 0 && ev.epoch_ms < t0)) t0 = ev.epoch_ms;
        if (ev.event_type == "process_snapshot" || ev.event_type == "etw_trace") {
            by_proc[ev.process_name].push_back(&ev);
        }
    }

    std::ostringstream oss;
    oss << "{";
    bool first_p = true;
    for (const auto& [proc, vec] : by_proc) {
        if (!first_p) oss << ",";
        first_p = false;
        oss << "\"" << json_escape(proc) << "\":[";
        for (size_t i = 0; i < vec.size(); ++i) {
            const auto* e = vec[i];
            double sec = static_cast<double>(e->epoch_ms - t0) / 1000.0;
            oss << "{\"t\":" << fmt_f(sec, 1)
                << ",\"cpu\":" << fmt_f(e->cpu_percent, 2)
                << ",\"mem\":" << fmt_f(e->memory_mb, 1)
                << ",\"io\":" << fmt_f(e->disk_read_mb + e->disk_write_mb, 2) << "}";
            if (i + 1 < vec.size()) oss << ",";
        }
        oss << "]";
    }
    oss << "}";
    return oss.str();
}

} // namespace

void ReportGenerator::write_file(const std::string& path, const std::string& content) {
    std::filesystem::path p(path);
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path());
    }
    std::ofstream out(path);
    if (!out.is_open()) {
        throw std::runtime_error("Failed to write file: " + path);
    }
    out << content;
}

std::string ReportGenerator::render_markdown(const RegressionReport& r) {
    std::ostringstream md;
    md << "# WinTrace Performance & Regression Report\n\n"
       << "- **Generated:** `" << r.generated_at << "`\n"
       << "- **Baseline Run:** `" << r.baseline_run_id << "` (" << r.baseline_device << " / " << r.baseline_os_build << ")\n"
       << "- **Candidate Run:** `" << r.candidate_run_id << "` (" << r.candidate_device << " / " << r.candidate_os_build << ")\n"
       << "- **Summary:** **" << r.critical_regressions << " Critical Regressions**, "
       << "**" << r.warning_regressions << " Warnings**, "
       << "**" << r.improvements << " Improvements**, "
       << "**" << r.candidate_anomalies.size() << " Bottleneck Anomalies**\n\n";

    md << "## 1. Statistical Regression Matrix (Welch's t-test & Cohen's d)\n\n"
       << "| Process | Metric | Baseline Mean (P95) | Candidate Mean (P95) | Delta % | Welch t | p-value | Cohen's d | Verdict |\n"
       << "|---|---|---:|---:|---:|---:|---:|---:|---|\n";
    for (const auto& c : r.comparisons) {
        md << "| `" << c.process_name << "` | `" << c.metric_name << "` | "
           << fmt_f(c.baseline.mean, 2) << " (" << fmt_f(c.baseline.p95, 2) << ") | "
           << fmt_f(c.candidate.mean, 2) << " (" << fmt_f(c.candidate.p95, 2) << ") | "
           << (c.delta_pct >= 0 ? "+" : "") << fmt_f(c.delta_pct, 1) << "% | "
           << fmt_f(c.welch_t, 2) << " | "
           << (c.p_value < 0.0001 ? "<0.0001" : fmt_f(c.p_value, 4)) << " | "
           << fmt_f(c.cohens_d, 2) << " | **" << verdict_to_string(c.verdict) << "** |\n";
    }

    md << "\n## 2. Detected Performance Bottlenecks & Anomalies\n\n";
    if (r.candidate_anomalies.empty()) {
        md << "_No anomalies detected in candidate run._\n";
    } else {
        for (const auto& a : r.candidate_anomalies) {
            md << "- **[" << severity_to_string(a.severity) << "] " << a.category << " — `"
               << a.process_name << "`**: " << a.summary << "\n"
               << "  - *WPA Investigation Action:* " << a.recommendation << "\n";
        }
    }

    md << "\n## 3. Root-Cause System Event Correlations\n\n";
    if (r.root_cause_correlations.empty()) {
        md << "_No OS system-event correlations detected._\n";
    } else {
        for (const auto& cf : r.root_cause_correlations) {
            md << "- **" << cf.trigger_event << "** -> `" << cf.impacted_process << "` ("
               << cf.impact_category << ", lag +" << fmt_f(cf.lag_seconds, 1)
               << "s, confidence " << fmt_f(cf.confidence * 100.0, 0) << "%): "
               << cf.explanation << "\n";
        }
    }
    return md.str();
}

std::string ReportGenerator::render_html_dashboard(
    const RegressionReport& r,
    const std::vector<TelemetryEvent>& baseline_events,
    const std::vector<TelemetryEvent>& candidate_events,
    const std::vector<RunSummary>& all_runs) {

    const std::string base_series = serialize_series_json(baseline_events);
    const std::string cand_series = serialize_series_json(candidate_events);
    const std::string report_json = regression_report_to_json(r);

    std::ostringstream runs_options;
    for (const auto& run : all_runs) {
        runs_options << "<option value=\"" << html_escape(run.run_id) << "\">"
                     << html_escape(run.run_id + " (" + run.device_id + " · " + run.os_build + ")")
                     << "</option>";
    }

    std::ostringstream html;
    html << R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>WinTrace — Windows Performance & Telemetry Intelligence</title>
<style>
  :root {
    --bg: #0b1020;
    --panel: #121a2f;
    --panel-alt: #18233f;
    --border: #253459;
    --text: #e6edf7;
    --muted: #8fa3c4;
    --accent: #38bdf8;
    --accent2: #818cf8;
    --crit: #f43f5e;
    --warn: #f59e0b;
    --ok: #10b981;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: radial-gradient(circle at top right, #162242 0%, var(--bg) 55%);
    color: var(--text); line-height: 1.5;
  }
  header {
    padding: 20px 32px; border-bottom: 1px solid var(--border);
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px;
    background: rgba(11,16,32,0.85); backdrop-filter: blur(8px); position: sticky; top: 0; z-index: 10;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo {
    width: 38px; height: 38px; border-radius: 10px;
    background: linear-gradient(135deg, var(--accent), var(--accent2));
    display: grid; place-items: center; font-weight: 800; color: #08101f; font-size: 18px;
  }
  h1 { margin: 0; font-size: 20px; letter-spacing: 0.2px; }
  .subtitle { color: var(--muted); font-size: 12px; }
  .meta-pill {
    background: var(--panel-alt); border: 1px solid var(--border); border-radius: 999px;
    padding: 6px 14px; font-size: 12px; color: var(--accent);
  }
  main { max-width: 1380px; margin: 0 auto; padding: 24px 32px 48px; }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 16px; margin-bottom: 24px; }
  .kpi {
    background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 18px 20px;
  }
  .kpi .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.8px; }
  .kpi .val { font-size: 30px; font-weight: 700; margin-top: 6px; }
  .kpi.crit .val { color: var(--crit); }
  .kpi.warn .val { color: var(--warn); }
  .kpi.ok .val { color: var(--ok); }
  .kpi.info .val { color: var(--accent); }
  .panel {
    background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
    padding: 20px 22px; margin-bottom: 24px;
  }
  .panel-header {
    display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
    margin-bottom: 16px;
  }
  h2 { margin: 0; font-size: 16px; font-weight: 600; }
  select, button {
    background: var(--panel-alt); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 7px 12px; font-size: 13px; cursor: pointer;
  }
  button.primary { background: linear-gradient(135deg, var(--accent), var(--accent2)); color: #08101f; font-weight: 600; border: none; }
  .charts-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(400px, 1fr)); gap: 18px; }
  .chart-box { background: var(--panel-alt); border: 1px solid var(--border); border-radius: 12px; padding: 14px; }
  .chart-title { font-size: 13px; color: var(--muted); margin-bottom: 8px; display: flex; justify-content: space-between; }
  canvas { width: 100%; height: 220px; display: block; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; }
  tr:hover td { background: rgba(56,189,248,0.05); }
  .badge {
    display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 700;
  }
  .badge.CRITICAL, .badge.CRITICAL_REGRESSION { background: rgba(244,63,94,0.18); color: #fb7185; border: 1px solid rgba(244,63,94,0.45); }
  .badge.WARNING, .badge.WARNING_REGRESSION { background: rgba(245,158,11,0.18); color: #fbbf24; border: 1px solid rgba(245,158,11,0.45); }
  .badge.IMPROVEMENT { background: rgba(16,185,129,0.18); color: #34d399; border: 1px solid rgba(16,185,129,0.45); }
  .badge.NEUTRAL, .badge.INFO { background: rgba(143,163,196,0.15); color: var(--muted); border: 1px solid var(--border); }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 14px; }
  .card {
    background: var(--panel-alt); border: 1px solid var(--border); border-radius: 12px; padding: 15px;
  }
  .card-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
  .rec { margin-top: 8px; font-size: 12px; color: var(--accent); background: rgba(56,189,248,0.08); padding: 8px 10px; border-radius: 8px; }
  .legend { display: flex; gap: 14px; font-size: 12px; color: var(--muted); }
  .dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 5px; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="logo">W</div>
    <div>
      <h1>WinTrace — Windows Performance &amp; Telemetry Intelligence</h1>
      <div class="subtitle">C++20 ETW / PerfCounter Analysis · Welch's t-test · OLS Leak Detection · Temporal Correlation</div>
    </div>
  </div>
  <div class="meta-pill mono">)HTML"
         << html_escape(r.baseline_run_id) << " (" << html_escape(r.baseline_os_build) << ")  vs  "
         << html_escape(r.candidate_run_id) << " (" << html_escape(r.candidate_os_build) << ")"
         << R"HTML(</div>
</header>

<main>
  <div class="kpi-grid">
    <div class="kpi crit"><div class="label">Critical Regressions</div><div class="val">)HTML" << r.critical_regressions << R"HTML(</div></div>
    <div class="kpi warn"><div class="label">Warning Regressions</div><div class="val">)HTML" << r.warning_regressions << R"HTML(</div></div>
    <div class="kpi ok"><div class="label">Verified Improvements</div><div class="val">)HTML" << r.improvements << R"HTML(</div></div>
    <div class="kpi warn"><div class="label">Detected Bottlenecks</div><div class="val">)HTML" << r.candidate_anomalies.size() << R"HTML(</div></div>
    <div class="kpi info"><div class="label">Root-Cause Correlations</div><div class="val">)HTML" << r.root_cause_correlations.size() << R"HTML(</div></div>
  </div>
)HTML";

    if (!all_runs.empty()) {
        html << R"HTML(
  <div class="panel" style="padding:14px 20px;">
    <form method="GET" action="/" style="display:flex;flex-wrap:wrap;gap:12px;align-items:center;">
      <strong style="font-size:13px;color:var(--muted);">Compare Runs:</strong>
      <label class="subtitle">Baseline <select name="baseline">)HTML" << runs_options.str() << R"HTML(</select></label>
      <label class="subtitle">Candidate <select name="candidate">)HTML" << runs_options.str() << R"HTML(</select></label>
      <button type="submit" class="primary">Run Statistical Comparison</button>
    </form>
  </div>
)HTML";
    }

    html << R"HTML(
  <div class="panel">
    <div class="panel-header">
      <h2>Process Telemetry Time-Series Explorer</h2>
      <div style="display:flex;align-items:center;gap:14px;flex-wrap:wrap;">
        <div class="legend">
          <span><span class="dot" style="background:#38bdf8;"></span>Baseline</span>
          <span><span class="dot" style="background:#f43f5e;"></span>Candidate</span>
        </div>
        <select id="procSelect"></select>
      </div>
    </div>
    <div class="charts-grid">
      <div class="chart-box">
        <div class="chart-title"><span>CPU Utilization (%)</span><span id="cpuNote" class="mono"></span></div>
        <canvas id="cpuChart" width="560" height="220"></canvas>
      </div>
      <div class="chart-box">
        <div class="chart-title"><span>Working Set Memory (MB)</span><span id="memNote" class="mono"></span></div>
        <canvas id="memChart" width="560" height="220"></canvas>
      </div>
      <div class="chart-box">
        <div class="chart-title"><span>Disk I/O Throughput (Read + Write MB/s)</span><span id="ioNote" class="mono"></span></div>
        <canvas id="ioChart" width="560" height="220"></canvas>
      </div>
      <div class="chart-box">
        <div class="chart-title"><span>Application Startup Latency (Mean ms)</span><span class="mono">Cold-Start Comparison</span></div>
        <canvas id="startupChart" width="560" height="220"></canvas>
      </div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-header">
      <h2>Statistical Regression Matrix (Welch's t-test · Cohen's d · P95 Tail)</h2>
      <span class="subtitle">Significance criteria: p &lt; 0.05 and |Cohen's d| &ge; 0.50</span>
    </div>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th>Process</th><th>Metric</th><th>Baseline Mean (P95)</th><th>Candidate Mean (P95)</th>
            <th>Delta %</th><th>Welch t</th><th>p-value</th><th>Cohen's d</th><th>Verdict</th>
          </tr>
        </thead>
        <tbody id="regBody"></tbody>
      </table>
    </div>
  </div>

  <div class="panel">
    <div class="panel-header">
      <h2>Detected Bottlenecks &amp; WPA Investigation Playbook</h2>
    </div>
    <div class="cards" id="anomalyCards"></div>
  </div>

  <div class="panel">
    <div class="panel-header">
      <h2>Temporal Root-Cause Correlations (System Events &rarr; Regressions)</h2>
    </div>
    <div class="cards" id="corrCards"></div>
  </div>
</main>

<script>
const REPORT = )HTML" << report_json << R"HTML(;
const BASE_SERIES = )HTML" << base_series << R"HTML(;
const CAND_SERIES = )HTML" << cand_series << R"HTML(;

function drawLineChart(canvasId, basePts, candPts, field, unit) {
  const canvas = document.getElementById(canvasId);
  const ctx = canvas.getContext('2d');
  const W = canvas.width, H = canvas.height;
  ctx.clearRect(0, 0, W, H);
  const pad = { l: 46, r: 16, t: 16, b: 26 };
  const allY = [...basePts.map(p => p[field]), ...candPts.map(p => p[field]), 1];
  const allT = [...basePts.map(p => p.t), ...candPts.map(p => p.t), 1];
  const maxY = Math.max(...allY) * 1.15;
  const maxT = Math.max(...allT);

  ctx.strokeStyle = '#253459'; ctx.lineWidth = 1;
  ctx.fillStyle = '#8fa3c4'; ctx.font = '11px monospace';
  for (let i = 0; i <= 4; i++) {
    const y = pad.t + (H - pad.t - pad.b) * (i / 4);
    const val = maxY * (1 - i / 4);
    ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(W - pad.r, y); ctx.stroke();
    ctx.fillText(val.toFixed(0), 4, y + 4);
  }

  function plot(pts, color) {
    if (!pts.length) return;
    ctx.strokeStyle = color; ctx.lineWidth = 2.2;
    ctx.beginPath();
    pts.forEach((p, idx) => {
      const x = pad.l + (p.t / maxT) * (W - pad.l - pad.r);
      const y = H - pad.b - (p[field] / maxY) * (H - pad.t - pad.b);
      if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.stroke();
  }
  plot(basePts, '#38bdf8');
  plot(candPts, '#f43f5e');
}

function drawStartupBars() {
  const canvas = document.getElementById('startupChart');
  const ctx = canvas.getContext('2d');
  const W = canvas.width, H = canvas.height;
  ctx.clearRect(0, 0, W, H);
  const rows = REPORT.comparisons.filter(c => c.metric_name === 'startup_ms');
  if (!rows.length) {
    ctx.fillStyle = '#8fa3c4'; ctx.font = '13px sans-serif';
    ctx.fillText('No startup comparison events in selected runs.', 24, 110);
    return;
  }
  const pad = { l: 54, r: 20, t: 20, b: 36 };
  const maxV = Math.max(...rows.flatMap(r => [r.baseline_mean, r.candidate_mean])) * 1.2;
  const groupW = (W - pad.l - pad.r) / rows.length;
  rows.forEach((r, idx) => {
    const gx = pad.l + idx * groupW + groupW * 0.18;
    const bw = groupW * 0.28;
    const hB = (r.baseline_mean / maxV) * (H - pad.t - pad.b);
    const hC = (r.candidate_mean / maxV) * (H - pad.t - pad.b);
    ctx.fillStyle = '#38bdf8';
    ctx.fillRect(gx, H - pad.b - hB, bw, hB);
    ctx.fillStyle = r.delta_pct > 10 ? '#f43f5e' : '#10b981';
    ctx.fillRect(gx + bw + 6, H - pad.b - hC, bw, hC);
    ctx.fillStyle = '#e6edf7'; ctx.font = '11px monospace';
    ctx.fillText(r.process_name.replace('.exe',''), gx, H - 12);
    ctx.fillText(r.baseline_mean.toFixed(0), gx, H - pad.b - hB - 5);
    ctx.fillText(r.candidate_mean.toFixed(0), gx + bw + 6, H - pad.b - hC - 5);
  });
}

const procSelect = document.getElementById('procSelect');
const procs = Array.from(new Set([...Object.keys(BASE_SERIES), ...Object.keys(CAND_SERIES)])).sort();
procs.forEach(p => {
  const opt = document.createElement('option');
  opt.value = p; opt.textContent = p;
  procSelect.appendChild(opt);
});
if (procs.includes('OneDrive.exe')) procSelect.value = 'OneDrive.exe';
else if (procs.includes('Teams.exe')) procSelect.value = 'Teams.exe';

function updateCharts() {
  const p = procSelect.value;
  const b = BASE_SERIES[p] || [];
  const c = CAND_SERIES[p] || [];
  drawLineChart('cpuChart', b, c, 'cpu', '%');
  drawLineChart('memChart', b, c, 'mem', 'MB');
  drawLineChart('ioChart', b, c, 'io', 'MB/s');
  document.getElementById('cpuNote').textContent = p;
  document.getElementById('memNote').textContent = p;
  document.getElementById('ioNote').textContent = p;
}
procSelect.addEventListener('change', updateCharts);
updateCharts();
drawStartupBars();

const regBody = document.getElementById('regBody');
REPORT.comparisons.forEach(c => {
  const tr = document.createElement('tr');
  const sign = c.delta_pct >= 0 ? '+' : '';
  const pTxt = c.p_value < 0.0001 ? '&lt;0.0001' : c.p_value.toFixed(4);
  tr.innerHTML = `
    <td class="mono">${c.process_name}</td>
    <td class="mono">${c.metric_name}</td>
    <td class="mono">${c.baseline_mean.toFixed(2)} (${c.baseline_p95.toFixed(2)})</td>
    <td class="mono">${c.candidate_mean.toFixed(2)} (${c.candidate_p95.toFixed(2)})</td>
    <td class="mono" style="color:${c.delta_pct > 10 ? '#fb7185' : (c.delta_pct < -10 ? '#34d399' : '#e6edf7')}">${sign}${c.delta_pct.toFixed(1)}%</td>
    <td class="mono">${c.welch_t.toFixed(2)}</td>
    <td class="mono">${pTxt}</td>
    <td class="mono">${c.cohens_d.toFixed(2)}</td>
    <td><span class="badge ${c.verdict}">${c.verdict}</span></td>`;
  regBody.appendChild(tr);
});

const aDiv = document.getElementById('anomalyCards');
if (!REPORT.anomalies.length) {
  aDiv.innerHTML = '<div class="subtitle">No bottlenecks detected in candidate run.</div>';
} else {
  REPORT.anomalies.forEach(a => {
    const el = document.createElement('div');
    el.className = 'card';
    el.innerHTML = `
      <div class="card-top">
        <strong class="mono">${a.process_name} · ${a.category}</strong>
        <span class="badge ${a.severity}">${a.severity}</span>
      </div>
      <div style="font-size:13px;">${a.summary}</div>
      <div class="rec"><strong>WPA Action:</strong> ${a.recommendation}</div>`;
    aDiv.appendChild(el);
  });
}

const cDiv = document.getElementById('corrCards');
if (!REPORT.correlations.length) {
  cDiv.innerHTML = '<div class="subtitle">No system-event root-cause correlations recorded for this comparison.</div>';
} else {
  REPORT.correlations.forEach(cf => {
    const el = document.createElement('div');
    el.className = 'card';
    el.innerHTML = `
      <div class="card-top">
        <strong class="mono">${cf.trigger_event}</strong>
        <span class="badge INFO">${Math.round(cf.confidence * 100)}% confidence · +${cf.lag_seconds.toFixed(1)}s</span>
      </div>
      <div style="font-size:13px;">${cf.explanation}</div>`;
    cDiv.appendChild(el);
  });
}
</script>
</body>
</html>
)HTML";
    return html.str();
}

} // namespace wintrace

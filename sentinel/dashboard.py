"""Single-file observability dashboard. No build step — it polls /api/metrics."""

DASHBOARD_HTML = """<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Devin Sentinel — Remediation Console</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Archivo:wght@500;700&family=IBM+Plex+Mono:wght@400;600&display=swap" rel="stylesheet">
<style>
:root{
  --paper:#E9EDF0; --panel:#FFFFFF; --ink:#1B2A33; --muted:#5C6B73;
  --line:#C9D2D8; --ok:#0F6B5C; --warn:#B7791F; --bad:#B3392B; --run:#2D5DA8;
}
*{box-sizing:border-box} body{margin:0;background:var(--paper);color:var(--ink);
  font-family:'IBM Plex Mono',ui-monospace,monospace;font-size:14px}
header{display:flex;align-items:baseline;gap:14px;padding:22px 28px;border-bottom:2px solid var(--ink)}
h1{font-family:Archivo,sans-serif;font-weight:700;font-size:20px;margin:0;letter-spacing:.04em;text-transform:uppercase}
header .sub{color:var(--muted);font-size:12px}
main{padding:24px 28px;max-width:1100px;margin:0 auto}
/* signature: the remediation funnel */
.funnel{display:flex;align-items:stretch;gap:0;margin:6px 0 28px}
.stage{flex:1;background:var(--panel);border:1px solid var(--line);padding:14px 16px;position:relative}
.stage+.stage{margin-left:18px}
.stage+.stage::before{content:"";position:absolute;left:-13px;top:50%;width:8px;height:8px;
  border-top:2px solid var(--ink);border-right:2px solid var(--ink);transform:translateY(-50%) rotate(45deg)}
.stage .n{font-size:30px;font-weight:600}
.stage .l{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em;margin-top:2px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin-bottom:28px}
.kpi{background:var(--panel);border:1px solid var(--line);padding:12px 14px}
.kpi .n{font-size:22px;font-weight:600}.kpi .l{font-size:11px;color:var(--muted)}
h2{font-family:Archivo,sans-serif;font-size:13px;text-transform:uppercase;letter-spacing:.08em;margin:0 0 10px}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);margin-bottom:28px}
th,td{padding:8px 12px;text-align:left;border-bottom:1px solid var(--line);font-size:12.5px}
th{font-family:Archivo,sans-serif;font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
.state{padding:2px 8px;border:1px solid currentColor;font-size:11px;text-transform:uppercase}
.s-done{color:var(--ok)} .s-pr_open,.s-running,.s-dispatched,.s-revising{color:var(--run)} .s-merged{color:var(--ok);font-weight:600}
.s-revising{color:var(--warn);font-weight:600} .s-blocked{color:var(--warn)} .s-failed,.s-timeout{color:var(--bad)}
#log{background:var(--panel);border:1px solid var(--line);padding:10px 14px;max-height:280px;overflow:auto}
#log div{padding:3px 0;border-bottom:1px dashed var(--line);font-size:12px;color:var(--muted)}
#log b{color:var(--ink)} a{color:var(--run)}
@media (prefers-reduced-motion:no-preference){.n{transition:opacity .2s}}
</style></head><body>
<header><h1>Devin Sentinel</h1><span class="sub">vulnerability remediation console · __REPO__</span>
<span class="sub" id="updated" style="margin-left:auto"></span></header>
<main>
<section class="funnel" aria-label="Remediation funnel">
  <div class="stage"><div class="n" id="f_findings">–</div><div class="l">Findings</div></div>
  <div class="stage"><div class="n" id="f_issues">–</div><div class="l">Issues filed</div></div>
  <div class="stage"><div class="n" id="f_sessions">–</div><div class="l">Devin sessions</div></div>
  <div class="stage"><div class="n" id="f_prs">–</div><div class="l">PRs opened</div></div>
  <div class="stage"><div class="n" id="f_reviewed">–</div><div class="l">Devin-reviewed</div></div>
  <div class="stage"><div class="n" id="f_merged">–</div><div class="l">Merged</div></div>
</section>
<div class="grid">
  <div class="kpi"><div class="n" id="k_success">–</div><div class="l">Success rate (terminal sessions)</div></div>
  <div class="kpi"><div class="n" id="k_ttd">–</div><div class="l">Avg minutes to done</div></div>
  <div class="kpi"><div class="n" id="k_acus">–</div><div class="l">Total ACUs consumed</div></div>
  <div class="kpi"><div class="n" id="k_triage">–</div><div class="l">Routed to human triage</div></div>
  <div class="kpi"><div class="n" id="k_heal">–</div><div class="l">Self-heal rework rounds</div></div>
  <div class="kpi"><div class="n" id="k_queue">–</div><div class="l">Queued (concurrency cap)</div></div>
</div>
<h2>Runs</h2>
<table><thead><tr><th>Issue</th><th>State</th><th>PR</th><th>Review</th><th>ACUs</th><th>Session</th></tr></thead>
<tbody id="runs"></tbody></table>
<h2>Event log</h2><div id="log"></div>
</main>
<script>
async function refresh(){
  const m = await (await fetch('/api/metrics')).json();
  const runs = await (await fetch('/api/runs')).json();
  const set=(id,v)=>document.getElementById(id).textContent=(v===null||v===undefined)?'–':v;
  set('f_findings',m.findings_total); set('f_issues',m.issues_filed);
  set('f_sessions',m.sessions_total); set('f_prs',m.prs_opened);
  set('f_reviewed',m.reviews_completed); set('f_merged',m.prs_merged);
  set('k_success',m.success_rate===null?'–':Math.round(m.success_rate*100)+'%');
  set('k_ttd',m.avg_minutes_to_done); set('k_acus',m.total_acus);
  set('k_triage',m.findings_total-m.findings_auto_fixable);
  set('k_heal',m.self_heal_rounds===undefined?'–':m.self_heal_rounds); set('k_queue',m.queue_depth);
  document.getElementById('runs').innerHTML = runs.map(r=>
    `<tr><td>#${r.issue_number}</td><td><span class="state s-${r.state}">${r.state}</span></td>
     <td>${r.pr_url?`<a href="${r.pr_url}">PR</a>`:'–'}</td><td>${r.review_status||'–'}</td><td>${r.acus||0}</td>
     <td><a href="${r.session_url}">session</a></td></tr>`).join('') ||
    '<tr><td colspan="6">No runs yet. Label an issue "devin-fix" or wait for the next scan.</td></tr>';
  document.getElementById('log').innerHTML = m.recent_events.map(e=>{
    const d=JSON.parse(e.detail||'{}');
    return `<div>${new Date(e.ts*1000).toLocaleTimeString()} <b>${e.kind}</b> ${Object.entries(d).map(([k,v])=>k+'='+v).join(' ')}</div>`;
  }).join('');
  document.getElementById('updated').textContent='updated '+new Date().toLocaleTimeString();
}
refresh(); setInterval(refresh, 5000);
</script></body></html>"""

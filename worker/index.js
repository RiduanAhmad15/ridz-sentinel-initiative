/**
 * Ridz' // THE SENTINEL INITIATIVE — Cloudflare Worker feed engine (v1.5.0)
 *
 * - Serves the static site from the repo (assets binding).
 * - Cron (every 10 min) refreshes ONE small job per tick, round-robin, and stores it in KV:
 *     kev · nvd critical (14d) · nvd high (7d) · epss · each news feed · each Vendor Watch vendor
 *   Small jobs keep CPU time per invocation low (works on the Workers free plan).
 * - /api/data/{meta,cves,kev,vendors,news}.json assembles the KV parts into the same
 *   schema as the GitHub Action's data/*.json files. The site picks whichever is fresher.
 * - Optional secrets: NVD_API_KEY (faster NVD), REFRESH_KEY (enables /api/refresh?job=…&key=…).
 */

const UA = "SentinelInitiative-Worker/1.5 (+https://github.com/RiduanAhmad15/ridz-sentinel-initiative)";
const NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS = "https://api.first.org/data/v1/epss";
const NEWS = [
  ["CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"],
  ["The Hacker News", "https://feeds.feedburner.com/TheHackersNews"],
  ["BleepingComputer", "https://www.bleepingcomputer.com/feed/"],
  ["SANS ISC", "https://isc.sans.edu/rssfeed_full.xml"],
  ["Krebs on Security", "https://krebsonsecurity.com/feed/"],
];
const MIN_SCORE = 7.0;
const CORE = ["kev", "nvd:CRITICAL", "nvd:HIGH"];

/* ------------------------------------------------------------------ helpers */
const json = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), {
  status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "public, max-age=300",
    "access-control-allow-origin": "*", "x-content-type-options": "nosniff", ...extra },
});
const iso = d => new Date(d).toISOString().replace(/\.\d{3}Z$/, "Z");
const nvdDate = d => new Date(d).toISOString().replace("Z", "");   // 2026-12-01T00:00:00.000

async function get(url, env, init = {}) {
  const r = await fetch(url, { ...init, headers: { "user-agent": UA, accept: "*/*", ...(init.headers || {}) }, cf: { cacheTtl: 0 } });
  if (!r.ok) throw new Error(`${r.status} ${url.slice(0, 80)}`);
  return r;
}
async function kvGet(env, k) { try { return await env.FEEDS.get(k, "json"); } catch (e) { return null; } }
async function watchlist(env) {
  try { const r = await env.ASSETS.fetch("https://assets.local/data/watchlist.json"); return (await r.json()).vendors || []; }
  catch (e) { return []; }
}
const matches = (v, text) => { const t = String(text || "").toLowerCase(); return (v.match || [v.name]).some(m => t.includes(m.toLowerCase())); };

function slimCve(c, kevIds) {
  const m = c.metrics || {};
  let score = null, sev = null, vec = null;
  for (const k of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30"]) {
    const arr = m[k] || [];
    if (arr.length) { const p = arr.find(x => x.type === "Primary") || arr[0]; score = p.cvssData?.baseScore; sev = p.cvssData?.baseSeverity; vec = p.cvssData?.vectorString; break; }
  }
  if (score == null) return null;
  let vendor = "", product = "";
  outer: for (const conf of c.configurations || []) for (const node of conf.nodes || []) for (const cm of node.cpeMatch || []) {
    const p = String(cm.criteria || "").split(":");
    if (p.length > 4) { const nice = s => (s === "*" || s === "-") ? "" : s.replace(/_/g, " ").replace(/\\/g, "").replace(/\b\w/g, ch => ch.toUpperCase()); vendor = nice(p[3]); product = nice(p[4]); break outer; }
  }
  const desc = (c.descriptions || []).find(d => d.lang === "en")?.value || "";
  return { id: c.id, published: String(c.published || "").slice(0, 19) + "Z", score, severity: sev, vector: vec,
    description: desc.length > 320 ? desc.slice(0, 320) + "…" : desc, vendor, product, kev: kevIds.has(c.id), epss: null,
    url: `https://nvd.nist.gov/vuln/detail/${c.id}` };
}

/** NVD returns oldest first: ask for the total, then read the newest `n` records. */
async function nvdTail(env, params, n) {
  const h = env.NVD_API_KEY ? { apiKey: env.NVD_API_KEY } : {};
  const q = p => `${NVD}?${new URLSearchParams(p)}`;
  const first = await (await get(q({ ...params, resultsPerPage: 1 }), env, { headers: h })).json();
  const total = first.totalResults || 0;
  if (!total) return [];
  await new Promise(r => setTimeout(r, env.NVD_API_KEY ? 700 : 6500));   // NVD rate limit
  const page = await (await get(q({ ...params, resultsPerPage: n, startIndex: Math.max(0, total - n) }), env, { headers: h })).json();
  return page.vulnerabilities || [];
}

function parseFeed(xml, source) {
  const dec = s => String(s || "").replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1").replace(/<[^>]+>/g, "")
    .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#0?39;|&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(+n)).replace(/\s+/g, " ").trim();
  const tag = (blk, t) => { const m = blk.match(new RegExp(`<${t}[^>]*>([\\s\\S]*?)</${t}>`, "i")); return m ? dec(m[1]) : ""; };
  const blocks = [...(xml.match(/<item[\s>][\s\S]*?<\/item>/gi) || []), ...(xml.match(/<entry[\s>][\s\S]*?<\/entry>/gi) || [])];
  const cutoff = Date.now() - 14 * 864e5;
  const out = [];
  for (const b of blocks) {
    const title = tag(b, "title");
    let link = tag(b, "link");
    if (!link) { const m = b.match(/<link[^>]*rel=["']alternate["'][^>]*href=["']([^"']+)/i) || b.match(/<link[^>]*href=["']([^"']+)/i); link = m ? m[1] : ""; }
    const ds = tag(b, "pubDate") || tag(b, "dc:date") || tag(b, "published") || tag(b, "updated");
    const t = Date.parse(ds);
    if (!title || !/^https?:\/\//.test(link)) continue;
    if (t && t < cutoff) continue;
    out.push({ title, link, source, published: t ? iso(t) : null });
  }
  return out.sort((a, b) => String(b.published).localeCompare(String(a.published))).slice(0, 15);
}

/* ------------------------------------------------------------------ jobs */
async function jobList(env) {
  const vendors = await watchlist(env);
  // core jobs appear twice per cycle so they stay freshest
  const vend = vendors.map(v => "vendor:" + v.key), news = NEWS.map((_, i) => "news:" + i);
  const half = Math.ceil(vend.length / 2);
  return [...CORE, "epss", ...news, ...vend.slice(0, half), ...CORE, "epss", ...vend.slice(half)];
}

async function runJob(job, env) {
  const now = Date.now();
  let data;
  if (job === "kev") {
    const k = await (await get(KEV_URL, env)).json();
    const vulns = (k.vulnerabilities || []).sort((a, b) => String(b.dateAdded).localeCompare(String(a.dateAdded)));
    const slim = v => ({ cveID: v.cveID, vendorProject: v.vendorProject, product: v.product, vulnerabilityName: v.vulnerabilityName,
      dateAdded: v.dateAdded, dueDate: v.dueDate, ransomware: v.knownRansomwareCampaignUse || "Unknown" });
    const cutoff = new Date(now - 3 * 365 * 864e5).toISOString().slice(0, 10);
    const watch = {};
    for (const w of await watchlist(env))
      watch[w.key] = vulns.filter(v => v.dateAdded >= cutoff && matches(w, `${v.vendorProject} ${v.product}`)).slice(0, 25).map(slim);
    data = { count: vulns.length, catalogVersion: k.catalogVersion, items: vulns.slice(0, 80).map(slim), ids: vulns.map(v => v.cveID), watch };
  } else if (job.startsWith("nvd:")) {
    const sev = job.slice(4), days = sev === "CRITICAL" ? 14 : 7;
    const kev = await kvGet(env, "d:kev"); const ids = new Set(kev?.data?.ids || []);
    const rows = await nvdTail(env, { cvssV3Severity: sev, pubStartDate: nvdDate(now - days * 864e5), pubEndDate: nvdDate(now), noRejected: "" }, 250);
    data = rows.map(r => slimCve(r.cve || {}, ids)).filter(x => x && x.score >= MIN_SCORE);
  } else if (job.startsWith("vendor:")) {
    const key = job.slice(7), w = (await watchlist(env)).find(v => v.key === key);
    if (!w) throw new Error("unknown vendor " + key);
    const kev = await kvGet(env, "d:kev"); const ids = new Set(kev?.data?.ids || []);
    const rows = await nvdTail(env, { keywordSearch: w.nvd || w.name, pubStartDate: nvdDate(now - 90 * 864e5), pubEndDate: nvdDate(now) }, 150);
    data = rows.map(r => slimCve(r.cve || {}, ids)).filter(x => x && x.score >= MIN_SCORE)
      .sort((a, b) => b.published.localeCompare(a.published) || b.score - a.score).slice(0, 20);
  } else if (job === "epss") {
    const parts = await Promise.all(["d:nvd:CRITICAL", "d:nvd:HIGH"].map(k => kvGet(env, k)));
    const ids = [...new Set(parts.flatMap(p => (p?.data || []).map(c => c.id)))];
    for (const w of await watchlist(env)) { const v = await kvGet(env, "d:vendor:" + w.key); (v?.data || []).forEach(c => ids.includes(c.id) || ids.push(c.id)); }
    data = {};
    for (let i = 0; i < Math.min(ids.length, 600); i += 100) {
      const r = await (await get(`${EPSS}?cve=${ids.slice(i, i + 100).join(",")}`, env)).json();
      for (const row of r.data || []) data[row.cve] = Math.round(parseFloat(row.epss) * 1e5) / 1e5;
    }
  } else if (job.startsWith("news:")) {
    const [name, url] = NEWS[+job.slice(5)] || [];
    if (!url) throw new Error("unknown feed");
    data = parseFeed(await (await get(url, env, { headers: { accept: "application/rss+xml, application/atom+xml, application/xml" } })).text(), name);
  } else throw new Error("unknown job " + job);

  await env.FEEDS.put("d:" + job, JSON.stringify({ at: iso(now), data }));
  return data;
}

async function setStatus(env, job, status, err) {
  const s = (await kvGet(env, "status")) || {};
  s[job] = { status, at: iso(Date.now()), ...(err ? { err: String(err).slice(0, 160) } : {}) };
  await env.FEEDS.put("status", JSON.stringify(s));
}

async function tick(env, when) {
  const jobs = await jobList(env);
  const job = jobs[Math.floor(when / 600000) % jobs.length];
  try { await runJob(job, env); await setStatus(env, job, "ok"); }
  catch (e) { console.log("job failed", job, String(e)); await setStatus(env, job, "failed", e); }
  return job;
}

/* ------------------------------------------------------------------ assembly (/api/data/*) */
async function assemble(name, env) {
  const vendors = await watchlist(env);
  const kev = await kvGet(env, "d:kev");
  const kevIds = new Set(kev?.data?.ids || []);
  const epss = (await kvGet(env, "d:epss"))?.data || {};
  const enrich = c => ({ ...c, kev: c.kev || kevIds.has(c.id), epss: epss[c.id] ?? c.epss ?? null });

  if (name === "meta") {
    const status = (await kvGet(env, "status")) || {};
    const core = await Promise.all(CORE.map(k => kvGet(env, "d:" + k)));
    const ok = core.every(Boolean);
    return { updated: ok ? core.map(c => c.at).sort()[0] : null, engine: "cloudflare", sample: false, sources: status };
  }
  if (name === "cves") {
    const parts = await Promise.all(["d:nvd:CRITICAL", "d:nvd:HIGH"].map(k => kvGet(env, k)));
    if (!parts.some(Boolean)) return null;
    const map = new Map();
    parts.forEach(p => (p?.data || []).forEach(c => map.set(c.id, enrich(c))));
    return { items: [...map.values()].sort((a, b) => b.published.localeCompare(a.published)) };
  }
  if (name === "kev") {
    if (!kev) return null;
    const seen = new Set(), watch = [];
    Object.values(kev.data.watch || {}).flat().forEach(k => { if (!seen.has(k.cveID)) { seen.add(k.cveID); watch.push(k); } });
    return { count: kev.data.count, catalogVersion: kev.data.catalogVersion, items: kev.data.items, watch };
  }
  if (name === "vendors") {
    const rows = await Promise.all(vendors.map(v => kvGet(env, "d:vendor:" + v.key)));
    if (!rows.some(Boolean)) return null;
    return { vendors: vendors.map((v, i) => ({ key: v.key, name: v.name, cves: (rows[i]?.data || []).map(enrich), kev: kev?.data?.watch?.[v.key] || [] })) };
  }
  if (name === "news") {
    const rows = await Promise.all(NEWS.map((_, i) => kvGet(env, "d:news:" + i)));
    if (!rows.some(Boolean)) return null;
    const seen = new Set();
    return { items: rows.flatMap(r => r?.data || []).sort((a, b) => String(b.published).localeCompare(String(a.published)))
      .filter(n => !seen.has(n.link) && seen.add(n.link)).slice(0, 80) };
  }
  return null;
}

/* ------------------------------------------------------------------ entry */
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const m = url.pathname.match(/^\/api\/data\/(meta|cves|kev|vendors|news)\.json$/);
    if (m) {
      const cache = caches.default, key = new Request(url.origin + url.pathname);
      const hit = await cache.match(key);
      if (hit) return hit;
      const body = await assemble(m[1], env);
      if (!body) return json({ error: "not ready" }, 404, { "cache-control": "no-store" });
      const res = json(body);
      ctx.waitUntil(cache.put(key, res.clone()));
      return res;
    }
    if (url.pathname === "/api/status") return json({ jobs: await jobList(env), status: (await kvGet(env, "status")) || {} }, 200, { "cache-control": "no-store" });
    if (url.pathname === "/api/refresh") {
      if (!env.REFRESH_KEY || url.searchParams.get("key") !== env.REFRESH_KEY) return json({ error: "forbidden" }, 403);
      const job = url.searchParams.get("job");
      try { await runJob(job, env); await setStatus(env, job, "ok"); return json({ ok: true, job }, 200, { "cache-control": "no-store" }); }
      catch (e) { await setStatus(env, job, "failed", e); return json({ ok: false, job, error: String(e) }, 500); }
    }
    if (url.pathname.startsWith("/api/")) return json({ error: "not found" }, 404);
    return env.ASSETS.fetch(request);
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(tick(env, event.scheduledTime));
  },
};

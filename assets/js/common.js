/* Ridz' // THE SENTINEL INITIATIVE — shared helpers · v1.5.0 · Design by Riduan */
(function () {
  const S = (window.Sentinel = {});
  S.VERSION = "1.5.0";

  /* ---------- config: edit these ---------- */
  S.config = {
    owner: "Ridz",
    designer: "Riduan",
    linkedin: "https://www.linkedin.com/",                                   // TODO: your LinkedIn profile URL
    github: "https://github.com/RiduanAhmad15/ridz-sentinel-initiative",
  };

  const NAV = [
    { href: "index.html", label: "Home", key: "home" },
    { href: "builder.html", label: "Risk Builder", key: "builder" },
    { href: "map.html", label: "ATT&CK Map", key: "map" },
    { href: "intel.html", label: "Threat Intel", key: "intel" },
    { href: "register.html", label: "Register", key: "register" },
  ];

  const LOGO = `<svg viewBox="0 0 32 32" aria-hidden="true"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0" stop-color="#7dd3fc"/><stop offset="1" stop-color="#c4b5fd"/></linearGradient></defs>
    <path d="M16 2 4 7v8c0 7.2 5.1 13.4 12 15 6.9-1.6 12-7.8 12-15V7z" fill="none" stroke="url(#lg)" stroke-width="2"/>
    <g stroke="#e9f2fc" stroke-width="1.6" stroke-linecap="round"><path d="M16 9v13M10.4 12.3l11.2 6.4M21.6 12.3l-11.2 6.4"/>
    <path d="M14 10.5 16 12l2-1.5M14 20.5l2-1.5 2 1.5" fill="none"/></g></svg>`;
  S.LOGO = LOGO;

  S.mountChrome = function (active) {
    const header = document.createElement("header");
    header.className = "site-header";
    header.innerHTML = `
      <nav class="nav" aria-label="Main">
        <a class="brand" href="index.html">${LOGO}
          <span>${S.config.owner}' <span class="slash">//</span> THE SENTINEL INITIATIVE</span><span class="ver">v${S.VERSION}</span></a>
        <div class="nav-links">
          ${NAV.map(n => `<a href="${n.href}" class="${n.key === active ? "active" : ""}">${n.label}</a>`).join("")}
          <button class="icon-btn" id="snowBtn" type="button" title="Toggle snowfall" aria-label="Toggle snowfall">❄</button>
        </div>
      </nav>`;
    document.body.prepend(header);

    const footer = document.createElement("footer");
    footer.className = "site-footer";
    footer.innerHTML = `<div class="inner">
      <span>© ${new Date().getFullYear()} ${S.config.owner}' // THE SENTINEL INITIATIVE · <b>Design by ${S.config.designer}</b> · v${S.VERSION}</span>
      <span><a href="${S.config.linkedin}" target="_blank" rel="noopener">LinkedIn</a> ·
        <a href="${S.config.github}" target="_blank" rel="noopener">GitHub</a> ·
        Risk data stays in your browser · ATT&CK® is a registered trademark of The MITRE Corporation.</span></div>`;
    document.body.append(footer);

    const t = document.createElement("div");
    t.className = "toast"; t.id = "toast"; t.setAttribute("role", "status");
    document.body.append(t);
    initSnow();
  };

  /* ---------- snowfall (light, pausable, respects reduced motion) ---------- */
  function initSnow() {
    const btn = document.getElementById("snowBtn");
    const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
    let on = reduced ? false : (S.pref("snow") ?? "1") === "1";
    let canvas, ctx, flakes = [], raf;
    function start() {
      canvas = document.createElement("canvas"); canvas.id = "snow"; document.body.prepend(canvas);
      ctx = canvas.getContext("2d");
      const resize = () => { canvas.width = innerWidth * devicePixelRatio; canvas.height = innerHeight * devicePixelRatio; };
      resize(); addEventListener("resize", resize);
      const n = Math.min(90, Math.round(innerWidth / 16));
      flakes = Array.from({ length: n }, () => ({ x: Math.random(), y: Math.random(), r: Math.random() * 1.8 + .6, s: Math.random() * .25 + .08, d: Math.random() * Math.PI * 2 }));
      const tick = () => {
        if (!document.hidden) {
          const w = canvas.width, h = canvas.height, k = devicePixelRatio;
          ctx.clearRect(0, 0, w, h);
          ctx.fillStyle = "rgba(233,242,252,.55)";
          for (const f of flakes) {
            f.y += f.s / 400; f.d += .01; f.x += Math.sin(f.d) / 4000;
            if (f.y > 1.02) { f.y = -.02; f.x = Math.random(); }
            ctx.beginPath(); ctx.arc(f.x * w, f.y * h, f.r * k, 0, 6.283); ctx.fill();
          }
        }
        raf = requestAnimationFrame(tick);
      };
      tick();
    }
    function stop() { cancelAnimationFrame(raf); canvas?.remove(); canvas = null; }
    function apply() { btn.setAttribute("aria-pressed", on); on ? (!canvas && start()) : stop(); }
    btn.addEventListener("click", () => { on = !on; S.pref("snow", on ? "1" : "0"); apply(); });
    apply();
  }

  S.toast = function (msg) {
    const t = document.getElementById("toast"); if (!t) return;
    t.textContent = msg; t.classList.add("show");
    clearTimeout(S._tt); S._tt = setTimeout(() => t.classList.remove("show"), 2000);
  };

  /* ---------- utils ---------- */
  S.esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  S.fmtDate = d => { if (!d) return "—"; const x = new Date(d); return isNaN(x) ? String(d) : x.toISOString().slice(0, 10); };
  S.ago = d => {
    const x = new Date(d); if (!d || isNaN(x)) return "";
    const m = Math.round((Date.now() - x) / 60000);
    if (m < 1) return "just now"; if (m < 60) return `${m}m ago`;
    const h = Math.round(m / 60); if (h < 48) return `${h}h ago`; return `${Math.round(h / 24)}d ago`;
  };
  S.qs = k => new URLSearchParams(location.search).get(k);
  S.pref = function (k, v) {
    try { if (v === undefined) return localStorage.getItem("sentinel.pref." + k); localStorage.setItem("sentinel.pref." + k, v); }
    catch (e) { return null; }
  };
  S.download = function (name, text, type = "text/plain") {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };
  S.copy = async function (text, ok = "Copied") {
    try { await navigator.clipboard.writeText(text); S.toast(ok); } catch (e) { S.toast("Copy blocked — select the text instead"); }
  };

  S.loadJSON = async function (path, fallback, timeoutMs = 8000) {
    try {
      const ctl = new AbortController(); const tm = setTimeout(() => ctl.abort(), timeoutMs);
      const r = await fetch(path, { cache: "no-cache", signal: ctl.signal }); clearTimeout(tm);
      if (!r.ok) throw new Error(r.status);
      return await r.json();
    } catch (e) { return fallback; }
  };

  /* ---------- threat data: pick the freshest engine ----------
     Cloudflare Worker (/api/data/*, refreshed by cron) vs static files (data/*, refreshed by GitHub Action). */
  let _src;
  S.dataSource = function () {
    if (_src) return _src;
    _src = (async () => {
      const [api, stat] = await Promise.all([
        S.loadJSON("api/data/meta.json", null, 5000),
        S.loadJSON("data/meta.json", null),
      ]);
      const t = m => (m && m.updated ? Date.parse(m.updated) || 0 : 0);
      if (api && t(api) >= t(stat)) return { base: "api/data/", meta: api, engine: "Cloudflare Worker" };
      return { base: "data/", meta: stat || {}, engine: "GitHub Actions" };
    })();
    return _src;
  };
  S.data = async function (name, fallback) {
    const src = await S.dataSource();
    const d = await S.loadJSON(src.base + name, null);
    if (d) return d;
    return src.base === "data/" ? fallback : S.loadJSON("data/" + name, fallback);
  };

  /* ---------- severity ---------- */
  S.cvssClass = s => s >= 9 ? "b-crit" : s >= 7 ? "b-high" : s >= 4 ? "b-med" : "b-low";
  S.cvssLabel = s => s >= 9 ? "CRITICAL" : s >= 7 ? "HIGH" : s >= 4 ? "MEDIUM" : "LOW";

  /* ---------- vendor watch (fallback when vendors.json is not yet generated) ---------- */
  S.matchVendor = function (v, text) {
    const t = String(text || "").toLowerCase();
    return (v.match || [v.name]).some(m => t.includes(m.toLowerCase()));
  };
  S.vendorsFromFeeds = function (watch, cves, kev) {
    return watch.map(v => ({
      key: v.key, name: v.name,
      cves: cves.filter(c => S.matchVendor(v, `${c.vendor} ${c.product} ${c.description}`)).slice(0, 25),
      kev: (kev.watch || kev.items || []).filter(k => S.matchVendor(v, `${k.vendorProject} ${k.product}`)).slice(0, 25),
    }));
  };

  /* ---------- risk scoring (5x5) ---------- */
  S.LIKELIHOOD = ["Rare", "Unlikely", "Possible", "Likely", "Almost Certain"];
  S.IMPACT = ["Negligible", "Minor", "Moderate", "Major", "Severe"];
  S.rating = function (score) {
    if (score >= 16) return { label: "Critical", cls: "b-crit", cell: "c-crit" };
    if (score >= 10) return { label: "High", cls: "b-high", cell: "c-high" };
    if (score >= 5) return { label: "Medium", cls: "b-med", cell: "c-med" };
    return { label: "Low", cls: "b-low", cell: "c-low" };
  };

  /* ---------- MITRE ATT&CK Enterprise tactics (kill-chain order) ---------- */
  S.TACTICS = [
    { id: "TA0043", key: "reconnaissance", name: "Reconnaissance" },
    { id: "TA0042", key: "resource-development", name: "Resource Development" },
    { id: "TA0001", key: "initial-access", name: "Initial Access" },
    { id: "TA0002", key: "execution", name: "Execution" },
    { id: "TA0003", key: "persistence", name: "Persistence" },
    { id: "TA0004", key: "privilege-escalation", name: "Privilege Escalation" },
    { id: "TA0005", key: "defense-evasion", name: "Defense Evasion" },
    { id: "TA0006", key: "credential-access", name: "Credential Access" },
    { id: "TA0007", key: "discovery", name: "Discovery" },
    { id: "TA0008", key: "lateral-movement", name: "Lateral Movement" },
    { id: "TA0009", key: "collection", name: "Collection" },
    { id: "TA0011", key: "command-and-control", name: "Command and Control" },
    { id: "TA0010", key: "exfiltration", name: "Exfiltration" },
    { id: "TA0040", key: "impact", name: "Impact" },
  ];
  S.tacticByName = Object.fromEntries(S.TACTICS.map(t => [t.name, t]));
  S.techUrl = id => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;

  /* ---------- STRIDE-LM ---------- */
  S.STRIDE = {
    S: { name: "Spoofing", prop: "Authentication",
      threats: ["an external threat actor impersonating a legitimate user with stolen or phished credentials",
                "an attacker spoofing a trusted service or domain to deceive users",
                "an adversary replaying captured session tokens to impersonate an authenticated user"] },
    T: { name: "Tampering", prop: "Integrity",
      threats: ["a malicious actor modifying data in transit or at rest without authorisation",
                "a compromised third-party supplier inserting malicious code into a software update",
                "an insider altering configuration or records to conceal activity"] },
    R: { name: "Repudiation", prop: "Non-repudiation",
      threats: ["a user or attacker performing actions that cannot be traced due to absent audit trails",
                "an adversary deleting or altering logs to evade accountability"] },
    I: { name: "Information Disclosure", prop: "Confidentiality",
      threats: ["an external threat actor exfiltrating sensitive data",
                "an unauthorised party accessing data through misconfigured storage or APIs",
                "an insider leaking confidential information"] },
    D: { name: "Denial of Service", prop: "Availability",
      threats: ["a threat actor launching a distributed denial-of-service attack",
                "a ransomware operator encrypting critical systems and backups",
                "an adversary exhausting application resources to disrupt service"] },
    E: { name: "Elevation of Privilege", prop: "Authorisation",
      threats: ["an attacker exploiting a software flaw to gain administrative privileges",
                "a low-privileged user abusing misconfigured permissions to access restricted functions"] },
    L: { name: "Lateral Movement", prop: "Segmentation / Least privilege",
      threats: ["an adversary pivoting from a compromised endpoint to other internal systems",
                "an attacker reusing harvested credentials to move across the network"] },
  };

  /* ---------- storage: risk register + attack path ---------- */
  const KEY = "sentinel.risks.v1", PKEY = "sentinel.path.v1";
  const rd = (k, d) => { try { return JSON.parse(localStorage.getItem(k) || "null") ?? d; } catch (e) { return d; } };
  const wr = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); return true; } catch (e) { S.toast("Could not save — browser storage unavailable"); return false; } };
  S.getRisks = () => rd(KEY, []);
  S.setRisks = list => wr(KEY, list);
  S.upsertRisk = function (risk) {
    const list = S.getRisks(); const i = list.findIndex(r => r.id === risk.id);
    if (i >= 0) list[i] = risk; else list.unshift(risk);
    return S.setRisks(list);
  };
  S.deleteRisk = id => S.setRisks(S.getRisks().filter(r => r.id !== id));
  S.newId = () => "R-" + Date.now().toString(36).toUpperCase() + Math.random().toString(36).slice(2, 5).toUpperCase();
  /* attack path step: { id: "T1566", name, tactic: "Initial Access", note } */
  S.getPath = () => rd(PKEY, []);
  S.setPath = p => wr(PKEY, p);
  S.pathText = p => p.map(s => `${s.tactic} (${s.id} ${s.name})`).join(" → ");
  S.renderPath = function (p, opts = {}) {
    if (!p.length) return `<div class="path-empty">${opts.empty || "No attack path yet."}</div>`;
    return p.map((s, i) => `${i ? `<div class="arrow">${opts.vertical ? "↓" : "→"}</div>` : ""}
      <div class="node"><div class="tac">${i + 1} · ${S.esc(s.tactic)}</div>
        <div class="tid">${S.esc(s.id)}</div><div class="nm">${S.esc(s.name)}</div>
        ${s.note ? `<div class="hint">${S.esc(s.note)}</div>` : ""}
        ${opts.controls ? `<div class="ctl"><button data-act="up" data-i="${i}" aria-label="Move up">▲</button><button data-act="down" data-i="${i}" aria-label="Move down">▼</button><button data-act="note" data-i="${i}">Note</button><button data-act="del" data-i="${i}" aria-label="Remove">✕</button></div>` : ""}
      </div>`).join("");
  };
})();

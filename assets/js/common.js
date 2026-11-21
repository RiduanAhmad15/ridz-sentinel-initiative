/* Ridz' // THE SENTINEL INITIATIVE — shared helpers */
(function () {
  const S = (window.Sentinel = {});

  /* ---------- config: edit these ---------- */
  S.config = {
    owner: "Ridz",
    linkedin: "https://www.linkedin.com/",          // TODO: your LinkedIn profile URL
    github: "https://github.com/",                  // TODO: your GitHub repo URL
  };

  /* ---------- nav ---------- */
  const NAV = [
    { href: "index.html", label: "Home", key: "home" },
    { href: "builder.html", label: "Risk Builder", key: "builder" },
    { href: "register.html", label: "Risk Register", key: "register" },
    { href: "intel.html", label: "Threat Intel", key: "intel" },
    { href: "#", label: "STRIDE-LM", key: "stride", soon: true },
    { href: "#", label: "ATT&CK", key: "attack", soon: true },
  ];

  S.mountChrome = function (active) {
    const header = document.createElement("header");
    header.className = "site-header";
    header.innerHTML = `
      <nav class="nav" aria-label="Main">
        <a class="brand" href="index.html"><span class="pac" aria-hidden="true"></span>
          <span>${S.config.owner}' <span class="slash">//</span> THE SENTINEL INITIATIVE</span></a>
        <div class="nav-links">
          ${NAV.map(n => `<a href="${n.href}" class="${n.key === active ? "active" : ""} ${n.soon ? "soon" : ""}"
             ${n.soon ? 'aria-disabled="true" title="Coming in Phase 3"' : ""}>${n.label}${n.soon ? '<span class="tag-soon">SOON</span>' : ""}</a>`).join("")}
        </div>
      </nav>`;
    document.body.prepend(header);

    const footer = document.createElement("footer");
    footer.className = "site-footer";
    footer.innerHTML = `<div class="inner">
      <span>© ${new Date().getFullYear()} ${S.config.owner}' // THE SENTINEL INITIATIVE · Your assessments stay in your browser.</span>
      <span><a href="${S.config.linkedin}" target="_blank" rel="noopener">LinkedIn</a> ·
        <a href="${S.config.github}" target="_blank" rel="noopener">GitHub</a> ·
        ATT&CK® is a registered trademark of The MITRE Corporation.</span></div>`;
    document.body.append(footer);

    const t = document.createElement("div");
    t.className = "toast"; t.id = "toast";
    document.body.append(t);
  };

  S.toast = function (msg) {
    const t = document.getElementById("toast");
    if (!t) return;
    t.textContent = msg; t.classList.add("show");
    clearTimeout(S._tt); S._tt = setTimeout(() => t.classList.remove("show"), 1800);
  };

  /* ---------- utils ---------- */
  S.esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  S.fmtDate = d => { if (!d) return "—"; const x = new Date(d); return isNaN(x) ? String(d) : x.toISOString().slice(0, 10); };
  S.ago = d => {
    const x = new Date(d); if (isNaN(x)) return "";
    const m = Math.round((Date.now() - x) / 60000);
    if (m < 60) return `${m}m ago`; const h = Math.round(m / 60);
    if (h < 48) return `${h}h ago`; return `${Math.round(h / 24)}d ago`;
  };
  S.qs = k => new URLSearchParams(location.search).get(k);

  S.loadJSON = async function (path, fallback) {
    try {
      const r = await fetch(path, { cache: "no-cache" });
      if (!r.ok) throw new Error(r.status);
      return await r.json();
    } catch (e) {
      console.warn("Could not load", path, e);
      return fallback;
    }
  };

  S.download = function (name, text, type = "text/plain") {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type }));
    a.download = name; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };

  /* ---------- severity ---------- */
  S.cvssClass = s => s >= 9 ? "b-crit" : s >= 7 ? "b-high" : s >= 4 ? "b-med" : "b-low";
  S.cvssLabel = s => s >= 9 ? "CRITICAL" : s >= 7 ? "HIGH" : s >= 4 ? "MEDIUM" : "LOW";

  /* ---------- risk scoring (5x5) ---------- */
  S.LIKELIHOOD = ["Rare", "Unlikely", "Possible", "Likely", "Almost Certain"];
  S.IMPACT = ["Negligible", "Minor", "Moderate", "Major", "Severe"];
  S.rating = function (score) {
    if (score >= 16) return { label: "Critical", cls: "b-crit", cell: "c-crit" };
    if (score >= 10) return { label: "High", cls: "b-high", cell: "c-high" };
    if (score >= 5) return { label: "Medium", cls: "b-med", cell: "c-med" };
    return { label: "Low", cls: "b-low", cell: "c-low" };
  };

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

  /* ---------- risk register storage ---------- */
  const KEY = "sentinel.risks.v1";
  S.getRisks = function () {
    try { return JSON.parse(localStorage.getItem(KEY) || "[]"); } catch (e) { return []; }
  };
  S.setRisks = function (list) {
    try { localStorage.setItem(KEY, JSON.stringify(list)); return true; }
    catch (e) { S.toast("Could not save — browser storage unavailable"); return false; }
  };
  S.upsertRisk = function (risk) {
    const list = S.getRisks();
    const i = list.findIndex(r => r.id === risk.id);
    if (i >= 0) list[i] = risk; else list.unshift(risk);
    return S.setRisks(list);
  };
  S.deleteRisk = id => S.setRisks(S.getRisks().filter(r => r.id !== id));
  S.newId = () => "R-" + Date.now().toString(36).toUpperCase() + Math.random().toString(36).slice(2, 5).toUpperCase();
})();

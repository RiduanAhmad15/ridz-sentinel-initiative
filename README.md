# Ridz' // THE SENTINEL INITIATIVE · v1.5.0

**Design by Riduan.** A cybersecurity threat modelling lab. Use it to:
- craft risk statements,
- chain **MITRE ATT&CK** attack paths and frame them with **STRIDE-LM**,
- track live **CVEs, CISA KEV, EPSS** and a **Vendor Watch** for F5, Check Point, MongoDB, VMware, Cisco, Windows, IBM, Drupal, Fortinet, Palo Alto, Ivanti and more.

## Pages
| Page | What it does |
|---|---|
| `index.html` | Home: Threat Pulse, Vendor Watch snapshot, roadmap |
| `builder.html` | Risk Statement Builder: Asset → Threat → Vulnerability → Impact → Consequence, plus STRIDE-LM, ATT&CK techniques, an **attack path**, CVE links and 5×5 scoring |
| `map.html` | **ATT&CK Map** (interactive): click techniques to build an attack path, start from scenario presets, filter with a STRIDE-LM lens, export an ATT&CK Navigator layer, send the path to the builder |
| `intel.html` | Threat Intel: CVEs (CVSS, EPSS, KEV), Vendor Watch, CISA KEV, news |
| `register.html` | Risk Register: saved risks, heatmap, attack paths, CSV/JSON export and import |

## Two feed engines (the site uses whichever is fresher)
1. **Cloudflare Worker** (`worker/index.js`, `wrangler.jsonc`)
   - Serves the site.
   - A cron runs every 10 minutes and refreshes one small job per run: KEV, NVD critical, NVD high, EPSS, each news feed and each vendor. Results are stored in the KV namespace `sentinel-feeds`.
   - Data is served at `/api/data/*.json`, with status at `/api/status`.
2. **GitHub Action** (`.github/workflows/update-feeds.yml`, `scripts/fetch_feeds.py`)
   - Runs every 6 hours and on every push.
   - Writes `data/*.json` and deploys GitHub Pages.

**Optional secrets**
- `NVD_API_KEY`: for faster NVD calls. Add it to both the Worker and the GitHub repo.
- `REFRESH_KEY` (Worker only): lets you refresh a job manually, for example `/api/refresh?job=kev&key=…`.

## Customise
- **Vendors:** `data/watchlist.json` has a match list and an NVD search term for each vendor. Both engines read this file.
- **Links:** edit `Sentinel.config` in `assets/js/common.js`.
- **Blog posts:** edit `data/posts.json`.
- **ATT&CK techniques:** `data/attack-lite.json` holds a curated set of 113 techniques across 14 tactics, with STRIDE-LM mappings.

## Run locally
```bash
python -m http.server 8000        # then open http://localhost:8000
python scripts/fetch_feeds.py     # optional: pull live data
npx wrangler dev                  # optional: run the Worker locally
```

## Roadmap
- **v1.6 Threat Model Canvas:** draw processes, data stores, data flows and trust boundaries, and overlay attack paths.
- **v1.7:** controls and D3FEND mapping for each step of an attack path.

## Privacy and credits
- Risk data and attack paths are stored only in your browser (`localStorage`).
- Data sources: NVD (NIST), CISA KEV and FIRST EPSS. Headlines link to their original publishers.
- ATT&CK® is a registered trademark of The MITRE Corporation.

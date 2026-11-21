# Ridz' // THE SENTINEL INITIATIVE

A cybersecurity threat modelling lab: craft risk statements, map them to **STRIDE-LM** and **MITRE ATT&CK**, and follow a live **CVE / CISA KEV / cyber news** pulse. It's a static site with no backend, hosted free on GitHub Pages.

## Pages
| Page | What it does |
|---|---|
| `index.html` | Home: hero, toolkit tiles, live Threat Pulse, blog posts |
| `builder.html` | Risk Statement Builder: Asset → Threat → Vulnerability → Impact → Consequence, plus STRIDE-LM, ATT&CK, CVE links and 5×5 scoring |
| `register.html` | Risk Register: saved risks, heatmap, CSV/JSON export and import |
| `intel.html` | Threat Intel: CVEs (CVSS, EPSS, KEV flag), CISA KEV, news |

Coming in Phase 3: the STRIDE-LM Workbench, the ATT&CK Explorer and Resources.

## Deploy on GitHub Pages
1. Create a repo (for example `sentinel-initiative`) and push these files to the `main` branch. Include the hidden `.github` folder.
2. Go to **Settings → Pages → Build and deployment → Source** and choose **GitHub Actions**.
3. Go to **Settings → Actions → General → Workflow permissions** and choose **Read and write permissions**.
4. Go to the **Actions** tab, open **Update threat feeds & deploy**, and click **Run workflow**.
5. Your site will be live at `https://<username>.github.io/<repo>/`. Put that link on LinkedIn.

The workflow runs every 6 hours. It pulls fresh data into `data/`, commits it, and redeploys the site.

**Optional:** request a free NVD API key at nvd.nist.gov/developers/request-an-api-key and add it under **Settings → Secrets and variables → Actions** as `NVD_API_KEY`. This makes the NVD fetches faster and more reliable.

## Customise
- **Your links:** edit `Sentinel.config` at the top of `assets/js/common.js` with your LinkedIn and GitHub URLs.
- **Blog posts:** edit `data/posts.json` with your LinkedIn articles (title, date, url, summary).
- **News sources:** edit `NEWS_FEEDS` in `scripts/fetch_feeds.py`.
- **ATT&CK techniques:** edit `data/attack-lite.json`. It holds a curated subset of techniques with suggested STRIDE-LM mappings.

## Run locally
The pages load JSON with `fetch()`, so open them through a local server rather than by double-clicking:
```bash
python -m http.server 8000     # then open http://localhost:8000
python scripts/fetch_feeds.py  # optional: pull live data locally
```

## Privacy
Risk assessments are stored only in each visitor's browser (`localStorage`). Nothing is sent anywhere. Use **Export JSON** to back them up.

## Credits
CVE data: NVD (NIST). KEV: CISA. EPSS: FIRST.org. ATT&CK® is a registered trademark of The MITRE Corporation. Headlines link to their original publishers.

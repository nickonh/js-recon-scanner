# JS Recon Scanner

<p align="center">
  <a href="https://ko-fi.com/thnicko"><img src="https://ko-fi.com/img/githubbutton_sm.svg" alt="Buy me a coffee on Ko-fi" height="36"></a>
  <a href="https://github.com/sponsors/nickonh"><img src="https://img.shields.io/badge/Sponsor-GitHub-ea4aaa?logo=githubsponsors&logoColor=white" alt="Sponsor on GitHub" height="36"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" height="36"></a>
</p>

JS Recon Scanner is a browser extension for passive security reconnaissance of the JavaScript a web page loads. It collects the page's scripts, runs local regex detection over them (128 script patterns plus separate HTML and JSON/XML pattern sets), finds API endpoints and reconstructs their URLs, and exports the findings as HTML, CSV or JSON reports. Optional AI analysis with a provider you choose can review scripts, give per-finding verdicts and remove false positives. It ships as unpacked source for Chrome (Manifest V3) and Firefox (Manifest V2). It is not published in any extension store. The interface is available in Spanish (repo root) and English (`en/`); prebuilt zips for both are attached to each release. The English package also translates the AI prompts (answers in English), the finding cards and the exported reports.

## Disclaimer

Use this tool only on targets you are authorized to test: your own applications, bug bounty programs whose scope allows it, or engagements with written permission. By default the extension is passive. It reads what the page already loads and runs pattern matching locally in your browser. It does fetch script and endpoint URLs the page references, so a scan does make HTTP requests. Optional features send data to third parties (AI providers, Telegram, secret-validation endpoints). Validating a credential you found may be outside a program's rules. You are responsible for what you scan, what you send, and how you use the results. The full
acceptable-use, warranty and liability terms are in [DISCLAIMER.md](DISCLAIMER.md).

## Features

Detection

- 128 regex patterns for scripts: cloud keys (AWS, Azure, GCP, Cloudflare), SaaS and AI provider tokens, JWTs, private keys, database URIs, webhooks, internal IPs and hostnames, and risky client-side code (eval, innerHTML, postMessage with `*`, prototype pollution, hardcoded roles).
- Separate pattern sets for page HTML (comments, hidden inputs, data attributes, admin links) and for JSON/XML response bodies.
- HTTP response-header checks: server and technology disclosure, missing CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy and Permissions-Policy.
- Optional Shannon-entropy detection of high-entropy strings (see Limitations).
- Known libraries and CDN scripts are filtered out to reduce noise.

Discovery

- Scripts are collected from `<script src>`, inline scripts, inline event handlers and Resource Timing entries.
- Webpack lazy chunks are discovered from the runtime and scanned.
- JSON/XML endpoints found in findings are fetched and scanned.
- Implicit URLs are reconstructed from base URLs combined with relative paths.
- Internal API endpoints are aggregated into a single "exposed API surface" finding.
- Manual URL analysis can scan any URL in regex-only, AI-only or regex + AI mode.
- Chrome only: a DevTools page captures network requests and analyzes response bodies.

AI (optional)

- Deep IA: per-script analysis, split into 15,000-character chunks.
- Verdicts per package/URL, batch analysis, and cross-file correlation.
- AI cleanup of false positives before export.
- Multiple API keys with rotation.

Reporting

- Self-contained HTML report, plus CSV and JSON export.
- Triage ("pepitas") that ranks findings and separates reportable findings from posture/recon findings.
- Optional Telegram notifications.

Browsers

- Chrome (MV3): service worker, debug side panel with an event log and a cumulative token counter, and `unlimitedStorage`.
- Firefox (MV2): the same scanner without the side panel and without `unlimitedStorage`.

## How it works

1. You start a scan from the popup. The content script (`content.js`) returns the page's script URLs, inline scripts, inline event handlers, Resource Timing script entries, and the page HTML with script and style contents removed.
2. The background script (`background.js`) runs the pipeline: HTTP headers, then scripts (fetch and regex), then webpack lazy chunks, then HTML, then discovered JSON/XML endpoints.
3. Findings are filtered by minimum severity and deduplicated. URL reconstruction and API-surface aggregation run next, plus any findings captured by DevTools. Scan state moves through `idle -> scanning -> done -> error` and is stored in `storage.local`.
4. The popup shows the findings and runs optional AI actions. It exports HTML, CSV or JSON reports through the `downloads` API.

## Install — Chrome

1. Clone or download this repository.
2. Open `chrome://extensions`.
3. Turn on **Developer mode** (top right).
4. Click **Load unpacked**.
5. Select the `chrome/` folder.
6. Optional: pin the extension, then open a page and click its icon to scan.

## Install — Firefox

1. Clone or download this repository.
2. Open `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on…**.
4. Select `firefox/manifest.json`.
5. Firefox removes temporary add-ons when it restarts, so repeat these steps after each restart.

## Prebuilt packages

Each [release](https://github.com/nickonh/js-recon-scanner/releases) attaches two zips:

| Package | UI language | Contents |
|---|---|---|
| `js-recon-scanner-es.zip` | Spanish | `chrome/` + `firefox/` |
| `js-recon-scanner-en.zip` | English | `chrome/` + `firefox/` |

Unzip and load the folder for your browser with the steps above. The English package translates the
extension interface (popup, options, debug panel, notifications and status messages), the AI prompts
(answers come back in English), the finding cards and the exported HTML/CSV/JSON reports.

## AI setup

AI is optional. To configure it:

1. Open the Options page, either with the gear icon in the popup or from the browser's extension settings.
2. In the AI section, choose a provider and paste your API key. You can also change the model and endpoint.

Providers and default models, as defined in `shared/aiProviders.js`:

| Key | Provider | Default endpoint | Default model |
|---|---|---|---|
| `localserver` | Local server (Anthropic-format proxy) | `http://localhost:8082/v1/messages` | `claude-sonnet-latest` |
| `kimi` | Kimi (Moonshot AI) | `https://api.moonshot.ai/v1/chat/completions` | `kimi-k2.6` |
| `nvidia` | NVIDIA NIM | `https://integrate.api.nvidia.com/v1/chat/completions` | `meta/llama-3.1-405b-instruct` |
| `openai` | OpenAI | `https://api.openai.com/v1/chat/completions` | `gpt-4o` |
| `anthropic` | Anthropic (Claude) | `https://api.anthropic.com/v1/messages` | `claude-sonnet-4-20250514` |
| `groq` | Groq | `https://api.groq.com/openai/v1/chat/completions` | `llama-3.3-70b-versatile` |
| `local` | Local (Ollama / LM Studio) | `http://localhost:11434/v1/chat/completions` | `llama3.1` |
| `custom` | Custom | user-supplied | user-supplied |

If no provider is set, Kimi is used. The popup asks for explicit consent before its AI actions: Deep IA, bulk analysis, package and batch verdicts, and AI cleanup. Consent is stored locally and can be revoked. API keys and other settings are stored in browser sync storage (`chrome.storage.sync` / `browser.storage.sync`), not in the code. Sync storage may sync across your signed-in browsers.

## Permissions

| Permission | Chrome | Firefox | Why |
|---|---|---|---|
| `activeTab` | yes | yes | Access the tab you scan. |
| `storage` | yes | yes | Settings (sync), scan state, history and AI results (local). |
| `unlimitedStorage` | yes | no | Large scan states and AI results in local storage. |
| `downloads` | yes | yes | Save HTML, CSV and JSON reports. |
| `scripting` | yes | no | Script injection into the active tab (MV3 API). |
| `notifications` | yes | yes | Notify you when a scan finishes. |
| `sidePanel` | yes | no | Debug panel (`debug.html`). |
| `*://*/*` (host) | yes | yes | Broad by design. Lets the extension fetch scripts, lazy chunks and discovered endpoints from any origin the page references, including third-party origins, and call the configured AI and Telegram APIs. The content script is also registered on `<all_urls>`. |

## Privacy

See [PRIVACY.md](PRIVACY.md) (in Spanish). There is no telemetry, and nothing is sent to the developer. Data leaves the browser only in these cases:

- **During a scan:** GET/HEAD requests to the scanned page, to the script URLs it references (on any origin), and to discovered endpoints (up to 10 on the same domain and 3 cross-domain).
- **Manual URL analysis:** a request to the URL you enter.
- **AI (opt-in):** script chunks, script URLs and finding excerpts go to the provider you configured. Findings can contain secrets or personal data from the scanned site.
- **Secret validation (opt-in in Options):** a found token is sent to its own issuer's API to check whether it is live. Supported issuers are GitHub, Stripe, Slack, Anthropic and Hugging Face.
- **Telegram (when a bot token and chat id are configured):** finding summaries go to Telegram.

## Reports and triage

The popup exports three formats:

- A self-contained HTML report (a single file with inline script).
- CSV.
- JSON.

The triage layer picks out "pepitas": the findings most worth looking at first, each linked to its full card in the report. It separates **reportable** findings, which are candidates for a bug report, from **posture/recon** findings such as missing headers, technology disclosure and endpoint inventory. These are context, not vulnerabilities on their own. Optionally, findings can go through AI false-positive cleanup before export. Severities and priorities are estimates. Verify every finding manually.

## Limitations

- Firefox uses Manifest V2 and loads only as a temporary add-on. It has no side panel and no `unlimitedStorage`.
- The debug side panel and token counter are Chrome-only. The counter is a meter, not a budget: it never blocks AI calls.
- Regex detection is noisy. Expect false positives such as example keys, public client IDs and minified framework code, and some false negatives.
- In this release, the Options entropy checkbox is not passed to the full page scan, so entropy detection does not run there.
- AI calls cost money and are subject to each provider's rate limits and context limits. Very large scripts are chunked and capped, and long Deep IA runs return partial results after a time limit.
- Manual URL analysis in its default "Regex + IA" mode does not show the consent prompt. If an API key is configured, findings from it are sent to the provider. Use "Solo Regex" if you have not consented.
- The Telegram "enable" toggle in Options is not enforced by the background script. Clear the token or chat id to stop sending.
- Icons ship as PNG (16/48/128), rendered from the SVGs in `icons/`; Chrome does not accept SVG manifest icons.

## Security

Do not open a public issue for a vulnerability **in this extension**. Report it privately through
GitHub Security Advisories:
[github.com/nickonh/js-recon-scanner/security/advisories/new](https://github.com/nickonh/js-recon-scanner/security/advisories/new).
See [SECURITY.md](SECURITY.md) for scope, testing rules and the safe-harbor statement. This is a
volunteer project: no SLA and no bug bounty.

## Contributing

Bug reports, false-positive samples and patches are welcome. Read
[CONTRIBUTING.md](CONTRIBUTING.md) first. It covers the issue templates, the no-secrets rule
(redact as `AKIA…(20)`, never paste client data), the Chrome/Firefox parity rule, and the
contributor license grant that lets the project change license later. Security issues go through
Security Advisories, not issues.

## Support

If the tool saves you time, you can buy me a coffee at
[ko-fi.com/thnicko](https://ko-fi.com/thnicko) or use the **Sponsor** button of this repository
(GitHub Sponsors). Both are voluntary and do not buy support, priority, features or a
service-level commitment. The software remains provided "as is" under [LICENSE](LICENSE).

## Development

There is no build step, no package manager and no bundler. All code is plain classic-script JavaScript loaded with `importScripts` (Chrome service worker), `background.scripts` (Firefox) or `<script src>` (extension pages). Make changes in `chrome/`, reload the extension, then port them to `firefox/` by hand. This matters most for `background.js`, which differs between builds (MV3 service worker with `chrome.*` callbacks vs MV2 background page with `browser.*` promises). The `shared/` files are currently identical copies in both folders. The `en/` tree is the
translated UI copy: keep it in sync when you change a user-facing string, and mirror any runtime
change back to the Spanish tree. Report bugs and questions through [GitHub Issues](https://github.com/nickonh/js-recon-scanner/issues).

## License

MIT © 2026 nickonh. See [LICENSE](LICENSE). The license grants permission to use, modify and
redistribute the code; it does not transfer copyright. A fork must not use the project name or
logo in a way that suggests it is the original or endorsed by the author
([DISCLAIMER.md](DISCLAIMER.md)).

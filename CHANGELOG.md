# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- **README** - added an example configuration for the Generic OpenAI-compatible backend with a hosted
  `/v1` base URL (Morse).

## [1.1.0] - 2026-10-18

### Added

- **Suggested targets, queued by hand** - in both builds, passive findings that point to a
  vulnerability the AI Active Scanner can test are listed in a "Suggested targets" section of the
  AI Active Scanner Queue dialog ("View queue" on the AI Active Scanner tab), with Suggested At,
  Vulnerability, Injection Point, URL and Confidence, and counted as "Suggested: N" in the AI Active
  Scanner status line ("Suggested: N (cap reached)" once the cap below is hit). "Queue N suggested
  targets" and "Queue selected" ask to enable the AI Active Scanner if it is off and then show the
  same "Confirm AI Active Scan" dialog as the context menu; nothing is sent to a target before you
  confirm. With Burp's "Use AI" off in the BApp Store build, the reason is shown and nothing is
  queued. The list is kept in memory for the session only, holds at most 500 entries (the oldest
  are dropped first), is never saved and is emptied when the extension unloads. In the BApp Store
  build these suggestions used to be dropped. Local (non-AI) findings add no suggestions today
  because every class they detect is passive-only.

### Changed

- **Two builds from one repository** - the extension now ships as two JARs built from separate
  source roots. `./gradlew bappJar` builds the BApp Store build, `build/libs/custom-ai-agent-bapp.jar`,
  from the core alone. `./gradlew fullJar` builds the GitHub full build,
  `build/libs/Custom-AI-Agent-full-<version>.jar`, which adds the full-only features as plug-ins.
  `./gradlew shadowJar` and the `-PstoreBuild` flag are gone; `shadowJar` now fails with a message
  naming the two tasks.
- **What the BApp Store build leaves out** - the 51 generic MCP tools (it offers the 8
  extension-native ones), the CLI backends (Claude Code, Codex, Gemini, OpenCode, Copilot), the
  external MCP client and its External MCP Servers section, and the passive-to-active auto-queue.
  None of that code is compiled into the store JAR. A store build loaded over a saved CLI backend
  runs on Burp AI and shows a notice; the saved choice is kept for the full build.
- **Both builds keep the name "Custom AI Agent"**, so they share Burp's settings and encrypted
  secrets, and moving between them loses nothing. The Output banner and a new caption at the bottom
  of Settings > Help name the running build: "Custom AI Agent <version> (BApp Store build)" in the
  store build and "Custom AI Agent <version> (GitHub full build)" in the full build. Load only one
  build at a time: the README explains why (one settings node, one MCP port, one
  `~/.burp-ai-agent` directory).
- **The auto-queue is opt-in** - in the full build, "Auto-queue passive findings for active testing"
  is a new setting on the AI Active Scanner tab, OFF by default for every install, existing ones
  included: an install that had auto-queue on in 1.0.1 starts with it off.
- **The Ollama CLI command and the Open CLI button are full-build only** - the store build's Ollama
  card has neither. The Ollama required-field message for a blank base URL is gone from both builds.
- **The BApp Store build requires Burp's "Use AI" for every provider** - with "Use AI" off, every
  AI backend is refused, not only Burp AI. The full build keeps the 1.0.1 rule.
- **Burp edition requirements** - The BApp Store build runs on Burp Community and Burp
  Professional; it sends AI requests only while Burp's "Use AI" setting is enabled for the
  extension, and with it off it loads and refuses every AI request. For local or CLI AI that does
  not depend on "Use AI", use the GitHub full build: its HTTP and CLI backends do not depend on that
  setting, while Burp AI and the MCP tools `ai_analyze` and `ai_passive_scan` still do.
- **The Burp AI settings card names the real setting** - it now says AI requests need Burp's
  "Use AI" setting enabled for this extension, and where to turn it on: Extensions > Installed >
  Custom AI Agent > Use AI. It no longer names a Burp edition or points at Extensions > Settings.
- **Releases carry both builds** - each GitHub release attaches `Custom-AI-Agent-full-<version>.jar`
  (the GitHub full build) and `Custom-AI-Agent-bapp-<version>.jar` (the BApp Store build,
  `./gradlew bappJar`), each with a `.sha256` in `sha256sum` format, and the release notes open with
  a short "Which JAR?" section. CI and the release now build both JARs and fail if the BApp Store JAR
  contains a full-only class or a CLI backend. One `bom.json` covers both: it lists the full build's
  runtime dependencies, which include every dependency of the BApp Store build at the version the
  BApp Store JAR packages, plus libraries only the full build ships. CI and the release fail if the
  two builds resolve a shared dependency to different versions.
- **The AI scanners start OFF at every load, in both builds** - the passive and active AI scanners
  no longer resume at load; switching one on lasts until Burp unloads the extension. The values a
  1.0.1 install saved are left untouched, so a downgrade still reads them. This is a deliberate
  change for full-build users too.
- **The BApp Store build checks Burp's "Use AI" on every request** - one check in Burp's networking
  layer refuses any AI request, Burp AI included, while "Use AI" is off. The refusal is shown in the
  chat, on the status pill ("AI disabled in Burp"), in the scanner panel ("Paused: Use AI is off")
  and as an MCP tool error. Starting "AI Passive Scan" from the context menu while "Use AI" is off
  shows the reason in a dialog. While the scanner panel shows "Paused: Use AI is off", the passive
  check still files and records its local (non-AI) findings; only the AI analysis is skipped.
- **Health checks on demand in the BApp Store build** - no startup check and no timer. The pill
  reads "Not checked · click to test" until Save, a backend change, a click on the pill, Test
  connection or the first chat message checks it. The full build keeps its startup check and local
  polling.
- **The status pill also follows chat replies, in both builds** - each chat reply on the selected
  backend repaints the pill from its own result, with no extra request. A reply shows "AI: OK", a
  refusal shows "AI disabled in Burp", and any other error shows "AI: Offline" with the error in the
  tooltip. That includes cancelling a message and an error a reachable provider returns, for example
  an unknown model name. The next check or reply repaints it.
- **MCP `ai_analyze` and `ai_passive_scan`** return an MCP tool error with the reason while "Use AI"
  is off, in both builds, and stay in the tool list.
- **Unsafe mode** is shown disabled with "No unsafe tools in this build" when the build has no
  unsafe tools.
- **Drop-in backend JARs** in `~/.burp-ai-agent/backends` load in the full build only. The BApp
  Store build never creates, lists or loads that directory. In the full build, a drop-in JAR built
  against the OkHttp classes or the HTTP helpers that earlier versions bundled no longer loads: the
  failure is written to Burp's error output and no drop-in backend from that directory is registered
  on that load (one class loader serves the whole directory). The extension and its built-in
  backends still load.
- **OkHttp removed** - every AI request goes through Burp's networking in both builds, and neither
  JAR ships OkHttp.
- **Ollama** sends nothing at backend start. When the context window setting is left at its default
  (8192), the extension asks Ollama (`/api/show`) for the model's window before it sends a message,
  through the same "Use AI" check as the chat request (refused in the BApp Store build while "Use AI"
  is off). Until an answer gives a window, it asks again before every message and every retry of one,
  for example when the server has no `/api/show` or its answer holds no window. Once an answer gives
  a window, that connection reuses it. A context window you set yourself is used as is and never
  asked for.
- **Bundled agent profiles** name only the built-in tools and point the model at the session's tool
  catalog. Profiles an earlier version installed in `~/.burp-ai-agent/AGENTS` are kept as they are,
  so an existing install keeps its old copies until you delete them.
- **The AI Active Scan confirmation shows how many hosts** - the context-menu dialog now reads
  "This will send active test payloads to N target(s) on H host(s)."
- **The full build's auto-queue reports only what it queued** - with "Auto-queue passive findings
  for active testing" on, "[AutoQueue] Queued N suggested target(s) to the Active Scanner" counts
  only the targets the AI Active Scanner accepted, and those leave the suggested list. Targets it
  could not queue, for example while Burp's "Use AI" is off, stay in the list and nothing is logged.
- **AI Active Scanner settings apply without a restart** - changing a spinner (max concurrent,
  request delay and the others), the risk level, the scan mode or a checkbox on the AI Active
  Scanner tab, or pressing Save, applies to the next target and never restarts the scanner, so
  pending Collaborator checks and baselines are kept. Only the on/off switch starts or stops it,
  and the switch answers at once. Turning the scanner off shows "Active: Stopping…" in the status
  line until in-flight work has stopped, then "Active: OFF"; after that no new request goes to the
  target, except one that was already sent. Answering Yes to "Active Scanner is disabled. Enable
  it now?" no longer blocks Burp either.
- **Chat send, site-map actions and Test connection no longer freeze Burp** - the Ollama / LM Studio
  check that runs before a chat message, the walk of a selected site-map subtree before any
  context-menu action on it (AI Passive Scan, AI Active Scan, the targeted tests, BountyPrompt), and
  Test connection now run in the background. The dialogs still appear as before ("Ollama is not
  running. Start it now?", the scan confirmations with real target counts taken from the list that
  is actually queued, the Test connection result). If the site map cannot be read, a dialog says
  "Could not read the selected site map subtree." and the action stops.
- **Waits end when you stop them** - backend retries keep their timing but no longer hold a thread,
  and stop at once when a connection is stopped or the extension unloads. Turning the AI Active
  Scanner off ends its request pacing at once. A passive item that arrives while another start of
  the backend is in progress waits up to 10 s for it instead of being dropped. In the full build,
  an OpenCode timeout reports the same timeout message as the other CLI backends. MCP TLS
  certificate generation gives up after 60 s instead of waiting forever.

### Removed

- Dead code with no caller: the legacy MCP tool registrar and its helpers, the unwired `Alerting`
  webhook client, the interactive PTY CLI connection, and the auto-restart health monitor with its
  "auto-restart" setting.

### Fixed

- **The AI Active Scanner Queue dialog closes when the extension unloads**, and its refresh timer
  stops.
- **Unloading leaves nothing running** - no thread, timer, MCP listener or tab listener of the
  extension survives an unload, in both builds. Unload takes about 10 seconds at most. It writes
  nothing when everything stops cleanly, and one Error line for each part that had to be stopped
  forcibly: "Unload: <component> did not stop before the unload deadline" or "Unload: <component>
  was still running at unload and was stopped". Turning MCP on and off quickly can no longer leave
  the port listening. A load that fails part-way is now cleaned up (nothing it started keeps
  running and the MCP port is released) and is still reported to Burp as a failed load.
- **Unloading sends nothing to the AI** - from the moment unload begins, the extension starts no
  new request to an AI provider: a reply in progress is stopped, a tool chain sends no further turn,
  there are no backend retries, and no health or readiness check reaches a provider. A request that
  was already on its way when unload began cannot be recalled. A partly filled passive analysis
  batch is dropped instead of being sent, and an analysis already running sends nothing once unload
  has begun. One Output line gives the count: "[PassiveAiScanner] Unload: dropped N pending passive
  analysis item(s); nothing was sent to the AI backend."
- **Every thread the extension starts is named `burp-ai-agent-...`** and is a daemon thread, so a
  thread dump (`jcmd <pid> Thread.print` or `jstack <pid>`) shows what belongs to the extension and
  none of them can keep Burp from exiting. In the full build, the MCP scanner-task and Collaborator
  registries no longer run background cleaner threads: their entries expire when they are next
  read or written, and unload empties them.

### Security

- **Issue details are HTML-encoded** - every issue the extension creates (AI Active issues found
  through Burp Scanner, AI passive and local passive findings, AI Active Scanner confirmations,
  BountyPrompt issues and issues created through the MCP `issue_create` tool) shows payloads, values
  taken from the target and AI text as literal text in Burp's issue view and reports. `issue_create`
  now escapes what an agent sends, so HTML in its detail, remediation or background shows as text.
  Privacy redaction of cookie values still runs first. When an issue is sent to the AI from the
  issue context menus, or read through the full build's MCP `scanner_issues` tool, its text is
  turned back into plain text before privacy redaction, so tokens, API-key and authorization
  headers and cookie headers in issue text are still redacted under STRICT and BALANCED.
- **Issue text keeps underscores inside words** - issue details and remediation written by the AI,
  by BountyPrompt or through the MCP `issue_create` tool now keep underscores inside words (for
  example `access_token`, `session_id`). Markdown emphasis such as `_italic_` and `__bold__` is
  still removed. Before, every underscore was dropped, which hid such parameter names from privacy
  redaction when the issue was later sent to the AI or read over MCP. One visible side effect: an
  AI passive finding whose title matches no known vulnerability class keeps the underscores in its
  issue name too.

## [1.0.1] - 2026-10-09

### Changed

- **The AI status pill no longer polls the backend every 5 seconds** - local backends (CLI tools,
  Burp AI and HTTP servers on a loopback address) are re-checked every 30 seconds; remote providers
  are checked only at startup, after a settings or backend change, and when the pill is clicked.
  All checks run on a single background thread and never overlap; the tooltip shows when the last
  check ran.
- Bumped slf4j to 2.0.18; updated `actions/setup-java` to v6 in CI.
- CI no longer runs the whole test suite a second time after the fast gate; it now enforces the
  coverage floors on the full test suite and builds and tests the BApp Store JAR
  (`-PstoreBuild=true`).
- Fixed tests that failed intermittently on the macOS and Windows CI runners.

### Fixed

- **Non-ASCII characters corrupted requests to every HTTP AI backend** - Anthropic,
  OpenAI-compatible, NVIDIA NIM, Perplexity, LM Studio and Ollama all received a mangled body
  whenever a prompt held non-ASCII text: the arrows in the bundled agent profiles, accented letters,
  bullets, or emoji in proxied traffic. Symptoms varied by backend: llama.cpp "ill-formed UTF-8",
  LM Studio "invalid_json", LiteLLM `model=None`, Anthropic "surrogates not allowed" / "unexpected
  control character". The body was handed to Burp as text and Burp kept only the low byte of each
  character, so some characters (for example `•`) even became a raw `"` that changed the structure
  of the JSON request. Bodies are now sent as UTF-8 bytes with
  `Content-Type: application/json; charset=utf-8`. Fixes #84, #85, #86 and #88.
- **NVIDIA NIM and Perplexity requests always failed** ("Unrecognized token 'data'") - both
  asked for a streamed response, which the buffered Burp transport then parsed as one JSON
  document. They now send non-streaming requests, and every OpenAI-compatible backend also
  aggregates a streamed (SSE) body for servers that stream regardless.
- **Backend health checks sent billable requests and could bypass Burp's upstream proxy** - NVIDIA
  NIM and Perplexity health checks were real chat completions; they are now a free
  `GET /v1/models`. They no longer fall back to a direct connection, and the Burp transport now
  survives a Settings save, so health traffic keeps going through Burp's upstream proxy.
- **Sending a chat message, flipping a header toggle or picking a backend saved unsaved Settings
  edits** - every send read the values on screen in the Settings tab, saved them and re-applied
  them, so a half-edited setting took effect without clicking Save; with MCP disabled each message
  also cleared the MCP scanner tasks and Collaborator clients (the next turn failed with "Task not
  found"), and with stdio enabled the bridge restarted every turn. The header MCP, Passive and
  Active toggles, the backend picker and the matching Settings-tab switches did the same on every
  click (shipped in 1.0.0): they saved every unsaved Settings edit, a half-made privacy downgrade
  included, applied it only partly (custom redaction patterns, MCP privacy and the audit setting
  were not updated), the MCP switches applied unsaved MCP settings such as the port, and a click
  made while Save settings was still writing could write part of the old settings back; the AI
  status pill also checked the on-screen backend settings. Each toggle or backend pick now saves
  only the value you changed onto the saved settings, the MCP switches apply the saved MCP
  settings, the chat, its privacy pill, the header safety indicator and the AI status pill use
  what is actually in effect, and the Settings tab shows an "Unsaved changes" marker until you
  click Save settings.
- **Chat follow-up messages lost the captured request/response context and the tool catalog from
  the second message on** (shipped in 1.0.0) - every backend that rebuilds the conversation from the
  chat history (the HTTP backends, Burp AI, and the CLI backends other than Claude CLI, which keeps
  its own session) received only the text typed in earlier turns, so the context sent with "Send to
  AI", the MCP tool catalog and earlier tool results were missing, and a first message that failed
  or was cancelled lost the context and the catalog for the whole chat. The history now carries each
  turn as it was sent (each backend still trims its oldest turns to its history limit), and a failed
  or cancelled message sends the context and the catalog again. After the privacy mode becomes
  stricter or you switch backend, earlier turns are resent only as the text you typed and the
  captured context is not sent again. Nothing new is saved with the project.
- **AI scans and the MCP `http1_request` / `http2_request` tools could not test targets with a
  self-signed or internal-CA certificate** (shipped in 1.0.0) - the AI active scanner, the Burp
  Scanner AI check and both tools required upstream TLS certificate verification. They now follow
  Burp's own TLS settings, and requests to AI providers still verify the certificate.
- **The AI active scanner re-sent the original request once per insertion point and vulnerability
  class before testing** (shipped in 1.0.0) - a right-click AI scan of a request with eight
  injection points over every vulnerability class (48 classes in FULL mode) replayed the request
  384 times before its payloads. One baseline per request is now shared by all of its targets
  (right-click scans and passive-scanner follow-ups) for up to 5 minutes, and a failed baseline is
  retried rather than reused.
- **The Burp Scanner AI check bypassed the scan's resource pool** (shipped in 1.0.0) - it sent
  through the extension's own HTTP client instead of the one Burp gives each scan check, so the
  scan's resource pool, pause and session-handling rules did not apply; it also slept inside
  Burp's scanner thread for the AI request delay and re-sent the base request before every
  time-based payload. It now sends through the scan's client, measures the time-based baseline once
  per insertion point, and the Delay (ms) setting applies only to the AI active scanner queue.
- **Burp Scanner filed `[AI Passive]` issues while the AI passive scanner was off, and
  filed them twice while it was on** (shipped in 1.0.0) - every passive audit in Burp Professional
  ran the extension's local checks (request smuggling indicators, a missing CSRF token, serialized
  data, an executable upload) and filed their issues even though the AI passive scanner is off by
  default; with it on, each finding was filed a second time under another name (for example
  "Potential CSRF (Missing Token)" and "CSRF"). With the AI passive scanner off, the Burp Scanner
  check now files nothing; with it on, it files each local finding once, under the `[AI Passive]`
  name the AI passive scanner gives it (for example `[AI Passive] CSRF`), and records its audit
  entry once. Issues already filed by 1.0.0 keep their old names. Right-click AI passive scans
  still file their local findings.
- **AI passive issues were filed under the wrong vulnerability class and could auto-queue the
  wrong active tests** (shipped in 1.0.0) - the class in an `[AI Passive]` issue name was found
  by searching the title for short acronyms as plain text, so they matched inside other words
  ("ato" in "Indicators", "Validator" or "Actuator", "rce" in "Source", "Resource" or "Force",
  "sso" in "Associated", "idor" in "Corridor", "sql" in "NoSQL"). The local request smuggling
  check was filed as `[AI Passive] ACCOUNT_TAKEOVER`, JavaScript source map findings as
  `[AI Passive] CMDI` and NoSQL injection as `[AI Passive] SQLI`; with the AI active scanner and
  "Auto-queue passive findings" on, those findings could queue account-takeover or
  command-injection tests against the request. Acronyms such as SQL, XSS, RCE, SSRF, ATO, SSO,
  IDOR, JWT and CORS now match only as whole words, NoSQL is checked before SQL, and MySQL /
  PostgreSQL / MSSQL / SQLite error titles still count as SQL injection. Issues already filed
  under the old names keep them.
- **Large bodies could lose content behind "REDACTION INCOMPLETE" markers on slow or busy
  machines** - which parts were dropped depended on CPU load, so the same request could redact
  differently from one run to the next. Redaction now bounds each pattern by a
  deterministic amount of work, so the same input always redacts the same way.
- **`ai_passive_scan` did nothing on Burp 2026.9 and later** (shipped in 1.0.0) - from Burp
  2026.9, proxy history entries are no longer `HttpRequestResponse` objects, so the MCP
  `ai_passive_scan` tool failed silently with a ClassCastException. History entries are now
  converted before scanning. Thanks to @shaman4ik for the report and root cause (#90).

### Security

- **Target-controlled text could alter the structure of AI backend requests** - the same low-byte
  conversion turned `Ģ`/`•` into `"`, `ŝ` into `]` and `Ž` into `}`, so content from a scanned page
  or a proxy-history tool result could close a JSON string and inject members (for example an extra
  system-role message or a different `model`). Fixed by sending UTF-8 bytes (#84, #88). Redaction
  was not bypassed, because it runs before serialization.
- **Right-click "send to AI" context leaked data the privacy mode promised to hide** - (a) the
  `url` field of a captured request was sent raw next to the redacted request, so query-string
  tokens (for example `access_token=`) leaked in BALANCED and STRICT, and the real hostname leaked
  in STRICT; the preview showed a redacted URL that was not the one sent. (b) Scanner issue name,
  detail and remediation were sent unredacted in every mode, including session IDs in URLs and
  bearer tokens or JWTs quoted in the detail. (c) In STRICT, only the `Host:` line was anonymized,
  so the item's own hostname still appeared in `Referer`, `Origin`, `Location` and absolute URLs
  in bodies. (d) The BountyPrompt `[HTTP_Requests_Parameters]` tag sent parameter values such as
  JWTs and secrets verbatim (only a parameter-name filter applied), and user custom patterns never
  applied there. URLs now go through one fail-closed URL redactor (an unparseable or
  scheme-relative URL no longer comes back raw), issue text and every parameter line go through
  the redaction pipeline, and STRICT aliases the item's own hostname everywhere in the captured
  text. Known remaining gap: hostnames other than the item's own are still not anonymized in free
  text in STRICT (tracked follow-up).
- **The AI scanners kept the settings from extension load** - the passive and active AI scanners
  and the Burp Scanner checks read a copy of the settings taken when the extension loaded, so a
  privacy mode or backend change made in Settings never reached them until Burp restarted: passive
  scans kept redacting with the old privacy mode, the passive scanner switched the shared AI backend
  back to the startup one (possibly a cloud backend after a local one was picked), and the active
  scan check kept the startup risk level, scope and delay. They now read the last saved settings on
  every use.
- **Audit logging wrote the MCP token, API credentials and full prompts to disk in clear** (shipped
  in 1.0.0) - with audit logging on, every prompt record in `audit.jsonl` and `bundles/` carried the
  MCP server token and custom header values such as `X-Custom-Auth` or `apikey`, and the prompt, the
  captured context, every response chunk and provider error text were written in clear, contrary to
  the documented hashes-only default. The files were created with the default umask (typically 0644
  files and 0755 directories), so other local accounts could read them wherever the home directory
  allows it, and the folders were created even with audit logging off. Records now keep only header
  names and environment variable names, never their values, and the backend URL without credentials
  or query; prompts, context, responses, error messages and active-scan payloads are recorded as a
  SHA-256 and a byte length unless the new Verbose audit switch (next to Audit logging, off by
  default) is on; scanner records keep target URLs without their query string; files are created
  owner-only on macOS and Linux and older ones are tightened on the next write; nothing is created
  until audit logging writes something; the Audit logging tooltip no longer claims that changes to
  the log are detected. Files written by earlier versions are left as they are: if audit logging was
  on, they may hold the MCP token and full prompts, so regenerate the MCP token and delete them if
  needed.
- **The AI active scanner replayed state-changing requests at every risk level** (shipped in
  1.0.0) - the IDOR/BOLA test re-sent the original request with neighbouring IDs whatever its
  method, so a DELETE, PUT, PATCH or POST was replayed against other objects even at SAFE, and the
  403 bypass switched requests to POST or PUT. Now a request whose method is not GET, HEAD or
  OPTIONS is replayed with neighbouring IDs only at DANGEROUS (below it the IDOR test is skipped and
  the Output tab says why), and method switching tries only GET and HEAD below DANGEROUS.
- **Links in chat replies opened any kind of address without asking** (shipped in 1.0.0) - a
  markdown link in an AI reply or in tool output, text the scanned target can influence, became
  clickable whatever its URL, and a click opened it at once without showing the address or asking.
  On Windows a `file:` link makes the system connect to the named host over SMB, which can leak the
  user's NTLM credentials. A quote in the link address also broke out of the generated link and
  could add HTML attributes to it. Now only http and https links to a named host, with no `user@`
  part, are clickable, and any other link is shown as plain text; a click first asks, shows the full
  address and opens it only on Open; quotes in link addresses are escaped.
- **The bundled Netty and Jackson libraries had known advisories** (shipped in 1.0.0) - the
  extension JAR bundled Netty 4.1.119.Final, which Ktor 3.1.3 pulls in to run the MCP server, and
  Jackson 2.22.1, the JSON library. Netty is now pinned to 4.1.138.Final through the Netty BOM
  without changing Ktor, and Jackson is now 2.22.3.

## [1.0.0] - 2026-08-22

First stable release. The whole line is a security-correctness milestone: an external review of
`0.9.2` on 2026-08-05 confirmed two exploitable defects by running the shipped code, and this release
fixes both plus the wider class of issues the same review surfaced. **Users on 0.9.0-0.9.2 should
read [SECURITY.md](SECURITY.md#security-advisories) and act on it** - one of the two requires
rotating credentials that may already have been disclosed to a third party.

### Security

- **SEC-04 (critical) - MCP access-control checks did not run on resolved routes.** The interceptor
  was registered *after* the `routing` block in Ktor's `Call` phase, and Ktor runs same-phase
  interceptors in registration order, so any request whose route resolved was served by its handler
  before the checks ran. With external access enabled, unauthenticated `POST /message` and SSE
  connects reached the MCP handler instead of being rejected with `401`; in local mode the
  Origin/Host/User-Agent checks and the security response headers were inert on matched routes. The
  access-control decision now runs in the `Plugins` phase, ahead of routing, and the
  `POST /__mcp/shutdown` handler keeps its own in-handler check as defence in depth.
- **PRIV-05 (high) - session cookies reached AI backends unredacted in STRICT and BALANCED.** The
  passive scanner emitted a cookies section as bare `name=value` pairs, dropping the `Cookie:` prefix
  the redaction rule keyed on, and sensitive-key matching was an exact match against a fixed list.
  Values named `JSESSIONID`, `PHPSESSID`, `connect.sid`, `auth_token`, `csrftoken` and `remember_me`
  went verbatim to the configured backend. Redaction now recognises real-world cookie names and
  covers the scanner's own sections.
- **SEC-06 - model-emitted tool calls require a user decision.** A tool call parsed out of *model
  output* no longer executes against Burp until you approve it. Every tool carries a security tier:
  `AUTO` (read-only and bounded output), `CONFIRM` (offers approve-for-session) or `CONFIRM_EACH`.
  Resolution fails closed - an unknown tool name resolves to `CONFIRM_EACH`, and every
  `ext:`-namespaced external tool does so before the catalog is consulted. Denying returns a neutral
  "not authorised, do not retry" result rather than an error. Recorded in ADR-15.
- **SEC-07 - the MCP token is no longer disclosed during a port takeover.** The bind-conflict
  takeover path presented `Authorization: Bearer <token>` to whatever held the port, and the probe
  could not establish that holder's identity: the `X-Burp-AI-Agent: mcp` marker is echoable by any
  local process, and in external mode it was not checked at all. The client now presents
  `McpTakeoverProof` - `HMAC-SHA256(key = token, message = "burp-ai-agent/mcp-takeover|v1|<host>:<port>|<10s window>")` -
  so there is no secret to harvest. The server accepts either the proof or the legacy bearer form, so
  driving the endpoint by hand still works. Recorded in ADR-16.
- **SEC-07 - loopback TLS takeover is pinned to the extension's own certificate.** `openConnection`
  previously installed a blanket-accept trust manager and an always-true hostname verifier on
  loopback. It now pins the server's leaf certificate to the one in `tlsKeystorePath`, compares with
  `MessageDigest.isEqual`, and installs no TLS override at all when no pin can be read - failing
  closed rather than falling back to trusting an unidentified listener.
- **SEC-07 - `SsrfGuard` classifies alternate IPv4 notations.** A backend or MCP base URL written in
  decimal, octal or hexadecimal (`http://2852039166/` for `169.254.169.254`) was rejected at a
  dotted-quad regex and skipped classification entirely, so the private/link-local advisory could be
  sidestepped by notation alone. Literals are now parsed and classified identically to their
  dotted-quad equivalent, while performing strictly *less* name resolution than before - the
  classifier now resolves nothing at all. Loopback stays excluded, so local Ollama and LM Studio
  users see no new warning.
- **QUAL-06 - shell arguments are quoted by allowlist.** `shellEscape` quoted by denylist, so an
  argument carrying shell metacharacters without whitespace (`foo;id`, `$(cmd)`) could reach `sh -c`
  unquoted - a settings-import-to-command-execution path. Anything outside `[A-Za-z0-9._/-]` is now
  quoted.
- **An advisory now ships with the project.** [SECURITY.md](SECURITY.md#security-advisories) names
  the affected versions, the impact and the required user action for SEC-04 and PRIV-05, and the
  documentation site carries the same statement.

### Added

- **MCP token strength floor.** `Defaults.MCP_MIN_TOKEN_LENGTH` plus an advisory notice when a
  configured token is weak. Advisory only - it does not block - but a weak token matters more now
  that the takeover proof is an offline verifier for it (recorded as a residual in ADR-16).
- **A non-loopback TLS takeover diagnostic**, so a bind conflict against a non-loopback host explains
  why the takeover was skipped instead of failing silently.
- **ADR-15, ADR-16 and ADR-17** in `DECISIONS.md`, recording the tool-call trust boundary, the
  takeover credential decision with all seven accepted residuals, and the EDT-enforcement
  disposition.

### Changed

- **EDT confinement (REL).** Tool execution, backend HTTP and MCP `stop()` moved off the Swing event
  dispatch thread, so a slow backend or a hung MCP shutdown can no longer freeze Burp's UI.
- **Scheduler and process robustness (REL).** Recurring tasks are guarded against death-by-exception,
  the CLI output race is fixed, and unbounded resource use in the scanner and CLI paths is capped.
- **`ChatPanel`'s EDT enforcement is documented as a test-only mechanism.** It is a JVM `assert`,
  which is inert unless `-ea` is passed, so it never reported in production Burp. `tasks.test` runs
  with `-ea`, so it is a real gate in CI - and now says so rather than reading as a runtime guarantee
  (ADR-17).
- **The at-rest encryption claim is stated accurately** in `README.md`, `SPEC.md`, `SECURITY.md` and
  the documentation site: `SecretCipher` encrypts secrets with AES-256-GCM under a per-install master
  key, and that master key is stored in Burp Preferences beside the ciphertext. It defends against
  casual inspection of a preferences file or an export, not against a local attacker.

### Fixed

- **The detekt baseline shrinks rather than grows** - 1096 to 1040 entries, with 45 of the 56
  removals backed by a real source fix rather than a stale-entry prune, and no finding from this
  milestone added to it.

### Testing

- Test suite grown from 660 to **1131 tests across 158 classes**. Line coverage on the
  security-relevant packages rose against the 2026-08-05 baseline: project-wide 34% to **58.14%**
  line and 23% to **35.75%** branch, with `redact` at 96%, `config` at 96%, the `mcp` tree from
  61.8% to **71.0%** and `mcp/schema` from 48.6% to **97.9%**.

## [0.9.2] - 2026-07-29

### Fixed

- **Chat broken on Windows for HTTP backends (#80)**: the pre-send LM Studio / Ollama health check ran `api.http().sendRequest` on the Swing event dispatch thread, which Burp rejects ("Extensions should not make HTTP requests in the Swing event dispatch thread"), so sending a message failed. `MontoyaHttpTransport` now offloads the request to a short-lived worker thread when it is invoked on the EDT.

### Changed

- Bumped Jackson to 2.22.1 (#75) and OkHttp to 5.4.0 (#76); updated `actions/checkout` to v7 in CI (#72). (The Kotlin 2.4 / kotlinx / Ktor 3.5 upgrades remain deferred — Ktor 3.5 breaks MCP server startup while the MCP SDK is pinned at 0.5.0.)

## [0.9.1] - 2026-07-29

### Fixed

- **Startup crash on restart when external MCP servers were configured (#81)**: `loadExternalMcpServers()` could abort extension load when the stored `mcp.external.servers.v1` value was the empty-array sentinel `"[]"` (which a fresh install wrote), because a kotlin-reflect `Throwable` from jackson-module-kotlin escaped the fail-soft `catch`. Empty / `"[]"` values now short-circuit without Jackson, the loader fails soft on any `Throwable`, and an empty server list is stored as `""` rather than `"[]"`.
- **Copilot CLI backend (#78)**: removed automatic `--quiet` injection from Copilot command building (and strips legacy `--quiet` from saved Copilot extras) because current Copilot CLI versions no longer support that flag; the backend now uses the supported `--silent` for clean non-interactive output. (Thanks @0-0eth0, #79.)
- **BApp Store code-review remediation ([extension-portal#231](https://github.com/PortSwigger/extension-portal/issues/231))** — addressed every finding from PortSwigger's automated code reviewer ahead of resubmission:
  - **Active scan check on the modern API**: `AiScanCheck` now implements `ActiveScanCheck` (`doCheck` + `checkName`) and registers via `registerActiveScanCheck(..., PER_INSERTION_POINT)` instead of the deprecated `ScanCheck` / `registerScanCheck()`.
  - **Context menu no longer blocks the UI thread**: right-clicking from the site-map tree no longer scans the entire site map on the EDT (the subtree expansion is deferred until an action runs), and BountyPrompt definitions are cached off-thread — primed at startup and re-primed on settings save — instead of listing the prompt directory and parsing JSON on every right-click.
  - **Scanner threads no longer block**: the active-scan throttle sleeps only the remaining interval rather than the full delay on top of each request, and SSRF out-of-band confirmation is now asynchronous (a single shared Collaborator client plus one 60-second poller) instead of holding a scanner thread for up to 30 seconds per target.
  - **Robustness**: the agent health monitor guards against uncaught exceptions so auto-restart can't silently stop; the `response_body_search` MCP tool caps user-supplied-regex input to 64 KB (ReDoS bound); and the active scanner's request-executor shutdown on extension unload was hardened.

## [0.9.0] - 2026-06-26

### Added

- **Native Anthropic backend (CAP-01)**: a new **Anthropic** option in Settings > Backend that calls the Anthropic Messages API (`/v1/messages`) through Burp's `MontoyaHttpTransport` — not a vendored SDK — so all Anthropic traffic appears in **Proxy > HTTP history**. Includes an editable model field (defaults to a current Claude alias), token counting, and an API key encrypted at rest. Streaming is single-chunk/proxy-visible (matching the other HTTP backends); native tool-use and prompt caching are deferred to a future release.
- **External MCP client (closes #41, CAP-02)**: register external/custom MCP servers over **SSE** or **stdio** in Settings > MCP > External Servers; their tools appear alongside Burp's built-in tools in the agent's tool preamble. Auth tokens are encrypted at rest, external tool output is wrapped in an explicit **trust-boundary marker** before entering the AI context (prompt-injection guard), every external invocation is audit-logged, and a soft SSRF warning covers external MCP URLs.
- **Per-session token-budget guardrails (CAP-04)**: configurable warn threshold and hard cap; the passive scanner pauses when the cap fires and the chat shows a warning banner when the threshold is crossed.
- **MCP proxy-history listener-port filter (closes #70, CAP-03)**: filter `proxy_http_history` tool output by Burp listener port.
- **Secrets encrypted at rest (SEC-01)**: all stored secrets (backend API keys, `mcp.token`, the TLS keystore password, and external-MCP bearer tokens) are encrypted with **AES-256-GCM** (`javax.crypto`) using a per-install master key; a one-time idempotent migration encrypts existing plaintext values; secrets never appear in logs.
- **Pre-send secret tripwire (PRIV-03)**: a post-redaction tripwire scans the final outbound payload for high-entropy secrets and warns the user (warn-with-confirmation, non-blocking) before anything leaves Burp; "send anyway" decisions are audit-logged and flagged in the preview dialog; fires on all three outbound paths (chat, passive scanner, MCP tool output).
- **Redaction-coverage indicator (PRIV-04)** and **user-configurable custom redaction patterns (PRIV-02)**: the context-preview dialog flags when a known secret shape survived redaction; users can add custom regex patterns, validated against a ReDoS-timeout guard before being accepted.
- **Documentation**: new `docs/anthropic-backend.md` and `docs/external-mcp-servers.md` guide pages.

### Changed

- **Host anonymization now uses real HKDF (PRIV-01)**: STRICT-mode host anonymization uses HMAC-SHA256 (HKDF extract/expand) instead of salted SHA-256, matching the documented privacy guarantee.
- **Redaction covers request/response bodies (PRIV-02)**: `x-www-form-urlencoded` (including the leading field) and JSON bodies are redacted in STRICT/BALANCED modes — not just header lines — with a ReDoS/performance guard on large bodies.
- **TLS keystore password no longer exposed on the process command line (SEC-02)**: the MCP TLS keystore is generated in-JVM, removing the `keytool -storepass` subprocess.
- **Soft SSRF guard on backend and MCP URLs (SEC-03)**: a non-blocking warning when a configured base URL resolves to a non-loopback private/link-local address.
- **All HTTP backends route through the `CircuitBreaker` with consistent timeouts (REL-03)**: no backend can bypass `MontoyaHttpTransport`.
- **Reliability hardening (REL-01, REL-02)**: ChatPanel session state is EDT-confined (verified by a concurrency test); CLI temp files are deleted via `finally` + `deleteOnExit`; MCP server shutdown is bounded; host-anonymization maps are LRU-bounded.
- **Build and quality hardening (QUAL-02/03/04/05)**: detekt static analysis and a blocking ktlint gate were added with committed baselines; `generateBuildFlags` is wired via `sourceSets` so `./gradlew ktlintCheck` runs standalone; scanner/CLI/cache test coverage was raised; silently-swallowed exception sites were audited.
- **Internal refactor (QUAL-01)**: the three largest files — `McpTools.kt`, `SettingsPanel.kt`, and `PassiveAiScanner.kt` — were split into focused, same-package files with **no behaviour change** (full test suite green before and after each extraction; ServiceLoader registration intact).

### Fixed

- **CLI command-timeout failure (#71, REL-04)**: diagnosed and fixed with a configurable timeout and an actionable error message, plus a regression test.

## [0.8.0] - 2026-06-02

### Added

- **Design-system module (UI/UX Overhaul)**: a small reusable styling foundation — `DesignTokens` (spacing, typography, and theme-aware color tokens sourced from Burp's look-and-feel) plus shared Swing builders in `Components.kt` (section panels, labeled field rows, help text, buttons, and a collapsible `AccordionPanel`). It is the single styling source for the settings UI and re-themes automatically when Burp switches between light and dark.
- **Two-artifact build for BApp Store compliance (#231)**: `./gradlew shadowJar -PstoreBuild=true` produces the store artifact `Custom-AI-Agent-0.8.0.jar`; the default `./gradlew shadowJar` produces `Custom-AI-Agent-full-0.8.0.jar`. A generated `BuildFlags.STORE_BUILD` constant gates which MCP tools register at runtime.
- **MCP scope hardening (#69)**: a new **Restrict MCP tools to in-scope hosts** setting (`mcpScopeOnly`) backed by an `McpScopeFilter` (`filterInScope` / `rejectIfOutOfScope` / `deriveScopeUrl`) that is enforced on every scope-aware MCP tool, so an external MCP client can no longer reach out-of-scope targets through Burp.
- **Small Model Mode (#69)**: a toggle (`smallModelMode`) that caps chat context to roughly 1500/750 characters per request/response so small local models are not overflowed, plus a KB-denominated MCP tool body-cap spinner (`mcpMaxBodyKb`) with a lower floor for tighter control over how much data MCP tools return.

### Changed

- **MCP tools in the BApp Store build expose only extension-native AI capabilities (#231)**: the store build no longer exposes generic Montoya-API tools over MCP (those are provided by PortSwigger's official MCP Server). The store artifact registers only the 8 extension-native AI tools (`status`, `issue_create`, `ai_analyze`, `ai_passive_scan`, `ai_findings_recent`, `redact_preview`, `ai_audit_query`, `ai_backends_list`); the full GitHub build keeps all tools for users who prefer the all-in-one setup.
- **MCP Tools settings tab redesigned**: tools grouped extension-native (AI) vs generic (Montoya), each tagged with a store-build / full-build indicator, with search/filter and per-group bulk toggles — replacing the previous flat, cluttered list.
- **All Settings tabs rebuilt on the design system**: Backend, Privacy & Logging, Passive/Active Scanner, Prompt Templates, Custom Prompts, MCP, Help, and Burp Integration share consistent layout, spacing, labels, and one-line descriptions; the dense scanner tabs use collapsible sections; every tab honours Burp's light/dark theme through tokens (no hardcoded colors). Settings keys and persistence are unchanged — saved configurations load as-is.
- **AI MCP tools verify that AI is enabled (#231)**: the AI-calling MCP tools (`ai_analyze`, `ai_passive_scan`, …) check `ai.isEnabled()` before issuing a request, so the configured AI setting is respected. Independent third-party backends (Ollama, the CLI agents, OpenAI-compatible, …) remain usable when Burp's built-in AI is off.
- **All AI HTTP backend traffic routes through Burp's network stack (#69)**: the HTTP backends (Ollama, LM Studio, NVIDIA NIM, Perplexity, OpenAI-compatible) now both send and health-check exclusively through Burp's Montoya HTTP transport. The silent direct-OkHttp fallback was removed and the send path now fails fast if no Burp transport is wired, so AI-backend traffic can no longer bypass Burp's upstream proxy, TLS, and logging. Transport is injected via new per-backend `setHealthCheckTransport(...)` setters, keeping the public `AiBackend` interface unchanged.

### Fixed

- **Passive AI scanning now runs as a Montoya `PassiveScanCheck` (#231)**: AI passive analysis is registered via `api.scanner().registerPassiveScanCheck(...)` instead of a `ProxyResponseHandler`, so findings flow through the scanner with proper scoping and issue reporting. The old proxy-response handler was removed.
- **OpenAI-compatible backend (#68)**: clearer diagnostics on HTTP 400 responses, and no longer sends an empty `Authorization: Bearer` header when no API key is configured.
- **Copilot CLI backend (#67)**: the prompt is now passed as the `-p` value and stdin EOF is forced, fixing a hang where the CLI waited for input that never came.
- **Windows CLI backends (#66)**: backslashes in CLI executable paths are preserved instead of being mangled during command tokenization.

## [0.7.0] - 2026-05-15

### Added

- **Perplexity backend (#59)**: dedicated `Perplexity` factory in **Settings → Backend** with the standard URL / Model / API key / Headers / Timeout fields. Targets `https://api.perplexity.ai/chat/completions` (no `/v1` prefix) and ships sensible defaults for the Sonar family (`sonar`, `sonar-pro`, `sonar-reasoning`, `sonar-reasoning-pro`, `sonar-deep-research`, `r1-1776`). The model is a free-form field so any future Perplexity model name works without an extension update. ServiceLoader registers the factory automatically; no MCP / settings migration needed.
- **AI scan on selected insertion point (#46)**: new right-click entry **"AI Scan on Selected Insertion Point"** that scopes an active scan to the parameter / header / JSON field overlapping the user's text selection in the request editor. Resolves URL/BODY/COOKIE parameters via Montoya's `ParsedHttpParameter.valueOffsets()`, falls back to header line matching and JSON/XML body field substring match. Reuses the existing vuln class picker (`showVulnClassSelectionDialog`) and queues one `ActiveScanTarget` per selected class with priority 60 so insertion-point scans jump ahead of the background passive queue. The menu item is hidden when there is no editor selection or the selection misses every candidate.
- **Custom prompt library UX (#47)**: the Settings → Prompt Templates editor gains:
  - A live **search filter** that matches case-insensitively across title and prompt text.
  - A **★ Favorite** toggle that pins entries to the top — favorites are persisted, surfaced first in the right-click submenus, and round-trip through import/export.
  - **JSON Import / Export** buttons. Export writes a pretty-printed `.json` with favorites first; import merges by id (existing entries replaced, new ones appended) and de-duplicates the input file defensively so malformed exports cannot introduce ambiguous ids.
  - Move Up / Down now respects the favorites grouping so reorders cannot scramble it.

### Changed

- **`OpenAiCompatibleBackend` is more configurable, no behavior change for existing backends**: two new constructor parameters with backwards-compatible defaults, used to wire Perplexity into the same code path as NVIDIA NIM / Generic OpenAI-compatible without forking the connection class.
  - `chatCompletionsBasePath: String = "/v1/chat/completions"` — overridden by Perplexity to `"/chat/completions"` because its API has no `/v1` prefix. The bare-host fallback in `buildChatCompletionsUrl` now uses this value; explicit `/v\d+` user URLs are unaffected.
  - `supportsJsonObjectResponseFormat: Boolean = true` — Perplexity's Sonar API rejects `{"type":"json_object"}`, so the connection skips the `response_format` field for that backend even when callers (e.g. the passive scanner) set `jsonMode = true`. Scanner prompts continue to ask for JSON in the system message.
- **`AgentSettings` schema (additive)**: 5 new optional fields (`perplexityUrl`, `perplexityModel`, `perplexityApiKey`, `perplexityHeaders`, `perplexityTimeoutSeconds`) and 1 new optional field on `CustomPromptDefinition` (`isFavorite`). All default to safe values, so saved settings from earlier versions load unchanged. No `migrateIfNeeded` bump required.
- **Custom prompt library order on save**: `CustomPromptLibraryEditor.snapshot()` now persists entries with favorites first. Right-click submenus iterate library order via `filterForMenu`, so the visible menu order matches the editor without any extra sorting.
- **Safety indicator in the main tab header**: replaced the full-width red "safety strip" under the top bar with a compact `Safety: OK / Warn / Risk` pill placed alongside the existing MCP / AI / Session badges. The pill background encodes the level (`statusRunning` / `statusTerminal` / `statusCrashed`) and the full four-flag breakdown (Privacy mode, MCP exposure, Unsafe state, passive/active scanners) stays available as an HTML tooltip. Theme switches in Burp re-paint the pill without a plugin reload.
- **Settings panel — new "Custom Prompts" tab**: the previous "Prompt Templates" tab is split in two. "Prompt Templates" now hosts only the request / issue prompt fields; a new dedicated **Custom Prompts** tab consolidates the prompt library editor and the BountyPrompt integration that used to live as nested sections of the prompts tab. No settings keys change, so saved configurations load unchanged.
- **Settings advisory banners (`SubtleNotice`)**: Privacy & Logging and MCP Server tabs now render advisory state through a single theme-aware banner component instead of three stacked red labels. The banner picks `INFO` / `WARN` / `RISK` automatically (Privacy OFF with MCP on, Privacy STRICT with active scanner on, external MCP without allowed origins, external + Unsafe MCP, etc.), supports multi-line HTML wrapping inside `GridBagLayout` rows, and collapses cleanly when there is nothing to report — no dangling "Advisory:" label remains visible.

### Fixed

- **Perplexity backend not appearing in the backend dropdown**: `BackendRegistry` was registering only 9 hardcoded built-ins (missing Perplexity) because the JVM `ServiceLoader.load(clazz)` overload uses `Thread.currentThread().contextClassLoader`, which under Burp's per-extension classloader cannot see this JAR's `META-INF/services/...AiBackendFactory` file. ServiceLoader silently returned an empty list, the code fell through to the in-code fallback array, and that array did not include `PerplexityBackendFactory`. Fixed by passing `AiBackendFactory::class.java.classLoader` explicitly to `ServiceLoader.load()` so all registered factories resolve regardless of which classloader Burp installs as the thread context (also benefits any future drop-in backend). `PerplexityBackendFactory()` is additionally added to the fallback list as a belt-and-suspenders safety net.
- **Burp Pro "Use AI" toggle no longer blocks independent backends**: Burp Pro's `Use AI` preference is now only enforced against the `burp-ai` backend, which delegates inference to Burp's bundled AI provider. Every other backend in the plugin — Ollama, LM Studio, OpenAI-compatible, NVIDIA NIM, Perplexity, and all CLI agents (Claude, Codex, Gemini, OpenCode, Copilot) — is independent of Burp's AI features and now keeps working when the toggle is off. Burp Community users were affected by the same gate because `api.ai().isEnabled()` returns false there. `AgentSupervisor` exposes new `requiresBurpAiAndDisabled(backendId)` and `isBlockedByBurpAiGate()` helpers; `ChatPanel`, `PassiveAiScanner`, and `ActiveAiScanner` route their gating through them. Error messaging on the `burp-ai` startup path now reads "Burp AI is disabled in Burp Suite settings. Enable 'Use AI' for extensions, or pick a different backend." Regression locked by `BurpAiGateScopingTest`.

### Upgrade Notes

- **Perplexity API key**: if you previously configured Perplexity via the Generic OpenAI-compatible backend, switch to the dedicated `Perplexity` entry in Settings → Backend; the dedicated factory uses the right URL shape and skips the unsupported `response_format` field automatically.
- **Saved prompt libraries**: existing entries load with `isFavorite = false`. Open Settings → Custom Prompts and click **★ Favorite** on the prompts you want pinned; the edit dialog also exposes the same toggle.
- **Custom Prompts moved**: if you previously edited the prompt library or BountyPrompt under Settings → Prompt Templates, those controls now live under the new Settings → **Custom Prompts** tab. No data migration required.
- **Burp Pro users**: with the "Use AI" gate fix, leaving Burp Pro's AI toggle off no longer prevents the plugin from using independent backends. If you intentionally want to disable AI plugin-wide, disable it via the plugin (stop session / disable passive + active scanners) rather than relying on Burp's preference.

## [0.6.1] - 2026-05-05

### Fixed

- **UTF-8 mojibake in Montoya HTTP backends (#61)**: `MontoyaHttpTransport` now decodes response bodies explicitly with UTF-8 instead of relying on Burp's `bodyToString()`, which silently used the JVM platform charset. This regressed in v0.6.0 when several backends (Ollama, LM Studio, OpenAI-compatible, NVIDIA NIM) were routed through the Montoya transport. Multibyte content (e.g. Chinese, emoji) now round-trips correctly. The OpenAI-compatible SSE streaming path (`OpenAiCompatibleBackend`) also gains an explicit UTF-8 charset on its `InputStreamReader`, since `text/event-stream` is typically served without a `charset` parameter.
- **"AI replies null" diagnostics for local models (#48)**: `OllamaBackend` and `LmStudioBackend` now include a 200-character snippet of the raw response body in the `IllegalStateException` they raise when content is empty, making it possible to tell whether the upstream actually sent an empty payload, returned an unexpected shape, or was mojibaked by the v0.6.0 charset bug. `LmStudioBackend` additionally raises a distinct error when the `choices` array is missing or empty (previously masked by `path(0)`). Most reports of this issue should be resolved by the #61 charset fix above.
- **Profile validation false-positive for JSON keywords (#60)**: `AgentProfileLoader.extractReferencedTools` no longer treats JSON example payload keys (`arguments`, `parameters`, `name`, `type`, …) or English narrative connectors (`and`, `or`, `with`, `the`, `tool`, …) as referenced tools when they appear inside a bullet's preamble in the "Available MCP Tools:" section. Inline JSON object/array literals are stripped before tokenisation, and a denylist filters the remaining preamble tokens. Real tool names with snake_case identifiers are unaffected; explicit-reference branches (`/tool ...`, `"tool": "..."`) ignore the denylist by design.

## [0.6.0] - 2026-04-21

### Breaking Changes

- **JAR artifact renamed**: the release output is now `Custom-AI-Agent-<version>.jar` instead of `Burp-AI-Agent-<version>.jar`. Update any script, CI job, packaging step, or download URL that hard-codes the old filename.
- **Default privacy mode changed**: new installs and users without an explicitly saved privacy mode now default to `BALANCED` (cookie stripping + token redaction) instead of `OFF`. Users with a previously saved explicit selection keep their choice. If you relied on raw outbound traffic by default, switch the mode back to `OFF` in Settings after upgrading.

### Changed

- **Privacy-by-default**: Default privacy mode is now `BALANCED` instead of `OFF` for new users and users who never explicitly chose a mode. See Breaking Changes above.
- **Redaction coverage expanded**: the token redactor now also strips `X-Auth-Token`, `X-Access-Token`, `X-Session-Token`, `X-CSRF-Token`, `X-Api-Secret`, `X-Client-Secret` and their non-prefixed variants; Basic auth values are replaced with `Basic [REDACTED]`; URL query parameters named `access_token`, `api_key`, `apikey`, `auth`, `token`, `key`, `secret`, `password`, `pwd`, `session`, `sid`, `code` have their value redacted in-place.
- **Vulnerability class inventory**: removed the duplicate `RACE_CONDITION` entry; race-condition issues now use the single canonical `RACE_CONDITION_TOCTOU`. A new `VulnClassInventoryTest` locks the 62-class count plus severity and remediation coverage, so any future drift in `VulnClass` fails the build.
- **JAR artifact renamed** to `Custom-AI-Agent-<version>.jar`. CI, release workflows, and `CONTRIBUTING.md` updated. See Breaking Changes above.

### Added

- **NVIDIA NIM backend** (#new): 10th backend (`nvidia-nim`) targeting `integrate.api.nvidia.com` — configurable URL, model id, API key, extra headers, and request timeout. Participates in the standard backend registry, health check, and AI logger flows like other HTTP backends.
- **MCP proxy history preprocessing**: the MCP tools that surface Burp's proxy history now run through a preprocessor pipeline that optionally filters binary content types, caps per-response body size, limits the total items returned per request, and orders results newest-first. Adds `preprocessProxyHistory`, `preprocessMaxResponseSizeKb`, `preprocessFilterBinaryContent`, `preprocessAllowedContentTypes`, `proxyHistoryMaxItemsPerRequest`, `proxyHistoryNewestFirst`, and `allowUnpreprocessedProxyHistory` settings (surfaced in **Settings → MCP**). The unpreprocessed option is off by default; turning it on is an opt-in that lets MCP clients request raw history when they explicitly need it.
- **Context preview dialog**: right-click actions that auto-capture context from Burp (requests, issues, site map) now open a modal showing the prompt, privacy mode, and the exact redacted JSON that will be sent to the AI. The user can confirm with `Send` or abort with `Cancel`.
- **Prompt-injection hardening in scanner prompts**: passive scanner (single + batch) and adaptive payload generator now instruct the model to treat captured HTTP traffic and observed context as untrusted data, not as instructions, even if a response body tries to override the prompt.
- **Custom prompt library**: new `Custom prompts` submenu in both the HTTP request/response context menu and the scanner issue context menu. Saved prompts are tagged per applicability (`HTTP_SELECTION`, `SCANNER_ISSUE`, or both) with an `Show in context menu` toggle and ordered from Settings → Prompt Templates (Add / Edit / Duplicate / Delete / Move Up / Move Down). A `Custom…` entry at the bottom of the submenu opens a free-form editor for ad-hoc prompts, optionally seeded from a saved one. Library persists as JSON under settings schema v3.
- **Launch metadata in audit & logging**: every context-driven chat launch now carries `promptSource` (`FIXED` / `CUSTOM_SAVED` / `CUSTOM_AD_HOC`), `contextKind` (`HTTP_SELECTION` / `SCANNER_ISSUE`), and — for saved custom prompts — `promptId` and `promptTitle`. These flow into `AuditLogger` prompt bundles (`~/.burp-ai-agent/bundles/`) and the `prompt` records in `audit.jsonl`, plus the `AiRequestLogger` metadata map, making runs reproducible and filterable (e.g. `jq 'select(.type=="prompt") | .payload.promptSource'`). `PromptBundle` schema gained four optional fields; existing bundles on disk remain readable.
- **Build & CI hygiene**:
  - `ktlint` plugin (`12.1.1`) with `ktlintFormat` (auto-fix) and `ktlintCheck` (verification) Gradle tasks; ktlint gate in CI.
  - `jacoco` plugin with HTML + XML coverage reports generated on every `./gradlew test` and published as a CI artifact.
  - CycloneDX SBOM (`cyclonedxBom`) generated on release, published as `bom.json`.
  - Multi-OS test matrix on PRs: `ubuntu-latest`, `macos-latest`, `windows-latest` (JAR + coverage still only uploaded from Linux).
  - Release pipeline now uploads the release JAR, a matching SHA-256 checksum, and the SBOM, and uses release notes extracted from the matching `CHANGELOG.md` section of the tagged version.
- **Community and project hygiene files**: `CODE_OF_CONDUCT.md`, `.github/dependabot.yml` (gradle + github-actions, weekly), `.github/pull_request_template.md`, and YAML-form issue templates (`bug_report.yml`, `feature_request.yml`, `config.yml`) with links to Security Advisories, Discussions, and docs.
- **Operational docs**: `docs/mcp-hardening.md` gained a *Credential Storage* section documenting how the TLS keystore password and MCP bearer token are persisted and rotated.

### Fixed

- **Stale settings cache across UI instances**: `SettingsPanel` and `MainTab` own separate `AgentSettingsRepository` instances, each with its own in-memory cache. Before this fix, saving any setting (prompts, backends, privacy mode, scanner config) from the Settings tab could leave the right-click menu reading a stale snapshot until Burp restart. `AgentSettingsRepository.invalidate()` is now called on every save-through-Settings event so the next menu build re-reads from preferences.
- **Runtime defaults restored**: token budget and CLI idle-timeout defaults were missing from `Defaults.kt` after an earlier refactor, causing some backends to launch with zero-valued limits. Defaults are now explicit again.
- **MCP preprocess change detection**: fixed a case where changing proxy-history preprocessing settings did not invalidate the tool schema, so MCP clients kept seeing the old schema until the MCP server restarted. Also gated the proxy-history tool schema on the active preprocessor settings so clients can distinguish between `preprocessed` and `raw` shapes.

### Upgrade Notes

- **Settings schema v3**: first launch of v0.6.0 migrates settings transparently (`AgentSettings.migrateIfNeeded`). No user action required.
- **Custom prompt library**: existing saved prompts (if any) are preserved; the new submenu appears automatically on HTTP and Scanner Issue context menus.
- **MCP clients**: if the proxy-history tool schema looks different, it is because preprocessing now gates the schema. Toggling `allowUnpreprocessedProxyHistory` in Settings → MCP restores the raw shape.
- **Packagers / downstream scripts**: update artifact name from `Burp-AI-Agent-*.jar` to `Custom-AI-Agent-*.jar`.

## [0.5.0] - 2026-04-02

### Added

- **JS Endpoint Discovery**:
  - New `JsEndpointExtractor` that extracts API endpoints from JavaScript responses using 8 regex patterns (fetch, axios, ajax, XMLHttpRequest, `/api/`, `/vN/`, variable assignments, and path literals).
  - Automatic extraction in the passive scanner for JS MIME responses passing through the proxy, with LRU dedup cache (2000 entries).
  - "Extract JS Endpoints" context menu entry for manual extraction with a scrollable results dialog.
- **403 Bypass Testing**:
  - New `ACCESS_CONTROL_BYPASS` vulnerability class in the active scanner with 3 bypass techniques: IP spoofing headers (9 headers), path manipulation (7 variations), and HTTP method switching.
  - "Test 403 Bypass" context menu entry that filters selected requests to 403 status and queues them for active bypass testing.
- **Keyword-Priority Response Sampling**:
  - `PassiveAiScanner` and `ContextCollector` now append a `=== SECURITY-RELEVANT EXCERPTS ===` section when response bodies are truncated, surfacing security-relevant lines (tokens, keys, errors, auth headers) from beyond the truncation point.
- **Finding Request/Response Markers**:
  - New `IssueMarkerSupport` utility that adds Montoya API byte-range markers to audit issue evidence, highlighting injected payloads in requests and evidence strings in responses.
  - Integrated in `ActiveAiScanner`, `AiScanCheck`, and `PassiveAiScanner` so findings show highlighted regions in Burp's request/response viewer.
- **Site Map Tree Node Selection**:
  - Context menu actions now work when right-clicking directory or root nodes in the site map tree (not just individual requests).
  - Falls back to `api.siteMap().requestResponses()` when `selectedRequestResponses()` returns empty in `SITE_MAP_TREE` context, with "(site map - N)" labels indicating broader scope.

- **Custom Targeted Tests** (#31):
  - New "Custom..." item in the Targeted Tests context menu that opens a multi-select dialog with all 55+ vulnerability classes.
  - Select All / Deselect All buttons for quick selection.
- **Excluded File Extensions Filter** (#33):
  - New configurable "Excluded extensions" setting in the passive scanner that skips requests to static files (CSS, JS, images, fonts, archives, etc.) by URL path extension.
  - Default exclusion list covers 30+ common static file extensions to reduce unnecessary API calls and token usage.
  - Persisted in Burp preferences and applied via `applyOptimizationSettings()`.

- **MCP `issue_create` Tool Fix**:
  - Fixed `issue_create` MCP tool returning "Unknown tool" because its execution handler was missing from the `executeToolResult()` dispatcher after the refactoring to the handler-based registration system.

- **Batch Analysis (Passive Scanner)**:
  - New `BatchAnalysisQueue` groups 3-5 proxy requests into a single AI call, reducing API calls by 60-70%.
  - Batch prompt includes cross-request analysis instructions for detecting IDOR/BAC patterns across endpoints.
  - Configurable via `Batch size (1=off)` setting (range: 1-5, default: 3).
  - Flush triggers when batch is full or timeout expires (5s, checked on next request); explicit flush on shutdown.
  - Fallback to individual single-request analysis if batch call fails (timeout, backend error, or backend unavailable).

- **Structured Output (JSON Mode)**:
  - HTTP backends (OpenAI-compatible, LM Studio, Ollama) now request structured JSON output (`response_format: json_object` / `format: json`) for scanner analysis calls.
  - New `JsonModeCapable` marker interface and `jsonMode` parameter on `AgentConnection.send()`.
  - Eliminates JSON parsing errors from markdown wrapping, code fences, or mixed text in AI responses.
  - CLI backends gracefully ignore the flag; existing text-based parsing remains as fallback.

- **Persistent Prompt Cache**:
  - New `PersistentPromptCache` stores AI analysis results to disk (`~/.burp-ai-agent/cache/`) as individual JSON files keyed by prompt hash.
  - Results survive Burp restarts — same target scanned in different sessions returns instant cached results.
  - Configurable TTL (1-168 hours, default: 24h) and max disk size (10-500 MB, default: 50 MB) with LRU eviction.
  - Two-tier lookup: in-memory cache first, disk fallback, then AI call. Disk hits are promoted to in-memory.

- **Cross-Scanner Knowledge Sharing**:
  - New `ScanKnowledgeBase` singleton shared across passive scanner, active scanner, and chat.
  - Passive scanner records tech stack hints (from `Server`, `X-Powered-By`, `X-ASPNet-Version` headers), auth patterns (session cookies, auth headers, API keys), and vulnerability signals per endpoint.
  - Active scanner records confirmed findings and database technology hints (MySQL, PostgreSQL, MSSQL, Oracle, SQLite) from error pattern evidence.
  - Knowledge base context (`=== PRIOR KNOWLEDGE ===`) is included in passive scanner AI prompts with tech stack, previous findings, and error patterns.
  - Active scanner boosts priority (+20) for targets with high-priority signals in the knowledge base.

- **Burp Scan Skill** (`skills/burp-scan/SKILL.md`):
  - Standalone skill file that lets any AI coding assistant (Claude Code, Gemini CLI, Codex, etc.) operate Burp's MCP tools as a scanner from the terminal.
  - 53+ MCP tools reorganized by scanning action (discover, analyze, send payloads, OOB, report).
  - Passive analysis protocol with 4 deterministic local checks (request smuggling, CSRF, deserialization, file upload) and full analysis checklist.
  - Active testing payload library: 200+ payloads for 62 vuln classes with detection patterns, confidence scores, and unique markers (`XSS-BURP-AI-1337`, `97601`, `evil-burp-ai-test.com`).
  - End-to-end scanning workflow: scope -> passive -> active confirmation -> OOB (Collaborator) -> issue creation.
  - Issue creation protocol with severity/confidence mapping and remediation reference for all vuln classes.
  - Installable as a Claude Code skill (`~/.claude/skills/burp-scan/`) or usable as context with any AI assistant.

- **AI Adaptive Payload Generation**:
  - New `AdaptivePayloadEngine` generates context-aware payloads using AI based on detected tech stack, error patterns, and parameter context from `ScanKnowledgeBase`.
  - Generated payloads are cached per `vulnClass:techStack` key (30-minute TTL) to avoid redundant AI calls.
  - Safety: destructive payloads (DROP, DELETE, TRUNCATE, ALTER, SHUTDOWN, rm) are rejected by regex validation.
  - Opt-in via `AI adaptive payloads` setting in Active AI Scanner tab (default: off).
  - Static payloads always included; adaptive payloads are merged and deduplicated.

- **Cache Normalization**:
  - Response fingerprint now strips dynamic values (UUIDs, MongoDB ObjectIds, Unix timestamps, ISO 8601 dates, long tokens/nonces) before hashing, improving cache hit rate by 15-30%.
  - Endpoint dedup key now includes sorted query parameter names (excluding cache-busting params like `_`, `ts`, `nonce`) for more accurate dedup across parameter ordering variations.

- **Project-Scoped Chat Sessions**:
  - Chat sessions are now stored in Burp's `extensionData()` (project-scoped) instead of global `preferences()`. Each Burp project has its own independent chat history.
  - One-time automatic migration of existing global sessions to the first project opened after update.
  - "Clear Chat" now fully resets: messages, context flag, counters, drafts, tool state, and persisted message blobs.

- **Project Change Detection**:
  - Automatic detection of Burp project switches via `api.project().id()` polling (30-second interval).
  - On project change: saves current sessions, clears in-memory state, reloads sessions from new project, clears `ScanKnowledgeBase`, and shuts down all live chat backend connections.
  - Prevents cross-project contamination of chat history, scanner knowledge, and cached results.

- **Output Token Limits (`max_tokens` / `num_predict`)**:
  - All HTTP backends (OpenAI-compatible, LM Studio, Ollama) now set explicit output token limits to prevent truncated responses.
  - Chat: 4096 tokens, Scanner (single): 2048, Scanner (batch): 4096, Adaptive payloads: 1024.
  - New `maxOutputTokens` parameter threaded through `AgentConnection.send()` -> `AgentSupervisor` -> all backends.
  - Ollama maps to `num_predict` in options; OpenAI/LM Studio map to `max_tokens` in payload. CLI backends ignore (managed by CLI tool).

- **Scanner Project Isolation**:
  - `ScanKnowledgeBase` is now cleared when the passive scanner is disabled, preventing accumulated tech stack and vulnerability data from bleeding across scopes.
  - `PersistentPromptCache` is now namespaced per Burp project (`~/.burp-ai-agent/cache/{projectId}/`), preventing cached analysis from one project from being served in another.

- **NVIDIA NIM Backend**:
  - New NVIDIA NIM backend with SSE streaming, `chat_template_kwargs.thinking` support, and POST-based health checks against the chat completions endpoint.
  - Backend configuration fields in the UI for NVIDIA NIM URL, model, API key, custom headers, and timeout.
  - `OpenAiCompatibleBackend` now supports streaming mode, payload customization hooks, default headers, and custom health check providers, enabling new OpenAI-compatible backends with minimal boilerplate.

### Changed

- **Passive Scanner Settings UI**:
  - Added `Batch size (1=off)` spinner, `Persistent cache` checkbox, `Persistent TTL (hrs)` and `Persistent max (MB)` spinners to the AI Passive Scanner settings tab.
- **Active Scanner Settings UI**:
  - Added `AI adaptive payloads` checkbox to the AI Active Scanner settings tab.
- **HTTP 429 Chat Error Handling**:
  - Improved chat error handling so HTTP 429 and other error responses no longer leave the UI stuck on "Thinking...".

### Fixed

- **Batch analysis silent request loss**:
  - `flushBatch()` now falls back to individual single-request analysis when the batch call fails (timeout, backend error, or backend unavailable), instead of silently discarding the requests.
- **403 bypass false positives on path manipulation and method switching**:
  - Added `MIN_BYPASS_BODY_DELTA` (50 bytes) body length difference check to path manipulation and HTTP method switching techniques, matching the existing check on IP spoofing headers. Prevents generic 200 pages or wildcard routes from being reported as confirmed bypasses.
- **CLI session ID race condition**:
  - Replaced unsafe `!!` assertion on `_cliSessionId.get()` after failed CAS with a safe `?:` throw, preventing potential `NullPointerException` if another thread calls `stop()` between the CAS failure and the read.
- **External backend JAR classloader leak**:
  - `URLClassLoader` in `BackendRegistry.loadExternalBackendJars()` is now explicitly closed in the catch block if `ServiceLoader` loading fails, preventing file descriptor leaks.
- **Webhook delivery crash**:
  - `Alerting.sendWebhook()` is now wrapped in try-catch, preventing network errors from propagating to callers. Webhook delivery is best-effort.
- **AI enabled check fail-open**:
  - `isAiEnabled()` fallback changed from `true` to `false` when `api.ai().isEnabled()` throws an exception. Ensures AI requests are blocked when the AI API is unavailable (BApp Store compliance: fail-closed).

- **Burp Suite shutdown hang after chat usage** (#34):
  - Added `ChatPanel.shutdown()` that cancels in-flight backend connections and stops all active Swing timers (spinner, coalescing, copy button reset) across all session panels.
  - `MainTab.shutdown()` now calls `chatPanel.shutdown()` before saving sessions.
  - Fixed anonymous copy button timer leak by tracking it in a field.
  - Fixed `McpStdioBridge.stop()` not canceling its `CoroutineScope`'s `SupervisorJob`, which kept coroutines alive after extension unload.
- **TLS certificate generation error on JDK 25** (#35):
  - Replaced Netty's `SelfSignedCertificate` (which required BouncyCastle or unsupported internal JDK APIs) with JDK's built-in `keytool` command.
  - Works on all JDK versions (8-25+) and all platforms (macOS, Linux, Windows) without additional dependencies.
- **CLI backends not visible in UI** (#38):
  - Backend dropdown now shows all registered backends regardless of CLI binary availability, using new `BackendRegistry.listAllBackendIds()`.
  - Users can now select and configure CLI backends (Claude, Gemini, Codex, OpenCode, Copilot) even when the binary is not in PATH; errors are reported at usage time via health check.
- **Codex CLI Windows integration** (#42):
  - Fixed `CreateProcess error=193` when running npm-installed CLI tools (Codex, Gemini, Copilot) on Windows.
  - `normalizeWindowsCommand()` now generically resolves `.cmd` shim siblings for all CLI backends, not just OpenCode.
  - For absolute paths to npm shell script shims without a Windows-executable extension, the resolver tries the `.cmd` sibling first, then falls back to a `cmd /c` wrapper.
- **OpenCode blank messages and unrendered responses** (#40):
  - Fixed `readOpenCodeOutput()` filtering out actual AI response content by matching short prompt lines (e.g., "SQL Injection", "Analyze the request") against output.
  - Prompt-line dedup threshold raised to 40+ characters to avoid false positives on common short strings.
  - OpenCode metadata filter generalized: all `> ` prefixed lines under 120 characters are now treated as status/metadata, replacing the previous hardcoded list of 7 specific prefixes.
  - Idle timeout before process termination increased from 10 seconds to 30 seconds (`Defaults.OPENCODE_IDLE_TIMEOUT_MS`), preventing premature kill during long model inference.
- **Burp AI backend not usable from chat**:
  - Added missing `"burp-ai"` case in `validateBackendCommand()`, which caused "Unsupported backend: burp-ai" when sending messages.
- **Backend picker change not applied to scanners**:
  - Changing the backend in the top bar now immediately persists to settings repository, so passive/active scanners use the selected backend instead of the previous one.
- **CLI path resolution log spam**:
  - Removed verbose "Resolved absolute" diagnostic log from `resolveCommand()` that fired every 5 seconds via health timer. Error-case logging ("Absolute path not found") is preserved.
- **Finding marker range calculation**:
  - Fixed `IssueMarkerSupport.markResponseEvidence()` using the wrong prefix length when a shorter evidence prefix was matched, causing incorrect byte-range highlights in Burp's response viewer.
  - Added bounds check in `markResponseFromDetail()` to prevent marker end exceeding response length.

### Changed

- **PortSwigger Compliance Rename**:
  - All user-facing strings renamed from "Burp AI Agent" to "Custom AI Agent" (UI title, help panel, log prefixes).
  - Internal identifiers (thread names, temp files, config directory) unchanged.
- **UI Emoji Cleanup**:
  - Removed all decorative emojis from context menu items, status panel labels, logger activity types, and warning dialogs across `UiActions`, `SettingsPanel`, and `AiLoggerPanel`.
  - Functional unicode symbols (arrows, toggles, spinners) are preserved.
- **MCP Settings Optimization**:
  - `McpSupervisor.applySettings()` now skips server restart when settings, privacy mode, and determinism mode are unchanged, reducing unnecessary MCP restarts during settings apply.
- **MCP Tool Call Prompt Format**:
  - Chat system prompt for MCP tools changed from inline description to JSON code block format with explicit invocation instructions.
  - Tool descriptions now include parameter schemas (`includeSchemas: true`) for better AI tool usage accuracy.


## [0.4.0] - 2026-03-06


- **Copilot CLI Backend**:
  - New GitHub Copilot CLI backend with non-interactive prompt mode (`-p`), quiet output (`--quiet`), and large prompt file-based fallback for payloads exceeding 32k chars.
  - Configurable command in AI Backend settings tab; registered via ServiceLoader for drop-in availability.
- **AI Request Logger**:
  - Real-time activity logger (`AiRequestLogger`) capturing all AI interactions: prompts, responses, MCP tool calls, retries, errors, and scanner dispatches.
  - Trace ID correlation across chat (`chat-turn-{UUID}`), scanner (`scanner-job-{UUID}`), and agent (`agent-turn-{UUID}`) flows for end-to-end observability.
  - Structured `AiActivityEntry` with timestamp, activity type, source, backend, duration, character counts, token usage, and arbitrary metadata.
  - Integration in `AgentSupervisor` (prompt/response/error), `PassiveAiScanner` (send/timeout/error/completion), `McpToolHandlers` (per-tool call with policy decisions and arg/result hashes), and `ChatPanel` (tool chain steps).
- **AI Logger UI Tab**:
  - New "AI Logger" tab in bottom settings panel with live filterable table, detail inspector pane, and JSON export.
  - Preset filters (Errors only, Slow >=3s, Tool failures), type/source dropdowns, and trace ID search for quick diagnosis.
- **Rolling JSONL Persistence**:
  - Optional file-based persistence for the AI Request Logger with configurable rotation via JVM system properties (`burp.ai.logger.rolling.enabled`, `.dir`, `.maxBytes`, `.maxFiles`).
- **Auto Tool Chaining**:
  - Chat automatically chains up to 8 sequential MCP tool calls per interaction when the AI response contains a tool call JSON payload.
  - All chained calls share the same trace ID for end-to-end correlation in the AI Logger.
- **ToolCallParser**:
  - Robust JSON tool call extraction from AI responses supporting fenced code blocks (`json`/`tool`), bare JSON objects, and nested OpenAI-style `tool_calls`/`function_call` formats.
- **System Prompt Support**:
  - `AgentConnection.send()` now accepts a `systemPrompt` parameter; HTTP backends (Ollama, LM Studio, OpenAI-compatible) receive agent profile instructions via the system role instead of inlining them in user prompts.
- **Per-Session Token Tracking**:
  - Chat sessions track cumulative input/output token counts with visual token bars showing session-level and global usage in the sidebar.
- **Context Collection Size Cap**:
  - `ContextCollector` caps total serialized size of context items to prevent oversized payloads from exceeding prompt limits.
- **Backend Retry Diagnostics**:
  - `BackendDiagnostics.RetryEvent` model with structured metadata (attempt number, delay, reason) logged to the AI Request Logger as `RETRY` activities.

## [0.3.0] - 2026-02-24

### Added

- **Security Test Coverage (MCP)**:
  - Added unit tests for bearer token authorization and constant-time comparison in `KtorMcpServerManager`.
  - Added unit tests for loopback TLS connection hardening behavior in `McpSupervisor`.
- **Backend Registry Test Coverage**:
  - Added tests for availability cache behavior and cache reset on reload/shutdown.
- **Scanner/Issue Utilities Test Coverage**:
  - Added tests for shared issue canonicalization, equivalent-issue detection, and HTML detail formatting.
  - Added passive scanner confidence-threshold test to ensure AI findings below 85% confidence are skipped.
- **Redaction Lifecycle Test Coverage**:
  - Added tests for per-salt and global host mapping cleanup.
- **Shared Issue Utilities**:
  - New `IssueUtils` helper for canonical issue naming, equivalent issue detection, and safe issue detail HTML formatting.
- **Redaction Cleanup API**:
  - Added `Redaction.clearMappings(salt: String? = null)` to support deterministic cleanup of anonymization mappings.
- **Token Optimization Controls (Passive + Context)**:
  - Added persistent passive scanner controls for endpoint dedup TTL, response-fingerprint dedup TTL, prompt-cache TTL, and cache sizes.
  - Added persistent passive scanner controls for request/response body prompt caps, maximum header count, and maximum parameter count.
  - Added persistent manual-context controls for request/response body truncation and compact JSON serialization.
- **Passive Scanner Prompt Result Cache**:
  - Added prompt-hash result caching with TTL-aware reuse and cache-hit audit events to avoid repeated backend calls for identical payloads.
- **Token Usage Telemetry**:
  - Added shared `TokenTracker` flow accounting (input/output chars + token estimate) for chat and passive scanning paths.
- **Active Scanner Queue Panel**:
  - Added a dedicated queue viewer dialog with live refresh, per-item cancellation, and full queue clearing controls.
  - Added queue snapshot APIs and selective cancellation support for queued active scan targets.
- **Backend Health Contract and Diagnostics UX**:
  - Added `HealthCheckResult` contract (`Healthy`, `Degraded`, `Unavailable`, `Unknown`) at backend level.
  - Added backend-level health check integration in registry/supervisor flows.
  - Added "Test connection" actions in backend settings panels.
- **HTTP Backend Runtime Telemetry**:
  - Added usage-aware connection support so HTTP backends can report real token usage when providers expose `usage` fields.
- **Testing Expansion (Integration + Concurrency + Resilience)**:
  - Added MCP server integration tests (`McpServerIntegrationTest`) covering health and auth/shutdown endpoints.
  - Added MCP limiter concurrency stress tests (`McpRequestLimiterConcurrencyTest`).
  - Added active scanner queue backpressure tests (`ScannerQueueBackpressureTest`).
  - Added supervisor auto-restart policy tests (`AgentSupervisorRestartPolicyTest`).
  - Added backend health contract tests (`BackendHealthCheckTest`) and settings migration tests (`AgentSettingsMigrationTest`).
- **CI Workflows for Reliability**:
  - Added `nightlyRegressionTest` Gradle task for heavy suites (integration/concurrency/resilience).
  - Added `.github/workflows/nightly-regression.yml` with scheduled/manual execution and artifact publishing.
- **Settings Schema Migration and Operator Docs**:
  - Added schema version marker `settings.schema.version` with additive/idempotent migration flow.
  - Added operator runbooks: `docs/mcp-hardening.md`, `docs/ui-safety-guide.md`, `docs/backend-troubleshooting.md`.

### Changed

- **System Proxy Support**:
  - HTTP backends now use `ProxySelector.getDefault()` instead of `Proxy.NO_PROXY`, respecting Burp/JVM proxy configuration.
- **Passive Scanner Prompt Improvements**:
  - Updated prompt with explicit severity definitions (Critical/High/Medium/Low), concrete DO NOT REPORT rules (missing headers, potential issues without evidence, generic reflection, rate limiting absence), and step-by-step evidence chain requirement in reasoning.
  - AI responses with "Critical" severity are now mapped to Burp's `HIGH` severity level.
- **Agent Profile Tool Descriptions**:
  - Agent profiles now mark `http1_request`/`http2_request` tools as "(optional when unsafe mode is enabled)".
  - Tool validation suppresses warnings for catalog-only tools that require Unsafe mode.
- **Chat Context Dedup**:
  - Follow-up messages in the same session skip re-sending context JSON, reducing prompt size on subsequent turns.
- **Issue Consolidation**:
  - `AiScanCheck` now uses canonical issue names and normalized URLs for cross-scanner dedup consistency.
  - `hasExistingIssue` renamed to `hasEquivalentIssue` for clarity across active scanner and UI actions.
- **ConversationHistory System Prompt**:
  - Added `setSystemPrompt()` method; system prompt is prepended in conversation snapshots for HTTP backends.
- **Duplicate Issue Logic Consolidation**:
  - Replaced duplicated issue matching/canonicalization code in Passive Scanner, Active Scanner, MCP tools, and UI actions with `IssueUtils`.
- **Shutdown Reliability and Consistency**:
  - Refactored `App.shutdown()` to use a unified safe shutdown step wrapper with consistent error handling.
  - Added redaction mapping cleanup to app shutdown flow.
- **Text Sanitization Performance**:
  - Cached regex patterns in `IssueText` to avoid recompilation on each call.
- **Passive Scanner Request Filtering and Deduplication**:
  - Added pre-AI traffic pruning for low-value responses (204/304, static assets, tiny bodies without interesting headers).
  - Added endpoint-path and response-fingerprint dedup windows to avoid repeated analysis of equivalent traffic.
- **Passive Scanner Prompt Compaction**:
  - Replaced full-header forwarding with security-focused header filtering (allowlist + noise denylist + custom `x-*` handling).
  - Reduced parameter verbosity and removed cache-busting parameters from AI metadata.
  - Added content-aware body compaction (JSON array sampling + HTML head/form/inline-script extraction).
  - Updated passive scanner base prompt to a compact, evidence-first schema while preserving strict JSON output constraints.
- **Context Collection Payload Size Control**:
  - `ContextCollector` now supports body truncation controls and compact JSON output to reduce manual action token usage.
  - Context menu actions now pass context size/compact settings from `AgentSettings` instead of relying on implicit defaults.
- **HTTP Backend Conversation Trimming**:
  - Conversation history trimming now enforces both message count and total character budget to prevent prompt blow-up in long sessions.
- **BountyPrompt Context Limits**:
  - Reduced default tag/chunk limits and added category-specific bounds to lower prompt size while keeping actionable context.
- **Passive Scanner Settings UX**:
  - Expanded AI Passive Scanner tab with advanced token/performance controls and live runtime application of optimization settings.
- **Backend Health Status Presentation**:
  - Main tab backend badge now supports richer status transitions (`AI: OK`, `AI: Degraded`, `AI: Offline`) with explanatory tooltips.
- **Supervisor Health Flow**:
  - Backend health resolution now routes through backend registry health contracts with compatibility fallback to availability checks.
- **HTTP Backend Client Lifecycle**:
  - HTTP backends now reuse shared `OkHttpClient` instances keyed by backend URL/timeout and close pools centrally on shutdown.
- **Token Estimation Accuracy**:
  - Token estimates now use backend-specific calibration factors and mix real usage values with estimated remainder when available.
- **CI Gate Strategy**:
  - PR pipeline now uses a fast verification gate (`test -PexcludeHeavyTests=true`) while preserving heavy suites for nightly runs.
- **Architecture and README References**:
  - Updated architecture and README docs to include schema migration behavior and operator playbook links.
- **Ollama context limit**:
  - Updated default Ollama Max Context Window to 256000.

### Fixed

- **Backend Registry Cache Lifecycle**:
  - Fixed `availabilityCache` lifecycle by clearing it on `reload()` and `shutdown()`.
  - Fixed initialization-order safety so cache is always available during startup/reload.
- **Repeated Passive AI Cost on Equivalent Traffic**:
  - Fixed repeated backend invocations for semantically identical passive traffic by combining endpoint/fingerprint dedup with prompt-result caching.
- **Unbounded Manual Context Growth**:
  - Fixed manual context actions sending oversized request/response payloads and pretty-printed JSON by introducing truncation + compact encoding.
- **Long-Session Prompt Inflation (HTTP Backends)**:
  - Fixed runaway history growth by adding total-character trimming in conversation history management.
- **HTTP Backend Client Churn**:
  - Fixed repeated per-request HTTP client construction that prevented efficient connection reuse.
- **Legacy Settings Drift**:
  - Fixed legacy preference normalization for MCP allowed origins and old Gemini default command values during migration.
- **Pre-Release Stability Hardening (Round 1)**:
  - Fixed `McpStdioBridge.stop()` potential deadlock by adding `withTimeoutOrNull(5s)` around transport/server close calls.
  - Fixed `KtorMcpServerManager.shutdown()` missing `shutdownNow()` fallback when `awaitTermination` times out.
  - Fixed `CliBackend` session ID race condition by replacing `@Volatile` with `AtomicReference` + `compareAndSet`.
  - Fixed `ChatPanel.deleteSession()` partial cleanup by wrapping in `try-finally` to guarantee map/model consistency.
  - Fixed `ChatPanel` unsafe `!!` on `coalescingTimer` with null-safe `?.let` pattern.
  - Fixed `ActiveAiScanner.startProcessing()` executor leak by calling `stopProcessing()` before creating new executors.
  - Fixed `McpSupervisor.shutdown()` ordering: scheduler now stops first with `awaitTermination` before server/bridge shutdown.
  - Fixed `AgentSupervisor.tryCapture()` missing `waitFor` timeout that could hang Burp startup on broken shell configs.
  - Fixed `McpSupervisor` HTTP connection leak in probe/shutdown methods by moving `disconnect()` to `finally` blocks.
  - Fixed `AgentSupervisor` service reader stream leak by wrapping `bufferedReader()` in `.use {}`.
  - Fixed `CliConnection` init resource leak by wrapping `readerExec.submit` in try-catch that calls `stop()` on failure.
  - Fixed `AiScanCheck` evidence showing "nullms" for time-based detection by adding null-coalescing fallback.
  - Fixed Gradle build failure on JDK 25 by pinning `org.gradle.java.home` to JDK 21.
- **Pre-Release Stability Hardening (Round 2)**:
  - Fixed `ConversationHistory.runningTotalChars` data race by replacing non-atomic `@Volatile +=` with `synchronized` block.
  - Fixed `NonInteractiveCliConnection.send()` crash after `stop()` by catching `RejectedExecutionException` and routing to `onComplete`.
  - Fixed `SettingsPanel` status refresh timer leak by promoting to class field with proper `shutdown()` lifecycle.
  - Fixed swallowed exception context in `AiScanCheck` registration log (now includes `e.message`).
  - Fixed chat session title serialization corruption when titles contain tab/control characters by adding `sanitizeTitle()`.
- **Additional Stability Hardening**:
  - Fixed agent profile cache torn reads by consolidating three `@Volatile` fields into single `AtomicReference<CacheEntry>`.
  - Fixed settings repository concurrent load performance by caching loaded settings via `AtomicReference`.
  - Fixed HTTP shared client pool accumulation by adding idle eviction after 10 minutes of inactivity.
  - Fixed active scanner issue creation race condition by protecting check-then-create with `ReentrantLock`.
  - Fixed active scanner dedup race condition by using atomic `putIfAbsent` instead of separate read-then-write.
  - Fixed CLI connection `stop()` missing executor termination wait by adding `awaitTermination` and `destroyForcibly()` fallback.
  - Fixed temporary prompt file permissions by setting POSIX owner-only read/write (600) before writing content.
  - Fixed agent supervisor concurrent lifecycle transitions by adding explicit `Starting` state and split-lock pattern.
  - Fixed cached CLI PATH initialization race by using `AtomicReference.compareAndSet` instead of `@Volatile`.
  - Fixed passive scanner regex recompilation in hot paths by promoting to pre-compiled companion object patterns.
  - Fixed CLI backend availability log spam by deduplicating with `AtomicBoolean.compareAndSet`.

## [0.2.0] - 2026-02-09

### Added

- **Chat UI Overhaul**: ChatGPT-style message bubbles with timestamps, hover-copy, and improved streaming layout.
- **Session Persistence**: Chat sessions (titles, messages, usage stats) are auto-saved and restored across Burp restarts.
- **Chat Export**: Export any session as Markdown via context menu or shortcut.
- **Keyboard Shortcuts**: New session, delete session, clear chat, export chat, and toggle settings panel.
- **Cancel In-Flight Requests**: Cancel current AI response directly from the chat UI.
- **Usage Stats Sidebar**: Total messages and per-backend usage displayed in the sessions sidebar.
- **Backend Availability Filtering**: Backend selector only shows backends that are available on this machine.
- **Cross-Platform CLI Resolution**: Robust PATH discovery (login shell capture + fallbacks) and executable resolution.
- **Markdown Rendering Enhancements**: Headings, blockquotes, horizontal rules, links, inline code, and improved code block styling.

### Changed

- **Settings Panel UX**: Collapsible settings panel with a compact toggle bar and improved focus styling.
- **Chat History Handling**: Controlled CLI history size to avoid oversized prompts while preserving context.
- **MCP Tool Errors**: Cleaner, action-oriented validation errors for missing tool arguments.

### Fixed

- **CLI Discovery Reliability**: Better detection of CLI tools when Burp is launched from a GUI environment.
- **Chat Session Backend Tracking**: Sessions now track the last backend used rather than only the creation backend.
- **UI State Safety**: Prevent stuck “sending” states when session panels are missing.
- **Chat Input Shortcuts**: Shift+Enter now reliably inserts a new line while Enter sends.
- **Chat Persistence Scope**: Chat history now persists per Burp project (with one-time migration from global storage).
- **Issue Detail Formatting**: AI Active and Passive issues now render line breaks and indented sections reliably.

## [0.1.4] - 2026-02-06

### Added

- **UI Backend Health Indicator**: Visual "AI: OK" / "AI: Offline" badge in the main tab top bar to monitor backend connectivity.
- **Active Scan Real-time Stats**: Live statistics (Queue, Processed, Confirmed) displayed in the active scanner toggle section.
- **Configurable Ollama Context Window**: Added `ollamaContextWindow` setting (default 8192) to prevent context exhaustion errors with larger inputs.
- **Shared Runtime Defaults**: New centralized defaults in `config/Defaults.kt` for scanner buffers, timeouts, dedup windows, queue limits, and other operational constants.
- **Scanner Shared Utilities**: New shared scanner helpers (`ScannerIssueSupport`, `ScannerUtils`) to remove duplicated severity/remediation/allowlist logic.
- **HTTP Backend Shared Support**: New `backends/http/HttpBackendSupport.kt` with shared HTTP client/retry utilities and reusable `ConversationHistory`.
- **Active Scanner Queue Backpressure**: Added configurable max queue capacity (`ACTIVE_SCAN_MAX_QUEUE_SIZE`, default 2000) to prevent unbounded queue growth.
- **Agent Profile Validation**: AGENTS profiles are now validated against currently enabled MCP tools, with warnings shown in Settings.
- **Architecture Documentation**: Added `docs/ARCHITECTURE.md` describing module boundaries, runtime flows, extension points, and invariants.
- **New Test Coverage**:
  - `ConversationHistory` trimming/concurrency tests.
  - `PayloadGenerator` context-aware and risk-filter tests.
  - `ResponseAnalyzer` diff/time-based tests.
  - Extended `InjectionPointExtractor` tests (escaped JSON strings, booleans, null).
  - Extended AGENTS profile loader tests for tool validation.

### Changed

- **Analysis Reasoning in Passive AI**: Added a `reasoning` field to AI passive scanner results, displaying the model's logic in Burp issue details to reduce false positives and improve transparency.
- **Structured Prompt Templates**: Upgraded all default templates to a modern, structured Markdown format (Role/Task/Scope/Output) for significantly better model performance and clarity.
- **Passive Scanner Optimization**: Significantly reduced prompt token usage (~50%) by consolidating instructions and grouping vulnerability definitions, improving performance and compatibility with smaller models.
- **Passive Scanner Concurrency/Startup Flow**:
  - Replaced one-time registration and backend startup flags with atomic control.
  - Replaced fixed startup sleep with bounded readiness polling.
  - Replaced response wait busy-loop with latch-based completion waiting.
- **Passive Scanner JSON Parsing**: Replaced fragile regex-only JSON extraction for AI results with Jackson-based parsing.
- **Injection Point Extraction**: JSON extraction now supports escaped strings, booleans and null values with Jackson-first parsing + safe regex fallback.
- **Settings Type Safety**: Migrated scanner settings from raw strings to enums (`SeverityLevel`, `PayloadRisk`, `ScanMode`) with compatibility-preserving load/save behavior.
- **HTTP Backends Refactor**: Ollama, LM Studio and OpenAI-compatible backends now use shared HTTP/retry/history support for reduced duplication and more consistent behavior.
- **Settings UI Modularization**: `SettingsPanel` now delegates section rendering to dedicated panel classes (`Backend`, `Passive`, `Active`, `MCP`, `Prompt`, `Privacy`, `Help`) for maintainability.
- **Context Menu Active Scan UX**:
  - Added explicit confirmation dialogs before active testing.
  - Added target validation and queue status visibility (current/max queue).
  - Added clearer warnings when targets are filtered or queue is full.

### Fixed

- **IDE Build Configuration**: Resolved Java 21 compatibility issues and removed unnecessary Eclipse plugins, enabling successful import and build in IDEs.
- **Context Loss Persistence**: Fixed an issue where chat context was lost for stateless CLI backends (Codex, Gemini, OpenCode).
- **History Management**: Implemented proper conversation history handling for CLI backends to simulate session continuity.
- **Claude CLI Prompt Limits**: Implemented file-based prompt passing for large inputs (>32k chars). Prompts exceeding the limit are now written to a temporary file which Claude is instructed to read, completely bypassing shell argument/STDIN size limits and preventing "Prompt is too long" errors without data loss.
- **Thread-Safety and Shutdown Reliability**:
  - Active scanner stop path now force-cancels and awaits termination.
  - Supervisor lifecycle transitions are lock-protected for safer start/stop/restart behavior.
  - Main tab timers are explicitly stopped on extension shutdown.
- **Resource Leak Prevention**:
  - External backend `URLClassLoader` lifecycle is now closed explicitly via `BackendRegistry.shutdown()`.
  - App shutdown now includes explicit backend registry shutdown.
- **Error Visibility**:
  - Reduced silent exception swallowing in operational paths (shutdown/supervisor/MCP/chat/profile loading), replacing with diagnostic logging where actionable.

## [0.1.3] - 2026-01-30

### Added

- Configurable request timeout for Ollama backend (30-3600 seconds, default 120s). Fixes timeouts with larger/slower models like `qwen3-coder:30b` in non-streaming mode.
- Bottom settings panel with native-style tabs for configuration sections.

### Changed

- Settings UI moved from right sidebar to a bottom split panel with a larger main workspace.
- Each settings category now has its own dedicated tab (AI Backend, AI Passive Scanner, AI Active Scanner, MCP Server, Burp Integration, Prompt Templates, Privacy & Logging, Help).
- Settings sections are always visible per tab (no accordion collapse).
- Burp Integration tool list uses a wider multi-column layout to better utilize horizontal space.
- Prompt templates use a full-width single-field-per-row layout.
- Bottom settings panel now collapses to a smaller minimum height when not in use.

## [0.1.2] - 2026-01-30

### Added

- Documentation notes for Windows npm shim paths (double backslashes) across CLI backends and settings reference.
- OpenAI-compatible URL behavior documentation, including `/vN` base URL handling.

### Changed

- Gemini CLI default command updated to `gemini --output-format text --model gemini-2.5-flash`.
- OpenAI-compatible backend now respects versioned base URLs by appending `/chat/completions` instead of forcing `/v1`.
- MCP environment variables expanded for wider CLI discovery (`MCP_SERVER_URL`, `MCP_SERVER`, `MCP_TOKEN`).

### Fixed

- Toggle switches now animate to the correct side when state changes programmatically.
- CLI embedded mode no longer hangs on stdout reads; timeouts return with output tail for debugging.
- OpenCode CLI sessions now return after idle output instead of timing out.

## [0.1.1] - 2026-01-29

### Added

- Targeted tests submenu in request context menu for focused active scans (SQLi, XSS, SSRF, IDOR, etc.).
- Generic OpenAI-compatible HTTP backend with configurable base URL, model, API key, extra headers, and timeout.
- Optional API key and custom headers for Ollama and LM Studio HTTP backends.
- Open CLI buttons in backend settings for CLI backends (Codex, Gemini, OpenCode, Claude, Ollama CLI).
- Each chat session now remembers the context from previous messages.
- Default prompt templates now instruct the AI to always answer in English.

### Changed

- Context menu action renamed from "Quick recon" to "Analyze this request".
- Active issues now use class-based names (e.g., `[AI Active] SQLI`) and consolidate duplicates per base URL.
- Passive issues normalize to `[AI Passive] <VULN_CLASS>` when possible and consolidate duplicates per base URL.
- Issue details are sanitized to plain text (markdown removed) across passive/active scanners and MCP `issue_create`.

### Fixed

- Windows failures when OpenCode is installed via npm and the command is set to `opencode.exe`.

## [0.1.0] - 2026-01-28

### Added

- Initial public release.
- 6 AI backends: Ollama, LM Studio, Gemini CLI, Claude CLI, Codex CLI, OpenCode CLI.
- MCP server with 53+ tools (SSE and STDIO transports).
- Passive AI Scanner with background traffic analysis.
- Active AI Scanner with 62 vulnerability classes and 3 scan modes (BUG_BOUNTY, PENTEST, FULL).
- 3 privacy modes (STRICT, BALANCED, OFF) with cookie stripping, token redaction, and host anonymization.
- Agent Profiles system (pentester, bughunter, auditor) with section-based action mapping.
- 9 customizable prompt templates for context menu actions.
- JSONL audit logging with SHA-256 integrity hashing.
- Determinism mode for reproducible prompt bundles.
- Drop-in custom backend support via ServiceLoader.
- Burp Pro integration: native ScanCheck, Collaborator OAST, scanner issue actions.
- Full GitBook documentation.

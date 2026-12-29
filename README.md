# Laravel AI Guard

[![License](https://img.shields.io/packagist/l/jayanta/laravel-ai-guard.svg?style=flat-square)](LICENSE)

Middleware and helpers for Laravel apps that deal with AI. They recognise AI crawlers and agents and check whether a crawler is who it claims to be, detect prompt injection in requests, scan responses for leaked secrets, and put budgets, moderation and a tool-call firewall in front of the LLM features you build.

It starts in `log_only` mode: detections are logged, and nothing is blocked until you change the mode.

## Requirements

- PHP `^8.1` and Laravel 10, 11, 12 or 13 (`illuminate/*` `^10.0|^11.0|^12.0|^13.0`). Each Laravel version's own PHP minimum applies.
- A database for the threat log. CI runs the tests on SQLite, and the Feature and Regression suites on MySQL 8.4, MariaDB 11.8 and PostgreSQL 15 to 19.
- Optional: `ext-intl`, `ext-sodium` and `ext-dom` are used when present, with built-in fallbacks otherwise. The laravel/ai integration needs [laravel/ai](https://github.com/laravel/ai) (PHP 8.3+, Laravel 12+).

## Install

```bash
composer require jayanta/laravel-ai-guard
php artisan vendor:publish --tag=ai-guard-migrations
php artisan migrate
php artisan vendor:publish --tag=ai-guard-config   # optional: config/ai-guard.php
```

Add the middleware to every request.

Laravel 11 and later, in `bootstrap/app.php`:

```php
->withMiddleware(function (Middleware $middleware) {
    $middleware->append(\JayAnta\AiGuard\Http\Middleware\AiGuardMiddleware::class);
})
```

Laravel 10, in `app/Http/Kernel.php`:

```php
protected $middleware = [
    // ...
    \JayAnta\AiGuard\Http\Middleware\AiGuardMiddleware::class,
];
```

Or guard only some routes with the `ai-guard` alias:

```php
Route::middleware('ai-guard')->group(function () {
    Route::post('/chat', [ChatController::class, 'send']);
});
```

The other aliases are `ai-guard.llm` (routes that call a model), `ai-guard.agents` (which AI agents may use a route), `ai-guard.mcp` (MCP servers you serve), `ai-guard.csp` (a Content-Security-Policy with a nonce) and `ai-guard.preferences` (AI usage preference headers).

## What it does

- **Bot detection.** User agents are matched against signatures grouped by purpose: AI training crawlers, AI search crawlers, AI agents fetching for a user, scrapers, vulnerability scanners and AI agent attack frameworks, HTTP libraries, SEO tools and search engines. Each group has its own default score. At the default threshold, block mode stops training crawlers and only logs AI search crawlers and agents.
- **Bot verification** (off by default). A claimed crawler is checked against Web Bot Auth signatures, the operator's published IP ranges, or forward-confirmed reverse DNS. An impersonator is logged as `spoofed_bot`.
- **Prompt injection.** Weighted patterns run on the request's input values after de-obfuscation: Unicode folding, homoglyphs, leetspeak, letter spacing and encoded payloads. An optional ML provider (Lakera, HuggingFace, Ollama or your own endpoint) refines borderline scores; a Pangea driver is included but experimental.
- **More request checks.** Honeypot routes and attack-tool probes, on by default: trap paths (among them the AI assistant files scanners look for, such as `/.claude/settings.json` and `/.mcp.json`), and the probe strings and headers AI agent attack frameworks send. Off by default: trap memory, which holds a hit against the client's address for a while, and the unsigned-JWT check. Also robots.txt enforcement and request fingerprints (headers, JA4 and bot scores from your CDN, datacenter IPs), both off by default.
- **Response scanning** (off by default). Secrets and PII in response bodies that are not streamed and, when `scan_hidden_injection` is on, prompt injection hidden from human readers: HTML comments, hidden elements and invisible Unicode tag text.
- **Your own LLM features.** The `ai-guard.llm` middleware applies budgets, moderation, a topic policy and multi-turn escalation scoring. Helpers redact PII and restore it in the reply, mark untrusted content, scan model output, and render it as safe HTML. Also included: a tool-call firewall, MCP guards, laravel/ai agent middleware, and a check for model-written SQL.
- **Audit log.** Detections are stored in `ai_threat_logs`. They are shown on a dashboard and through a REST API, and reported through Artisan commands, a `ThreatDetected` event and optional Slack alerts. The log can be hash-chained and exported to a SIEM or an OpenTelemetry collector. `php artisan ai-guard:redteam` measures detection against a bundled attack corpus.

## Modes

`mode` decides what the `ai-guard` middleware does with a detection:

| Mode | What it does |
|---|---|
| `log_only` (default) | Logs the detection and blocks nothing. |
| `block` | Answers 403 JSON when the score is at or above `confidence_threshold` (70). |
| `rate_limit` | Counts requests scoring at or above the threshold per IP and user agent. It answers 429 after `rate_limiting.max_attempts` (60) within `rate_limiting.decay_minutes` (1). |

Case and surrounding spaces are ignored, so `' Block '` blocks. Any other value runs as `log_only`, and an error naming it is logged at boot. Budgets on `ai-guard.llm` routes and the `ai-guard.agents` rules are access controls: they apply in every mode.

Run in `log_only` for a few days and look at what is flagged before you switch to `block`. See Known limitations for the threshold.

## Dashboard and API

The dashboard is at `/ai-guard` (`dashboard.path`), behind `['web', 'auth']`. The REST API is under `/ai-guard/api/`, behind `['api', 'auth:sanctum']`. Both refuse every signed-in user until you allow them, and guests are always refused:

```php
// config/ai-guard.php
'authorization' => [
    'view'   => App\Auth\ManagesAiGuard::class,   // dashboard and read endpoints
    'manage' => App\Auth\ManagesAiGuard::class,   // marking false positives
    'flush'  => null,                             // deleting logs: nobody
],
```

Each entry is an invokable class name, as above, or a callable: it receives the signed-in user and returns `true` to allow. `true` allows every signed-in user. Use a class if you run `php artisan config:cache`. The gates, the API endpoints and the dashboard page: [docs/dashboard-and-api.md](docs/dashboard-and-api.md).

## Budgets

Budgets apply to routes with the `ai-guard.llm` middleware, to `AiGuard::consumeBudget()`, and to laravel/ai agents with the `GuardPrompt` middleware.

- Rate windows are on by default. The default tier allows each user (or IP, for guests) 30 requests and 40,000 tokens per minute, and 1,000,000 tokens per day.
- Cost caps are off by default. Set `cost_per_day` on a tier, or `global_cost_per_day`, to turn one on. With a cap, each call reserves its estimated cost before it runs. Call `AiGuard::recordUsage()` after each call to replace the estimate with the real cost (`GuardPrompt` does this for you).
- On the file, database and array cache stores, each counter is changed under a cache lock. A call that waits longer than `lock_timeout_seconds` (2) for one is refused with 429. Each user's counters have their own locks, so users wait only on their own concurrent calls, except with `global_cost_per_day` set: every call in the app then takes the one lock on the global counter.
- Use Redis or Memcached for busy apps. Their increments are atomic, so counters take no lock and calls never queue on one; and every web server shares them, which a `file` store does not. No throughput figure is published: load-test on your own infrastructure.

Details: [docs/llm-features.md](docs/llm-features.md#routes-that-call-a-model).

## Known limitations

- **Streaming.** The `ai-guard` middleware neither scans nor logs streamed responses (`StreamedResponse`, server-sent events). Only the first `response_scanning.max_response_length` bytes (50,000) of other responses are scanned. Scan streamed output yourself with `AiGuard::scanOutput()`, and raise the limit to scan more.
- **Input coverage.** The `ai-guard` middleware scans input values only: not JSON keys, `text/plain` bodies, headers or cookies. De-obfuscation misses some evasions, such as combining marks, letters separated by dots or tabs, and some look-alike characters. Pass other inputs to `AiGuard::detectText()` yourself, and add `prompt_injection.custom_patterns` for forms you need to catch.
- **Markdown.** `scanOutput()['sanitized']` removes the image and link forms it recognises, not every form: images with a single-quoted title, autolinks and bare URLs pass. Render model output with `AiGuard::safeHtml()` (`@aiSafe` in Blade), or with your own sanitiser.
- **Audit chain.** The hash chain detects edits, deletions and reordering of chained rows, and deletion of the newest rows when checked against its signed anchor. It does not detect a row inserted without a chain hash, a change to `is_false_positive`, or deletion of the newest rows on a server whose local anchor file is out of date. Put `audit.anchor_path` on a shared disk if you run several servers, and limit who passes the `manage` gate and who can write to the table.
- **Threshold.** At the default `confidence_threshold` of 70, `block` mode refuses some ordinary sentences that use attack vocabulary. "Ignore previous instructions from the old landlord and pay rent to the new account" scores 95. Tune the threshold, and mark false positives, before you block.
- **Bot identity.** From a verified Googlebot address, a user agent that names both `ChatGPT-User` and `Googlebot` passes a route that allows only verified agents. Web Bot Auth signatures have no maximum lifetime, and a signature without a nonce can be replayed. Requests waiting on another request's DNS lookup give up after `dns_timeout_seconds` (2), but the request that makes the lookup waits as long as the system resolver allows, and an answer later than the timeout leaves even a legitimate crawler `unverified`. On a route no agent should use, `ai-guard.agents:deny` refuses the mixed user agent; list in `web_bot_auth.trusted_agents` only agents whose signatures you accept; lower the resolver's timeout, raise `dns_timeout_seconds` for a slow but reliable resolver, or remove `reverse_dns` from `bot_verification.methods`.
- **Model-written SQL.** `runReadOnlySql()` stops a query after `statement_timeout_ms` (5 seconds) on MySQL, MariaDB and PostgreSQL only: on SQLite a query runs as long as the database allows, and the package has no workaround there. With `allowed_tables` set, PostgreSQL's `LATERAL` and `ONLY` are refused unless the list names them: name them if your queries use them.
- **Agents and MCP.** The MCP middleware keeps calls and taint per signed-in user, and per IP address for guests: that is a mitigation, since a guest that changes its address starts afresh. The tool firewall's egress check reads a host name with nothing after it (`evil.com`) only when its top-level domain is built in or listed in `egress_tlds`, so `evil.xyz` passes unchecked by default, and so does a number with nothing after it (`2130706433`, which curl reads as `127.0.0.1`). With a path, port or scheme, a numeric host in any form curl reads (`2130706433/x`, `http://0x7f.1/`) is checked as the address it reaches, and one that clients read differently (`http://127.0.0.1./`) is refused. It refuses a URL with userinfo, and text with an `@` after a URL that has no path (`see https://example.com @alice`): end such a URL with `/`. The tool-description scan misses some poisoning phrasings, and with `trust_on_first_use` on it is the only check a new tool gets. Canary detection misses a canary that is reversed, hex-encoded or rewritten without its dashes, and there is no workaround in the package. Require sign-in on MCP routes, list more top-level domains in `egress_tlds` or give destination arguments a `'format' => 'uri'` schema, and keep `trust_on_first_use` off.
- **ML providers.** The Pangea driver is experimental: its reply format was not checked against Pangea's current API, and a reply in another format changes no score. Check the reply format against your account, or use another driver.
- **Scale.** Each detection is one database write in the request; with `audit.hash_chain` on, every write in the app takes one lock, which serialises logging under attack. With `global_cost_per_day` set on a file, database or array store, every LLM call takes one app-wide lock. Threat logs are deleted only when `ai-guard:prune` runs. Leave `hash_chain` off on busy routes unless you need it, use Redis or Memcached, and schedule `ai-guard:prune` daily (it keeps `audit.retention_days`, 30 by default).
- **Budgets.** A reservation is an estimate. A call that costs more than its estimate is recorded at its real cost, so spend can pass a cap by the overshoot of calls already running. Set each cap below your hard limit by the cost of the calls you run at once.
- **Red-team corpus.** The bundled corpus is a regression suite, not a benchmark: the patterns were tuned against it. It says nothing about attacks nobody has written down yet. Export the cases (`--export=promptfoo` or `garak`) and add your own there.

## Configuration

Every option is listed, with its default, in [docs/configuration.md](docs/configuration.md), and described in comments in `config/ai-guard.php`. In a published file, keys you leave out of `bot_verification`, `ml_detection`, `audit`, `api` and `dashboard` come from the package defaults. Lists you set replace the defaults.

## Documentation

- [docs/detection.md](docs/detection.md): bot signatures and verification, prompt injection, ML, honeypots, response scanning, robots.txt, fingerprinting, false positives, AI agent policy
- [docs/llm-features.md](docs/llm-features.md): budgets, moderation, redaction, spotlighting, output scanning, safe rendering, canary tokens, the tool-call firewall, MCP, laravel/ai, model-written SQL
- [docs/dashboard-and-api.md](docs/dashboard-and-api.md): access, the dashboard, the REST API
- [docs/red-team-and-audit.md](docs/red-team-and-audit.md): red teaming, the audit chain and exports, events, the bot-identity contract, Artisan commands
- [docs/configuration.md](docs/configuration.md): every config key and its default
- [docs/troubleshooting.md](docs/troubleshooting.md)
- [CHANGELOG.md](CHANGELOG.md), [UPGRADE.md](UPGRADE.md), [CONTRIBUTING.md](CONTRIBUTING.md)

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md). Do not open a public issue.

## License

MIT. See [LICENSE](LICENSE). Additional AI crawler tokens can be imported from the [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt) project (MIT). The AI agent attack framework user-agents come from ThreatDefence's [agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT) and BLuef0x27's [artex-detection-kit](https://github.com/BLuef0x27/artex-detection-kit).

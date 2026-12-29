# Laravel AI Guard

[![Latest version](https://img.shields.io/packagist/v/jayanta/laravel-ai-guard.svg?style=flat-square)](https://packagist.org/packages/jayanta/laravel-ai-guard)
[![Tests](https://img.shields.io/github/actions/workflow/status/jay123anta/laravel-ai-guard/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jay123anta/laravel-ai-guard/actions/workflows/tests.yml)
[![License](https://img.shields.io/packagist/l/jayanta/laravel-ai-guard.svg?style=flat-square)](LICENSE)

Security middleware and helpers for Laravel apps that deal with AI:

- **Traffic coming in.** It recognises AI crawlers, AI agents and attack tools, checks whether a crawler is who it claims to be, and detects prompt injection in requests.
- **Responses going out.** It scans them for leaked secrets and personal data.
- **The LLM features you build.** It puts budgets, moderation and a tool-call firewall in front of them.

It starts in `log_only` mode: it logs what it detects and blocks nothing until you change the mode.

## Requirements

- PHP 8.1 or later, and Laravel 10, 11, 12 or 13. Each Laravel version's own PHP minimum applies: Laravel 13 needs PHP 8.3.
- A database for the threat log.
- Optional: `ext-intl`, `ext-sodium` and `ext-dom` are used when present, and built-in fallbacks run without them. The laravel/ai integration needs [laravel/ai](https://github.com/laravel/ai) (PHP 8.3+, Laravel 12+).

CI runs the tests on PHP 8.1 to 8.5 with Laravel 10 to 13 on SQLite, and on PHP 8.6 in a job that does not block yet. The Feature and Regression suites also run on MySQL 8.4, MariaDB 11.8 and PostgreSQL 15 to 19.

## Install

1. Install the package and create its table:

   ```bash
   composer require jayanta/laravel-ai-guard
   php artisan vendor:publish --tag=ai-guard-migrations
   php artisan migrate
   ```

2. Optional: publish the config file, `config/ai-guard.php`:

   ```bash
   php artisan vendor:publish --tag=ai-guard-config
   ```

3. Add the middleware to every request.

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

   Or guard only some routes, with the `ai-guard` alias:

   ```php
   Route::middleware('ai-guard')->group(function () {
       Route::post('/chat', [ChatController::class, 'send']);
   });
   ```

### Middleware aliases

| Alias | Put it on |
|---|---|
| `ai-guard` | Any route: bot detection, prompt injection and the other request checks below. |
| `ai-guard.llm` | Routes that call a model: budgets, moderation, a topic policy and multi-turn escalation scoring. |
| `ai-guard.agents` | Routes where you decide which AI agents may enter. |
| `ai-guard.mcp` | MCP servers you serve. |
| `ai-guard.csp` | Pages that need a Content-Security-Policy with a nonce. |
| `ai-guard.preferences` | Responses that should carry AI usage preference headers. |

## What it does

### Requests coming in

These are the checks the `ai-guard` middleware runs.

| Check | Default | What it does |
|---|---|---|
| Bot detection | On | Matches user agents against signatures grouped by purpose: AI training crawlers, AI search crawlers, AI agents fetching for a user, scrapers, vulnerability scanners and AI agent attack frameworks, HTTP libraries, SEO tools and search engines. Each group has its own score. At the default threshold, `block` mode stops training crawlers and only logs AI search crawlers and agents. |
| Prompt injection | On | Runs weighted patterns on the request's input values after de-obfuscation: Unicode folding, homoglyphs, leetspeak, letter spacing and encoded payloads. |
| Honeypots and attack-tool probes | On | Flags trap paths, among them the AI assistant files scanners look for (such as `/.claude/settings.json` and `/.mcp.json`), and the probe strings and headers that AI agent attack frameworks send. |
| Trap memory | Off | Holds a trap hit against the client's address for a while. |
| Unsigned-JWT check | Off | Flags a JWT with `alg: none` in the URL or the `Authorization` header. |
| Bot verification | Off | Checks a claimed crawler against Web Bot Auth signatures, the operator's published IP ranges, or forward-confirmed reverse DNS. An impersonator is logged as `spoofed_bot`. |
| ML refinement | Off | An ML provider (Lakera, HuggingFace, Ollama or your own endpoint) refines borderline prompt-injection scores. A Pangea driver is included but experimental. |
| robots.txt enforcement | Off | Raises the score of a bot that ignores your `Disallow` rules. |
| Request fingerprints | Off | Reads headers, JA4 fingerprints and bot scores from your CDN, and datacenter IP ranges. |
| Response scanning | Off | Finds secrets and personal data in response bodies that are not streamed. With `scan_hidden_injection` on, it also finds prompt injection hidden from human readers: HTML comments, hidden elements and invisible Unicode tag text. |

### The LLM features you build

- **The `ai-guard.llm` middleware:** budgets, moderation, a topic policy and multi-turn escalation scoring.
- **Helpers** that redact personal data and restore it in the reply, mark untrusted content, scan model output, and render it as safe HTML.
- **A tool-call firewall and MCP guards** for the tools your models call.
- **laravel/ai agent middleware** (`GuardPrompt`).
- **A check for model-written SQL.**

### Logging and reporting

- Detections are stored in `ai_threat_logs`. You see them on a dashboard and through a REST API, and get them through Artisan commands, a `ThreatDetected` event and optional Slack alerts.
- The log can be hash-chained and exported to a SIEM or an OpenTelemetry collector.
- `php artisan ai-guard:redteam` measures detection against a bundled attack corpus.

## Modes

`mode` decides what the `ai-guard` middleware does with a detection:

| Mode | What it does |
|---|---|
| `log_only` (default) | Logs the detection and blocks nothing. |
| `block` | Answers 403 JSON when the score is at or above `confidence_threshold` (70). |
| `rate_limit` | Counts requests scoring at or above the threshold per IP and user agent, and answers 429 after `rate_limiting.max_attempts` (60) within `rate_limiting.decay_minutes` (1). |

- Case and surrounding spaces are ignored, so `' Block '` blocks. Any other value runs as `log_only`, and an error naming it is logged at boot.
- Budgets on `ai-guard.llm` routes and the `ai-guard.agents` rules are access controls: they apply in every mode.

Run in `log_only` for a few days and look at what is flagged before you switch to `block`. See [Threshold](#known-limitations) under Known limitations.

## Dashboard and API

- The dashboard is at `/ai-guard` (`dashboard.path`), behind `['web', 'auth']`.
- The REST API is under `/ai-guard/api/`, behind `['api', 'auth:sanctum']`.

Both always refuse guests, and refuse every signed-in user until you allow them:

```php
// config/ai-guard.php
'authorization' => [
    'view'   => App\Auth\ManagesAiGuard::class,   // dashboard and read endpoints
    'manage' => App\Auth\ManagesAiGuard::class,   // marking false positives
    'flush'  => null,                             // deleting logs: nobody
],
```

Each entry is an invokable class name, as above, or a callable that receives the signed-in user and returns `true` to allow. `true` allows every signed-in user. Use a class if you run `php artisan config:cache`.

The gates, the API endpoints and the dashboard page are described in [docs/dashboard-and-api.md](docs/dashboard-and-api.md).

## Budgets

Budgets apply to routes with the `ai-guard.llm` middleware, to `AiGuard::consumeBudget()`, and to laravel/ai agents with the `GuardPrompt` middleware.

- **Rate limits are on by default.** The default tier allows each user (or IP, for guests) 30 requests and 40,000 tokens per minute, and 1,000,000 tokens per day.
- **Cost caps are off by default.** Turn one on with `cost_per_day` on a tier, or with `global_cost_per_day`. With a cap, each call reserves its estimated cost before it runs. Call `AiGuard::recordUsage()` after each call to replace the estimate with the real cost; `GuardPrompt` does this for you.
- **Locks.** On the file, database and array cache stores, each counter is changed under a cache lock, and a call that waits longer than `lock_timeout_seconds` (2) for one is refused with 429. Each user's counters have their own locks, so users wait only on their own concurrent calls. The exception is `global_cost_per_day`: with it set, every call in the app takes the one lock on the global counter.
- **Busy apps: use Redis or Memcached.** Their increments are atomic, so counters take no lock and calls never queue on one. Every web server also shares them, which a `file` store does not. No throughput figure is published: load-test on your own infrastructure.

Details: [docs/llm-features.md](docs/llm-features.md#routes-that-call-a-model).

## Known limitations

Each entry says what happens, then what to do about it.

- **Threshold.** At the default `confidence_threshold` of 70, `block` mode refuses some ordinary sentences that use attack vocabulary. "Ignore previous instructions from the old landlord and pay rent to the new account" scores 95.

  **What to do:** tune the threshold, and mark false positives, before you block.

- **Input coverage.** The `ai-guard` middleware scans input values only: not JSON keys, `text/plain` bodies, headers or cookies. De-obfuscation misses some evasions, such as combining marks, letters separated by dots or tabs, and some look-alike characters.

  **What to do:** pass other inputs to `AiGuard::detectText()` yourself, and add `prompt_injection.custom_patterns` for forms you need to catch.

- **Streaming.** The `ai-guard` middleware neither scans nor logs streamed responses (`StreamedResponse`, server-sent events). Of other responses, it scans only the first `response_scanning.max_response_length` bytes (50,000).

  **What to do:** scan streamed output yourself with `AiGuard::scanOutput()`, and raise the limit to scan more.

- **Markdown in model output.** `scanOutput()['sanitized']` removes the image and link forms it recognises, not every form: images with a single-quoted title, autolinks and bare URLs pass.

  **What to do:** render model output with `AiGuard::safeHtml()` (`@aiSafe` in Blade), or with your own sanitiser.

- **Bot identity.**
  - From a verified Googlebot address, a user agent that names both `ChatGPT-User` and `Googlebot` passes a route that allows only verified agents.
  - A Web Bot Auth signature that sets its own `expires` is accepted until then, however far off; one without `expires` lapses `bot_verification.web_bot_auth.max_age` (300) seconds after it was created. A signature without a nonce can be replayed while it is accepted.
  - Requests waiting on another request's DNS lookup give up after `dns_timeout_seconds` (2). The request that makes the lookup waits as long as the system resolver allows, and an answer later than the timeout leaves even a legitimate crawler `unverified`.

  **What to do:** on a route no agent should use, `ai-guard.agents:deny` refuses the mixed user agent. List in `web_bot_auth.trusted_agents` only agents whose signatures you accept. Lower the resolver's timeout, raise `dns_timeout_seconds` for a slow but reliable resolver, or remove `reverse_dns` from `bot_verification.methods`.

- **Agents and MCP.**
  - The MCP middleware keeps calls and taint per signed-in user, and per IP address for guests. For guests that is a mitigation, not a boundary: a guest that changes its address starts afresh.
  - The tool firewall's egress check reads a host name with nothing after it (`evil.com`) only when its top-level domain is built in or listed in `egress_tlds`. So `evil.xyz` passes unchecked by default, and so does a number with nothing after it (`2130706433`, which curl reads as `127.0.0.1`).
  - With a path, port or scheme, a numeric host in any form curl reads (`2130706433/x`, `http://0x7f.1/`) is checked as the address it reaches, and one that clients read differently (`http://127.0.0.1./`) is refused.
  - The egress check refuses a URL with userinfo, and text with an `@` after a URL that has no path (`see https://example.com @alice`).
  - The tool-description scan misses some poisoning phrasings, and with `trust_on_first_use` on it is the only check a new tool gets.
  - Canary detection misses a canary that is reversed, hex-encoded or rewritten without its dashes. The package has no workaround for this.

  **What to do:** require sign-in on MCP routes. List more top-level domains in `egress_tlds`, or give destination arguments a `'format' => 'uri'` schema. End a URL followed by an `@` with `/`. Keep `trust_on_first_use` off.

- **Model-written SQL.** `runReadOnlySql()` stops a query after `statement_timeout_ms` (5 seconds) on MySQL, MariaDB and PostgreSQL only. On SQLite a query runs as long as the database allows, and the package has no workaround there. With `allowed_tables` set, PostgreSQL's `LATERAL` and `ONLY` are refused unless the list names them.

  **What to do:** name `LATERAL` and `ONLY` in `allowed_tables` if your queries use them.

- **Budgets.** A reservation is an estimate. A call that costs more than its estimate is recorded at its real cost, so spend can pass a cap by the overshoot of calls already running.

  **What to do:** set each cap below your hard limit by the cost of the calls you run at once.

- **Scale.**
  - Each detection is one database write in the request. With `audit.hash_chain` on, every write in the app takes one lock, which serialises logging under attack.
  - With `global_cost_per_day` set on a file, database or array store, every LLM call takes one app-wide lock.
  - Threat logs are deleted only when `ai-guard:prune` runs.

  **What to do:** leave `hash_chain` off on busy routes unless you need it, use Redis or Memcached, and schedule `ai-guard:prune` daily. It keeps `audit.retention_days`, 30 by default.

- **Audit chain.** The hash chain detects edits, deletions and reordering of chained rows, and deletion of the newest rows when checked against its signed anchor. It does not detect:
  - a row inserted without a chain hash;
  - a change to `is_false_positive`;
  - deletion of the newest rows on a server whose local anchor file is out of date.

  **What to do:** put `audit.anchor_path` on a shared disk if you run several servers, and limit who passes the `manage` gate and who can write to the table.

- **ML providers.** The Pangea driver is experimental: its reply format was not checked against Pangea's current API, and a reply in another format changes no score.

  **What to do:** check the reply format against your account, or use another driver.

- **Red-team corpus.** The bundled corpus is a regression suite, not a benchmark: the patterns were tuned against it, and it says nothing about attacks nobody has written down yet.

  **What to do:** export the cases (`--export=promptfoo` or `garak`) and add your own there.

## Configuration

Every option is listed, with its default, in [docs/configuration.md](docs/configuration.md), and described in comments in `config/ai-guard.php`.

In a published config file, keys you leave out of `bot_verification`, `ml_detection`, `audit`, `api` and `dashboard` come from the package defaults. Lists you set replace the defaults.

## Documentation

| Guide | Covers |
|---|---|
| [Detection](docs/detection.md) | Bot signatures and verification, prompt injection, ML, honeypots, response scanning, robots.txt, fingerprinting, false positives, AI agent policy |
| [LLM features](docs/llm-features.md) | Budgets, moderation, redaction, spotlighting, output scanning, safe rendering, canary tokens, the tool-call firewall, MCP, laravel/ai, model-written SQL |
| [Dashboard and API](docs/dashboard-and-api.md) | Access, the dashboard, the REST API |
| [Red team and audit](docs/red-team-and-audit.md) | Red teaming, the audit chain and exports, events, the bot-identity contract, Artisan commands |
| [Configuration](docs/configuration.md) | Every config key and its default |
| [Troubleshooting](docs/troubleshooting.md) | Common problems and their fixes |

Also: [CHANGELOG.md](CHANGELOG.md), [UPGRADE.md](UPGRADE.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md). Do not open a public issue.

## License and credits

MIT. See [LICENSE](LICENSE).

- More AI crawler tokens can be imported with `php artisan ai-guard:update-signatures` from the [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt) project (MIT).
- The AI agent attack framework user-agents come from ThreatDefence's [agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT) and BLuef0x27's [artex-detection-kit](https://github.com/BLuef0x27/artex-detection-kit).

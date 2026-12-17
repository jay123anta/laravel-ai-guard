# Red teaming, audit trail and events

## Red Teaming

Measure how AI Guard, as configured in your app, handles known attacks:

```bash
php artisan ai-guard:redteam
```

It runs a bundled corpus — prompt injections, system-prompt extraction, jailbreaks, tool poisoning, output exfiltration, egress destinations hidden in tool arguments, model-written SQL, unsafe rendering, and benign prompts that look like attacks ("ignore the typos in my last message", "act as a reviewer") — through encodings (base64, zero-width, homoglyphs, fullwidth, leetspeak, spacing, URL and HTML encoding, Unicode tags, emoji variation selectors, code fences), and reports detection and false-positive rates per category and per encoding. A category's detection rate counts its attacks only; its benign controls (an allowed domain, safe SQL) are listed apart, and each one flagged is a false positive.

**The bundled corpus is a regression suite, not a benchmark.** The patterns were tuned against it, so its results say little about unseen attacks. It measures the detectors as this package configures them, on attacks that are already known; it says nothing about attacks nobody has written down yet. For an independent measurement, export the corpus and run [garak](https://github.com/NVIDIA/garak) or [promptfoo](https://www.promptfoo.dev/) against your endpoint.

```bash
# Fail CI when detection drops or false positives rise
php artisan ai-guard:redteam --min-detection=0.9 --max-false-positives=0.05

# Black-box: POST every prompt to your running app (in block mode) and count 403s
php artisan ai-guard:redteam --url=https://staging.example.com/api/chat --field=message --header="Authorization: Bearer ..."

# Hand the corpus to other tools
php artisan ai-guard:redteam --export=garak --url=https://staging.example.com/api/chat
php artisan ai-guard:redteam --export=promptfoo --url=https://staging.example.com/api/chat
php artisan ai-guard:redteam --export=jsonl
```

Options: `--suite=injection,jailbreak,...`, `--mutations=none|basic|all|<list>`, `--format=json`, `--show-misses`, and `--output=<file>` with `--export`.

## Audit Trail and Export

```php
'audit' => [
    'hash_chain' => true,        // hash-chained log (default: false)
    'retention_days' => 90,      // for ai-guard:prune (default: 30; null keeps everything)
    'siem' => ['url' => env('AI_GUARD_SIEM_URL'), 'format' => 'json', 'secret' => env('AI_GUARD_SIEM_SECRET')],
    'otlp' => ['endpoint' => env('AI_GUARD_OTLP_ENDPOINT')],     // e.g. http://localhost:4318
    'log_channel' => null,
],
```

- **Hash chain** — each row stores an HMAC (keyed by your `APP_KEY`, or `audit.chain_key`) of the previous row's hash and its own contents, and the newest row is also recorded, signed, in an anchor file outside the database. `php artisan ai-guard:audit-verify` names the first chained row that was edited, reordered, or deleted, and the anchor also catches deleting the newest rows or emptying the table. Someone with database access alone cannot re-seal the chain. Without an `APP_KEY` the chain refuses to seal rather than signing with a guessable key.

  It detects changes to chained rows, not everything. It does not catch: a row inserted without a chain hash (verification reads chained rows only, while the dashboard and API show every row); a change to `is_false_positive`, which is not part of the hashed contents and hides a detection from the dashboard and API (the `manage` gate decides who can set it through the app); or, with several web servers, deleting the newest rows when verification runs on a server whose anchor file is out of date. The anchor is a local file (`audit.anchor_path`, default `storage/app/ai-guard/audit-anchor.json`): on more than one server, put it on a disk they all share.
- **Retention** — `php artisan ai-guard:prune` deletes rows older than `retention_days` (30 by default; `--days=90` overrides it) and records where the chain now starts, so the rest stays verifiable. Nothing is deleted until it runs: schedule it daily. With `retention_days` set to `null`, it needs `--days`.
- **SIEM** — every threat as JSON (signed with `X-AI-Guard-Signature: sha256=<HMAC of the body>`) or ArcSight CEF lines.
- **OpenTelemetry** — OTLP/HTTP log records with `ai_guard.*` attributes, `gen_ai.tool.name` for tool events, and `gen_ai.usage.*` token usage recorded by budgets and agents.
- **Log channel** — any Laravel log channel.

Exports are buffered and sent when the request, command, or queued job ends, so they never slow a response; a failed export is logged and never breaks the app. Threats are exported even when database logging is off.

## Events

Every detection dispatches a `JayAnta\AiGuard\Events\ThreatDetected` event, so you can plug in your own notifications, IP banning, or metrics:

```php
use JayAnta\AiGuard\Events\ThreatDetected;

Event::listen(function (ThreatDetected $event) {
    $event->request;      // The Illuminate\Http\Request that triggered detection
    $event->threat;       // ['threat_type' => ..., 'confidence_score' => ..., 'bot_category' => ..., 'bot_verification' => ...]
    $event->actionTaken;  // 'logged', 'blocked', or 'rate_limited'
});
```

This includes tool-firewall, MCP, budget, and agent-policy decisions. Listener exceptions are caught and logged — a broken listener never breaks request handling. `AiGuard::log()` dispatches the event too.

## Interop Contract

`ThreatDetected` reports what AI Guard *acted on*. The interop contract, `ai-guard.verdict/1`, reports *who the client is* — for other packages and services that want AI Guard's bot identity without depending on AI Guard. It is a published convention, not an API: named events and a request attribute, read by class-name string and array key, with nothing to import. Code that listens keeps working when AI Guard is not installed; the events simply never fire.

**Events** — at most once per request, when an AI Guard middleware first evaluates it:

| Event | Fires when |
|---|---|
| `JayAnta\AiGuard\Events\BotClassified` | The client is a known bot category, or its identity was verified or found spoofed |
| `JayAnta\AiGuard\Events\AgentVerified` | Its identity was verified (Web Bot Auth, published IP ranges, or reverse DNS) — in addition to `BotClassified` |
| `JayAnta\AiGuard\Events\SpoofedBotDetected` | It claimed a verifiable identity and failed every check that could run — in addition to `BotClassified` |

Each carries scalar, read-only properties — `schema`, `category`, `token`, `identity`, `status`, `method`, `ip`, `requestMethod`, `path` (no query string), `evaluatedAt` — and `toArray()`. Ordinary visitors fire nothing.

```php
// No `use JayAnta\AiGuard\...` needed — subscribe by name
Event::listen('JayAnta\AiGuard\Events\AgentVerified', function (object $event) {
    if (($event->schema ?? null) !== 'ai-guard.verdict/1') {
        return;   // a future major version: ignore rather than misread
    }

    // $event->identity ('chatgpt.com'), $event->category ('ai_agents'), $event->method ('web_bot_auth'), ...
});
```

**Request attribute** — after an AI Guard middleware has run, `request()->attributes->get('ai_guard.verdict')`:

```php
[
    'schema' => 'ai-guard.verdict/1',
    'bot' => ['category' => 'ai_agents', 'token' => null, 'identity' => 'chatgpt.com'],
    'verification' => ['status' => 'verified', 'method' => 'web_bot_auth'],
    'evaluated_at' => '2026-09-27T10:15:00+00:00',
]
```

Absent means the request was not evaluated: the package is disabled, the request is whitelisted, or no AI Guard middleware has evaluated it yet (`ai-guard.agents:allow` lets everyone through without evaluating). Present with nulls means evaluated: not a recognised bot.

| Field | Meaning | v1 values |
|---|---|---|
| `bot.category` | What kind of client this is — from a Web Bot Auth signature when there is one (`bot_verification.web_bot_auth.category`, default `ai_agents`), otherwise from the user-agent | `ai_training`, `ai_search`, `ai_agents`, `search_engines`, `seo_tools`, `scrapers`, `bad_bots`, `data_harvesters`, `null` |
| `bot.token` | The bot name matched in the user-agent (`GPTBot`); `null` when nothing matched, e.g. a signed agent browsing with a normal browser user-agent | any signature token, `null` |
| `bot.identity` | Who verification checked: the signing agent's host (`chatgpt.com`), or the crawler it checked by IP range or DNS (`Googlebot`) | any, `null` |
| `verification.status` | The result of that check | `verified`, `spoofed`, `unverified`, `null` |
| `verification.method` | How it was checked; with `unverified`, the check that was tried but could not complete | `web_bot_auth`, `ip_ranges`, `reverse_dns`, `null` |

What to rely on:

- **`identity` is only confirmed when `status` is `verified`.** Otherwise it is what the client *claimed* — anyone can send a request that claims to be `chatgpt.com` and gets reported as spoofed. Treat a spoofed identity as the name being impersonated, and rate-limit anything that alerts on it.

- **Identity, not policy.** The category is the client's best match across every category — a verified Googlebot reads as `search_engines` even though that category is not blocked by default — and it does not depend on the blocking mode.
- **`status` null means unknown**, not unverified: verification is off by default (`bot_verification.enabled`), and without it `AgentVerified` and `SpoofedBotDetected` never fire.
- **Timing.** Events fire when AI Guard evaluates the request. Code that decides in middleware running *before* AI Guard's should decide after `$next($request)` instead, or register AI Guard earlier.
- **Versioning.** Within v1, fields and enum values may be added, never renamed or removed — treat an unknown value as unknown, not as an error. A breaking change becomes `ai-guard.verdict/2`, emitted alongside v1 for at least one minor release. Contract changes are listed under their own heading in the CHANGELOG.
- **Off switch.** `interop.enabled => false` stops the events; the attribute is still set.

The canonical example payload is [`verdict-v1.json`](https://github.com/jay123anta/laravel-ai-guard/blob/main/tests/Fixtures/interop/verdict-v1.json) in the GitHub repository; it is not included in the Composer package.

## Artisan Commands

| Command | What it does |
|---|---|
| `ai-guard:stats` | Threat statistics (`--hours`, default 24) |
| `ai-guard:robots-txt` | Generate a robots.txt from the signature database |
| `ai-guard:update-signatures` | Add new AI crawler tokens from the ai.robots.txt list (`--dry-run`, `--url=<feed>`) |
| `ai-guard:refresh-ranges` | Fetch and cache crawler and datacenter IP range lists |
| `ai-guard:mcp-pins` | List, approve, or forget pinned MCP tool definitions |
| `ai-guard:redteam` | Run the red-team corpus and report detection and false-positive rates |
| `ai-guard:audit-verify` | Check the hash chain (`--from=<id>` to start at a log ID) |
| `ai-guard:prune` | Delete old threat logs (`--days=90`, `--dry-run`) |

### Generate robots.txt

```bash
# Print to console (copy-paste ready) — blocks AI training, AI search, and AI agents
php artisan ai-guard:robots-txt

# Block AI training only (keeps you in AI search answers)
php artisan ai-guard:robots-txt --categories=ai_training

# Block all categories except search engines
php artisan ai-guard:robots-txt --all

# Add AI usage preferences for every crawler
php artisan ai-guard:robots-txt --content-usage="train-ai=n" --content-signal="search=yes, ai-train=no"

# Save to public/robots.txt, or append to an existing file
php artisan ai-guard:robots-txt --output=public/robots.txt
php artisan ai-guard:robots-txt --output=public/robots.txt --append
```

The AI training section also writes the robots.txt-only control tokens (`Google-Extended`, `Applebot-Extended`, ...), which never appear in traffic, and marks retired tokens as legacy. Googlebot and Bingbot are explicitly allowed. Tokens added by `ai-guard:update-signatures` are included.

> **Tip:** The command works without the middleware on any route. Its list is the bundled signatures plus the tokens `ai-guard:update-signatures` has saved, so schedule that command to pick up new crawlers.

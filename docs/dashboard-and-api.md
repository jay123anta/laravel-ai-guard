# Dashboard and API

## Dashboard & API Authentication

```php
'dashboard' => [
    'enabled' => true,
    'path' => 'ai-guard',
    'middleware' => ['web', 'auth'],       // Requires login by default
],

'api' => [
    'enabled' => true,
    'prefix' => 'ai-guard',
    'middleware' => ['api', 'auth:sanctum'],  // Requires Sanctum token by default
],
```

Without laravel/sanctum (no `sanctum` guard), the default API middleware becomes `['api', 'auth']`, with a warning in the log, instead of failing with a 500. This is not a working login: API routes start no session, so a session guard (Laravel's default) never sees a browser login there and every API request gets a 401. Install laravel/sanctum, or set `api.middleware` to a guard that reads tokens.

Signing in is not enough: access is **deny by default**. Say who may view the dashboard and API, mark false positives, and flush the log. Each entry receives the signed-in user and returns `true` to allow:

```php
'authorization' => [
    'view'   => App\Auth\ManagesAiGuard::class,   // dashboard and read endpoints
    'manage' => App\Auth\ManagesAiGuard::class,   // marking false positives
    'flush'  => null,                             // deleting logs: nobody
],
```

```php
namespace App\Auth;

class ManagesAiGuard
{
    public function __invoke($user): bool
    {
        return in_array($user->getAuthIdentifier(), [1, 2], true);
    }
}
```

> A closure also works, for example `'view' => fn ($user) => app()->isLocal()` for local development, but `php artisan config:cache` cannot cache a config that contains one.

These back the `viewAiGuard`, `manageAiGuard` and `flushAiGuard` gates; gates with those names that your app defines itself take precedence. The package's route files add the gates after the configured middleware, so no `middleware` setting removes them, and guests are always refused.

An empty `middleware` list does not make the routes public: the gates still refuse guests.

> **Security note:** The dashboard and API expose IP addresses and threat data. The API returns request URLs and payloads with secrets masked (`audit.redact_payloads`), rows logged by 3.1 and earlier included. The dashboard shows neither.

## Dashboard

After installation, visit your dashboard at:

```
http://your-app.com/ai-guard
```

The dashboard shows:

- Total threats detected in the last 24 hours
- Breakdown by threat type (AI crawlers, prompt injections, data harvesters, and more)
- Count of blocked and rate-limited requests
- Top threat sources and IP addresses
- Recent threat log with confidence scores, actions taken, bot purpose, and a Verified / Spoofed badge

The page loads nothing from another host. Its styles ship with the package (compiled Tailwind CSS, `resources/dist/dashboard.css`) and are served inline. A small inline script refreshes the counters and tables every 30 seconds from `GET {dashboard.path}/data` (route `ai-guard.dashboard.data`, behind the same middleware and `viewAiGuard` gate as the page), and sets every value as text.

The inline `<style>` and `<script>` carry a CSP nonce: the one from `AiGuard::cspNonce()` (`@aiNonce`), which the `ai-guard.csp` middleware puts in its header, or, when that middleware is not on the route, the nonce your app gave Vite with `Vite::useCspNonce()`. The page has no `style` attributes or inline event handlers, so it works under a policy without `'unsafe-inline'`:

```
script-src 'nonce-…'; style-src 'nonce-…'; connect-src 'self'
```

To put the package's policy on the dashboard, add `ai-guard.csp` to `dashboard.middleware`, for example `['web', 'auth', 'ai-guard.csp']`.

## REST API

All endpoints are prefixed with your configured prefix (default: `/ai-guard`).

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/ai-guard/api/threats` | List threats (paginated, filterable) |
| GET | `/ai-guard/api/threats/{id}` | Get single threat details |
| GET | `/ai-guard/api/stats` | Threat summary counts |
| GET | `/ai-guard/api/top-sources` | Top threat sources ranked |
| GET | `/ai-guard/api/top-ips` | Top threat IPs ranked |
| GET | `/ai-guard/api/timeline` | Hourly threat timeline |
| GET | `/ai-guard/api/confidence-breakdown` | High/medium/low breakdown |
| GET | `/ai-guard/api/detector-info` | Detector config and pattern counts |
| POST | `/ai-guard/api/threats/{id}/false-positive` | Mark threat as false positive |
| DELETE | `/ai-guard/api/flush` | Delete threat logs (requires `?confirm=yes`; optional `?hours=N` keeps the last N hours) |

### Query Parameters

**GET /ai-guard/api/threats**

| Parameter | Default | Description |
|-----------|---------|-------------|
| hours | 24 | Lookback window (max 8760) |
| limit | 50 | Results per page (max 200) |
| threat_type | — | `ai_crawler`, `prompt_injection`, `data_harvester`, `honeypot_trap`, `pii_leak`, `bad_bot`, `scraper`, `seo_bot`, `spoofed_bot`, `suspicious_fingerprint`, `indirect_prompt_injection`, `llm_output_threat`, `tool_injection`, `system_prompt_leak`, `llm_budget_exceeded`, `content_moderation`, `denied_topic`, `multi_turn_attack`, `tool_call_blocked`, `tool_call_held`, `mcp_tool_changed`, `mcp_server_blocked`, `mcp_batch_too_large`, `unsafe_sql`, `ai_agent_denied`, ... |
| action_taken | — | `logged`, `blocked`, `rate_limited` |
| bot_category | — | Any signature category, e.g. `ai_training`, `ai_search`, `ai_agents` |
| bot_verification | — | `verified`, `spoofed`, `unverified` |

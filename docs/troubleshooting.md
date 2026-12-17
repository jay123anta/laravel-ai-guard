# Troubleshooting

## Dashboard returns 403 or redirects to /login

Since 4.0, a signed-in user gets a 403 until `authorization` in `config/ai-guard.php` allows them. Each entry receives the user and returns `true` to allow:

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
        return in_array($user->getAuthIdentifier(), [1], true);
    }
}
```

For local development, where the config is not cached, `'view' => fn ($user) => app()->isLocal()` also works.

Guests are always refused. A guest is redirected to your route named `login`; in an app without one, a guest gets a 403 (a 401 JSON response to a JSON request) instead. See [Dashboard & API Authentication](dashboard-and-api.md#dashboard--api-authentication).

## My own curl/Postman requests are being logged as threats

Whitelist your tools — see [False Positives](detection.md#false-positives).

## Real Googlebot is logged as spoofed_bot

Bot verification checks the client IP. Behind a load balancer, CDN, or reverse proxy, configure Laravel's `TrustProxies` middleware so `$request->ip()` is the visitor's address — otherwise every crawler appears to come from your proxy.

## JA4 and bot-score headers are ignored

Edge headers are only read from requests that arrived through a trusted proxy — configure `TrustProxies` with your CDN's addresses. Cloudflare needs a transform rule to send them (see [Request Fingerprinting](detection.md#request-fingerprinting)).

## "ai_threat_logs doesn't exist", or "is missing the v3 columns"

Publish and run the migrations — the same command adds the v3 columns when upgrading:

```bash
php artisan vendor:publish --tag=ai-guard-migrations
php artisan migrate
```

Until the upgrade migration runs, threats are still logged, just without `bot_category`, `bot_verification`, and `chain_hash`.

## ai-guard:audit-verify reports a broken chain

The row it names was edited, moved, or a row before it was deleted outside `ai-guard:prune` and the API's flush endpoint (for example with `DELETE` in SQL, `TRUNCATE`, or `migrate:fresh`). Rows written before `hash_chain` was turned on are not part of the chain.

The break stays reported, including after new rows are written: that is what makes a deletion evident. If you emptied the table on purpose and want to start a new chain, also delete the signed record of the chain's end, `storage/app/ai-guard/audit-anchor.json` (or your `audit.anchor_path`).

## Honeypot conflicts with my real routes

If your app has routes like `/admin` or `/api/v1/users.json`, override the trap paths:

```php
'honeypot' => [
    'trap_paths' => [
        '/.env',
        '/.git/config',
        '/backup.sql',
        '/wp-login.php',
        // Only paths your app does NOT use
    ],
],
```

## Everything is being blocked (403)

Check that `mode` is set to `log_only` (not `block`) and that `confidence_threshold` is appropriate:

```php
'mode' => 'log_only',             // Start here
'confidence_threshold' => 70,     // Lower = more blocking
```

## Config changes aren't taking effect

Clear the config cache:

```bash
php artisan config:clear
```

## SEO bots (AhrefsBot, SemrushBot) are being logged

SEO tools score 60 confidence by default. If you use these tools and don't want them logged, either:

- Add them to your whitelist: `'whitelist_user_agents' => ['AhrefsBot', 'SemrushBot']`
- Or disable the `seo_tools` category: `'disabled_categories' => ['search_engines', 'seo_tools']`

## The package is slowing down my app

Database writes happen only for detections, and audit exports are sent after the response. If you notice slowness:

- Disable response scanning (it scans every response body that is not streamed)
- Keep ML detection and moderation off, or limit them to the routes that need them
- Leave bot verification's cache enabled (`cache_minutes`) and warm range lists with `ai-guard:refresh-ranges`
- Check that your `ai_threat_logs` table has indexes (they're created by the migrations)

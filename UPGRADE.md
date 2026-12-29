# Upgrading

## From 4.1 to 4.2

4.2 is a minor release: no migration or config change is needed. Run `composer update jayanta/laravel-ai-guard` (a `^4.0` constraint already allows 4.2). The full list of changes is in [CHANGELOG.md](CHANGELOG.md).

- **New, on by default:** signatures for AI agent attack frameworks, and honeypot checks for what these frameworks send: probe strings in the URL (`honeypot.probe_markers`), probe headers (`honeypot.probe_headers`), and 10 AI assistant files as trap paths, such as `/.claude/settings.json` and `/.mcp.json`. The 64 framework signatures score 95 and every honeypot hit scores 100, so in `block` mode these requests are now refused; in `log_only` they are logged.
  - To run one of these tools against your own site, put the testing machine's address in `false_positives.whitelist_ips`.
  - On a site that writes about these tools, a page slug or a search can carry a probe marker: narrow `honeypot.probe_markers`, or set it to `[]`.
  - If you set your own `honeypot.trap_paths`, the new paths are not added to it.
- **New, off by default:** `honeypot.unsigned_jwt`, which flags a JWT with `alg: none` in the URL or the `Authorization` header.
- **Changed:** Claude Code (`claude-cli`), Codex CLI, opencode, Qwen Code, Kimi CLI, Agent Zero and Mergen are now user-triggered AI agents (60): logged, not blocked. On a route with `ai-guard.agents` (default policy `verified`) they get a 403, and `ai-guard:robots-txt` writes a `Disallow` group for each. If you listed them in `ai_crawlers.user_agents` to score them 95, they now score 60. To keep blocking them, set `bot_signatures.confidence` to `['ai_agents' => 90]`, which blocks every user-triggered AI agent.
- **Changed:** `ai-guard:update-signatures` refuses the bare tokens `Code`, `OpenAI` and `Electron`, also in a file saved by an earlier version, so VS Code and the OpenAI SDKs stop matching on the next boot.
- **Changed, only with a tool `schema`:** a number that is not finite (JSON `1e999`) is refused, and `multipleOf` with a decimal step accepts exact multiples it used to refuse, such as `12.5` for `0.01`.
- **Changed, for SIEM and OpenTelemetry consumers:** exports report the version as 4.2.0. 4.1.0 reported 4.0.0.

## From 4.0 to 4.1

4.1 is a minor release: nothing needs to change. Run `composer update jayanta/laravel-ai-guard` (a `^4.0` constraint already allows 4.1). The full list of changes is in [CHANGELOG.md](CHANGELOG.md).

- **New, off by default:** `honeypot.block_minutes`, trap memory (see [docs/detection.md](docs/detection.md#trap-memory)). A published config without the key keeps it off.
- **Changed:** the warning about budgets on a lock-based store (step 6 below) is logged the first time a call locks a budget counter instead of at boot, and never on the array store. On the file or database store, a test that spies on the log around a budgeted call can now see it; `'warn_on_lock_store' => false` turns it off.
- **Changed, only with `web_bot_auth.allow_any_agent` on:** an untrusted agent's key directory is fetched from the addresses its host was checked against. The pin needs PHP's curl extension, which Laravel's HTTP client uses when it is installed.

## From 3.x to 4.0

4.0 is a security release. Step 2 applies to everyone who uses the dashboard or the API; the other steps apply only if you use the feature they name. The full list of changes is in [CHANGELOG.md](CHANGELOG.md).

### 1. Update the package

```bash
composer require jayanta/laravel-ai-guard:^4.0
```

No migration is needed: the database schema is unchanged. A config file published from 3.x keeps working. Keys it does not have take the defaults listed in step 15.

### 2. Say who may use the dashboard and API (required)

- **Changed:** the dashboard and API refuse every signed-in user with 403 until you allow them. In 3.x any signed-in user of your app could read captured payloads, mark detections as false positives and flush the log.
- **Affects:** everyone who uses the dashboard or the API.
- **Do:** add an `authorization` section to `config/ai-guard.php` (a config published from 3.x does not have one). Each entry receives the signed-in user and returns `true` to allow:

  ```php
  'authorization' => [
      'view'   => App\Auth\ManagesAiGuard::class,   // dashboard and read endpoints
      'manage' => App\Auth\ManagesAiGuard::class,   // marking false positives
      'flush'  => App\Auth\ManagesAiGuard::class,   // deleting logs through the API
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

  Use an invokable class, as above, if you run `php artisan config:cache`: a closure in the config file cannot be cached. `true` allows every signed-in user, as 3.x did. You can instead define the gates `viewAiGuard`, `manageAiGuard` and `flushAiGuard` in your app (`Gate::define('viewAiGuard', fn ($user) => ...)`); a gate you define replaces the config entry.

  For local development only, where the config is not cached:

  ```php
  'authorization' => [
      'view' => fn ($user) => app()->isLocal(),
  ],
  ```

  You still sign in: guests are refused whatever the entry says.
- **Check:** signed in as an allowed user, the dashboard (`/ai-guard`, or your `dashboard.path`) loads. Another signed-in user gets 403.

### 3. If you emptied the route middleware

- **Changed:** `'middleware' => []` under `dashboard` or `api` no longer makes the routes public. The gates from step 2 still apply, so guests get 403, and a warning is logged when the routes are registered. An `api` or `dashboard` section without a `middleware` key now gets the authenticated default (`['web', 'auth']`, `['api', 'auth:sanctum']`); 3.x made those routes public. `'middleware' => null` gets the default too, with a warning.
- **Affects:** apps that set `middleware` to `[]` to reach the dashboard or API without signing in.
- **Do:** sign in and allow yourself (step 2), or set the list back to `['web', 'auth']` (dashboard) or `['api', 'auth:sanctum']` (API).

### 4. Check `mode`

- **Changed:** `mode` is read after `trim()` and `strtolower()`, so `'Block'`, `' block '` and `'BLOCK'` now block (3.x only logged). Any other unknown value still runs as `log_only`, and now logs an error at boot: "AI Guard: the mode '…' is not one of log_only, block, rate_limit".
- **Affects:** apps whose `mode` has capitals or spaces, or a misspelling.
- **Do:** look at the mode badge at the top of the dashboard, or at `AiGuard::getMode()`: both show the mode in effect. If it says Block and you meant to only log, set `'mode' => 'log_only'`. Search your log for the error above.

### 5. Remove `googleusercontent.com` from crawler rules

- **Changed:** every crawler rule whose name starts with `Google` (Googlebot, GoogleOther, your own) ignores `googleusercontent.com` and all its subdomains. Any Google Cloud VM can hold a matching reverse-DNS record there, so 3.x verified such VMs as Googlebot. While your config still lists the suffix, a warning is logged: "AI Guard: googleusercontent.com is not a Google crawler suffix".
- **Affects:** configs published from 3.x, which list it under the Google rules.
- **Do:** run `grep -n googleusercontent config/ai-guard.php` and delete those entries from `bot_verification.crawlers.*.reverse_dns`. The warning stops.

### 6. Budgets

**Cost caps are off by default.**

- **Changed:** the default tier's `cost_per_day` is `null` (3.x: `5.00`).
- **Affects:** apps that relied on the $5 default without setting it, because they never published the config. A published config that sets `cost_per_day` keeps its value.
- **Do:** run `grep -n cost_per_day config/ai-guard.php`. To keep a cap, set `cost_per_day` on the tier under `llm_guard.budgets.tiers`.

**With a cost cap, each call reserves its estimated cost.**

- **Changed:** with `cost_per_day` or `global_cost_per_day` set, each admitted call reserves its estimated cost: the estimated input, plus the call's `max_tokens` (or `default_max_tokens`, 1024) of output, at the model's price. `AiGuard::recordUsage()` replaces the estimate with the real cost. Reservations are kept in your default cache store under `ai-guard:reservation:{id}`, and each user's open ones are listed under `ai-guard:reservations:{tier}:{sha1 of the user}`; both keys get your cache prefix. A reservation expires after `reservation_ttl_seconds` (900 seconds). One that expires before it is settled keeps its estimate as the call's cost. Usage recorded against it afterwards changes no counter.
- **Affects:** apps with a cost cap.
- **Do:**
  - Call `AiGuard::recordUsage($inputTokens, $outputTokens, $model)` after every call. In the request that went through `ai-guard.llm`, this settles that request's reservation by itself. `GuardPrompt` records for you.
  - To record from a queued job, take the id and the user's budget subject in the request, and pass both to the job:

    ```php
    $decision = AiGuard::consumeBudget($estimatedInputTokens);
    $id = $decision->reservationId();
    $subject = app(\JayAnta\AiGuard\Services\TokenBudget::class)->subject($request->user(), $request->ip());

    // in the job
    AiGuard::recordUsage($inputTokens, $outputTokens, $model, 'default', $subject, null, $id);
    ```

    The web and queue processes must share the cache store: not `array`, and not a `file` store local to one server.
  - If a call, or the job that records it, can take longer than 15 minutes, raise `reservation_ttl_seconds`.
  - Set `default_max_tokens` close to the `max_tokens` you send, so estimates stay close.

**Counters are locked on the file, database and array stores.**

- **Changed:** on these stores every counter is changed under a cache lock. A call that does not get the lock within `lock_timeout_seconds` (2) is refused like a rate limit: 429 with `Retry-After: 1`, nothing counted, and a warning. Recording usage waits up to `settle_lock_timeout_seconds` (10) and is never refused.
- **Affects:** budgets on any store other than Redis or Memcached. On Laravel 11 and later the default cache store is the database store.
- **Do:** for busy apps, use Redis or Memcached (`CACHE_STORE` on Laravel 11 and later, `CACHE_DRIVER` on Laravel 10). To let calls through instead of refusing them when a lock times out, set `'fail_closed_on_lock' => false`.

**A warning names the lock-based store.**

- **Changed:** with budgets enabled, at least one limit set (the default tier has rate limits) and a store other than Redis or Memcached, a warning is logged at most once an hour: "AI Guard: budgets are enabled on the '…' cache store, which takes a lock per counter". From 4.1.0 it is logged the first time a call locks a budget counter, and never on the array store; in 4.0.0 it was checked at boot, so the cache was read on every request.
- **Affects:** the same apps as above.
- **Do:** switch the cache store, or set `'warn_on_lock_store' => false` under `llm_guard.budgets`.

**New denial wording.**

- **Changed:** a call whose estimate would pass the cap is refused with "This call would exceed the daily AI spending limit ($Y). Its estimated cost is $Z." A reached cap still reads "Daily AI spending limit reached ($X of $Y).", now with sub-cent amounts shown exactly.
- **Affects:** code or tests that match the message.
- **Do:** match on the decision's `limit` or `matched_pattern`, which are unchanged, or update the text.

### 7. API and SIEM consumers

**`request_url` and `payload_snippet` are masked.**

- **Changed:** with `audit.redact_payloads` on (the default), `request_url` is stored, exported and returned by the API as the path plus `?[REDACTED]`. The threat API also masks recognised secrets in `payload_snippet`. Both apply to rows written by 3.x too, when they are returned.
- **Affects:** scripts and SIEM rules that read query strings from `/ai-guard/api/threats` or from the exports.
- **Do:** to keep query strings (with recognised secrets still masked), set `'redact_payloads' => false` under `audit`. Do not rewrite old rows to redact them: `request_url` is part of the hash chain, so `php artisan ai-guard:audit-verify` would report tampering. Remove old rows with `php artisan ai-guard:prune`.

**Without laravel/sanctum, the API falls back to `auth`.**

- **Changed:** the default API middleware is `['api', 'auth:sanctum']`. Without laravel/sanctum there is no `sanctum` guard, and in 3.x every API request failed with 500. It now becomes `['api', 'auth']`, your default guard, with a warning: "AI Guard: Sanctum is not installed". This is not a working login. API routes start no session, so with a session guard (Laravel's default) every request is refused with 401.
- **Affects:** apps that use the API without laravel/sanctum.
- **Do:** install laravel/sanctum and authenticate API calls with its tokens, or set `api.middleware` to a guard that reads tokens. The warning stops once a `sanctum` guard exists.

### 8. MCP tools: pin them, or keep trust on first use

- **Changed:** `llm_guard.mcp.trust_on_first_use` is `false` by default. 3.x approved every tool the first time it saw a server, with the poisoning scan as the tool's only check. Now a tool that is not pinned falls under the new `unknown_tool_policy`:
  - `deny` (the default) drops the tool and logs `mcp_tool_changed` with "not pinned" and the definition's SHA-256;
  - `log` keeps the tool and logs the same entry.
- **Affects:** apps that call `AiGuard::guardMcpTools()`, or wrap MCP client tools with `guardTools()`, with `pinning` on (the default). A config published from 3.x sets `'trust_on_first_use' => true`, so it keeps the 3.x behaviour until you change it.
- **Do:** set `'trust_on_first_use' => false` under `llm_guard.mcp` if your config still says `true`. Then pin each tool in one of these ways:
  - **With the command.** Let the app reach the server once. Its tools are refused and recorded as pending. List them with `php artisan ai-guard:mcp-pins`, review each definition (the `pending_definition` column of the `ai_guard_mcp_pins` table), and approve them with `php artisan ai-guard:mcp-pins approve https://mcp.example.com/mcp` (add a tool name to approve one tool).
  - **In config.** Add the server, spelled exactly as you pass it to `guardMcpTools()`, with each tool's SHA-256:

    ```php
    'pins' => [
        'https://mcp.example.com/mcp' => [
            'search' => '<64 hex characters>',
        ],
    ],
    ```

    The hash is `McpGuard::fingerprint()` of the tool's definition. It is also at the end of the log entry for a refused tool: "search: not pinned, and unknown_tool_policy is deny (definition sha256 …)". A pin in config decides on its own, ahead of the table: a definition that no longer matches it is dropped under `on_change`, and the command cannot approve it. Change the hash in config instead.

  To collect the hashes without refusing anything first, set `'unknown_tool_policy' => 'log'`, and switch back to `deny` once the tools are pinned.
- **Check:** `php artisan ai-guard:mcp-pins` lists every tool as `approved`, and the threat log has no new "not pinned" entries.

### 9. MCP taint and `max_calls` follow the signed-in user, or a guest's IP address

- **Changed:** `McpGuardMiddleware` keeps its taint state and `llm_guard.tools.max_calls` count per signed-in user (`$request->user()`). 3.x keyed them to the client together with the `MCP-Session-Id` it sent, so a client that sent a new id started untainted, with a new count. The header no longer affects the key, and still reaches your MCP server.
  - Without a signed-in user, the state is kept per client IP address (`$request->ip()`). The new `llm_guard.mcp.guest_key` chooses this: `'ip'` (the default), or `'shared'`, one state for every guest in the app. A warning is logged once per process:
    - with `'ip'`: "AI Guard: MCP requests without an authenticated user keep their taint state and max_calls count per client IP address. Behind a reverse proxy, configure TrustProxies, or every guest shares the proxy's address."
    - with `'shared'`: "AI Guard: llm_guard.mcp.guest_key is 'shared': MCP requests without an authenticated user share one taint state and one max_calls count for the whole app".
  - Keying guests by IP address is a mitigation, not a security boundary. A client that changes its address, including within its IPv6 prefix, starts untainted, with a new count. Guests behind one address, such as a NAT, share a state.
  - How long the state lasts is step 10.
- **Affects:** apps that use the `ai-guard.mcp` middleware.
- **Do:**
  - Put the MCP route behind authentication, so each user has their own state.
  - Behind a reverse proxy or load balancer, configure Laravel's `TrustProxies` middleware, so `$request->ip()` is the client's address. Without it every guest has the proxy's address, and they all share one state.
  - To keep one state for every guest, set `guest_key` to `'shared'`:

    ```php
    'mcp' => [
        'guest_key' => 'shared',
    ],
    ```
- **Check:** the MCP route requires a signed-in user, and the warning above does not appear in your log.

### 10. MCP taint and `max_calls` last 24 hours

- **Changed:** taint and the `max_calls` count are kept for `llm_guard.tools.taint_ttl_seconds` (86400, 24 hours), a new setting. 3.x kept them for the same 24 hours, fixed in the code, but each new `MCP-Session-Id` started a new state. Since the state now belongs to the user (step 9), the 24 hours apply to the user:
  - taint lasts 24 hours after the last call that set it, and each new taint starts the 24 hours again;
  - `max_calls` (25 by default) counts all of a user's MCP calls in the 24 hours from their first call, then starts again at zero.

  The same setting decides how long the tool firewall keeps a conversation's taint and count.
- **Affects:** apps that use the `ai-guard.mcp` middleware, or `max_calls` with the tool firewall.
- **Per-session behaviour cannot be restored.** No setting keys the state to the `MCP-Session-Id` again: a state the client can restart by sending a new header is the bypass this change closes (AI-19).
- **Do:**
  - If users make more than `max_calls` tool calls a day, raise `llm_guard.tools.max_calls`, or set it to `null` for no limit.
  - To make taint and the count expire sooner, lower `taint_ttl_seconds`, for example to one hour:

    ```php
    'tools' => [
        'taint_ttl_seconds' => 3600,
    ],
    ```

    A shorter time also lets a tainted user act again sooner.
- **Check:** `config('ai-guard.llm_guard.tools.taint_ttl_seconds')` returns the value you chose.

### 11. Model-written SQL stops after 5 seconds

- **Changed:** `runReadOnlySql()` limits how long a query runs, with the new `llm_guard.sql.statement_timeout_ms` (5000):
  - MySQL: the session's `max_execution_time`, restored after the query;
  - MariaDB: the session's `max_statement_time`, restored after the query;
  - PostgreSQL: `SET LOCAL statement_timeout`, inside the read-only transaction.

  A query that runs longer throws the database's error as a `QueryException`. SQLite and other drivers cannot be limited this way: the query runs as before, and a warning is logged once per process for that driver.
- **Affects:** apps that call `runReadOnlySql()`.
- **Do:** if a model-written query may need longer, raise the limit, in config or in the `$options` you pass:

  ```php
  'sql' => [
      'statement_timeout_ms' => 15000,   // or null: no limit, and nothing is sent to the database
  ],
  ```

  On SQLite, set it to `null` to stop the warning.
- **Check:** `AiGuard::runReadOnlySql('SELECT 1', [], null, $options)` still returns a row on your connection.

### 12. Model-written SQL: table names are read as the database reads them

- **Changed:** `checkSql()` and `runReadOnlySql()` record every table a query names, in every position a database reads one. A name may start with a digit or `$` and hold letters outside ASCII. A quoted name is reported in lower case as written: `"tëst_secrets"` is `tëst_secrets` (3.x reported `t__st_secrets`). These are refused even without `allowed_tables`:
  - "a string where a table name goes": SQLite reads `FROM 'secrets'` as the table `secrets`;
  - "a table reference that could not be read", such as MySQL's `{oj …}` or a quoted name with a dot in it;
  - "backslash in a quoted name", for a `"…"` name.
- **Affects:** apps with `allowed_tables` whose tables have such names, and code that reads the `tables` key of `checkSql()`.
- **Do:** list each table in `allowed_tables` in lower case, as the query spells it (`'2fa_codes'`, `'tëst_secrets'`). With `allowed_tables`, a query that uses PostgreSQL's `LATERAL` or `ONLY` is refused unless the list names them too.

### 13. Tool firewall and MCP servers: which destinations are read, and how

**The egress check reads destinations only.**

- **Changed:** `egress_domains` is checked against tool argument values that name a destination:
  - a URL with a scheme or starting with `//`, and an email address;
  - an IPv4 address, alone or with a port or path, in any form an HTTP client reads (see the last part of this step);
  - a host followed by a path, query or fragment (`evil.com/collect?d=1`);
  - a bare host (`evil.com`, `evil.com:8080`): two labels or more, the last one a known top-level domain. The built-in list is `com`, `net`, `org`, `edu`, `gov`, `mil`, `int`, `io`, `dev`, `app`, `info`, `biz`, `co`, `in`, `uk`, `us`, `au`, `ca`, `de`, `fr`, `jp`, `cn`, `ru`, `br`, `test`, `example` and `localhost` (`UrlHost::TLDS`). It holds no common file extension.

  Other values pass: file names such as `notes.txt`, `my_notes.txt` or `script.sh`, plain words, a number with nothing after it (`2130706433`, `127.1`), and a bare host whose last label is not on the list (`evil.xyz`). 3.x read any bare `name.letters` as a host, and refused it when it was not allowed. A path that starts with a Windows drive (`C:/x/notes.org`, `C:\x\notes.org`) passes too; 3.x read `C:/x/notes.org` as a URL to `x`. Only the drive is skipped, so a URL later in the same word (`files=C:/a.txt,https://evil.com/x`) is still checked. Values that are checked get the same checks as before, the ones from the 4.0 security fixes included.
- **Affects:** egress tools that take a destination as a bare host name on a top-level domain that is not built in, and tools that take file names whose extension is also a listed domain (`notes.org`, `requirements.in`, `module.info`, `Safari.app`): those are now read as hosts and refused unless allowed.
- **Do:**
  - Add the top-level domains your tools may send to, beyond the built-in ones, to the new `llm_guard.tools.egress_tlds`. It adds to the built-in list; nothing removes a built-in entry:

    ```php
    'tools' => [
        'egress_tlds' => ['xyz', 'ai'],
    ],
    ```
  - Better, give a destination argument a schema in the tool's policy, so the model has to send a URL, which is always checked, whatever its top-level domain:

    ```php
    'send_report' => [
        'effect' => 'egress',
        'schema' => ['type' => 'object', 'properties' => ['url' => ['type' => 'string', 'format' => 'uri']]],
    ],
    ```
  - If a tool takes file names such as `notes.org`, pass them with a path (`./notes.org`), or keep that tool's `effect` other than `egress`.

**A URL whose host two HTTP clients read differently is refused.**

- **Changed:** the egress check (`egress_domains`) and the MCP server allow-list (`llm_guard.mcp.allowed_servers`) read a value's host the way an HTTP client connects, and refuse the value when clients disagree. 3.x read `http://example.com\@evil.com/x` the way a browser does, as `example.com`; curl, Guzzle, Laravel's Http client and PHP's curl extension connect to `evil.com`. Refused now, with the reason "an address it could not parse" on the egress check:
  - userinfo, or any `@` before the first `/` after the host: `http://evil.com@example.com/`, `https://user:token@example.com/`, `https://example.com#@evil.com/`, `https://example.com?@evil.com/`; and a path that opens with `@` (`https://example.com/@evil.com`);
  - a backslash in the authority (`http://example.com\@evil.com/x`), and a value without a scheme that starts with backslashes (`\\host\share`);
  - an `@` a client reads into the authority past a space, a quote or `<` after a URL that has no path: `http://example.com @evil.com/x`, `see https://example.com @alice`;
  - a bare value with a backslash that the system resolver reads as a host name: `ev\il.com` (`evil.com`), `Users\bob\notes.org`.

  An MCP allow-list entry written with userinfo no longer admits a server spelled the same way. A URL with backslashes after its scheme is read like one with slashes, so `https:\\example.com\x` still passes for `example.com`, and `https:\\evil.com`, which 3.x passed unchecked, is refused unless allowed. A URL in JSON text, with its slashes escaped the way `json_encode()` writes them (`https:\/\/evil.com\/x`), is read the same way. A UNC path (`\\host\share`), which 3.x passed unchecked, is refused whatever its host. A backslash inside a word is read as written, so JSON text such as `a\/b` or `a\\b` is not read as a URL.
- **Affects:** tools and MCP servers whose URLs carry credentials (`https://user:token@host/`); egress tools whose text arguments put an `@` after a URL with no path; egress tools that take relative Windows paths, Windows paths with an `@` in a folder name, or JSON text.
- **Do:**
  - Send credentials in a header, not in the URL, and list the MCP server without them.
  - In text that mentions a site, end a URL that has no path with `/` (`https://example.com/ @alice`). After the `/`, the `@` is no longer read as part of the host.
  - Pass file paths with forward slashes, `./` or a drive letter (`C:\x\notes.org`). A path with an `@` in a folder name needs forward slashes (`C:/Users/bob@corp/notes.txt`, not `C:\Users\bob@corp\notes.txt`). Write one slash between folders: `C:/temp//x` is read as a URL to `x`.
  - If a tool takes JSON text, decode it before the check: in JSON text, a string that opens with an escaped backslash (`"\\d+"`) reads like a UNC path and is refused.
- **Check:** `AiGuard::authorizeTool('your_egress_tool', ['url' => 'https://allowed.example/x'])->allowed()` is still `true` for each destination your tools send to, and `app(\JayAnta\AiGuard\Services\McpGuard::class)->isServerAllowed($url)` for each MCP server URL.

**A numeric host is read as the IPv4 address it reaches.**

- **Changed:** the egress check, the MCP server allow-list, `safeHtml()` and `scanOutput()` read a host that ends in a number the way curl, PHP's curl extension and Guzzle do: one to four parts, each decimal, octal after a leading `0` or hex after `0x`, the last part filling the bytes the others leave. `2130706433`, `0x7f.1`, `0177.0.0.1` and `127.1` are all `127.0.0.1`, and the allow-list is applied to that address (AI-33). 3.x read such a host as text in a URL, and did not read it at all in a value without a scheme, so `2130706433/x` passed the egress check.
  - Refused, with the reason "an address it could not parse" on the egress check: a numeric host that clients read differently or not at all, such as a part out of range (`256.0.0.1`), a digit its base lacks (`08.0.0.1`), more than four parts (`10.0.19045.2846`), a dot before or after it (`http://127.0.0.1./`), or a digit written outside ASCII (`１２７.0.0.1`).
  - Without a scheme, numbers are read as an address when a path, query, fragment or port follows them (`2130706433/x`, `127.1:8080`; not a time such as `10:30`), or when they cannot be an ordinary number: four parts, a hex part (`0x7f000001`), or userinfo before them (`a@2130706433`). A number alone (`2130706433`, `127.1`, `19.99`) is still read as a number.
- **Affects:** allow-lists (`egress_domains`, `llm_guard.mcp.allowed_servers`, `llm_guard.allowed_domains`) that write an address in another form than four decimal parts (`2130706433`, `127.1`, `0x7f.0.0.1`, `127.000.000.001`), or that relied on an address entry admitting the addresses that end with it (`0.1` admitted `127.0.0.1`); URLs written with a dot after a numeric host; and egress tools whose text arguments start with a number followed by `/` (`10/20/2024`, `1/2`), which are now read as an address (`0.0.0.10`) and refused unless allowed.
- **Do:**
  - Write each address on an allow-list as four decimal parts without leading zeros: `127.0.0.1`, not `2130706433`, `127.1` or `127.000.000.001`. A domain entry never admits an address, so list the address itself.
  - For an MCP server reached by address, list its host (`127.0.0.1`) or its exact URL as your client sends it. A prefix entry (`http://127.0.0.1*`) matches the URL as written, not another spelling of the address.
  - Drop the dot after a numeric host: `http://127.0.0.1/`, not `http://127.0.0.1./`.
  - In egress tool arguments, write dates as `2024-10-20`, and start a value with a word rather than a number followed by `/`.
- **Check:** `\JayAnta\AiGuard\Support\UrlHost::destination('http://2130706433/')` returns `'127.0.0.1'`, and `AiGuard::authorizeTool('your_egress_tool', ['url' => 'http://2130706433/x'])->allowed()` is `true` only when `127.0.0.1` is on `egress_domains`.

### 14. Other behaviour changes

- **ML detection** (if `ml_detection.enabled`): ML never lowers a score at or above `confidence_threshold`. The default `trigger_range` is `[40, 84]`; a published `[40, 90]` still works, with a warning. A provider reply without a usable verdict is ignored with a warning: the regex score stands. A `custom` endpoint must return a number. ML driver names are read after `trim()` and `strtolower()`. If you relied on ML to clear detections at or above the threshold, mark them with `is_false_positive`, or raise `confidence_threshold`.
- **Bot verification:** a reverse-DNS lookup that fails (resolver error or timeout) leaves the claim `unverified`, not `spoofed`, for `unverified_cache_seconds` (30). A custom `DnsResolver` that overrides only `reverse()` should also override `reverseLookup()`, so it can report "no record" apart from a failed lookup.
- **Published config sections are merged with the defaults** for `bot_verification`, `ml_detection`, `audit`, `api` and `dashboard`. A crawler you deleted from `bot_verification.crawlers` is verified again: to turn verification off for one crawler, set its entry to `[]`.
- **Dashboard:** it loads nothing from another host. A Content-Security-Policy on it needs the page's nonce in `script-src` and `style-src` (`AiGuard::cspNonce()`, or the nonce you gave `Vite::useCspNonce()`), or `'unsafe-inline'`, and `'self'` in `connect-src`: the page refreshes from `{dashboard.path}/data`. If you published the view to `resources/views/vendor/ai-guard/dashboard.blade.php`, compare it with the new one.
- **No `login` route:** a guest on the dashboard or API gets 403 (401 for a JSON request) instead of a 500.
- **Log messages:** new and changed warnings are listed in the changelog (Breaking changes, item 13). Update log alerts that match the old text.
- **Pangea** (if `ml_detection.driver` is `pangea`): the driver is experimental, and logs a warning once per process when it is first used. Its reply format was not checked against Pangea's current API. If your log shows "pangea returned an unexpected reply" on its calls, the driver changes no score: use another driver.
- **Removed config key:** `data_harvesters.check_sequential_urls`. Nothing ever read it. You can delete it from a published config; leaving it does nothing.

### 15. New config keys

You do not have to add these: a key your config does not have takes its default.

| Key | Default | What it does |
|---|---|---|
| `authorization.view`, `.manage`, `.flush` | `null` (deny) | Step 2 |
| `bot_verification.unverified_cache_seconds` | `30` | How long a failed reverse-DNS lookup's verdict is kept |
| `bot_verification.dns_timeout_seconds` | `2` | Longest wait for a DNS lookup, made or shared; step 18 |
| `ml_detection.strong_signal_floor` | `85` | Scores at or above this are never sent to ML |
| `llm_guard.budgets.default_max_tokens` | `1024` | Output assumed for a call's cost estimate when its `max_tokens` is not known |
| `llm_guard.budgets.reservation_ttl_seconds` | `900` | How long a cost reservation stays open |
| `llm_guard.budgets.lock_timeout_seconds` | `2` | How long a call waits for a counter lock |
| `llm_guard.budgets.fail_closed_on_lock` | `true` | Refuse a call whose lock times out (`false`: let it through, counted without the lock) |
| `llm_guard.budgets.settle_lock_timeout_seconds` | `10` | How long recording, settling or releasing waits for a lock |
| `llm_guard.budgets.warn_on_lock_store` | `true` | The lock-store warning in step 6 |
| `llm_guard.sql.statement_timeout_ms` | `5000` | Longest a `runReadOnlySql()` query may run, in milliseconds (`null`: no limit); step 11 |
| `llm_guard.tools.egress_tlds` | `[]` | Top-level domains added to the built-in list, for bare hosts in egress tool arguments; step 13 |
| `llm_guard.tools.taint_ttl_seconds` | `86400` | How long taint and the `max_calls` count are kept, in seconds; step 10 |
| `llm_guard.mcp.guest_key` | `'ip'` | How MCP state is kept for a request without a signed-in user: `ip` or `shared`; step 9 |
| `llm_guard.mcp.unknown_tool_policy` | `'deny'` | What a tool that is not pinned gets when `trust_on_first_use` is off: `deny` or `log`; step 8 |
| `llm_guard.mcp.pins` | `[]` | Tools pinned in config: server => [tool => SHA-256]; step 8 |
| `llm_guard.mcp.max_batch_size` | `20` | Most JSON-RPC messages one MCP request may batch (`null`: no limit); step 17 |

Five defaults changed:

- `llm_guard.mcp.trust_on_first_use` is `false` (3.x: `true`). A config published from 3.x keeps `true` until you change it (step 8).
- The default tier's `cost_per_day` is `null` (3.x: `5.00`). A published config keeps its value (step 6).
- `ml_detection.trigger_range` is `[40, 84]` (3.x: `[40, 90]`). A published `[40, 90]` still works, with a warning (step 14).
- Googlebot's `reverse_dns` no longer lists `googleusercontent.com`, and every Google rule ignores it even where a published config lists it (step 5).
- `audit.retention_days` is `30` (3.x: `null`). A published `audit` section that sets it keeps its value (step 16).

### 16. Threat logs are kept 30 days by default

- **Changed:** `audit.retention_days` defaults to `30` (3.x: `null`, keep every row). `php artisan ai-guard:prune` without `--days` now deletes threat logs older than 30 days; in 3.x it refused to run. Nothing is deleted until the command runs: AI Guard does not schedule it.
- **Affects:** apps that run, or schedule, `ai-guard:prune` without `--days`. A published config whose `audit` section sets `'retention_days' => null` keeps `null`; one that leaves the key out gets `30`.
- **Do:**
  - To keep every row, set `'retention_days' => null` under `audit`. `ai-guard:prune` without `--days` then refuses to run, as in 3.x.
  - To prune, schedule the command: `Schedule::command('ai-guard:prune')->daily();` in `routes/console.php` (Laravel 11 and later), or `$schedule->command('ai-guard:prune')->daily();` in `app/Console/Kernel.php` (Laravel 10). `php artisan ai-guard:prune --dry-run` shows how many rows it would delete.
  - With `audit.hash_chain` on, the rows that remain still verify: the command records the last row it deletes in `anchor_path`, and `ai-guard:audit-verify` checks the first remaining row against it. With several servers, put `anchor_path` on a disk they share.

### 17. MCP batches of more than 20 messages are refused

- **Changed:** the `ai-guard.mcp` middleware refuses a JSON-RPC batch of more than `llm_guard.mcp.max_batch_size` (20) messages, in every mode. Every message counts, notifications included. The batch is answered with one error before any tool call in it is checked or reaches your MCP server:

  ```json
  {"jsonrpc": "2.0", "id": null, "error": {"code": -32001, "message": "Blocked by AI Guard: a batch of 21 messages is over the limit of 20", "data": {"max_batch_size": 20}}}
  ```

  The refusal is logged as `mcp_batch_too_large` with `action_taken` `blocked`. A single message, and a batch at or under the limit, behave as before.
- **Affects:** MCP clients that send batches of more than 20 messages, **including apps in `log_only` mode**. Like a budget limit, this limit is enforced in every mode. 3.x had no batch limit, so an app in `log_only` that receives longer batches now has them refused, not just logged.
- **Do:** to accept longer batches, raise `max_batch_size` under `llm_guard.mcp`, for example `'max_batch_size' => 100`, or set it to `null` to turn the limit off. A published `llm_guard` section that does not list the key gets `20`. Add `mcp_batch_too_large` to log alerts and SIEM rules that list threat types.

### 18. Bot verification: DNS lookups are shared and time out after 2 seconds

- **Changed:** bot verification's reverse-DNS lookup, its forward confirmation, and the host check for a Web Bot Auth `Signature-Agent` under `allow_any_agent` are bounded by `bot_verification.dns_timeout_seconds` (2). While one request looks up an address or host name, other requests that need the same one wait for its answer instead of making their own lookup. A lookup that takes longer than the timeout, or is waited on for longer, counts as failed: the claim is `unverified` (never `spoofed`) and is kept for `unverified_cache_seconds`. Lookups are shared through your default cache store, under `ai-guard:dns:{sha1}` keys with your cache prefix.
- **Affects:** apps with `bot_verification.enabled` whose resolver takes more than 2 seconds to answer. **A slow resolver can leave a legitimate crawler `unverified`**: a correct answer that arrives after the timeout is treated as a failed lookup, so a real Googlebot that verifies by reverse DNS is `unverified` instead of `verified` (and an impostor is `unverified` instead of `spoofed`). The request that makes a lookup still waits as long as the system resolver allows, because PHP cannot interrupt a lookup.
- **Do:**
  - If your resolver is slow but reliable, raise `dns_timeout_seconds` (at least `0.1`), for example `'dns_timeout_seconds' => 5` under `bot_verification`.
  - Lower the resolver's own timeout, which bounds the request that makes the lookup: on Linux, `options timeout:` and `attempts:` in `/etc/resolv.conf`.
  - With several servers, use a cache store they share (Redis, Memcached or the database store) to share lookups between them. A `file` store shares them only on one server.
  - A custom `DnsResolver` needs no change: its `reverseLookup()` and `forward()` are called inside the bound.

### 19. The app-wide spend counter is kept only while `global_cost_per_day` is set

- **Changed:** recording usage raised the app-wide spend counter (`ai-guard:budget:global:cpd:{day}`) on every call, even with `global_cost_per_day` unset. On the file, database and array stores it did so under the counter's lock, so every user's recording in the app waited in one queue, for up to `settle_lock_timeout_seconds` (10). The counter and its lock are now used only while `global_cost_per_day` is set. Per-user windows, `cost_per_day`, reservations, settlement and the fail-closed per-user locks are unchanged. With `global_cost_per_day` set, every call is still checked and recorded against the counter under its lock, as before.
- **The cap counts from the moment you turn it on.** It does not count spend from earlier in the day. If you turn `global_cost_per_day` on at 15:00 UTC, spend recorded between midnight and 15:00 UTC is not counted, so on that first day the app can spend up to the cap after 15:00 on top of what it had already spent. From the next day (midnight UTC) the cap covers the whole day. 3.x counted the whole day from midnight.
- **Affects:**
  - Apps that turn `global_cost_per_day` on during a day: see the bold line above.
  - Code that reads `ai-guard:budget:global:cpd:{day}` directly: it is not written while the cap is off.
  - A call reserved while the cap was on and recorded after it was turned off is still settled against the counter.
- **Do:** turn `global_cost_per_day` on at the start of a day (UTC), or set it lower for the first day. With a global cap on a busy app, use Redis or Memcached: their increments are atomic, so the counter takes no lock.

## From 2.x to 3.0

Estimated time: 10–20 minutes. Most apps only need steps 1–3; step 4 lists behaviour changes worth checking before you switch back to `block` mode.

### 1. Update the package

```bash
composer require jayanta/laravel-ai-guard:^3.0
```

v3 adds two dependencies, installed automatically: `guzzlehttp/guzzle` and `paragonie/sodium_compat`.

### 2. Run the new migrations

```bash
php artisan vendor:publish --tag=ai-guard-migrations
php artisan migrate
```

This publishes two migrations next to your existing one (existing files are not overwritten):

- `upgrade_ai_threat_logs_table_to_v3.php` adds the `bot_category`, `bot_verification`, and `chain_hash` columns. It is safe to run more than once.
- `create_ai_guard_mcp_pins_table.php` stores approved MCP tool definitions, used only by `AiGuard::guardMcpTools()`.

If you skip this step nothing breaks — threats are still logged without the new columns, and a warning is written to your log once per process.

### 3. Update your published config

`vendor:publish --force` would overwrite your settings, so compare `config/ai-guard.php` with the package copy (`vendor/jayanta/laravel-ai-guard/config/ai-guard.php`) and add what you need. Keys you leave out fall back to the package defaults.

| Section | What changed |
|---|---|
| `ai_crawlers.user_agents` | Now defaults to `[]`. Keep only **custom** tokens that aren't in the signature database — known tokens listed here are ignored. |
| `bot_signatures` | New `confidence` overrides and `feed` (tokens added by `ai-guard:update-signatures`). `disabled_categories` accepts `ai_training`, `ai_search`, `ai_agents` (`ai_assistants` still works). |
| `prompt_injection` | New `min_score`, `deobfuscate`, `custom_patterns`. |
| `ml_detection` | New `always_run_on`, `max_input_chars`, `redact_pii`. HuggingFace `model` default and new `url`. The `llm_guard` driver is deprecated. |
| `response_scanning` | New `scan_*` keys for AI-era secrets (default on) and `scan_hidden_injection` (opt-in). |
| `robots_txt` | New `path`. |
| `fingerprinting` | New `edge` (JA4 fingerprints and CDN bot scores from trusted proxies) and `datacenter` (opt-in). |
| `bot_verification` | New section (opt-in). |
| `ai_preferences` | New section (opt-in). |
| `llm_guard` | New section for the LLM feature guards: output scanning and canaries, plus `redaction`, `spotlight`, `budgets`, `moderation`, `topics`, `conversations`, `tools`, `mcp`, `agents`, `rendering`, `csp`, and `sql`. |
| `audit` | New section: hash chain, retention, SIEM, OpenTelemetry, and log-channel export (all off by default). |

### 4. Review behaviour changes

**Block mode lets AI search and agents through (logged).** AI bots are now split by purpose:

| Category | Examples | v3 score | Blocked at threshold 70? |
|---|---|---|---|
| `ai_training` | GPTBot, ClaudeBot, CCBot, Bytespider | 95 | Yes |
| `ai_search` | OAI-SearchBot, Claude-SearchBot, PerplexityBot | 65 | No — logged |
| `ai_agents` | ChatGPT-User, Claude-User, Perplexity-User | 60 | No — logged |

In v2 all of these scored 90–95. Blocking training costs you nothing in AI answers, but blocking search crawlers and user-triggered agents removes your pages from AI answers, which is why v3 separates them. To keep v2's behaviour:

```php
'bot_signatures' => [
    'confidence' => ['ai_search' => 90, 'ai_agents' => 90],
],
```

To decide per page instead, put the `ai-guard.agents` middleware on the routes agents must not use.

**Prompt-injection scores are weighted.** If your code or tests compare `confidence_score` to `90`, update them: strong signals score 85–95, stacked signals up to 100. Single weak phrases ("act as a", "you are now", "enable developer mode", "debug mode", or the bare word "jailbreak") are no longer detected on their own; tune with `prompt_injection.min_score`.

**Look-alike user-agents no longer match.** Signatures match on word boundaries, `Joomla`/`phpMyAdmin` were removed from `bad_bots`, and control tokens such as `Google-Extended` are only written to robots.txt.

**ML sees less data.** Providers now receive the scanned input values (PII-redacted, capped at 4,000 characters) instead of the raw body, and strong regex detections are never sent to ML. If you relied on Lakera in v2, note it never worked with the v2 API (every refined score came out 36) — v3 fixes this.

**An `APP_KEY` is required for the signed features.** The audit hash chain and tool-approval tokens are HMAC-signed. v3 has no built-in fallback key: with an empty `APP_KEY` (and no `audit.chain_key`), sealing the chain or minting an approval throws instead of signing with a value anyone could guess. Run `php artisan key:generate` — Laravel apps already have one.

**Tool-argument schemas are checked strictly.** A JSON Schema keyword the argument validator does not implement (`$ref`, `patternProperties`, …) is now reported as an error, which denies the call, instead of being ignored — a silently dropped constraint is an unchecked tool argument. `allOf`, `anyOf`, `oneOf`, `not`, `multipleOf`, `uniqueItems`, `minProperties`, and `maxProperties` are implemented; annotations (`title`, `description`, `default`, `examples`) are accepted.

**The `llm_guard` ML driver is deprecated.** LLM Guard was archived in July 2026. The driver still works in 4.0 and logs a warning once per process; it will be removed in a future major version. Switch `ml_detection.driver` to `ollama` to stay self-hosted, or to another driver.

### 5. Code changes

Only relevant if you use these APIs directly:

- `BotSignatures::findBot($ua)` returns the highest-confidence match instead of the first. New optional arguments: excluded categories and confidence overrides.
- `AiGuardMiddleware` has a new constructor argument (`BotVerifier`). Resolve it from the container instead of constructing it.
- `RobotsTxtEnforcer::getDisallowedPaths($bot)` returns the rules of the bot's own group, or the `*` group only when it has none (RFC 9309).
- `AiThreatLog::getThreatSummary()` has new keys (`ai_training_crawlers`, `ai_search_crawlers`, `ai_agents`, `spoofed_bots`); existing keys are unchanged.
- Enforcing a budget yourself: call `AiGuard::consumeBudget()` rather than `checkBudget()` followed by a reservation — it reserves as it checks, so simultaneous requests cannot each pass the same check. `checkBudget()` stays available for showing a user where they stand.
- `AiGuard::observeConversation()` stores a conversation's risk per authenticated user. From a queued job, where there is no authenticated user, pass the subject as the third argument (and the same value to `resetConversation()`), or the job's messages will be scored separately from the request's.

### 6. Optional: turn on what's new

```php
// Catch crawlers that fake their identity (DNS lookups and range fetches are cached)
'bot_verification' => ['enabled' => true],

// Classify every input on chat endpoints with ML, not only regex-flagged ones
'ml_detection' => ['enabled' => true, 'always_run_on' => ['api/chat*']],

// Flag instructions hidden in pages that render user content
'response_scanning' => ['enabled' => true, 'scan_hidden_injection' => true],

// Tell AI crawlers how your content may be used
'ai_preferences' => ['content_usage' => 'train-ai=n'],

// Tamper-evident threat log, checked with `php artisan ai-guard:audit-verify`
'audit' => ['hash_chain' => true],
```

And for your own LLM features:

```php
// Budgets, moderation, topic policy, and multi-turn checks on the routes that call a model
Route::post('/chat', ChatController::class)->middleware('ai-guard.llm');

// Mask personal data before it leaves your app, and put it back in the reply
$redaction = AiGuard::redact($message);
$reply = $redaction->restore($llm->chat($redaction->text));

// Render the reply safely
return view('chat', ['reply' => AiGuard::safeHtml($reply)]);   // or @aiSafe($reply) in Blade

// laravel/ai agents: guard the prompt and the tools
public function middleware(): array { return [new GuardPrompt]; }
public function tools(): iterable { return AiGuard::guardTools([new SendEmail, new FetchPage]); }
```

Measure it in CI:

```bash
php artisan ai-guard:redteam --min-detection=0.9 --max-false-positives=0.05
```

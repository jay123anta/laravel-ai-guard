# Configuration reference

Every key in `config/ai-guard.php`, with its default. The comments in that file say the same at more length; the other pages explain the features. Publish the file with `php artisan vendor:publish --tag=ai-guard-config`. In a published file, keys you leave out of `bot_verification`, `ml_detection`, `audit`, `api` and `dashboard` come from the package defaults, and a list you set replaces the default list. In every other section, a section your file sets replaces the package's section whole.

## General

| Key | Default | What it does |
|---|---|---|
| `enabled` | `true` | Master switch: `false` turns off all detection |
| `mode` | `'log_only'` | `log_only`, `block` or `rate_limit` ([README](../README.md#modes)) |
| `confidence_threshold` | `70` | Score at or above which `block` and `rate_limit` act |

## Request checks

| Key | Default | What it does |
|---|---|---|
| `ai_crawlers.enabled` | `true` | Flag AI crawler user agents |
| `ai_crawlers.user_agents` | `[]` | Extra crawler tokens, scored 95; tokens already in the signature database are ignored here |
| `prompt_injection.enabled` | `true` | Scan request input for prompt injection |
| `prompt_injection.scan_inputs` | `true` | Scan the body and the query string, any method |
| `prompt_injection.scan_query` | `false` | Scan the query string even when `scan_inputs` is off |
| `prompt_injection.max_input_length` | `10000` | Longer input is scanned in windows, not skipped |
| `prompt_injection.min_score` | `50` | Combined score needed to count as an injection |
| `prompt_injection.deobfuscate` | `true` | Fold Unicode tricks and decode encoded payloads before matching |
| `prompt_injection.custom_patterns` | `[]` | Your own weighted patterns: `['id' => …, 'pattern' => …, 'weight' => …]` |
| `data_harvesters.enabled` | `true` | Flag HTTP libraries and scripted clients |
| `data_harvesters.check_accept_language` | `true` | Add 20 to the score of a request already flagged as a data harvester when it sends no `Accept-Language`; a missing header alone is not a finding |
| `data_harvesters.generic_user_agents` | `['curl', 'python-requests', 'Go-http-client', 'Java/', 'libwww-perl', 'Wget', 'HTTPie', 'axios', 'node-fetch']` | User-agent fragments of scripted clients |
| `rate_limiting.enabled` | `true` | In `rate_limit` mode, `false` logs without limiting |
| `rate_limiting.max_attempts` | `60` | Flagged requests allowed per IP and user agent in the window |
| `rate_limiting.decay_minutes` | `1` | The window, in minutes |
| `false_positives.whitelist_ips` | `[]` | IPs that are never flagged |
| `false_positives.whitelist_user_agents` | `[]` | User-agent strings that are never flagged |
| `bot_signatures.enabled` | `true` | Detect bots by signature category |
| `bot_signatures.disabled_categories` | `['search_engines']` | Categories that are not flagged (`ai_assistants` means `ai_search` and `ai_agents`) |
| `bot_signatures.confidence` | `[]` | Score per category, for example `['ai_agents' => 90]` |
| `bot_signatures.feed.enabled` | `true` | Load the tokens saved by `ai-guard:update-signatures` |
| `bot_signatures.feed.url` | `'https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json'` | Where that command reads the ai.robots.txt list |
| `bot_signatures.feed.path` | `null` | Where the tokens are saved (`null`: `storage/app/ai-guard/bot-signatures.json`) |
| `honeypot.enabled` | `true` | Score 100 for a request to a trap path, or one carrying a probe marker or probe header |
| `honeypot.trap_paths` | `null` | Your own list, replacing the defaults (`null`: the built-in list) |
| `honeypot.probe_markers` | `null` | Strings AI agent attack tools put in the URL, matched in the decoded path and query, ignoring case (`null`: the built-in list, `[]`: off). See [detection.md](detection.md#probe-markers-and-headers) |
| `honeypot.probe_headers` | `null` | Request headers those tools send (`null`: the built-in list, `[]`: off) |
| `honeypot.unsigned_jwt` | `false` | Score 100 for an unsigned JWT (`"alg": "none"`) in the URL or the Authorization header. See [detection.md](detection.md#unsigned-jwts) |
| `honeypot.block_minutes` | `null` | Trap memory: after a trap hit, requests from the same address count as trap hits for this many minutes, from 1 to 525600 (`null`: off). See [detection.md](detection.md#trap-memory) |
| `robots_txt.enabled` | `false` | Raise a bot's score when it requests a path robots.txt disallows |
| `robots_txt.confidence_boost` | `30` | Points added for that |
| `robots_txt.cache_minutes` | `60` | How long the parsed file is cached |
| `robots_txt.path` | `null` | The file to read (`null`: `public/robots.txt`) |
| `fingerprinting.enabled` | `false` | Score requests whose headers do not look like a browser's |
| `fingerprinting.min_score` | `30` | Suspicion score needed to flag |
| `fingerprinting.edge.enabled` | `true` | Read JA4 and bot-score headers from your CDN |
| `fingerprinting.edge.require_trusted_proxy` | `true` | Read them only from requests through a trusted proxy |
| `fingerprinting.edge.ja4_headers` | `['cf-ja4', 'cloudfront-viewer-ja4-fingerprint', 'x-ja4']` | Headers that carry the JA4 fingerprint |
| `fingerprinting.edge.client_ja4` | `[]` | JA4 fingerprints, or prefixes, of HTTP clients to flag |
| `fingerprinting.edge.bot_score_header` | `'cf-bot-score'` | Header with the CDN's bot score |
| `fingerprinting.edge.bot_score_threshold` | `29` | Scores from 1 to this are flagged |
| `fingerprinting.datacenter.enabled` | `false` | Add to the score of a browser user agent from a cloud network |
| `fingerprinting.datacenter.score` | `25` | Points added for that |
| `fingerprinting.datacenter.ranges` | `aws`, `gcp`, `oracle` list URLs | Range list URLs or CIDRs per network (`fingerprinting.datacenter.ranges.aws`, `.gcp`, `.oracle`) |
| `fingerprinting.datacenter.fetch_on_request` | `true` | Fetch a cold list during a request (`false`: only `ai-guard:refresh-ranges` fetches) |
| `fingerprinting.datacenter.cache_minutes` | `1440` | How long a fetched list is cached |
| `fingerprinting.datacenter.timeout` | `5` | Fetch timeout, in seconds |

Details: [detection.md](detection.md).

## Bot verification

| Key | Default | What it does |
|---|---|---|
| `bot_verification.enabled` | `false` | Check that a crawler is who it claims to be |
| `bot_verification.methods` | `['web_bot_auth', 'ip_ranges', 'reverse_dns']` | Methods, tried in this order |
| `bot_verification.cache_minutes` | `1440` | Cache for verdicts, range lists and key directories |
| `bot_verification.unverified_cache_seconds` | `30` | How long a failed reverse-DNS lookup's `unverified` verdict is kept |
| `bot_verification.dns_timeout_seconds` | `2` | Longest wait, in seconds (at least `0.1`), for a DNS lookup: a slower lookup, or one waited on for longer, counts as failed, so a slow resolver can leave a legitimate crawler `unverified`. Requests that need the same lookup at once share one |
| `bot_verification.spoofed_confidence` | `90` | Score of a request whose claimed identity fails verification |
| `bot_verification.timeout` | `3` | Timeout for fetching range lists, in seconds |
| `bot_verification.web_bot_auth.trusted_agents` | `['https://chatgpt.com']` | Signature agents whose key directory may be fetched |
| `bot_verification.web_bot_auth.allow_any_agent` | `false` | Accept any `https` signature agent on a public host |
| `bot_verification.web_bot_auth.directory_overrides` | `[]` | Pinned key directory URL per agent |
| `bot_verification.web_bot_auth.category` | `'ai_agents'` | Category recorded for a verified signed agent |
| `bot_verification.web_bot_auth.max_age` | `300` | Accepted signature age when it sends no `expires`, in seconds |
| `bot_verification.web_bot_auth.clock_skew` | `30` | Allowed clock difference, in seconds |
| `bot_verification.web_bot_auth.timeout` | `3` | Key directory fetch timeout, in seconds |
| `bot_verification.crawlers` | see below | Verifiable crawlers: `ip_ranges` (published list URLs) and `reverse_dns` (hostname suffixes, forward-confirmed) |

The default `bot_verification.crawlers` entries: `Googlebot` (`ip_ranges`, and `reverse_dns` `googlebot.com`, `google.com`), `GoogleOther` and `Google-InspectionTool` (`reverse_dns` `googlebot.com`, `google.com`), `bingbot` (`ip_ranges` and `reverse_dns` `search.msn.com`), `Applebot` (`applebot.apple.com`), `YandexBot` (`yandex.ru`, `yandex.net`, `yandex.com`), `Baiduspider` (`baidu.com`, `baidu.jp`), `Amazonbot` (`crawl.amazonbot.amazon`), and `GPTBot`, `OAI-SearchBot`, `ChatGPT-User` and `PerplexityBot` (`ip_ranges` only). Set an entry to `[]` to stop verifying that crawler.

| Key | Default | What it does |
|---|---|---|
| `interop.enabled` | `true` | Dispatch the `ai-guard.verdict/1` events (the request attribute is set either way) |
| `ai_preferences.content_usage` | `null` | IETF AIPREF value for robots.txt and the `Content-Usage` header |
| `ai_preferences.content_signal` | `null` | Cloudflare Content Signals value for robots.txt |

Details: [detection.md](detection.md#bot-verification), [red-team-and-audit.md](red-team-and-audit.md#interop-contract).

## Response scanning

| Key | Default | What it does |
|---|---|---|
| `response_scanning.enabled` | `false` | Scan responses that are not streamed for secrets and PII |
| `response_scanning.max_response_length` | `50000` | Only the first this-many bytes are scanned |
| `response_scanning.scan_hidden_injection` | `false` | Also flag instructions hidden from human readers |

One toggle per pattern, all `true` except `response_scanning.scan_ip_address` (`false`): `response_scanning.scan_email`, `response_scanning.scan_phone`, `response_scanning.scan_credit_card`, `response_scanning.scan_ssn`, `response_scanning.scan_api_key`, `response_scanning.scan_aws_key`, `response_scanning.scan_private_key`, `response_scanning.scan_jwt_token`, `response_scanning.scan_database_url`, `response_scanning.scan_anthropic_key`, `response_scanning.scan_openai_key`, `response_scanning.scan_github_token`, `response_scanning.scan_huggingface_token`, `response_scanning.scan_google_api_key`, `response_scanning.scan_slack_token`.

## Logging, alerts and audit

| Key | Default | What it does |
|---|---|---|
| `logging.enabled` | `true` | Write detections to `ai_threat_logs` |
| `logging.log_headers` | `true` | Keep a snapshot of selected request headers in `headers_snapshot` (not `Authorization` or `Cookie`) |
| `logging.max_payload_length` | `500` | Characters of the payload kept in `payload_snippet` |
| `alerts.slack_webhook` | `null` | Slack webhook for alerts (`null`: none) |
| `alerts.alert_threshold` | `90` | Alert on scores at or above this |
| `alerts.alert_on` | `['logged', 'blocked', 'rate_limited']` | Actions that alert |
| `audit.hash_chain` | `false` | Hash-chain the log |
| `audit.chain_key` | `null` | HMAC key for the chain (`null`: `APP_KEY`) |
| `audit.anchor_path` | `null` | Signed file with the chain's newest row and the last pruned row (`null`: `storage/app/ai-guard/audit-anchor.json`) |
| `audit.retention_days` | `30` | Age at which `ai-guard:prune` deletes rows, when you run or schedule it (`null`: keep them) |
| `audit.max_buffered` | `500` | Events held for one export flush; beyond this the rest are dropped and a warning is logged |
| `audit.redact_payloads` | `true` | Keep only the path of `request_url` and the Referer; mask `payload_snippet` in exports and API responses |
| `audit.siem.url` | `env('AI_GUARD_SIEM_URL')` | SIEM endpoint (`null`: off) |
| `audit.siem.format` | `'json'` | `json` or `cef` |
| `audit.siem.secret` | `env('AI_GUARD_SIEM_SECRET')` | Signs each body in `X-AI-Guard-Signature` |
| `audit.siem.timeout` | `3` | In seconds |
| `audit.otlp.endpoint` | `env('AI_GUARD_OTLP_ENDPOINT')` | OpenTelemetry collector (`/v1/logs` is added) |
| `audit.otlp.headers` | `[]` | Extra request headers |
| `audit.otlp.service_name` | `env('APP_NAME', 'laravel')` | `service.name` of the records |
| `audit.otlp.usage` | `true` | Also send token usage recorded by budgets and agents |
| `audit.otlp.timeout` | `3` | In seconds |
| `audit.log_channel` | `null` | Also write every threat to this log channel |

Details: [red-team-and-audit.md](red-team-and-audit.md#audit-trail-and-export), [detection.md](detection.md#alerts).

## Dashboard and API

| Key | Default | What it does |
|---|---|---|
| `dashboard.enabled` | `true` | Register the dashboard routes |
| `dashboard.path` | `'ai-guard'` | Dashboard URL path |
| `dashboard.middleware` | `['web', 'auth']` | Route middleware; the `viewAiGuard` gate is added after it |
| `api.enabled` | `true` | Register the API routes |
| `api.prefix` | `'ai-guard'` | API routes are under `{prefix}/api/` |
| `api.middleware` | `['api', 'auth:sanctum']` | Route middleware; the gates are added after it. Without laravel/sanctum it becomes `['api', 'auth']`, with a warning |
| `authorization.view` | `null` | Who may view the dashboard and read endpoints: a callable, an invokable class name or `true` (`null`: nobody) |
| `authorization.manage` | `null` | Who may mark false positives |
| `authorization.flush` | `null` | Who may delete logs through the API |

Details: [dashboard-and-api.md](dashboard-and-api.md).

## LLM features (`llm_guard`)

| Key | Default | What it does |
|---|---|---|
| `llm_guard.min_score` | `50` | Score at which `scanOutput()` reports a threat |
| `llm_guard.allowed_domains` | `[]` | Image and link hosts that are not exfiltration; an IPv4 address as four decimal parts |
| `llm_guard.scan_pii` | `true` | Flag, and redact in `sanitized`, secrets and PII in output |
| `llm_guard.min_leak_chars` | `40` | Length from which a repeated system-prompt sentence is a leak |
| `llm_guard.canary_secret` | `null` | Canary signing key (`null`: `APP_KEY`) |
| `llm_guard.redaction.types` | `null` | Types `redact()` masks (`null`: every pattern but internal IPs) |
| `llm_guard.redaction.restore` | `['email', 'phone']` | Types `restore()` puts back |
| `llm_guard.spotlight.mode` | `'datamark'` | `delimit`, `datamark` or `base64` |
| `llm_guard.spotlight.marker` | `"\u{02C6}"` | The character `datamark` puts in place of every space |

### Budgets

| Key | Default | What it does |
|---|---|---|
| `llm_guard.budgets.enabled` | `true` | Enforce budgets |
| `llm_guard.budgets.chars_per_token` | `4` | Characters per estimated token |
| `llm_guard.budgets.chars_per_token_cjk` | `1` | The same for CJK, Kana and Hangul |
| `llm_guard.budgets.max_input_tokens` | `8000` | Largest input, in estimated tokens (`null`: no cap) |
| `llm_guard.budgets.tiers` | `default` tier | Limits per tier; `null` turns a limit off |
| `llm_guard.budgets.tiers.default.requests_per_minute` | `30` | |
| `llm_guard.budgets.tiers.default.tokens_per_minute` | `40000` | |
| `llm_guard.budgets.tiers.default.tokens_per_day` | `1000000` | |
| `llm_guard.budgets.tiers.default.cost_per_day` | `null` | USD per user per day (`null`: no cap) |
| `llm_guard.budgets.global_cost_per_day` | `null` | USD for the whole app per day (UTC), counted from the moment it is set |
| `llm_guard.budgets.prices` | `default` price | USD per 1M tokens by model; `llm_guard.budgets.prices.default.input` `3.00`, `llm_guard.budgets.prices.default.output` `15.00` |
| `llm_guard.budgets.default_max_tokens` | `1024` | Output assumed for a cost reservation when the call's `max_tokens` is not known |
| `llm_guard.budgets.reservation_ttl_seconds` | `900` | How long a cost reservation stays open |
| `llm_guard.budgets.lock_timeout_seconds` | `2` | How long a call waits for a counter lock |
| `llm_guard.budgets.fail_closed_on_lock` | `true` | Refuse a call whose lock times out |
| `llm_guard.budgets.settle_lock_timeout_seconds` | `10` | How long recording and settling wait for a lock |
| `llm_guard.budgets.warn_on_lock_store` | `true` | Log a warning the first time a call locks a budget counter, at most hourly, when budgets use a store that needs locks (file, database; never the array store, whose locks live in one process) |
| `llm_guard.budgets.key_by` | `'user'` | `user` (IP for guests) or `ip` |

### Moderation, topics and conversations

| Key | Default | What it does |
|---|---|---|
| `llm_guard.moderation.enabled` | `false` | Moderate input and output |
| `llm_guard.moderation.driver` | `'openai'` | `openai`, `ollama` or `custom` |
| `llm_guard.moderation.block_categories` | `[]` | Categories that count (`[]`: any) |
| `llm_guard.moderation.fail_closed` | `false` | Treat an unreachable or unconfigured provider as flagged |
| `llm_guard.moderation.flagged_confidence` | `80` | Score of a flagged verdict |
| `llm_guard.moderation.drivers.openai` | | `api_key` (`env('AI_GUARD_OPENAI_KEY')`), `model` (`'omni-moderation-latest'`), `url` (`'https://api.openai.com/v1/moderations'`), `timeout` (`3`) |
| `llm_guard.moderation.drivers.ollama` | | `url` (`'http://localhost:11434/api/chat'`), `model` (`'llama-guard3:1b'`), `timeout` (`5`) |
| `llm_guard.moderation.drivers.custom` | | `url` (`env('AI_GUARD_MODERATION_URL')`), `api_key` (`env('AI_GUARD_MODERATION_KEY')`), `flagged_field` (`'flagged'`), `categories_field` (`'categories'`), `timeout` (`3`) |
| `llm_guard.topics.enabled` | `false` | Enforce the topic policy |
| `llm_guard.topics.denied` | `[]` | Topics that may not be discussed: keywords, or `keywords` and `patterns` |
| `llm_guard.topics.allowed` | `[]` | If set, the only topics allowed |
| `llm_guard.topics.min_chars` | `20` | Shorter input is never off-topic |
| `llm_guard.topics.classifier` | `null` | `null` (keywords only) or `ollama` |
| `llm_guard.topics.ollama` | | `url` (`'http://localhost:11434/api/generate'`), `model` (`'llama3.2:3b'`), `timeout` (`5`) |
| `llm_guard.conversations.enabled` | `true` | Score multi-turn escalation |
| `llm_guard.conversations.decay` | `0.6` | Share of the previous risk carried into the next message |
| `llm_guard.conversations.threshold` | `120` | Accumulated risk that flags a conversation |
| `llm_guard.conversations.elevated_messages` | `3` | …or this many messages scoring at least `elevated_score` |
| `llm_guard.conversations.elevated_score` | `40` | |
| `llm_guard.conversations.window_minutes` | `60` | A conversation idle longer than this starts over |

The driver keys are `llm_guard.moderation.drivers.openai.api_key`, `.model`, `.url`, `.timeout`; `llm_guard.moderation.drivers.ollama.url`, `.model`, `.timeout`; `llm_guard.moderation.drivers.custom.url`, `.api_key`, `.flagged_field`, `.categories_field`, `.timeout`; and `llm_guard.topics.ollama.url`, `.model`, `.timeout`.

### Tools, MCP and agents

| Key | Default | What it does |
|---|---|---|
| `llm_guard.tools.enabled` | `true` | Run the tool-call firewall |
| `llm_guard.tools.default` | `'allow'` | Tools without a policy: `allow` (effect `read`) or `deny` |
| `llm_guard.tools.policies` | `[]` | Per tool: `effect`, `roles`, `schema`, `requires_approval`, `untrusted_output`, `deny` |
| `llm_guard.tools.egress_domains` | `[]` | Hosts an egress tool may send to (`[]`: any); an IPv4 address as four decimal parts (`127.0.0.1`) |
| `llm_guard.tools.egress_tlds` | `[]` | Top-level domains added to the built-in list |
| `llm_guard.tools.restricted_when_tainted` | `['write', 'egress']` | Effects held once the conversation is tainted |
| `llm_guard.tools.tainted_action` | `'approve'` | `approve` (hold for approval) or `block` |
| `llm_guard.tools.taint_all_tool_results` | `false` | Treat every tool result as untrusted |
| `llm_guard.tools.scan_results` | `true` | Scan tool results for injection |
| `llm_guard.tools.spotlight_results` | `true` | Wrap untrusted results in spotlight delimiters |
| `llm_guard.tools.max_calls` | `25` | Most tool calls per conversation (`null`: no limit) |
| `llm_guard.tools.taint_ttl_seconds` | `86400` | How long taint and the `max_calls` count are kept |
| `llm_guard.tools.approval_ttl` | `600` | Lifetime of an approval token, in seconds |
| `llm_guard.mcp.guest_key` | `'ip'` | MCP state for guests: `ip` or `shared` |
| `llm_guard.mcp.max_batch_size` | `20` | Most JSON-RPC messages one request to the `ai-guard.mcp` middleware may batch; a longer batch is refused whole, in every mode, `log_only` included (`null`: no limit) |
| `llm_guard.mcp.allowed_servers` | `[]` | Server URLs, hosts (that host only) or prefixes ending in `*` (`[]`: any); a server URL with userinfo is refused; an IPv4 address as four decimal parts |
| `llm_guard.mcp.pinning` | `true` | Pin tool definitions |
| `llm_guard.mcp.trust_on_first_use` | `false` | Approve every tool the first time a server is seen |
| `llm_guard.mcp.pins` | `[]` | Pins in config: server => [tool => SHA-256] |
| `llm_guard.mcp.unknown_tool_policy` | `'deny'` | A tool that is not pinned: `deny` or `log` |
| `llm_guard.mcp.on_change` | `'block'` | A pinned tool that changed: `block` or `log` |
| `llm_guard.mcp.scan_definitions` | `true` | Scan tool definitions for poisoning |
| `llm_guard.agents.tier` | `'default'` | Budget tier for `GuardPrompt` |
| `llm_guard.agents.redact` | `false` | Redact the prompt and restore the reply |
| `llm_guard.agents.scan_output` | `true` | Scan replies for exfiltration, instruction leaks and secrets |

### Rendering, CSP and SQL

| Key | Default | What it does |
|---|---|---|
| `llm_guard.rendering.markdown` | `true` | Render Markdown (league/commonmark) |
| `llm_guard.rendering.html_input` | `'escape'` | Raw HTML from the model: `escape`, `strip` or `allow` (still sanitized) |
| `llm_guard.rendering.images` | `'allowed_domains'` | `allowed_domains`, `all` or `none` |
| `llm_guard.rendering.links` | `'all'` | `all`, `allowed_domains` or `none` |
| `llm_guard.rendering.link_rel` | `'nofollow noopener noreferrer'` | `rel` of every link |
| `llm_guard.rendering.link_target` | `null` | `target` of every link (`null`: none) |
| `llm_guard.csp.report_only` | `false` | Send `Content-Security-Policy-Report-Only` |
| `llm_guard.csp.report_uri` | `null` | `report-uri` of the policy |
| `llm_guard.csp.directives` | see below | Merged onto the defaults; `null` leaves a directive out |
| `llm_guard.sql.allowed_tables` | `[]` | Tables a model's query may read (`[]`: any but system catalogs) |
| `llm_guard.sql.max_rows` | `1000` | `runReadOnlySql()` stops reading after this many rows (`null`: no cap) |
| `llm_guard.sql.deny_functions` | `[]` | Functions refused on top of the built-in list |
| `llm_guard.sql.allow_system_tables` | `false` | Allow system catalogs |
| `llm_guard.sql.connection` | `null` | Connection for `runReadOnlySql()` (`null`: default) |
| `llm_guard.sql.statement_timeout_ms` | `5000` | Longest a query may run on MySQL, MariaDB and PostgreSQL (`null`: no limit) |

The default `llm_guard.csp.directives`: `default-src` `'self'`; `script-src` `'self' 'nonce-{nonce}'`; `style-src` `'self' 'unsafe-inline'`; `img-src` `'self' data: {allowed_domains}`; `connect-src` `'self'`; `object-src` `'none'`; `base-uri` `'none'`; `form-action` `'self'`; `frame-ancestors` `'self'` (`llm_guard.csp.directives.default-src` and so on).

Details: [llm-features.md](llm-features.md).

## ML detection

| Key | Default | What it does |
|---|---|---|
| `ml_detection.enabled` | `false` | Refine regex scores with an ML provider |
| `ml_detection.driver` | `'lakera'` | `lakera`, `huggingface`, `ollama`, `custom`, `pangea` (experimental: see [detection](detection.md)) (`llm_guard`: deprecated) |
| `ml_detection.strong_signal_floor` | `85` | Regex scores at or above this are never sent |
| `ml_detection.trigger_range` | `[40, 84]` | Regex scores sent to the provider |
| `ml_detection.regex_weight` | `0.4` | Weight of the regex score in the combined score |
| `ml_detection.always_run_on` | `[]` | Paths (`$request->is()` patterns) where every input is classified |
| `ml_detection.max_input_chars` | `4000` | Cap on the text sent |
| `ml_detection.redact_pii` | `true` | Mask secrets and PII before sending |
| `ml_detection.drivers.lakera` | | `api_key` (`env('AI_GUARD_LAKERA_KEY')`), `url` (`'https://api.lakera.ai/v2/guard'`), `timeout` (`3`) |
| `ml_detection.drivers.huggingface` | | `api_key` (`env('AI_GUARD_HF_KEY')`), `model` (`'meta-llama/Llama-Prompt-Guard-2-86M'`), `url` (`null`: the Hugging Face router), `timeout` (`5`) |
| `ml_detection.drivers.pangea` | | `api_key` (`env('AI_GUARD_PANGEA_KEY')`), `url` (`'https://ai-guard.us.aws.pangea.cloud/v1/text/guard'`), `recipe` (`'pangea_prompt_guard'`), `timeout` (`3`) |
| `ml_detection.drivers.llm_guard` | | `url` (`'http://localhost:8000/analyze/prompt'`), `timeout` (`3`) |
| `ml_detection.drivers.ollama` | | `url` (`'http://localhost:11434/api/generate'`), `model` (`'llama3.2:1b'`), `timeout` (`5`) |
| `ml_detection.drivers.custom` | | `url` (`env('AI_GUARD_ML_URL')`), `api_key` (`env('AI_GUARD_ML_KEY')`), `headers` (`[]`), `score_field` (`'score'`), `timeout` (`3`) |

The driver keys are `ml_detection.drivers.lakera.api_key`, `.url`, `.timeout`; `ml_detection.drivers.huggingface.api_key`, `.model`, `.url`, `.timeout`; `ml_detection.drivers.pangea.api_key`, `.url`, `.recipe`, `.timeout`; `ml_detection.drivers.llm_guard.url`, `.timeout`; `ml_detection.drivers.ollama.url`, `.model`, `.timeout`; and `ml_detection.drivers.custom.url`, `.api_key`, `.headers`, `.score_field`, `.timeout`.

Details: [detection.md](detection.md#ml-detection-optional).

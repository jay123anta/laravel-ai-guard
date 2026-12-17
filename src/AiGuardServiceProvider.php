<?php

namespace JayAnta\AiGuard;

use Illuminate\Cache\MemcachedStore;
use Illuminate\Cache\RedisStore;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Contracts\Foundation\CachesConfiguration;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\ServiceProvider;
use JayAnta\AiGuard\Console\Commands\AiGuardAuditVerify;
use JayAnta\AiGuard\Console\Commands\AiGuardMcpPins;
use JayAnta\AiGuard\Console\Commands\AiGuardPrune;
use JayAnta\AiGuard\Console\Commands\AiGuardRedTeam;
use JayAnta\AiGuard\Console\Commands\AiGuardRefreshRanges;
use JayAnta\AiGuard\Console\Commands\AiGuardRobotsTxt;
use JayAnta\AiGuard\Console\Commands\AiGuardStats;
use JayAnta\AiGuard\Console\Commands\AiGuardUpdateSignatures;
use JayAnta\AiGuard\Http\Middleware\AiAgentPolicyMiddleware;
use JayAnta\AiGuard\Http\Middleware\AiGuardMiddleware;
use JayAnta\AiGuard\Http\Middleware\AiPreferencesMiddleware;
use JayAnta\AiGuard\Http\Middleware\ContentSecurityPolicyMiddleware;
use JayAnta\AiGuard\Http\Middleware\LlmRouteMiddleware;
use JayAnta\AiGuard\Http\Middleware\McpGuardMiddleware;
use JayAnta\AiGuard\Services\AiDetector;
use JayAnta\AiGuard\Services\AuditChain;
use JayAnta\AiGuard\Services\AuditExporter;
use JayAnta\AiGuard\Services\BotSignatures;
use JayAnta\AiGuard\Services\BotVerifier;
use JayAnta\AiGuard\Services\ConversationGuard;
use JayAnta\AiGuard\Services\HoneypotService;
use JayAnta\AiGuard\Services\LlmOutputGuard;
use JayAnta\AiGuard\Services\McpGuard;
use JayAnta\AiGuard\Services\MlDetector;
use JayAnta\AiGuard\Services\ModerationGuard;
use JayAnta\AiGuard\Services\PromptInjectionDetector;
use JayAnta\AiGuard\Services\Redactor;
use JayAnta\AiGuard\Services\RequestFingerprinter;
use JayAnta\AiGuard\Services\ResponseScanner;
use JayAnta\AiGuard\Services\RobotsTxtEnforcer;
use JayAnta\AiGuard\Services\SafeRenderer;
use JayAnta\AiGuard\Services\Spotlighter;
use JayAnta\AiGuard\Services\SqlGuard;
use JayAnta\AiGuard\Services\TaintTracker;
use JayAnta\AiGuard\Services\TokenBudget;
use JayAnta\AiGuard\Services\ToolCallScanner;
use JayAnta\AiGuard\Services\ToolFirewall;
use JayAnta\AiGuard\Services\TopicGuard;
use JayAnta\AiGuard\Services\WebBotAuthVerifier;
use JayAnta\AiGuard\Support\Authorization;
use JayAnta\AiGuard\Support\DnsResolver;
use JayAnta\AiGuard\Support\Mode;
use JayAnta\AiGuard\Support\SignatureFeed;
use JayAnta\AiGuard\Support\ThreatLogger;
use Throwable;

class AiGuardServiceProvider extends ServiceProvider
{
    /**
     * Container singletons that read config('ai-guard') when first resolved.
     */
    public const SINGLETONS = [
        'ai-guard',
        AiDetector::class,
        PromptInjectionDetector::class,
        HoneypotService::class,
        ResponseScanner::class,
        RobotsTxtEnforcer::class,
        RequestFingerprinter::class,
        MlDetector::class,
        WebBotAuthVerifier::class,
        BotVerifier::class,
        LlmOutputGuard::class,
        ToolCallScanner::class,
        ThreatLogger::class,
        Redactor::class,
        Spotlighter::class,
        TokenBudget::class,
        ModerationGuard::class,
        TopicGuard::class,
        ConversationGuard::class,
        TaintTracker::class,
        ToolFirewall::class,
        McpGuard::class,
        SafeRenderer::class,
        SqlGuard::class,
        AuditChain::class,
        AuditExporter::class,
    ];

    /**
     * Sections whose nested keys are merged with the package defaults one by one (see
     * mergeNestedDefaults()). Other sections keep mergeConfigFrom()'s top-level merge.
     */
    private const NESTED_SECTIONS = ['bot_verification', 'ml_detection', 'audit', 'api', 'dashboard'];

    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/ai-guard.php', 'ai-guard');
        $this->mergeNestedDefaults();

        $this->app->singleton('ai-guard', fn () => new AiGuardManager);

        $this->app->singleton(AiDetector::class, fn ($app) => new AiDetector(config('ai-guard') ?? []));

        $this->app->singleton(PromptInjectionDetector::class, fn ($app) => new PromptInjectionDetector(config('ai-guard') ?? []));

        $this->app->singleton(HoneypotService::class, fn ($app) => new HoneypotService(config('ai-guard') ?? []));

        $this->app->singleton(ResponseScanner::class, fn ($app) => new ResponseScanner(
            config('ai-guard') ?? [],
            $app->make(PromptInjectionDetector::class)
        ));

        $this->app->singleton(RobotsTxtEnforcer::class, fn ($app) => new RobotsTxtEnforcer(config('ai-guard') ?? []));

        $this->app->singleton(RequestFingerprinter::class, fn ($app) => new RequestFingerprinter(config('ai-guard') ?? []));

        $this->app->singleton(MlDetector::class, fn ($app) => new MlDetector(config('ai-guard') ?? []));

        $this->app->singleton(DnsResolver::class, fn () => new DnsResolver);

        $this->app->singleton(WebBotAuthVerifier::class, fn ($app) => new WebBotAuthVerifier(
            config('ai-guard') ?? [],
            $app->make(DnsResolver::class)
        ));

        $this->app->singleton(BotVerifier::class, fn ($app) => new BotVerifier(
            config('ai-guard') ?? [],
            $app->make(DnsResolver::class),
            $app->make(WebBotAuthVerifier::class)
        ));

        $this->app->singleton(LlmOutputGuard::class, fn ($app) => new LlmOutputGuard(
            config('ai-guard') ?? [],
            $app->make(PromptInjectionDetector::class),
            null,
            $app->make(ModerationGuard::class)
        ));

        $this->app->singleton(ToolCallScanner::class, fn ($app) => new ToolCallScanner(
            config('ai-guard') ?? [],
            $app->make(PromptInjectionDetector::class)
        ));

        $this->app->singleton(ThreatLogger::class, fn () => new ThreatLogger(config('ai-guard') ?? []));

        $this->app->singleton(Redactor::class, fn () => new Redactor(config('ai-guard') ?? []));

        $this->app->singleton(Spotlighter::class, fn () => new Spotlighter(config('ai-guard') ?? []));

        $this->app->singleton(TokenBudget::class, fn () => new TokenBudget(config('ai-guard') ?? []));

        $this->app->singleton(ModerationGuard::class, fn () => new ModerationGuard(config('ai-guard') ?? []));

        $this->app->singleton(TopicGuard::class, fn () => new TopicGuard(config('ai-guard') ?? []));

        $this->app->singleton(ConversationGuard::class, fn ($app) => new ConversationGuard(
            config('ai-guard') ?? [],
            $app->make(PromptInjectionDetector::class)
        ));

        // Scoped: taint and per-turn call counts must not leak between requests (Octane) or jobs.
        // How long a conversation's state lasts in the cache is llm_guard.tools.taint_ttl_seconds
        $this->app->scoped(TaintTracker::class, function () {
            $ttl = config('ai-guard.llm_guard.tools.taint_ttl_seconds');

            return new TaintTracker(is_numeric($ttl) && (int) $ttl > 0 ? (int) $ttl : 86400);
        });

        $this->app->scoped(ToolFirewall::class, fn ($app) => new ToolFirewall(
            config('ai-guard') ?? [],
            $app->make(TaintTracker::class),
            $app->make(ToolCallScanner::class),
            $app->make(Spotlighter::class)
        ));

        $this->app->singleton(McpGuard::class, fn ($app) => new McpGuard(
            config('ai-guard') ?? [],
            $app->make(ToolCallScanner::class)
        ));

        $this->app->singleton(SafeRenderer::class, fn () => new SafeRenderer(config('ai-guard') ?? []));

        $this->app->singleton(SqlGuard::class, fn () => new SqlGuard(config('ai-guard') ?? []));

        $this->app->singleton(AuditChain::class, fn () => new AuditChain(config('ai-guard') ?? []));

        // Scoped: the export buffer belongs to one request or job
        $this->app->scoped(AuditExporter::class, fn () => new AuditExporter(config('ai-guard') ?? []));
    }

    /**
     * mergeConfigFrom() merges only top-level keys: a published section replaces the package's
     * whole section, keeping values the package has since changed for security (Googlebot's
     * suffixes, trigger_range) and losing nested keys it does not list. For the sections where
     * that matters, the package defaults are merged in key by key. The app's value wins wherever
     * it is set, and a list the app sets replaces the default list rather than adding to it.
     */
    private function mergeNestedDefaults(): void
    {
        if ($this->app instanceof CachesConfiguration && $this->app->configurationIsCached()) {
            return;
        }

        $defaults = require __DIR__.'/../config/ai-guard.php';
        $config = $this->app->make('config');

        foreach (self::NESTED_SECTIONS as $section) {
            $current = $config->get("ai-guard.{$section}");

            if (is_array($current) && is_array($defaults[$section] ?? null)) {
                $config->set("ai-guard.{$section}", self::mergeRecursive($defaults[$section], $current));
            }
        }
    }

    /**
     * Merge $app over $defaults. Maps (string-keyed arrays) are merged key by key; anything else,
     * lists included, is a value: the app's replaces the default.
     *
     * @param  array<array-key, mixed>  $defaults
     * @param  array<array-key, mixed>  $app
     * @return array<array-key, mixed>
     */
    private static function mergeRecursive(array $defaults, array $app): array
    {
        foreach ($app as $key => $value) {
            $default = $defaults[$key] ?? null;

            $defaults[$key] = is_array($value) && is_array($default) && self::isMap($value) && self::isMap($default)
                ? self::mergeRecursive($default, $value)
                : $value;
        }

        return $defaults;
    }

    /**
     * @param  array<array-key, mixed>  $value
     */
    private static function isMap(array $value): bool
    {
        return $value !== [] && ! array_is_list($value);
    }

    public function boot(): void
    {
        // Dashboard and API authorization: deny unless ai-guard.authorization (or the app) allows
        Authorization::define($this->app->make(Gate::class));

        // Settings that would otherwise fail quietly are named in the log once, when the app boots
        $this->warnAboutMode();
        $this->warnAboutBudgetStore();

        $this->app->make(Router::class)->aliasMiddleware('ai-guard', AiGuardMiddleware::class);
        $this->app->make(Router::class)->aliasMiddleware('ai-guard.preferences', AiPreferencesMiddleware::class);
        $this->app->make(Router::class)->aliasMiddleware('ai-guard.llm', LlmRouteMiddleware::class);
        $this->app->make(Router::class)->aliasMiddleware('ai-guard.mcp', McpGuardMiddleware::class);
        $this->app->make(Router::class)->aliasMiddleware('ai-guard.csp', ContentSecurityPolicyMiddleware::class);
        $this->app->make(Router::class)->aliasMiddleware('ai-guard.agents', AiAgentPolicyMiddleware::class);

        // Audit exports are buffered and sent when the request, command, or queued job ends
        $flush = function () {
            if ($this->app->resolved(AuditExporter::class)) {
                $this->app->make(AuditExporter::class)->flush();
            }
        };
        $this->app->terminating($flush);
        $this->app->make('events')->listen(['Illuminate\Queue\Events\JobProcessed', 'Illuminate\Queue\Events\JobFailed'], $flush);

        // Tokens saved by ai-guard:update-signatures (nothing is fetched here)
        if (config('ai-guard.bot_signatures.feed.enabled') ?? true) {
            BotSignatures::loadFeed(SignatureFeed::path());
        }

        // @aiSafe($reply) renders model output safely; @aiNonce prints the CSP nonce
        $this->callAfterResolving('blade.compiler', function ($blade) {
            $blade->directive('aiSafe', fn ($expression) => "<?php echo app('ai-guard')->safeHtml({$expression})->toHtml(); ?>");
            $blade->directive('aiNonce', fn () => "<?php echo e(app('ai-guard')->cspNonce()); ?>");
        });

        $this->publishes([
            __DIR__.'/../config/ai-guard.php' => config_path('ai-guard.php'),
        ], 'ai-guard-config');

        $this->publishes([
            __DIR__.'/../database/migrations/' => database_path('migrations'),
        ], 'ai-guard-migrations');

        $this->loadRoutesFrom(__DIR__.'/../routes/api.php');
        $this->loadRoutesFrom(__DIR__.'/../routes/web.php');

        $this->loadViewsFrom(__DIR__.'/../resources/views', 'ai-guard');

        if ($this->app->runningInConsole()) {
            $this->commands([
                AiGuardStats::class,
                AiGuardRobotsTxt::class,
                AiGuardMcpPins::class,
                AiGuardRefreshRanges::class,
                AiGuardUpdateSignatures::class,
                AiGuardAuditVerify::class,
                AiGuardPrune::class,
                AiGuardRedTeam::class,
            ]);
        }
    }

    /**
     * An ai-guard.mode that is not log_only, block, or rate_limit (after trim and lowercase)
     * runs as log_only. Logged once per boot: once per request under PHP-FPM, once per worker
     * under Octane and queue workers.
     */
    private function warnAboutMode(): void
    {
        try {
            $unknown = Mode::unknown(config('ai-guard.mode'));

            if ($unknown !== null) {
                Log::error("AI Guard: the mode '{$unknown}' is not one of ".implode(', ', Mode::VALID).', so AI Guard runs in log_only mode: it detects and logs threats and blocks none. Set ai-guard.mode to one of those values.');
            }
        } catch (Throwable) {
            // A check that cannot run must not stop the app from booting
        }
    }

    /**
     * The cache entry that limits the budget store warning to once an hour per store.
     */
    private const BUDGET_STORE_WARNING_MARKER = 'ai-guard:budget-store-warning';

    /**
     * Budgets on a store without atomic counters take a cache lock per counter, and a lock that
     * times out refuses the call (fail_closed_on_lock). Checked at boot, which under PHP-FPM is
     * every request, so it is logged at most once an hour per store: a marker in that store
     * decides. llm_guard.budgets.warn_on_lock_store false turns it off.
     */
    private function warnAboutBudgetStore(): void
    {
        try {
            $budgets = config('ai-guard.llm_guard.budgets');

            if (! is_array($budgets) || ! ($budgets['enabled'] ?? true) || ! self::budgetsLimitSomething($budgets)) {
                return;
            }

            if (! ($budgets['warn_on_lock_store'] ?? true)) {
                return;
            }

            $store = Cache::getStore();

            if ($store instanceof RedisStore || $store instanceof MemcachedStore) {
                return;
            }

            // Only the boot that adds the marker logs; the others in the next hour find it there
            if (! Cache::add(self::BUDGET_STORE_WARNING_MARKER, true, 3600)) {
                return;
            }

            $name = (string) config('cache.default');
            Log::warning("AI Guard: budgets are enabled on the '{$name}' cache store, which takes a lock per counter. Under load, calls can be refused when a lock times out. Use Redis or Memcached for busy applications (see the README, Budgets section).");
        } catch (Throwable) {
            // A check that cannot run must not stop the app from booting
        }
    }

    /**
     * Whether any tier sets a window or a cost cap, or the global cost cap is set.
     *
     * @param  array<array-key, mixed>  $budgets
     */
    private static function budgetsLimitSomething(array $budgets): bool
    {
        if (($budgets['global_cost_per_day'] ?? null) !== null) {
            return true;
        }

        foreach ((array) ($budgets['tiers'] ?? []) as $tier) {
            foreach (['requests_per_minute', 'tokens_per_minute', 'tokens_per_day', 'cost_per_day'] as $limit) {
                if (is_array($tier) && ($tier[$limit] ?? null) !== null) {
                    return true;
                }
            }
        }

        return false;
    }

    public function provides(): array
    {
        return ['ai-guard'];
    }
}

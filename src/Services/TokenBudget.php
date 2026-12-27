<?php

namespace JayAnta\AiGuard\Services;

use Closure;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\MemcachedStore;
use Illuminate\Cache\RedisStore;
use Illuminate\Contracts\Cache\Lock;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use JayAnta\AiGuard\Support\BudgetDecision;
use Throwable;

/**
 * Per-user (or per-IP) token and spend budgets for LLM calls — OWASP LLM10
 * "Unbounded Consumption". Counters live in the cache, in fixed windows.
 */
class TokenBudget
{
    private const MICRO = 1_000_000;

    // Every counter a call changes is locked under this prefix on stores without atomic increments
    private const LOCK_PREFIX = 'ai-guard:budget-lock:';

    // How long a lock outlives a holder that died without releasing it, in seconds
    private const LOCK_TTL = 10;

    // An open cost reservation, by id; and each subject's list of open reservation ids
    private const RESERVATION_PREFIX = 'ai-guard:reservation:';

    private const RESERVATION_LIST_PREFIX = 'ai-guard:reservations:';

    // Internal: the estimate the ai-guard.llm middleware reserved for the current request
    public const RESERVATION_ATTRIBUTE = 'ai_guard.budget_reservation';

    private array $config;

    /**
     * Models already warned about having no price (once per model per instance: a container
     * singleton, so once per process).
     *
     * @var array<string, true>
     */
    private array $unpriced = [];

    private bool $warnedNoLocks = false;

    /**
     * The cache entry that limits the lock-store warning to once an hour per store.
     */
    private const STORE_WARNING_MARKER = 'ai-guard:budget-store-warning';

    private bool $checkedLockStore = false;

    public function __construct(array $config)
    {
        $this->config = $config;
    }

    public function isEnabled(): bool
    {
        return (bool) ($this->option('enabled') ?? true);
    }

    /**
     * Rough token count: ~4 characters per token for English (configurable). CJK, Kana, and
     * Hangul are counted separately — tokenizers spend about one token per character there,
     * so dividing everything by four would under-count a Japanese prompt fourfold.
     */
    public function estimateTokens(string $text): int
    {
        $charsPerToken = max(0.1, (float) ($this->option('chars_per_token') ?? 4));
        $cjkPerToken = max(0.1, (float) ($this->option('chars_per_token_cjk') ?? 1));

        $cjk = (int) preg_match_all(
            '/[\x{1100}-\x{11FF}\x{2E80}-\x{303F}\x{3040}-\x{A4CF}\x{A960}-\x{A97F}\x{AC00}-\x{D7FF}\x{F900}-\x{FAFF}\x{FE30}-\x{FE4F}\x{FF00}-\x{FFEF}\x{20000}-\x{2FA1F}]/u',
            $text
        );

        return (int) ceil(max(0, mb_strlen($text) - $cjk) / $charsPerToken + $cjk / $cjkPerToken);
    }

    /**
     * Would a call with this many input tokens fit? Does not consume anything.
     */
    public function check(string $subject, int $estimatedInputTokens, string $tier = 'default'): BudgetDecision
    {
        $maxInput = $this->option('max_input_tokens');
        if (is_numeric($maxInput) && $estimatedInputTokens > (int) $maxInput) {
            return BudgetDecision::deny(BudgetDecision::INPUT_TOO_LARGE, (int) $maxInput, $estimatedInputTokens);
        }

        $limits = $this->limits($tier);
        $keys = $this->keys($subject, $tier);

        $checks = [
            'requests_per_minute' => [$keys['rpm'], 1, $this->secondsToNextMinute()],
            'tokens_per_minute' => [$keys['tpm'], $estimatedInputTokens, $this->secondsToNextMinute()],
            'tokens_per_day' => [$keys['tpd'], $estimatedInputTokens, $this->secondsToMidnight()],
        ];

        foreach ($checks as $limit => [$key, $adding, $retryAfter]) {
            if (! isset($limits[$limit]) || ! is_numeric($limits[$limit])) {
                continue;
            }

            $used = (int) Cache::get($key, 0);
            if ($used + $adding > (int) $limits[$limit]) {
                return BudgetDecision::deny($limit, (int) $limits[$limit], $used, $retryAfter);
            }
        }

        if (isset($limits['cost_per_day']) && is_numeric($limits['cost_per_day'])) {
            $spent = (int) Cache::get($keys['cpd'], 0) / self::MICRO;
            if ($spent >= (float) $limits['cost_per_day']) {
                return BudgetDecision::deny('cost_per_day', (float) $limits['cost_per_day'], round($spent, 4), $this->secondsToMidnight());
            }
        }

        $global = $this->option('global_cost_per_day');
        if (is_numeric($global)) {
            $spent = (int) Cache::get($this->globalCostKey(), 0) / self::MICRO;
            if ($spent >= (float) $global) {
                return BudgetDecision::deny('global_cost_per_day', (float) $global, round($spent, 4), $this->secondsToMidnight());
            }
        }

        return BudgetDecision::allow();
    }

    /**
     * Count a request and hold its estimated input tokens, so concurrent calls see each other.
     */
    public function reserve(string $subject, int $estimatedInputTokens, string $tier = 'default'): void
    {
        $keys = $this->keys($subject, $tier);
        $counters = ['requests_per_minute' => $keys['rpm'], 'tokens_per_minute' => $keys['tpm'], 'tokens_per_day' => $keys['tpd']];

        $this->locked($counters, false, function () use ($keys, $estimatedInputTokens): void {
            $this->add($keys['rpm'], 1, 120);
            $this->add($keys['tpm'], $estimatedInputTokens, 120);
            $this->add($keys['tpd'], $estimatedInputTokens, 90_000);
        });
    }

    /**
     * Check and reserve in one step, which is what a caller enforcing a quota wants: with a
     * separate check() and reserve() any number of simultaneous requests read the same total
     * and all pass. Counters are raised first and put back when the call is refused.
     */
    public function consume(string $subject, int $estimatedInputTokens, string $tier = 'default'): BudgetDecision
    {
        return $this->consumeCall($subject, $estimatedInputTokens, $tier);
    }

    /**
     * consume(), knowing more about the call: the most it may write ($maxOutputTokens, its
     * max_tokens; the configured default_max_tokens when null) and the model that prices it.
     *
     * With a daily cost cap set, the call's estimated cost (input plus maximum output, at the
     * model's price) is reserved against each cap as it is checked, so simultaneous calls cannot
     * all pass on the same spend. record() replaces the estimate with the real cost;
     * releaseReservation() gives it back for a call that never reached the provider.
     *
     * Every counter is checked and raised under a cache lock, except on Redis and Memcached,
     * whose increments are atomic. A lock not acquired within lock_timeout_seconds refuses the
     * call like a rate limit (fail_closed_on_lock), and changes no counter.
     */
    public function consumeCall(string $subject, int $estimatedInputTokens, string $tier = 'default', ?int $maxOutputTokens = null, ?string $model = null): BudgetDecision
    {
        $maxInput = $this->option('max_input_tokens');
        if (is_numeric($maxInput) && $estimatedInputTokens > (int) $maxInput) {
            return BudgetDecision::deny(BudgetDecision::INPUT_TOO_LARGE, (int) $maxInput, $estimatedInputTokens);
        }

        $limits = $this->limits($tier);
        $keys = $this->keys($subject, $tier);

        $windows = [
            'requests_per_minute' => [$keys['rpm'], 1, 120, $this->secondsToNextMinute()],
            'tokens_per_minute' => [$keys['tpm'], $estimatedInputTokens, 120, $this->secondsToNextMinute()],
            'tokens_per_day' => [$keys['tpd'], $estimatedInputTokens, 90_000, $this->secondsToMidnight()],
        ];

        $caps = [];
        if (isset($limits['cost_per_day']) && is_numeric($limits['cost_per_day'])) {
            $caps['cost_per_day'] = [$keys['cpd'], (float) $limits['cost_per_day']];
        }

        $global = $this->option('global_cost_per_day');
        if (is_numeric($global)) {
            $caps['global_cost_per_day'] = [$this->globalCostKey(), (float) $global];
        }

        $estimate = $caps === [] ? 0 : $this->micro($this->cost(
            max(0, $estimatedInputTokens),
            max(0, $maxOutputTokens ?? $this->defaultMaxTokens()),
            $model
        ));

        $counters = array_map(fn (array $window) => $window[0], $windows) + array_map(fn (array $cap) => $cap[0], $caps);
        $decision = BudgetDecision::allow();

        $refused = $this->locked($counters, true, function () use ($windows, $caps, $limits, $estimate, $estimatedInputTokens, $subject, $tier, &$decision): void {
            $taken = [];

            foreach ($windows as $name => [$key, $adding, $ttl, $retryAfter]) {
                $used = $this->add($key, $adding, $ttl);
                $taken[] = [$key, $adding];

                if (isset($limits[$name]) && is_numeric($limits[$name]) && $used > (int) $limits[$name]) {
                    $decision = $this->release($taken, BudgetDecision::deny($name, (int) $limits[$name], $used - $adding, $retryAfter));

                    return;
                }
            }

            // Spend counters hold recorded spend plus the reservations of calls still running
            foreach ($caps as $name => [$key, $cap]) {
                $total = $this->add($key, $estimate, 90_000);
                $taken[] = [$key, $estimate];
                $before = $total - $estimate;

                // Refused once the cap is reached, or when this call's estimate would pass it
                if ($before >= $this->micro($cap) || $total > $this->micro($cap)) {
                    $used = round($before / self::MICRO, 4);
                    $decision = $this->release($taken, $before >= $this->micro($cap)
                        ? BudgetDecision::deny($name, $cap, $used, $this->secondsToMidnight())
                        : BudgetDecision::costWouldExceed($name, $cap, $used, $estimate / self::MICRO, $this->secondsToMidnight()));

                    return;
                }
            }

            // The estimate is above zero only when a cap is set
            if ($estimate > 0) {
                $decision = $decision->withReservation(
                    $this->open($subject, $tier, $estimate, max(0, $estimatedInputTokens), array_map(fn (array $cap) => $cap[0], $caps))
                );
            }
        });

        return $refused === null ? $decision : BudgetDecision::lockTimeout($refused);
    }

    /**
     * Give back the cost consume() reserved for a call that failed before the provider answered.
     * Idempotent: a reservation already settled by record(), already released, or expired is
     * left alone, from any process.
     */
    public function releaseReservation(string $id): void
    {
        $reservation = $this->take($id);

        if ($reservation === null) {
            return;
        }

        $this->locked($reservation['keys'], false, function () use ($reservation): void {
            foreach ($reservation['keys'] as $key) {
                Cache::decrement($key, $reservation['micro']);
            }
        }, $this->settleTimeout(), 'releasing reservation '.self::idPrefix($id));
    }

    /**
     * Output tokens a call is assumed to write when its max_tokens is not known, for the cost
     * reserved before it.
     */
    public function defaultMaxTokens(): int
    {
        return max(0, (int) ($this->option('default_max_tokens') ?? 1024));
    }

    /**
     * @param  array<int, array{0: string, 1: int}>  $taken
     */
    private function release(array $taken, BudgetDecision $decision): BudgetDecision
    {
        foreach ($taken as [$key, $amount]) {
            if ($amount > 0) {
                Cache::decrement($key, $amount);
            }
        }

        return $decision;
    }

    /**
     * Record actual usage after the call. Input tokens already reserved are not counted twice.
     *
     * The call's cost reservation (from consume()) is settled here: the spend counters move from
     * the estimate to the real cost, up or down. A call reported with no usage at all (0 input
     * and 0 output tokens) keeps its reservation as its cost.
     *
     * - With $reservationId (BudgetDecision::reservationId()): that reservation is settled, from
     *   any process, with the subject and tier it was made for. If it is no longer open (already
     *   settled, released, or expired), no counter changes: the usage is counted once, or the
     *   estimate already counted for an expired call stands.
     * - Without: the subject's open reservation for this tier is settled only when there is
     *   exactly one. With two or more, none is guessed at: the cost is added as new spend and the
     *   reservations are left in place, with a warning.
     *
     * @return array{tokens: int, cost: float}
     */
    public function record(
        string $subject,
        int $inputTokens,
        int $outputTokens,
        ?string $model = null,
        string $tier = 'default',
        int $reservedInputTokens = 0,
        ?string $reservationId = null,
    ): array {
        if ($reservationId === null) {
            return $this->apply($subject, $inputTokens, $outputTokens, $model, $tier, $reservedInputTokens, $this->takeOnlyOpen($subject, $tier));
        }

        $reservation = $this->take($reservationId);

        if ($reservation === null) {
            Log::debug('AI Guard: the budget reservation '.self::idPrefix($reservationId).' is not open (already settled, released, or expired), so this usage changed no counter.');
            $cost = $this->cost($inputTokens, $outputTokens, $model);
            $this->export($model, $inputTokens, $outputTokens, $cost, $tier, $subject);

            return ['tokens' => $inputTokens + $outputTokens, 'cost' => $cost];
        }

        // The reservation knows whose call it was and what input it already counted, so a queued
        // job settles it without the request's user or the middleware's estimate
        return $this->apply(
            $reservation['subject'],
            $inputTokens,
            $outputTokens,
            $model,
            $reservation['tier'],
            max($reservedInputTokens, $reservation['tokens']),
            $reservation
        );
    }

    /**
     * Record a call that has no cost reservation of its own (such as a later step of an agent
     * run, which reserved once for its first step): its cost is added as new spend, and no open
     * reservation is looked up or settled.
     *
     * @return array{tokens: int, cost: float}
     */
    public function recordUnreserved(
        string $subject,
        int $inputTokens,
        int $outputTokens,
        ?string $model = null,
        string $tier = 'default',
        int $reservedInputTokens = 0,
    ): array {
        return $this->apply($subject, $inputTokens, $outputTokens, $model, $tier, $reservedInputTokens, null);
    }

    /**
     * Change the counters for a recorded call, settling $reservation if it had one.
     *
     * @param  array{subject: string, tier: string, micro: int, tokens: int, keys: array<string, string>, expires_at: int, id: string}|null  $reservation
     * @return array{tokens: int, cost: float}
     */
    private function apply(string $subject, int $inputTokens, int $outputTokens, ?string $model, string $tier, int $reservedInputTokens, ?array $reservation): array
    {
        $keys = $this->keys($subject, $tier);
        $newTokens = max(0, $inputTokens - $reservedInputTokens) + $outputTokens;

        $reservedKeys = $reservation === null ? [] : $reservation['keys'];
        $reservedMicro = $reservation === null ? 0 : $reservation['micro'];

        $cost = $reservation !== null && $inputTokens === 0 && $outputTokens === 0
            ? $reservedMicro / self::MICRO
            : $this->cost($inputTokens, $outputTokens, $model);
        $micro = $this->micro($cost);

        // A counter that holds this call's reservation moves by the difference; one that does not gets the cost
        $changes = [
            'tokens_per_minute' => [$keys['tpm'], $newTokens, 120],
            'tokens_per_day' => [$keys['tpd'], $newTokens, 90_000],
            'cost_per_day' => isset($reservedKeys['cost_per_day'])
                ? [$reservedKeys['cost_per_day'], $micro - $reservedMicro, 90_000]
                : [$keys['cpd'], $micro, 90_000],
        ];

        // The app-wide spend counter is one key every user shares, so its lock is one queue for the
        // whole app on stores without atomic increments. It is kept only while global_cost_per_day
        // is set, and for a reservation that was added to it, which is settled where it was counted
        if (isset($reservedKeys['global_cost_per_day'])) {
            $changes['global_cost_per_day'] = [$reservedKeys['global_cost_per_day'], $micro - $reservedMicro, 90_000];
        } elseif (is_numeric($this->option('global_cost_per_day'))) {
            $changes['global_cost_per_day'] = [$this->globalCostKey(), $micro, 90_000];
        }

        $changes = array_filter($changes, fn (array $change) => $change[1] !== 0);

        // The call has already happened: a lock that cannot be had never refuses it, and it is
        // waited for longer (settle_lock_timeout_seconds) than a lock on the way in
        $this->locked(array_map(fn (array $change) => $change[0], $changes), false, function () use ($changes): void {
            foreach ($changes as [$key, $amount, $ttl]) {
                if ($amount > 0) {
                    $this->add($key, $amount, $ttl);
                } else {
                    Cache::decrement($key, -$amount);
                }
            }
        }, $this->settleTimeout(), $reservation === null ? 'recording usage' : 'settling reservation '.self::idPrefix($reservation['id']));

        $this->export($model, $inputTokens, $outputTokens, $cost, $tier, $subject);

        return ['tokens' => $inputTokens + $outputTokens, 'cost' => $cost];
    }

    private function export(?string $model, int $inputTokens, int $outputTokens, float $cost, string $tier, string $subject): void
    {
        app(AuditExporter::class)->usage([
            'model' => $model,
            'input_tokens' => $inputTokens,
            'output_tokens' => $outputTokens,
            'cost' => $cost,
            'tier' => $tier,
            'subject' => $subject,
        ]);
    }

    /**
     * Current usage against the tier's limits.
     *
     * @return array<string, array{used: int|float, limit: int|float|null}>
     */
    public function usage(string $subject, string $tier = 'default'): array
    {
        $limits = $this->limits($tier);
        $keys = $this->keys($subject, $tier);

        return [
            'requests_per_minute' => ['used' => (int) Cache::get($keys['rpm'], 0), 'limit' => $limits['requests_per_minute'] ?? null],
            'tokens_per_minute' => ['used' => (int) Cache::get($keys['tpm'], 0), 'limit' => $limits['tokens_per_minute'] ?? null],
            'tokens_per_day' => ['used' => (int) Cache::get($keys['tpd'], 0), 'limit' => $limits['tokens_per_day'] ?? null],
            'cost_per_day' => ['used' => round((int) Cache::get($keys['cpd'], 0) / self::MICRO, 4), 'limit' => $limits['cost_per_day'] ?? null],
        ];
    }

    /**
     * Price of a call in USD, from llm_guard.budgets.prices (USD per 1M tokens). A model with no
     * entry is priced at 'default', with a warning once per model.
     */
    public function cost(int $inputTokens, int $outputTokens, ?string $model = null): float
    {
        $prices = $this->option('prices') ?? [];

        if ($model !== null && $model !== '' && ! isset($prices[$model]) && ! isset($this->unpriced[$model])) {
            $this->unpriced[$model] = true;
            Log::warning("AI Guard: no price is set for the model '{$model}' in ai-guard.llm_guard.budgets.prices, so its budget is priced at 'default'.");
        }

        $price = ($model !== null && isset($prices[$model])) ? $prices[$model] : ($prices['default'] ?? ['input' => 0, 'output' => 0]);

        return ($inputTokens * (float) ($price['input'] ?? 0) + $outputTokens * (float) ($price['output'] ?? 0)) / self::MICRO;
    }

    /**
     * The budget key for a user or, when nobody is signed in, the client IP.
     */
    public function subject(?object $user, ?string $ip): string
    {
        $keyBy = $this->option('key_by') ?? 'user';

        if ($keyBy === 'user' && $user !== null && method_exists($user, 'getAuthIdentifier')) {
            return 'user:'.$user->getAuthIdentifier();
        }

        return 'ip:'.($ip ?? 'unknown');
    }

    /**
     * @return array<string, mixed>
     */
    private function limits(string $tier): array
    {
        $tiers = $this->option('tiers') ?? [];

        return is_array($tiers[$tier] ?? null) ? $tiers[$tier] : (is_array($tiers['default'] ?? null) ? $tiers['default'] : []);
    }

    /**
     * @return array{rpm: string, tpm: string, tpd: string, cpd: string}
     */
    private function keys(string $subject, string $tier): array
    {
        $base = 'ai-guard:budget:'.$tier.':'.sha1($subject);
        $minute = intdiv($this->now(), 60);
        $day = $this->day();

        return [
            'rpm' => "{$base}:rpm:{$minute}",
            'tpm' => "{$base}:tpm:{$minute}",
            'tpd' => "{$base}:tpd:{$day}",
            'cpd' => "{$base}:cpd:{$day}",
        ];
    }

    private function globalCostKey(): string
    {
        return 'ai-guard:budget:global:cpd:'.$this->day();
    }

    // The application clock (not time()), so windows follow Carbon::setTestNow() and travel()
    private function now(): int
    {
        return now()->getTimestamp();
    }

    private function day(): string
    {
        return now()->utc()->format('Ymd');
    }

    /**
     * Raise a counter and return its new total. Atomic on Redis and Memcached; anywhere else
     * (file, database, array) only under locked(), which every caller holds.
     */
    private function add(string $key, int $amount, int $ttl): int
    {
        if ($amount <= 0) {
            return (int) Cache::get($key, 0);
        }

        Cache::add($key, 0, $ttl);
        $total = Cache::increment($key, $amount);

        // Not every cache store returns the new value
        return is_numeric($total) ? (int) $total : (int) Cache::get($key, 0);
    }

    /**
     * Run $callback holding a lock on every counter it changes, taken in a fixed order (per
     * subject: requests, tokens per minute, tokens per day, cost; then the global cost, which is
     * kept only while global_cost_per_day is set), so two
     * calls never wait on each other's locks. On the file, database, and array stores an
     * increment is a read followed by a write, and parallel requests lose each other's counts
     * without this. Redis and Memcached increment atomically and every increment returns its own
     * total, so there the callback runs without locks.
     *
     * A lock not acquired within lock_timeout_seconds: with $mayRefuse and fail_closed_on_lock,
     * the callback does not run and the window is returned, so the call is refused with no
     * counter changed; otherwise the callback runs anyway and a warning says so.
     *
     * Settling, releasing, and recording usage pass $timeout (settle_lock_timeout_seconds) and
     * $context, which a warning names instead of any key: a reservation is named by the first four
     * characters of its id, and the subject never.
     *
     * @param  array<string, string>  $counters  window name => counter key, in lock order
     * @return string|null null once $callback has run; otherwise the window whose lock was not acquired
     */
    private function locked(array $counters, bool $mayRefuse, Closure $callback, ?float $timeout = null, ?string $context = null): ?string
    {
        $store = Cache::getStore();

        if ($counters === [] || $store instanceof RedisStore || $store instanceof MemcachedStore) {
            $callback();

            return null;
        }

        if (! $store instanceof LockProvider) {
            $this->warnNoLocks();

            $callback();

            return null;
        }

        $this->warnAboutLockStore();

        $timeout ??= $this->admissionTimeout();
        $held = [];

        try {
            foreach ($counters as $window => $key) {
                $lock = Cache::lock(self::LOCK_PREFIX.$key, self::LOCK_TTL);

                if ($this->acquire($lock, $timeout)) {
                    $held[] = $lock;

                    continue;
                }

                if ($mayRefuse && (bool) ($this->option('fail_closed_on_lock') ?? true)) {
                    Log::warning("AI Guard: the budget lock for {$window} was not acquired within {$timeout}s, so the call was refused and no counter changed (llm_guard.budgets.fail_closed_on_lock).");

                    return $window;
                }

                Log::warning($context === null
                    ? "AI Guard: the budget lock for {$window} was not acquired within {$timeout}s, so the counters were changed without it and may undercount."
                    : "AI Guard: the budget lock for {$window} was not acquired within {$timeout}s while {$context}, so {$window} and the counters after it were changed without their locks and may be off.");

                break;
            }

            $callback();

            return null;
        } finally {
            foreach (array_reverse($held) as $lock) {
                $lock->release();
            }
        }
    }

    /**
     * Try for the lock until the timeout, on the real clock: the application clock can be
     * frozen or moved (tests, Carbon::setTestNow()), and Lock::block() waits on it in whole
     * seconds with 250 ms naps.
     */
    private function acquire(Lock $lock, float $timeout): bool
    {
        $deadline = microtime(true) + $timeout;

        while (true) {
            try {
                if ($lock->get()) {
                    return true;
                }
            } catch (\Throwable) {
                // The file store can fail to open a lock file another process is deleting: try again
            }

            if (microtime(true) >= $deadline) {
                return false;
            }

            usleep(random_int(1_000, 5_000));
        }
    }

    /**
     * Store a reservation in the cache, where record() and releaseReservation() find it by id
     * from any process, and add it to the subject's list of open reservations. It expires after
     * reservation_ttl_seconds; an expired reservation is never settled, so its estimate stays
     * counted as spent.
     *
     * @param  array<string, string>  $keys  cap name => the spend counter it was added to
     */
    private function open(string $subject, string $tier, int $micro, int $tokens, array $keys): string
    {
        $id = bin2hex(random_bytes(8));
        $ttl = $this->reservationTtl();
        $expiresAt = $this->now() + $ttl;

        Cache::put(self::RESERVATION_PREFIX.$id, [
            'subject' => $subject,
            'tier' => $tier,
            'micro' => $micro,
            'tokens' => $tokens,
            'keys' => $keys,
            'expires_at' => $expiresAt,
        ], $ttl);

        $list = $this->listKey($subject, $tier);
        $this->exclusively($list, function () use ($list, $id, $expiresAt, $ttl): void {
            Cache::put($list, [...$this->openList($list), [$id, $expiresAt]], $ttl);
        }, $this->admissionTimeout(), 'the open-reservation list, opening reservation '.self::idPrefix($id));

        return $id;
    }

    /**
     * Take an open reservation by id, so it is settled or released exactly once: it is read and
     * deleted under its own lock. Null when it is not open (settled, released, expired, unknown).
     *
     * @return array{subject: string, tier: string, micro: int, tokens: int, keys: array<string, string>, expires_at: int, id: string}|null
     */
    private function take(string $id): ?array
    {
        if (preg_match('/^[0-9a-f]{16}$/', $id) !== 1) {
            return null;
        }

        $reservation = $this->pull($id);

        if ($reservation !== null) {
            $list = $this->listKey($reservation['subject'], $reservation['tier']);
            $this->exclusively($list, fn () => $this->writeList($list, array_values(array_filter(
                $this->openList($list),
                fn (array $entry) => $entry[0] !== $id
            ))), $this->settleTimeout(), 'the open-reservation list, closing reservation '.self::idPrefix($id));
        }

        return $reservation !== null && $reservation['expires_at'] > $this->now() ? $reservation : null;
    }

    /**
     * The subject's only open reservation for this tier, taken. With none, or with two or more
     * (overlapping calls), nothing is taken: which call this usage belongs to is not guessed.
     *
     * @return array{subject: string, tier: string, micro: int, tokens: int, keys: array<string, string>, expires_at: int, id: string}|null
     */
    private function takeOnlyOpen(string $subject, string $tier): ?array
    {
        $list = $this->listKey($subject, $tier);

        [$reservation, $open] = $this->exclusively($list, function () use ($list): array {
            $entries = array_values(array_filter(
                $this->openList($list),
                fn (array $entry) => Cache::has(self::RESERVATION_PREFIX.$entry[0])
            ));

            if (count($entries) !== 1) {
                $this->writeList($list, $entries);

                return [null, count($entries)];
            }

            $this->writeList($list, []);

            return [$this->pull($entries[0][0]), 1];
        }, $this->settleTimeout(), 'the open-reservation list, recording usage without a reservation id');

        if ($open > 1) {
            Log::warning("AI Guard: usage recorded without a reservation id while {$open} reservations are open for this user; the reservations were left in place.");
        }

        return $reservation !== null && $reservation['expires_at'] > $this->now() ? $reservation : null;
    }

    /**
     * Read and delete a stored reservation under its lock, so two callers never both get it.
     *
     * @return array{subject: string, tier: string, micro: int, tokens: int, keys: array<string, string>, expires_at: int, id: string}|null
     */
    private function pull(string $id): ?array
    {
        $key = self::RESERVATION_PREFIX.$id;

        $value = $this->exclusively($key, function () use ($key): mixed {
            $value = Cache::get($key);

            if ($value !== null) {
                Cache::forget($key);
            }

            return $value;
        }, $this->settleTimeout(), 'the entry of reservation '.self::idPrefix($id));

        if (! is_array($value)
            || ! is_string($value['subject'] ?? null) || ! is_string($value['tier'] ?? null)
            || ! is_int($value['micro'] ?? null) || ! is_int($value['tokens'] ?? null)
            || ! is_array($value['keys'] ?? null) || ! is_int($value['expires_at'] ?? null)) {
            return null;
        }

        return [
            'subject' => $value['subject'],
            'tier' => $value['tier'],
            'micro' => $value['micro'],
            'tokens' => $value['tokens'],
            'keys' => $value['keys'],
            'expires_at' => $value['expires_at'],
            'id' => $id,
        ];
    }

    /**
     * The subject's list of open reservations, [id, expires_at] each, without expired entries.
     *
     * @return array<int, array{0: string, 1: int}>
     */
    private function openList(string $list): array
    {
        $entries = Cache::get($list);
        $now = $this->now();

        return is_array($entries)
            ? array_values(array_filter($entries, fn ($entry) => is_array($entry) && is_string($entry[0] ?? null) && is_int($entry[1] ?? null) && $entry[1] > $now))
            : [];
    }

    /**
     * @param  array<int, array{0: string, 1: int}>  $entries
     */
    private function writeList(string $list, array $entries): void
    {
        $entries === [] ? Cache::forget($list) : Cache::put($list, $entries, $this->reservationTtl());
    }

    private function listKey(string $subject, string $tier): string
    {
        return self::RESERVATION_LIST_PREFIX.$tier.':'.sha1($subject);
    }

    private function reservationTtl(): int
    {
        return max(1, (int) ($this->option('reservation_ttl_seconds') ?? 900));
    }

    /**
     * Run $callback holding the lock on one cache entry that is read and written back (a
     * reservation, or a subject's list of them). No store changes such an entry atomically, so
     * unlike a counter it is locked on Redis and Memcached too. A lock not acquired within
     * $timeout runs the callback anyway, with a warning naming $what (never a key, an id in
     * full, or a subject): the calls involved have already been admitted.
     */
    private function exclusively(string $key, Closure $callback, float $timeout, string $what): mixed
    {
        if (! Cache::getStore() instanceof LockProvider) {
            $this->warnNoLocks();

            return $callback();
        }

        $lock = Cache::lock(self::LOCK_PREFIX.$key, self::LOCK_TTL);
        $held = $this->acquire($lock, $timeout);

        if (! $held) {
            Log::warning("AI Guard: the budget lock on {$what} was not acquired within {$timeout}s, so it was changed without the lock and may be off.");
        }

        try {
            return $callback();
        } finally {
            if ($held) {
                $lock->release();
            }
        }
    }

    /**
     * How long a call being admitted waits for a lock (lock_timeout_seconds).
     */
    private function admissionTimeout(): float
    {
        return max(0.0, (float) ($this->option('lock_timeout_seconds') ?? 2));
    }

    /**
     * How long settling, releasing, or recording waits for a lock (settle_lock_timeout_seconds).
     * The call has already happened, so it is never refused; the lock is given up only after
     * this longer wait.
     */
    private function settleTimeout(): float
    {
        return max(0.0, (float) ($this->option('settle_lock_timeout_seconds') ?? 10));
    }

    /**
     * A reservation as a log may name it: the first four characters of its id.
     */
    private static function idPrefix(string $id): string
    {
        return substr($id, 0, 4).'...';
    }

    /**
     * Budgets on a store without atomic counters take a cache lock per counter, and a lock that
     * times out refuses the call (fail_closed_on_lock). Said in the log the first time an instance
     * locks a counter, at most once an hour per store: a marker in that store decides. Only a call
     * that uses budgets pays for the check (4.0.0 made it at boot, so under PHP-FPM on every
     * request of the app). llm_guard.budgets.warn_on_lock_store false turns it off.
     *
     * Never on the array store: it lives in one process, so no other request holds its locks,
     * and it is the store test suites run on, where a warning in the middle of a request would
     * fail an app's own test that checks nothing was logged.
     */
    private function warnAboutLockStore(): void
    {
        if ($this->checkedLockStore) {
            return;
        }

        $this->checkedLockStore = true;

        try {
            $store = Cache::getStore();

            if (! (bool) ($this->option('warn_on_lock_store') ?? true) || $store instanceof RedisStore || $store instanceof MemcachedStore || $store instanceof ArrayStore) {
                return;
            }

            // Only the check that adds the marker logs; the others in the next hour find it there
            if (! Cache::add(self::STORE_WARNING_MARKER, true, 3600)) {
                return;
            }

            $name = (string) config('cache.default');
            Log::warning("AI Guard: budgets are enabled on the '{$name}' cache store, which takes a lock per counter. Under load, calls can be refused when a lock times out. Use Redis or Memcached for busy applications (see the README, Budgets section).");
        } catch (Throwable) {
            // A check that cannot run must not stop the call
        }
    }

    private function warnNoLocks(): void
    {
        if (! $this->warnedNoLocks) {
            $this->warnedNoLocks = true;
            Log::warning('AI Guard: the cache store has no locks, so budget counters are raised without them and parallel requests can pass a limit. Use Redis, Memcached, or a store with locks.');
        }
    }

    // USD to whole micro-dollars, the unit the spend counters hold (capped far beyond any real cap)
    private function micro(float $usd): int
    {
        return (int) round(min(max(0.0, $usd), 1e9) * self::MICRO);
    }

    private function secondsToNextMinute(): int
    {
        return 60 - ($this->now() % 60);
    }

    private function secondsToMidnight(): int
    {
        return 86400 - ($this->now() % 86400);
    }

    private function option(string $key): mixed
    {
        return $this->config['llm_guard']['budgets'][$key] ?? null;
    }
}

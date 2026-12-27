<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use JayAnta\AiGuard\Services\TokenBudget;
use JayAnta\AiGuard\Tests\Support\SpawnsBudgetWorkers;
use JayAnta\AiGuard\Tests\TestCase;
use PHPUnit\Framework\Attributes\Group;

/**
 * Settling or releasing a reservation waited for its locks only lock_timeout_seconds (2), as
 * long as a call being admitted, and then changed the entry or counter without the lock, which
 * can lose an update on the money path. It now waits settle_lock_timeout_seconds (10) first,
 * and the warning for the lock-free fallback names the reservation by the first four characters
 * of its id only, and never the subject. A settle is never refused: the call has happened.
 *
 * Prices are the shipped default: the call reserves 1000 in + 300 out = $0.0075 and really
 * costs 1000 in + 200 out = $0.0060. Locks are held by a second PHP process on a shared file store.
 */
class BudgetSettlementLockTest extends TestCase
{
    use SpawnsBudgetWorkers;

    private const USER = 'user:42';

    private const RESERVED = 7_500;   // micro-dollars

    private const ACTUAL = 6_000;

    protected function setUp(): void
    {
        parent::setUp();

        $this->requireProcOpen();
        $this->useSharedFileStore();
    }

    private function budget(float $settleTimeout): TokenBudget
    {
        config()->set('ai-guard.llm_guard.budgets', array_replace(config('ai-guard.llm_guard.budgets'), [
            'default_max_tokens' => 300,
            'prices' => ['default' => ['input' => 3.00, 'output' => 15.00]],
            'global_cost_per_day' => null,
            'tiers' => ['default' => ['requests_per_minute' => null, 'tokens_per_minute' => null, 'tokens_per_day' => null, 'cost_per_day' => 5.00]],
            'lock_timeout_seconds' => 0.3,
            'settle_lock_timeout_seconds' => $settleTimeout,
        ]));
        $this->refreshAiGuard();

        return app(TokenBudget::class);
    }

    private function reserve(TokenBudget $budget): string
    {
        $id = $budget->consumeCall(self::USER, 1000, 'default', 300)->reservationId();
        $this->assertNotNull($id);
        $this->assertSame(self::RESERVED, $this->spent());

        return $id;
    }

    private function spent(): int
    {
        return (int) Cache::get('ai-guard:budget:default:'.sha1(self::USER).':cpd:'.now()->utc()->format('Ymd'), 0);
    }

    private function entryLock(string $id): string
    {
        return 'ai-guard:budget-lock:ai-guard:reservation:'.$id;
    }

    private function spendCounterLock(): string
    {
        return 'ai-guard:budget-lock:ai-guard:budget:default:'.sha1(self::USER).':cpd:'.now()->utc()->format('Ymd');
    }

    private function assertNoFallbackWarning(): void
    {
        Log::shouldNotHaveReceived('warning', [\Mockery::on(fn ($message) => str_contains((string) $message, 'was not acquired'))]);
    }

    /**
     * Regression for Settle lock timeout (a lock held past lock_timeout_seconds but not past
     * settle_lock_timeout_seconds: the settle waits for it and settles under the lock)
     */
    public function test_a_settle_waits_past_the_admission_timeout_and_settles_under_the_lock(): void
    {
        $budget = $this->budget(5.0);
        $id = $this->reserve($budget);

        $release = $this->holdLockInAnotherProcess($this->entryLock($id), 1.5);
        Log::spy();

        try {
            $started = microtime(true);
            $budget->record(self::USER, 1000, 200, null, 'default', 1000, $id);
            $waited = microtime(true) - $started;
        } finally {
            $release();
        }

        $this->assertGreaterThan(0.8, $waited, 'it waited well past lock_timeout_seconds (0.3 s) for the lock');
        $this->assertLessThan(5.0, $waited, 'it got the lock before settle_lock_timeout_seconds');
        $this->assertSame(self::ACTUAL, $this->spent());
        $this->assertNoFallbackWarning();
    }

    /**
     * On a Redis server too: no store changes a reservation atomically, so a settle waits for a
     * lock another process holds on it (the spend counters themselves take no lock there)
     */
    #[Group('redis')]
    public function test_on_redis_a_settle_waits_for_the_reservation_lock_another_process_holds(): void
    {
        $this->useSharedRedisStore();
        $budget = $this->budget(5.0);
        $id = $this->reserve($budget);

        $release = $this->holdLockInAnotherProcess($this->entryLock($id), 1.5);
        Log::spy();

        try {
            $started = microtime(true);
            $budget->record(self::USER, 1000, 200, null, 'default', 1000, $id);
            $waited = microtime(true) - $started;
        } finally {
            $release();
        }

        $this->assertGreaterThan(0.8, $waited, 'it waited for the lock');
        $this->assertLessThan(5.0, $waited, 'it got the lock before settle_lock_timeout_seconds');
        $this->assertSame(self::ACTUAL, $this->spent());
        $this->assertNoFallbackWarning();
    }

    /**
     * Regression for Settle lock timeout (the same for a release, waiting on the spend counter's lock)
     */
    public function test_a_release_waits_for_the_spend_counter_lock(): void
    {
        $budget = $this->budget(5.0);
        $id = $this->reserve($budget);

        $release = $this->holdLockInAnotherProcess($this->spendCounterLock(), 1.5);
        Log::spy();

        try {
            $started = microtime(true);
            $budget->releaseReservation($id);
            $waited = microtime(true) - $started;
        } finally {
            $release();
        }

        $this->assertGreaterThan(0.8, $waited);
        $this->assertSame(0, $this->spent());
        $this->assertNoFallbackWarning();
    }

    /**
     * Regression for Settle lock timeout (a lock held past settle_lock_timeout_seconds: the settle
     * goes ahead without it, with one warning that names the id's first four characters only)
     */
    public function test_a_lock_held_past_the_settle_timeout_settles_without_it_and_warns_once(): void
    {
        $budget = $this->budget(0.5);
        $id = $this->reserve($budget);

        $release = $this->holdLockInAnotherProcess($this->entryLock($id));
        Log::spy();

        try {
            $started = microtime(true);
            $budget->record(self::USER, 1000, 200, null, 'default', 1000, $id);
            $waited = microtime(true) - $started;
        } finally {
            $release();
        }

        $this->assertGreaterThanOrEqual(0.5, $waited, 'it waited the whole settle timeout first');
        $this->assertSame(self::ACTUAL, $this->spent(), 'the settle was not refused');

        $prefix = substr($id, 0, 4).'...';
        Log::shouldHaveReceived('warning')
            ->withArgs(fn ($message) => str_contains((string) $message, 'was not acquired within 0.5s')
                && str_contains((string) $message, "reservation {$prefix}")
                && ! str_contains((string) $message, $id)
                && ! str_contains((string) $message, self::USER)
                && ! str_contains((string) $message, sha1(self::USER)))
            ->once();
        Log::shouldHaveReceived('warning')->withArgs(fn ($message) => str_contains((string) $message, 'was not acquired'))->once();
    }
}

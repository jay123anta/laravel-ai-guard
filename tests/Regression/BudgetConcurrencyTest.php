<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\RedisStore;
use Illuminate\Contracts\Cache\Store;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Services\TokenBudget;
use JayAnta\AiGuard\Tests\Support\SpawnsBudgetWorkers;
use JayAnta\AiGuard\Tests\TestCase;
use Mockery;
use PHPUnit\Framework\Attributes\Group;

/**
 * Rate and token windows were checked with Cache::add() and Cache::increment(). On the file store
 * (Laravel 10's default), the database store, and the array store, an increment is a read
 * followed by a write, so parallel requests lose each other's counts and all pass: the audit
 * measured 86 calls admitted against a limit of 20. Every counter is now checked and raised
 * under a cache lock, except on Redis and Memcached, whose increments are atomic.
 */
class BudgetConcurrencyTest extends TestCase
{
    use SpawnsBudgetWorkers;

    // Only the rate limit is enforced: the other windows are counted but never refuse
    private const RPM_ONLY = [
        'tiers' => ['default' => ['requests_per_minute' => 20, 'tokens_per_minute' => null, 'tokens_per_day' => null, 'cost_per_day' => null]],
        'global_cost_per_day' => null,
    ];

    private function budget(array $budgets): TokenBudget
    {
        config()->set('ai-guard.llm_guard.budgets', array_replace(config('ai-guard.llm_guard.budgets'), $budgets));
        $this->refreshAiGuard();

        return app(TokenBudget::class);
    }

    private function rpmLock(string $subject): string
    {
        return 'ai-guard:budget-lock:ai-guard:budget:default:'.sha1($subject).':rpm:'.intdiv(now()->getTimestamp(), 60);
    }

    /**
     * Regression for AG-04 (positive control: one process on the file store admits exactly the limit)
     */
    public function test_sequential_calls_on_the_file_store_admit_exactly_the_limit(): void
    {
        $this->useSharedFileStore();
        $budget = $this->budget(self::RPM_ONLY);

        $allowed = 0;
        for ($i = 0; $i < 80; $i++) {
            $allowed += $budget->consume('user:1', 10)->allowed ? 1 : 0;
        }

        $this->assertSame(20, $allowed);
        $this->assertSame(20, $budget->usage('user:1')['requests_per_minute']['used']);
    }

    /**
     * Regression for AG-04 (8 processes × 10 calls on the shared file store admit exactly 20)
     */
    #[Group('concurrency')]
    public function test_parallel_processes_on_the_file_store_admit_exactly_the_limit(): void
    {
        $this->requireProcOpen();
        $this->useSharedFileStore();

        $jobs = array_fill(0, 8, ['mode' => 'consume', 'subject' => 'user:1', 'input_tokens' => 10, 'calls' => 10]);
        $reports = $this->runBudgetWorkers($jobs, self::RPM_ONLY);

        $allowed = array_sum(array_column($reports, 'allowed'));
        $this->assertSame(20, $allowed, 'admitted across all workers: '.json_encode($reports));

        // Every admitted call counted once, and no refused call left a count behind
        $budget = $this->budget(self::RPM_ONLY);
        $this->assertSame(20, $budget->usage('user:1')['requests_per_minute']['used']);
        $this->assertSame(200, $budget->usage('user:1')['tokens_per_minute']['used']);
    }

    /**
     * The same on a Redis server: there each counter is raised with one atomic increment and
     * checked against the total it returns, with no counter lock
     */
    #[Group('redis')]
    public function test_parallel_processes_on_redis_admit_exactly_the_limit(): void
    {
        $this->requireProcOpen();
        $this->useSharedRedisStore();

        $jobs = array_fill(0, 8, ['mode' => 'consume', 'subject' => 'user:1', 'input_tokens' => 10, 'calls' => 10]);
        $reports = $this->runBudgetWorkers($jobs, self::RPM_ONLY);

        $allowed = array_sum(array_column($reports, 'allowed'));
        $this->assertSame(20, $allowed, 'admitted across all workers: '.json_encode($reports));

        // Every admitted call counted once, and no refused call left a count behind
        $budget = $this->budget(self::RPM_ONLY);
        $this->assertInstanceOf(RedisStore::class, Cache::getStore());
        $this->assertSame(20, $budget->usage('user:1')['requests_per_minute']['used']);
        $this->assertSame(200, $budget->usage('user:1')['tokens_per_minute']['used']);
        $this->assertStringNotContainsString('budget lock', $this->workerLog());
        $this->assertStringNotContainsString('takes a lock per counter', $this->workerLog());
    }

    /**
     * On Redis a call takes no counter lock, so a lock another process holds on its counter
     * neither delays nor refuses it. On a lock-based store the same lock refuses it (next test).
     */
    #[Group('redis')]
    public function test_on_redis_a_held_counter_lock_neither_delays_nor_refuses_the_call(): void
    {
        $this->requireProcOpen();
        $this->useSharedRedisStore();
        $budget = $this->budget([...self::RPM_ONLY, 'lock_timeout_seconds' => 2]);

        $release = $this->holdLockInAnotherProcess($this->rpmLock('user:1'));

        try {
            // Positive control: the lock is held, on the server this test reads
            $this->assertFalse(Cache::lock($this->rpmLock('user:1'), 10)->get());

            $started = microtime(true);
            $decision = $budget->consume('user:1', 10);
            $waited = microtime(true) - $started;
        } finally {
            $release();
        }

        $this->assertTrue($decision->allowed);
        $this->assertLessThan(1.0, $waited, 'it did not wait for the lock (lock_timeout_seconds is 2)');
        $this->assertSame(1, $budget->usage('user:1')['requests_per_minute']['used']);
    }

    /**
     * Regression for AG-04 (a lock held by another process: the call is refused, logged, and changes no counter)
     */
    #[Group('concurrency')]
    public function test_a_lock_held_by_another_process_refuses_the_call_and_changes_nothing(): void
    {
        $this->requireProcOpen();
        $this->useSharedFileStore();
        $budget = $this->budget([...self::RPM_ONLY, 'lock_timeout_seconds' => 0.3]);

        $this->assertTrue($budget->consume('user:1', 10)->allowed);
        $before = $budget->usage('user:1');

        $release = $this->holdLockInAnotherProcess($this->rpmLock('user:1'));
        Log::spy();

        try {
            $started = microtime(true);
            $decision = $budget->consume('user:1', 10);
            $waited = microtime(true) - $started;
        } finally {
            $release();
        }

        $this->assertFalse($decision->allowed);
        $this->assertSame('requests_per_minute', $decision->limit);
        $this->assertSame(429, $decision->httpStatus());
        $this->assertSame(1, $decision->retryAfter);
        $this->assertGreaterThanOrEqual(0.3, $waited, 'it waited for the lock before refusing');
        $this->assertSame($before, $budget->usage('user:1'));

        Log::shouldHaveReceived('warning')
            ->withArgs(fn ($message) => str_contains($message, 'the budget lock for requests_per_minute was not acquired') && ! str_contains($message, 'user:1'))
            ->once();

        // Positive control: released, the next call is counted again
        $this->assertTrue($budget->consume('user:1', 10)->allowed);
        $this->assertSame(2, $budget->usage('user:1')['requests_per_minute']['used']);
    }

    /**
     * Regression for AG-04 (the same refusal without a second process: a lock held by another owner)
     */
    public function test_a_held_lock_refuses_the_call_like_a_rate_limit(): void
    {
        $budget = $this->budget([...self::RPM_ONLY, 'lock_timeout_seconds' => 0.1]);
        $this->freezeTime();
        Route::post('/chat', fn () => response('ok'))->middleware('ai-guard.llm');

        // Positive control: the route admits a call
        $this->postJson('/chat', ['message' => 'hello'])->assertOk();
        $before = $budget->usage('ip:127.0.0.1');

        $holder = Cache::lock($this->rpmLock('ip:127.0.0.1'), 10);
        $this->assertTrue($holder->get());
        Log::spy();

        $response = $this->postJson('/chat', ['message' => 'hello']);

        $response->assertStatus(429)->assertJson(['error' => 'Too many requests', 'limit' => 'requests_per_minute', 'retry_after' => 1]);
        $this->assertSame('1', $response->headers->get('Retry-After'));
        $this->assertSame($before, $budget->usage('ip:127.0.0.1'));
        Log::shouldHaveReceived('warning')->withArgs(fn ($message) => str_contains($message, 'budget lock for requests_per_minute'))->once();

        $holder->release();
        $this->postJson('/chat', ['message' => 'hello'])->assertOk();
    }

    /**
     * Regression for AG-04 (fail_closed_on_lock = false: the call is let through and counted once, with a warning)
     */
    public function test_fail_open_on_lock_admits_and_counts_the_call(): void
    {
        $budget = $this->budget([...self::RPM_ONLY, 'lock_timeout_seconds' => 0.05, 'fail_closed_on_lock' => false]);
        $this->freezeTime();

        $holder = Cache::lock($this->rpmLock('user:1'), 10);
        $this->assertTrue($holder->get());
        Log::spy();

        $this->assertTrue($budget->consume('user:1', 10)->allowed);
        $this->assertSame(1, $budget->usage('user:1')['requests_per_minute']['used']);
        Log::shouldHaveReceived('warning')->withArgs(fn ($message) => str_contains($message, 'changed without it'))->once();

        $holder->release();
    }

    /**
     * Regression for AG-04 (a refused call puts back every count it raised, cost reservations included)
     */
    public function test_a_refused_call_changes_no_counter(): void
    {
        $budget = $this->budget([
            'tiers' => ['default' => ['requests_per_minute' => 2, 'tokens_per_minute' => 1000, 'tokens_per_day' => 5000, 'cost_per_day' => 1.00]],
            'global_cost_per_day' => 2.00,
        ]);
        $this->freezeTime();
        $global = fn () => (int) Cache::get('ai-guard:budget:global:cpd:'.now()->utc()->format('Ymd'), 0);

        $this->assertTrue($budget->consume('user:1', 100)->allowed);
        $this->assertTrue($budget->consume('user:1', 100)->allowed);
        $usage = $budget->usage('user:1');
        $spent = $global();
        $this->assertSame(2, $usage['requests_per_minute']['used']);
        $this->assertGreaterThan(0, $spent, 'the admitted calls reserved their cost');

        // Refused on the request window, the token window, and the cost cap in turn
        $this->assertSame('requests_per_minute', $budget->consume('user:1', 100)->limit);
        $this->assertSame($usage, $budget->usage('user:1'));
        $this->assertSame($spent, $global());

        $other = $this->budget([
            'tiers' => ['default' => ['requests_per_minute' => 10, 'tokens_per_minute' => 50, 'tokens_per_day' => null, 'cost_per_day' => 0.000001]],
            'global_cost_per_day' => null,
        ]);
        $this->assertSame('tokens_per_minute', $other->consume('user:2', 500)->limit);
        $this->assertSame('cost_per_day', $other->consume('user:2', 10)->limit);
        $this->assertSame(0, $other->usage('user:2')['requests_per_minute']['used']);
        $this->assertSame(0, $other->usage('user:2')['tokens_per_minute']['used']);
        $this->assertSame(0.0, $other->usage('user:2')['cost_per_day']['used']);
    }

    /**
     * Regression for AG-04 (lock path: on a store without atomic increments, every counter is locked)
     */
    public function test_stores_without_atomic_increments_lock_every_counter(): void
    {
        // The call and the read after it must land in one minute's window
        $this->freezeTime();

        $locked = [];
        $store = Mockery::mock(ArrayStore::class)->makePartial();
        $store->shouldReceive('lock')
            ->withArgs(function (string $name) use (&$locked) {
                $locked[] = $name;

                return true;
            })
            ->passthru();
        $this->useStore($store);
        $budget = $this->budget(self::RPM_ONLY);

        $this->assertTrue($budget->consume('user:1', 10)->allowed);

        // requests_per_minute, tokens_per_minute, tokens_per_day: no cost cap is set here
        $this->assertCount(3, $locked);
        $this->assertStringStartsWith('ai-guard:budget-lock:', $locked[0]);
        $this->assertStringContainsString(':rpm:', $locked[0]);
        $this->assertSame(1, $budget->usage('user:1')['requests_per_minute']['used']);
    }

    /**
     * Regression for AG-04 (fast path: Redis increments atomically, so no lock is taken and the limit still holds)
     */
    public function test_redis_takes_the_atomic_path_without_locks(): void
    {
        // All 30 calls and the read after them must land in one minute's window
        $this->freezeTime();

        // A Redis store as far as TokenBudget can tell (it checks the store's class), kept in memory
        $memory = new ArrayStore;
        $increments = 0;
        $store = Mockery::mock(RedisStore::class);
        foreach (['get', 'put', 'decrement', 'forget'] as $method) {
            $store->shouldReceive($method)->andReturnUsing(fn (...$arguments) => $memory->{$method}(...$arguments));
        }
        $store->shouldReceive('add')->andReturnUsing(
            fn ($key, $value, $seconds) => $memory->get($key) === null && $memory->put($key, $value, $seconds)
        );
        $store->shouldReceive('increment')->andReturnUsing(function (...$arguments) use ($memory, &$increments) {
            $increments++;

            return $memory->increment(...$arguments);
        });
        $store->shouldNotReceive('lock');
        $this->useStore($store);
        $budget = $this->budget(self::RPM_ONLY);

        $allowed = 0;
        for ($i = 0; $i < 30; $i++) {
            $allowed += $budget->consume('user:1', 10)->allowed ? 1 : 0;
        }

        $this->assertSame(20, $allowed);
        $this->assertSame(20, $budget->usage('user:1')['requests_per_minute']['used']);
        $this->assertGreaterThan(0, $increments, 'positive control: the fake Redis store did the counting');
    }

    private function useStore(Store $store): void
    {
        Cache::extend('under-test', fn () => Cache::repository($store));
        config()->set('cache.stores.under-test', ['driver' => 'under-test']);
        config()->set('cache.default', 'under-test');
        $this->app['cache']->forgetDriver('under-test');
    }
}

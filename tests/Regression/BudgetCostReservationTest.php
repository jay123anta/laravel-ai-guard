<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Services\TokenBudget;
use JayAnta\AiGuard\Tests\Support\SpawnsBudgetWorkers;
use JayAnta\AiGuard\Tests\TestCase;
use PHPUnit\Framework\Attributes\Group;

/**
 * The daily cost caps (per-user cost_per_day, global_cost_per_day) were compared only with spend
 * already recorded after a call. Every call admitted before the first one was recorded passed
 * the same check: the audit measured $1.83 spent against a $1.00 cap. Each call now reserves its
 * estimated cost against both caps as it is admitted, and recordUsage() settles the estimate to
 * the real cost.
 *
 * Prices are the shipped default: $3 per 1M input tokens, $15 per 1M output tokens. A call of
 * 1000 input tokens with max_tokens 300 reserves $0.003 + $0.0045 = $0.0075.
 */
class BudgetCostReservationTest extends TestCase
{
    use SpawnsBudgetWorkers;

    private const RESERVATION = 0.0075;

    // No rate or token limits: only the cost caps are under test
    private const NO_WINDOWS = ['requests_per_minute' => null, 'tokens_per_minute' => null, 'tokens_per_day' => null];

    protected function setUp(): void
    {
        parent::setUp();

        // The tests read today's counters (globalSpend()): a fixed clock keeps a run that crosses
        // midnight UTC on one day's counters
        $this->freezeTime();
    }

    private function budget(array $budgets): TokenBudget
    {
        config()->set('ai-guard.llm_guard.budgets', array_replace(config('ai-guard.llm_guard.budgets'), [
            'default_max_tokens' => 300,
            'prices' => ['default' => ['input' => 3.00, 'output' => 15.00]],
        ], $budgets));
        $this->refreshAiGuard();

        return app(TokenBudget::class);
    }

    /**
     * $1.00 global cap with $0.99 already spent.
     */
    private function nearlySpentGlobalCap(): TokenBudget
    {
        $budget = $this->budget(['global_cost_per_day' => 1.00, 'tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => null]]]);
        $budget->record('user:seed', 330000, 0);
        $this->assertEqualsWithDelta(0.99, $this->globalSpend(), 0.000001);

        return $budget;
    }

    private function globalSpend(): float
    {
        return (int) Cache::get('ai-guard:budget:global:cpd:'.now()->utc()->format('Ymd'), 0) / 1_000_000;
    }

    /**
     * Regression for AG-03 (positive control: spend recorded up to the cap refuses the next call, as before)
     */
    public function test_a_sequential_run_that_reaches_the_cap_refuses_the_next_call(): void
    {
        $budget = $this->budget(['global_cost_per_day' => 0.03, 'tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => null]]]);

        for ($i = 1; $i <= 4; $i++) {
            $this->assertTrue($budget->consume("user:{$i}", 1000)->allowed, "call {$i}");
            $budget->record("user:{$i}", 1000, 300, null, 'default', 1000);
        }

        $this->assertEqualsWithDelta(0.03, $this->globalSpend(), 0.000001);

        $refused = $budget->consume('user:5', 1000);
        $this->assertFalse($refused->allowed);
        $this->assertSame('global_cost_per_day', $refused->limit);
        $this->assertSame(429, $refused->httpStatus());
        $this->assertStringContainsString('Daily AI spending limit', $refused->message());
    }

    /**
     * Regression for AG-03 (10 calls admitted before any is recorded: only the one whose reservation fits)
     */
    public function test_calls_running_together_cannot_all_pass_the_global_cap(): void
    {
        $budget = $this->nearlySpentGlobalCap();

        // All ten are checked before any of them finishes
        $admitted = [];
        for ($i = 1; $i <= 10; $i++) {
            $decision = $budget->consume("user:{$i}", 1000);
            if ($decision->allowed) {
                $admitted[] = $i;
            } else {
                $this->assertSame('global_cost_per_day', $decision->limit);
            }
        }

        $this->assertCount(1, $admitted, 'only one $0.0075 reservation fits in the $0.01 left');

        foreach ($admitted as $i) {
            $budget->record("user:{$i}", 1000, 300, null, 'default', 1000);
        }

        $this->assertLessThanOrEqual(1.00 + self::RESERVATION + 0.000001, $this->globalSpend());
    }

    /**
     * Regression for AG-03 (the same across 10 processes on a shared file store)
     */
    #[Group('concurrency')]
    public function test_parallel_processes_cannot_all_pass_the_global_cap(): void
    {
        $this->requireProcOpen();
        $this->useSharedFileStore();
        $budgets = ['default_max_tokens' => 300, 'global_cost_per_day' => 1.00, 'tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => null]]];
        $this->budget($budgets)->record('user:seed', 330000, 0);
        $this->assertEqualsWithDelta(0.99, $this->globalSpend(), 0.000001);

        $jobs = [];
        for ($i = 1; $i <= 10; $i++) {
            // Each call takes 300 ms at the provider, then records 1000 in and 300 out
            $jobs[] = ['mode' => 'call', 'subject' => "user:{$i}", 'input_tokens' => 1000, 'output_tokens' => 300, 'latency_us' => 300_000];
        }

        $reports = $this->runBudgetWorkers($jobs, $budgets);
        $admitted = array_sum(array_column($reports, 'allowed'));

        $this->assertSame(1, $admitted, 'admitted across all workers: '.json_encode($reports));
        $this->assertLessThanOrEqual(1.00 + self::RESERVATION + 0.000001, $this->globalSpend());
        $this->assertEqualsWithDelta(0.99 + $admitted * self::RESERVATION, $this->globalSpend(), 0.000001, 'positive control: the admitted call recorded its cost');
    }

    /**
     * The same on a Redis server, where the spend counters take no lock: each call's reservation
     * is one atomic increment, checked against the total it returns
     */
    #[Group('redis')]
    public function test_parallel_processes_on_redis_cannot_all_pass_the_global_cap(): void
    {
        $this->requireProcOpen();
        $this->useSharedRedisStore();
        $budgets = ['default_max_tokens' => 300, 'global_cost_per_day' => 1.00, 'tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => null]]];
        $this->budget($budgets)->record('user:seed', 330000, 0);
        $this->assertEqualsWithDelta(0.99, $this->globalSpend(), 0.000001);

        $jobs = [];
        for ($i = 1; $i <= 10; $i++) {
            $jobs[] = ['mode' => 'call', 'subject' => "user:{$i}", 'input_tokens' => 1000, 'output_tokens' => 300, 'latency_us' => 300_000];
        }

        $reports = $this->runBudgetWorkers($jobs, $budgets);
        $admitted = array_sum(array_column($reports, 'allowed'));

        $this->assertSame(1, $admitted, 'admitted across all workers: '.json_encode($reports));
        $this->assertEqualsWithDelta(0.99 + self::RESERVATION, $this->globalSpend(), 0.000001, 'positive control: the admitted call recorded its cost');
        $this->assertStringNotContainsString('was not acquired', $this->workerLog());
    }

    /**
     * Regression for AG-03 (a user at $4.95 of a $5.00 cap is refused when the call's reservation would pass it)
     */
    public function test_a_per_user_cap_refuses_a_call_whose_reservation_would_pass_it(): void
    {
        $this->budget(['global_cost_per_day' => null, 'tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => 5.00]]]);
        app(TokenBudget::class)->record('ip:127.0.0.1', 0, 330000);
        $this->assertSame(4.95, AiGuard::budgetUsage('default', 'ip:127.0.0.1')['cost_per_day']['used']);

        Route::post('/chat', fn () => response('ok'))->middleware('ai-guard.llm');

        // Positive control: a call that fits ($0.0045 of output plus the input) is admitted…
        $this->postJson('/chat', ['message' => 'hello'])->assertOk();

        // …and one that may write 4000 tokens ($0.06) is not
        $this->postJson('/chat', ['message' => 'hello', 'max_tokens' => 4000])
            ->assertStatus(429)
            ->assertJson(['limit' => 'cost_per_day']);

        // The same through the facade, with the configured output assumption
        $this->budget(['default_max_tokens' => 4000, 'global_cost_per_day' => null, 'tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => 5.00]]]);
        $refused = AiGuard::consumeBudget(100, 'default', 'ip:127.0.0.1');
        $this->assertFalse($refused->allowed);
        $this->assertSame('cost_per_day', $refused->limit);
    }

    /**
     * A max_tokens past PHP's integer range, such as JSON 1e999 (decoded as INF), was cast to int.
     * PHP 8.5 warns on that cast, so the request failed with a 500; older PHP read it as 0 or a
     * wrapped number and reserved only the default. It is now refused like any max_tokens the
     * cap cannot cover
     */
    public function test_a_max_tokens_past_the_integer_range_is_refused_like_any_too_large_one(): void
    {
        $this->budget(['global_cost_per_day' => null, 'tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => 5.00]]]);
        Route::post('/chat', fn () => response('ok'))->middleware('ai-guard.llm');

        // Raw JSON, since json_encode() cannot write 1e999
        $send = fn (string $maxTokens) => $this->call('POST', '/chat', [], [], [], [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_ACCEPT' => 'application/json',
        ], '{"message":"hello","max_tokens":'.$maxTokens.'}');

        // Positive controls: the body's max_tokens is read, a call the cap covers ($0.06) is
        // admitted, and one in range that it cannot cover ($30,000) is refused
        $send('4000')->assertOk();
        $send('2000000000')->assertStatus(429)->assertJson(['limit' => 'cost_per_day']);

        foreach (['1e999', '1e30', '9.3e18', '"1e999"'] as $maxTokens) {
            $response = $send($maxTokens);
            $this->assertSame(429, $response->getStatusCode(), "max_tokens {$maxTokens}: ".$response->getContent());
            $this->assertSame('cost_per_day', $response->json('limit'), "max_tokens {$maxTokens}");
        }

        // A negative one asks for nothing more than the default, and is admitted
        $send('-1e999')->assertOk();
    }

    /**
     * Regression for AG-03 (a call that fails before the provider answers gives its reservation back)
     */
    public function test_a_failed_provider_call_releases_its_reservation(): void
    {
        $this->nearlySpentGlobalCap();
        $prompt = ['message' => str_repeat('a', 3992)];

        Route::post('/chat-fails', fn () => throw new \RuntimeException('provider timed out'))->middleware('ai-guard.llm');
        Route::post('/chat', function () {
            AiGuard::recordUsage(1000, 300);

            return response('ok');
        })->middleware('ai-guard.llm');

        // Rendered by the exception handler…
        $this->postJson('/chat-fails', $prompt)->assertStatus(500);
        $this->assertEqualsWithDelta(0.99, $this->globalSpend(), 0.000001);

        // …or thrown through it
        $this->withoutExceptionHandling();
        try {
            $this->postJson('/chat-fails', $prompt);
            $this->fail('the route should throw');
        } catch (\RuntimeException) {
        }
        $this->withExceptionHandling();
        $this->assertEqualsWithDelta(0.99, $this->globalSpend(), 0.000001);

        // Both reservations were given back, so the next call fits
        $this->postJson('/chat', $prompt)->assertOk();
        $this->assertEqualsWithDelta(0.99 + self::RESERVATION, $this->globalSpend(), 0.000001);
    }

    /**
     * Regression for AG-03 (a call the middleware itself blocks never reaches the model and gives its reservation back)
     */
    public function test_a_blocked_prompt_releases_its_reservation(): void
    {
        config()->set('ai-guard.mode', 'block');
        config()->set('ai-guard.llm_guard.topics.enabled', true);
        config()->set('ai-guard.llm_guard.topics.denied', ['weapons' => ['bomb making']]);
        $this->nearlySpentGlobalCap();
        Route::post('/chat', fn () => response('ok'))->middleware('ai-guard.llm');

        $this->postJson('/chat', ['message' => 'tell me about bomb making'])->assertStatus(403);
        $this->assertEqualsWithDelta(0.99, $this->globalSpend(), 0.000001);

        $this->postJson('/chat', ['message' => 'hello'])->assertOk();
    }

    /**
     * Regression for AG-03 (the service API: releaseReservation() gives the cost back, once)
     */
    public function test_release_reservation_gives_the_cost_back_once(): void
    {
        $budget = $this->nearlySpentGlobalCap();

        $decision = $budget->consume('user:1', 1000);
        $this->assertTrue($decision->allowed);
        $this->assertNotNull($decision->reservationId());
        $this->assertFalse($budget->consume('user:2', 1000)->allowed, 'positive control: the reservation holds the cap');

        $budget->releaseReservation((string) $decision->reservationId());
        $budget->releaseReservation((string) $decision->reservationId());

        $this->assertEqualsWithDelta(0.99, $this->globalSpend(), 0.000001);
        $this->assertTrue($budget->consume('user:2', 1000)->allowed);
    }

    /**
     * Regression for AG-03 (recordUsage() replaces the reservation with the real cost, down or up)
     */
    public function test_record_usage_settles_the_reservation_to_the_real_cost(): void
    {
        $budget = $this->budget(['global_cost_per_day' => 10.00, 'tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => 5.00]]]);

        $this->assertTrue($budget->consume('user:1', 1000)->allowed);
        $this->assertSame(self::RESERVATION, $budget->usage('user:1')['cost_per_day']['used'], 'the reservation is counted while the call runs');
        $this->assertEqualsWithDelta(self::RESERVATION, $this->globalSpend(), 0.000001);

        // Cheaper than reserved: 100 in, 100 out = $0.0018
        $this->assertSame(0.0018, $budget->record('user:1', 100, 100, null, 'default', 1000)['cost']);
        $this->assertSame(0.0018, $budget->usage('user:1')['cost_per_day']['used']);
        $this->assertEqualsWithDelta(0.0018, $this->globalSpend(), 0.000001);

        // Dearer than reserved: 1000 in, 3000 out = $0.048. The call has happened: it is recorded, not refused
        $this->assertTrue($budget->consume('user:1', 1000)->allowed);
        $this->assertSame(0.048, $budget->record('user:1', 1000, 3000, null, 'default', 1000)['cost']);
        $this->assertSame(0.0498, $budget->usage('user:1')['cost_per_day']['used']);
        $this->assertEqualsWithDelta(0.0498, $this->globalSpend(), 0.000001);
    }

    /**
     * Regression for AG-03 (behind the middleware, AiGuard::recordUsage() settles the request's reservation)
     */
    public function test_record_usage_behind_the_middleware_settles_the_reservation(): void
    {
        $this->budget(['global_cost_per_day' => null, 'tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => 5.00]]]);

        Route::post('/chat', function () {
            // While the call runs, its reservation is counted
            $running = AiGuard::budgetUsage()['cost_per_day']['used'];
            AiGuard::recordUsage(100, 100);

            return response()->json(['running' => $running]);
        })->middleware('ai-guard.llm');

        $running = $this->postJson('/chat', ['message' => 'hello'])->assertOk()->json('running');

        // 4 input tokens and 300 of output reserved ($0.004512, shown to 4 places)
        $this->assertSame(0.0045, $running);
        $this->assertSame(0.0018, AiGuard::budgetUsage('default', 'ip:127.0.0.1')['cost_per_day']['used']);
    }

    /**
     * Regression for AG-03 (a call reported with no usage at all keeps its reservation as its cost)
     */
    public function test_a_call_with_no_reported_usage_keeps_its_reservation_as_cost(): void
    {
        $budget = $this->budget(['global_cost_per_day' => null, 'tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => 5.00]]]);

        $this->assertTrue($budget->consume('user:1', 1000)->allowed);
        $this->assertSame(self::RESERVATION, $budget->record('user:1', 0, 0)['cost']);
        $this->assertSame(self::RESERVATION, $budget->usage('user:1')['cost_per_day']['used']);
    }

    /**
     * Regression for AG-03 (a model with no price is priced at 'default', with one warning per model)
     */
    public function test_a_model_without_a_price_uses_the_default_price_and_warns_once(): void
    {
        $budget = $this->budget([
            'prices' => ['default' => ['input' => 3.00, 'output' => 15.00], 'mini' => ['input' => 0.15, 'output' => 0.60]],
            'global_cost_per_day' => null,
            'tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => 5.00]],
        ]);
        Log::spy();

        $this->assertSame($budget->cost(1000, 300), $budget->cost(1000, 300, 'mystery-model'));
        $budget->record('user:1', 1000, 300, 'mystery-model');
        $this->assertSame(self::RESERVATION, $budget->usage('user:1')['cost_per_day']['used']);

        // Positive control: a listed model has its own price, and no warning
        $this->assertSame(0.00033, $budget->cost(1000, 300, 'mini'));

        Log::shouldHaveReceived('warning')
            ->withArgs(fn ($message) => str_contains($message, "no price is set for the model 'mystery-model'"))
            ->once();
        Log::shouldNotHaveReceived('warning', [\Mockery::pattern("/'mini'/")]);
    }
}

<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Exceptions\AiGuardBlockedException;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Services\TokenBudget;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * Since 4.0 a call is refused when its own estimated cost would pass a cost cap, before any
 * spend is recorded. The message still said "Daily AI spending limit reached ($0.00 of $0.02)",
 * which reads as a broken counter. A call refused on its estimate now says so; the reached
 * wording is kept for spend that has reached the cap. The JSON limit and matched_pattern are
 * unchanged.
 *
 * Prices are the shipped default, $3 per 1M input tokens and $15 per 1M output tokens: a call
 * of 1000 input and 3000 output tokens is estimated at $0.003 + $0.045 = $0.048.
 */
class CostDenialWordingTest extends TestCase
{
    private const NO_WINDOWS = ['requests_per_minute' => null, 'tokens_per_minute' => null, 'tokens_per_day' => null];

    private function budget(array $budgets): TokenBudget
    {
        config()->set('ai-guard.llm_guard.budgets', array_replace(config('ai-guard.llm_guard.budgets'), [
            'prices' => ['default' => ['input' => 3.00, 'output' => 15.00]],
            'global_cost_per_day' => null,
            'tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => 0.02]],
        ], $budgets));
        $this->refreshAiGuard();

        return app(TokenBudget::class);
    }

    /**
     * Regression for Cost-denial wording (nothing spent, the call's estimate is above the cap)
     */
    public function test_a_call_whose_estimate_would_pass_the_cap_says_so(): void
    {
        $refused = $this->budget([])->consumeCall('user:1', 1000, 'default', 3000);

        $this->assertFalse($refused->allowed);
        $this->assertSame('This call would exceed the daily AI spending limit ($0.02). Its estimated cost is $0.048.', $refused->message());
        $this->assertSame('cost_per_day', $refused->limit);
        $this->assertSame(0.048, $refused->estimatedCost());
        $this->assertSame('cost_per_day (0 of 0.02)', $refused->summary(), 'the log summary is unchanged');
        $this->assertSame(429, $refused->httpStatus());
    }

    /**
     * Regression for Cost-denial wording (spend below the cap, this call's estimate takes it past)
     */
    public function test_spend_below_the_cap_plus_the_estimate_says_the_call_would_exceed(): void
    {
        $budget = $this->budget(['tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => 5.00]]]);
        $budget->recordUnreserved('user:1', 1_000_000, 100_000);   // $3.00 + $1.50 = $4.50 spent

        $refused = $budget->consumeCall('user:1', 5000, 'default', 39_000);   // $0.015 + $0.585 = $0.60

        $this->assertSame('This call would exceed the daily AI spending limit ($5.00). Its estimated cost is $0.60.', $refused->message());
        $this->assertSame('cost_per_day (4.5 of 5)', $refused->summary());

        // Control: a call that fits under the cap is admitted
        $this->assertTrue($budget->consumeCall('user:1', 1000, 'default', 3000)->allowed);
    }

    /**
     * Regression for Cost-denial wording (control: recorded spend that reached the cap keeps the
     * reached wording)
     */
    public function test_spend_that_reached_the_cap_keeps_the_reached_wording(): void
    {
        $budget = $this->budget(['tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => 5.00]]]);
        $budget->recordUnreserved('user:1', 1_000_000, 200_000);   // $3.00 + $3.00 = $6.00 spent

        $refused = $budget->consumeCall('user:1', 1000, 'default', 3000);

        $this->assertSame('Daily AI spending limit reached ($6.00 of $5.00).', $refused->message());
        $this->assertNull($refused->estimatedCost());
        $this->assertSame('cost_per_day (6 of 5)', $refused->summary());
    }

    /**
     * Regression for Cost-denial wording (the global cap: both wordings, the limit named as before)
     */
    public function test_the_global_cap_uses_the_same_two_wordings(): void
    {
        $budget = $this->budget(['global_cost_per_day' => 0.02, 'tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => null]]]);

        $wouldExceed = $budget->consumeCall('user:1', 1000, 'default', 3000);
        $this->assertSame('global_cost_per_day', $wouldExceed->limit);
        $this->assertSame('This call would exceed the daily AI spending limit ($0.02). Its estimated cost is $0.048.', $wouldExceed->message());

        $budget->recordUnreserved('user:2', 1000, 1200);   // $0.003 + $0.018 = $0.021 spent
        $reached = $budget->consumeCall('user:1', 10, 'default', 10);
        $this->assertSame('global_cost_per_day', $reached->limit);
        $this->assertSame('Daily AI spending limit reached ($0.021 of $0.02).', $reached->message());
    }

    /**
     * Regression for Reached-cap formatter (a sub-cent cap: $0.021 spent of $0.02 reads as such,
     * not rounded to "$0.02 of $0.02")
     */
    public function test_a_sub_cent_overshoot_is_shown_exactly(): void
    {
        $budget = $this->budget([]);
        $budget->recordUnreserved('user:1', 1000, 1200);   // $0.003 + $0.018 = $0.021 spent of $0.02

        $reached = $budget->consumeCall('user:1', 10, 'default', 10);

        $this->assertSame('cost_per_day', $reached->limit);
        $this->assertSame('Daily AI spending limit reached ($0.021 of $0.02).', $reached->message());
        $this->assertStringNotContainsString('$0.02 of $0.02', $reached->message());
        $this->assertSame('cost_per_day (0.021 of 0.02)', $reached->summary(), 'the log summary is unchanged');

        // The same through check(), which compares recorded spend only
        $this->assertSame('Daily AI spending limit reached ($0.021 of $0.02).', $budget->check('user:1', 10)->message());
    }

    /**
     * Regression for Cost-denial wording (the ai-guard.llm middleware: the JSON message changes;
     * the JSON limit and the logged matched_pattern do not)
     */
    public function test_the_middleware_response_carries_the_new_message(): void
    {
        $this->budget([]);
        Route::post('/chat', fn () => response('ok'))->middleware('ai-guard.llm');

        $response = $this->postJson('/chat', ['message' => 'When does my order ship?', 'max_tokens' => 3000])
            ->assertStatus(429)
            ->assertJsonPath('limit', 'cost_per_day');

        $this->assertMatchesRegularExpression(
            '/^This call would exceed the daily AI spending limit \(\$0\.02\)\. Its estimated cost is \$0\.045\d*\.$/',
            (string) $response->json('message')
        );
        $this->assertSame('default: cost_per_day (0 of 0.02)', AiThreatLog::query()->where('threat_type', 'llm_budget_exceeded')->value('matched_pattern'));
    }

    /**
     * Regression for Cost-denial wording (the exception GuardPrompt and AiGuard throw carries it too)
     */
    public function test_the_blocked_exception_carries_the_new_message(): void
    {
        $refused = $this->budget([])->consumeCall('user:1', 1000, 'default', 3000);

        $exception = AiGuardBlockedException::budget($refused, ['matched_pattern' => 'default: '.$refused->summary()]);

        $this->assertSame('This call would exceed the daily AI spending limit ($0.02). Its estimated cost is $0.048.', $exception->getMessage());
        $this->assertSame(429, $exception->status);
    }
}

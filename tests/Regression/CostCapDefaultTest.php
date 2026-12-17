<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Services\TokenBudget;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * The shipped config set a $5.00 cost_per_day on the default tier, so every app behind the
 * ai-guard.llm middleware had a money cap, and with 4.0's cost reservations each call held an
 * estimate against it: an app that never calls recordUsage() was refused after ~325 calls a day.
 * The money caps are now off by default; the rate windows are unchanged.
 */
class CostCapDefaultTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        Route::post('/chat', fn () => response()->json([
            'reservation' => request()->attributes->get(TokenBudget::RESERVATION_ATTRIBUTE)['reservation'] ?? null,
        ]))->middleware('ai-guard.llm');
    }

    /**
     * Only the rate windows are switched off, so the 500 calls are decided by the cost logic alone.
     */
    private function withoutRateWindows(): void
    {
        foreach (['requests_per_minute', 'tokens_per_minute', 'tokens_per_day'] as $window) {
            config()->set("ai-guard.llm_guard.budgets.tiers.default.{$window}", null);
        }
        $this->refreshAiGuard();
    }

    private function spentMicro(): array
    {
        $day = now()->utc()->format('Ymd');

        return [
            'user' => (int) Cache::get('ai-guard:budget:default:'.sha1('ip:127.0.0.1').':cpd:'.$day, 0),
            'global' => (int) Cache::get('ai-guard:budget:global:cpd:'.$day, 0),
        ];
    }

    /**
     * Regression for Cost caps off by default (shipped config: 500 calls, none recorded, all
     * admitted, no reservation made, nothing counted as spend)
     */
    public function test_by_default_no_cost_cap_refuses_or_reserves(): void
    {
        // The positive control reads the requests_per_minute window: a loop that crossed a minute
        // boundary would count only the calls after it
        $this->freezeTime();

        $this->assertNull(config('ai-guard.llm_guard.budgets.tiers.default.cost_per_day'), 'shipped default');
        $this->assertNull(config('ai-guard.llm_guard.budgets.global_cost_per_day'), 'shipped default');
        $this->assertSame(30, config('ai-guard.llm_guard.budgets.tiers.default.requests_per_minute'), 'the rate windows keep their defaults');
        $this->withoutRateWindows();

        $refused = [];
        $reserved = 0;

        for ($i = 1; $i <= 500; $i++) {
            $response = $this->postJson('/chat', ['message' => "Question number {$i} about my order"]);

            if ($response->status() !== 200) {
                $refused[$i] = $response->json('limit');

                continue;
            }

            if ($response->json('reservation') !== null) {
                $reserved++;
            }
        }

        $this->assertSame([], $refused);
        $this->assertSame(0, $reserved, 'no reservation was made');
        $this->assertSame(['user' => 0, 'global' => 0], $this->spentMicro(), 'no estimate was counted as spend');
        $this->assertSame([], Cache::get('ai-guard:reservations:default:'.sha1('ip:127.0.0.1'), []));
        $this->assertSame(500, app(TokenBudget::class)->usage('ip:127.0.0.1')['requests_per_minute']['used'], 'positive control: all 500 calls went through the budget');
    }

    /**
     * Regression for Cost caps off by default (control: a cap set explicitly reserves and refuses as before)
     */
    public function test_an_explicit_cap_still_reserves_and_refuses(): void
    {
        $this->withoutRateWindows();
        // One call reserves about $0.0154 (1024 output tokens at $15 per 1M); two do not fit in $0.02
        config()->set('ai-guard.llm_guard.budgets.tiers.default.cost_per_day', 0.02);
        $this->refreshAiGuard();

        $first = $this->postJson('/chat', ['message' => 'When does my order ship?'])->assertOk();
        $this->assertIsString($first->json('reservation'));
        $this->assertGreaterThan(15_000, $this->spentMicro()['user']);

        $this->postJson('/chat', ['message' => 'And the second one?'])
            ->assertStatus(429)
            ->assertJsonPath('limit', 'cost_per_day');
    }
}

<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Services\TokenBudget;
use JayAnta\AiGuard\Tests\Support\SpawnsBudgetWorkers;
use JayAnta\AiGuard\Tests\TestCase;
use PHPUnit\Framework\Attributes\Group;

/**
 * Settling a cost reservation by its id. Before, record() settled the newest open reservation
 * for the same user and tier, held in a per-process registry: two overlapping calls settled
 * each other's reservations, and a queued job could not settle one opened in a web request.
 *
 * Prices are the shipped default, $3 per 1M input tokens and $15 per 1M output tokens:
 *   call A reserves 1000 in + 300 out  = $0.0075   and really costs 1000 in + 200 out  = $0.0060
 *   call B reserves 2000 in + 3000 out = $0.0510   and really costs 2000 in + 1000 out = $0.0210
 * The reservation ids are passed positionally, so on a tree from before the parameter existed
 * the tests fail on their assertions rather than on a call error.
 */
class BudgetSettlementByIdTest extends TestCase
{
    use SpawnsBudgetWorkers;

    private const USER = 'user:42';

    private const A_RESERVED = 7_500;   // micro-dollars

    private const A_ACTUAL = 6_000;

    private const B_RESERVED = 51_000;

    private const B_ACTUAL = 21_000;

    private const NO_WINDOWS = ['requests_per_minute' => null, 'tokens_per_minute' => null, 'tokens_per_day' => null];

    private const WARNING = 'AI Guard: usage recorded without a reservation id while 2 reservations are open for this user; the reservations were left in place.';

    protected function setUp(): void
    {
        parent::setUp();

        // A fixed day, so a test that moves the clock stays in the same daily counters
        $this->travelTo(Carbon::parse('2026-06-01 10:00:00', 'UTC'));
        $this->budget([]);
    }

    private function budget(array $budgets): TokenBudget
    {
        config()->set('ai-guard.llm_guard.budgets', array_replace(config('ai-guard.llm_guard.budgets'), [
            'default_max_tokens' => 300,
            'prices' => ['default' => ['input' => 3.00, 'output' => 15.00]],
            'global_cost_per_day' => 100.00,
            'tiers' => ['default' => [...self::NO_WINDOWS, 'cost_per_day' => 5.00]],
        ], $budgets));
        $this->refreshAiGuard();

        return app(TokenBudget::class);
    }

    private function reserveA(?TokenBudget $budget = null): string
    {
        $decision = ($budget ?? app(TokenBudget::class))->consumeCall(self::USER, 1000, 'default', 300);
        $this->assertTrue($decision->allowed);
        $this->assertNotNull($decision->reservationId(), 'a cost cap is set, so the call reserves its cost');

        return (string) $decision->reservationId();
    }

    private function reserveB(): string
    {
        $decision = app(TokenBudget::class)->consumeCall(self::USER, 2000, 'default', 3000);
        $this->assertTrue($decision->allowed);

        return (string) $decision->reservationId();
    }

    /**
     * The user's spend counter and the global one, in micro-dollars.
     *
     * @return array{user: int, global: int}
     */
    private function spent(string $subject = self::USER): array
    {
        $day = now()->utc()->format('Ymd');

        return [
            'user' => (int) Cache::get('ai-guard:budget:default:'.sha1($subject).':cpd:'.$day, 0),
            'global' => (int) Cache::get('ai-guard:budget:global:cpd:'.$day, 0),
        ];
    }

    private function assertSpent(int $micro, string $message = ''): void
    {
        $this->assertSame(['user' => $micro, 'global' => $micro], $this->spent(), $message);
    }

    /**
     * Regression for AG-03 (overlapping calls: A settles by its id, then B fails and releases by
     * its id; only A's real cost may remain)
     */
    public function test_overlapping_calls_settle_and_release_their_own_reservations(): void
    {
        $a = $this->reserveA();
        $b = $this->reserveB();
        $this->assertSpent(self::A_RESERVED + self::B_RESERVED, 'both reservations are counted while the calls run');

        app(TokenBudget::class)->record(self::USER, 1000, 200, null, 'default', 1000, $a);
        app(TokenBudget::class)->releaseReservation($b);

        $this->assertSpent(self::A_ACTUAL);
    }

    /**
     * Regression for AG-03 (overlapping calls settle by id in the reverse order they started)
     */
    public function test_overlapping_calls_settled_in_reverse_order_count_both_real_costs(): void
    {
        $a = $this->reserveA();
        $b = $this->reserveB();

        app(TokenBudget::class)->record(self::USER, 2000, 1000, null, 'default', 2000, $b);
        app(TokenBudget::class)->record(self::USER, 1000, 200, null, 'default', 1000, $a);

        $this->assertSpent(self::A_ACTUAL + self::B_ACTUAL);
    }

    /**
     * Regression for AG-03 (a queued job settles a reservation from the web request: no shared
     * in-process state, and no signed-in user to name the subject)
     */
    public function test_a_queued_job_settles_by_id_without_shared_state(): void
    {
        $id = AiGuard::consumeBudget(1000, 'default', self::USER)->reservationId();
        $this->assertNotNull($id);
        $this->assertSpent(self::A_RESERVED);

        // The job runs with fresh services and no request user (its subject would be an IP)
        $this->refreshAiGuard();
        $this->assertNotSame(self::USER, app(TokenBudget::class)->subject(null, '127.0.0.1'));

        AiGuard::recordUsage(1000, 200, null, 'default', null, null, $id);

        $this->assertSpent(self::A_ACTUAL);
        $this->assertSame(1200, AiGuard::budgetUsage('default', self::USER)['tokens_per_day']['used'], 'the input reserved in the request is not counted again');
        $this->assertSame(0, $this->spent('ip:127.0.0.1')['user'], "nothing is charged to the job's own subject");
    }

    /**
     * Regression for AG-03 (the same hand-off across two PHP processes sharing a file store)
     */
    public function test_another_process_settles_a_reservation_by_id(): void
    {
        $this->requireProcOpen();
        $this->useSharedFileStore();
        $budgets = config('ai-guard.llm_guard.budgets');

        $id = $this->reserveA();
        $this->assertSpent(self::A_RESERVED);

        $report = $this->runBudgetWorker(['mode' => 'settle', 'subject' => 'ip:203.0.113.9', 'input_tokens' => 1000, 'output_tokens' => 200, 'reservation' => $id], $budgets);

        $this->assertEqualsWithDelta(0.006, $report['cost'], 0.0000001);
        $this->assertSpent(self::A_ACTUAL);
    }

    /**
     * The same hand-off on a Redis server, where a reservation is still read and written back
     * under its own lock
     */
    #[Group('redis')]
    public function test_another_process_settles_a_reservation_by_id_on_redis(): void
    {
        $this->requireProcOpen();
        $this->useSharedRedisStore();
        $budgets = config('ai-guard.llm_guard.budgets');

        $id = $this->reserveA();
        $this->assertSpent(self::A_RESERVED);

        $report = $this->runBudgetWorker(['mode' => 'settle', 'subject' => 'ip:203.0.113.9', 'input_tokens' => 1000, 'output_tokens' => 200, 'reservation' => $id], $budgets);

        $this->assertEqualsWithDelta(0.006, $report['cost'], 0.0000001);
        $this->assertSpent(self::A_ACTUAL);

        // Settled once: the same id from this process changes nothing more
        app(TokenBudget::class)->record(self::USER, 1000, 200, null, 'default', 1000, $id);
        $this->assertSpent(self::A_ACTUAL);
    }

    /**
     * Regression for AG-03 (settling the same id twice counts it once)
     */
    public function test_settling_the_same_id_twice_counts_once(): void
    {
        Log::spy();
        $a = $this->reserveA();

        app(TokenBudget::class)->record(self::USER, 1000, 200, null, 'default', 1000, $a);
        app(TokenBudget::class)->record(self::USER, 1000, 200, null, 'default', 1000, $a);

        $this->assertSpent(self::A_ACTUAL);
        $this->assertSame(1200, AiGuard::budgetUsage('default', self::USER)['tokens_per_day']['used']);
        Log::shouldHaveReceived('debug')->withArgs(fn ($message) => str_contains((string) $message, 'reservation '.substr($a, 0, 4).'... is not open') && ! str_contains((string) $message, $a))->once();
    }

    /**
     * Regression for reservation ids in logs (no line, at any level, names a reservation by its
     * full id: a log that leaves the host must not carry an id that settles the reservation)
     */
    public function test_no_log_line_names_a_reservation_by_its_full_id(): void
    {
        $lines = [];
        Log::listen(function (MessageLogged $event) use (&$lines) {
            $lines[] = $event->level.': '.$event->message.' '.json_encode($event->context);
        });

        $a = $this->reserveA();
        $b = $this->reserveB();
        $budget = app(TokenBudget::class);
        $budget->record(self::USER, 1000, 200, null, 'default', 1000);         // two open: the warning
        $budget->record(self::USER, 1000, 200, null, 'default', 1000, $a);
        $budget->record(self::USER, 1000, 200, null, 'default', 1000, $a);     // not open: the debug line
        $budget->releaseReservation($b);
        $budget->releaseReservation($b);
        $budget->record(self::USER, 2000, 1000, null, 'default', 2000, $b);   // released: the debug line

        // Positive control: the lines are captured, and the debug line names each id by its prefix
        $this->assertContains('warning: '.self::WARNING.' []', $lines);
        foreach ([$a, $b] as $id) {
            $this->assertGreaterThan(8, strlen($id));
            $prefixed = array_filter($lines, fn (string $line) => str_starts_with($line, 'debug: ') && str_contains($line, 'reservation '.substr($id, 0, 4).'... is not open'));
            $this->assertCount(1, $prefixed, $id);
        }

        foreach ($lines as $line) {
            $this->assertStringNotContainsString($a, $line);
            $this->assertStringNotContainsString($b, $line);
        }
    }

    /**
     * Regression for AG-03 (releasing an id that was already settled changes nothing)
     */
    public function test_releasing_a_settled_id_does_nothing(): void
    {
        $a = $this->reserveA();

        app(TokenBudget::class)->record(self::USER, 1000, 200, null, 'default', 1000, $a);
        app(TokenBudget::class)->releaseReservation($a);
        app(TokenBudget::class)->releaseReservation($a);

        $this->assertSpent(self::A_ACTUAL);
    }

    /**
     * Regression for AG-03 (no id while two reservations are open: added as new spend, neither
     * reservation is touched, one warning)
     */
    public function test_no_id_with_two_open_reservations_adds_new_spend_and_warns(): void
    {
        Log::spy();
        $a = $this->reserveA();
        $b = $this->reserveB();

        app(TokenBudget::class)->record(self::USER, 1000, 200, null, 'default', 1000);

        $this->assertSpent(self::A_RESERVED + self::B_RESERVED + self::A_ACTUAL);
        Log::shouldHaveReceived('warning')->withArgs(fn ($message) => $message === self::WARNING)->once();

        // Both reservations are still open and whole: releasing each gives back exactly its estimate
        app(TokenBudget::class)->releaseReservation($a);
        $this->assertSpent(self::B_RESERVED + self::A_ACTUAL);
        app(TokenBudget::class)->releaseReservation($b);
        $this->assertSpent(self::A_ACTUAL);
    }

    /**
     * Regression for AG-03 (no id with one open reservation settles it, as 3.1 did)
     */
    public function test_no_id_with_one_open_reservation_settles_it(): void
    {
        Log::spy();
        $a = $this->reserveA();

        app(TokenBudget::class)->record(self::USER, 1000, 200, null, 'default', 1000);
        $this->assertSpent(self::A_ACTUAL);

        // It was settled: releasing it now gives nothing back
        app(TokenBudget::class)->releaseReservation($a);
        $this->assertSpent(self::A_ACTUAL);
        Log::shouldNotHaveReceived('warning');
    }

    /**
     * Regression for AG-03 (a reservation past its TTL is not settled by id; its estimate stays counted)
     */
    public function test_an_expired_reservation_is_not_settled_and_its_estimate_stays(): void
    {
        $budget = $this->budget(['reservation_ttl_seconds' => 60]);
        $a = $this->reserveA($budget);

        $this->travel(61)->seconds();
        app(TokenBudget::class)->record(self::USER, 1000, 200, null, 'default', 1000, $a);
        app(TokenBudget::class)->releaseReservation($a);

        $this->assertSpent(self::A_RESERVED);

        // Control: within the TTL the same call is settled
        $this->travel(1)->minutes();
        $b = $this->reserveA();
        $this->travel(59)->seconds();
        app(TokenBudget::class)->record(self::USER, 1000, 200, null, 'default', 1000, $b);
        $this->assertSpent(self::A_RESERVED + self::A_ACTUAL);
    }

    /**
     * Regression for AG-03 (behind the ai-guard.llm middleware, recordUsage() settles the
     * request's own reservation by id, even when another call by the same user opened one after it)
     */
    public function test_the_middleware_path_settles_its_own_reservation_by_id(): void
    {
        $this->budget(['global_cost_per_day' => null]);
        $other = null;

        Route::post('/chat', function () use (&$other) {
            // An overlapping request by the same user starts while this one is with the provider
            $other = app(TokenBudget::class)->consumeCall('ip:127.0.0.1', 2000, 'default', 3000)->reservationId();
            AiGuard::recordUsage(1000, 200);

            return response('ok');
        })->middleware('ai-guard.llm');

        $this->postJson('/chat', ['message' => str_repeat('a', 3996)])->assertOk();

        $this->assertNotNull($other);
        $this->assertSame(self::B_RESERVED + self::A_ACTUAL, $this->spent('ip:127.0.0.1')['user'], "the other call's reservation is still open, and this call's is settled to its real cost");
    }

    /**
     * Regression for AG-03 (an id in an unknown format is not looked up and changes nothing)
     */
    public function test_a_malformed_id_changes_nothing(): void
    {
        $this->reserveA();

        app(TokenBudget::class)->record(self::USER, 1000, 200, null, 'default', 1000, '../../etc/passwd');
        app(TokenBudget::class)->releaseReservation('not-an-id');

        $this->assertSpent(self::A_RESERVED);
    }
}

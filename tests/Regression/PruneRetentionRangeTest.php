<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Support\Facades\DB;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * ai-guard:prune passed --days straight to Carbon. From about 10^13 days the date arithmetic
 * overflows and the cutoff lands at now or in the future, so "keep logs for a very long time"
 * deleted every log, and the prune anchor recorded it as a deliberate deletion.
 */
class PruneRetentionRangeTest extends TestCase
{
    private function threat(string $pattern): array
    {
        return [
            'detected' => true,
            'threat_type' => 'prompt_injection',
            'threat_source' => 'input',
            'confidence_score' => 90,
            'matched_pattern' => $pattern,
        ];
    }

    private function seedLogs(): void
    {
        AiGuard::log($this->threat('old'));
        $this->travel(40)->days();
        AiGuard::log($this->threat('new'));
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function hugeDays(): array
    {
        return [
            'beyond PHP_INT_MAX' => ['99999999999999999999'],
            'PHP_INT_MAX' => ['9223372036854775807'],
            '10^13' => ['10000000000000'],
            'exponent' => ['1e18'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('hugeDays')]
    public function test_a_huge_retention_deletes_nothing(string $days): void
    {
        $this->seedLogs();

        $this->artisan('ai-guard:prune', ['--days' => $days])->assertFailed();

        $this->assertSame(['old', 'new'], AiThreatLog::orderBy('id')->pluck('matched_pattern')->all());
    }

    public function test_a_huge_configured_retention_deletes_nothing(): void
    {
        $this->seedLogs();
        config()->set('ai-guard.audit.retention_days', PHP_INT_MAX);

        $this->artisan('ai-guard:prune')->assertFailed();

        $this->assertSame(2, AiThreatLog::count());
    }

    public function test_an_ordinary_retention_still_prunes_only_older_logs(): void
    {
        $this->seedLogs();

        $this->artisan('ai-guard:prune', ['--days' => 30])->expectsOutputToContain('Deleted 1 log(s)')->assertSuccessful();
        $this->assertSame(['new'], AiThreatLog::pluck('matched_pattern')->all());

        // Zero and negative values are refused, as before
        $this->artisan('ai-guard:prune', ['--days' => 0])->assertFailed();
        $this->artisan('ai-guard:prune', ['--days' => -5])->assertFailed();

        // A long but representable retention runs and deletes nothing newer than its cutoff
        $this->artisan('ai-guard:prune', ['--days' => 1000000])->expectsOutputToContain('No logs older than 1000000 days.')->assertSuccessful();
        $this->assertSame(1, AiThreatLog::count());
    }

    /**
     * From about 740,000 days the cutoff falls before year 1 and is written with a negative year
     * ("-0711-02-28" for 1,000,000 days), which PostgreSQL refuses: the command failed with a query
     * error. A cutoff before the oldest log deletes nothing, so it is not sent to the database.
     */
    public function test_a_cutoff_before_the_oldest_log_is_never_sent_to_the_database(): void
    {
        $this->seedLogs();

        $dates = [];
        DB::listen(function ($query) use (&$dates): void {
            foreach ($query->bindings as $binding) {
                $dates[] = $binding instanceof \DateTimeInterface ? $binding->format('Y-m-d H:i:s') : $binding;
            }
        });

        // Positive control: an ordinary cutoff is sent to the database as a date
        $this->artisan('ai-guard:prune', ['--days' => 30, '--dry-run' => true])->expectsOutputToContain('1 log(s) older than 30 days would be deleted.')->assertSuccessful();
        $this->assertNotSame([], array_filter($dates, fn ($value) => is_string($value) && preg_match('/^\d{4}-\d{2}-\d{2}/', $value) === 1));

        foreach (['1000000', '999999999'] as $days) {
            $this->artisan('ai-guard:prune', ['--days' => $days, '--dry-run' => true])->expectsOutputToContain("0 log(s) older than {$days} days would be deleted.")->assertSuccessful();
            $this->artisan('ai-guard:prune', ['--days' => $days])->expectsOutputToContain("No logs older than {$days} days.")->assertSuccessful();
        }

        $negative = array_values(array_filter($dates, fn ($value) => is_string($value) && preg_match('/^-\d+-\d{2}-\d{2}/', $value) === 1));
        $this->assertSame([], $negative, 'a cutoff before year 1 was sent to the database');
        $this->assertSame(2, AiThreatLog::count());
    }
}

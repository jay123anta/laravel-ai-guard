<?php

namespace JayAnta\AiGuard\Tests\Regression;

use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * audit.retention_days defaulted to null, so ai-guard:prune deleted nothing unless told how many
 * days to keep, and under a sustained attack the threat log grew without bound. It now defaults to
 * 30 days. Rows are still deleted only when ai-guard:prune runs.
 */
class RetentionDefaultTest extends TestCase
{
    private string $anchor;

    protected function setUp(): void
    {
        parent::setUp();

        $this->anchor = sys_get_temp_dir().'/ai-guard-anchor-'.bin2hex(random_bytes(4)).'.json';
        config()->set('ai-guard.audit.anchor_path', $this->anchor);
    }

    protected function tearDown(): void
    {
        @unlink($this->anchor);

        parent::tearDown();
    }

    private function log(string $pattern): void
    {
        AiGuard::log([
            'detected' => true,
            'threat_type' => 'prompt_injection',
            'threat_source' => 'input:message',
            'confidence_score' => 85,
            'matched_pattern' => $pattern,
        ]);
    }

    /**
     * Logs 45, 31 and 29 days old, and one from today.
     */
    private function seedLogs(): void
    {
        $this->freezeTime();
        $this->log('45 days');
        $this->travel(14)->days();
        $this->log('31 days');
        $this->travel(2)->days();
        $this->log('29 days');
        $this->travel(29)->days();
        $this->log('today');
    }

    public function test_the_default_retention_is_30_days(): void
    {
        $this->assertSame(30, config('ai-guard.audit.retention_days'));
        $this->assertSame(30, (require __DIR__.'/../../config/ai-guard.php')['audit']['retention_days']);
    }

    public function test_setting_retention_to_null_disables_pruning_by_default(): void
    {
        $this->seedLogs();
        config()->set('ai-guard.audit.retention_days', null);

        $this->artisan('ai-guard:prune')->expectsOutputToContain('Set --days=N')->assertFailed();
        $this->assertSame(4, AiThreatLog::count());

        // Positive control: --days still prunes with no default
        $this->artisan('ai-guard:prune', ['--days' => 30])->expectsOutputToContain('Deleted 2 log(s) older than 30 days.')->assertSuccessful();
        $this->assertSame(2, AiThreatLog::count());
    }

    public function test_prune_without_days_uses_the_default_and_keeps_newer_logs(): void
    {
        $this->seedLogs();

        $this->artisan('ai-guard:prune', ['--dry-run' => true])
            ->expectsOutputToContain('2 log(s) older than 30 days would be deleted.')
            ->assertSuccessful();
        $this->assertSame(4, AiThreatLog::count());

        $this->artisan('ai-guard:prune')->expectsOutputToContain('Deleted 2 log(s) older than 30 days.')->assertSuccessful();
        $this->assertSame(['29 days', 'today'], AiThreatLog::orderBy('id')->pluck('matched_pattern')->all());
    }

    public function test_audit_verify_still_passes_after_pruning_with_the_default(): void
    {
        config()->set('ai-guard.audit.hash_chain', true);
        $this->refreshAiGuard();
        $this->seedLogs();

        // Positive control: the whole chain verifies before pruning
        $this->artisan('ai-guard:audit-verify')->expectsOutputToContain('Verified 4 log row(s)')->assertSuccessful();

        $this->artisan('ai-guard:prune')->expectsOutputToContain('Deleted 2 log(s) older than 30 days.')->assertSuccessful();
        $this->assertSame(2, AiThreatLog::count());
        $this->assertFileExists($this->anchor);

        $this->artisan('ai-guard:audit-verify')->expectsOutputToContain('Verified 2 log row(s)')->assertSuccessful();

        // The chain carries on from the rows that remain
        $this->log('after pruning');
        $this->artisan('ai-guard:audit-verify')->expectsOutputToContain('Verified 3 log row(s)')->assertSuccessful();
    }
}

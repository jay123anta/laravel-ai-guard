<?php

namespace JayAnta\AiGuard\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Support\Carbon;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Services\AuditChain;

class AiGuardPrune extends Command
{
    private const MAX_DAYS = 1000000000;

    protected $signature = 'ai-guard:prune
        {--days= : Delete logs older than this many days (default: ai-guard.audit.retention_days)}
        {--dry-run : Count the logs without deleting them}';

    protected $description = 'Delete old threat logs';

    public function handle(AuditChain $chain): int
    {
        $days = $this->option('days') ?? config('ai-guard.audit.retention_days');

        if (! is_numeric($days) || (int) $days < 1) {
            $this->error('Set --days=N or ai-guard.audit.retention_days.');

            return self::FAILURE;
        }

        // Far beyond any retention, the date arithmetic overflows and the cutoff lands at or after
        // now, which would delete every log
        if ((float) $days > self::MAX_DAYS) {
            $this->error('--days and ai-guard.audit.retention_days can be at most '.self::MAX_DAYS.'.');

            return self::FAILURE;
        }

        $days = (int) $days;
        $cutoff = now()->subDays($days);
        $old = fn () => AiThreatLog::query()->where('created_at', '<', $cutoff);

        // A cutoff before the oldest log deletes nothing, and is then not sent to the database: from
        // about 740,000 days it falls before year 1 and is written with a negative year, which
        // PostgreSQL refuses
        $oldest = AiThreatLog::query()->min('created_at');
        $count = $oldest !== null && Carbon::parse((string) $oldest)->lessThan($cutoff) ? $old()->count() : 0;

        if ($this->option('dry-run')) {
            $this->info("{$count} log(s) older than {$days} days would be deleted.");

            return self::SUCCESS;
        }

        if ($count === 0) {
            $this->info("No logs older than {$days} days.");

            return self::SUCCESS;
        }

        // ai-guard:audit-verify checks the first remaining row against the last deleted one
        $chain->anchorDeletion($old());

        $deleted = 0;
        do {
            $ids = $old()->orderBy('id')->limit(1000)->pluck('id')->all();
            if ($ids !== []) {
                $deleted += AiThreatLog::query()->whereIn('id', $ids)->delete();
            }
        } while ($ids !== []);

        $this->info("Deleted {$deleted} log(s) older than {$days} days.");

        return self::SUCCESS;
    }
}

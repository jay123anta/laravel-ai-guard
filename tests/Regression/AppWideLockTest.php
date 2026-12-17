<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Composer\Autoload\ClassLoader;
use Illuminate\Cache\ArrayStore;
use Illuminate\Support\Facades\Cache;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Services\TokenBudget;
use JayAnta\AiGuard\Tests\Support\SpawnsBudgetWorkers;
use JayAnta\AiGuard\Tests\TestCase;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Component\Process\Process;

/**
 * Recording usage raised the app-wide spend counter (ai-guard:budget:global:cpd:{day}) on every
 * call, under its lock, even with no global_cost_per_day set. That counter is one key for every
 * user, so on the file and database stores every recording in the app queued on one lock, for up
 * to settle_lock_timeout_seconds. It is now kept only while the global cap is set.
 */
class AppWideLockTest extends TestCase
{
    use SpawnsBudgetWorkers;

    private const LOCK_PREFIX = 'ai-guard:budget-lock:';

    // Windows are counted but never refuse: these tests are about which locks a call takes
    private const UNLIMITED = [
        'tiers' => ['default' => ['requests_per_minute' => null, 'tokens_per_minute' => null, 'tokens_per_day' => null, 'cost_per_day' => null]],
        'global_cost_per_day' => null,
        'prices' => ['default' => ['input' => 3.00, 'output' => 15.00]],
    ];

    private ?ArrayStore $spy = null;

    /**
     * An array store that writes down the name of every lock asked of it.
     */
    private function spyOnLocks(): void
    {
        $spy = new class extends ArrayStore
        {
            /** @var array<int, string> */
            public array $lockNames = [];

            public function lock($name, $seconds = 0, $owner = null)
            {
                $this->lockNames[] = $name;

                return parent::lock($name, $seconds, $owner);
            }
        };

        Cache::extend('lock-spy', fn () => Cache::repository($spy));
        config()->set('cache.stores.lock-spy', ['driver' => 'lock-spy']);
        config()->set('cache.default', 'lock-spy');

        $this->spy = $spy;
    }

    /**
     * @return array<int, string>
     */
    private function locksTaken(): array
    {
        return $this->spy->lockNames ?? [];
    }

    private function resetLocks(): void
    {
        if ($this->spy !== null) {
            $this->spy->lockNames = [];
        }
    }

    /**
     * @param  array<string, mixed>  $budgets
     */
    private function budget(array $budgets): TokenBudget
    {
        config()->set('ai-guard.llm_guard.budgets', array_replace(config('ai-guard.llm_guard.budgets'), $budgets));
        $this->refreshAiGuard();

        return app(TokenBudget::class);
    }

    private function globalKey(): string
    {
        return 'ai-guard:budget:global:cpd:'.now()->utc()->format('Ymd');
    }

    private function subjectKey(string $subject, string $window): string
    {
        $base = 'ai-guard:budget:default:'.sha1($subject);

        return in_array($window, ['rpm', 'tpm'], true)
            ? "{$base}:{$window}:".intdiv(now()->getTimestamp(), 60)
            : "{$base}:{$window}:".now()->utc()->format('Ymd');
    }

    /**
     * @return array<int, string>
     */
    private function appWideLocks(): array
    {
        return array_values(array_filter($this->locksTaken(), fn (string $name) => str_contains($name, 'ai-guard:budget:global:')));
    }

    public function test_recording_usage_without_a_global_cap_takes_no_app_wide_lock(): void
    {
        $this->freezeTime();
        $this->spyOnLocks();
        $budget = $this->budget(self::UNLIMITED);

        // Through the facade, the way an application records a call
        AiGuard::recordUsage(1200, 300, null, 'default', 'user:1', 0);
        // A call with no reservation of its own, and one settled by its reservation id
        $budget->recordUnreserved('user:2', 800, 200);
        $budget->record('user:3', 500, 100);

        // Positive control: the per-user counters were locked and raised
        $this->assertContains(self::LOCK_PREFIX.$this->subjectKey('user:1', 'tpm'), $this->locksTaken());
        $this->assertContains(self::LOCK_PREFIX.$this->subjectKey('user:1', 'cpd'), $this->locksTaken());
        $this->assertContains(self::LOCK_PREFIX.$this->subjectKey('user:2', 'cpd'), $this->locksTaken());
        $this->assertContains(self::LOCK_PREFIX.$this->subjectKey('user:3', 'tpd'), $this->locksTaken());
        $this->assertSame(1500, (int) Cache::get($this->subjectKey('user:1', 'tpm')));

        $this->assertSame([], $this->appWideLocks(), 'a recording took the app-wide spend lock with no global cap set');
        $this->assertNull(Cache::get($this->globalKey()), 'the app-wide spend counter was written with no global cap set');
    }

    public function test_per_user_budgets_and_reservations_are_unchanged_without_a_global_cap(): void
    {
        $this->freezeTime();
        $this->spyOnLocks();
        $budget = $this->budget([
            ...self::UNLIMITED,
            'tiers' => ['default' => ['requests_per_minute' => 30, 'tokens_per_minute' => 40000, 'tokens_per_day' => null, 'cost_per_day' => 10.00]],
            'lock_timeout_seconds' => 0.2,
        ]);

        // 1000 input + 500 output at $3 / $15 per million: $0.0105 reserved
        $decision = $budget->consumeCall('user:1', 1000, 'default', 500);
        $this->assertTrue($decision->allowed);
        $this->assertNotNull($decision->reservationId());
        $this->assertSame(10500, (int) Cache::get($this->subjectKey('user:1', 'cpd')));

        // Settled at 1200 input + 300 output: $0.0081, and 200 more input plus the output counted
        $result = $budget->record('user:1', 1200, 300, null, 'default', 0, $decision->reservationId());
        $this->assertSame(['tokens' => 1500, 'cost' => 0.0081], $result);

        $usage = $budget->usage('user:1');
        $this->assertSame(1, $usage['requests_per_minute']['used']);
        $this->assertSame(1500, $usage['tokens_per_minute']['used']);
        $this->assertSame(1500, $usage['tokens_per_day']['used']);
        $this->assertSame(0.0081, $usage['cost_per_day']['used']);

        // Settled once: releasing or recording it again changes nothing
        $budget->releaseReservation($decision->reservationId());
        $budget->record('user:1', 1200, 300, null, 'default', 0, $decision->reservationId());
        $this->assertSame(0.0081, $budget->usage('user:1')['cost_per_day']['used']);

        // A per-user lock held elsewhere still refuses the call, with no counter changed
        $held = Cache::lock(self::LOCK_PREFIX.$this->subjectKey('user:1', 'rpm'), 10);
        $this->assertTrue($held->get());
        $refused = $budget->consumeCall('user:1', 1000, 'default', 500);
        $held->release();
        $this->assertFalse($refused->allowed);
        $this->assertSame('requests_per_minute', $refused->limit);
        $this->assertNull($refused->max);
        $this->assertNull($refused->used);
        $this->assertSame(1, $budget->usage('user:1')['requests_per_minute']['used']);

        $this->assertSame([], $this->appWideLocks());
        $this->assertNull(Cache::get($this->globalKey()), 'the app-wide spend counter was written with no global cap set');
    }

    public function test_with_a_global_cap_the_app_wide_lock_is_taken_and_the_cap_enforced(): void
    {
        $this->freezeTime();
        $this->spyOnLocks();
        $budget = $this->budget([...self::UNLIMITED, 'global_cost_per_day' => 0.015]);

        // $0.0105 reserved, then settled at 1000 input + 400 output: $0.009
        $first = $budget->consumeCall('user:1', 1000, 'default', 500);
        $this->assertTrue($first->allowed);
        $this->assertNotSame([], $this->appWideLocks(), 'admitting a call did not lock the app-wide spend counter');
        $this->assertSame(10500, (int) Cache::get($this->globalKey()));

        $this->resetLocks();
        $budget->record('user:1', 1000, 400, null, 'default', 0, $first->reservationId());
        $this->assertNotSame([], $this->appWideLocks(), 'settling a call did not lock the app-wide spend counter');
        $this->assertSame(9000, (int) Cache::get($this->globalKey()));

        // Another user's $0.0105 estimate would take the app past $0.015
        $second = $budget->consumeCall('user:2', 1000, 'default', 500);
        $this->assertFalse($second->allowed);
        $this->assertSame('global_cost_per_day', $second->limit);
        $this->assertSame(9000, (int) Cache::get($this->globalKey()));

        // Spend recorded without a reservation is counted and locked too
        $this->resetLocks();
        $budget->recordUnreserved('user:3', 0, 700);
        $this->assertNotSame([], $this->appWideLocks(), 'recording without a reservation did not lock the app-wide spend counter');
        $this->assertSame(19500, (int) Cache::get($this->globalKey()));

        // Once the cap is reached, every call is refused
        $third = $budget->consumeCall('user:4', 10, 'default', 10);
        $this->assertFalse($third->allowed);
        $this->assertSame('global_cost_per_day', $third->limit);
        $this->assertSame(0.015, $third->max);
        $this->assertSame(0.0195, $third->used);
    }

    #[Group('concurrency')]
    public function test_four_users_recording_at_once_never_wait_on_each_others_locks(): void
    {
        $this->requireProcOpen();
        $this->useSharedFileStore();

        $calls = 60;
        $jobs = [];
        foreach (['user:1', 'user:2', 'user:3', 'user:4'] as $subject) {
            $jobs[] = ['subject' => $subject, 'calls' => $calls, 'input_tokens' => 400, 'output_tokens' => 100];
        }

        $reports = $this->runRecordWorkers($jobs, self::UNLIMITED);

        $waits = array_merge(...array_map(fn (array $report) => $report['waits'], $reports));
        $acquired = array_sum(array_map(fn (array $report) => $report['acquired'], $reports));
        $maxWait = max($waits ?: [0.0]);
        $this->recordMeasurement('four users recording, no global cap', [
            'acquisitions' => $acquired,
            'contended' => count(array_filter($waits, fn (float $wait) => $wait > 0)),
            'max_wait_ms' => round($maxWait * 1000, 3),
            'max_acquire_ms' => round(max(array_map(fn (array $report) => $report['max_acquire'], $reports)) * 1000, 3),
            'app_wide_acquisitions' => array_sum(array_map(fn (array $report) => $report['app_wide'], $reports)),
            'late_s' => array_map(fn (array $report) => $report['late'], $reports),
        ]);

        // Positive control: every call was recorded, under its per-user locks
        foreach ($reports as $i => $report) {
            $this->assertSame($calls, $report['recorded'], "worker {$i} did not record every call");
            $this->assertGreaterThanOrEqual($calls * 3, $report['acquired'], "worker {$i} took fewer locks than its calls need");
        }

        // The time a lock was waited for after a first attempt found it held. Generous for
        // Windows, where a 1-5 ms nap between attempts lasts about 15.6 ms
        $this->assertLessThan(0.1, $maxWait, sprintf(
            'a lock was waited for %.1f ms; %d of %d acquisitions found their lock held',
            $maxWait * 1000,
            count(array_filter($waits, fn (float $wait) => $wait > 0)),
            $acquired
        ));
    }

    /**
     * With AI_GUARD_TEST_MEASUREMENTS set to a file, append what a timing test measured to it.
     *
     * @param  array<string, mixed>  $values
     */
    private function recordMeasurement(string $what, array $values): void
    {
        $file = getenv('AI_GUARD_TEST_MEASUREMENTS');

        if (is_string($file) && $file !== '') {
            file_put_contents($file, json_encode(['test' => static::class, 'what' => $what, ...$values]).PHP_EOL, FILE_APPEND);
        }
    }

    /**
     * Start one recording worker per job on the shared file store, released together.
     *
     * @param  array<int, array<string, mixed>>  $jobs
     * @param  array<string, mixed>  $budgets
     * @return array<int, array<string, mixed>>
     */
    private function runRecordWorkers(array $jobs, array $budgets): array
    {
        $dir = (string) $this->sharedCacheDir;
        $worker = $dir.DIRECTORY_SEPARATOR.'record-worker.php';
        file_put_contents($worker, self::RECORD_WORKER);

        // Released together once every worker has had time to boot
        $startAt = microtime(true) + 6;
        $processes = [];

        foreach ($jobs as $i => $job) {
            $jobFile = $dir.DIRECTORY_SEPARATOR.'record-job-'.$i.'.json';
            file_put_contents($jobFile, json_encode([
                ...$job,
                'start_at' => $startAt,
                'autoload' => dirname((string) (new \ReflectionClass(ClassLoader::class))->getFileName(), 2).'/autoload.php',
                'src' => dirname((string) (new \ReflectionClass(TokenBudget::class))->getFileName(), 2),
                'now' => now()->getTimestamp(),
                'store' => $this->fileStoreConfig(),
                'log' => $dir.DIRECTORY_SEPARATOR.'workers.log',
                'bootstrap' => $dir.DIRECTORY_SEPARATOR.'bootstrap-record-'.$i,
                'budgets' => $budgets,
            ], JSON_THROW_ON_ERROR));

            $processes[$i] = new Process([PHP_BINARY, $worker, $jobFile]);
            $processes[$i]->setTimeout(180);
            $processes[$i]->start();
        }

        $reports = [];

        foreach ($processes as $i => $process) {
            $process->wait();

            $this->assertTrue($process->isSuccessful(), "worker {$i} failed: ".$process->getErrorOutput().$process->getOutput());

            $report = json_decode(trim($process->getOutput()), true);
            $this->assertIsArray($report, "worker {$i} did not report: ".$process->getErrorOutput().$process->getOutput());
            $this->assertLessThan(1.0, $report['late'], "worker {$i} started {$report['late']} s after the others were released");
            $reports[$i] = $report;
        }

        return $reports;
    }

    private const RECORD_WORKER = <<<'PHP'
<?php
// One recording worker: boots the package on the shared file store, whose locks time their waits.
$job = json_decode(file_get_contents($argv[1]), true, 512, JSON_THROW_ON_ERROR);

$loader = require $job['autoload'];
$loader->addPsr4('JayAnta\\AiGuard\\', $job['src'], true);

Illuminate\Support\Carbon::setTestNow(Illuminate\Support\Carbon::createFromTimestamp($job['now']));

// Each acquisition: the lock's name, the attempts it took, and the seconds from the first attempt
// that found the lock held to the one that took it (0 when the first attempt took it)
final class TimedLock implements Illuminate\Contracts\Cache\Lock
{
    /** @var array<int, array{0: string, 1: int, 2: float, 3: float}> */
    public static array $acquired = [];

    private ?int $started = null;

    private ?int $firstHeld = null;

    private int $attempts = 0;

    public function __construct(private Illuminate\Contracts\Cache\Lock $lock, private string $name)
    {
    }

    public function get($callback = null)
    {
        $this->started ??= hrtime(true);
        $this->attempts++;

        try {
            $taken = $this->lock->get();
        } catch (Throwable $e) {
            $this->firstHeld ??= hrtime(true);
            throw $e;
        }

        if (! $taken) {
            $this->firstHeld ??= hrtime(true);

            return false;
        }

        $now = hrtime(true);
        self::$acquired[] = [$this->name, $this->attempts, $this->firstHeld === null ? 0.0 : ($now - $this->firstHeld) / 1e9, ($now - $this->started) / 1e9];

        if ($callback === null) {
            return true;
        }

        try {
            return $callback();
        } finally {
            $this->release();
        }
    }

    public function block($seconds, $callback = null)
    {
        return $this->lock->block($seconds, $callback);
    }

    public function release()
    {
        return $this->lock->release();
    }

    public function owner()
    {
        return $this->lock->owner();
    }

    public function forceRelease()
    {
        $this->lock->forceRelease();
    }
}

final class TimedFileStore extends Illuminate\Cache\FileStore
{
    public function lock($name, $seconds = 0, $owner = null)
    {
        return new TimedLock(parent::lock($name, $seconds, $owner), (string) $name);
    }
}

@mkdir($job['bootstrap'].DIRECTORY_SEPARATOR.'cache', 0777, true);
$app = Orchestra\Testbench\Foundation\Application::create(
    resolvingCallback: fn ($app) => $app->useBootstrapPath($job['bootstrap']),
    options: ['extra' => ['dont-discover' => ['*']]],
);
$app['config']->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
$app['config']->set('logging.default', 'worker');
$app['config']->set('logging.channels.worker', ['driver' => 'single', 'path' => $job['log'], 'level' => 'debug']);
$app['config']->set('cache.stores.timed-file', [...$job['store'], 'driver' => 'timed-file']);
$app['config']->set('cache.default', 'timed-file');
$app->forgetInstance('cache');
$app->forgetInstance('cache.store');
Illuminate\Support\Facades\Facade::clearResolvedInstances();
$app['cache']->extend('timed-file', fn ($app, $config) => $app['cache']->repository(
    (new TimedFileStore($app['files'], $config['path']))->setLockDirectory($config['lock_path'])
));

$app->register(JayAnta\AiGuard\AiGuardServiceProvider::class);
$app['config']->set('ai-guard.llm_guard.budgets', array_replace($app['config']->get('ai-guard.llm_guard.budgets'), $job['budgets']));

if (! Illuminate\Support\Facades\Cache::getStore() instanceof TimedFileStore) {
    fwrite(STDERR, 'not the timed file store: '.get_class(Illuminate\Support\Facades\Cache::getStore()).PHP_EOL);
    exit(1);
}

$budget = $app->make(JayAnta\AiGuard\Services\TokenBudget::class);

while (microtime(true) < $job['start_at']) {
    usleep(500);
}
$late = round(microtime(true) - $job['start_at'], 3);

$recorded = 0;
for ($i = 0; $i < $job['calls']; $i++) {
    $budget->record($job['subject'], $job['input_tokens'], $job['output_tokens']);
    $recorded++;
}

$waits = array_map(fn (array $a) => $a[2], TimedLock::$acquired);
echo json_encode([
    'recorded' => $recorded,
    'acquired' => count(TimedLock::$acquired),
    'waits' => $waits,
    'max_acquire' => max(array_map(fn (array $a) => $a[3], TimedLock::$acquired) ?: [0.0]),
    'app_wide' => count(array_filter(TimedLock::$acquired, fn (array $a) => str_contains($a[0], 'ai-guard:budget:global:'))),
    'late' => $late,
]), PHP_EOL;
PHP;
}

<?php

namespace JayAnta\AiGuard\Tests\Support;

use Composer\Autoload\ClassLoader;
use Illuminate\Cache\FileStore;
use Illuminate\Cache\RedisStore;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\File;
use JayAnta\AiGuard\Services\TokenBudget;
use Symfony\Component\Process\Process;

/**
 * Runs TokenBudget in separate PHP processes that share one cache store with the test (a file
 * store, or a Redis server when AI_GUARD_TEST_REDIS_HOST names one), so
 * a test can measure what parallel requests do to the counters: one process cannot race itself.
 * The workers load the same package source the test loaded, and run on the same frozen clock,
 * so all of their calls land in the same minute and day windows.
 */
trait SpawnsBudgetWorkers
{
    private ?string $sharedCacheDir = null;

    /**
     * The store the workers share: its name under cache.stores, its config, the database.redis
     * config a Redis store connects with, and the class the workers must find.
     *
     * @var array{name: string, config: array<string, mixed>, redis: array<string, mixed>|null, class: class-string}|null
     */
    private ?array $sharedStore = null;

    protected function tearDown(): void
    {
        if ($this->sharedCacheDir !== null) {
            File::deleteDirectory($this->sharedCacheDir);
            $this->sharedCacheDir = null;
        }

        parent::tearDown();
    }

    protected function requireProcOpen(): void
    {
        if (! function_exists('proc_open')) {
            $this->markTestSkipped('proc_open is unavailable, so this test cannot start the parallel PHP processes it measures.');
        }
    }

    /**
     * Point this test's cache at a fresh file store the workers will share, and freeze the clock.
     */
    protected function useSharedFileStore(): void
    {
        $this->sharedCacheDir = sys_get_temp_dir().DIRECTORY_SEPARATOR.'ai-guard-budget-'.bin2hex(random_bytes(6));
        File::ensureDirectoryExists($this->sharedCacheDir);

        config()->set('cache.default', 'file');
        config()->set('cache.stores.file', $this->fileStoreConfig());
        $this->app['cache']->forgetDriver('file');
        $this->sharedStore = ['name' => 'file', 'config' => $this->fileStoreConfig(), 'redis' => null, 'class' => FileStore::class];

        $this->freezeTime();
        $this->refreshAiGuard();
    }

    /**
     * Point this test's cache at the Redis server named by AI_GUARD_TEST_REDIS_HOST (and
     * AI_GUARD_TEST_REDIS_PORT), emptied first, which the workers will share; freeze the clock.
     * Skips the test when no server is named or the phpredis extension is missing.
     */
    protected function useSharedRedisStore(): void
    {
        $host = getenv('AI_GUARD_TEST_REDIS_HOST');

        if ($host === false || $host === '') {
            $this->markTestSkipped('Set AI_GUARD_TEST_REDIS_HOST (and AI_GUARD_TEST_REDIS_PORT) to run this test against a Redis server.');
        }

        if (! extension_loaded('redis')) {
            $this->markTestSkipped('This test needs the phpredis extension.');
        }

        // For the job files and the workers' log; a test whose setUp() made one keeps it
        if ($this->sharedCacheDir === null) {
            $this->sharedCacheDir = sys_get_temp_dir().DIRECTORY_SEPARATOR.'ai-guard-budget-'.bin2hex(random_bytes(6));
            File::ensureDirectoryExists($this->sharedCacheDir);
        }

        // A database of the server's own, emptied below, for the counters and their locks. The
        // prefix is fixed so the workers, booted from the same config, read the same keys
        $connection = ['host' => $host, 'port' => (int) (getenv('AI_GUARD_TEST_REDIS_PORT') ?: 6379), 'database' => 15];
        $redis = ['client' => 'phpredis', 'default' => $connection, 'cache' => $connection];
        $store = ['driver' => 'redis', 'connection' => 'cache', 'lock_connection' => 'default', 'prefix' => 'ai_guard_test:'];

        config()->set('database.redis', $redis);
        $this->app->forgetInstance('redis');
        $this->app->forgetInstance('redis.connection');
        config()->set('cache.stores.redis', $store);
        config()->set('cache.default', 'redis');
        $this->app['cache']->forgetDriver('redis');
        Cache::flush();

        $this->sharedStore = ['name' => 'redis', 'config' => $store, 'redis' => $redis, 'class' => RedisStore::class];

        $this->freezeTime();
        $this->refreshAiGuard();
    }

    /**
     * What a worker needs to boot on the shared store: its name, config, Redis connections, class.
     *
     * @return array{store_name: string, store: array<string, mixed>, redis: array<string, mixed>|null, store_class: class-string}
     */
    private function sharedStoreJob(): array
    {
        $store = $this->sharedStore ?? ['name' => 'file', 'config' => $this->fileStoreConfig(), 'redis' => null, 'class' => FileStore::class];

        return ['store_name' => $store['name'], 'store' => $store['config'], 'redis' => $store['redis'], 'store_class' => $store['class']];
    }

    /**
     * @return array{driver: string, path: string, lock_path: string}
     */
    private function fileStoreConfig(): array
    {
        return [
            'driver' => 'file',
            'path' => $this->sharedCacheDir.DIRECTORY_SEPARATOR.'data',
            'lock_path' => $this->sharedCacheDir.DIRECTORY_SEPARATOR.'locks',
        ];
    }

    /**
     * Start one worker per job, all released at the same instant, and wait for every one.
     *
     * @param  array<int, array<string, mixed>>  $jobs  mode (consume|call), subject, and the mode's numbers
     * @param  array<string, mixed>  $budgets  ai-guard.llm_guard.budgets values for every worker
     * @return array<int, array<string, mixed>> each worker's report
     */
    protected function runBudgetWorkers(array $jobs, array $budgets): array
    {
        // Released together once every worker has had time to boot
        $startAt = microtime(true) + 4;
        $processes = [];

        foreach ($jobs as $i => $job) {
            $processes[$i] = $this->worker(['start_at' => $startAt, ...$job], $budgets);
            $processes[$i]->start();
        }

        $reports = [];

        foreach ($processes as $i => $process) {
            $process->wait();

            $this->assertTrue($process->isSuccessful(), "worker {$i} failed: ".$process->getErrorOutput().$process->getOutput());

            $report = json_decode(trim($process->getOutput()), true);
            $this->assertIsArray($report, "worker {$i} did not report: ".$process->getErrorOutput().$process->getOutput());
            $reports[$i] = $report;
        }

        return $reports;
    }

    /**
     * Run one worker to completion and return its report.
     *
     * @param  array<string, mixed>  $job
     * @param  array<string, mixed>  $budgets
     * @return array<string, mixed>
     */
    protected function runBudgetWorker(array $job, array $budgets): array
    {
        $process = $this->worker($job, $budgets);
        $process->run();

        $this->assertTrue($process->isSuccessful(), 'worker failed: '.$process->getErrorOutput().$process->getOutput());
        $report = json_decode(trim($process->getOutput()), true);
        $this->assertIsArray($report, 'worker did not report: '.$process->getErrorOutput().$process->getOutput());

        return $report;
    }

    /**
     * A worker that holds a lock until the returned release() is called, or, with $seconds,
     * until that many seconds have passed, whichever comes first.
     *
     * @return callable(): void
     */
    protected function holdLockInAnotherProcess(string $name, ?float $seconds = null): callable
    {
        $release = $this->sharedCacheDir.DIRECTORY_SEPARATOR.'release-'.bin2hex(random_bytes(4));
        $process = $this->worker(['mode' => 'hold', 'lock' => $name, 'release_file' => $release, 'hold_seconds' => $seconds ?? 30], []);
        $process->start();

        // Not waitUntil(): on Windows its loop calls isRunning(), which reads the pipes into the
        // output buffer without passing that output to the waitUntil() callback, so a "held" read
        // there is never seen and the wait lasts until the holder gives up. getOutput() holds
        // everything read, whichever call read it.
        $deadline = microtime(true) + 60;
        while (! str_contains($process->getOutput(), 'held') && $process->isRunning() && microtime(true) < $deadline) {
            usleep(10_000);
        }

        $this->assertStringContainsString('held', $process->getOutput(), 'the lock holder did not take the lock: '.$process->getErrorOutput());
        $this->assertTrue($process->isRunning(), 'the lock holder stopped: '.$process->getErrorOutput().$process->getOutput());

        return function () use ($process, $release): void {
            touch($release);
            $process->wait();
        };
    }

    /**
     * @param  array<string, mixed>  $job
     * @param  array<string, mixed>  $budgets
     */
    private function worker(array $job, array $budgets): Process
    {
        $dir = (string) $this->sharedCacheDir;
        $jobFile = $dir.DIRECTORY_SEPARATOR.'job-'.bin2hex(random_bytes(6)).'.json';

        file_put_contents($jobFile, json_encode([
            ...$job,
            // The autoloader this test process runs on (vendor/composer/ClassLoader.php is beside it)
            'autoload' => dirname((string) (new \ReflectionClass(ClassLoader::class))->getFileName(), 2).'/autoload.php',
            // The source this test process loaded: in a comparison run against an older commit, that one
            'src' => dirname((string) (new \ReflectionClass(TokenBudget::class))->getFileName(), 2),
            'now' => now()->getTimestamp(),
            ...$this->sharedStoreJob(),
            'log' => $dir.DIRECTORY_SEPARATOR.'workers.log',
            // Each worker boots Testbench, which writes service and package manifests under its
            // bootstrap path: a directory of its own, not the shared vendor/ copy that parallel
            // boots race on (on Windows, renaming over a file another process has open is refused)
            'bootstrap' => $dir.DIRECTORY_SEPARATOR.'bootstrap-'.bin2hex(random_bytes(6)),
            'budgets' => $budgets,
        ], JSON_THROW_ON_ERROR));

        $worker = $dir.DIRECTORY_SEPARATOR.'worker.php';
        if (! is_file($worker)) {
            file_put_contents($worker, self::workerScript());
        }

        $process = new Process([PHP_BINARY, $worker, $jobFile]);
        $process->setTimeout(120);

        return $process;
    }

    /**
     * Warnings the workers logged.
     */
    protected function workerLog(): string
    {
        $log = $this->sharedCacheDir.DIRECTORY_SEPARATOR.'workers.log';

        return is_file($log) ? (string) file_get_contents($log) : '';
    }

    /**
     * The worker script. A method, not a constant: PHP 8.1 does not allow constants in traits.
     */
    private static function workerScript(): string
    {
        return <<<'PHP'
<?php
// One budget worker: boots the package in its own process, on the shared cache store.
$job = json_decode(file_get_contents($argv[1]), true, 512, JSON_THROW_ON_ERROR);

$loader = require $job['autoload'];
$loader->addPsr4('JayAnta\\AiGuard\\', $job['src'], true);

Illuminate\Support\Carbon::setTestNow(Illuminate\Support\Carbon::createFromTimestamp($job['now']));

@mkdir($job['bootstrap'].DIRECTORY_SEPARATOR.'cache', 0777, true);
$app = Orchestra\Testbench\Foundation\Application::create(
    resolvingCallback: fn ($app) => $app->useBootstrapPath($job['bootstrap']),
    options: ['extra' => ['dont-discover' => ['*']]],
);
$app['config']->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
$app['config']->set('cache.default', $job['store_name']);
$app['config']->set('cache.stores.'.$job['store_name'], $job['store']);
if ($job['redis'] !== null) {
    $app['config']->set('database.redis', $job['redis']);
    $app->forgetInstance('redis');
}
$app['config']->set('logging.default', 'worker');
$app['config']->set('logging.channels.worker', ['driver' => 'single', 'path' => $job['log'], 'level' => 'debug']);
$app->forgetInstance('cache');
$app->forgetInstance('cache.store');
Illuminate\Support\Facades\Facade::clearResolvedInstances();

$app->register(JayAnta\AiGuard\AiGuardServiceProvider::class);
$app['config']->set('ai-guard.llm_guard.budgets', array_replace($app['config']->get('ai-guard.llm_guard.budgets'), $job['budgets']));

$cache = Illuminate\Support\Facades\Cache::getStore();
if (! $cache instanceof $job['store_class']) {
    fwrite(STDERR, 'not a '.$job['store_class'].': '.get_class($cache).PHP_EOL);
    exit(1);
}

if ($job['mode'] === 'hold') {
    $lock = Illuminate\Support\Facades\Cache::lock($job['lock'], 60);
    if (! $lock->get()) {
        fwrite(STDERR, 'could not take the lock'.PHP_EOL);
        exit(1);
    }
    echo "held\n";
    $until = microtime(true) + (float) $job['hold_seconds'];
    while (! is_file($job['release_file']) && microtime(true) < $until) {
        usleep(10_000);
    }
    $lock->release();
    exit(0);
}

$budget = $app->make(JayAnta\AiGuard\Services\TokenBudget::class);

// A queued job: settles a reservation another process made, knowing only its id
if ($job['mode'] === 'settle') {
    $result = $budget->record($job['subject'], $job['input_tokens'], $job['output_tokens'], null, 'default', 0, $job['reservation']);
    echo json_encode($result), PHP_EOL;
    exit(0);
}

while (microtime(true) < $job['start_at']) {
    usleep(500);
}
$late = round(microtime(true) - $job['start_at'], 3);

$allowed = 0;
$limits = [];

for ($i = 0; $i < ($job['calls'] ?? 1); $i++) {
    $decision = $budget->consume($job['subject'], $job['input_tokens']);

    if (! $decision->allowed) {
        $limits[] = $decision->limit;
        continue;
    }

    $allowed++;

    // A call: wait as a provider would, then record what it really used. The reservation id is
    // passed positionally: a source tree from before it was a parameter ignores it
    if ($job['mode'] === 'call') {
        usleep($job['latency_us']);
        $budget->record($job['subject'], $job['input_tokens'], $job['output_tokens'], null, 'default', $job['input_tokens'], $decision->reservationId());
    }
}

echo json_encode(['allowed' => $allowed, 'refused' => array_count_values($limits), 'late' => $late]), PHP_EOL;
PHP;
    }
}

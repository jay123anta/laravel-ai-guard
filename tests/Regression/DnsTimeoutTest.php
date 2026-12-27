<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Composer\Autoload\ClassLoader;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Services\BotVerifier;
use JayAnta\AiGuard\Support\DnsResolver;
use JayAnta\AiGuard\Support\DnsSingleFlight;
use JayAnta\AiGuard\Tests\Support\FakeDnsResolver;
use JayAnta\AiGuard\Tests\Support\SpawnsBudgetWorkers;
use JayAnta\AiGuard\Tests\Support\WebBotAuthSigner;
use JayAnta\AiGuard\Tests\TestCase;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Component\Process\Process;

/**
 * Bot verification's DNS lookups had no timeout, and every request that missed the verdict cache
 * made its own: a burst of requests claiming one crawler from one address made one blocking
 * lookup each. Now one request makes each lookup and the others wait for its answer, for at most
 * bot_verification.dns_timeout_seconds. A lookup that takes longer, or is waited on for longer,
 * is a failed lookup: unverified, never spoofed (AG-24).
 */
class DnsTimeoutTest extends TestCase
{
    use SpawnsBudgetWorkers;

    private const GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

    private const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36';

    /**
     * A FakeDnsResolver whose every lookup takes $seconds.
     */
    private function resolver(float $seconds = 0.0): FakeDnsResolver
    {
        $dns = new class extends FakeDnsResolver
        {
            public float $delay = 0.0;

            public function reverseLookup(string $ip): array
            {
                usleep((int) ($this->delay * 1_000_000));

                return parent::reverseLookup($ip);
            }

            public function forward(string $host): array
            {
                usleep((int) ($this->delay * 1_000_000));

                return parent::forward($host);
            }
        };
        $dns->delay = $seconds;

        return $dns;
    }

    /**
     * Bot verification by reverse DNS only, through $dns, with this timeout.
     */
    private function verifyWith(FakeDnsResolver $dns, float $timeout): void
    {
        $this->app->instance(DnsResolver::class, $dns);
        config()->set('ai-guard.bot_verification.enabled', true);
        config()->set('ai-guard.bot_verification.methods', ['reverse_dns']);
        config()->set('ai-guard.bot_verification.dns_timeout_seconds', $timeout);
        $this->refreshAiGuard();

        Http::fake(['*' => Http::response('unavailable', 503)]);
    }

    /** A fresh request each time, so only the cache (not the per-request memo) can save a lookup */
    private function verifyFrom(string $ip, string $userAgent = self::GOOGLEBOT): array
    {
        return AiGuard::verifyBot(Request::create('/page', 'GET', [], [], [], [
            'REMOTE_ADDR' => $ip,
            'HTTP_USER_AGENT' => $userAgent,
        ]));
    }

    public function test_a_lookup_slower_than_the_timeout_is_failed_not_no_record(): void
    {
        // The resolver answers "no PTR record", but only after the timeout has passed
        $dns = $this->resolver(0.6);

        $lookup = (new DnsSingleFlight($dns, 0.3))->reverseLookup('66.249.66.1');

        $this->assertSame(DnsResolver::FAILED, $lookup['status']);
        $this->assertNull($lookup['host']);
        $this->assertSame(1, $dns->reverseLookups);
    }

    public function test_a_claimed_crawler_whose_lookup_times_out_is_unverified_not_spoofed(): void
    {
        $dns = $this->resolver(0.6);
        $this->verifyWith($dns, 0.3);

        $verdict = $this->verifyFrom('66.249.66.1');

        $this->assertSame(BotVerifier::UNVERIFIED, $verdict['status']);
        $this->assertStringContainsString('reverse DNS unavailable', (string) $verdict['detail']);
        $this->assertSame(1, $dns->reverseLookups);

        // Kept as a failed lookup for unverified_cache_seconds, not as a verdict
        $this->assertSame(BotVerifier::UNVERIFIED, $this->verifyFrom('66.249.66.1')['status']);
        $this->assertSame(1, $dns->reverseLookups);
    }

    public function test_a_request_waiting_on_another_lookup_gives_up_after_the_timeout(): void
    {
        $dns = $this->resolver();
        $dns->ptr['66.249.66.9'] = 'crawl-66-249-66-9.googlebot.com';
        $dns->addresses['crawl-66-249-66-9.googlebot.com'] = ['66.249.66.9'];
        $this->verifyWith($dns, 0.3);

        // Another request is looking this address up and has not answered
        $inFlight = Cache::lock('ai-guard:dns:'.sha1('ptr|66.249.66.9').':lock', 30);
        $this->assertTrue($inFlight->get());

        $started = microtime(true);
        $lookup = (new DnsSingleFlight($dns, 0.3))->reverseLookup('66.249.66.9');
        $waited = microtime(true) - $started;

        $this->assertSame(DnsResolver::FAILED, $lookup['status']);
        $this->assertGreaterThanOrEqual(0.3, $waited);
        $this->assertLessThan(2.0, $waited);
        $this->assertSame(0, $dns->reverseLookups, 'a waiting request made its own lookup');

        // Through bot verification: unverified, and still no lookup of its own
        $verdict = $this->verifyFrom('66.249.66.9');
        $this->assertSame(BotVerifier::UNVERIFIED, $verdict['status']);
        $this->assertSame(0, $dns->reverseLookups, 'a waiting request made its own lookup');

        // Positive control: once the other lookup is done, the address is looked up and verified
        $inFlight->release();
        $this->travel(31)->seconds();
        $this->assertSame(BotVerifier::VERIFIED, $this->verifyFrom('66.249.66.9')['status']);
        $this->assertSame(1, $dns->reverseLookups);
    }

    public function test_a_valid_ptr_is_still_found(): void
    {
        $dns = $this->resolver();
        $dns->ptr['66.249.66.1'] = 'crawl-66-249-66-1.googlebot.com';
        $dns->addresses['crawl-66-249-66-1.googlebot.com'] = ['66.249.66.1'];

        $this->assertSame(
            ['status' => DnsResolver::FOUND, 'host' => 'crawl-66-249-66-1.googlebot.com'],
            (new DnsSingleFlight($dns, 2))->reverseLookup('66.249.66.1')
        );
        $this->assertSame(['66.249.66.1'], (new DnsSingleFlight($dns, 2))->forward('crawl-66-249-66-1.googlebot.com'));

        $this->verifyWith($dns, 2);
        $this->assertSame(BotVerifier::VERIFIED, $this->verifyFrom('66.249.66.1')['status']);
    }

    public function test_an_empty_answer_is_still_no_record(): void
    {
        $dns = $this->resolver();

        $this->assertSame(
            ['status' => DnsResolver::NO_RECORD, 'host' => null],
            (new DnsSingleFlight($dns, 2))->reverseLookup('203.0.113.50')
        );

        $this->verifyWith($dns, 2);
        $verdict = $this->verifyFrom('203.0.113.50');
        $this->assertSame(BotVerifier::SPOOFED, $verdict['status']);
        $this->assertStringContainsString('reverse DNS does not confirm', (string) $verdict['detail']);
    }

    public function test_a_signature_agent_whose_lookup_times_out_is_not_trusted(): void
    {
        [$secret, $public] = WebBotAuthSigner::keypair();
        $dns = $this->resolver();
        $dns->addresses['public-agent.example'] = ['93.184.216.34'];
        $this->app->instance(DnsResolver::class, $dns);

        config()->set('ai-guard.bot_verification.enabled', true);
        config()->set('ai-guard.bot_verification.web_bot_auth.allow_any_agent', true);
        config()->set('ai-guard.bot_verification.dns_timeout_seconds', 0.3);
        $this->refreshAiGuard();

        Http::fake([
            'https://public-agent.example/.well-known/http-message-signatures-directory' => Http::response(['keys' => [WebBotAuthSigner::jwk($public)]]),
        ]);

        $signed = function () use ($secret, $public): array {
            $server = ['REMOTE_ADDR' => '93.184.216.34', 'HTTP_USER_AGENT' => self::CHROME];
            foreach (WebBotAuthSigner::headers($secret, $public, 'localhost', 'https://public-agent.example') as $name => $value) {
                $server['HTTP_'.strtoupper(str_replace('-', '_', $name))] = $value;
            }

            return AiGuard::verifyBot(Request::create('http://localhost/page', 'GET', [], [], [], $server));
        };

        // Positive control: answered in time, the agent's directory is fetched and the signature verified
        $this->assertSame(BotVerifier::VERIFIED, $signed()['status']);

        // Answered after the timeout: the host counts as unresolved, so its directory is never fetched
        $dns->delay = 0.6;
        Http::fake();
        $verdict = $signed();

        $this->assertNotSame(BotVerifier::VERIFIED, $verdict['status']);
        $this->assertNotSame(BotVerifier::SPOOFED, $verdict['status']);
        Http::assertNothingSent();
    }

    #[Group('concurrency')]
    public function test_five_concurrent_requests_for_one_address_make_one_lookup(): void
    {
        $this->requireProcOpen();
        $this->useSharedFileStore();

        $reports = $this->runVerifyWorkers(array_fill(0, 5, '66.249.66.1'));

        foreach ($reports as $i => $report) {
            $this->assertSame(BotVerifier::VERIFIED, $report['status'], "worker {$i}: ".json_encode($report));
        }

        $lookups = $this->lookupLog();
        $this->assertSame(['ptr 66.249.66.1'], $lookups['ptr'], 'each request made its own PTR lookup');
        $this->assertSame(['a crawl-66-249-66-1.googlebot.com'], $lookups['a'], 'each request made its own forward lookup');
    }

    /**
     * The same on a Redis server: the lookup's lock and its answer are shared through Redis
     */
    #[Group('redis')]
    public function test_five_concurrent_requests_for_one_address_make_one_lookup_on_redis(): void
    {
        $this->requireProcOpen();
        $this->useSharedRedisStore();

        $reports = $this->runVerifyWorkers(array_fill(0, 5, '66.249.66.1'));

        foreach ($reports as $i => $report) {
            $this->assertSame(BotVerifier::VERIFIED, $report['status'], "worker {$i}: ".json_encode($report));
        }

        $lookups = $this->lookupLog();
        $this->assertSame(['ptr 66.249.66.1'], $lookups['ptr'], 'each request made its own PTR lookup');
        $this->assertSame(['a crawl-66-249-66-1.googlebot.com'], $lookups['a'], 'each request made its own forward lookup');
    }

    #[Group('concurrency')]
    public function test_five_concurrent_requests_for_five_addresses_make_five_lookups(): void
    {
        $this->requireProcOpen();
        $this->useSharedFileStore();

        $ips = ['66.249.66.1', '66.249.66.2', '66.249.66.3', '66.249.66.4', '66.249.66.5'];
        $reports = $this->runVerifyWorkers($ips);

        foreach ($reports as $i => $report) {
            $this->assertSame(BotVerifier::VERIFIED, $report['status'], "worker {$i}: ".json_encode($report));
        }

        $lookups = $this->lookupLog();
        $ptr = $lookups['ptr'];
        sort($ptr);
        $this->assertSame(array_map(fn (string $ip) => 'ptr '.$ip, $ips), $ptr);
        $this->assertCount(5, $lookups['a']);
    }

    /**
     * The lookups the workers' resolvers made, by kind.
     *
     * @return array{ptr: array<int, string>, a: array<int, string>}
     */
    private function lookupLog(): array
    {
        $file = $this->sharedCacheDir.DIRECTORY_SEPARATOR.'lookups.log';
        $lines = is_file($file) ? array_values(array_filter(array_map('trim', file($file) ?: []))) : [];

        return [
            'ptr' => array_values(array_filter($lines, fn (string $line) => str_starts_with($line, 'ptr '))),
            'a' => array_values(array_filter($lines, fn (string $line) => str_starts_with($line, 'a '))),
        ];
    }

    /**
     * One worker per address, each verifying a request that claims Googlebot from it, all released
     * at the same instant, on the shared cache store. Every lookup takes 0.8 s and is written to
     * lookups.log; the timeout is 3 s.
     *
     * @param  array<int, string>  $ips
     * @return array<int, array<string, mixed>>
     */
    private function runVerifyWorkers(array $ips): array
    {
        $dir = (string) $this->sharedCacheDir;
        $worker = $dir.DIRECTORY_SEPARATOR.'verify-worker.php';
        file_put_contents($worker, self::VERIFY_WORKER);

        $ptr = [];
        $addresses = [];
        foreach (array_unique($ips) as $ip) {
            $host = 'crawl-'.str_replace('.', '-', $ip).'.googlebot.com';
            $ptr[$ip] = $host;
            $addresses[$host] = [$ip];
        }

        // Released together once every worker has had time to boot
        $startAt = microtime(true) + 6;
        $processes = [];

        foreach ($ips as $i => $ip) {
            $jobFile = $dir.DIRECTORY_SEPARATOR.'verify-job-'.$i.'.json';
            file_put_contents($jobFile, json_encode([
                'ip' => $ip,
                'ptr' => $ptr,
                'addresses' => $addresses,
                'delay' => 0.8,
                'timeout' => 3,
                'start_at' => $startAt,
                'lookups' => $dir.DIRECTORY_SEPARATOR.'lookups.log',
                'autoload' => dirname((string) (new \ReflectionClass(ClassLoader::class))->getFileName(), 2).'/autoload.php',
                'src' => dirname((string) (new \ReflectionClass(BotVerifier::class))->getFileName(), 2),
                'now' => now()->getTimestamp(),
                ...$this->sharedStoreJob(),
                'log' => $dir.DIRECTORY_SEPARATOR.'workers.log',
                'bootstrap' => $dir.DIRECTORY_SEPARATOR.'bootstrap-verify-'.$i,
            ], JSON_THROW_ON_ERROR));

            $processes[$i] = new Process([PHP_BINARY, $worker, $jobFile]);
            $processes[$i]->setTimeout(120);
            $processes[$i]->start();
        }

        $reports = [];

        foreach ($processes as $i => $process) {
            $process->wait();

            $this->assertTrue($process->isSuccessful(), "worker {$i} failed: ".$process->getErrorOutput().$process->getOutput());

            $report = json_decode(trim($process->getOutput()), true);
            $this->assertIsArray($report, "worker {$i} did not report: ".$process->getErrorOutput().$process->getOutput());
            // The lookups overlap only if the workers start together: a lookup lasts 0.8 s
            $this->assertLessThan(0.5, $report['late'], "worker {$i} started {$report['late']} s after the others were released");
            $reports[$i] = $report;
        }

        return $reports;
    }

    private const VERIFY_WORKER = <<<'PHP'
<?php
// One verification worker: boots the package on the shared cache store, with a resolver whose
// lookups are slow and are written to a shared file, and verifies one request claiming Googlebot.
$job = json_decode(file_get_contents($argv[1]), true, 512, JSON_THROW_ON_ERROR);

$loader = require $job['autoload'];
$loader->addPsr4('JayAnta\\AiGuard\\', $job['src'], true);

Illuminate\Support\Carbon::setTestNow(Illuminate\Support\Carbon::createFromTimestamp($job['now']));

final class SlowCountingResolver extends JayAnta\AiGuard\Support\DnsResolver
{
    public function __construct(private array $job)
    {
    }

    public function reverseLookup(string $ip): array
    {
        file_put_contents($this->job['lookups'], "ptr {$ip}\n", FILE_APPEND | LOCK_EX);
        usleep((int) ($this->job['delay'] * 1_000_000));

        return isset($this->job['ptr'][$ip])
            ? ['status' => 'found', 'host' => $this->job['ptr'][$ip]]
            : ['status' => 'no_record', 'host' => null];
    }

    public function forward(string $host): array
    {
        file_put_contents($this->job['lookups'], "a {$host}\n", FILE_APPEND | LOCK_EX);
        usleep((int) ($this->job['delay'] * 1_000_000));

        return $this->job['addresses'][strtolower(rtrim($host, '.'))] ?? [];
    }
}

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
$app['config']->set('ai-guard.bot_verification.enabled', true);
$app['config']->set('ai-guard.bot_verification.methods', ['reverse_dns']);
$app['config']->set('ai-guard.bot_verification.dns_timeout_seconds', $job['timeout']);
$app->instance(JayAnta\AiGuard\Support\DnsResolver::class, new SlowCountingResolver($job));

if (! Illuminate\Support\Facades\Cache::getStore() instanceof $job['store_class']) {
    fwrite(STDERR, 'not a '.$job['store_class'].': '.get_class(Illuminate\Support\Facades\Cache::getStore()).PHP_EOL);
    exit(1);
}

$verifier = $app->make(JayAnta\AiGuard\Services\BotVerifier::class);
$request = Illuminate\Http\Request::create('/page', 'GET', [], [], [], [
    'REMOTE_ADDR' => $job['ip'],
    'HTTP_USER_AGENT' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
]);

while (microtime(true) < $job['start_at']) {
    usleep(500);
}
$late = round(microtime(true) - $job['start_at'], 3);

$started = hrtime(true);
$verdict = $verifier->verify($request);

echo json_encode([
    'status' => $verdict['status'],
    'detail' => $verdict['detail'],
    'seconds' => round((hrtime(true) - $started) / 1e9, 3),
    'late' => $late,
]), PHP_EOL;
PHP;
}

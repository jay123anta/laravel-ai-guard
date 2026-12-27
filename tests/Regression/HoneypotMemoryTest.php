<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Cache\ArrayStore;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use JayAnta\AiGuard\Http\Middleware\AiGuardMiddleware;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Services\HoneypotService;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * honeypot.block_minutes: after a request to a trap path, every request from that address counts as
 * a trap hit for that many minutes. Only a trap hit starts the time, so a client that keeps retrying
 * is let back in when it runs out. Off (null) by default, and then no cache call is made.
 */
class HoneypotMemoryTest extends TestCase
{
    private const BROWSER = [
        'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36',
        'Accept' => 'text/html,application/xhtml+xml',
        'Accept-Language' => 'en-US',
    ];

    private const OTHER_BROWSER = [
        'User-Agent' => 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14.6; rv:131.0) Gecko/20100101 Firefox/131.0',
        'Accept' => 'text/html,application/xhtml+xml',
        'Accept-Language' => 'de-DE',
    ];

    private const TRAPPER = '203.0.113.7';

    private const NEIGHBOUR = '198.51.100.4';

    protected function setUp(): void
    {
        parent::setUp();

        Route::fallback(fn () => response('ok'))->middleware(AiGuardMiddleware::class);

        if (property_exists(HoneypotService::class, 'warnedAboutBlockMinutes')) {
            (new \ReflectionProperty(HoneypotService::class, 'warnedAboutBlockMinutes'))->setValue(null, false);
        }
    }

    /**
     * @param  array<string, string>  $headers
     */
    private function requestFrom(string $ip, string $path, array $headers = self::BROWSER): TestResponse
    {
        return $this->withServerVariables(['REMOTE_ADDR' => $ip])->get($path, $headers);
    }

    private function remember(mixed $minutes, string $mode = 'block'): void
    {
        config()->set('ai-guard.mode', $mode);
        config()->set('ai-guard.honeypot.block_minutes', $minutes);
        $this->refreshAiGuard();
    }

    /**
     * An array store that writes down every key read or written, and can refuse the honeypot's.
     */
    private function spyOnCache(bool $failHoneypotKeys = false): object
    {
        $spy = new class($failHoneypotKeys) extends ArrayStore
        {
            /** @var array<int, string> */
            public array $keys = [];

            public int $failures = 0;

            public function __construct(private bool $failHoneypotKeys)
            {
                parent::__construct();
            }

            // Not touch(): newer Laravel stores have a public touch($key, $seconds)
            private function noteKey(string $key): void
            {
                $this->keys[] = $key;

                if ($this->failHoneypotKeys && str_contains($key, 'honeypot')) {
                    $this->failures++;

                    throw new \RuntimeException('cache store unavailable');
                }
            }

            public function get($key)
            {
                $this->noteKey($key);

                return parent::get($key);
            }

            public function put($key, $value, $seconds)
            {
                $this->noteKey($key);

                return parent::put($key, $value, $seconds);
            }
        };

        Cache::extend('honeypot-spy', fn () => Cache::repository($spy));
        config()->set('cache.stores.honeypot-spy', ['driver' => 'honeypot-spy']);
        config()->set('cache.default', 'honeypot-spy');

        return $spy;
    }

    public function test_a_trap_hit_blocks_the_address_for_block_minutes(): void
    {
        $this->remember(60);

        // Positive control: before the trap, the address is let through
        $this->requestFrom(self::TRAPPER, '/blog/hello')->assertOk();

        $this->requestFrom(self::TRAPPER, '/wp-login.php')->assertForbidden();
        $this->requestFrom(self::TRAPPER, '/blog/hello')->assertForbidden()->assertJsonPath('threat_type', 'honeypot_trap');

        // The address is the key: another browser from it is refused too
        $this->requestFrom(self::TRAPPER, '/pricing', self::OTHER_BROWSER)->assertForbidden();

        // Another address is not affected
        $this->requestFrom(self::NEIGHBOUR, '/blog/hello')->assertOk();

        $this->assertSame(1, AiThreatLog::where('threat_source', 'honeypot')->count());

        $remembered = AiThreatLog::where('threat_source', 'honeypot_memory')->orderBy('id')->get();
        $this->assertCount(2, $remembered);

        foreach ($remembered as $log) {
            $this->assertSame('honeypot_trap', $log->threat_type);
            $this->assertSame(100, $log->confidence_score);
            $this->assertSame('blocked', $log->action_taken);
            $this->assertSame(self::TRAPPER, $log->ip_address);
            $this->assertStringContainsString('/wp-login.php', (string) $log->matched_pattern);
        }
    }

    public function test_the_time_runs_from_the_trap_hit_and_remembered_requests_do_not_extend_it(): void
    {
        $this->freezeTime();
        $this->remember(60);

        $this->requestFrom(self::TRAPPER, '/.env')->assertForbidden();

        $this->travel(59)->minutes();
        $this->requestFrom(self::TRAPPER, '/blog/hello')->assertForbidden();

        // 61 minutes after the trap, 2 after the last remembered request
        $this->travel(2)->minutes();
        $this->requestFrom(self::TRAPPER, '/blog/hello')->assertOk();

        // A new trap hit starts the time again
        $this->requestFrom(self::TRAPPER, '/.git/config')->assertForbidden();
        $this->travel(30)->minutes();
        $this->requestFrom(self::TRAPPER, '/blog/hello')->assertForbidden();
    }

    public function test_log_only_logs_a_remembered_request_and_lets_it_through(): void
    {
        $this->remember(60, 'log_only');

        $this->requestFrom(self::TRAPPER, '/wp-login.php')->assertOk();
        $this->requestFrom(self::TRAPPER, '/blog/hello')->assertOk();

        $log = AiThreatLog::where('threat_source', 'honeypot_memory')->sole();
        $this->assertSame('honeypot_trap', $log->threat_type);
        $this->assertSame('logged', $log->action_taken);
    }

    public function test_a_number_written_as_text_is_read(): void
    {
        // As env('AI_GUARD_TRAP_MINUTES') would give it
        $this->remember('30');

        $this->requestFrom(self::TRAPPER, '/wp-login.php')->assertForbidden();
        $this->requestFrom(self::TRAPPER, '/blog/hello')->assertForbidden();
    }

    public function test_off_by_default_it_remembers_nothing_and_makes_no_cache_call(): void
    {
        $spy = $this->spyOnCache();
        config()->set('ai-guard.mode', 'block');
        $this->refreshAiGuard();

        $this->assertNull(config('ai-guard.honeypot.block_minutes'));

        $this->requestFrom(self::TRAPPER, '/wp-login.php')->assertForbidden();
        $this->requestFrom(self::TRAPPER, '/blog/hello')->assertOk();
        $this->assertSame([], array_values(array_filter($spy->keys, fn (string $key) => str_contains($key, 'honeypot'))));

        // Positive control: with the setting on, the same spy sees the honeypot's cache entry
        $this->remember(60);
        $this->requestFrom(self::NEIGHBOUR, '/wp-login.php')->assertForbidden();
        $this->assertNotSame([], array_values(array_filter($spy->keys, fn (string $key) => str_contains($key, 'honeypot'))));
    }

    public function test_a_failing_cache_lets_requests_through_and_the_trap_is_still_reported(): void
    {
        $spy = $this->spyOnCache(failHoneypotKeys: true);
        $this->remember(60);

        $this->requestFrom(self::TRAPPER, '/wp-login.php')->assertForbidden();
        $this->requestFrom(self::TRAPPER, '/blog/hello')->assertOk();

        $this->assertSame(1, AiThreatLog::where('threat_type', 'honeypot_trap')->count());

        // Positive control: the cache was asked, and refused
        $this->assertGreaterThan(0, $spy->failures);
    }

    public function test_a_whitelisted_address_is_never_remembered(): void
    {
        config()->set('ai-guard.false_positives.whitelist_ips', [self::TRAPPER]);
        $this->remember(60);

        $this->requestFrom(self::TRAPPER, '/wp-login.php')->assertOk();
        $this->requestFrom(self::TRAPPER, '/blog/hello')->assertOk();

        // Positive control: the memory is on for everyone else
        $this->requestFrom(self::NEIGHBOUR, '/wp-login.php')->assertForbidden();
        $this->requestFrom(self::NEIGHBOUR, '/blog/hello')->assertForbidden();
    }

    /**
     * @return array<string, array{mixed}>
     */
    public static function invalidMinutes(): array
    {
        return [
            'zero' => [0],
            'negative' => [-5],
            'fraction' => [1.5],
            'words' => ['an hour'],
            'true' => [true],
            'over a year' => [525601],
        ];
    }

    /**
     * @dataProvider invalidMinutes
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('invalidMinutes')]
    public function test_an_invalid_block_minutes_turns_the_memory_off_with_one_warning(mixed $minutes): void
    {
        Log::spy();
        $this->remember($minutes);

        $this->requestFrom(self::TRAPPER, '/wp-login.php')->assertForbidden();
        $this->requestFrom(self::TRAPPER, '/blog/hello')->assertOk();
        $this->requestFrom(self::TRAPPER, '/blog/again')->assertOk();

        // Once per process: the service built again in the same process does not repeat it
        $this->refreshAiGuard();
        $this->requestFrom(self::TRAPPER, '/blog/once-more')->assertOk();

        Log::shouldHaveReceived('warning')
            ->withArgs(fn ($message) => is_string($message) && str_contains($message, 'honeypot.block_minutes'))
            ->once();
    }
}

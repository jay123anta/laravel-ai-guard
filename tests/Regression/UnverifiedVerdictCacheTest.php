<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Services\BotVerifier;
use JayAnta\AiGuard\Support\DnsResolver;
use JayAnta\AiGuard\Tests\Support\FakeDnsResolver;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * A failed PTR lookup is not a verdict, but repeating it on every request makes each request from
 * that address wait on a blocking lookup, which an attacker can multiply. Failed-lookup verdicts
 * are kept for bot_verification.unverified_cache_seconds (30), under their own cache key.
 */
class UnverifiedVerdictCacheTest extends TestCase
{
    private const APPLEBOT = 'Mozilla/5.0 (Macintosh) AppleWebKit/605 (KHTML, like Gecko) Version/17 Safari/605 (Applebot/0.1; +http://www.apple.com/go/applebot)';

    private FakeDnsResolver $dns;

    protected function setUp(): void
    {
        parent::setUp();

        $this->dns = new FakeDnsResolver;
        $this->app->instance(DnsResolver::class, $this->dns);

        config()->set('ai-guard.bot_verification.enabled', true);
        $this->refreshAiGuard();

        Http::fake(['*' => Http::response('unavailable', 503)]);
    }

    /** A fresh request each time, so only the cache (not the per-request memo) can save a lookup */
    private function verifyFrom(string $ip): array
    {
        return AiGuard::verifyBot(Request::create('/page', 'GET', [], [], [], [
            'REMOTE_ADDR' => $ip,
            'HTTP_USER_AGENT' => self::APPLEBOT,
        ]));
    }

    /**
     * Regression for AG-24 (failed lookups are cached briefly)
     */
    public function test_two_requests_within_the_window_make_one_dns_lookup(): void
    {
        $this->dns->failing = true;

        $this->assertSame(BotVerifier::UNVERIFIED, $this->verifyFrom('17.58.102.3')['status']);
        $this->travel(20)->seconds();
        $this->assertSame(BotVerifier::UNVERIFIED, $this->verifyFrom('17.58.102.3')['status']);

        $this->assertSame(1, $this->dns->reverseLookups);
    }

    /**
     * Regression for AG-24 (…and only briefly)
     */
    public function test_a_new_lookup_is_made_after_the_window(): void
    {
        $this->dns->failing = true;

        $this->assertSame(BotVerifier::UNVERIFIED, $this->verifyFrom('17.58.102.4')['status']);
        $this->travel(31)->seconds();
        $this->assertSame(BotVerifier::UNVERIFIED, $this->verifyFrom('17.58.102.4')['status']);

        $this->assertSame(2, $this->dns->reverseLookups);
    }

    /**
     * Regression for AG-24 (0 turns the unverified cache off)
     */
    public function test_a_zero_window_disables_the_unverified_cache(): void
    {
        config()->set('ai-guard.bot_verification.unverified_cache_seconds', 0);
        $this->refreshAiGuard();
        $this->app->instance(DnsResolver::class, $this->dns);
        $this->dns->failing = true;

        $this->assertSame(BotVerifier::UNVERIFIED, $this->verifyFrom('17.58.102.5')['status']);
        $this->assertSame(BotVerifier::UNVERIFIED, $this->verifyFrom('17.58.102.5')['status']);

        $this->assertSame(2, $this->dns->reverseLookups);
    }

    /**
     * Regression for AG-24 (a failed lookup never replaces a cached spoofed verdict for the same address)
     */
    public function test_a_failed_lookup_never_replaces_a_cached_spoofed_verdict(): void
    {
        // No PTR record: spoofed, and cached
        $this->assertSame(BotVerifier::SPOOFED, $this->verifyFrom('203.0.113.60')['status']);
        $this->assertSame(1, $this->dns->reverseLookups);

        // The resolver then goes down: the cached spoofed verdict still answers, with no lookup
        $this->dns->failing = true;
        $this->travel(31)->seconds();

        $verdict = $this->verifyFrom('203.0.113.60');
        $this->assertSame(BotVerifier::SPOOFED, $verdict['status']);
        $this->assertStringContainsString('reverse DNS does not confirm', (string) $verdict['detail']);
        $this->assertSame(1, $this->dns->reverseLookups);
    }
}

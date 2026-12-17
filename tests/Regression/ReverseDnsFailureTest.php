<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Http\Middleware\AiGuardMiddleware;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Services\BotVerifier;
use JayAnta\AiGuard\Support\DnsResolver;
use JayAnta\AiGuard\Tests\Support\FakeDnsResolver;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * A reverse lookup that fails (resolver down or timing out) is not evidence of impersonation: the
 * claim is unverified, not spoofed. A lookup that succeeds and finds no PTR record is evidence:
 * every crawler address the operators publish has one, so the claim is spoofed.
 */
class ReverseDnsFailureTest extends TestCase
{
    private const GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

    private const APPLEBOT = 'Mozilla/5.0 (Macintosh) AppleWebKit/605 (KHTML, like Gecko) Version/17 Safari/605 (Applebot/0.1; +http://www.apple.com/go/applebot)';

    private FakeDnsResolver $dns;

    protected function setUp(): void
    {
        parent::setUp();

        $this->dns = new FakeDnsResolver;
        $this->app->instance(DnsResolver::class, $this->dns);

        config()->set('ai-guard.bot_verification.enabled', true);
        config()->set('ai-guard.mode', 'block');
        $this->refreshAiGuard();

        // Published range lists unreachable too, so reverse DNS is the only evidence available
        Http::fake(['*' => Http::response('unavailable', 503)]);

        Route::middleware(AiGuardMiddleware::class)->get('/page', fn () => response('ok'));
    }

    private function visitFrom(string $ip, string $userAgent)
    {
        return $this->withServerVariables(['REMOTE_ADDR' => $ip])
            ->withHeaders(['User-Agent' => $userAgent, 'Accept-Language' => 'en'])
            ->get('/page');
    }

    private function verifyFrom(string $ip, string $userAgent): array
    {
        return AiGuard::verifyBot(Request::create('/page', 'GET', [], [], [], [
            'REMOTE_ADDR' => $ip,
            'HTTP_USER_AGENT' => $userAgent,
        ]));
    }

    /**
     * Regression for AG-24
     */
    public function test_dns_resolver_failure_leaves_a_real_crawler_unverified_and_unblocked(): void
    {
        $this->dns->failing = true;

        $this->visitFrom('17.58.100.1', self::APPLEBOT)->assertOk();

        $this->assertSame(0, AiThreatLog::where('threat_type', 'spoofed_bot')->count());
        $this->assertSame(BotVerifier::UNVERIFIED, $this->app['request']->attributes->get('ai_guard.verdict')['verification']['status']);
    }

    /**
     * Regression for AG-24
     */
    public function test_googlebot_during_a_dns_failure_is_unverified_not_blocked(): void
    {
        $this->dns->failing = true;

        $this->visitFrom('66.249.66.1', self::GOOGLEBOT)->assertOk();

        $this->assertSame(0, AiThreatLog::where('threat_type', 'spoofed_bot')->count());

        $verdict = $this->verifyFrom('66.249.66.1', self::GOOGLEBOT);
        $this->assertSame(BotVerifier::UNVERIFIED, $verdict['status']);
        $this->assertStringContainsString('reverse DNS unavailable', (string) $verdict['detail']);
    }

    /**
     * Regression for AG-24 (the lookup succeeded and there is no PTR record: an impostor, as in 3.1)
     */
    public function test_no_ptr_record_for_a_claimed_crawler_is_spoofed_and_blocked(): void
    {
        $this->visitFrom('203.0.113.50', self::APPLEBOT)
            ->assertStatus(403)
            ->assertJson(['threat_type' => 'spoofed_bot']);

        $log = AiThreatLog::sole();
        $this->assertSame('spoofed_bot', $log->threat_type);
        $this->assertSame('spoofed', $log->bot_verification);
        $this->assertStringContainsString('reverse DNS does not confirm', $log->matched_pattern);
    }

    /**
     * Regression for AG-24 (positive control: a PTR that names someone else's host is still spoofed)
     */
    public function test_ptr_to_an_unrelated_host_is_still_spoofed_and_blocked(): void
    {
        $this->dns->ptr['203.0.113.9'] = 'host.attacker.example';
        $this->dns->addresses['host.attacker.example'] = ['203.0.113.9'];

        $this->visitFrom('203.0.113.9', self::GOOGLEBOT)
            ->assertStatus(403)
            ->assertJson(['threat_type' => 'spoofed_bot']);

        $log = AiThreatLog::sole();
        $this->assertSame('spoofed', $log->bot_verification);
        $this->assertStringContainsString('reverse DNS does not confirm', $log->matched_pattern);
    }

    /**
     * Regression for AG-24 (a failed lookup is never kept as a lasting verdict: once the short
     * unverified window passes, the next request checks again)
     */
    public function test_dns_failure_verdict_is_rechecked_after_the_unverified_window(): void
    {
        $this->dns->failing = true;
        $this->assertSame(BotVerifier::UNVERIFIED, $this->verifyFrom('17.58.101.2', self::APPLEBOT)['status']);

        // The resolver recovers
        $this->dns->failing = false;
        $this->dns->ptr['17.58.101.2'] = '17-58-101-2.applebot.apple.com';
        $this->dns->addresses['17-58-101-2.applebot.apple.com'] = ['17.58.101.2'];

        // Past the 30-second unverified window, well inside the 5-minute retry for other DNS verdicts
        $this->travel(31)->seconds();

        $this->assertSame(BotVerifier::VERIFIED, $this->verifyFrom('17.58.101.2', self::APPLEBOT)['status']);
    }
}

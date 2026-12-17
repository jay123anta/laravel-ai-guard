<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Http\Middleware\AiGuardMiddleware;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Services\BotVerifier;
use JayAnta\AiGuard\Support\DnsResolver;
use JayAnta\AiGuard\Tests\Support\FakeDnsResolver;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * Every Google Cloud VM has a forward-confirming PTR under *.bc.googleusercontent.com, so a
 * Googlebot entry that trusts the bare googleusercontent.com suffix verifies any VM. Google's
 * user-owned fetchers resolve under *.gae.googleusercontent.com, and GoogleOther and
 * Google-InspectionTool are hosted under googlebot.com like Googlebot: no Google crawler rule
 * may trust googleusercontent.com or any subdomain of it.
 */
class GooglebotReverseDnsTest extends TestCase
{
    private const GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

    private const SUFFIX_WARNING = 'AI Guard: googleusercontent.com is not a Google crawler suffix (any Google Cloud VM can hold a matching PTR record); it and its subdomains have been removed from the reverse_dns list of every Google crawler rule. Update your published config.';

    private FakeDnsResolver $dns;

    protected function setUp(): void
    {
        parent::setUp();

        $this->dns = new FakeDnsResolver;

        // A Google Cloud VM (live lookups confirm this shape: 34.66.10.10 -> 10.10.66.34.bc.googleusercontent.com)
        $this->dns->ptr['34.66.10.10'] = '10.10.66.34.bc.googleusercontent.com';
        $this->dns->addresses['10.10.66.34.bc.googleusercontent.com'] = ['34.66.10.10'];

        // Google's documented Googlebot masks: crawl-***-***-***-***.googlebot.com and geo-crawl-***.geo.googlebot.com
        $this->dns->ptr['66.249.66.1'] = 'crawl-66-249-66-1.googlebot.com';
        $this->dns->addresses['crawl-66-249-66-1.googlebot.com'] = ['66.249.66.1'];
        $this->dns->ptr['35.247.243.240'] = 'geo-crawl-35-247-243-240.geo.googlebot.com';
        $this->dns->addresses['geo-crawl-35-247-243-240.geo.googlebot.com'] = ['35.247.243.240'];

        // A user-owned Google fetcher host (Google's mask: ***-***-***-***.gae.googleusercontent.com)
        $this->dns->ptr['107.178.200.1'] = '107-178-200-1.gae.googleusercontent.com';
        $this->dns->addresses['107-178-200-1.gae.googleusercontent.com'] = ['107.178.200.1'];

        $this->app->instance(DnsResolver::class, $this->dns);
        config()->set('ai-guard.bot_verification.enabled', true);
        config()->set('ai-guard.bot_verification.methods', ['reverse_dns']);
        $this->refreshAiGuard();
    }

    private function verifyFrom(string $ip, string $userAgent = self::GOOGLEBOT): array
    {
        return AiGuard::verifyBot(Request::create('/page', 'GET', [], [], [], [
            'REMOTE_ADDR' => $ip,
            'HTTP_USER_AGENT' => $userAgent,
        ]));
    }

    /**
     * Regression for AG-02
     */
    public function test_google_cloud_vm_does_not_verify_as_googlebot(): void
    {
        $verdict = $this->verifyFrom('34.66.10.10');

        $this->assertSame(BotVerifier::SPOOFED, $verdict['status']);
        $this->assertSame('reverse_dns', $verdict['method']);
        $this->assertStringContainsString('reverse DNS does not confirm', (string) $verdict['detail']);
    }

    /**
     * Regression for AG-02 (positive control: genuine Googlebot hosts still verify)
     */
    public function test_genuine_googlebot_host_still_verifies(): void
    {
        foreach (['66.249.66.1', '35.247.243.240'] as $ip) {
            $verdict = $this->verifyFrom($ip);

            $this->assertSame(BotVerifier::VERIFIED, $verdict['status'], $ip);
            $this->assertSame('reverse_dns', $verdict['method'], $ip);
            $this->assertSame('Googlebot', $verdict['identity'], $ip);
        }
    }

    /**
     * Regression for AG-02 (end to end: block mode reports the VM as a spoofed Googlebot)
     */
    public function test_google_cloud_vm_claiming_googlebot_is_blocked_as_spoofed(): void
    {
        config()->set('ai-guard.mode', 'block');
        $this->refreshAiGuard();
        Route::middleware(AiGuardMiddleware::class)->get('/page', fn () => response('ok'));

        $this->withServerVariables(['REMOTE_ADDR' => '34.66.10.10'])
            ->withHeaders(['User-Agent' => self::GOOGLEBOT, 'Accept-Language' => 'en'])
            ->get('/page')
            ->assertStatus(403)
            ->assertJson(['threat_type' => 'spoofed_bot']);

        $this->assertSame('spoofed', AiThreatLog::sole()->bot_verification);
    }

    /**
     * Regression for AG-02 (no shipped crawler entry trusts the suffix customer VMs share)
     */
    public function test_shipped_googlebot_suffixes_exclude_googleusercontent(): void
    {
        $shipped = require __DIR__.'/../../config/ai-guard.php';
        $suffixes = $shipped['bot_verification']['crawlers']['Googlebot']['reverse_dns'];

        $this->assertContains('googlebot.com', $suffixes);
        foreach ($shipped['bot_verification']['crawlers'] as $token => $rule) {
            foreach ($rule['reverse_dns'] ?? [] as $suffix) {
                $this->assertStringEndsNotWith('googleusercontent.com', $suffix, $token);
            }
        }
    }

    /**
     * Regression for AG-02 (a gae.googleusercontent.com host is not Googlebot, even when a published rule lists that subdomain)
     */
    public function test_gae_googleusercontent_host_claiming_googlebot_is_spoofed(): void
    {
        config()->set('ai-guard.bot_verification.crawlers.Googlebot.reverse_dns', ['googlebot.com', 'gae.googleusercontent.com']);
        $this->refreshAiGuard();
        Log::spy();

        $verdict = $this->verifyFrom('107.178.200.1');

        $this->assertSame(BotVerifier::SPOOFED, $verdict['status']);
        $this->assertSame('reverse_dns', $verdict['method']);

        // Positive control: the same rule still verifies a real Googlebot host
        $this->assertSame(BotVerifier::VERIFIED, $this->verifyFrom('66.249.66.1')['status']);

        Log::shouldHaveReceived('warning')->withArgs(fn ($message) => $message === self::SUFFIX_WARNING)->once();
    }

    /**
     * Regression for AG-02 (GoogleOther and Google-InspectionTool lose googleusercontent.com, bare or as a subdomain, with one warning)
     */
    public function test_other_google_crawlers_do_not_verify_from_a_google_cloud_vm(): void
    {
        config()->set('ai-guard.bot_verification.crawlers.GoogleOther', ['reverse_dns' => ['googlebot.com', 'GoogleUserContent.com.']]);
        config()->set('ai-guard.bot_verification.crawlers.Google-InspectionTool', ['reverse_dns' => ['googlebot.com', ' bc.googleusercontent.com']]);
        $this->refreshAiGuard();
        Log::spy();

        $crawlers = [
            'GoogleOther' => 'Mozilla/5.0 (compatible; GoogleOther)',
            'Google-InspectionTool' => 'Mozilla/5.0 (compatible; Google-InspectionTool/1.0;)',
        ];

        foreach ($crawlers as $token => $userAgent) {
            // Positive control: the claim is read as this crawler and a googlebot.com host verifies
            $genuine = $this->verifyFrom('66.249.66.1', $userAgent);
            $this->assertSame(BotVerifier::VERIFIED, $genuine['status'], $token);
            $this->assertSame($token, $genuine['identity'], $token);

            $vm = $this->verifyFrom('34.66.10.10', $userAgent);
            $this->assertSame(BotVerifier::SPOOFED, $vm['status'], $token);
            $this->assertSame('reverse_dns', $vm['method'], $token);
        }

        // Both rules were stripped; the warning is logged once for the process
        Log::shouldHaveReceived('warning')->withArgs(fn ($message) => $message === self::SUFFIX_WARNING)->once();

        // Runtime only: the configured values are left as they were
        $this->assertContains('GoogleUserContent.com.', config('ai-guard.bot_verification.crawlers.GoogleOther.reverse_dns'));
    }

    /**
     * Regression for AG-02 (crawlers outside Google keep their own suffixes)
     */
    public function test_rules_for_non_google_crawlers_are_not_filtered(): void
    {
        // An app that verifies its own crawler on Google Cloud: its rule name does not start with "Google"
        config()->set('ai-guard.bot_verification.crawlers.AcmeBot', ['reverse_dns' => ['bc.googleusercontent.com']]);
        $this->refreshAiGuard();
        Log::spy();

        $verdict = $this->verifyFrom('34.66.10.10', 'AcmeBot/1.0');

        $this->assertSame(BotVerifier::VERIFIED, $verdict['status']);
        $this->assertSame('AcmeBot', $verdict['identity']);
        Log::shouldNotHaveReceived('warning');
    }
}

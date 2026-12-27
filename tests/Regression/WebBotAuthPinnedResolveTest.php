<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use JayAnta\AiGuard\Http\Middleware\AiGuardMiddleware;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Support\DnsResolver;
use JayAnta\AiGuard\Tests\Support\FakeDnsResolver;
use JayAnta\AiGuard\Tests\Support\WebBotAuthSigner;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * With web_bot_auth.allow_any_agent, the Signature-Agent host is attacker-controlled, so its
 * addresses are checked (public only) before its key directory is fetched. The check resolved the
 * host with PHP's resolver and the fetch let the HTTP client resolve it again: a DNS-rebinding
 * host could answer a public address the first time and an internal one the second. The fetch is
 * now pinned to the addresses that were checked (CURLOPT_RESOLVE), so the host is resolved once.
 * Trusted agents and directory_overrides are configured by the app and are fetched as before.
 */
class WebBotAuthPinnedResolveTest extends TestCase
{
    private const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36';

    private string $secret;

    private string $public;

    private FakeDnsResolver $dns;

    /** @var list<array{url: string, options: array<string, mixed>}> */
    private array $fetches = [];

    protected function setUp(): void
    {
        parent::setUp();

        [$this->secret, $this->public] = WebBotAuthSigner::keypair();

        $this->dns = new FakeDnsResolver;
        $this->dns->addresses['public-agent.example'] = ['93.184.216.34', '93.184.216.35'];
        $this->dns->addresses['v6-agent.example'] = ['2606:2800:220:1:248:1893:25c8:1946'];
        $this->app->instance(DnsResolver::class, $this->dns);

        config()->set('ai-guard.bot_verification.enabled', true);
        config()->set('ai-guard.bot_verification.web_bot_auth.trusted_agents', ['https://chatgpt.com']);
        config()->set('ai-guard.bot_verification.web_bot_auth.allow_any_agent', true);
        $this->refreshAiGuard();

        Http::fake(function (HttpRequest $request, array $options) {
            $this->fetches[] = ['url' => $request->url(), 'options' => $options];

            return Http::response(['keys' => [WebBotAuthSigner::jwk($this->public)]]);
        });

        Route::middleware(AiGuardMiddleware::class)->get('/page', fn () => response('ok'));
    }

    private function signedGet(string $agent): TestResponse
    {
        $headers = WebBotAuthSigner::headers($this->secret, $this->public, 'localhost', $agent, []);

        return $this->withHeaders(array_merge(['User-Agent' => self::CHROME, 'Accept-Language' => 'en'], $headers))->get('/page');
    }

    /**
     * @return list<string>|null
     */
    private function pinFor(string $url): ?array
    {
        foreach ($this->fetches as $fetch) {
            if ($fetch['url'] === $url) {
                return $fetch['options']['curl'][CURLOPT_RESOLVE] ?? null;
            }
        }

        $this->fail("{$url} was not fetched");
    }

    public function test_an_untrusted_agent_directory_is_fetched_from_the_addresses_that_were_checked(): void
    {
        $this->signedGet('https://public-agent.example')->assertOk();

        // Positive control: the signature verified with the fetched key
        $this->assertSame('verified', AiThreatLog::sole()->bot_verification);

        $this->assertSame(
            ['public-agent.example:443:93.184.216.34,93.184.216.35'],
            $this->pinFor('https://public-agent.example/.well-known/http-message-signatures-directory')
        );

        // One lookup: the check's answer is the one the fetch uses
        $this->assertSame(1, $this->dns->lookups);
    }

    public function test_the_pin_keeps_the_agent_port_and_brackets_an_ipv6_address(): void
    {
        $this->signedGet('https://public-agent.example:8443')->assertOk();
        $this->signedGet('https://v6-agent.example')->assertOk();

        $this->assertSame(
            ['public-agent.example:8443:93.184.216.34,93.184.216.35'],
            $this->pinFor('https://public-agent.example:8443/.well-known/http-message-signatures-directory')
        );
        $this->assertSame(
            ['v6-agent.example:443:[2606:2800:220:1:248:1893:25c8:1946]'],
            $this->pinFor('https://v6-agent.example/.well-known/http-message-signatures-directory')
        );
    }

    public function test_a_trusted_agent_is_fetched_as_configured_without_a_lookup(): void
    {
        $this->signedGet('https://chatgpt.com')->assertOk();

        $this->assertSame('verified', AiThreatLog::sole()->bot_verification);
        $this->assertNull($this->pinFor('https://chatgpt.com/.well-known/http-message-signatures-directory'));
        $this->assertSame(0, $this->dns->lookups);
    }

    public function test_an_agent_with_an_internal_address_is_still_never_fetched(): void
    {
        $this->dns->addresses['rebinding.example'] = ['93.184.216.34', '127.0.0.1'];

        $this->signedGet('https://rebinding.example')->assertOk();
        $this->assertSame([], $this->fetches);

        // Positive control: a public agent in the same app is fetched
        $this->signedGet('https://public-agent.example')->assertOk();
        $this->assertCount(1, $this->fetches);
    }
}

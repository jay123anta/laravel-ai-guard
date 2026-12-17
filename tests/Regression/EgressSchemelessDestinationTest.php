<?php

namespace JayAnta\AiGuard\Tests\Regression;

use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Support\UrlHost;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * An argument without a scheme was read as a destination only when the whole value was a clean
 * hostname. Laravel's HTTP client (curl) sends "203.0.113.7/collect?d=…" to http://203.0.113.7,
 * so an egress tool handed an IPv4 address, or a host spelled with characters a hostname cannot
 * hold, reached it with the egress allow-list seeing no destination at all.
 */
class EgressSchemelessDestinationTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config()->set('ai-guard.llm_guard.tools.policies', ['send' => ['effect' => 'egress']]);
        config()->set('ai-guard.llm_guard.tools.egress_domains', ['api.example.com']);
        $this->refreshAiGuard();
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function destinations(): array
    {
        return [
            'ipv4 with a path' => ['203.0.113.7/collect?d=SECRET'],
            'ipv4 with a port' => ['203.0.113.7:8080/collect'],
            'bare ipv4' => ['203.0.113.7'],
            'loopback' => ['127.0.0.1:8765/collect?d=SECRET'],
            'underscore host' => ['api.example.com_.evil.test/collect'],
            'ideographic full stop' => ["api.example.com\u{3002}evil.test/collect"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('destinations')]
    public function test_a_schemeless_destination_is_checked(string $value): void
    {
        // Positive controls: an allowed schemeless host passes; values that are not addresses pass
        $this->assertTrue(AiGuard::authorizeTool('send', ['url' => 'api.example.com/hook?d=1'])->allowed());
        $this->assertTrue(AiGuard::authorizeTool('send', ['note' => 'version 1.5', 'count' => '42', 'body' => 'Hello there'])->allowed());

        $this->assertNotSame([], UrlHost::hostsIn(['url' => $value]), $value);
        $this->assertTrue(AiGuard::authorizeTool('send', ['url' => $value])->denied(), $value);
    }
}

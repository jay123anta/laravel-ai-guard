<?php

namespace JayAnta\AiGuard\Tests\Regression;

use JayAnta\AiGuard\Support\DnsResolver;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * reverseLookup() asks dns_get_record() for the PTR name directly, which is what lets it tell
 * "no record" ([]) from "lookup failed" (false). These checks need no network.
 */
class DnsResolverTest extends TestCase
{
    private function ptrName(string $ip): ?string
    {
        return (new \ReflectionMethod(DnsResolver::class, 'ptrName'))->invoke(null, $ip);
    }

    /**
     * Regression for AG-24 (the queried name is the reverse-DNS name of the address)
     */
    public function test_ptr_names_for_ipv4_and_ipv6(): void
    {
        $this->assertSame('1.66.249.66.in-addr.arpa', $this->ptrName('66.249.66.1'));
        $this->assertSame(
            '8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa',
            $this->ptrName('2001:4860:4860::8888')
        );
        $this->assertNull($this->ptrName('not-an-ip'));
    }

    /**
     * Regression for AG-24 (an address that cannot be looked up is a failed lookup, not "no record")
     */
    public function test_an_unparseable_address_is_a_failed_lookup(): void
    {
        $this->assertSame(['status' => DnsResolver::FAILED, 'host' => null], (new DnsResolver)->reverseLookup('not-an-ip'));
    }

    /**
     * Regression for AG-24 (a resolver written for 3.1, overriding only reverse(), keeps working)
     */
    public function test_a_resolver_that_overrides_only_reverse_keeps_working(): void
    {
        $resolver = new class extends DnsResolver
        {
            public function reverse(string $ip): ?string
            {
                return $ip === '198.51.100.1' ? 'crawl.example.com' : null;
            }
        };

        $this->assertSame(['status' => DnsResolver::FOUND, 'host' => 'crawl.example.com'], $resolver->reverseLookup('198.51.100.1'));

        // No answer from reverse() cannot say "no record", so it is a failed lookup (unverified)
        $this->assertSame(['status' => DnsResolver::FAILED, 'host' => null], $resolver->reverseLookup('198.51.100.2'));
    }
}

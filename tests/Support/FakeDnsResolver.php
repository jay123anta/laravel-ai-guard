<?php

namespace JayAnta\AiGuard\Tests\Support;

use JayAnta\AiGuard\Support\DnsResolver;

class FakeDnsResolver extends DnsResolver
{
    /** @var array<string, string> ip => PTR hostname; an address not listed has no PTR record */
    public array $ptr = [];

    /** @var array<string, array<int, string>> hostname => addresses */
    public array $addresses = [];

    /** The resolver is down: every PTR lookup fails, with no answer at all */
    public bool $failing = false;

    public int $lookups = 0;

    /** PTR lookups only, through either method */
    public int $reverseLookups = 0;

    public function reverse(string $ip): ?string
    {
        $this->lookups++;
        $this->reverseLookups++;

        return $this->failing ? null : ($this->ptr[$ip] ?? null);
    }

    /**
     * Status strings rather than DnsResolver's constants, so this fake also runs against
     * releases that predate reverseLookup() (they call reverse() instead).
     *
     * @return array{status: string, host: string|null}
     */
    public function reverseLookup(string $ip): array
    {
        $this->lookups++;
        $this->reverseLookups++;

        if ($this->failing) {
            return ['status' => 'failed', 'host' => null];
        }

        return isset($this->ptr[$ip])
            ? ['status' => 'found', 'host' => $this->ptr[$ip]]
            : ['status' => 'no_record', 'host' => null];
    }

    public function forward(string $host): array
    {
        $this->lookups++;

        return $this->addresses[strtolower(rtrim($host, '.'))] ?? [];
    }
}

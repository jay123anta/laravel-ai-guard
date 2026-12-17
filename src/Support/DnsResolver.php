<?php

namespace JayAnta\AiGuard\Support;

/**
 * Thin DNS wrapper so bot verification can be tested without real lookups.
 */
class DnsResolver
{
    /** reverseLookup(): the PTR record was found */
    public const FOUND = 'found';

    /** reverseLookup(): the lookup succeeded and the address has no PTR record */
    public const NO_RECORD = 'no_record';

    /** reverseLookup(): the lookup failed (resolver error or timeout), so nothing is known */
    public const FAILED = 'failed';

    /**
     * PTR lookup. Null when there is no answer: the address has no reverse record, or the
     * resolver failed or timed out. gethostbyaddr() returns the address unchanged in each case,
     * so they cannot be told apart here. Bot verification uses reverseLookup(), which can.
     */
    public function reverse(string $ip): ?string
    {
        $host = @gethostbyaddr($ip);

        return ($host === false || $host === $ip || $host === '') ? null : $host;
    }

    /**
     * PTR lookup that tells "no record" from "lookup failed". dns_get_record() returns [] when the
     * name does not exist or has no PTR (NXDOMAIN, NODATA) and false when the lookup fails
     * (SERVFAIL, timeout, unreachable resolver) — on Linux (res_search) and Windows (DnsQuery).
     *
     * @return array{status: string, host: string|null} status is FOUND, NO_RECORD or FAILED
     */
    public function reverseLookup(string $ip): array
    {
        // A resolver written against 3.1 that overrides only reverse() keeps working: its answer
        // is used, and no answer counts as a failed lookup, since it cannot say more
        $usesOwnReverse = (new \ReflectionMethod($this, 'reverse'))->getDeclaringClass()->getName() !== self::class;
        $name = self::ptrName($ip);

        if ($usesOwnReverse || $name === null || ! function_exists('dns_get_record')) {
            $host = $this->reverse($ip);

            return $host === null
                ? ['status' => self::FAILED, 'host' => null]
                : ['status' => self::FOUND, 'host' => $host];
        }

        $records = @dns_get_record($name, DNS_PTR);

        if ($records === false) {
            return ['status' => self::FAILED, 'host' => null];
        }

        foreach ($records as $record) {
            $target = $record['target'] ?? null;
            if (($record['type'] ?? null) === 'PTR' && is_string($target) && $target !== '') {
                return ['status' => self::FOUND, 'host' => $target];
            }
        }

        return ['status' => self::NO_RECORD, 'host' => null];
    }

    /**
     * The reverse-DNS name for an address: 4.3.2.1.in-addr.arpa, or nibbles under ip6.arpa.
     */
    private static function ptrName(string $ip): ?string
    {
        $packed = @inet_pton($ip);

        if ($packed === false) {
            return null;
        }

        if (strlen($packed) === 4) {
            return implode('.', array_reverse(array_map('strval', array_values(unpack('C4', $packed) ?: [])))).'.in-addr.arpa';
        }

        return implode('.', array_reverse(str_split(bin2hex($packed)))).'.ip6.arpa';
    }

    /**
     * A and AAAA lookup.
     *
     * @return array<int, string>
     */
    public function forward(string $host): array
    {
        $ips = @gethostbynamel($host) ?: [];

        if (function_exists('dns_get_record')) {
            foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $record) {
                if (isset($record['ipv6'])) {
                    $ips[] = $record['ipv6'];
                }
            }
        }

        return array_values(array_unique($ips));
    }
}

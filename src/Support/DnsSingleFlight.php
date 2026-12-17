<?php

namespace JayAnta\AiGuard\Support;

use Closure;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Support\Facades\Cache;

/**
 * Bot verification's DNS lookups, bounded in time and shared between requests.
 *
 * PHP's resolver functions (gethostbyaddr, dns_get_record, gethostbynamel) take no timeout: a
 * request that calls one waits until the system resolver gives up. Two bounds are put around them:
 *
 * - Single flight: while one request looks a name up, every other request that needs the same name
 *   waits for that answer, read from the cache, instead of making the same blocking lookup itself.
 * - Timeout: a request waits at most bot_verification.dns_timeout_seconds for another's answer, and
 *   a lookup that took longer than that is not trusted. Either way the answer is a failed lookup
 *   (FAILED for a PTR lookup, no addresses for a forward one), so the claim is left unverified and
 *   is never called spoofed (AG-24).
 *
 * The lookup itself cannot be interrupted, so the one request that makes it still waits for the
 * system resolver. Only the requests waiting on it are bounded.
 *
 * @internal
 */
final class DnsSingleFlight
{
    private const PREFIX = 'ai-guard:dns:';

    // How often a waiting request looks for the answer
    private const POLL_MICROSECONDS = 25_000;

    private float $timeout;

    public function __construct(private DnsResolver $dns, float $timeoutSeconds)
    {
        $this->timeout = max(0.1, $timeoutSeconds);
    }

    /**
     * The timeout from a bot_verification config array: dns_timeout_seconds, 2 when unset.
     *
     * @param  array<string, mixed>  $config
     */
    public static function timeoutFrom(array $config): float
    {
        $seconds = $config['bot_verification']['dns_timeout_seconds'] ?? null;

        return is_numeric($seconds) ? (float) $seconds : 2.0;
    }

    /**
     * DnsResolver::reverseLookup(), shared and bounded. A lookup not answered in time is FAILED.
     *
     * @return array{status: string, host: string|null}
     */
    public function reverseLookup(string $ip): array
    {
        /** @var array{status: string, host: string|null} */
        return $this->shared('ptr|'.$ip, fn () => $this->dns->reverseLookup($ip), ['status' => DnsResolver::FAILED, 'host' => null]);
    }

    /**
     * DnsResolver::forward(), shared and bounded. A lookup not answered in time has no addresses.
     *
     * @return array<int, string>
     */
    public function forward(string $host): array
    {
        /** @var array<int, string> */
        return $this->shared('a|'.strtolower($host), fn () => $this->dns->forward($host), []);
    }

    /**
     * @param  Closure(): array<mixed>  $lookup
     * @param  array<mixed>  $failed  the answer for a lookup that failed or was not answered in time
     * @return array<mixed>
     */
    private function shared(string $query, Closure $lookup, array $failed): array
    {
        if (! Cache::getStore() instanceof LockProvider) {
            return $this->timed($lookup, $failed);
        }

        $key = self::PREFIX.sha1($query);
        $lock = Cache::lock($key.':lock', $this->lockSeconds());

        if (! $lock->get()) {
            return $this->await($key, $failed);
        }

        // This request makes the lookup: the others find its answer under this flight's id
        $flight = bin2hex(random_bytes(8));
        Cache::put($key.':flight', $flight, $this->lockSeconds());
        $result = $failed;

        try {
            $result = $this->timed($lookup, $failed);
        } finally {
            // Written even when the resolver threw, so nobody waits for an answer that never comes
            Cache::put($key.':result:'.$flight, $result, $this->resultSeconds());
            $lock->release();
        }

        return $result;
    }

    /**
     * Wait, up to the timeout, for the answer of the lookup another request is making.
     *
     * @param  array<mixed>  $failed
     * @return array<mixed>
     */
    private function await(string $key, array $failed): array
    {
        $deadline = microtime(true) + $this->timeout;

        do {
            usleep(self::POLL_MICROSECONDS);

            $flight = Cache::get($key.':flight');
            $result = is_string($flight) ? Cache::get($key.':result:'.$flight) : null;

            if (is_array($result)) {
                return $result;
            }
        } while (microtime(true) < $deadline);

        return $failed;
    }

    /**
     * @param  Closure(): array<mixed>  $lookup
     * @param  array<mixed>  $failed
     * @return array<mixed>
     */
    private function timed(Closure $lookup, array $failed): array
    {
        $started = hrtime(true);
        $result = $lookup();

        return (hrtime(true) - $started) / 1e9 > $this->timeout ? $failed : $result;
    }

    // A lookup holds its lock this long at most, should its process die before releasing it
    private function lockSeconds(): int
    {
        return (int) max(30, ceil($this->timeout * 2));
    }

    // Long enough for every waiting request to read the answer; a later request looks up afresh
    private function resultSeconds(): int
    {
        return (int) ceil($this->timeout) + 2;
    }
}

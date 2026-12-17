<?php

namespace JayAnta\AiGuard\Support;

/**
 * A stored threat row as the threat API returns it. Rows written by 3.1 and earlier hold the full
 * request URL and the raw payload, and rewriting them would break the audit chain, so they are
 * masked here, in the response only, with the same ai-guard.audit.redact_payloads rules as new
 * rows and exports. Masking an already-masked value changes nothing.
 *
 * @internal
 */
final class DisplayRedactor
{
    /**
     * @param  array<string, mixed>  $row
     * @return array<string, mixed>
     */
    public static function row(array $row): array
    {
        $redact = (bool) (config('ai-guard.audit.redact_payloads') ?? true);

        if (is_string($row['request_url'] ?? null) && $row['request_url'] !== '') {
            $row['request_url'] = UrlRedactor::forLog($row['request_url'], $redact);
        }

        if ($redact && is_string($row['payload_snippet'] ?? null) && $row['payload_snippet'] !== '') {
            $row['payload_snippet'] = SensitiveDataPatterns::redact($row['payload_snippet']);
        }

        // The stored Referer of a 4.0 row is already masked; masking it again changes nothing
        if (is_array($row['headers_snapshot'] ?? null) && is_string($row['headers_snapshot']['Referer'] ?? null)) {
            $row['headers_snapshot']['Referer'] = UrlRedactor::forLog($row['headers_snapshot']['Referer'], $redact);
        }

        return $row;
    }
}

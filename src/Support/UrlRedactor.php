<?php

namespace JayAnta\AiGuard\Support;

/**
 * The request URL as it may be stored and exported. A query string carries prompts sent by GET
 * and secrets no pattern recognises (OAuth codes, reset tokens), so with redaction on — the
 * default, ai-guard.audit.redact_payloads — only the path is kept and the query string becomes
 * "?[REDACTED]". With redaction off, the query string is kept, with the secrets and personal
 * data that SensitiveDataPatterns recognises masked.
 *
 * The one helper behind ai_threat_logs.request_url and every export of it (SIEM JSON and CEF,
 * OTLP, the log channel). Applying it twice gives the same result.
 *
 * @internal
 */
final class UrlRedactor
{
    public const QUERY_PLACEHOLDER = '[REDACTED]';

    public static function forLog(string $url, bool $redact = true): string
    {
        $cut = strpos($url, '?');
        if ($cut === false) {
            return $url;
        }

        $base = substr($url, 0, $cut);
        $query = substr($url, $cut + 1);

        if ($query === '') {
            return $base;
        }

        return $base.'?'.($redact ? self::QUERY_PLACEHOLDER : self::maskQuery($query));
    }

    /**
     * Mask each query value (or bare segment) that holds a recognised secret, leaving the rest as sent.
     */
    private static function maskQuery(string $query): string
    {
        $segments = explode('&', $query);

        foreach ($segments as $i => $segment) {
            $parts = explode('=', $segment, 2);
            $hasValue = count($parts) === 2;
            $raw = $hasValue ? $parts[1] : $parts[0];

            if ($raw === '') {
                continue;
            }

            $decoded = urldecode($raw);
            $masked = SensitiveDataPatterns::redact($decoded);

            if ($masked !== $decoded) {
                $segments[$i] = $hasValue ? $parts[0].'='.$masked : $masked;
            }
        }

        return implode('&', $segments);
    }
}

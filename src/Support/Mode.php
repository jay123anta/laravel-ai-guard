<?php

namespace JayAnta\AiGuard\Support;

/**
 * The ai-guard.mode setting, read the same way everywhere it decides an action. The value is
 * compared after trim() and strtolower(), so 'Block' and ' block ' mean block. Anything else
 * that is not a known mode runs as log_only; the service provider logs it once at boot.
 */
final class Mode
{
    public const LOG_ONLY = 'log_only';

    public const BLOCK = 'block';

    public const RATE_LIMIT = 'rate_limit';

    public const VALID = [self::LOG_ONLY, self::BLOCK, self::RATE_LIMIT];

    /**
     * The mode in effect for a configured value: a known mode, or log_only.
     */
    public static function normalize(mixed $value): string
    {
        $mode = self::clean($value);

        return in_array($mode, self::VALID, true) ? $mode : self::LOG_ONLY;
    }

    /**
     * The mode in effect, from config('ai-guard.mode') or from the given ai-guard config array.
     *
     * @param  array<string, mixed>|null  $config
     */
    public static function current(?array $config = null): string
    {
        return self::normalize($config === null ? config('ai-guard.mode') : ($config['mode'] ?? null));
    }

    public static function blocks(?array $config = null): bool
    {
        return self::current($config) === self::BLOCK;
    }

    /**
     * The configured value when it is set but is not a known mode, or null. An unset mode is the
     * default (log_only), not an error.
     */
    public static function unknown(mixed $value): ?string
    {
        if ($value === null) {
            return null;
        }

        $mode = self::clean($value);

        if (in_array($mode, self::VALID, true)) {
            return null;
        }

        return is_scalar($value) ? (string) $value : get_debug_type($value);
    }

    private static function clean(mixed $value): string
    {
        return is_string($value) ? strtolower(trim($value)) : '';
    }
}

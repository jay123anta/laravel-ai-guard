<?php

namespace JayAnta\AiGuard\Services;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Throwable;

class HoneypotService
{
    /**
     * The longest trap memory honeypot.block_minutes accepts: a year.
     */
    private const MAX_BLOCK_MINUTES = 525_600;

    private const MEMORY_PREFIX = 'ai-guard:honeypot:';

    private static bool $warnedAboutBlockMinutes = false;

    private array $config;

    private array $trapPaths;

    /**
     * How long a trap hit is held against the client's address; null when trap memory is off.
     */
    private ?int $blockMinutes;

    public function __construct(array $config)
    {
        $this->config = $config;
        $this->trapPaths = $config['honeypot']['trap_paths'] ?? self::getDefaultTrapPaths();
        $this->blockMinutes = self::blockMinutesFrom($config['honeypot']['block_minutes'] ?? null);
    }

    public function detect(Request $request): array
    {
        if (! ($this->config['honeypot']['enabled'] ?? false)) {
            return $this->buildEmptyResult();
        }

        $path = '/'.ltrim($request->path(), '/');

        foreach ($this->trapPaths as $trapPath) {
            if (strcasecmp($path, $trapPath) === 0) {
                $this->rememberClient($request, $trapPath);

                return [
                    'detected' => true,
                    'threat_type' => 'honeypot_trap',
                    'threat_source' => 'honeypot',
                    'confidence_score' => 100,
                    'matched_pattern' => $trapPath,
                ];
            }
        }

        return $this->rememberedTrap($request) ?? $this->buildEmptyResult();
    }

    /**
     * Hold a trap hit against the client's address for block_minutes. Only a trap hit writes the
     * entry, so the time runs from the latest hit and a client that keeps retrying is let back in.
     */
    private function rememberClient(Request $request, string $trapPath): void
    {
        $key = $this->memoryKey($request);

        if ($key === null) {
            return;
        }

        try {
            Cache::put($key, $trapPath, $this->blockMinutes * 60);
        } catch (Throwable) {
            // A cache that cannot be written leaves the address unremembered; the hit is still reported
        }
    }

    /**
     * A trap hit held against the client's address, reported like the hit itself.
     */
    private function rememberedTrap(Request $request): ?array
    {
        $key = $this->memoryKey($request);

        if ($key === null) {
            return null;
        }

        try {
            $trapPath = Cache::get($key);
        } catch (Throwable) {
            // A cache that cannot be read lets the request through
            return null;
        }

        if (! is_string($trapPath) || $trapPath === '') {
            return null;
        }

        return [
            'detected' => true,
            'threat_type' => 'honeypot_trap',
            'threat_source' => 'honeypot_memory',
            'confidence_score' => 100,
            'matched_pattern' => $trapPath.' (requested earlier from this address)',
        ];
    }

    private function memoryKey(Request $request): ?string
    {
        if ($this->blockMinutes === null) {
            return null;
        }

        $ip = $request->ip();

        return is_string($ip) && $ip !== '' ? self::MEMORY_PREFIX.sha1($ip) : null;
    }

    /**
     * honeypot.block_minutes as a whole number of minutes, or null when trap memory is off. Text that
     * is a whole number is read as one, as env() gives it. Any other value turns the memory off, and
     * says so in the log once per process.
     */
    private static function blockMinutesFrom(mixed $value): ?int
    {
        if ($value === null) {
            return null;
        }

        if (is_string($value) && preg_match('/^\d+$/', trim($value)) === 1) {
            $value = (int) trim($value);
        }

        if (is_int($value) && $value >= 1 && $value <= self::MAX_BLOCK_MINUTES) {
            return $value;
        }

        if (! self::$warnedAboutBlockMinutes) {
            self::$warnedAboutBlockMinutes = true;

            $shown = is_scalar($value) ? mb_substr(var_export($value, true), 0, 50) : get_debug_type($value);

            Log::warning('AI Guard: honeypot.block_minutes must be null or a whole number of minutes from 1 to '
                .self::MAX_BLOCK_MINUTES.", not {$shown}. Trap memory is off.");
        }

        return null;
    }

    public function isEnabled(): bool
    {
        return $this->config['honeypot']['enabled'] ?? false;
    }

    public function getTrapPaths(): array
    {
        return $this->trapPaths;
    }

    public static function getDefaultTrapPaths(): array
    {
        return [
            // Admin panels that don't exist
            '/admin-backup',
            '/wp-admin',
            '/wp-login.php',
            '/administrator',
            '/admin.php',

            // Fake API endpoints
            '/api/v1/users.json',
            '/api/v1/config.json',
            '/api/internal/debug',
            '/api/v2/export',

            // Common exploit paths
            '/.env',
            '/.git/config',
            '/.aws/credentials',
            '/phpinfo.php',
            '/server-status',
            '/debug/vars',

            // Fake data endpoints
            '/backup.sql',
            '/database.sql',
            '/dump.sql',
            '/users.csv',
            '/data/export.json',

            // Version control
            '/.svn/entries',
            '/.hg/store',
            '/.git/HEAD',
            '/.gitignore.bak',

            // Config files
            '/config.php.bak',
            '/web.config',
            '/crossdomain.xml',
            '/elmah.axd',
        ];
    }

    private function buildEmptyResult(): array
    {
        return [
            'detected' => false,
            'threat_type' => null,
            'threat_source' => null,
            'confidence_score' => 0,
            'matched_pattern' => null,
        ];
    }
}

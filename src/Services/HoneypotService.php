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

    // An unsigned JWT is looked for in the first 50 token-shaped strings of the URL and of the
    // Authorization header, so a token behind up to 49 decoys is still found, and a header segment
    // longer than this is not decoded
    private const MAX_JWT_CANDIDATES = 50;

    private const MAX_JWT_HEADER_CHARS = 2048;

    private static bool $warnedAboutBlockMinutes = false;

    /**
     * List settings already warned about in this process.
     *
     * @var array<string, true>
     */
    private static array $warnedAboutLists = [];

    private array $config;

    private array $trapPaths;

    /**
     * Probe markers, lowercased => as configured, longest first (the most specific is reported).
     * A marker made of digits is an integer key.
     *
     * @var array<int|string, string>
     */
    private array $probeMarkers;

    /**
     * @var array<int, string>
     */
    private array $probeHeaders;

    private bool $unsignedJwt;

    /**
     * How long a trap hit is held against the client's address; null when trap memory is off.
     */
    private ?int $blockMinutes;

    public function __construct(array $config)
    {
        $this->config = $config;
        $this->trapPaths = $config['honeypot']['trap_paths'] ?? self::getDefaultTrapPaths();
        $this->blockMinutes = self::blockMinutesFrom($config['honeypot']['block_minutes'] ?? null);

        $honeypot = is_array($config['honeypot'] ?? null) ? $config['honeypot'] : [];
        $this->probeMarkers = self::markerMap(self::listFrom($honeypot, 'probe_markers', self::getDefaultProbeMarkers()));
        $this->probeHeaders = self::listFrom($honeypot, 'probe_headers', self::getDefaultProbeHeaders());
        $this->unsignedJwt = ($honeypot['unsigned_jwt'] ?? false) === true;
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

                return $this->hit('honeypot', $trapPath);
            }
        }

        $probe = $this->probe($request);
        if ($probe !== null) {
            $this->rememberClient($request, $probe['matched_pattern']);

            return $probe;
        }

        return $this->rememberedTrap($request) ?? $this->buildEmptyResult();
    }

    /**
     * What an attack tool sends and no real client does: a probe marker in the URL, a probe
     * header, or (when turned on) an unsigned JWT.
     */
    private function probe(Request $request): ?array
    {
        $url = urldecode($request->getRequestUri());

        if ($this->probeMarkers !== []) {
            $haystack = strtolower($url);

            foreach ($this->probeMarkers as $needle => $marker) {
                if (str_contains($haystack, (string) $needle)) {
                    return $this->hit('probe_marker', $marker);
                }
            }
        }

        foreach ($this->probeHeaders as $header) {
            if ($request->headers->has($header)) {
                return $this->hit('probe_header', $header);
            }
        }

        if ($this->unsignedJwt) {
            if (self::hasUnsignedJwt($url)) {
                return $this->hit('unsigned_jwt', 'unsigned JWT in the URL');
            }

            if (self::hasUnsignedJwt((string) $request->header('Authorization', ''))) {
                return $this->hit('unsigned_jwt', 'unsigned JWT in the Authorization header');
            }
        }

        return null;
    }

    /**
     * Whether the text holds a JWT whose header says "alg": "none" (any case), the token an
     * attacker sends to see whether the app skips the signature check.
     */
    private static function hasUnsignedJwt(string $text): bool
    {
        // A JSON header starts with "{", which base64 turns into "ey" when a quote or a space follows
        if (! str_contains($text, 'ey')) {
            return false;
        }

        preg_match_all('/(?<![A-Za-z0-9_-])ey[A-Za-z0-9_-]{2,'.self::MAX_JWT_HEADER_CHARS.'}(?=\.)/', $text, $matches);

        foreach (array_slice($matches[0], 0, self::MAX_JWT_CANDIDATES) as $segment) {
            $base64 = strtr($segment, '-_', '+/');
            $json = base64_decode(str_pad($base64, strlen($base64) + (4 - strlen($base64) % 4) % 4, '='), true);
            $header = is_string($json) ? json_decode($json, true) : null;

            if (is_array($header) && is_string($header['alg'] ?? null) && strtolower(trim($header['alg'])) === 'none') {
                return true;
            }
        }

        return false;
    }

    private function hit(string $source, string $pattern): array
    {
        return [
            'detected' => true,
            'threat_type' => 'honeypot_trap',
            'threat_source' => $source,
            'confidence_score' => 100,
            'matched_pattern' => $pattern,
        ];
    }

    /**
     * A list setting: null is the built-in list, a list of strings replaces it ([] turns it off).
     * Any other value, or a list with no usable entry (such as [''] from an unset env list), keeps
     * the built-in list and says so in the log once per process, so a mistyped setting does not
     * turn the check off without a word.
     *
     * @param  array<int, string>  $builtIn
     * @return array<int, string>
     */
    private static function listFrom(array $honeypot, string $key, array $builtIn): array
    {
        $value = $honeypot[$key] ?? null;

        if ($value === null) {
            return $builtIn;
        }

        if (! is_array($value)) {
            self::warnAboutList($key, 'not '.get_debug_type($value));

            return $builtIn;
        }

        $list = [];
        foreach ($value as $entry) {
            if (is_string($entry) && trim($entry) !== '') {
                $list[] = trim($entry);
            }
        }

        if ($list === [] && $value !== []) {
            self::warnAboutList($key, 'but none of its entries is a non-blank string');

            return $builtIn;
        }

        return $list;
    }

    private static function warnAboutList(string $key, string $problem): void
    {
        if (isset(self::$warnedAboutLists[$key])) {
            return;
        }

        self::$warnedAboutLists[$key] = true;

        Log::warning("AI Guard: honeypot.{$key} must be null (the built-in list) or a list of strings ([] turns it off), "
            ."{$problem}. The built-in list is used.");
    }

    /**
     * @param  array<int, string>  $markers
     * @return array<int|string, string>
     */
    private static function markerMap(array $markers): array
    {
        $map = [];
        foreach ($markers as $marker) {
            $map[strtolower($marker)] ??= $marker;
        }

        uksort($map, fn (int|string $a, int|string $b) => strlen((string) $b) <=> strlen((string) $a) ?: strcmp((string) $a, (string) $b));

        return $map;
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

            // AI coding assistant files, which scanners ask web servers for (SANS ISC diary 33150):
            // Claude Code's OAuth tokens and settings, and the MCP client configuration of Claude
            // Code, Cursor and VS Code. They have no place at the web root.
            '/.claude/.credentials.json',
            '/.config/claude/.credentials.json',
            '/.claude/settings.json',
            '/.claude/settings.local.json',
            '/.claude/mcp.json',
            '/.mcp.json',
            '/.cursor/mcp.json',
            '/.cursor/mcp_config.json',
            '/.vscode/mcp.json',
            '/.mcp/config.json',
        ];
    }

    /**
     * Strings AI agent attack frameworks put in the URL to learn how a site answers, matched in the
     * decoded path and query, ignoring case. From the crowd-sourced lists (ThreatDefence
     * agentic-attack-detections, BLuef0x27 artex-detection-kit), keeping only what the tools send to
     * target sites. Each is long or unusual enough not to turn up by chance in a random token.
     *
     * @return array<int, string>
     */
    public static function getDefaultProbeMarkers(): array
    {
        return [
            // ARTEX: soft-404 placeholders, S3 object names, OAuth callback, write and control probes
            'zzz-nonexistent', 'zzz_nonexistent', 'notexist-xyz', 'state=notvalidb64',
            'artex_write_probe', 'artx_persist_ok', 'artex_control_marker_zz9q', 'artex-probe-',
            // HexStrike AI and NyxStrike reflection values (NyxStrike sends <xssTest123>); NyxStrike's
            // StingXSS: the StingXSS_<6 characters> marker in every payload, and its CRLF payload
            'hexstrikexsstest123', '<xsstest123>', 'stingxss_', 'x-stingxss-crlf',
            // CyberStrikeAI web shell OS probe
            'osprobe_',
            // NeuroSploit, numasec and pentest-ai soft-404 baselines; pentest-ai SSRF control path
            'nrsplt_baseline_404_check', 'numasec_404_check_', 'ptai-canary', 'ptai-ssrf-control-404',
            // RAPTOR web scanner
            'does-not-exist-raptor', 'raptor-clzero-probe', 'raptornosuchparam', 'raptorcb=',
            'state=raptor_probe', 'evil-raptor-probe',
            // Blitz Strike file-read control path and CRLF payload
            'bs-nonexistent-', 'x-blitzstrike',
            // Darkmoon cache-poisoning buster and registry proof image
            'dmcb=dm1', 'manifests/darkmoon-proof-',
            // Agentic Bug Hunter WAF baseline; Pentest Agent Suite reflection and response splitting
            '_waftest=', 'testparam=xss', 'set-cookie: pwn=1',
            // CLPZ kit and clpzcode probes
            'clpz-probe', 'clpz-waf-probe', 'clpzhost=', 'clpztest1', 'clpzcloak=', 'clpzevil', 'clpzplainchallenge',
        ];
    }

    /**
     * Request headers AI agent attack frameworks send to target sites, from the same lists.
     *
     * @return array<int, string>
     */
    public static function getDefaultProbeHeaders(): array
    {
        return [
            'X-ARTX-KEY',                    // ARTEX web shell key
            'X-ARTEX-Replay-Nonce',          // ARTEX traffic replay
            'X-NeuroSploit-Scan',            // NeuroSploit, on every request
            'X-Xalgorix-Origin-Calibration', // Xalgorix callback calibration
            'X-CLPZ-EL', 'X-CLPZ-R142',      // CLPZ kit probes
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

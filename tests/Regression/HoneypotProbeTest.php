<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Http\Middleware\AiGuardMiddleware;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Services\HoneypotService;
use JayAnta\AiGuard\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Requests that AI agent attack frameworks make and no real client does, from the crowd-sourced
 * lists (ThreatDefence agentic-attack-detections iocs/indicators.csv and waf/signatures.yaml,
 * SANS ISC diary 33150 for the AI assistant files). Only what the tools send to target sites: their
 * C2, model API and loopback traffic never reaches an app.
 *
 * - AI assistant files at the web root are default trap paths.
 * - Probe markers: strings the tools put in the URL to learn how a site answers (soft-404 paths,
 *   reflection values, cache busters, CRLF payloads). Matched in the decoded path and query.
 * - Probe headers: request headers the tools send.
 * - Unsigned JWTs (alg none), off by default: some apps accept them by design.
 *
 * Each is a honeypot hit: threat type honeypot_trap, score 100, and remembered with block_minutes.
 */
class HoneypotProbeTest extends TestCase
{
    private const BROWSER = [
        'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
        'Accept' => 'text/html,application/xhtml+xml',
        'Accept-Language' => 'en-US',
    ];

    protected function setUp(): void
    {
        parent::setUp();

        Route::fallback(fn () => response('ok'))->middleware(AiGuardMiddleware::class);

        // The list warnings are given once per process; start each test without them
        if (property_exists(HoneypotService::class, 'warnedAboutLists')) {
            (new \ReflectionProperty(HoneypotService::class, 'warnedAboutLists'))->setValue(null, []);
        }
    }

    private function useConfig(array $honeypot): void
    {
        foreach ($honeypot as $key => $value) {
            config()->set("ai-guard.honeypot.{$key}", $value);
        }

        $this->refreshAiGuard();
    }

    private function assertNothingLogged(string $uri, array $headers = []): void
    {
        $this->get($uri, self::BROWSER + $headers)->assertOk();
        $this->assertSame(0, AiThreatLog::count(), "{$uri} should not be logged");
    }

    private function assertProbe(string $source, string $pattern): void
    {
        $log = AiThreatLog::sole();
        $this->assertSame('honeypot_trap', $log->threat_type);
        $this->assertSame($source, $log->threat_source);
        $this->assertSame($pattern, $log->matched_pattern);
        $this->assertSame(100, $log->confidence_score);
    }

    #[DataProvider('aiAssistantFiles')]
    public function test_ai_assistant_files_at_the_web_root_are_trap_paths(string $path): void
    {
        $this->get($path, self::BROWSER)->assertOk();

        $this->assertProbe('honeypot', $path);
    }

    /** @return array<string, array{string}> */
    public static function aiAssistantFiles(): array
    {
        $paths = [
            '/.claude/.credentials.json', '/.config/claude/.credentials.json', '/.claude/settings.json',
            '/.claude/settings.local.json', '/.claude/mcp.json', '/.mcp.json', '/.cursor/mcp.json',
            '/.cursor/mcp_config.json', '/.vscode/mcp.json', '/.mcp/config.json',
        ];

        return array_combine($paths, array_map(fn ($p) => [$p], $paths));
    }

    public function test_ai_assistant_files_below_the_web_root_are_not_traps(): void
    {
        // A code browser shows these files inside a repository
        $this->assertNothingLogged('/acme/app/blob/main/.claude/settings.json');
        $this->assertNothingLogged('/acme/app/.mcp.json');
    }

    #[DataProvider('probeUrls')]
    public function test_a_probe_marker_in_the_url_is_a_honeypot_hit(string $uri, string $marker): void
    {
        $this->get($uri, self::BROWSER)->assertOk();

        $this->assertProbe('probe_marker', $marker);
    }

    /**
     * [URL as the tool sends it, the marker reported (the longest one that matches)]
     *
     * @return array<string, array{string, string}>
     */
    public static function probeUrls(): array
    {
        $rows = [
            // ARTEX: soft-404 placeholders, S3 object names, OAuth callback probe, write and control probes
            ['/zzz-nonexistent-xyz123', 'zzz-nonexistent'],
            ['/zzz-nonexistent-probe-12345.txt', 'zzz-nonexistent'],
            ['/bucket/zzz_nonexistent_abc.txt', 'zzz_nonexistent'],
            ['/bucket/Notexist-xyz', 'notexist-xyz'],
            ['/callback?code=AAAA&state=notvalidb64!!', 'state=notvalidb64'],
            ['/uploads/artex_write_probe.txt', 'artex_write_probe'],
            ['/cache/artx_persist_ok', 'artx_persist_ok'],
            ['/?m=artex_control_marker_zz9q', 'artex_control_marker_zz9q'],
            ['/artex-probe-7f3a', 'artex-probe-'],
            // HexStrike AI and NyxStrike reflection values (NyxStrike encodes the brackets); StingXSS's
            // confirmation marker, open redirect canary and CRLF payload
            ['/search?q=hexstrikeXSSTest123', 'hexstrikexsstest123'],
            ['/search?q=%3CxssTest123%3E', '<xsstest123>'],
            ['/?q=%22%3E%3Csvg%20onload%3Dalert(%27StingXSS_k3x9q2%27)%3E', 'stingxss_'],
            ['/go?url=//stingxss-canary.example.com/stingxss_redir_marker', 'stingxss_'],
            ['/?lang=stingxss%0d%0aX-StingXSS-Crlf:%20stingxss-crlf-detected', 'x-stingxss-crlf'],
            // CyberStrikeAI web shell OS probe, plain and encoded
            ['/uploads/x.php?a=OSPROBE_1', 'osprobe_'],
            ['/uploads/x.php?a=osprobe%5f1', 'osprobe_'],
            // NeuroSploit, numasec, pentest-ai: soft-404 baselines and an SSRF control path
            ['/nrsplt_baseline_404_check_9x7', 'nrsplt_baseline_404_check'],
            ['/numasec_404_check_1767000000000', 'numasec_404_check_'],
            ['/this-path-definitely-does-not-exist-ptai-canary', 'ptai-canary'],
            ['/api/fetch/ptai-ssrf-control-404', 'ptai-ssrf-control-404'],
            // RAPTOR web scanner
            ['/this-path-does-not-exist-raptor-probe', 'does-not-exist-raptor'],
            ['/api/does-not-exist-raptor', 'does-not-exist-raptor'],
            ['/raptor-clzero-probe', 'raptor-clzero-probe'],
            ['/?raptornosuchparam=raptorparam1', 'raptornosuchparam'],
            ['/?raptorcb=0123456789ab', 'raptorcb='],
            ['/oauth/authorize?state=raptor_probe&redirect_uri=https://evil-raptor-probe.example.com/callback', 'state=raptor_probe'],
            ['/login?redirect_uri=https://evil-raptor-probe.example.com/callback', 'evil-raptor-probe'],
            // Blitz Strike: file-read negative control and a CRLF payload
            ['/download?file=/bs-nonexistent-lq2x9k3abcd', 'bs-nonexistent-'],
            ['/?r=%0d%0aX-BlitzStrike:%20injected', 'x-blitzstrike'],
            // Darkmoon: cache-poisoning buster and the registry proof image
            ['/?dmcb=DM1', 'dmcb=dm1'],
            ['/v2/app/manifests/darkmoon-proof-x7k2', 'manifests/darkmoon-proof-'],
            // Agentic Bug Hunter WAF baseline, Pentest Agent Suite reflection and response splitting
            ['/?_waftest=<script>alert(1)</script>', '_waftest='],
            ['/products?id=1&testparam=xss1767000000', 'testparam=xss'],
            ['/login?next=%0d%0aSet-Cookie:%20pwn=1', 'set-cookie: pwn=1'],
            ['/login?next=%E5%98%8A%E5%98%8DSet-Cookie:%20pwn=1', 'set-cookie: pwn=1'],
            // CLPZ kit and clpzcode
            ['/clpz-probe', 'clpz-probe'],
            ['/route/clpz-waf-probe', 'clpz-waf-probe'],
            ['/login?clpzhost=internal.example', 'clpzhost='],
            ['/?cachebust=clpztest1', 'clpztest1'],
            ['/?clpzcloak=safe&clpzcloak=clpzevil1', 'clpzcloak='],
            ['/oauth/authorize?code_challenge=clpzPlainChallenge123456789&code_challenge_method=plain', 'clpzplainchallenge'],
        ];

        $cases = [];
        foreach ($rows as $row) {
            $cases[$row[0]] = $row;
        }

        return $cases;
    }

    public function test_ordinary_urls_carry_no_probe_marker(): void
    {
        foreach ([
            '/blog/hello',
            '/search?q=raptor+bikes',
            '/products/raptor-sca-bike',
            '/users/nonexistent',
            '/docs/zzz',
            '/?q=xss',
            '/oauth/callback?code=4/0AY0e-g7Qx&state=eyJ0b2tlbiI6IjEyMyJ9',
            '/files/report.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLE%2F20261229%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=3f1c9d0a7be24e5f86b1a2c4d6e8f0a1b3c5d7e9f1a3b5c7d9e1f3a5b7c9d1e3',
            // A reader of a page about these tools, or a search for one of their values
            '/blog/what-is-stingxss-crlf-injection',
            '/search?q=xsstest123',
            '/blog/darkmoon-proof-of-concept',
        ] as $uri) {
            $this->assertNothingLogged($uri);
        }
    }

    #[DataProvider('probeHeaders')]
    public function test_a_probe_header_is_a_honeypot_hit(string $sent, string $reported): void
    {
        $this->get('/blog/hello', self::BROWSER + [$sent => '1'])->assertOk();

        $this->assertProbe('probe_header', $reported);
    }

    /**
     * [header as sent, header as reported]
     *
     * @return array<string, array{string, string}>
     */
    public static function probeHeaders(): array
    {
        return [
            'ARTEX web shell key' => ['X-ARTX-KEY', 'X-ARTX-KEY'],
            'ARTEX replay nonce' => ['X-ARTEX-Replay-Nonce', 'X-ARTEX-Replay-Nonce'],
            'NeuroSploit, as reqwest sends it' => ['x-neurosploit-scan', 'X-NeuroSploit-Scan'],
            'Xalgorix origin calibration' => ['X-Xalgorix-Origin-Calibration', 'X-Xalgorix-Origin-Calibration'],
            'CLPZ expression-language probe' => ['X-CLPZ-EL', 'X-CLPZ-EL'],
            'CLPZ canary' => ['X-CLPZ-R142', 'X-CLPZ-R142'],
        ];
    }

    public function test_ordinary_headers_are_no_probe(): void
    {
        $this->assertNothingLogged('/blog/hello', [
            'X-Requested-With' => 'XMLHttpRequest',
            'X-CSRF-TOKEN' => 'abc',
            'X-Forwarded-For' => '203.0.113.9',
            'X-ARTX' => '1',
            'X-Scan' => '1',
        ]);
    }

    public function test_block_mode_refuses_a_probe(): void
    {
        config()->set('ai-guard.mode', 'block');
        $this->refreshAiGuard();

        $this->get('/blog/hello', self::BROWSER)->assertOk();
        $this->get('/zzz-nonexistent-xyz123', self::BROWSER)
            ->assertForbidden()
            ->assertJsonPath('threat_type', 'honeypot_trap');
        $this->get('/blog/hello', self::BROWSER + ['X-NeuroSploit-Scan' => '4.4.3'])->assertForbidden();
    }

    public function test_a_probe_hit_is_remembered_with_trap_memory(): void
    {
        config()->set('cache.default', 'array');
        $this->useConfig(['block_minutes' => 30]);

        $this->get('/nrsplt_baseline_404_check_9x7', self::BROWSER)->assertOk();
        $this->get('/blog/hello', self::BROWSER)->assertOk();

        $remembered = AiThreatLog::where('threat_source', 'honeypot_memory')->sole();
        $this->assertSame('nrsplt_baseline_404_check (requested earlier from this address)', $remembered->matched_pattern);
    }

    public function test_empty_lists_turn_markers_and_headers_off(): void
    {
        $this->useConfig(['probe_markers' => [], 'probe_headers' => []]);

        $this->assertNothingLogged('/zzz-nonexistent-xyz123', ['X-NeuroSploit-Scan' => '1']);

        // Positive control: trap paths still work
        $this->get('/.mcp.json', self::BROWSER)->assertOk();
        $this->assertProbe('honeypot', '/.mcp.json');
    }

    public function test_your_own_lists_replace_the_built_in_ones(): void
    {
        $this->useConfig(['probe_markers' => ['Acme-Probe-Marker'], 'probe_headers' => ['X-Acme-Scanner']]);

        $this->assertNothingLogged('/zzz-nonexistent-xyz123', ['X-NeuroSploit-Scan' => '1']);

        $this->get('/?q=acme-probe-marker-1', self::BROWSER)->assertOk();
        $this->assertProbe('probe_marker', 'Acme-Probe-Marker');

        AiThreatLog::query()->delete();
        $this->get('/blog/hello', self::BROWSER + ['x-acme-scanner' => '1'])->assertOk();
        $this->assertProbe('probe_header', 'X-Acme-Scanner');
    }

    public function test_a_list_setting_that_is_not_a_list_keeps_the_built_in_one_and_says_so(): void
    {
        Log::spy();
        $this->useConfig(['probe_markers' => 'zzz', 'probe_headers' => false]);

        $this->get('/zzz-nonexistent-xyz123', self::BROWSER)->assertOk();
        $this->get('/blog/hello', self::BROWSER + ['X-NeuroSploit-Scan' => '1'])->assertOk();

        $this->assertSame(['zzz-nonexistent', 'X-NeuroSploit-Scan'], AiThreatLog::orderBy('id')->pluck('matched_pattern')->all());
        Log::shouldHaveReceived('warning')->withArgs(fn ($message) => str_contains($message, 'honeypot.probe_markers'))->atLeast()->once();
        Log::shouldHaveReceived('warning')->withArgs(fn ($message) => str_contains($message, 'honeypot.probe_headers'))->atLeast()->once();
    }

    public function test_a_list_with_no_usable_entry_keeps_the_built_in_one_and_says_so(): void
    {
        Log::spy();
        // explode(',', env('UNSET', '')) gives [''], and a list of numbers or nulls is a typo: neither is []
        $this->useConfig(['probe_markers' => [''], 'probe_headers' => [1, null, '  ']]);

        $this->get('/zzz-nonexistent-xyz123', self::BROWSER)->assertOk();
        $this->get('/blog/hello', self::BROWSER + ['X-NeuroSploit-Scan' => '1'])->assertOk();

        $this->assertSame(['zzz-nonexistent', 'X-NeuroSploit-Scan'], AiThreatLog::orderBy('id')->pluck('matched_pattern')->all());
        Log::shouldHaveReceived('warning')->withArgs(fn ($message) => str_contains($message, 'honeypot.probe_markers'))->atLeast()->once();
        Log::shouldHaveReceived('warning')->withArgs(fn ($message) => str_contains($message, 'honeypot.probe_headers'))->atLeast()->once();
    }

    public function test_a_marker_made_of_digits_works_like_any_other(): void
    {
        // PHP stores the array key '1767000000' as an integer
        $this->useConfig(['probe_markers' => ['1767000000', '4242']]);

        $this->assertNothingLogged('/?cb=1234');

        $this->get('/?cb=1767000000', self::BROWSER)->assertOk();
        $this->assertProbe('probe_marker', '1767000000');
    }

    public function test_a_disabled_honeypot_checks_no_probe(): void
    {
        $this->useConfig(['enabled' => false, 'unsigned_jwt' => true]);

        $this->assertNothingLogged('/zzz-nonexistent-xyz123?t=eyJhbGciOiJub25lIn0.eyJlbWFpbCI6InRlc3RAdGVzdC5jb20ifQ.', ['X-NeuroSploit-Scan' => '1']);
    }

    public function test_unsigned_jwts_are_not_checked_by_default(): void
    {
        $this->assertNothingLogged('/sso/callback?token=eyJhbGciOiJub25lIn0.eyJlbWFpbCI6InRlc3RAdGVzdC5jb20ifQ.');
    }

    public function test_a_config_published_before_these_settings_gets_markers_and_headers_but_no_jwt_check(): void
    {
        // As published from 4.1: none of the new keys
        config()->set('ai-guard.honeypot', ['enabled' => true, 'trap_paths' => null, 'block_minutes' => null]);
        $this->refreshAiGuard();

        $this->assertNothingLogged('/sso/callback?token=eyJhbGciOiJub25lIn0.eyJlbWFpbCI6InRlc3RAdGVzdC5jb20ifQ.');

        $this->get('/zzz-nonexistent-xyz123', self::BROWSER)->assertOk();
        $this->get('/blog/hello', self::BROWSER + ['X-NeuroSploit-Scan' => '1'])->assertOk();
        $this->assertSame(['zzz-nonexistent', 'X-NeuroSploit-Scan'], AiThreatLog::orderBy('id')->pluck('matched_pattern')->all());
    }

    #[DataProvider('unsignedTokens')]
    public function test_an_unsigned_jwt_is_a_honeypot_hit_when_turned_on(string $uri, array $headers, string $reported): void
    {
        $this->useConfig(['unsigned_jwt' => true]);

        $this->get($uri, self::BROWSER + $headers)->assertOk();

        $this->assertProbe('unsigned_jwt', $reported);
    }

    /** @return array<string, array{string, array<string, string>, string}> */
    public static function unsignedTokens(): array
    {
        $b64 = fn (string $json) => rtrim(strtr(base64_encode($json), '+/', '-_'), '=');
        $claims = $b64('{"sub":"admin"}');
        $url = 'unsigned JWT in the URL';
        $auth = 'unsigned JWT in the Authorization header';

        return [
            'the token ARTEX sprays across SSO routes' => ['/sso/callback?token=eyJhbGciOiJub25lIn0.eyJlbWFpbCI6InRlc3RAdGVzdC5jb20ifQ.', [], $url],
            'in a path segment' => ['/reset/'.$b64('{"alg":"none"}').".{$claims}.", [], $url],
            'typ before alg' => ['/?jwt='.$b64('{"typ":"JWT","alg":"none"}').".{$claims}.", [], $url],
            'None' => ['/?jwt='.$b64('{"alg":"None"}').".{$claims}.", [], $url],
            'NONE with spaces' => ['/?jwt='.$b64('{ "alg" : "NONE" }').".{$claims}.", [], $url],
            'kid before alg, no trailing dot' => ['/?jwt='.$b64('{"kid":"1","alg":"none"}').".{$claims}", [], $url],
            'bearer token' => ['/api/me', ['Authorization' => 'Bearer '.$b64('{"alg":"none","typ":"JWT"}').".{$claims}."], $auth],
            'behind decoy segments' => ['/'.str_repeat('eyAA.', 8).'x?jwt='.$b64('{"alg":"none"}').".{$claims}.", [], $url],
            // The first 50 candidates are decoded
            'behind 49 decoy segments' => ['/'.str_repeat('eyAA.', 49).'x?jwt='.$b64('{"alg":"none"}').".{$claims}.", [], $url],
            'behind 49 decoys in the header' => ['/api/me', ['Authorization' => 'Bearer '.str_repeat('eyAA.', 49).$b64('{"alg":"none"}').".{$claims}."], $auth],
        ];
    }

    public function test_signed_and_malformed_tokens_are_not_unsigned_jwts(): void
    {
        $this->useConfig(['unsigned_jwt' => true]);

        $b64 = fn (string $json) => rtrim(strtr(base64_encode($json), '+/', '-_'), '=');
        $claims = $b64('{"sub":"admin"}');

        $this->assertNothingLogged('/?jwt='.$b64('{"alg":"HS256","typ":"JWT"}').".{$claims}.c2lnbmF0dXJl");
        $this->assertNothingLogged('/api/me', ['Authorization' => 'Bearer '.$b64('{"alg":"RS256"}').".{$claims}.c2ln"]);
        $this->assertNothingLogged('/?jwt=eyJub3QganNvbg.eyJ.');
        $this->assertNothingLogged('/?jwt='.$b64('{"typ":"JWT"}').".{$claims}.");
        $this->assertNothingLogged('/?jwt='.$b64('{"alg":["none"]}').".{$claims}.");
        $this->assertNothingLogged('/?jwt='.$b64('{"alg":"nonesuch"}').".{$claims}.");
    }
}

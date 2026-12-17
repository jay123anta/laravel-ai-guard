<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Auth\GenericUser;
use Illuminate\Foundation\Vite;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * AG-27: the dashboard loaded the Tailwind Play CDN script and unpkg.com/alpinejs@3.x.x, with no
 * version pin and no integrity check, so a compromised CDN or a new release ran code in an
 * administrator's session. Nothing loads from another host now: the styles are compiled with the
 * package and served inline, and the 30-second refresh is a small inline script. Both carry the
 * CSP nonce, and the script sets every value as text.
 */
class DashboardAssetsTest extends TestCase
{
    private const VIEW = __DIR__.'/../../resources/views/dashboard.blade.php';

    private const STYLES = __DIR__.'/../../resources/dist/dashboard.css';

    /** What the inline script must never do with server data */
    private const HTML_SINKS = ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'DOMParser', 'createContextualFragment', 'eval(', 'Function(', 'setAttribute('];

    private function dashboard(): string
    {
        $this->allowAiGuardAdmin();

        return (string) $this->get('/ai-guard')->assertOk()->getContent();
    }

    /** The page's one inline script */
    private function script(string $html): string
    {
        $this->assertSame(1, preg_match_all('#<script\b[^>]*>(.*?)</script>#s', $html, $scripts), 'the page has one script');

        return $scripts[1][0];
    }

    /**
     * Regression for AG-27 (no script, stylesheet or Alpine directive from another host: the page
     * loads nothing from a CDN)
     */
    public function test_the_page_loads_nothing_from_another_host(): void
    {
        $html = $this->dashboard();

        // Control: the page has its inline script, so the checks below look at a real page
        $this->assertStringContainsString('setInterval(', $this->script($html));

        $this->assertDoesNotMatchRegularExpression('#<script\b[^>]*\bsrc=#i', $html, 'no external script');
        $this->assertDoesNotMatchRegularExpression('#<link\b[^>]*\bhref="(?:https?:)?//#i', $html, 'no stylesheet from another host');
        foreach (['alpinejs', 'jsdelivr', 'unpkg', 'cdn.tailwindcss.com', 'x-data', 'x-init', 'x-text', 'x-show', 'x-on:', '@click'] as $needle) {
            $this->assertStringNotContainsStringIgnoringCase($needle, $html);
        }
    }

    /**
     * Regression for AG-27 (the compiled styles are inlined, and cover every class the view and
     * its script use, so a class added without rebuilding the CSS fails here)
     */
    public function test_the_compiled_styles_are_inlined_and_cover_every_class_in_the_view(): void
    {
        $html = $this->dashboard();
        $css = (string) file_get_contents(self::STYLES);
        $view = (string) file_get_contents(self::VIEW);

        $this->assertMatchesRegularExpression('#<style nonce="[^"]+">'.preg_quote($css, '#').'</style>#', $html, 'the compiled CSS is served inline, whole');
        $this->assertStringContainsString('.bg-\[\#0f172a\]{', $html, 'an arbitrary-value class the page body uses');

        // The classes of the markup, and the values of the script's CLASS map
        preg_match_all('/class="([^"]*)"/', $view, $attributes);
        $this->assertSame(1, preg_match('/const CLASS = \{(.*?)\};/s', $view, $map), 'the script keeps its classes in CLASS');
        preg_match_all("/:\\s*'([^']*)'/", $map[1], $scriptClasses);
        $this->assertGreaterThan(15, count($scriptClasses[1]), 'the script\'s classes were read');

        $values = [...$attributes[1], ...$scriptClasses[1]];
        $classes = array_unique(array_merge(...array_map(fn (string $value) => preg_split('/\s+/', trim($value), -1, PREG_SPLIT_NO_EMPTY), $values)));

        $this->assertGreaterThan(50, count($classes), 'the view\'s classes were read');

        $missing = [];
        foreach ($classes as $class) {
            // Tailwind escapes every character outside [A-Za-z0-9_-] in a selector: md\:grid-cols-3
            $selector = '.'.preg_replace_callback('/[^A-Za-z0-9_-]/', fn (array $match) => '\\'.$match[0], $class);
            if (! str_contains($css, $selector)) {
                $missing[] = $class;
            }
        }

        $this->assertSame([], $missing, 'classes in the view with no rule in resources/dist/dashboard.css: rebuild it (see the comment at its top)');
    }

    /**
     * Regression for AG-27 (under the ai-guard.csp middleware with no 'unsafe-inline' anywhere,
     * the script and the styles carry the nonce the policy allows, and the page has no style
     * attribute or inline event handler, which no nonce can allow)
     */
    public function test_the_inline_script_and_styles_carry_the_policy_nonce(): void
    {
        config()->set('ai-guard.llm_guard.csp.directives', [
            'script-src' => ["'nonce-{nonce}'"],
            'style-src' => ["'nonce-{nonce}'"],
            'connect-src' => ["'self'"],
        ]);
        config()->set('ai-guard.dashboard.middleware', ['web', 'auth', 'ai-guard.csp']);
        require __DIR__.'/../../routes/web.php';
        $this->allowAiGuardAdmin();

        $response = $this->get('/ai-guard')->assertOk();
        $policy = (string) $response->headers->get('Content-Security-Policy');
        $this->assertSame(1, preg_match("/script-src 'nonce-([^']+)'/", $policy, $nonce), $policy);
        $this->assertStringContainsString("style-src 'nonce-{$nonce[1]}'", $policy);
        $this->assertStringNotContainsString('unsafe-inline', $policy);

        $html = (string) $response->getContent();
        preg_match_all('#<(script|style)\b([^>]*)>#i', $html, $tags);
        $this->assertSame(['style', 'script'], $tags[1], 'one style element and one script');
        foreach ($tags[2] as $attributes) {
            $this->assertSame(' nonce="'.$nonce[1].'"', $attributes);
        }

        $this->assertDoesNotMatchRegularExpression('/<[a-z][^>]*\sstyle=/i', $html, 'no style attribute');
        $this->assertDoesNotMatchRegularExpression('/<[a-z][^>]*\son[a-z]+=/i', $html, 'no inline event handler');
        $this->assertStringNotContainsString('javascript:', $html);
    }

    /**
     * Regression for AG-27 (an app that sets its own CSP nonce through Vite::useCspNonce(), with
     * no ai-guard.csp middleware, gets that nonce on the dashboard's script and styles)
     */
    public function test_a_nonce_the_app_gave_vite_is_used(): void
    {
        app(Vite::class)->useCspNonce('app-nonce-1234');

        $html = $this->dashboard();

        $this->assertStringContainsString('<style nonce="app-nonce-1234">', $html);
        $this->assertStringContainsString('<script nonce="app-nonce-1234">', $html);
    }

    /**
     * Regression for AG-27 (attacker-controlled text in a row is data: the page escapes it, the
     * data route returns it as a JSON string, and the script that renders the data route sets
     * text only, never HTML)
     */
    public function test_attacker_text_in_a_row_is_rendered_as_text(): void
    {
        $payload = '<script>alert(1)</script><img src=x onerror=alert(2)>';
        AiThreatLog::create([
            'ip_address' => '198.51.100.7',
            'user_agent' => $payload,
            'threat_type' => 'prompt_injection',
            'threat_source' => $payload,
            'confidence_score' => 95,
            'request_url' => '/chat',
            'request_method' => 'POST',
            'matched_pattern' => $payload,
            'payload_snippet' => $payload,
            'action_taken' => 'logged',
        ]);

        $html = $this->dashboard();
        $this->assertStringContainsString(e($payload), $html, 'the page shows the text escaped');
        $this->assertStringNotContainsString('<img src=x', $html);
        $this->assertSame(1, substr_count($html, '<script'), 'the only script element is the page\'s own');

        $json = $this->getJson('/ai-guard/data')->assertOk();
        $this->assertSame($payload, $json->json('recent.0.pattern'), 'the data route returns the text as it is, as data');
        $this->assertSame($payload, $json->json('recent.0.source'));
        $this->assertSame($payload, $json->json('top_sources.0.source'));
        // The page never shows payloads, user agents or URLs, so the data route does not send them
        $this->assertSame(['time', 'ip', 'type', 'type_label', 'bot_category', 'verification', 'source', 'confidence', 'action', 'action_label', 'pattern'], array_keys($json->json('recent.0')));

        // The script sets values with textContent and never parses them as HTML
        $script = $this->script($html);
        $this->assertStringContainsString('node.textContent = String(text)', $script);
        foreach (self::HTML_SINKS as $sink) {
            $this->assertStringNotContainsString($sink, $script);
        }
    }

    /**
     * Regression for AG-01 (the data route is behind the dashboard's middleware and gate)
     */
    public function test_the_data_route_needs_the_view_gate(): void
    {
        $this->get('/ai-guard/data')->assertForbidden();
        $this->getJson('/ai-guard/data')->assertUnauthorized();

        $this->actingAs(new GenericUser(['id' => 2]));
        $this->getJson('/ai-guard/data')->assertForbidden();

        // Control: an allowed user gets the counters
        $this->allowAiGuardAdmin();
        $this->getJson('/ai-guard/data')->assertOk()->assertJsonStructure(['stats' => ['total', 'ai_crawlers', 'prompt_injections', 'data_harvesters', 'blocked', 'rate_limited'], 'top_sources', 'top_ips', 'recent', 'updated_at']);
    }

    /**
     * The mode badge reads ai-guard.mode as the middleware does: ' Block ' blocks, so it says Block
     */
    public function test_the_mode_badge_reads_the_mode_as_the_middleware_does(): void
    {
        config()->set('ai-guard.mode', 'log_only');
        $this->assertStringContainsString('Mode: Log Only', $this->dashboard());

        config()->set('ai-guard.mode', ' Block ');
        $html = $this->dashboard();
        $this->assertStringContainsString('Mode: Block', $html);
        $this->assertStringNotContainsString('Mode: Log Only', $html);
    }
}

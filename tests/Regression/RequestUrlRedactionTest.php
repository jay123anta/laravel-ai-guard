<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Services\AuditExporter;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * request_url was stored and exported with its full query string, so prompts sent by GET and
 * tokens in query strings (OAuth codes, reset tokens, API keys) bypassed redact_payloads.
 */
class RequestUrlRedactionTest extends TestCase
{
    private const KEY = 'sk-live-51HabcDEFghiJKLmnoPQR';

    private const CODE = '4/0AQSTgQG-secret-oauth-code';

    private string $logFile;

    protected function setUp(): void
    {
        parent::setUp();

        $this->logFile = sys_get_temp_dir().'/ai-guard-regression-'.bin2hex(random_bytes(4)).'.log';
    }

    protected function tearDown(): void
    {
        @unlink($this->logFile);

        parent::tearDown();
    }

    private function set(array $values): void
    {
        foreach ($values as $key => $value) {
            config()->set("ai-guard.{$key}", $value);
        }

        $this->refreshAiGuard();
    }

    private function logCallbackThreat(): void
    {
        $request = Request::create('/oauth/callback?api_key='.self::KEY.'&code='.urlencode(self::CODE).'&state=xyz', 'GET');

        AiGuard::log([
            'detected' => true,
            'threat_type' => 'prompt_injection',
            'threat_source' => 'input',
            'confidence_score' => 90,
            'matched_pattern' => 'x',
            'payload_snippet' => 'card 4242 4242 4242 4242 mail a@b.example',
        ], $request);
    }

    private function assertNoQuerySecrets(string $text, string $where): void
    {
        $this->assertNotSame('', $text, "{$where}: nothing captured");
        $this->assertStringContainsString('/oauth/callback', $text, "{$where}: the path is kept");
        $this->assertStringNotContainsString(self::KEY, $text, "{$where}: API key");
        $this->assertStringNotContainsString('secret-oauth-code', $text, "{$where}: OAuth code");
    }

    /**
     * Regression for AG-09
     */
    public function test_siem_export_does_not_send_query_string_secrets(): void
    {
        $this->set(['audit.siem.url' => 'https://siem.example.test/ingest']);
        Http::fake(['siem.example.test/*' => Http::response('', 202)]);

        $this->logCallbackThreat();
        app(AuditExporter::class)->flush();

        $sent = null;
        Http::assertSent(function (HttpRequest $request) use (&$sent) {
            $sent = $request->body();

            return str_contains($request->url(), 'siem.example.test');
        });

        $event = json_decode((string) $sent, true)['events'][0];
        $this->assertNoQuerySecrets($event['url'], 'SIEM JSON url');
        $this->assertSame('card [REDACTED:credit_card] mail [REDACTED:email]', $event['payload_snippet']);
    }

    /**
     * Regression for AG-09 (the database row)
     */
    public function test_database_row_does_not_store_query_string_secrets(): void
    {
        $this->logCallbackThreat();

        $this->assertNoQuerySecrets(AiThreatLog::sole()->request_url, 'ai_threat_logs.request_url');
    }

    /**
     * Regression for AG-09 (CEF, OTLP and log-channel exports)
     */
    public function test_cef_otlp_and_log_channel_exports_do_not_carry_query_secrets(): void
    {
        config()->set('logging.channels.ai-guard-audit', ['driver' => 'single', 'path' => $this->logFile]);
        $this->set([
            'audit.siem.url' => 'https://siem.example.test/cef',
            'audit.siem.format' => 'cef',
            'audit.otlp.endpoint' => 'http://otel.example.test:4318',
            'audit.log_channel' => 'ai-guard-audit',
        ]);
        Http::fake(['*' => Http::response('', 202)]);

        $this->logCallbackThreat();
        app(AuditExporter::class)->flush();

        $bodies = [];
        Http::assertSent(function (HttpRequest $request) use (&$bodies) {
            $bodies[parse_url($request->url(), PHP_URL_HOST)] = $request->body();

            return true;
        });

        $this->assertNoQuerySecrets($bodies['siem.example.test'] ?? '', 'CEF');
        $this->assertStringContainsString('request=', $bodies['siem.example.test'] ?? '');
        $otlp = $bodies['otel.example.test'] ?? '';
        $attributes = json_decode($otlp, true)['resourceLogs'][0]['scopeLogs'][0]['logRecords'][0]['attributes'] ?? [];
        $urlFull = collect($attributes)->firstWhere('key', 'url.full')['value']['stringValue'] ?? '';
        $this->assertNoQuerySecrets($urlFull, 'OTLP url.full');
        $this->assertStringNotContainsString(self::KEY, $otlp);
        $this->assertStringNotContainsString('secret-oauth-code', $otlp);
        $this->assertNoQuerySecrets((string) @file_get_contents($this->logFile), 'log channel');
    }

    /**
     * Regression for AG-09 (URLs handed to the exporter directly go through the same redaction)
     */
    public function test_exporter_redacts_urls_it_is_handed_directly(): void
    {
        $this->set(['audit.siem.url' => 'https://siem.example.test/ingest']);
        Http::fake(['siem.example.test/*' => Http::response('', 202)]);

        app(AuditExporter::class)->threat([
            'threat_type' => 'prompt_injection',
            'request_url' => 'https://app.test/oauth/callback?api_key='.self::KEY.'&code='.urlencode(self::CODE),
        ]);
        app(AuditExporter::class)->flush();

        Http::assertSent(function (HttpRequest $request) {
            $this->assertNoQuerySecrets(json_decode($request->body(), true)['events'][0]['url'], 'SIEM JSON url');

            return true;
        });
    }

    /**
     * Regression for AG-09 (redact_payloads false keeps the query string, with known secrets masked)
     */
    public function test_with_redact_payloads_off_the_query_is_kept_with_known_secrets_masked(): void
    {
        $this->set(['audit.redact_payloads' => false]);

        $this->logCallbackThreat();

        $url = AiThreatLog::sole()->request_url;
        $this->assertStringContainsString('/oauth/callback?', $url);
        $this->assertStringContainsString('api_key=[REDACTED:api_key]', $url);
        $this->assertStringContainsString('state=xyz', $url);
        $this->assertStringNotContainsString(self::KEY, $url);
    }
}

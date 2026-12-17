<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * headers_snapshot kept the Referer header with its query string, so a reset token or an OAuth
 * code in the page a user came from was stored and returned by the threat API even though
 * redact_payloads (the default) strips the same thing from request_url.
 */
class HeaderSnapshotRedactionTest extends TestCase
{
    private const TOKEN = 'reset-token-9f8e7d6c5b4a';

    private const REFERER = 'https://app.example/reset-password?token='.self::TOKEN.'&email=a%40b.example';

    private function logWithHeaders(): AiThreatLog
    {
        $request = Request::create('/chat', 'POST', server: [
            'HTTP_REFERER' => self::REFERER,
            'HTTP_USER_AGENT' => 'Mozilla/5.0 test-agent',
            'HTTP_AUTHORIZATION' => 'Bearer sk-live-authorization-secret',
            'HTTP_COOKIE' => 'laravel_session=cookie-secret',
            'HTTP_X_API_KEY' => 'x-api-key-secret',
        ]);

        $log = AiGuard::log([
            'detected' => true,
            'threat_type' => 'prompt_injection',
            'threat_source' => 'input',
            'confidence_score' => 90,
            'matched_pattern' => 'x',
        ], $request);

        $this->assertNotNull($log);

        return $log;
    }

    public function test_the_stored_referer_keeps_only_its_path(): void
    {
        $log = $this->logWithHeaders()->fresh();
        $headers = $log->headers_snapshot;

        // Positive control: headers are captured
        $this->assertSame('Mozilla/5.0 test-agent', $headers['User-Agent']);

        $this->assertSame('https://app.example/reset-password?[REDACTED]', $headers['Referer']);
        $this->assertStringNotContainsString(self::TOKEN, (string) json_encode($log->getAttributes()));
    }

    public function test_credential_headers_are_never_captured(): void
    {
        $stored = (string) json_encode($this->logWithHeaders()->fresh()->getAttributes());

        $this->assertStringContainsString('test-agent', $stored);

        foreach (['authorization-secret', 'cookie-secret', 'x-api-key-secret'] as $secret) {
            $this->assertStringNotContainsString($secret, $stored);
        }
    }

    public function test_without_redaction_the_query_is_kept_with_recognised_secrets_masked(): void
    {
        config()->set('ai-guard.audit.redact_payloads', false);
        $this->refreshAiGuard();

        $referer = $this->logWithHeaders()->fresh()->headers_snapshot['Referer'];

        $this->assertStringStartsWith('https://app.example/reset-password?token='.self::TOKEN, $referer);
        $this->assertStringNotContainsString('a%40b.example', $referer);
    }

    public function test_the_api_masks_the_referer_of_rows_stored_before_the_fix(): void
    {
        $this->allowAiGuardAdmin();

        $id = DB::table('ai_threat_logs')->insertGetId([
            'ip_address' => '203.0.113.9',
            'threat_type' => 'prompt_injection',
            'threat_source' => 'input',
            'confidence_score' => 90,
            'request_url' => 'https://app.example/chat',
            'request_method' => 'POST',
            'headers_snapshot' => json_encode(['User-Agent' => 'legacy-agent', 'Referer' => self::REFERER]),
            'action_taken' => 'logged',
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        $show = $this->getJson("/ai-guard/api/threats/{$id}")->assertOk();

        $this->assertSame('legacy-agent', $show->json('data.headers_snapshot.User-Agent'));
        $this->assertSame('https://app.example/reset-password?[REDACTED]', $show->json('data.headers_snapshot.Referer'));

        $index = $this->getJson('/ai-guard/api/threats')->assertOk();

        $this->assertSame('legacy-agent', $index->json('data.data.0.headers_snapshot.User-Agent'));
        $this->assertStringNotContainsString(self::TOKEN, $index->getContent());
    }
}

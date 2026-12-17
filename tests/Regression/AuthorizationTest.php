<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Auth\GenericUser;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Tests\Support\AllowsOnlyUserOne;
use JayAnta\AiGuard\Tests\TestCase;
use Orchestra\Testbench\Attributes\WithConfig;

/**
 * The dashboard and API authenticate, but authorized nobody in particular: any signed-in user of
 * the host app could read captured payloads, hide detections, and flush the log. Access now needs
 * the viewAiGuard, manageAiGuard, or flushAiGuard gate, which deny unless the app opts in.
 *
 * Sanctum is not installed in this Testbench, so a session guard is registered under the name
 * 'sanctum'. That lets the real default (['api', 'auth:sanctum']) run unchanged.
 */
class AuthorizationTest extends TestCase
{
    private int $id;

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        $app['config']->set('auth.guards.sanctum', ['driver' => 'session', 'provider' => 'users']);
    }

    protected function setUp(): void
    {
        parent::setUp();

        Route::get('/login', fn () => 'login')->name('login');
        $this->app['router']->getRoutes()->refreshNameLookups();

        AiGuard::log([
            'detected' => true, 'threat_type' => 'prompt_injection', 'threat_source' => 'input', 'confidence_score' => 95,
            'matched_pattern' => 'ignore_previous_instructions', 'payload_snippet' => 'Ignore previous instructions.',
        ], Request::create('/chat', 'POST', server: ['REMOTE_ADDR' => '198.51.100.7']));

        $this->id = (int) AiThreatLog::sole()->getKey();
    }

    private function customer(int $id = 1234): GenericUser
    {
        return new GenericUser(['id' => $id, 'name' => 'ordinary customer']);
    }

    /** @return array<string, int> route => status for every gated route, as this user */
    private function statuses(GenericUser $user): array
    {
        return [
            'dashboard' => $this->actingAs($user)->get('/ai-guard')->status(),
            'threats' => $this->actingAs($user, 'sanctum')->getJson('/ai-guard/api/threats')->status(),
            'show' => $this->actingAs($user, 'sanctum')->getJson("/ai-guard/api/threats/{$this->id}")->status(),
            'stats' => $this->actingAs($user, 'sanctum')->getJson('/ai-guard/api/stats')->status(),
            'false-positive' => $this->actingAs($user, 'sanctum')->postJson("/ai-guard/api/threats/{$this->id}/false-positive")->status(),
        ];
    }

    private function flushStatus(GenericUser $user): int
    {
        return $this->actingAs($user, 'sanctum')->deleteJson('/ai-guard/api/flush?confirm=yes')->status();
    }

    /**
     * Regression for AG-01
     */
    public function test_signed_in_user_without_a_gate_is_denied_everywhere(): void
    {
        $customer = $this->customer();

        $this->assertSame(
            ['dashboard' => 403, 'threats' => 403, 'show' => 403, 'stats' => 403, 'false-positive' => 403],
            $this->statuses($customer)
        );
        $this->assertSame(403, $this->flushStatus($customer));

        // Nothing was hidden or erased
        $this->assertSame(1, AiThreatLog::count());
        $this->assertFalse((bool) AiThreatLog::sole()->is_false_positive);
    }

    /**
     * Regression for AG-01 (authentication still runs first: guests get 401 or the login redirect, not 403)
     */
    public function test_anonymous_requests_still_fail_authentication(): void
    {
        // Gates that allow everyone signed in: guests must still be stopped by authentication
        config()->set('ai-guard.authorization', ['view' => fn () => true, 'manage' => fn () => true, 'flush' => fn () => true]);

        $this->getJson('/ai-guard/api/threats')->assertStatus(401);
        $this->deleteJson('/ai-guard/api/flush?confirm=yes')->assertStatus(401);
        $this->get('/ai-guard')->assertRedirect('/login');
    }

    /**
     * Regression for AG-01 (each gate opens only its own routes)
     */
    public function test_each_gate_allows_only_its_own_routes(): void
    {
        $customer = $this->customer();

        config()->set('ai-guard.authorization', ['view' => fn () => true]);
        $this->assertSame(
            ['dashboard' => 200, 'threats' => 200, 'show' => 200, 'stats' => 200, 'false-positive' => 403],
            $this->statuses($customer)
        );
        $this->assertSame(403, $this->flushStatus($customer));

        config()->set('ai-guard.authorization', ['manage' => fn () => true]);
        $this->assertSame(
            ['dashboard' => 403, 'threats' => 403, 'show' => 403, 'stats' => 403, 'false-positive' => 200],
            $this->statuses($customer)
        );
        $this->assertSame(403, $this->flushStatus($customer));
        $this->assertTrue((bool) AiThreatLog::sole()->is_false_positive);

        config()->set('ai-guard.authorization', ['flush' => fn () => true]);
        $this->assertSame(
            ['dashboard' => 403, 'threats' => 403, 'show' => 403, 'stats' => 403, 'false-positive' => 403],
            $this->statuses($customer)
        );
        $this->assertSame(1, AiThreatLog::count());
        $this->assertSame(200, $this->flushStatus($customer));
        $this->assertSame(0, AiThreatLog::count());
    }

    /**
     * Regression for AG-01 (an invokable class, which config:cache can store, works like a closure)
     */
    public function test_gate_accepts_an_invokable_class(): void
    {
        config()->set('ai-guard.authorization.view', AllowsOnlyUserOne::class);

        $this->actingAs($this->customer(1), 'sanctum')->getJson('/ai-guard/api/threats')->assertOk();
        $this->actingAs($this->customer(2), 'sanctum')->getJson('/ai-guard/api/threats')->assertForbidden();
    }

    /**
     * Regression for AG-01 (a published api array without 'middleware' still gets authentication and the gates)
     */
    #[WithConfig('ai-guard.api', ['enabled' => true, 'prefix' => 'ai-guard'])]
    public function test_published_config_without_api_middleware_still_applies_the_gates(): void
    {
        $this->getJson('/ai-guard/api/threats')->assertStatus(401);
        $this->actingAs($this->customer(), 'sanctum')->getJson('/ai-guard/api/threats')->assertForbidden();
        $this->actingAs($this->customer(), 'sanctum')->deleteJson('/ai-guard/api/flush?confirm=yes')->assertForbidden();
        $this->assertSame(1, AiThreatLog::count());

        // Positive control: the same user, once allowed
        $this->allowAiGuardAdmin($this->customer(), 'sanctum');
        $this->getJson('/ai-guard/api/threats')->assertOk();
    }

    /**
     * Regression for AG-01 (the RouteMiddleware fallback, for middleware missing at boot, also keeps the gates)
     */
    public function test_missing_middleware_fallback_still_applies_the_gates(): void
    {
        config()->set('ai-guard.api.middleware', null);
        require __DIR__.'/../../routes/api.php';

        $this->getJson('/ai-guard/api/threats')->assertStatus(401);
        $this->actingAs($this->customer(), 'sanctum')->getJson('/ai-guard/api/threats')->assertForbidden();
    }
}

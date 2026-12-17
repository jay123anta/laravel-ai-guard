<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Auth\GenericUser;
use Illuminate\Support\Facades\Log;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * mergeConfigFrom is shallow: a published 'api' or 'dashboard' array without 'middleware' did
 * not inherit the package default, and the routes fell back to ['api'] / ['web'] — no auth.
 *
 * The values here are set after the package merged its defaults (getEnvironmentSetUp runs after
 * register()), the same as config changed at runtime: they reach the routes without 'middleware',
 * so these tests exercise the routes' own fallback. Published files are covered by
 * PublishedConfigMergeTest.
 *
 * Sanctum is not installed in this Testbench, so a session guard is registered under the name
 * 'sanctum'. That lets the real default (['api', 'auth:sanctum']) run unchanged.
 */
class RouteMiddlewareFallbackTest extends TestCase
{
    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        $app['config']->set('auth.guards.sanctum', ['driver' => 'session', 'provider' => 'users']);

        // e.g. config that lists only the prefix and path
        $app['config']->set('ai-guard.api', ['enabled' => true, 'prefix' => 'ai-guard']);
        $app['config']->set('ai-guard.dashboard', ['enabled' => true, 'path' => 'ai-guard']);
    }

    private function loadPackageRoutes(): void
    {
        require __DIR__.'/../../routes/api.php';
        require __DIR__.'/../../routes/web.php';

        $this->app['router']->getRoutes()->refreshNameLookups();
    }

    /**
     * Regression for AG-19
     */
    public function test_partial_api_and_dashboard_config_keeps_authentication(): void
    {
        $this->getJson('/ai-guard/api/threats')->assertStatus(401);
        $this->deleteJson('/ai-guard/api/flush?confirm=yes')->assertStatus(401);
        $this->getJson('/ai-guard')->assertStatus(401);

        // Positive control: the routes exist and open for a signed-in user the gates allow
        $user = $this->allowAiGuardAdmin(new GenericUser(['id' => 1]), 'sanctum');
        $this->getJson('/ai-guard/api/threats')->assertOk();
        $this->actingAs($user)->get('/ai-guard')->assertOk();
    }

    /**
     * Regression for AG-19 (the fallback is announced)
     */
    public function test_missing_middleware_falls_back_to_authentication_with_a_warning(): void
    {
        Log::spy();

        $this->loadPackageRoutes();

        Log::shouldHaveReceived('warning')
            ->withArgs(fn ($message) => str_contains((string) $message, 'ai-guard.api.middleware') && str_contains((string) $message, 'auth:sanctum'))
            ->once();
        Log::shouldHaveReceived('warning')
            ->withArgs(fn ($message) => str_contains((string) $message, 'ai-guard.dashboard.middleware') && str_contains((string) $message, 'auth'))
            ->once();
    }

    /**
     * Regression for AG-19 (an explicit empty list is kept as set, with a warning; the
     * authorization gates still apply, so guests are refused — Regression for AG-01)
     */
    public function test_explicit_empty_middleware_is_kept_with_a_warning_and_the_gates_still_apply(): void
    {
        config()->set('ai-guard.api.middleware', []);
        Log::spy();

        $this->loadPackageRoutes();

        Log::shouldHaveReceived('warning')
            ->withArgs(fn ($message) => str_contains((string) $message, 'ai-guard.api.middleware') && str_contains((string) $message, 'no authentication middleware'))
            ->once();

        // No authentication middleware, but the gate refuses a guest…
        $this->getJson('/ai-guard/api/stats')->assertForbidden();

        // …and lets through a signed-in user it allows
        $this->allowAiGuardAdmin();
        $this->getJson('/ai-guard/api/stats')->assertOk();
    }
}

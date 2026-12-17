<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Auth\GenericUser;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use JayAnta\AiGuard\Tests\TestCase;
use Orchestra\Testbench\Attributes\WithConfig;

/**
 * The default API middleware is ['api', 'auth:sanctum']. An app without laravel/sanctum has no
 * 'sanctum' guard, and every API request failed with 500 "Auth guard [sanctum] is not defined".
 * Testbench here has no Sanctum and no 'sanctum' guard: the state of such an app. The fallback
 * fails closed, and its warning must not promise a session login it cannot give.
 */
class SanctumFallbackTest extends TestCase
{
    private const WARNING = "AI Guard: Sanctum is not installed, so the API uses 'auth' (your default guard) instead of 'auth:sanctum'. API routes start no session, so a session guard (Laravel's default) cannot see a browser login there and refuses every request with 401. Install laravel/sanctum or set ai-guard.api.middleware.";

    /** @return array<int, string> */
    private function apiMiddleware(): array
    {
        return $this->app['router']->getRoutes()
            ->match(Request::create('/ai-guard/api/threats', 'GET'))
            ->gatherMiddleware();
    }

    /**
     * Regression for AG-28
     */
    public function test_without_sanctum_the_api_uses_the_default_guard_and_refuses_guests(): void
    {
        $this->assertNull(config('auth.guards.sanctum'));

        $this->getJson('/ai-guard/api/threats')->assertStatus(401);

        $middleware = $this->apiMiddleware();
        $this->assertContains('auth', $middleware);
        $this->assertNotContains('auth:sanctum', $middleware);

        // The gates still apply: signed in is not enough…
        $this->actingAs(new GenericUser(['id' => 1]))->getJson('/ai-guard/api/threats')->assertForbidden();

        // …and an allowed user gets through
        $this->allowAiGuardAdmin();
        $this->getJson('/ai-guard/api/threats')->assertOk();
    }

    /**
     * Regression for AG-28 (the fallback is announced)
     */
    public function test_the_fallback_is_logged(): void
    {
        Log::spy();

        require __DIR__.'/../../routes/api.php';

        Log::shouldHaveReceived('warning')
            ->withArgs(fn ($message) => $message === self::WARNING)
            ->once();
    }

    /**
     * Regression for AG-28 (what the warning says: a browser login is not seen on the API routes)
     */
    public function test_a_browser_login_is_not_seen_on_the_api_routes(): void
    {
        // A users table, so the session guard can load the signed-in user on a web route
        Schema::create('users', fn (Blueprint $table) => $table->id());
        DB::table('users')->insert(['id' => 1]);
        config()->set('auth.providers.users', ['driver' => 'database', 'table' => 'users']);
        config()->set('session.driver', 'array');

        // Any signed-in user may read the API: only authentication is under test here
        config()->set('ai-guard.authorization', ['view' => fn () => true, 'manage' => fn () => true, 'flush' => fn () => true]);
        Route::middleware('web')->get('/whoami', fn () => response()->json(['signed_in' => Auth::check()]));

        // A browser session holding a login, as the web login form leaves it. Nothing stays in
        // memory: each request below reads the session from its cookie, or not at all.
        $session = $this->app['session.store'];
        $session->setId(Str::random(40));
        $session->put(Auth::guard('web')->getName(), 1);
        $session->save();
        $session->flush();
        $cookie = [config('session.cookie') => $session->getId()];

        // The cookie is sent (withCredentials), but the API group starts no session, so it is never read
        $this->withCredentials()->withCookies($cookie)->getJson('/ai-guard/api/threats')->assertStatus(401);

        // Positive control: the same cookie on a web route restores the login
        $this->withCredentials()->withCookies($cookie)->getJson('/whoami')->assertOk()->assertJson(['signed_in' => true]);
    }

    /**
     * Regression for AG-28 (positive control: with a sanctum guard, the default is unchanged)
     */
    #[WithConfig('auth.guards.sanctum', ['driver' => 'session', 'provider' => 'users'])]
    public function test_with_sanctum_configured_the_default_middleware_is_kept(): void
    {
        $middleware = $this->apiMiddleware();

        $this->assertContains('api', $middleware);
        $this->assertContains('auth:sanctum', $middleware);
        $this->assertNotContains('auth', $middleware);
    }
}

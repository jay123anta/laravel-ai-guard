<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Auth\GenericUser;
use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * AG-28: with the default dashboard middleware (['web', 'auth']) and no route named login, a
 * guest got a 500 ("Route [login] not defined"): the auth middleware had nowhere to redirect
 * to. It now gets a 403, or a 401 JSON response when it asked for JSON. With a login route the
 * guest is still redirected to it.
 */
class DashboardWithoutLoginRouteTest extends TestCase
{
    private function addLoginRoute(): void
    {
        Route::get('/login', fn () => 'login')->name('login');
        $this->app['router']->getRoutes()->refreshNameLookups();
    }

    /**
     * Regression for AG-28 (no login route: a guest gets 403 in a browser, 401 JSON when asking
     * for JSON; a signed-in user the gate allows still gets the page)
     */
    public function test_without_a_login_route_a_guest_is_refused_instead_of_a_500(): void
    {
        $this->assertFalse(Route::has('login'), 'the app has no login route');

        $this->get('/ai-guard')->assertForbidden();
        $this->getJson('/ai-guard')->assertUnauthorized()->assertExactJson(['message' => 'Unauthenticated.']);

        // Control: the route works for a signed-in user the gate allows
        $this->allowAiGuardAdmin();
        $this->get('/ai-guard')->assertOk()->assertSee('Threat Dashboard');
    }

    /**
     * Regression for AG-28 (with a login route, a guest is still redirected to it)
     */
    public function test_with_a_login_route_a_guest_is_still_redirected_to_it(): void
    {
        $this->addLoginRoute();

        $this->get('/ai-guard')->assertRedirect('/login');
        $this->getJson('/ai-guard')->assertUnauthorized();
    }

    /**
     * Regression for AG-28 (an auth middleware naming its guard is handled the same way, and a
     * user signed in on that guard is let through to the gate)
     */
    public function test_an_auth_middleware_with_a_guard_is_handled_the_same_way(): void
    {
        config()->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);
        config()->set('ai-guard.dashboard.middleware', ['web', 'auth:admin']);
        $this->reloadPackageRoutes();

        $this->get('/ai-guard')->assertForbidden();
        $this->getJson('/ai-guard')->assertUnauthorized();

        // Signed in on another guard only: still a guest to auth:admin
        $this->actingAs(new GenericUser(['id' => 1]), 'web');
        $this->get('/ai-guard')->assertForbidden();

        $this->allowAiGuardAdmin(new GenericUser(['id' => 1]), 'admin');
        $this->get('/ai-guard')->assertOk();
    }

    /**
     * Regression for AG-28 (auth reached through a custom middleware group: a guest got the 500,
     * because the check before a listed auth never saw it; it now gets 403, or 401 JSON)
     */
    public function test_a_dashboard_wrapped_in_a_custom_middleware_group_refuses_guests(): void
    {
        Route::middlewareGroup('admin-area', ['web', 'auth']);
        config()->set('ai-guard.dashboard.middleware', ['admin-area']);
        $this->reloadPackageRoutes();

        $this->get('/ai-guard')->assertForbidden()->assertDontSee('not defined');
        $this->getJson('/ai-guard')->assertUnauthorized()->assertExactJson(['message' => 'Unauthenticated.']);

        // The same group named as a string
        config()->set('ai-guard.dashboard.middleware', 'admin-area');
        $this->reloadPackageRoutes();
        $this->get('/ai-guard')->assertForbidden();

        // Control: the group still authenticates, and an allowed user gets the page
        $this->allowAiGuardAdmin();
        $this->get('/ai-guard')->assertOk()->assertSee('Threat Dashboard');
    }

    /**
     * Regression for AG-28 (a nested group whose auth names a guard: a user signed in on another
     * guard is refused like a guest, and a user on that guard gets the page)
     */
    public function test_a_nested_group_with_a_guarded_auth_refuses_guests(): void
    {
        config()->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);
        Route::middlewareGroup('admin-area', ['web', 'auth:admin']);
        Route::middlewareGroup('back-office', ['admin-area']);
        config()->set('ai-guard.dashboard.middleware', ['back-office']);
        $this->reloadPackageRoutes();

        $this->get('/ai-guard')->assertForbidden();
        $this->getJson('/ai-guard')->assertUnauthorized();

        $this->actingAs(new GenericUser(['id' => 1]), 'web');
        $this->get('/ai-guard')->assertForbidden();

        $this->allowAiGuardAdmin(new GenericUser(['id' => 1]), 'admin');
        $this->get('/ai-guard')->assertOk();
    }

    /**
     * Regression for AG-28 (with a login route, a grouped auth still redirects guests to it)
     */
    public function test_with_a_login_route_a_grouped_auth_still_redirects(): void
    {
        Route::middlewareGroup('admin-area', ['web', 'auth']);
        config()->set('ai-guard.dashboard.middleware', ['admin-area']);
        $this->reloadPackageRoutes();
        $this->addLoginRoute();

        $this->get('/ai-guard')->assertRedirect('/login');
        $this->getJson('/ai-guard')->assertUnauthorized();
    }

    /**
     * Regression for AG-28 (the API: a guest that did not ask for JSON got the 500 too; JSON
     * requests already got 401)
     */
    public function test_an_api_guest_that_does_not_ask_for_json_is_refused_instead_of_a_500(): void
    {
        $this->get('/ai-guard/api/stats')->assertForbidden();
        $this->getJson('/ai-guard/api/stats')->assertUnauthorized()->assertExactJson(['message' => 'Unauthenticated.']);

        // The same through a group
        Route::middlewareGroup('admin-api', ['api', 'auth']);
        config()->set('ai-guard.api.middleware', ['admin-api']);
        require __DIR__.'/../../routes/api.php';
        $this->get('/ai-guard/api/stats')->assertForbidden();
        $this->getJson('/ai-guard/api/stats')->assertUnauthorized();

        // Control: a signed-in user the gate allows gets the data
        $this->allowAiGuardAdmin();
        $this->getJson('/ai-guard/api/stats')->assertOk();
    }

    private function reloadPackageRoutes(): void
    {
        require __DIR__.'/../../routes/web.php';
        $this->app['router']->getRoutes()->refreshNameLookups();
    }
}

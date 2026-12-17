<?php

use Illuminate\Auth\Middleware\Authorize;
use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Http\Controllers\AiGuardDashboardController;
use JayAnta\AiGuard\Support\RouteMiddleware;

if (config('ai-guard.dashboard.enabled', true)) {
    Route::group([
        'prefix' => config('ai-guard.dashboard.path', 'ai-guard'),
        // Missing middleware falls back to ['web', 'auth'], never to an unauthenticated group
        'middleware' => RouteMiddleware::for('dashboard'),
    ], function () {
        // Authorization runs after the configured middleware and is set here, not in config, so
        // no middleware list can remove it. Same as can:viewAiGuard.
        Route::get('/', [AiGuardDashboardController::class, 'index'])
            ->name('ai-guard.dashboard')
            ->middleware(Authorize::class.':viewAiGuard');

        // What the page's script refreshes, as JSON. The page's own route group (web session,
        // auth, gate), so the browser's login reaches it: the API routes start no session.
        Route::get('/data', [AiGuardDashboardController::class, 'data'])
            ->name('ai-guard.dashboard.data')
            ->middleware(Authorize::class.':viewAiGuard');
    });
}

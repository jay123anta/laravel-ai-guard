<?php

use Illuminate\Auth\Middleware\Authorize;
use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Http\Controllers\AiGuardApiController;
use JayAnta\AiGuard\Support\RouteMiddleware;

if (config('ai-guard.api.enabled', true)) {
    Route::group([
        'prefix' => config('ai-guard.api.prefix', 'ai-guard'),
        // Missing middleware falls back to ['api', 'auth:sanctum'], never to an unauthenticated group
        'middleware' => RouteMiddleware::for('api'),
        'controller' => AiGuardApiController::class,
    ], function () {
        // Authorization runs after the configured middleware (authentication first) and is set
        // here, not in config, so no middleware list can remove it. Same as can:viewAiGuard.
        Route::middleware(Authorize::class.':viewAiGuard')->group(function () {
            Route::get('/api/threats', 'index');
            Route::get('/api/stats', 'stats');
            Route::get('/api/top-sources', 'topSources');
            Route::get('/api/top-ips', 'topIps');
            Route::get('/api/timeline', 'timeline');
            Route::get('/api/confidence-breakdown', 'confidenceBreakdown');
            Route::get('/api/detector-info', 'detectorInfo');
            Route::get('/api/threats/{id}', 'show')->whereNumber('id');
        });

        Route::post('/api/threats/{id}/false-positive', 'markFalsePositive')
            ->whereNumber('id')
            ->middleware(Authorize::class.':manageAiGuard');

        Route::delete('/api/flush', 'flush')
            ->middleware(Authorize::class.':flushAiGuard');
    });
}

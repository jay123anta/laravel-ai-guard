<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Cache\FileStore;
use Illuminate\Cache\RedisStore;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\AiGuardServiceProvider;
use JayAnta\AiGuard\Services\TokenBudget;
use JayAnta\AiGuard\Tests\TestCase;
use Mockery;

/**
 * Budgets on a cache store without atomic counters (file, database, array) take a cache lock
 * per counter, and a lock that times out refuses the call. Nothing said so: an app on the
 * default store found out from 429s under load. The service provider now says so at boot, at
 * most once an hour per store (under PHP-FPM every request boots the app), unless
 * llm_guard.budgets.warn_on_lock_store is false.
 *
 * A request under PHP-FPM is a fresh boot: refreshApplication() boots the app again on the
 * same file store, so the hourly marker is what keeps a second boot quiet.
 */
class BudgetStoreWarningTest extends TestCase
{
    private const WARNING = "AI Guard: budgets are enabled on the '%s' cache store, which takes a lock per counter. Under load, calls can be refused when a lock times out. Use Redis or Memcached for busy applications (see the README, Budgets section).";

    /** @var list<array{level: string, message: string}> */
    private array $logged = [];

    private ?string $cacheDir = null;

    /**
     * The store and budgets each test boots with. Set here, after the base class has chosen the
     * array store, and before the providers boot.
     */
    private const SETUP = [
        'test_a_file_store_with_budgets_logs_one_warning_across_three_booted_requests_in_an_hour' => 'fileStoreWithAWindow',
        'test_the_warning_is_logged_again_once_the_hour_has_passed' => 'fileStoreWithAWindow',
        'test_warn_on_lock_store_false_logs_nothing_on_the_file_store' => 'fileStoreWithTheWarningOff',
        'test_disabled_budgets_on_an_array_store_log_no_warning' => 'arrayStoreWithBudgetsDisabled',
        'test_a_redis_store_logs_no_warning' => 'redisStoreWithAWindow',
    ];

    private const MARKER = 'ai-guard:budget-store-warning';

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        $this->{self::SETUP[$this->name()]}($app);

        // Everything logged from here on, including while the providers boot
        $app['events']->listen(MessageLogged::class, function (MessageLogged $event) {
            $this->logged[] = ['level' => $event->level, 'message' => (string) $event->message];
        });
    }

    protected function tearDown(): void
    {
        if ($this->cacheDir !== null) {
            File::deleteDirectory($this->cacheDir);
        }

        parent::tearDown();
    }

    private function fileStoreWithAWindow($app): void
    {
        // The same directory on every boot of this test: the marker must outlive the boot
        $this->cacheDir ??= sys_get_temp_dir().DIRECTORY_SEPARATOR.'ai-guard-store-warning-'.bin2hex(random_bytes(6));
        $app['config']->set('cache.stores.file', [
            'driver' => 'file',
            'path' => $this->cacheDir.DIRECTORY_SEPARATOR.'data',
            'lock_path' => $this->cacheDir.DIRECTORY_SEPARATOR.'locks',
        ]);
        $app['config']->set('cache.default', 'file');
        $app['config']->set('ai-guard.llm_guard.budgets.enabled', true);
        $app['config']->set('ai-guard.llm_guard.budgets.tiers.default.requests_per_minute', 30);
    }

    private function fileStoreWithTheWarningOff($app): void
    {
        $this->fileStoreWithAWindow($app);
        $app['config']->set('ai-guard.llm_guard.budgets.warn_on_lock_store', false);
    }

    private function arrayStoreWithBudgetsDisabled($app): void
    {
        $app['config']->set('cache.default', 'array');
        $app['config']->set('ai-guard.llm_guard.budgets.enabled', false);
        $app['config']->set('ai-guard.llm_guard.budgets.tiers.default.requests_per_minute', 30);
    }

    private function redisStoreWithAWindow($app): void
    {
        // A Redis store as far as a class check can tell, never connected to anything
        $store = Mockery::mock(RedisStore::class)->shouldIgnoreMissing();
        $app['cache']->extend('fake-redis', fn () => $app['cache']->repository($store));
        $app['config']->set('cache.stores.fake-redis', ['driver' => 'fake-redis']);
        $app['config']->set('cache.default', 'fake-redis');
        $app['config']->set('ai-guard.llm_guard.budgets.enabled', true);
        $app['config']->set('ai-guard.llm_guard.budgets.tiers.default.requests_per_minute', 30);
    }

    /**
     * @return list<string>
     */
    private function storeWarnings(string $store): array
    {
        $expected = sprintf(self::WARNING, $store);

        return array_values(array_map(
            fn (array $entry) => $entry['level'],
            array_filter($this->logged, fn (array $entry) => $entry['message'] === $expected)
        ));
    }

    /**
     * The next request, as PHP-FPM serves it: the app boots again (same store, same config),
     * then handles the request.
     */
    private function bootAndPost(string $message): void
    {
        $this->refreshApplication();
        $this->postToChat($message);
    }

    private function postToChat(string $message): void
    {
        Route::post('/chat', fn () => response('ok'))->middleware('ai-guard.llm');
        $this->postJson('/chat', ['message' => $message])->assertOk();
    }

    private function runBootCheckAgain(): void
    {
        $provider = $this->app->getProvider(AiGuardServiceProvider::class);
        $this->assertNotNull($provider);

        (fn () => $this->warnAboutBudgetStore())->call($provider);
    }

    /**
     * Regression for Budget store boot warning (file store, budgets enabled, a window set: three
     * requests, each on a fresh boot, within the hour: one warning, not one per request)
     */
    public function test_a_file_store_with_budgets_logs_one_warning_across_three_booted_requests_in_an_hour(): void
    {
        $start = now();
        $this->assertInstanceOf(FileStore::class, Cache::getStore());
        $this->postToChat('When does my order ship?');

        $this->travelTo($start->copy()->addMinutes(30));
        $this->bootAndPost('And the second one?');
        $this->travelTo($start->copy()->addMinutes(59));
        $this->bootAndPost('And the third?');

        $this->assertSame(['warning'], $this->storeWarnings('file'));
        $this->assertTrue(Cache::has(self::MARKER), 'the marker in the store is what kept the later boots quiet');
        $this->assertSame(1, app(TokenBudget::class)->usage('ip:127.0.0.1')['requests_per_minute']['used'], 'positive control: the third request, in its own minute, went through the file store budget');
    }

    /**
     * Regression for Budget store boot warning (once the marker has expired, an hour after the
     * warning, the next boot warns again)
     */
    public function test_the_warning_is_logged_again_once_the_hour_has_passed(): void
    {
        $start = now();
        $this->assertSame(['warning'], $this->storeWarnings('file'), 'the first boot warns');

        $this->travelTo($start->copy()->addMinutes(59));
        $this->bootAndPost('Within the hour');
        $this->assertSame(['warning'], $this->storeWarnings('file'), 'quiet within the hour');

        // An hour and a minute on, the marker has expired in the store by itself
        $this->travelTo($start->copy()->addMinutes(61));
        $this->assertFalse(Cache::has(self::MARKER), 'the marker lasts an hour');
        Cache::forget(self::MARKER);
        $this->bootAndPost('After the hour');

        $this->assertSame(['warning', 'warning'], $this->storeWarnings('file'));
    }

    /**
     * Regression for Budget store boot warning (warn_on_lock_store false: no warning on any boot)
     */
    public function test_warn_on_lock_store_false_logs_nothing_on_the_file_store(): void
    {
        $this->assertInstanceOf(FileStore::class, Cache::getStore());
        $this->postToChat('When does my order ship?');
        $this->bootAndPost('And the second one?');

        $this->assertSame([], $this->storeWarnings('file'));
        $this->assertFalse(Cache::has(self::MARKER), 'no marker is written either');

        // Positive control: the same app with the warning on is warned about
        config()->set('ai-guard.llm_guard.budgets.warn_on_lock_store', true);
        $this->runBootCheckAgain();
        $this->assertSame(['warning'], $this->storeWarnings('file'));
    }

    /**
     * Regression for Budget store boot warning (budgets disabled: no warning, whatever the store)
     */
    public function test_disabled_budgets_on_an_array_store_log_no_warning(): void
    {
        $this->assertSame([], $this->storeWarnings('array'));

        // Positive control: the same app with budgets enabled is warned about
        config()->set('ai-guard.llm_guard.budgets.enabled', true);
        $this->runBootCheckAgain();
        $this->assertSame(['warning'], $this->storeWarnings('array'));
    }

    /**
     * Regression for Budget store boot warning (Redis counts atomically: no warning)
     */
    public function test_a_redis_store_logs_no_warning(): void
    {
        $this->assertInstanceOf(RedisStore::class, Cache::getStore(), 'the boot check saw the Redis store');
        $this->assertSame([], $this->storeWarnings('fake-redis'));

        // Positive control: the same budgets on the array store are warned about
        config()->set('cache.default', 'array');
        $this->runBootCheckAgain();
        $this->assertSame(['warning'], $this->storeWarnings('array'));
    }
}

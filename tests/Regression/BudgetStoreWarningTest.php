<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Cache\FileStore;
use Illuminate\Cache\RedisStore;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Http\Middleware\AiGuardMiddleware;
use JayAnta\AiGuard\Services\TokenBudget;
use JayAnta\AiGuard\Tests\TestCase;
use Mockery;

/**
 * Budgets on a cache store without atomic counters (file, database) take a cache lock per
 * counter, and a lock that times out refuses the call. Nothing said so: an app on the default
 * store found out from 429s under load. A warning now says so the first time budgets lock a
 * counter, at most once an hour per store (under PHP-FPM every request is a fresh process),
 * unless llm_guard.budgets.warn_on_lock_store is false.
 *
 * Not on the array store: it lives in one process, so no other request ever holds its locks,
 * and it is the store test suites run on, where a warning in the middle of a request would
 * fail an app's own test that checks no warning is logged.
 *
 * 4.0.0 made this check while the app booted, so under PHP-FPM every request of the app, on any
 * route, read the cache for it, and on the database store queried it. Now only a request that
 * uses budgets pays for it.
 *
 * A request under PHP-FPM is a fresh boot: refreshApplication() boots the app again on the
 * same file store, so the hourly marker is what keeps a second request quiet.
 */
class BudgetStoreWarningTest extends TestCase
{
    private const WARNING = "AI Guard: budgets are enabled on the '%s' cache store, which takes a lock per counter. Under load, calls can be refused when a lock times out. Use Redis or Memcached for busy applications (see the README, Budgets section).";

    /** @var list<array{level: string, message: string}> */
    private array $logged = [];

    private ?string $cacheDir = null;

    /**
     * Every key the spy store was asked to read or write, in order.
     *
     * @var list<string>
     */
    private array $keysTouched = [];

    /**
     * The store and budgets each test boots with. Set here, after the base class has chosen the
     * array store, and before the providers boot.
     */
    private const SETUP = [
        'test_a_file_store_with_budgets_logs_one_warning_across_three_booted_requests_in_an_hour' => 'fileStoreWithAWindow',
        'test_the_warning_is_logged_again_once_the_hour_has_passed' => 'fileStoreWithAWindow',
        'test_warn_on_lock_store_false_logs_nothing_on_the_file_store' => 'fileStoreWithTheWarningOff',
        'test_disabled_budgets_on_a_file_store_log_no_warning' => 'fileStoreWithBudgetsDisabled',
        'test_an_array_store_with_budgets_logs_no_warning' => 'arrayStoreWithAWindow',
        'test_a_redis_store_logs_no_warning' => 'redisStoreWithAWindow',
        'test_booting_and_serving_routes_without_budgets_never_reads_the_cache_for_the_warning' => 'spyStoreWithAWindow',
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

    private function fileStoreWithBudgetsDisabled($app): void
    {
        $this->fileStoreWithAWindow($app);
        $app['config']->set('ai-guard.llm_guard.budgets.enabled', false);
    }

    private function arrayStoreWithAWindow($app): void
    {
        $app['config']->set('cache.default', 'array');
        $app['config']->set('ai-guard.llm_guard.budgets.enabled', true);
        $app['config']->set('ai-guard.llm_guard.budgets.tiers.default.requests_per_minute', 30);
    }

    private function redisStoreWithAWindow($app): void
    {
        // A Redis store as far as a class check can tell, never connected to anything. It accepts
        // the hourly marker, so only the Redis check itself keeps the warning out of the log.
        $store = Mockery::mock(RedisStore::class)->shouldIgnoreMissing();
        $store->allows('add')->andReturn(true);
        $app['cache']->extend('fake-redis', fn () => $app['cache']->repository($store));
        $app['config']->set('cache.stores.fake-redis', ['driver' => 'fake-redis']);
        $app['config']->set('cache.default', 'fake-redis');
        $app['config']->set('ai-guard.llm_guard.budgets.enabled', true);
        $app['config']->set('ai-guard.llm_guard.budgets.tiers.default.requests_per_minute', 30);
    }

    private function spyStoreWithAWindow($app): void
    {
        // A file store (a lock store, like database) that writes down every key asked of it. The
        // recorder is a property, not a constructor argument: lock() builds its lock store with
        // new static() and the parent constructor's arguments
        $this->cacheDir ??= sys_get_temp_dir().DIRECTORY_SEPARATOR.'ai-guard-store-warning-'.bin2hex(random_bytes(6));
        $store = new class(new Filesystem, $this->cacheDir.DIRECTORY_SEPARATOR.'data') extends FileStore
        {
            public ?\Closure $touched = null;

            public function get($key)
            {
                $this->touched?->__invoke($key);

                return parent::get($key);
            }

            public function put($key, $value, $seconds)
            {
                $this->touched?->__invoke($key);

                return parent::put($key, $value, $seconds);
            }

            public function add($key, $value, $seconds)
            {
                $this->touched?->__invoke($key);

                return parent::add($key, $value, $seconds);
            }
        };
        $store->setLockDirectory($this->cacheDir.DIRECTORY_SEPARATOR.'locks');
        $store->touched = function (string $key): void {
            $this->keysTouched[] = $key;
        };
        $app['cache']->extend('key-spy', fn () => $app['cache']->repository($store));
        $app['config']->set('cache.stores.key-spy', ['driver' => 'key-spy']);
        $app['config']->set('cache.default', 'key-spy');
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

    /**
     * The check as a new budget instance makes it on its first counter lock (a new instance,
     * because each instance checks once).
     */
    private function runTheCheckOnANewBudget(): void
    {
        $this->refreshAiGuard();
        $budget = app(TokenBudget::class);

        (fn () => $this->warnAboutLockStore())->call($budget);
    }

    /**
     * Regression for Budget store warning (file store, budgets enabled, a window set: three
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
        $this->assertTrue(Cache::has(self::MARKER), 'the marker in the store is what kept the later requests quiet');
        $this->assertSame(1, app(TokenBudget::class)->usage('ip:127.0.0.1')['requests_per_minute']['used'], 'positive control: the third request, in its own minute, went through the file store budget');
    }

    /**
     * Regression for Budget store warning (once the marker has expired, an hour after the
     * warning, the next request that uses budgets warns again)
     */
    public function test_the_warning_is_logged_again_once_the_hour_has_passed(): void
    {
        $start = now();
        $this->postToChat('The first request');
        $this->assertSame(['warning'], $this->storeWarnings('file'), 'the first request that uses budgets warns');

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
     * Regression for Budget store warning (warn_on_lock_store false: no warning on any request)
     */
    public function test_warn_on_lock_store_false_logs_nothing_on_the_file_store(): void
    {
        $this->assertInstanceOf(FileStore::class, Cache::getStore());
        $this->postToChat('When does my order ship?');
        $this->bootAndPost('And the second one?');

        $this->assertSame([], $this->storeWarnings('file'));
        $this->assertFalse(Cache::has(self::MARKER), 'no marker is written either');

        // Positive control: the same app with the warning on is warned about on its next request
        config()->set('ai-guard.llm_guard.budgets.warn_on_lock_store', true);
        $this->refreshAiGuard();
        $this->postToChat('And the third?');
        $this->assertSame(['warning'], $this->storeWarnings('file'));
    }

    /**
     * Regression for Budget store warning (budgets disabled: no warning, whatever the store)
     */
    public function test_disabled_budgets_on_a_file_store_log_no_warning(): void
    {
        $this->assertInstanceOf(FileStore::class, Cache::getStore());
        $this->postToChat('When does my order ship?');
        $this->assertSame([], $this->storeWarnings('file'));

        // Positive control: the same app with budgets enabled is warned about on its next request
        config()->set('ai-guard.llm_guard.budgets.enabled', true);
        $this->refreshAiGuard();
        $this->postToChat('And the second one?');
        $this->assertSame(['warning'], $this->storeWarnings('file'));
    }

    /**
     * The array store, which test suites run on, is never warned about: its locks live in one
     * process, so no other request holds them and no call is refused waiting for one
     */
    public function test_an_array_store_with_budgets_logs_no_warning(): void
    {
        $this->freezeTime();
        $this->assertSame('array', config('cache.default'));
        $this->postToChat('When does my order ship?');
        $this->postToChat('And the second one?');

        $this->assertSame([], $this->storeWarnings('array'));
        $this->assertFalse(Cache::has(self::MARKER), 'the check stopped before writing its marker');
        $this->assertSame(2, app(TokenBudget::class)->usage('ip:127.0.0.1')['requests_per_minute']['used'], 'positive control: both calls went through the budget, under its counter locks');

        // Positive control: the same budgets on the file store are warned about
        $this->fileStoreWithAWindow($this->app);
        $this->refreshAiGuard();
        $this->postToChat('And the third?');
        $this->assertInstanceOf(FileStore::class, Cache::getStore());
        $this->assertSame(['warning'], $this->storeWarnings('file'));
    }

    /**
     * Regression for Budget store warning (Redis counts atomically: no warning)
     */
    public function test_a_redis_store_logs_no_warning(): void
    {
        $this->assertInstanceOf(RedisStore::class, Cache::getStore(), 'the check sees the Redis store');
        $this->runTheCheckOnANewBudget();
        $this->assertSame([], $this->storeWarnings('fake-redis'));

        // Positive control: the same budgets on the file store are warned about
        $this->fileStoreWithAWindow($this->app);
        $this->runTheCheckOnANewBudget();
        $this->assertSame(['warning'], $this->storeWarnings('file'));
    }

    /**
     * Booting the app, and serving routes that do not use budgets, read nothing from the cache
     * for this warning: under PHP-FPM that was every request of the app.
     */
    public function test_booting_and_serving_routes_without_budgets_never_reads_the_cache_for_the_warning(): void
    {
        Route::get('/plain', fn () => response('ok'));
        Route::get('/guarded', fn () => response('ok'))->middleware(AiGuardMiddleware::class);

        $this->get('/plain')->assertOk();
        $this->get('/guarded', ['User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36', 'Accept' => 'text/html', 'Accept-Language' => 'en-US'])->assertOk();

        $this->assertNotContains(self::MARKER, $this->keysTouched, 'the boot and the two requests did not touch the marker');
        $this->assertSame([], $this->storeWarnings('key-spy'));

        // Positive control: the first request that uses budgets makes the check, through the same spy
        $this->postToChat('When does my order ship?');
        $this->assertContains(self::MARKER, $this->keysTouched);
        $this->assertSame(['warning'], $this->storeWarnings('key-spy'));

        // Once per budget instance, not on every counter lock: another call on the same instance
        // does not read the marker again
        $touches = count(array_keys($this->keysTouched, self::MARKER, true));
        $this->postToChat('And the second one?');
        $this->assertSame($touches, count(array_keys($this->keysTouched, self::MARKER, true)));
    }
}

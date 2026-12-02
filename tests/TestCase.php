<?php

declare(strict_types=1);

namespace TonyPiper\CloudflareAccess\Tests;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Orchestra\Testbench\TestCase as Orchestra;
use TonyPiper\CloudflareAccess\CloudflareAccess;
use TonyPiper\CloudflareAccess\CloudflareAccessServiceProvider;
use TonyPiper\CloudflareAccess\Http\Middleware\SignInThroughCloudflareAccess;
use TonyPiper\CloudflareAccess\Tests\Fixtures\User;

abstract class TestCase extends Orchestra
{
    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('users', function (Blueprint $table): void {
            $table->id();
            $table->string('email');
            $table->boolean('is_admin')->default(false);
            $table->rememberToken();
        });

        CloudflareAccess::authorizeUsing(fn (Authenticatable $user): bool => $user instanceof User && $user->is_admin);
    }

    protected function tearDown(): void
    {
        CloudflareAccess::findUserUsing(null);
        CloudflareAccess::authorizeUsing(null);

        parent::tearDown();
    }

    /**
     * @param  Application  $app
     * @return list<class-string>
     */
    protected function getPackageProviders($app): array
    {
        return [CloudflareAccessServiceProvider::class];
    }

    /**
     * @param  Application  $app
     */
    protected function defineEnvironment($app): void
    {
        $app['config']->set([
            'database.default' => 'testing',
            'auth.providers.users.model' => User::class,
            'cloudflare-access.team_domain' => 'example.cloudflareaccess.com',
            'cloudflare-access.audience' => 'admin-application',
            'cloudflare-access.host' => 'admin.example.test',
            'cloudflare-access.logout_routes' => ['logout', 'broken-logout'],
        ]);
    }

    protected function defineRoutes($router): void
    {
        Route::middleware(['web', SignInThroughCloudflareAccess::class])->group(function (): void {
            Route::get('/login', fn (): string => 'app login')->name('login');
            Route::get('/admin', fn (): string => 'admin for '.auth()->user()?->getAuthIdentifier())->middleware('auth');
            Route::post('/logout', function (): string {
                auth()->guard('web')->logout();

                return 'signed out';
            })->name('logout');
            Route::post('/broken-logout', fn () => throw new \RuntimeException('The session store is down.'))->name('broken-logout');
        });

        // Listed after the auth middleware on purpose: the middleware priority must still run it first.
        Route::get('/auth-first', fn (): string => 'admin for '.auth()->user()?->getAuthIdentifier())
            ->middleware(['web', 'auth', SignInThroughCloudflareAccess::class]);

        Route::get('/stateless', fn (): string => 'hello '.auth()->user()?->getAuthIdentifier())
            ->middleware(SignInThroughCloudflareAccess::class);
    }
}

<?php

declare(strict_types=1);

namespace TonyPiper\CloudflareAccess;

use Illuminate\Contracts\Auth\Middleware\AuthenticatesRequests;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Foundation\Http\Kernel as HttpKernel;
use Illuminate\Support\ServiceProvider;
use TonyPiper\CloudflareAccess\Http\Middleware\SignInThroughCloudflareAccess;

final class CloudflareAccessServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/cloudflare-access.php', 'cloudflare-access');
        $this->app->singleton(CloudflareAccess::class);
    }

    public function boot(): void
    {
        $this->publishes([
            __DIR__.'/../config/cloudflare-access.php' => config_path('cloudflare-access.php'),
        ], 'cloudflare-access-config');

        // Sign the Access user in before any auth middleware decides to send them to a login page.
        $this->callAfterResolving(Kernel::class, function (Kernel $kernel): void {
            if ($kernel instanceof HttpKernel) {
                $kernel->addToMiddlewarePriorityBefore(AuthenticatesRequests::class, SignInThroughCloudflareAccess::class);
            }
        });
    }
}

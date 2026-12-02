<?php

declare(strict_types=1);

use Filament\Facades\Filament;
use Filament\FilamentServiceProvider;
use Filament\Panel;
use Filament\Support\SupportServiceProvider;
use Illuminate\Contracts\Auth\Middleware\AuthenticatesRequests;
use Illuminate\Contracts\Http\Kernel;
use Livewire\LivewireServiceProvider;
use TonyPiper\CloudflareAccess\CloudflareAccess;
use TonyPiper\CloudflareAccess\ExpiryReloadScript;
use TonyPiper\CloudflareAccess\Filament\CloudflareAccessPlugin;
use TonyPiper\CloudflareAccess\Http\Middleware\SignInThroughCloudflareAccess;

it('adds the sign-in middleware to the panel, Livewire updates included', function (): void {
    $panel = Panel::make()->id('admin')->plugin(CloudflareAccessPlugin::make());

    expect($panel->getMiddleware())->toContain(SignInThroughCloudflareAccess::class);
});

it('runs before the auth middleware', function (): void {
    $priority = app(Kernel::class)->getMiddlewarePriority();

    expect(array_values(array_intersect($priority, [SignInThroughCloudflareAccess::class, AuthenticatesRequests::class])))
        ->toBe([SignInThroughCloudflareAccess::class, AuthenticatesRequests::class]);
});

it('reloads the page once when Livewire gets a 401 from Access', function (): void {
    expect(ExpiryReloadScript::html()->toHtml())
        ->toContain('window.Livewire.interceptRequest(')
        ->toContain("window.Livewire.hook('request'")
        ->toContain('window.location.reload()')
        ->toContain("headers['X-Requested-With'] = 'XMLHttpRequest'");
});

it('signs in with the current panel\'s guard unless one is configured', function (): void {
    foreach ([LivewireServiceProvider::class, SupportServiceProvider::class, FilamentServiceProvider::class] as $provider) {
        app()->register($provider);
    }

    expect(CloudflareAccess::guard())->toBeNull();

    Filament::setCurrentPanel(Panel::make()->id('admin')->authGuard('admin'));
    expect(CloudflareAccess::guard())->toBe('admin');

    config(['cloudflare-access.guard' => 'web']);
    expect(CloudflareAccess::guard())->toBe('web');
});

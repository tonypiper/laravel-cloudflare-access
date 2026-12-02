<?php

declare(strict_types=1);

namespace TonyPiper\CloudflareAccess\Filament;

use Filament\Contracts\Plugin;
use Filament\Panel;
use Filament\View\PanelsRenderHook;
use TonyPiper\CloudflareAccess\ExpiryReloadScript;
use TonyPiper\CloudflareAccess\Http\Middleware\SignInThroughCloudflareAccess;

/**
 * Protects a Filament panel with Cloudflare Access: signs the Access user in on every panel request
 * (Livewire updates included) and reloads the page when the Access session expires.
 */
final class CloudflareAccessPlugin implements Plugin
{
    private bool $reloadOnExpiry = true;

    public static function make(): self
    {
        return new self;
    }

    public function getId(): string
    {
        return 'cloudflare-access';
    }

    public function reloadOnExpiry(bool $condition = true): self
    {
        $this->reloadOnExpiry = $condition;

        return $this;
    }

    public function register(Panel $panel): void
    {
        $panel->middleware([SignInThroughCloudflareAccess::class], isPersistent: true);

        if ($this->reloadOnExpiry) {
            $panel->renderHook(PanelsRenderHook::BODY_END, ExpiryReloadScript::html(...));
        }
    }

    public function boot(Panel $panel): void {}
}

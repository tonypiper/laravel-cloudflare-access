<?php

declare(strict_types=1);

namespace TonyPiper\CloudflareAccess;

use Illuminate\Support\HtmlString;

/**
 * When the Access session expires, Livewire requests marked X-Requested-With get a 401 from Access
 * instead of a cross-site redirect to its login page, so reload the page (at most once every 10
 * seconds, so a 401 that survives the reload can't loop) to reach the Access sign-in page. Works
 * with Livewire 4's request interceptors and Livewire 3's request hook.
 */
final class ExpiryReloadScript
{
    public static function html(): HtmlString
    {
        return new HtmlString(<<<'HTML'
            <script>
                window.cloudflareAccessExpiryHook ??= (() => {
                    const reloadOnce = () => {
                        const lastReload = Number(sessionStorage.getItem('cloudflareAccessReloadedAt'));
                        if (Date.now() - lastReload > 10000) {
                            sessionStorage.setItem('cloudflareAccessReloadedAt', String(Date.now()));
                            window.location.reload();
                        }
                    };
                    const register = () => {
                        if (typeof window.Livewire.interceptRequest === 'function') {
                            // Livewire 4 (Filament 5)
                            window.Livewire.interceptRequest(({ request, onError }) => {
                                request.options.headers['X-Requested-With'] = 'XMLHttpRequest';
                                onError(({ response, preventDefault }) => {
                                    if (response.status === 401) {
                                        preventDefault();
                                        reloadOnce();
                                    }
                                });
                            });
                        } else {
                            // Livewire 3 (Filament 4)
                            window.Livewire.hook('request', ({ options, fail }) => {
                                options.headers['X-Requested-With'] = 'XMLHttpRequest';
                                fail(({ status, preventDefault }) => {
                                    if (status === 401) {
                                        preventDefault();
                                        reloadOnce();
                                    }
                                });
                            });
                        }
                    };
                    window.Livewire ? register() : document.addEventListener('livewire:init', register);

                    return true;
                })();
            </script>
            HTML);
    }
}

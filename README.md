# Laravel Cloudflare Access

Signs admins into a Laravel or Filament app from their Cloudflare Access token, so Access is the
only login. Published as is, under the MIT licence, for the author's own apps. There's no support, and
issues and pull requests aren't accepted: fork it if you need changes.

On every request to the protected host it:

- checks the `Cf-Access-Jwt-Assertion` token (RS256) against the team's published certificates,
  plus the issuer, the application audience and the expiry, using PHP's OpenSSL (no JWT library);
- never trusts the plain `Cf-Access-Authenticated-User-Email` header or the `CF_Authorization` cookie;
- signs in the one existing user with that email (any case), if the app allows them, and never creates accounts;
- replaces a session that belongs to someone else with the Access user's own (impersonation by the
  Access user can be allowed, see config);
- turns the app's sign-out into Cloudflare's `/cdn-cgi/access/logout`, ending the Access session too;
- fails closed: a bad token, an unknown user, a malformed setting or an unreachable certificate
  endpoint gets a 403.

With neither the team domain nor the audience set (local development) it does nothing and the app's
own login works.

## Install

```json
"repositories": [{ "type": "vcs", "url": "https://github.com/tonypiper/laravel-cloudflare-access" }]
```

```bash
composer require tonypiper/laravel-cloudflare-access
```


## Configure

```dotenv
CLOUDFLARE_ACCESS_TEAM_DOMAIN=yourteam.cloudflareaccess.com
CLOUDFLARE_ACCESS_AUDIENCE=<Application Audience (AUD) Tag>
CLOUDFLARE_ACCESS_HOST=admin.example.com
# Behind your own nginx + cloudflared only: the server variable the private listener sets to 1
CLOUDFLARE_ACCESS_TUNNEL_MARKER=CLOUDFLARE_ACCESS_VERIFIED
# Optional: true refuses everything if the settings above are missing, instead of falling back
CLOUDFLARE_ACCESS_ENABLED=
```

Publish the config for the rest (guard, logout routes, impersonation key, cache and clock leeway):

```bash
php artisan vendor:publish --tag=cloudflare-access-config
```

### Who may sign in

By default a user implementing Filament's `FilamentUser` is allowed when `canAccessPanel()` allows the
current (or default) panel. Anyone else is refused until you say who may sign in, in a service provider:

```php
use Illuminate\Contracts\Auth\Authenticatable;
use TonyPiper\CloudflareAccess\CloudflareAccess;

CloudflareAccess::authorizeUsing(fn (Authenticatable $user, Request $request): bool => $user instanceof User && $user->hasRole('admin'));

// Optional, when users aren't found by a unique `email` column on the guard's Eloquent model:
CloudflareAccess::findUserUsing(fn (string $email): ?User => User::firstWhere('work_email', $email));
```

## Use it

Filament 4 or 5 panel (adds the middleware to every panel request, Livewire updates included, signs in
with the panel's auth guard, and reloads the page when the Access session expires so the user reaches
the Access sign-in page):

```php
use TonyPiper\CloudflareAccess\Filament\CloudflareAccessPlugin;

$panel->plugin(CloudflareAccessPlugin::make());
```

Or on any routes, or the whole `web` group:

```php
use TonyPiper\CloudflareAccess\Http\Middleware\SignInThroughCloudflareAccess;

->withMiddleware(fn (Middleware $middleware) => $middleware->appendToGroup('web', SignInThroughCloudflareAccess::class))
```

The package puts the middleware ahead of Laravel's auth middleware, so Access users aren't sent to
the app's login page first. For non-Filament Livewire pages, add `ExpiryReloadScript::html()` to the layout.

On routes without sessions (an API or MCP server on the admin host), the user is set for that request only.

## Develop

```bash
composer test   # Pint, PHPStan level 8, Pest
```

# Laravel Cloudflare Access

Signs admins into a Laravel or Filament app from their Cloudflare Access token, so Access is the
only login. Published as is, under the MIT licence, for the author's own apps. There's no support, and
issues and pull requests aren't accepted: fork it if you need changes.

On every request to the protected host it:

- checks the `Cf-Access-Jwt-Assertion` token (RS256) against the team's published certificates,
  plus the issuer, the application audience and the expiry, using PHP's OpenSSL (no JWT library);
- never trusts the plain `Cf-Access-Authenticated-User-Email` header or the `CF_Authorization` cookie;
- signs in the one existing user with that email whom the app allows (the exact email first, then any case),
  and never creates accounts;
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

## Recommended setup

Lessons from putting a Filament panel behind Access in a real app that also has a public site.

### 1. Give the panel its own host

Protect a whole host, not a path. Livewire posts to `/livewire-*/update`, outside the panel's path,
so an Access application on `/admin` leaves the panel's updates unprotected. Put the panel at the root
of its own host:

```php
// config/app.php (or your own config file)
'admin_domain' => env('ADMIN_DOMAIN') ?: 'admin.example.com',

// AdminPanelProvider
$panel->domain(config('app.admin_domain'))->path('')
```

Keep the fallback (`?:`, not a second argument to `env()`). An empty `ADMIN_DOMAIN` would otherwise
give `domain('')`, which puts the panel on every host, where it collides with the public site's `/`
and `/login`.

Livewire's persistent middleware rejects a snapshot replayed from another origin, so panel components
can't be driven from the public host.

### 2. Look up admins only

On apps with public registration where the unique index is case-sensitive (SQLite, PostgreSQL),
anyone can sign up with the admin's email in another case. The default lookup tries the exact email
first, so as long as the admin's stored email is exactly the Access identity's, no number of case
variants can lock them out (where email comparisons are case-sensitive; on MySQL's default
case-insensitive collations a unique index on email stops case variants being registered at all). Only when no exact match is allowed does it try other cases, ignoring
accounts the app refuses, and refusing when two allowed accounts match or more than ten match at all.
Either way it asks `authorizeUsing()` about the accounts it reads, so keep that free of side effects.

For a lookup that never reads the public accounts, scope it to admins:

```php
use App\Models\User;
use Filament\Facades\Filament;
use Illuminate\Contracts\Auth\Authenticatable;
use TonyPiper\CloudflareAccess\CloudflareAccess;

CloudflareAccess::findUserUsing(function (string $email): ?User {
    $admins = User::query()->where('is_admin', true)
        ->whereRaw('lower(email) = ?', [mb_strtolower($email)])->limit(2)->get();

    return $admins->count() === 1 ? $admins->first() : null;
});

CloudflareAccess::authorizeUsing(fn (Authenticatable $user): bool =>
    $user instanceof User && $user->canAccessPanel(Filament::getPanel('admin')));
```

### 3. Keep sessions host-only

Leave `SESSION_DOMAIN` empty (null). The admin host's session cookie is then host-only and never sent
to the public host.

### 4. Laravel Forge and cloudflared

Point the tunnel's public hostname at a private nginx listener on `127.0.0.1:<PORT>`, never at the
site's public `:443`. Only that listener sets the tunnel marker (`CLOUDFLARE_ACCESS_TUNNEL_MARKER=CLOUDFLARE_ACCESS_VERIFIED`):

```nginx
server {
    listen 127.0.0.1:<PORT>;
    server_name <ADMIN_HOST>;
    root /home/forge/<SITE>/current/public;
    index index.php;
    charset utf-8;
    server_tokens off;

    if ($host != <ADMIN_HOST>) { return 404; }

    add_header X-Frame-Options "SAMEORIGIN";
    add_header X-Content-Type-Options "nosniff";

    location / { try_files $uri $uri/ /index.php?$query_string; }

    location = /index.php {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $realpath_root/index.php;
        fastcgi_param HTTPS on;
        fastcgi_param CLOUDFLARE_ACCESS_VERIFIED 1;
        fastcgi_pass unix:/var/run/php/php<VERSION>-fpm.sock;
    }

    location ~ \.php$ { return 404; }
    location ~ /\. { deny all; }
}
```

- Paste it at the bottom of the site's own nginx file, after the last `include forge-conf/.../after/*;`.
  Never put it in the shared "general" file (`forge-conf/<id>/site.conf`): every server block includes
  that file, so the result is a nested `server {}` that fails `nginx -t`, while the old config keeps
  running until the next restart.
- Don't add the admin host as a Forge domain. That creates a public `:80` listener you don't need.
- Check it with `sudo ss -ltnp | grep :<PORT>`, `sudo nginx -t` and
  `curl -sI -H 'Host: <ADMIN_HOST>' http://127.0.0.1:<PORT>/`.
- In the tunnel's ingress rule, set `originRequest.access` (`required: true`, the application's AUD
  tag and team name), so cloudflared enforces Access too.

### 5. Test the app

Pin the settings in `phpunit.xml`, so a developer's `.env` can't change the results:

```xml
<env name="CLOUDFLARE_ACCESS_ENABLED" value=""/>
<env name="CLOUDFLARE_ACCESS_TEAM_DOMAIN" value=""/>
<env name="CLOUDFLARE_ACCESS_AUDIENCE" value=""/>
<env name="CLOUDFLARE_ACCESS_HOST" value="admin.example.test"/>
<env name="CLOUDFLARE_ACCESS_TUNNEL_MARKER" value=""/>
<env name="ADMIN_DOMAIN" value="admin.example.test"/>
```

Tests that need Access set the team domain and audience with `config()`. The package's own
`fakeAccessCertificates()` and `accessTestToken()` in [`tests/Pest.php`](tests/Pest.php) fake the
certificate endpoint and sign tokens with a test key: copy them. At least test that:

- a valid token signs the admin in;
- a bad signature, an expired token, another application's audience and a service token (no email)
  get a 403;
- a non-admin, an unverified user and an email with no account get a 403, and no account is created;
- a case variant of the admin's email, signed up through the public site, doesn't lock the admin out;
- signing out redirects to `/cdn-cgi/access/logout`;
- admin paths 404 on the public host;
- the normal login works with Access not configured;
- with a tunnel marker set, a token without it gets a 403.

### 6. Go live

1. Add the admin host as a public hostname on the tunnel, pointing at the private listener.
2. Add the private listener (step 4) and check it.
3. Create a self-hosted Access application on the whole admin host, with a policy that allows only your
   email. Add a service-token policy only if a worker needs the host; the app still refuses tokens
   that carry no email.
4. Set `CLOUDFLARE_ACCESS_TEAM_DOMAIN`, `CLOUDFLARE_ACCESS_AUDIENCE`, `CLOUDFLARE_ACCESS_HOST`,
   `CLOUDFLARE_ACCESS_TUNNEL_MARKER` and `ADMIN_DOMAIN`.
5. Make sure the admin user's email is exactly the Access identity's, case included.
6. Deploy, then check that admin paths 404 on the public host and that the admin host redirects to
   the Access login.

## Develop

```bash
composer test   # Pint, PHPStan level 8, Pest
```

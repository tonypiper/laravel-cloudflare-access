<?php

declare(strict_types=1);

namespace TonyPiper\CloudflareAccess;

use Closure;
use Filament\Facades\Filament;
use Filament\Models\Contracts\FilamentUser;
use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Reads who Cloudflare Access let through. Access signs a token (RS256) for every request it passes
 * on; this checks the signature against the team's published certificates, plus the issuer, the
 * application audience and the expiry, and returns the email it names. It never trusts the plain
 * Cf-Access-Authenticated-User-Email header or the CF_Authorization cookie.
 */
final class CloudflareAccess
{
    private const int MAX_TOKEN_LENGTH = 16384;

    /** Accounts sharing one email (in any case) beyond which the default lookup refuses. */
    private const int MAX_EMAIL_MATCHES = 10;

    /** @var (Closure(string): ?Authenticatable)|null */
    private static ?Closure $findUserUsing = null;

    /** @var (Closure(Authenticatable, Request): bool)|null */
    private static ?Closure $authorizeUsing = null;

    /**
     * Find the account for a verified Access email. By default: the one user of the guard's Eloquent
     * model with that email (any case) who may use the app, or nobody when there are none or several.
     * Accounts are never created.
     *
     * @param  (Closure(string): ?Authenticatable)|null  $callback
     */
    public static function findUserUsing(?Closure $callback): void
    {
        self::$findUserUsing = $callback;
    }

    /**
     * Decide whether the Access user may use the app. By default: a Filament user who can access the
     * current (or default) panel; anyone else is refused. With the default lookup, it is also asked
     * about other accounts that share the email in another case, so keep it free of side effects.
     *
     * @param  (Closure(Authenticatable, Request): bool)|null  $callback
     */
    public static function authorizeUsing(?Closure $callback): void
    {
        self::$authorizeUsing = $callback;
    }

    public static function isEnabled(): bool
    {
        $enabled = config('cloudflare-access.enabled');

        if ($enabled !== null && $enabled !== '') {
            return filter_var($enabled, FILTER_VALIDATE_BOOLEAN);
        }

        // On as soon as either is set, so a malformed value refuses requests instead of turning Access off.
        return trim((string) config('cloudflare-access.team_domain')) !== ''
            || trim((string) config('cloudflare-access.audience')) !== '';
    }

    /**
     * The email in a valid Access token on this request, or null.
     */
    public function email(Request $request): ?string
    {
        $teamDomain = self::teamDomain();
        $audience = self::audience();
        if ($teamDomain === null || $audience === null) {
            Log::warning('Cloudflare Access is on but cloudflare-access.team_domain or cloudflare-access.audience is missing or invalid (see config/cloudflare-access.php).');

            return null;
        }

        $marker = config('cloudflare-access.tunnel_marker');
        if (is_string($marker) && $marker !== '' && $request->server($marker) !== '1') {
            return null;
        }

        $token = $request->header('Cf-Access-Jwt-Assertion');
        if (! is_string($token) || $token === '' || strlen($token) > self::MAX_TOKEN_LENGTH) {
            return null;
        }

        try {
            $claims = $this->verifiedClaims($token, $teamDomain, $audience);
        } catch (Throwable $exception) {
            Log::warning('Cloudflare Access token rejected.', ['exception' => $exception::class, 'message' => $exception->getMessage()]);

            return null;
        }

        $email = $claims['email'] ?? null;

        return is_string($email) && filter_var($email, FILTER_VALIDATE_EMAIL) !== false ? $email : null;
    }

    /**
     * The account for a verified Access email, if it exists and may use the app.
     */
    public function user(string $email, Request $request): ?Authenticatable
    {
        if (self::$findUserUsing instanceof Closure) {
            $user = (self::$findUserUsing)($email);

            return $user !== null && $this->authorize($user, $request) ? $user : null;
        }

        return $this->findAuthorizedUser($email, $request);
    }

    /**
     * @return array<string, mixed>|null
     */
    private function verifiedClaims(string $token, string $teamDomain, string $audience): ?array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return null;
        }
        [$encodedHeader, $encodedClaims, $encodedSignature] = $parts;

        $header = self::decodeJson($encodedHeader);
        $claims = self::decodeJson($encodedClaims);
        $signature = self::decodeBase64Url($encodedSignature);
        if ($header === null || $claims === null || $signature === null) {
            return null;
        }

        $keyId = $header['kid'] ?? null;
        if (($header['alg'] ?? null) !== 'RS256' || ! is_string($keyId) || $keyId === '') {
            return null;
        }

        $leeway = (int) config('cloudflare-access.leeway', 30);
        $audiences = is_string($claims['aud'] ?? null) ? [$claims['aud']] : ($claims['aud'] ?? null);
        $now = now()->getTimestamp();
        $expires = $claims['exp'] ?? null;
        $notBefore = $claims['nbf'] ?? $claims['iat'] ?? null;

        $valid = ($claims['iss'] ?? null) === 'https://'.$teamDomain
            && is_array($audiences) && in_array($audience, $audiences, true)
            && is_int($expires) && $expires > $now - $leeway
            && (! is_int($notBefore) || $notBefore <= $now + $leeway);
        if (! $valid) {
            return null;
        }

        $certificate = $this->certificate($teamDomain, $keyId);
        if ($certificate === null
            || openssl_verify($encodedHeader.'.'.$encodedClaims, $signature, $certificate, OPENSSL_ALGO_SHA256) !== 1) {
            return null;
        }

        return $claims;
    }

    /**
     * The team's current signing certificate for this key id. A failed fetch throws, so the request
     * is refused rather than let through.
     */
    private function certificate(string $teamDomain, string $keyId): ?string
    {
        /** @var array<int, mixed> $certificates */
        $certificates = Cache::remember(
            'cloudflare-access:certificates:'.$teamDomain,
            (int) config('cloudflare-access.certificates_cache_seconds', 60),
            function () use ($teamDomain): array {
                $certificates = Http::acceptJson()
                    ->connectTimeout(2)
                    ->timeout(5)
                    ->withoutRedirecting()
                    ->get('https://'.$teamDomain.'/cdn-cgi/access/certs')
                    ->throw()
                    ->json('public_certs');

                return is_array($certificates) ? array_values($certificates) : [];
            },
        );

        foreach ($certificates as $certificate) {
            if (is_array($certificate) && ($certificate['kid'] ?? null) === $keyId
                && is_string($certificate['cert'] ?? null) && $certificate['cert'] !== '') {
                return $certificate['cert'];
            }
        }

        return null;
    }

    /**
     * The one account with this email that may use the app. Accounts the app refuses don't count.
     *
     * An exact match is tried first: where the unique index is case-sensitive (SQLite, PostgreSQL),
     * nobody else can register the exact email the identity provider sends, so case variants
     * registered by others can't crowd out an admin whose stored email matches it. Only when no
     * exact match is allowed are other cases tried, up to MAX_EMAIL_MATCHES of them, which keeps the
     * work per request bounded. Within either step, two allowed accounts refuse both; an allowed
     * exact match wins over allowed accounts in other cases.
     */
    private function findAuthorizedUser(string $email, Request $request): ?Authenticatable
    {
        $guard = self::authGuard();
        $provider = method_exists($guard, 'getProvider') ? $guard->getProvider() : null;
        if (! $provider instanceof EloquentUserProvider) {
            Log::warning('Cloudflare Access needs CloudflareAccess::findUserUsing() for a guard without an Eloquent user provider.');

            return null;
        }

        /** @var Model $model */
        $model = $provider->createModel();

        $exact = $this->onlyAuthorized(
            $model->newQuery()->where('email', $email),
            $request,
            'Cloudflare Access refused an email that too many accounts share exactly (is the email column\'s comparison case-insensitive and not unique?): register CloudflareAccess::findUserUsing().',
        );
        if ($exact !== false) {
            return $exact;
        }

        // Case-insensitive, as identity providers don't always keep the case the account was created with.
        // The exact matches were refused above, so they aren't asked about again.
        $anyCase = $this->onlyAuthorized(
            $model->newQuery()->whereRaw('lower(email) = ?', [mb_strtolower($email)])->where('email', '!=', $email),
            $request,
            'Cloudflare Access refused an email that too many accounts share in other cases: make the admin\'s email match the Access identity exactly, or register CloudflareAccess::findUserUsing().',
        );

        return $anyCase === false ? null : $anyCase;
    }

    /**
     * The one allowed account the query finds; null when that's ambiguous (refuse); false when it
     * finds no allowed account (look further).
     *
     * @param  Builder<Model>  $query
     */
    private function onlyAuthorized(Builder $query, Request $request, string $tooManyWarning): Authenticatable|false|null
    {
        $candidates = $query->limit(self::MAX_EMAIL_MATCHES + 1)->get();
        if ($candidates->count() > self::MAX_EMAIL_MATCHES) {
            Log::warning($tooManyWarning);

            return null;
        }

        $found = false;
        foreach ($candidates as $candidate) {
            if (! $candidate instanceof Authenticatable || ! $this->authorize($candidate, $request)) {
                continue;
            }
            if ($found !== false) {
                Log::warning('Cloudflare Access refused an email that more than one allowed account shares.');

                return null;
            }
            $found = $candidate;
        }

        return $found;
    }

    private function authorize(Authenticatable $user, Request $request): bool
    {
        if (self::$authorizeUsing instanceof Closure) {
            return (self::$authorizeUsing)($user, $request);
        }

        if (self::filamentIsRunning() && $user instanceof FilamentUser) {
            $panel = Filament::getCurrentOrDefaultPanel();

            return $panel !== null && $user->canAccessPanel($panel);
        }

        Log::warning('Cloudflare Access refused a user: register CloudflareAccess::authorizeUsing() to say who may sign in.');

        return false;
    }

    /**
     * The name of the guard that signs the Access user in: the configured one, else the current
     * Filament panel's, else null for the default guard.
     */
    public static function guard(): ?string
    {
        $guard = config('cloudflare-access.guard');
        if (is_string($guard) && $guard !== '') {
            return $guard;
        }

        return self::filamentIsRunning() ? Filament::getCurrentPanel()?->getAuthGuard() : null;
    }

    private static function filamentIsRunning(): bool
    {
        return class_exists(Filament::class) && app()->bound('filament');
    }

    /**
     * The guard that signs the Access user in. Typed as the plain contract: it may be stateless.
     */
    public static function authGuard(): Guard
    {
        return Auth::guard(self::guard());
    }

    /**
     * @return array<string, mixed>|null
     */
    private static function decodeJson(string $encoded): ?array
    {
        $json = self::decodeBase64Url($encoded);
        $decoded = $json === null ? null : json_decode($json, true, 16, JSON_THROW_ON_ERROR);

        return is_array($decoded) ? $decoded : null;
    }

    private static function decodeBase64Url(string $encoded): ?string
    {
        $decoded = base64_decode(strtr($encoded, '-_', '+/'), true);

        return $decoded === false || $decoded === '' ? null : $decoded;
    }

    private static function teamDomain(): ?string
    {
        $teamDomain = mb_strtolower(trim((string) config('cloudflare-access.team_domain')));

        return preg_match('/\A[a-z0-9-]+\.cloudflareaccess\.com\z/', $teamDomain) === 1 ? $teamDomain : null;
    }

    private static function audience(): ?string
    {
        $audience = trim((string) config('cloudflare-access.audience'));

        return $audience === '' ? null : $audience;
    }
}

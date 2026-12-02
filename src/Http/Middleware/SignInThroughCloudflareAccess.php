<?php

declare(strict_types=1);

namespace TonyPiper\CloudflareAccess\Http\Middleware;

use Closure;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Session\Session;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use TonyPiper\CloudflareAccess\CloudflareAccess;

/**
 * Cloudflare Access decides who gets in: every request needs a valid Access token for an existing,
 * allowed user, who is then signed in without a second login. A session that belongs to someone else
 * is replaced by the Access user's own, and signing out also ends the Access session. Off unless
 * Access is configured, so the app's own login keeps working locally.
 */
final readonly class SignInThroughCloudflareAccess
{
    public function __construct(private CloudflareAccess $access) {}

    /**
     * @param  Closure(Request): (Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        if (! CloudflareAccess::isEnabled() || ! $this->isProtectedHost($request)) {
            return $next($request);
        }

        $email = $this->access->email($request);
        abort_if($email === null, 403);

        $user = $this->access->user($email, $request);
        abort_if($user === null, 403);

        $guard = CloudflareAccess::authGuard();
        $session = $request->hasSession() ? $request->session() : null;

        if (! $this->isSignedIn($guard, $session, $user)) {
            $this->signIn($guard, $session, $user);
        }

        $response = $next($request);

        /** @var list<string> $logoutRoutes */
        $logoutRoutes = (array) config('cloudflare-access.logout_routes', []);

        // Only after the app's own sign-out worked, so a failed one doesn't leave its session behind.
        return $logoutRoutes !== [] && $request->routeIs(...$logoutRoutes)
            && ($response->isSuccessful() || $response->isRedirection())
            ? redirect('/cdn-cgi/access/logout')
            : $response;
    }

    /**
     * Whether the request is already signed in as the Access user, or as someone the Access user
     * is impersonating (when impersonation is configured).
     */
    private function isSignedIn(Guard $guard, ?Session $session, Authenticatable $user): bool
    {
        $current = $guard->user();
        if ($current === null) {
            return false;
        }

        $impersonationKey = $this->impersonationKey();
        if ($impersonationKey !== null && $session?->has($impersonationKey)) {
            $impersonator = $session->get($impersonationKey);

            return self::sameIdentifier($impersonator, $user->getAuthIdentifier());
        }

        return self::sameIdentifier($current->getAuthIdentifier(), $user->getAuthIdentifier());
    }

    /**
     * Identifiers can come back as 5 from one lookup and "5" from another.
     */
    private static function sameIdentifier(mixed $first, mixed $second): bool
    {
        return is_scalar($first) && is_scalar($second) ? (string) $first === (string) $second : $first === $second;
    }

    /**
     * Sign the Access user in, ending any session that belongs to someone else first. Without a
     * session (or with a stateless guard), the user is set for this request only.
     */
    private function signIn(Guard $guard, ?Session $session, Authenticatable $user): void
    {
        if ($session === null || ! $guard instanceof StatefulGuard) {
            $guard->setUser($user);

            return;
        }

        $impersonationKey = $this->impersonationKey();
        if ($guard->check() || ($impersonationKey !== null && $session->has($impersonationKey))) {
            $this->signOutOfThisBrowser($guard);
            $session->invalidate();
        }

        $guard->login($user);
        $session->regenerate();
    }

    /**
     * Sign the session's user out of this browser only: logout() would also reset their remember-me
     * token, signing them out everywhere. Apps listening for the Logout event still get it.
     */
    private function signOutOfThisBrowser(StatefulGuard $guard): void
    {
        if (! $guard instanceof SessionGuard) {
            $guard->logout();

            return;
        }

        $user = $guard->user();
        $guard->logoutCurrentDevice();

        if ($user !== null) {
            event(new Logout(CloudflareAccess::guard() ?? (string) config('auth.defaults.guard'), $user));
        }
    }

    private function isProtectedHost(Request $request): bool
    {
        $host = config('cloudflare-access.host');
        if (! is_string($host) || trim($host) === '') {
            return true;
        }

        // Accept "admin.example.com", "https://admin.example.com/" or "admin.example.com:443".
        $host = mb_strtolower(trim($host));
        $host = parse_url(str_contains($host, '://') ? $host : 'https://'.$host, PHP_URL_HOST);

        // A host that can't be read protects every request rather than none.
        return ! is_string($host) || $host === '' || $request->getHost() === $host;
    }

    private function impersonationKey(): ?string
    {
        $key = config('cloudflare-access.impersonation_session_key');

        return is_string($key) && $key !== '' ? $key : null;
    }
}

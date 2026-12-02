<?php

return [

    /*
     * Your Zero Trust team domain, such as "acme.cloudflareaccess.com", and the Access application's
     * "Application Audience (AUD) Tag". With both set, the middleware requires a valid Access token.
     */
    'team_domain' => env('CLOUDFLARE_ACCESS_TEAM_DOMAIN'),

    'audience' => env('CLOUDFLARE_ACCESS_AUDIENCE'),

    /*
     * null: on when the team domain or audience is set, off when neither is (local development).
     * true: always on, so a missing or invalid setting refuses every request instead of falling back
     * to the app's own login. false: always off.
     */
    'enabled' => env('CLOUDFLARE_ACCESS_ENABLED'),

    /*
     * Only check requests to this host, such as "admin.example.com". Requests to other hosts pass
     * through untouched. null checks every request the middleware runs on.
     */
    'host' => env('CLOUDFLARE_ACCESS_HOST'),

    /*
     * Behind your own web server and cloudflared, name a server variable that only the private
     * listener sets to "1" (for example nginx `fastcgi_param CLOUDFLARE_ACCESS_VERIFIED 1;`). Tokens
     * then only count on requests that came through the tunnel. Leave null on platforms such as
     * Laravel Cloud, where Cloudflare is the only way in.
     */
    'tunnel_marker' => env('CLOUDFLARE_ACCESS_TUNNEL_MARKER'),

    /*
     * The guard that signs the Access user in. null uses the current Filament panel's guard, or
     * else the default guard.
     */
    'guard' => null,

    /*
     * Routes whose response is replaced with a redirect to Cloudflare's logout, so signing out of
     * the app also ends the Access session.
     */
    'logout_routes' => ['filament.*.auth.logout', 'logout'],

    /*
     * The session key an impersonation package stores the impersonator's id under, such as
     * "impersonated_by". While it is set, the signed-in user may differ from the Access user as long
     * as the impersonator is the Access user. null refuses any session that is not the Access user.
     */
    'impersonation_session_key' => null,

    /*
     * Seconds to cache the team's signing certificates. Short, so key rotation is picked up.
     */
    'certificates_cache_seconds' => 60,

    /*
     * Seconds of clock skew allowed on the token's times.
     */
    'leeway' => 30,

];

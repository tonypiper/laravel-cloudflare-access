<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\GenericUser;
use Illuminate\Http\Client\Factory;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use TonyPiper\CloudflareAccess\CloudflareAccess;
use TonyPiper\CloudflareAccess\Tests\Fixtures\User;

beforeEach(function (): void {
    fakeAccessCertificates();
});

it('signs an admin in from their Access token, without a second login', function (): void {
    $admin = User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertOk()
        ->assertSee('admin for '.$admin->id);

    $this->assertAuthenticatedAs($admin);
});

it('refuses requests without a valid Access token', function (string $token): void {
    User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

    $this->withHeader('Cf-Access-Jwt-Assertion', $token)
        ->get('https://admin.example.test/login')
        ->assertForbidden();

    $this->assertGuest();
})->with([
    'missing' => '',
    'not a token' => 'not-a-jwt',
    'oversized' => fn (): string => str_repeat('a', 16385),
    'bad base64' => 'a.b!.c',
    'expired' => fn (): string => accessTestToken(['exp' => CarbonImmutable::now()->subMinutes(5)->timestamp]),
    'no expiry' => fn (): string => accessTestToken(['exp' => null]),
    'not yet valid' => fn (): string => accessTestToken(['nbf' => CarbonImmutable::now()->addMinutes(5)->timestamp]),
    'another application' => fn (): string => accessTestToken(['aud' => ['other-application']]),
    'another team' => fn (): string => accessTestToken(['iss' => 'https://other.cloudflareaccess.com']),
    'signed by another key' => fn (): string => accessTestToken(key: newAccessTestKey()),
    'unknown key id' => fn (): string => accessTestToken(headers: ['kid' => 'other-key']),
    'unsigned' => fn (): string => accessTestToken(headers: ['alg' => 'none']),
    'HMAC' => fn (): string => accessTestToken(headers: ['alg' => 'HS256']),
    'no email (a service token)' => fn (): string => accessTestToken(['email' => null]),
]);

it('signs the admin in before the auth middleware runs, whatever the route lists first', function (): void {
    $admin = User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/auth-first')
        ->assertOk()
        ->assertSee('admin for '.$admin->id);
});

it('accepts a single audience string and a little clock skew', function (): void {
    $admin = User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken([
        'aud' => 'admin-application',
        'exp' => CarbonImmutable::now()->subSeconds(10)->timestamp,
    ]))->get('https://admin.example.test/admin')->assertOk();

    $this->assertAuthenticatedAs($admin);
});

it('does not trust the plain identity header or cookie Access also sends', function (): void {
    User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

    $this->withHeader('Cf-Access-Authenticated-User-Email', 'admin@example.test')
        ->withUnencryptedCookie('CF_Authorization', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertForbidden();

    $this->assertGuest();
});

it('fails closed when the signing certificates cannot be fetched', function (): void {
    User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);
    // A fresh client: the certificates faked in beforeEach would otherwise answer first.
    Http::swap(new Factory(app('events')));
    Http::fake(['https://example.cloudflareaccess.com/*' => Http::response('down', 500)]);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertForbidden();

    $this->assertGuest();
});

it('only signs in allowed users with an existing account, and never creates one', function (string $email): void {
    User::query()->create(['email' => 'someone@example.test']);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken(['email' => $email]))
        ->get('https://admin.example.test/admin')
        ->assertForbidden();

    $this->assertGuest();
    expect(User::query()->where('email', 'admin@example.test')->exists())->toBeFalse();
})->with(['no account' => 'admin@example.test', 'not allowed' => 'someone@example.test']);

it('refuses an email shared by more than one account', function (): void {
    User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);
    User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertForbidden();
});

it('ignores accounts the app refuses that share the email in another case', function (string $variant): void {
    $admin = User::query()->create(['email' => 'Admin@Example.test', 'is_admin' => true]);
    User::query()->create(['email' => $variant]);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken(['email' => 'admin@example.test']))
        ->get('https://admin.example.test/admin')
        ->assertOk();

    $this->assertAuthenticatedAs($admin);
})->with(['a case variant' => 'ADMIN@example.test', 'the exact Access email' => 'admin@example.test']);

it('signs in the admin whose email matches exactly, however many case variants others register', function (): void {
    $admin = User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);
    foreach (caseVariants('admin', 12) as $local) {
        User::query()->create(['email' => $local.'@example.test']);
    }

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertOk();

    $this->assertAuthenticatedAs($admin);
});

it('refuses an email that too many accounts share in other cases when none matches exactly', function (): void {
    User::query()->create(['email' => 'ADMIN@example.test', 'is_admin' => true]);
    foreach (caseVariants('admin', 11) as $local) {
        User::query()->create(['email' => $local.'@example.test']);
    }

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken(['email' => 'aDMIN@example.test']))
        ->get('https://admin.example.test/admin')
        ->assertForbidden();
});

it('falls back to other cases when the exact match is someone the app refuses', function (): void {
    $admin = User::query()->create(['email' => 'Admin@example.test', 'is_admin' => true]);
    User::query()->create(['email' => 'admin@example.test']);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertOk();

    $this->assertAuthenticatedAs($admin);
});

/**
 * @return list<string>
 */
function caseVariants(string $word, int $count): array
{
    throw_if($count >= 2 ** strlen($word), InvalidArgumentException::class, 'Not that many case variants.');
    $variants = [];
    for ($mask = 1; count($variants) < $count; $mask++) {
        $variant = '';
        foreach (str_split($word) as $i => $letter) {
            $variant .= ($mask >> $i) & 1 ? strtoupper($letter) : $letter;
        }
        $variants[] = $variant;
    }

    return $variants;
}

it('refuses everyone when the app has not said who may sign in', function (): void {
    CloudflareAccess::authorizeUsing(null);
    User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertForbidden();
});

it('finds users with a custom lookup', function (): void {
    $admin = User::query()->create(['email' => 'boss@example.test', 'is_admin' => true]);
    CloudflareAccess::findUserUsing(fn (string $email): ?User => $email === 'admin@example.test' ? $admin : null);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertOk();

    $this->assertAuthenticatedAs($admin);
});

it('rechecks the user on every request', function (): void {
    $admin = User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

    $this->actingAs($admin);
    $admin->update(['is_admin' => false]);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertForbidden();
});

it('replaces a session that belongs to someone else with the Access user', function (): void {
    $admin = User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);
    $other = User::query()->create(['email' => 'other@example.test', 'is_admin' => true]);

    $this->actingAs($other)
        ->withSession(['other-user-data' => 'secret'])
        ->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertOk()
        ->assertSee('admin for '.$admin->id)
        ->assertSessionMissing('other-user-data');

    $this->assertAuthenticatedAs($admin);
});

it('signs the other user out of this browser only', function (): void {
    $admin = User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);
    $other = User::query()->create(['email' => 'other@example.test', 'is_admin' => true, 'remember_token' => 'remembered']);
    Event::fake([Logout::class]);

    $this->actingAs($other)
        ->withSession(['_token' => 'token-issued-to-other'])
        ->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertOk();

    $this->assertAuthenticatedAs($admin);
    expect(session()->token())->not->toBe('token-issued-to-other')
        ->and($other->refresh()->getRememberToken())->toBe('remembered');
    Event::assertDispatched(Logout::class, fn (Logout $event): bool => $event->user->getAuthIdentifier() === $other->id);
});

it('treats the same id as the same user whatever its type', function (): void {
    $admin = User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);
    CloudflareAccess::findUserUsing(fn (): GenericUser => new GenericUser(['id' => (string) $admin->id]));
    CloudflareAccess::authorizeUsing(fn (): bool => true);

    $this->actingAs($admin)
        ->withSession(['kept' => 'yes'])
        ->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertOk()
        ->assertSessionHas('kept', 'yes');
});

it('logs a warning naming the settings when Access is misconfigured', function (): void {
    $logged = [];
    Event::listen(MessageLogged::class, function (MessageLogged $message) use (&$logged): void {
        $logged[] = $message->message;
    });
    config(['cloudflare-access.team_domain' => 'example']);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())->get('https://admin.example.test/admin')->assertForbidden();

    expect($logged)->toContain('Cloudflare Access is on but cloudflare-access.team_domain or cloudflare-access.audience is missing or invalid (see config/cloudflare-access.php).');
});

it('lets the Access user impersonate someone when impersonation is configured', function (): void {
    config(['cloudflare-access.impersonation_session_key' => 'impersonated_by']);
    $admin = User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);
    $celebrant = User::query()->create(['email' => 'celebrant@example.test']);

    $this->actingAs($celebrant)
        ->withSession(['impersonated_by' => $admin->id])
        ->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertOk()
        ->assertSee('admin for '.$celebrant->id);

    $this->assertAuthenticatedAs($celebrant);
});

it('ends an impersonation the Access user did not start', function (mixed $impersonator, bool $signedIn): void {
    config(['cloudflare-access.impersonation_session_key' => 'impersonated_by']);
    $admin = User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);
    $celebrant = User::query()->create(['email' => 'celebrant@example.test']);

    if ($signedIn) {
        $this->actingAs($celebrant);
    }

    $this->withSession(['impersonated_by' => $impersonator])
        ->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertOk()
        ->assertSee('admin for '.$admin->id)
        ->assertSessionMissing('impersonated_by');

    $this->assertAuthenticatedAs($admin);
})->with([
    'someone else' => [999, true],
    'not a scalar' => [['id' => 1], true],
    'no one signed in' => [1, false],
]);

it('ignores an impersonation session when impersonation is not configured', function (): void {
    $admin = User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);
    $celebrant = User::query()->create(['email' => 'celebrant@example.test']);

    $this->actingAs($celebrant)
        ->withSession(['impersonated_by' => $admin->id])
        ->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertOk()
        ->assertSee('admin for '.$admin->id);

    $this->assertAuthenticatedAs($admin);
});

it('matches the account email whatever its case', function (): void {
    $admin = User::query()->create(['email' => 'Admin@Example.test', 'is_admin' => true]);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken(['email' => 'admin@EXAMPLE.test']))
        ->get('https://admin.example.test/admin')
        ->assertOk();

    $this->assertAuthenticatedAs($admin);
});

it('signs in with the configured guard', function (): void {
    config([
        'auth.guards.admin' => ['driver' => 'session', 'provider' => 'users'],
        'cloudflare-access.guard' => 'admin',
    ]);
    $admin = User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/login')
        ->assertOk();

    $this->assertAuthenticatedAs($admin, 'admin');
    $this->assertGuest('web');
});

it('ends the Access session when signing out', function (): void {
    User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->post('https://admin.example.test/logout')
        ->assertRedirect('/cdn-cgi/access/logout');

    $this->assertGuest();
});

it('keeps the Access session when the app could not sign out', function (): void {
    User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->post('https://admin.example.test/broken-logout')
        ->assertServerError();
});

it('leaves other hosts alone', function (): void {
    $this->get('https://www.example.test/login')->assertOk()->assertSee('app login');
    Http::assertNothingSent();
});

it('checks every host when no host is set', function (): void {
    config(['cloudflare-access.host' => null]);

    $this->get('https://www.example.test/login')->assertForbidden();
});

it('reads the protected host however it is written', function (string $host): void {
    config(['cloudflare-access.host' => $host]);

    $this->get('https://admin.example.test/login')->assertForbidden();
    $this->get('https://www.example.test/login')->assertOk();
})->with(['upper case' => 'Admin.Example.test', 'with a scheme' => 'https://admin.example.test/', 'with a port' => 'admin.example.test:443']);

it('protects every host when the host setting cannot be read', function (): void {
    config(['cloudflare-access.host' => 'https://']);

    $this->get('https://www.example.test/login')->assertForbidden();
});

it('keeps the normal login when Access is not configured', function (): void {
    config(['cloudflare-access.team_domain' => null, 'cloudflare-access.audience' => null]);

    $this->get('https://admin.example.test/admin')->assertRedirect('https://admin.example.test/login');
    Http::assertNothingSent();
});

it('refuses everything when Access is misconfigured', function (?bool $enabled, ?string $teamDomain): void {
    config(['cloudflare-access.enabled' => $enabled, 'cloudflare-access.team_domain' => $teamDomain]);
    User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/admin')
        ->assertForbidden();
    Http::assertNothingSent();
})->with([
    'switched on, team domain missing' => [true, null],
    'switched on, not a team domain' => [true, 'evil.example.com'],
    'team domain written as a URL' => [null, 'https://example.cloudflareaccess.com'],
    'not a team domain' => [null, 'example'],
]);

it('can be switched off even when configured', function (): void {
    config(['cloudflare-access.enabled' => false]);

    $this->get('https://admin.example.test/login')->assertOk();
});

describe('behind cloudflared', function (): void {
    beforeEach(function (): void {
        config(['cloudflare-access.tunnel_marker' => 'CLOUDFLARE_ACCESS_VERIFIED']);
    });

    it('accepts a token that came through the tunnel', function (): void {
        $admin = User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

        $this->withServerVariables(['CLOUDFLARE_ACCESS_VERIFIED' => '1'])
            ->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
            ->get('https://admin.example.test/admin')
            ->assertOk();

        $this->assertAuthenticatedAs($admin);
    });

    it('refuses a valid token that did not come through the tunnel', function (?string $marker): void {
        User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

        $this->withServerVariables($marker === null ? [] : ['CLOUDFLARE_ACCESS_VERIFIED' => $marker])
            ->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
            ->get('https://admin.example.test/admin')
            ->assertForbidden();

        $this->assertGuest();
    })->with(['no marker' => null, 'wrong value' => 'true']);
});

it('signs the user in for one request on a route without sessions', function (): void {
    $admin = User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

    $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())
        ->get('https://admin.example.test/stateless')
        ->assertOk()
        ->assertSee('hello '.$admin->id);
});

it('caches the signing certificates', function (): void {
    User::query()->create(['email' => 'admin@example.test', 'is_admin' => true]);

    foreach (range(1, 3) as $ignored) {
        $this->withHeader('Cf-Access-Jwt-Assertion', accessTestToken())->get('https://admin.example.test/admin')->assertOk();
    }

    Http::assertSentCount(1);
});

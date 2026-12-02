<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\Http;
use TonyPiper\CloudflareAccess\Tests\TestCase;

pest()->extend(TestCase::class)->in('Feature');

/**
 * Fake the team's certificate endpoint. Cloudflare publishes X.509 certificates, not bare public keys.
 */
function fakeAccessCertificates(): void
{
    $key = accessTestKey();
    $pem = '';
    $csr = openssl_csr_new(['commonName' => 'example.cloudflareaccess.com'], $key);
    $certificate = is_bool($csr) ? false : openssl_csr_sign($csr, null, $key, 1);
    throw_if($certificate === false || ! openssl_x509_export($certificate, $pem), RuntimeException::class, 'Could not create the test signing certificate.');

    Http::fake([
        'https://example.cloudflareaccess.com/cdn-cgi/access/certs' => Http::response([
            'public_certs' => [['kid' => 'test-key', 'cert' => $pem]],
        ]),
    ]);
}

function accessTestKey(): OpenSSLAsymmetricKey
{
    static $key = null;

    return $key ??= newAccessTestKey();
}

function newAccessTestKey(): OpenSSLAsymmetricKey
{
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    throw_if($key === false, RuntimeException::class, 'Could not create a test signing key.');

    return $key;
}

/**
 * @param  array<string, mixed>  $claims
 * @param  array<string, mixed>  $headers
 */
function accessTestToken(array $claims = [], array $headers = [], ?OpenSSLAsymmetricKey $key = null): string
{
    $encode = fn (array $value): string => rtrim(strtr(base64_encode(json_encode($value, JSON_THROW_ON_ERROR)), '+/', '-_'), '=');
    $payload = $encode(array_replace(['alg' => 'RS256', 'kid' => 'test-key', 'typ' => 'JWT'], $headers)).'.'.$encode(array_filter(array_replace([
        'iss' => 'https://example.cloudflareaccess.com',
        'aud' => ['admin-application'],
        'iat' => CarbonImmutable::now()->subMinute()->timestamp,
        'nbf' => CarbonImmutable::now()->subMinute()->timestamp,
        'exp' => CarbonImmutable::now()->addHour()->timestamp,
        'email' => 'admin@example.test',
    ], $claims), fn (mixed $value): bool => $value !== null));

    openssl_sign($payload, $signature, $key ?? accessTestKey(), OPENSSL_ALGO_SHA256);

    return $payload.'.'.rtrim(strtr(base64_encode($signature), '+/', '-_'), '=');
}

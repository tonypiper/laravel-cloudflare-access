<?php

declare(strict_types=1);

namespace TonyPiper\CloudflareAccess\Tests\Fixtures;

use Illuminate\Foundation\Auth\User as Authenticatable;

/**
 * @property int $id
 * @property string $email
 * @property bool $is_admin
 */
final class User extends Authenticatable
{
    public $timestamps = false;

    protected $guarded = [];

    protected function casts(): array
    {
        return ['is_admin' => 'boolean'];
    }
}

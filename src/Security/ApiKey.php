<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Security;

/** API keys are shown once; persist only the digest, not the credential. */
final class ApiKey
{
    public static function generate(): string
    {
        return 'mlk_' . bin2hex(random_bytes(8)) . '_' . bin2hex(random_bytes(32));
    }

    public static function digest(#[\SensitiveParameter] string $key): ?string
    {
        if (preg_match('/\Amlk_[a-f0-9]{16}_[a-f0-9]{64}\z/', $key) !== 1) {
            return null;
        }

        return hash('sha256', $key);
    }
}

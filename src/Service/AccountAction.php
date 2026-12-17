<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Service;

enum AccountAction: string
{
    case VerifyEmail = 'verify_email';
    case ResetPassword = 'reset_password';
}

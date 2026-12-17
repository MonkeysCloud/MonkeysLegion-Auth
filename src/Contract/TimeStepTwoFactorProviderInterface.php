<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Contract;

interface TimeStepTwoFactorProviderInterface extends TwoFactorProviderInterface
{
    /** Return the matched time step, or null when the code is invalid. */
    public function matchingStep(string $secret, string $code): ?int;
}

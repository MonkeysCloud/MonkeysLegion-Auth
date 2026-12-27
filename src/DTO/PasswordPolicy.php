<?php

declare(strict_types=1);

/**
 * MonkeysLegion Auth v2
 *
 * @package   MonkeysLegion\Auth
 * @author    MonkeysCloud <jorge@monkeys.cloud>
 * @license   MIT
 *
 * @requires  PHP 8.4
 */

namespace MonkeysLegion\Auth\DTO;

/**
 * Password policy configuration.
 *
 * SECURITY: Based on NIST SP 800-63B guidelines.
 */
final readonly class PasswordPolicy
{
    public function __construct(
        public int $minLength = 8,
        public int $maxLength = 128,
        public bool $requireUppercase = false,
        public bool $requireLowercase = false,
        public bool $requireNumbers = false,
        public bool $requireSymbols = false,
        public bool $rejectCommon = true,
        /** @var list<string> Custom common passwords to reject */
        public array $commonPasswords = [],
    ) {}

    /**
     * Return HTML passwordrules hints for password generators, not validation rules.
     *
     * The browser's special class is a printable ASCII subset of what validate() accepts.
     * Common-password checks are server-only.
     */
    public function passwordRules(): string
    {
        $rules = [];

        if ($this->maxLength > 0 && $this->minLength <= $this->maxLength) {
            if ($this->minLength > 0) {
                $rules[] = "minlength: {$this->minLength};";
            }
            $rules[] = "maxlength: {$this->maxLength};";
        }

        $required = array_filter([
            'upper' => $this->requireUppercase,
            'lower' => $this->requireLowercase,
            'digit' => $this->requireNumbers,
            'special' => $this->requireSymbols,
        ]);

        if ($required !== []) {
            // Without an explicit allowed set, generators can infer it from the required classes.
            $rules[] = 'allowed: ascii-printable;';
            foreach (array_keys($required) as $class) {
                $rules[] = "required: {$class};";
            }
        }

        return implode(' ', $rules);
    }

    /**
     * Validate a password against the policy.
     *
     * @return list<string> Validation errors (empty = valid).
     */
    public function validate(string $password): array
    {
        $errors = [];
        $len    = mb_strlen($password);

        if ($len < $this->minLength) {
            $errors[] = "Password must be at least {$this->minLength} characters.";
        }

        if ($len > $this->maxLength) {
            $errors[] = "Password must not exceed {$this->maxLength} characters.";
        }

        if ($this->requireUppercase && !preg_match('/[A-Z]/', $password)) {
            $errors[] = 'Password must contain at least one uppercase letter.';
        }

        if ($this->requireLowercase && !preg_match('/[a-z]/', $password)) {
            $errors[] = 'Password must contain at least one lowercase letter.';
        }

        if ($this->requireNumbers && !preg_match('/[0-9]/', $password)) {
            $errors[] = 'Password must contain at least one number.';
        }

        if ($this->requireSymbols && !preg_match('/[^a-zA-Z0-9]/', $password)) {
            $errors[] = 'Password must contain at least one special character.';
        }

        if ($this->rejectCommon && $this->isCommon($password)) {
            $errors[] = 'Password is too common.';
        }

        return $errors;
    }

    /**
     * Check against a built-in list of common passwords.
     */
    private function isCommon(string $password): bool
    {
        static $common = [
            'password', '123456', '12345678', 'qwerty', 'abc123',
            'monkey', 'master', 'dragon', 'login', 'letmein',
            'welcome', 'admin', 'passw0rd', 'iloveyou', 'trustno1',
            'sunshine', 'princess', 'football', 'shadow', 'superman',
            'michael', 'password1', '123456789', '1234567890', 'qwerty123',
        ];

        $lower = strtolower($password);

        return in_array($lower, $common, true)
            || in_array($lower, $this->commonPasswords, true);
    }
}

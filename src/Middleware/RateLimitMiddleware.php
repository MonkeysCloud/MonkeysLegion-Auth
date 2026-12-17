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

namespace MonkeysLegion\Auth\Middleware;

use MonkeysLegion\Auth\Contract\RateLimiterInterface;
use MonkeysLegion\Auth\Exception\RateLimitExceededException;
use MonkeysLegion\Http\Security\ClientIpResolver;
use MonkeysLegion\Http\Security\TrustedHeader;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * PSR-15 rate limiting middleware.
 *
 * PERFORMANCE: Reads #[RateLimit] from route attributes for per-route config.
 * SECURITY: Uses client IP as default key to prevent abuse.
 */
final class RateLimitMiddleware implements MiddlewareInterface
{
    private readonly ?ClientIpResolver $proxyResolver;

    /**
     * @param list<string> $trustedProxies Trusted proxy IPs or CIDRs. A non-empty list
     *                                     opts in to X-Forwarded-For when no upstream
     *                                     middleware has published a client IP result.
     */
    public function __construct(
        private readonly RateLimiterInterface $limiter,
        private readonly int $maxAttempts = 60,
        private readonly int $decaySeconds = 60,
        array $trustedProxies = [],
    ) {
        $this->proxyResolver = $trustedProxies === []
            ? null
            : new ClientIpResolver($trustedProxies, TrustedHeader::XForwardedFor);
    }

    public function process(
        ServerRequestInterface $request,
        RequestHandlerInterface $handler,
    ): ResponseInterface {
        $maxAttempts  = (int) ($request->getAttribute('auth.rate_limit_max') ?? $this->maxAttempts);
        $decaySeconds = (int) ($request->getAttribute('auth.rate_limit_decay') ?? $this->decaySeconds);
        $customKey    = $request->getAttribute('auth.rate_limit_key');

        $key = is_string($customKey) && $customKey !== ''
            ? $customKey
            : 'rate:' . ($this->resolveClientIp($request) ?? '0.0.0.0');

        if (!$this->limiter->attempt($key, $maxAttempts, $decaySeconds)) {
            $retryAfter = $this->limiter->availableIn($key);
            throw new RateLimitExceededException('Too many requests.', $retryAfter);
        }

        $remaining = $this->limiter->remaining($key, $maxAttempts);

        $response = $handler->handle($request);

        // Standard rate limit headers
        return $response
            ->withHeader('X-RateLimit-Limit', (string) $maxAttempts)
            ->withHeader('X-RateLimit-Remaining', (string) $remaining);
    }

    private function resolveClientIp(ServerRequestInterface $request): ?string
    {
        // An explicit null is also an upstream result; do not retry local proxy resolution.
        if ($this->proxyResolver !== null && !array_key_exists(ClientIpResolver::ATTRIBUTE, $request->getAttributes())) {
            return $this->proxyResolver->resolve($request);
        }

        return ClientIpResolver::fromRequest($request);
    }
}

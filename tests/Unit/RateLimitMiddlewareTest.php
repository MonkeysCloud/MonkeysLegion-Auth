<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Tests\Unit;

use MonkeysLegion\Auth\Contract\RateLimiterInterface;
use MonkeysLegion\Auth\Middleware\RateLimitMiddleware;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Http\Message\ServerRequest;
use MonkeysLegion\Http\Message\Stream;
use MonkeysLegion\Http\Message\Uri;
use MonkeysLegion\Http\Security\ClientIpResolver;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Server\RequestHandlerInterface;

final class RateLimitMiddlewareTest extends TestCase
{
    /** @param list<string> $trustedProxies */
    #[DataProvider('bucketKeys')]
    public function test_middleware_uses_expected_bucket(
        array $trustedProxies,
        ?string $forwardedFor,
        bool $hasUpstreamResult,
        ?string $upstreamResult,
        ?string $customKey,
        string $expectedKey,
    ): void {
        $request = new ServerRequest(
            method: 'GET',
            uri: new Uri('/'),
            body: Stream::empty(),
            headers: $forwardedFor === null ? [] : ['X-Forwarded-For' => $forwardedFor],
            serverParams: ['REMOTE_ADDR' => '10.0.0.1'],
        );
        if ($hasUpstreamResult) {
            $request = $request->withAttribute(ClientIpResolver::ATTRIBUTE, $upstreamResult);
        }
        if ($customKey !== null) {
            $request = $request->withAttribute('auth.rate_limit_key', $customKey);
        }

        $limiter = $this->createMock(RateLimiterInterface::class);
        $limiter->expects($this->once())->method('attempt')->with($expectedKey, 60, 60)->willReturn(true);
        $limiter->expects($this->once())->method('remaining')->with($expectedKey, 60)->willReturn(59);
        $handler = $this->createStub(RequestHandlerInterface::class);
        $handler->method('handle')->willReturn(Response::noContent());

        $middleware = new RateLimitMiddleware(limiter: $limiter, trustedProxies: $trustedProxies);
        $response = $middleware->process($request, $handler);

        self::assertSame('59', $response->getHeaderLine('X-RateLimit-Remaining'));
    }

    /** @return iterable<string, array{list<string>, ?string, bool, ?string, ?string, string}> */
    public static function bucketKeys(): iterable
    {
        yield 'default ignores forwarding' => [[], '203.0.113.50', false, null, null, 'rate:10.0.0.1'];
        yield 'explicit proxy opt-in' => [['10.0.0.1'], '203.0.113.50', false, null, null, 'rate:203.0.113.50'];
        yield 'upstream wins' => [['10.0.0.1'], '203.0.113.50', true, '2001:0db8::1', null, 'rate:2001:db8::1'];
        yield 'upstream unknown stays unknown' => [['10.0.0.1'], '203.0.113.50', true, null, null, 'rate:0.0.0.0'];
        yield 'custom key wins' => [[], null, true, null, 'custom', 'custom'];
    }
}

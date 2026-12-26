<?php

declare(strict_types=1);

namespace MonkeysLegion\Auth\Tests\Integration;

use MonkeysLegion\Auth\Contract\AuthenticatableInterface;
use MonkeysLegion\Auth\Guard\AuthManager;
use MonkeysLegion\Auth\Guard\JwtGuard;
use MonkeysLegion\Auth\Guard\SessionGuard;
use MonkeysLegion\Auth\Middleware\AuthenticationMiddleware;
use MonkeysLegion\Auth\Service\JwtService;
use MonkeysLegion\Auth\Storage\InMemoryUserProvider;
use MonkeysLegion\Auth\Tests\Fixtures\FakeUser;
use MonkeysLegion\Http\Factory\HttpFactory;
use MonkeysLegion\Http\Message\Response;
use MonkeysLegion\Http\MiddlewareDispatcher;
use MonkeysLegion\Session\Drivers\FileDriver;
use MonkeysLegion\Session\Middleware\SessionMiddleware;
use MonkeysLegion\Session\SessionManager;
use MonkeysLegion\Testing\WorkerTestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use RuntimeException;

final class WorkerIsolationTest extends WorkerTestCase
{
    /** @var list<string> */
    private array $directories = [];

    protected function tearDown(): void
    {
        foreach ($this->directories as $directory) {
            foreach (glob($directory . '/*') ?: [] as $file) {
                unlink($file);
            }
            rmdir($directory);
        }
    }

    /** @return iterable<string, array{string, bool}> */
    public static function warmups(): iterable
    {
        foreach (['jwt', 'remember', 'login'] as $mode) {
            yield "$mode succeeds" => [$mode, false];
            yield "$mode throws" => [$mode, true];
        }
    }

    #[DataProvider('warmups')]
    public function testAuthenticationIsIsolatedBetweenRequests(string $mode, bool $throws): void
    {
        $http = new HttpFactory();
        $jwt = new JwtService(str_repeat('w', 32));
        $bearer = $jwt->issueAccessToken(['sub' => 1, 'ver' => 0]);
        $aliceRemember = bin2hex(random_bytes(32));
        $bobRemember = bin2hex(random_bytes(32));
        $failure = new RuntimeException('Warm-up endpoint failed');

        $boot = function () use ($http, $jwt, $mode, $throws, $aliceRemember, $bobRemember, $failure): RequestHandlerInterface {
            $directory = sys_get_temp_dir() . '/ml-auth-worker-' . bin2hex(random_bytes(8));
            $session = new SessionManager(new FileDriver($directory));
            $this->directories[] = $directory;
            $users = new InMemoryUserProvider();
            $alice = new FakeUser(1, 'alice@example.test', '');
            $users->addUser($alice);
            $users->addUser(new FakeUser(2, 'bob@example.test', ''));
            $users->updateRememberToken(1, hash('sha256', $aliceRemember));
            $users->updateRememberToken(2, hash('sha256', $bobRemember));

            $jwtGuard = new JwtGuard($jwt, $users);
            $sessionGuard = new SessionGuard($session, $users);
            $guards = new AuthManager()->register('jwt', $jwtGuard)->register('session', $sessionGuard);
            $auth = new AuthenticationMiddleware($guards, $http);
            $sessions = new SessionMiddleware($session);
            $endpoint = $this->createStub(RequestHandlerInterface::class);
            $endpoint->method('handle')->willReturnCallback(
                static function (ServerRequestInterface $request) use ($mode, $throws, $failure, $alice, $sessionGuard, $jwtGuard): ResponseInterface {
                    $warmup = $request->getUri()->getPath() === '/warmup';
                    $expectedId = $warmup ? 1 : 2;
                    $expectedGuard = $warmup && $mode !== 'remember' ? 'jwt' : 'session';
                    $guard = $expectedGuard === 'jwt' ? $jwtGuard : $sessionGuard;
                    $user = $request->getAttribute('auth.user');
                    self::assertInstanceOf(AuthenticatableInterface::class, $user);
                    self::assertSame($guard->user(), $user);
                    self::assertSame($expectedId, $user->getAuthIdentifier());
                    self::assertSame($expectedId, $request->getAttribute('user_id'));
                    self::assertSame($expectedGuard, $request->getAttribute('auth.guard'));
                    self::assertSame($expectedGuard === 'session', $sessionGuard->viaRemember());

                    if ($warmup && $mode === 'login') {
                        $sessionGuard->login($alice, remember: true);
                        self::assertSame($alice, $sessionGuard->user());
                        // Leave the pending remember cookie unconsumed at the request boundary.
                    }
                    if ($warmup && $throws) {
                        throw $failure;
                    }
                    return Response::json(['id' => $user->getAuthIdentifier(), 'guard' => $expectedGuard]);
                },
            );
            $pipeline = new MiddlewareDispatcher([$sessions, $auth], $endpoint);

            // Model the worker boundary without depending on the full framework.
            $worker = $this->createStub(RequestHandlerInterface::class);
            $worker->method('handle')->willReturnCallback(
                static function (ServerRequestInterface $request) use ($pipeline, $guards, $session, $sessionGuard, $jwtGuard, $failure, $throws): ResponseInterface {
                    $warmup = $request->getUri()->getPath() === '/warmup';
                    try {
                        try {
                            $response = $pipeline->handle($request);
                        } finally {
                            foreach (array_reverse([$session, ...$guards->getResettableGuards()]) as $resetter) {
                                $resetter->reset();
                            }
                            self::assertNull($jwtGuard->user());
                            self::assertNull($sessionGuard->user());
                            self::assertFalse($sessionGuard->viaRemember());
                            self::assertTrue($sessionGuard->pullRememberCookieValue() === null, 'The pending cookie crossed the boundary.');
                        }
                    } catch (RuntimeException $error) {
                        self::assertTrue($warmup && $throws);
                        self::assertSame($failure, $error);
                        return Response::json(['error' => 'warm-up failed'], 500);
                    }
                    if ($warmup) {
                        self::assertFalse($throws, 'The warm-up must reach the throwing endpoint.');
                        self::assertSame(200, $response->getStatusCode());
                    }
                    return $response;
                },
            );
            return $worker;
        };

        $this->assertRequestIsolation(
            $boot,
            static function () use ($http, $mode, $aliceRemember, $bearer): ServerRequestInterface {
                $request = $http->createServerRequest('GET', '/warmup')->withAttribute('auth.required', true);
                return $mode === 'remember'
                    ? $request->withAttribute('auth.guard.name', 'session')->withCookieParams(['_ml_remember' => '1|' . $aliceRemember])
                    : $request->withHeader('Authorization', 'Bearer ' . $bearer);
            },
            static fn(): ServerRequestInterface => $http->createServerRequest('GET', '/probe')
                ->withAttribute('auth.required', true)
                ->withAttribute('auth.guard.name', 'session')
                ->withCookieParams(['_ml_remember' => '2|' . $bobRemember]),
            static function (ResponseInterface $response): array {
                self::assertSame(200, $response->getStatusCode());
                self::assertSame(['id' => 2, 'guard' => 'session'], json_decode((string) $response->getBody(), true));
                $headers = $response->getHeaders();
                $cookies = $response->getHeader('Set-Cookie');
                self::assertCount(1, $cookies);
                self::assertMatchesRegularExpression('/^ml_session=[a-f0-9]{40};/', $cookies[0]);
                $headers['Set-Cookie'] = [preg_replace('/^ml_session=[a-f0-9]{40};/', 'ml_session=<id>;', $cookies[0])];
                return ['status' => $response->getStatusCode(), 'headers' => $headers, 'body' => (string) $response->getBody()];
            },
        );
    }
}

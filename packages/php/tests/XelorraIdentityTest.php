<?php

declare(strict_types=1);

namespace Xelorra\Identity\Tests;

use PHPUnit\Framework\TestCase;
use Xelorra\Identity\Constants;
use Xelorra\Identity\Exceptions\AccessRevokedException;
use Xelorra\Identity\Exceptions\InsufficientScopeException;
use Xelorra\Identity\Exceptions\WebhookSignatureException;
use Xelorra\Identity\Pkce;
use Xelorra\Identity\Webhook;
use Xelorra\Identity\XelorraClient;

final class XelorraIdentityTest extends TestCase
{
    public function testCatalogConstantsMatchLockedContract(): void
    {
        $expectedScopes = [
            'openid',
            'profile.read',
            'email.read',
            'phone.read',
            'passport.read',
            'verification.read',
            'kyc.status.read',
            'kyc.assertion.read',
            'rewards.read',
            'rewards.write',
            'wallet.read',
            'wallet.status.read',
            'notifications.read',
            'offline_access',
        ];
        $expectedEvents = [
            'connection.created',
            'connection.scopes_updated',
            'connection.revoked',
            'user.profile.updated',
            'user.verification.updated',
            'kyc.status.updated',
            'kyc.assertion.issued',
            'passport.token.rotated',
            'passport.token.revoked',
            'session.revoked',
            'webhook.test',
        ];

        $this->assertCount(14, Constants::ALL_SCOPES);
        $this->assertCount(11, Constants::ALL_WEBHOOK_EVENTS);
        $this->assertSame($expectedScopes, Constants::ALL_SCOPES);
        $this->assertSame($expectedEvents, Constants::ALL_WEBHOOK_EVENTS);
    }

    public function testPkceGeneratesUnpaddedS256Challenge(): void
    {
        $pkce = Pkce::generate();

        $this->assertSame('S256', $pkce['codeChallengeMethod']);
        $this->assertGreaterThanOrEqual(43, strlen($pkce['codeVerifier']));
        $this->assertStringNotContainsString('=', $pkce['codeVerifier']);
        $this->assertStringNotContainsString('=', $pkce['codeChallenge']);

        $expectedChallenge = Pkce::base64UrlEncode(hash('sha256', $pkce['codeVerifier'], true));
        $this->assertSame($expectedChallenge, $pkce['codeChallenge']);
    }

    public function testBuildSignInAndSignUpUrlsWithPromptCreate(): void
    {
        $client = new XelorraClient(
            clientId: 'acme-php-app',
            redirectUri: 'https://acme.example.com/auth/callback',
            scopes: [Constants::SCOPE_PROFILE_READ, Constants::SCOPE_EMAIL_READ]
        );

        $signIn = $client->buildSignInUrl();
        parse_str((string) parse_url($signIn['url'], PHP_URL_QUERY), $signInQuery);

        $this->assertStringStartsWith('https://one.xelorra.app/oauth/authorize?', $signIn['url']);
        $this->assertSame('code', $signInQuery['response_type']);
        $this->assertSame('acme-php-app', $signInQuery['client_id']);
        $this->assertSame('S256', $signInQuery['code_challenge_method']);
        $this->assertArrayNotHasKey('prompt', $signInQuery);

        $signUp = $client->buildSignUpUrl([
            'loginHint' => 'username.2026',
            'nonce' => 'nonce_php_1',
            'screenHint' => 'signup',
        ]);
        parse_str((string) parse_url($signUp['url'], PHP_URL_QUERY), $signUpQuery);

        $this->assertSame('create', $signUpQuery['prompt']);
        $this->assertSame('username.2026', $signUpQuery['login_hint']);
        $this->assertSame('nonce_php_1', $signUpQuery['nonce']);
        $this->assertSame('signup', $signUpQuery['screen_hint']);

        $logoutUrl = $client->buildLogoutUrl(
            'https://acme.example.com/signed-out',
            'st_php_logout',
            'id_tok_php_1'
        );
        parse_str((string) parse_url($logoutUrl, PHP_URL_QUERY), $logoutQuery);
        $this->assertStringStartsWith('https://one.xelorra.app/oauth/logout?', $logoutUrl);
        $this->assertSame('id_tok_php_1', $logoutQuery['id_token_hint']);
        $this->assertSame('https://one.xelorra.app/sdk/xelorra-button.js', $client->getButtonScriptUrl());
    }

    public function testOAuthLifecycleIntrospectionKycAndPassportVerify(): void
    {
        $transport = function (string $method, string $url, array $headers, ?string $body): array {
            if (str_ends_with($url, '/oauth/token')) {
                $decoded = json_decode((string) $body, true);
                if (($decoded['grant_type'] ?? '') === 'authorization_code') {
                    return [
                        'status' => 200,
                        'body' => json_encode([
                            'access_token' => 'xc_at_php_1',
                            'refresh_token' => 'xlr_rt_php_1',
                            'token_type' => 'Bearer',
                            'expires_in' => 3600,
                            'scope' => 'openid profile.read kyc.assertion.read',
                            'xid' => 'username.2026',
                        ]),
                    ];
                }
                return [
                    'status' => 200,
                    'body' => json_encode([
                        'access_token' => 'xc_at_php_2',
                        'refresh_token' => 'xlr_rt_php_2',
                        'token_type' => 'Bearer',
                        'expires_in' => 3600,
                        'scope' => 'openid profile.read kyc.assertion.read',
                    ]),
                ];
            }

            if (str_ends_with($url, '/oauth/userinfo')) {
                return [
                    'status' => 200,
                    'body' => json_encode([
                        'sub' => 'xapp_php_123',
                        'xid' => 'username.2026',
                        'name' => 'Verified Member',
                        'email' => 'verified@example.com',
                        'email_verified' => false,
                        'phone_number_verified' => false,
                    ]),
                ];
            }

            if (str_ends_with($url, '/oauth/introspect')) {
                return [
                    'status' => 200,
                    'body' => json_encode([
                        'active' => true,
                        'connected' => true,
                        'client_id' => 'acme-php-app',
                        'sub' => 'xapp_php_123',
                        'xid' => 'username.2026',
                        'scope' => 'openid profile.read kyc.assertion.read',
                        'exp' => 1900000000,
                    ]),
                ];
            }

            if (str_ends_with($url, '/api/v1/verify/assertion') && $method === 'POST') {
                $decoded = json_decode((string) $body, true);
                if (is_array($decoded) && isset($decoded['assertion'])) {
                    return [
                        'status' => 200,
                        'body' => json_encode([
                            'valid' => true,
                            'payload' => ['sub' => 'xapp_php_123', 'verification_status' => 'verified'],
                        ]),
                    ];
                }
                return [
                    'status' => 200,
                    'body' => json_encode([
                        'verification_status' => 'verified',
                        'verification_type' => 'government_identity',
                        'verification_reference' => 'xvr_987654321',
                        'verified_at' => '2026-11-26T00:00:00Z',
                        'credential_category' => 'nin',
                    ]),
                ];
            }

            if (str_ends_with($url, '/api/v1/brand/button')) {
                return [
                    'status' => 200,
                    'body' => json_encode([
                        'defaultLabel' => 'Continue with Xelorra',
                        'whiteSvg' => '<svg>white</svg>',
                        'obsidianSvg' => '<svg>obsidian</svg>',
                        'cobaltSvg' => '<svg>cobalt</svg>',
                    ]),
                ];
            }

            if (str_ends_with($url, '/api/v1/public/verify/qr_123')) {
                return [
                    'status' => 200,
                    'body' => json_encode([
                        'status' => 'valid',
                        'valid' => true,
                        'xid' => 'username.2026',
                        'displayName' => 'Verified Member',
                        'verified' => true,
                    ]),
                ];
            }

            if (str_ends_with($url, '/api/v1/public/verify/qr_revoked')) {
                return [
                    'status' => 200,
                    'body' => json_encode([
                        'status' => 'revoked',
                        'xid' => null,
                    ]),
                ];
            }

            if (str_contains($url, '/api/v1/xid/check?username=username.2026')) {
                return [
                    'status' => 200,
                    'body' => json_encode([
                        'available' => true,
                        'suggestions' => [],
                    ]),
                ];
            }

            if (str_contains($url, '/api/v1/xid/check?username=username')) {
                return [
                    'status' => 200,
                    'body' => json_encode([
                        'available' => false,
                        'suggestions' => ['username.2026', 'username.2027'],
                    ]),
                ];
            }

            if (str_ends_with($url, '/oauth/revoke')) {
                return ['status' => 200, 'body' => json_encode(['revoked' => true])];
            }

            return ['status' => 404, 'body' => json_encode(['error' => 'not_found'])];
        };

        $client = new XelorraClient(
            clientId: 'acme-php-app',
            redirectUri: 'https://acme.example.com/auth/callback',
            httpTransport: $transport
        );

        $tokens = $client->exchangeCodeForTokens('xc_code', 'verifier_12345');
        $this->assertSame('xc_at_php_1', $tokens['access_token']);

        $user = $client->getUserInfo('xc_at_php_1');
        $this->assertSame('verified@example.com', $user['email']);
        $this->assertFalse($user['email_verified']);
        $this->assertFalse($user['phone_number_verified']);
        $this->assertArrayNotHasKey('nin_verified', $user);

        $this->assertTrue($client->isUserConnected('xc_at_php_1'));

        $kyc = $client->verifyKycAssertion('xc_at_php_1');
        $this->assertSame('verified', $kyc['verification_status']);
        $this->assertSame('government_identity', $kyc['verification_type']);

        $signed = $client->verifySignedAssertion('xas_php_valid');
        $this->assertTrue($signed['valid']);

        $brand = $client->fetchBrandButton();
        $this->assertSame('Continue with Xelorra', $brand['defaultLabel']);

        $passport = $client->verifyPassportToken('qr_123');
        $this->assertSame('valid', $passport['status']);
        $this->assertTrue($passport['valid']);

        $revokedPassport = $client->verifyPassportToken('qr_revoked');
        $this->assertSame('revoked', $revokedPassport['status']);
        $this->assertNull($revokedPassport['xid']);
        $this->assertArrayNotHasKey('displayName', $revokedPassport);
        $this->assertArrayNotHasKey('valid', $revokedPassport);

        $xidTaken = $client->checkXidAvailability('username');
        $this->assertFalse($xidTaken['available']);
        $this->assertSame(['username.2026', 'username.2027'], $xidTaken['suggestions']);
        $this->assertTrue($client->checkXidAvailability('username.2026')['available']);

        $revoked = $client->revokeToken('xc_at_php_1');
        $this->assertTrue($revoked['revoked']);
    }

    public function testThrowsAccessRevokedInsufficientScopeAndSuspendedAssertionExceptions(): void
    {
        $transport = function (string $method, string $url, array $headers): array {
            if (str_ends_with($url, '/oauth/userinfo')) {
                return [
                    'status' => 401,
                    'body' => json_encode([
                        'error' => 'access_revoked',
                        'error_description' => 'User disconnected app on Xelorra One.',
                        'reason' => 'user_disconnected',
                    ]),
                ];
            }
            if (str_ends_with($url, '/api/v1/verify/assertion') && ($headers['Authorization'] ?? '') === 'Bearer xc_at_suspended') {
                return [
                    'status' => 401,
                    'body' => json_encode([
                        'error' => 'invalid_token',
                        'error_description' => 'Member account is suspended.',
                    ]),
                ];
            }
            return [
                'status' => 403,
                'body' => json_encode([
                    'error' => 'insufficient_scope',
                    'error_description' => 'Missing kyc.assertion.read scope.',
                ]),
            ];
        };

        $client = new XelorraClient(clientId: 'acme-php-app', httpTransport: $transport);

        try {
            $client->getUserInfo('xc_at_revoked');
            $this->fail('Expected AccessRevokedException');
        } catch (AccessRevokedException $e) {
            $this->assertSame('access_revoked', $e->errorCode);
            $this->assertSame('user_disconnected', $e->reason);
            $this->assertSame(401, $e->httpStatus);
        }

        try {
            $client->verifyKycAssertion('xc_at_suspended');
            $this->fail('Expected XelorraException for suspended account');
        } catch (\Xelorra\Identity\Exceptions\XelorraException $e) {
            $this->assertSame('invalid_token', $e->errorCode);
            $this->assertSame(401, $e->httpStatus);
        }

        $this->expectException(InsufficientScopeException::class);
        $client->verifyKycAssertion('xc_at_basic');
    }

    public function testWebhookSignatureVerificationEnforcesFormatAndReplayWindow(): void
    {
        $secret = 'whsec_php_test_secret_12345';
        $now = 1764150000;
        $rawBody = json_encode([
            'id' => 'evt_php_1',
            'type' => Constants::EVENT_CONNECTION_REVOKED,
            'created_at' => '2026-11-26T12:00:00Z',
            'client_id' => 'acme-php-app',
            'data' => [
                'xid' => 'username.2026',
                'sub' => 'xapp_php_123',
                'client_id' => 'acme-php-app',
                'revoked_at' => '2026-11-26T12:00:00Z',
                'reason' => 'user_disconnected',
            ],
        ], JSON_THROW_ON_ERROR);

        $header = Webhook::createSignatureHeader($rawBody, $secret, $now);
        $this->assertStringStartsWith("t={$now},v1=", $header);

        // Valid within window
        $this->assertTrue(Webhook::verifySignature($rawBody, $header, $secret, 300, $now + 60));

        // Tampered body rejected
        $tampered = str_replace('acme-php-app', 'evil-app', $rawBody);
        $this->assertFalse(Webhook::verifySignature($tampered, $header, $secret, 300, $now));

        // Expired timestamp rejected
        $this->assertFalse(Webhook::verifySignature($rawBody, $header, $secret, 300, $now + 301));

        // Malformed header rejected
        $this->assertFalse(Webhook::verifySignature($rawBody, 'sha256=deadbeef', $secret, 300, $now));

        // parseEvent returns decoded array
        $event = Webhook::parseEvent($rawBody, $header, $secret, 300, $now);
        $this->assertSame('connection.revoked', $event['type']);
        $this->assertSame('xapp_php_123', $event['data']['sub']);

        // Expired throws WebhookSignatureException
        $this->expectException(WebhookSignatureException::class);
        Webhook::parseEvent($rawBody, $header, $secret, 300, $now + 500);
    }
}

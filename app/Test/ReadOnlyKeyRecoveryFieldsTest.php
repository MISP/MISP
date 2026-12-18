<?php

use PHPUnit\Framework\TestCase;

/**
 * A read-only API key may still edit its own profile, but not the fields that
 * steer a password reset: the e-mail address and the encryption keys.
 *
 * Loads the real UsersController under minimal stubs, one process per test.
 */
class ReadOnlyKeyRecoveryFieldsTest extends TestCase
{
    private const STORED = [
        'id' => 7,
        'email' => 'owner@example.org',
        'gpgkey' => "-----BEGIN PGP PUBLIC KEY BLOCK-----\nA\n"
            . "-----END PGP PUBLIC KEY BLOCK-----",
        'certif_public' => '',
        'autoalert' => false,
        'nids_sid' => 4000000,
    ];

    private function controller(array $user = null)
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('Controller', false)) {
            eval('#[\AllowDynamicProperties] class Controller {}');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static function read($key = null) { return null; }
            }');
        }
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/UsersController.php';

        $controller = (new ReflectionClass('UsersController'))->newInstanceWithoutConstructor();
        $controller->Auth = new class($user) {
            private $user;
            public function __construct($user) { $this->user = $user; }
            public function user($key = null)
            {
                if ($key === null) {
                    return $this->user;
                }
                return $this->user[$key] ?? null;
            }
        };
        return $controller;
    }

    private function changesRecovery(
        array $user = null,
        array $requested = [],
        array $stored = self::STORED
    ) {
        $controller = $this->controller($user);
        $reflection = new ReflectionMethod(
            $controller,
            '__readOnlyKeyChangesRecovery'
        );
        $reflection->setAccessible(true);
        return $reflection->invoke($controller, $stored, $requested);
    }

    private static function pem(string $label, string $body): string
    {
        return "-----BEGIN $label-----\n$body\n-----END $label-----";
    }

    private static function readOnlyKey(): array
    {
        return [
            'id' => 7,
            'authkey_id' => 3,
            'authkey_read_only' => true,
            'logged_by_authkey' => true,
        ];
    }

    public static function recoveryChanges(): array
    {
        return [
            'new e-mail' => [['email' => 'attacker@example.net']],
            'e-mail differing in case' => [['email' => 'Owner@example.org']],
            'replaced GPG key' => [['gpgkey' => self::pem('PGP PUBLIC KEY BLOCK', 'B')]],
            'cleared GPG key' => [['gpgkey' => '']],
            'GPG key set to null' => [['gpgkey' => null]],
            'new S/MIME certificate' => [['certif_public' => self::pem('CERTIFICATE', 'C')]],
            'e-mail as an array' => [['email' => ['attacker@example.net']]],
            'e-mail change next to an unchanged key' => [
                ['gpgkey' => self::STORED['gpgkey'], 'email' => 'attacker@example.net'],
            ],
        ];
    }

    /**
     * @dataProvider recoveryChanges
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testReadOnlyKeyCannotChangeRecoveryFields(array $requested): void
    {
        $this->assertTrue($this->changesRecovery(self::readOnlyKey(), $requested));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testReadOnlyKeyKeepsSelfManagement(): void
    {
        $this->assertFalse($this->changesRecovery(self::readOnlyKey(), [
            'email' => self::STORED['email'],
            'gpgkey' => self::STORED['gpgkey'],
            'certif_public' => '',
            'autoalert' => true,
            'nids_sid' => 4000001,
        ]));
        $this->assertFalse($this->changesRecovery(self::readOnlyKey(), ['autoalert' => true]));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testEmptyValuesMatchAMissingStoredKey(): void
    {
        $stored = ['gpgkey' => null, 'certif_public' => null] + self::STORED;
        $this->assertFalse($this->changesRecovery(
            self::readOnlyKey(),
            ['gpgkey' => '', 'certif_public' => null],
            $stored
        ));
    }

    public static function notReadOnly(): array
    {
        return [
            'read/write key' => [[
                'id' => 7,
                'authkey_id' => 4,
                'authkey_read_only' => false,
                'logged_by_authkey' => true,
            ]],
            'password session' => [['id' => 7]],
        ];
    }

    /**
     * @dataProvider notReadOnly
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testOtherCredentialsMayChangeRecoveryFields(array $user): void
    {
        $this->assertFalse($this->changesRecovery(
            $user,
            ['email' => 'new@example.org', 'gpgkey' => '']
        ));
    }
}

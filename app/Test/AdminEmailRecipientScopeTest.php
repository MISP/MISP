<?php

use PHPUnit\Framework\Assert;
use PHPUnit\Framework\TestCase;

/**
 * Contact users: an org admin's recipients, in the preview and in the send,
 * are the enabled users of their own organisation without site admins. A
 * password is replaced only by the welcome and the reset actions.
 *
 * Loads the real UsersController under minimal stubs, one process per test.
 * The org admin is in organisation 5; role 1 is the site admin role.
 */
class AdminEmailRecipientScopeTest extends TestCase
{
    private const OWN_SCOPE = [
        'User.disabled' => 0,
        'User.org_id' => 5,
        'NOT' => ['User.role_id' => [1]],
    ];

    private const OWN_USER = [
        'User' => ['id' => 7, 'email' => 'u7@example.org', 'org_id' => 5],
        'Organisation' => ['id' => 5, 'name' => 'Org 5'],
    ];

    private function controller(array $options = [])
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('Controller', false)) {
            eval('#[\AllowDynamicProperties] class Controller {
                public $viewVars = [];
                public $rendered = null;
                public function set($key, $value = null)
                {
                    $this->viewVars[$key] = $value;
                }
                public function render($view = null)
                {
                    $this->rendered = $view;
                }
                public function redirect($url, $status = null, $exit = true) {}
                public function loadModel($name)
                {
                    $this->$name = new class {
                        public $serverSettings = ["MISP" => [
                            "newUserText" => ["value" => ""],
                            "passwordResetText" => ["value" => ""],
                        ]];
                    };
                }
            }');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static function read($key = null) { return null; }
            }');
        }
        if (!class_exists('NotFoundException', false)) {
            eval('class NotFoundException extends Exception {}');
        }
        if (!function_exists('__')) {
            eval('function __($s) { return $s; }');
        }
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/UsersController.php';

        $options += [
            'siteAdmin' => false,
            'orgId' => 5,
            'method' => 'get',
            'data' => [],
            'named' => [],
            'mayWritePasswords' => false,
        ];
        $controller = (new ReflectionClass('UsersController'))
            ->newInstanceWithoutConstructor();
        $controller->userRole = [
            'perm_site_admin' => $options['siteAdmin'],
            'perm_admin' => true,
        ];
        $me = ['id' => 3, 'org_id' => $options['orgId']];
        $controller->Auth = new class($me) {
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
        $controller->IndexFilter = new class($options['method'] !== 'get') {
            private $rest;
            public function __construct($rest) { $this->rest = $rest; }
            public function isRest() { return $this->rest; }
        };
        $controller->request = new class($options['method'], $options['data']) {
            public $data;
            private $method;
            public function __construct($method, $data)
            {
                $this->method = $method;
                $this->data = $data;
            }
            public function is($type) { return $type === $this->method; }
        };
        $controller->params = ['named' => $options['named']];
        $controller->theme = null;
        $controller->Flash = new class {
            public function __call($name, $args) {}
        };
        $mayWrite = $options['mayWritePasswords'];
        $controller->User = new class($mayWrite, self::OWN_USER) {
            public $finds = [];
            public $sent = [];
            public $saved = [];
            private $mayWritePasswords;
            private $row;
            public function __construct($mayWritePasswords, $row)
            {
                $this->mayWritePasswords = $mayWritePasswords;
                $this->row = $row;
            }
            public function getSiteAdminRoleIds() { return [1]; }
            // Every 'all' find returns the one user of organisation 5
            public function find($type, array $options)
            {
                $this->finds[] = $options['conditions'];
                return $type === 'all' ? [$this->row] : [];
            }
            public function generateRandomPassword() { return 'generated'; }
            public function sendEmail($user, $body, $bodyNoEnc, $subject)
            {
                $this->sent[] = $user['User']['id'];
                return true;
            }
            public function saveField($field, $value)
            {
                if (!$this->mayWritePasswords) {
                    Assert::fail("User.$field must not be written");
                }
                $this->saved[$field] = $value;
            }
        };
        return $controller;
    }

    private static function preview(array $named, array $options = []): array
    {
        return ['method' => 'get', 'named' => $named] + $options;
    }

    // The fields the form always posts, whichever recipient mode is chosen
    private static function send(array $user, array $options = []): array
    {
        $user += [
            'recipientEmailList' => '7',
            'orgNameList' => '5',
            'subject' => 'Subject',
            'message' => 'Hello $username',
        ];
        return ['method' => 'post', 'data' => ['User' => $user]] + $options;
    }

    private static function recipientQuery($controller): array
    {
        return end($controller->User->finds);
    }

    public static function foreignOrgs(): array
    {
        return [
            'preview of another org' => [self::preview(
                ['recipient' => '2', 'orgNameList' => '9']
            )],
            'preview of the own and another org' => [self::preview(
                ['recipient' => '2', 'orgNameList' => ['5', '9']]
            )],
            'send to JSON true' => [self::send(
                ['recipient' => '2', 'orgNameList' => true, 'action' => '0']
            )],
            'send to another org' => [self::send(
                ['recipient' => 2, 'orgNameList' => 9, 'action' => '0']
            )],
        ];
    }

    /**
     * @dataProvider foreignOrgs
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testOrgAdminCannotReachAnotherOrganisation(
        array $options
    ): void
    {
        $controller = $this->controller($options);
        try {
            $controller->admin_email($options['method'] === 'get');
            $this->fail('No NotFoundException');
        } catch (NotFoundException $e) {
            $this->assertSame([], $controller->User->sent);
        }
    }

    public static function ownOrgIds(): array
    {
        return [
            'session org id as an integer' => [5, '5'],
            'session org id as a string' => ['5', 5],
        ];
    }

    /**
     * @dataProvider ownOrgIds
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testOwnOrganisationKeepsTheScope(
        $sessionOrgId,
        $requested
    ): void
    {
        $controller = $this->controller(self::preview(
            ['recipient' => '2', 'orgNameList' => $requested],
            ['orgId' => $sessionOrgId]
        ));
        $controller->admin_email(true);
        $this->assertSame('ajax/emailConfirmTemplate', $controller->rendered);
        $this->assertEquals(self::OWN_SCOPE, $controller->User->finds[0]);
        $query = self::recipientQuery($controller);
        $this->assertEquals(self::OWN_SCOPE, $query['AND'][0]);
        $this->assertSame(['User.org_id' => [5]], $query['AND'][1]);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSingleUserModeKeepsTheScope(): void
    {
        $controller = $this->controller(self::preview(
            ['recipient' => '0', 'recipientEmailList' => '42']
        ));
        $controller->admin_email(true);
        $query = self::recipientQuery($controller);
        $this->assertSame(
            ['AND' => [self::OWN_SCOPE, ['User.id' => [42]]]],
            $query
        );
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAllUsersModeNeedsNoOrganisation(): void
    {
        $controller = $this->controller(['method' => 'post', 'data' => [
            'User' => [
                'recipient' => '1',
                'action' => '0',
                'subject' => 'S',
                'message' => 'M',
            ],
        ]]);
        $controller->admin_email();
        $this->assertSame(
            ['AND' => [self::OWN_SCOPE]],
            self::recipientQuery($controller)
        );
        $this->assertSame([7], $controller->User->sent);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSiteAdminMayChooseAnyOrganisation(): void
    {
        $controller = $this->controller(self::preview(
            ['recipient' => '2', 'orgNameList' => '9'],
            ['siteAdmin' => true]
        ));
        $controller->admin_email(true);
        $this->assertSame(
            ['AND' => [['User.disabled' => 0], ['User.org_id' => [9]]]],
            self::recipientQuery($controller)
        );
    }

    public static function invalidRequests(): array
    {
        return [
            'recipient true' => [self::send(
                ['recipient' => true, 'orgNameList' => '5', 'action' => '0']
            )],
            'recipient x' => [self::preview(['recipient' => 'x'])],
            'recipient 3' => [self::preview(['recipient' => '3'])],
            'recipient as a float' => [self::send(
                ['recipient' => 2.0, 'orgNameList' => '5', 'action' => '0']
            )],
            'org true for a site admin' => [self::send(
                ['recipient' => '2', 'orgNameList' => true, 'action' => '0'],
                ['siteAdmin' => true]
            )],
            'org as a float' => [self::send(
                ['recipient' => '2', 'orgNameList' => 9.0, 'action' => '0'],
                ['siteAdmin' => true]
            )],
            'org padded' => [self::preview(
                ['recipient' => '2', 'orgNameList' => '9 '],
                ['siteAdmin' => true]
            )],
            'org as an empty list' => [self::preview(
                ['recipient' => '2', 'orgNameList' => []],
                ['siteAdmin' => true]
            )],
            'org as a nested list' => [self::preview(
                ['recipient' => '2', 'orgNameList' => [['9']]],
                ['siteAdmin' => true]
            )],
            'org missing' => [self::preview(['recipient' => '2'])],
            'user id true' => [self::send([
                'recipient' => '0',
                'recipientEmailList' => true,
                'action' => '0',
            ])],
            'user id empty' => [self::preview(
                ['recipient' => '0', 'recipientEmailList' => '']
            )],
        ];
    }

    /**
     * @dataProvider invalidRequests
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testInvalidRecipientIsRefused(array $options): void
    {
        $controller = $this->controller($options);
        try {
            $controller->admin_email($options['method'] === 'get');
            $this->fail('No NotFoundException');
        } catch (NotFoundException $e) {
            $this->assertSame([], $controller->User->sent);
        }
    }

    public static function actionsKeepingPasswords(): array
    {
        return [
            'action omitted' => [[]],
            'action null' => [['action' => null]],
            'custom message' => [['action' => '0']],
            'unknown action' => [['action' => '3']],
            'action true' => [['action' => true]],
        ];
    }

    /**
     * @dataProvider actionsKeepingPasswords
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testOnlyWelcomeAndResetReplacePasswords(array $action): void
    {
        $controller = $this->controller(self::send(
            ['recipient' => '2', 'orgNameList' => '5'] + $action
        ));
        $controller->admin_email();
        $this->assertSame([7], $controller->User->sent);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testResetActionReplacesThePassword(): void
    {
        $controller = $this->controller(self::send(
            ['recipient' => '2', 'orgNameList' => '5', 'action' => '2'],
            ['mayWritePasswords' => true]
        ));
        $controller->admin_email();
        $this->assertSame([7], $controller->User->sent);
        $this->assertSame('generated', $controller->User->saved['password']);
    }
}

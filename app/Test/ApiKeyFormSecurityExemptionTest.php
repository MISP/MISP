<?php

use PHPUnit\Framework\TestCase;

/**
 * Form security and current-password confirmation are waived for API callers
 * only once a key has authenticated the request: a key-shaped value the key
 * login ignores (a Basic header, a URL named parameter behind one) or never
 * checks grants nothing to a browser session.
 *
 * Loads the real AppController under minimal stubs, one process per test.
 */
class ApiKeyFormSecurityExemptionTest extends TestCase
{
    private const KEY = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCd';

    private function controller(array $server, array $user = null, array $options = [])
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('Controller', false)) {
            eval('#[\AllowDynamicProperties] class Controller {}');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static $values = [];
                public static function read($key = null) { return self::$values[$key] ?? null; }
            }');
        }
        require_once __DIR__ . '/../Controller/AppController.php';
        Configure::$values['Security.allow_unsafe_apikey_named_param'] = !empty($options['named_param_setting']);
        foreach (['HTTP_AUTHORIZATION', 'HTTP_X_MISP_AUTH'] as $header) {
            unset($_SERVER[$header]);
        }
        foreach ($server as $header => $value) {
            $_SERVER[$header] = $value;
        }

        $controller = (new ReflectionClass('AppController'))->newInstanceWithoutConstructor();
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
        $controller->request = new class($options) {
            public $params;
            public function __construct($options)
            {
                $this->params = [
                    'controller' => 'users',
                    'action' => 'edit',
                    'named' => isset($options['named_key']) ? ['apikey' => $options['named_key']] : [],
                ];
            }
        };
        $controller->Security = new class {
            public $csrfCheck = true;
            public $unlockedActions = [];
            public $doNotGenerateToken = false;
        };
        $controller->IndexFilter = new class($options) {
            private $rest;
            private $automation;
            public function __construct($options)
            {
                $this->rest = $options['rest'] ?? true;
                $this->automation = $options['automation'] ?? false;
            }
            public function isRest() { return $this->rest; }
            public function isApiFunction($controller, $action) { return $this->automation; }
        };
        return $controller;
    }

    private function call($controller, string $method, array $args = [])
    {
        $reflection = new ReflectionMethod($controller, $method);
        $reflection->setAccessible(true);
        return $reflection->invokeArgs($controller, $args);
    }

    private function assertNotWaived($controller): void
    {
        $this->assertTrue($controller->Security->csrfCheck, 'CSRF check switched off');
        $this->assertSame([], $controller->Security->unlockedActions, 'action unlocked');
        $this->assertFalse($controller->Security->doNotGenerateToken);
    }

    private static function session(): array
    {
        return ['id' => 7];
    }

    public static function uncheckedKeys(): array
    {
        return [
            'key in Authorization, Basic in X-MISP-AUTH' => [
                ['HTTP_AUTHORIZATION' => self::KEY, 'HTTP_X_MISP_AUTH' => 'Basic dXNlcjpwYXNz'], [],
            ],
            'named parameter behind a Basic header' => [
                ['HTTP_AUTHORIZATION' => 'Basic dXNlcjpwYXNz'], ['named_param_setting' => true, 'named_key' => self::KEY],
            ],
            'named parameter alone' => [
                [], ['named_param_setting' => true, 'named_key' => self::KEY],
            ],
            'key-shaped Authorization never checked' => [
                ['HTTP_AUTHORIZATION' => self::KEY], [],
            ],
        ];
    }

    /**
     * @dataProvider uncheckedKeys
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSessionWithUncheckedKeyKeepsFormSecurity(array $server, array $options): void
    {
        $controller = $this->controller($server, self::session(), $options);
        $this->call($controller, '__waiveFormSecurityForApiCaller', ['edit', false]);
        $this->assertNotWaived($controller);
        $this->assertFalse($this->call($controller, '_authenticatedByKey'));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testKeyAuthenticatedRequestIsWaived(): void
    {
        $controller = $this->controller(['HTTP_AUTHORIZATION' => self::KEY], ['id' => 7, 'logged_by_authkey' => true]);
        $this->call($controller, '__waiveFormSecurityForApiCaller', ['edit', false]);
        $this->assertFalse($controller->Security->csrfCheck);
        $this->assertSame(['edit'], $controller->Security->unlockedActions);
        $this->assertTrue($controller->Security->doNotGenerateToken);
        $this->assertTrue($this->call($controller, '_authenticatedByKey'));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testKeyAuthenticatedAutomationRequestSkipsCsrfOnly(): void
    {
        $controller = $this->controller([], ['id' => 7, 'logged_by_authkey' => true], ['rest' => false, 'automation' => true]);
        $this->call($controller, '__waiveFormSecurityForApiCaller', ['edit', false]);
        $this->assertFalse($controller->Security->csrfCheck);
        $this->assertSame([], $controller->Security->unlockedActions);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testBrowserRequestIsNeverWaived(): void
    {
        $controller = $this->controller([], ['id' => 7, 'logged_by_authkey' => true], ['rest' => false]);
        $this->call($controller, '__waiveFormSecurityForApiCaller', ['edit', false]);
        $this->assertNotWaived($controller);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testCustomAuthWithKeyHeaderIsWaived(): void
    {
        $controller = $this->controller(['HTTP_AUTHORIZATION' => self::KEY], self::session());
        $this->call($controller, '__waiveFormSecurityForApiCaller', ['edit', true]);
        $this->assertFalse($controller->Security->csrfCheck);
        $this->assertSame(['edit'], $controller->Security->unlockedActions);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testCustomAuthWithNamedParameterOnlyKeepsFormSecurity(): void
    {
        $controller = $this->controller([], self::session(), ['named_param_setting' => true, 'named_key' => self::KEY]);
        $this->call($controller, '__waiveFormSecurityForApiCaller', ['edit', true]);
        $this->assertNotWaived($controller);
    }

    public static function presentedKeys(): array
    {
        return [
            'X-MISP-AUTH wins' => [['HTTP_AUTHORIZATION' => 'other', 'HTTP_X_MISP_AUTH' => self::KEY], [], [self::KEY]],
            'Basic in the winning header' => [['HTTP_AUTHORIZATION' => self::KEY, 'HTTP_X_MISP_AUTH' => 'basic x'], [], []],
            'Basic hides the named parameter' => [
                ['HTTP_AUTHORIZATION' => 'Basic x'], ['named_param_setting' => true, 'named_key' => self::KEY], [],
            ],
            'named parameter needs the setting' => [[], ['named_key' => self::KEY], []],
            'named parameter with the setting' => [[], ['named_param_setting' => true, 'named_key' => self::KEY], [self::KEY]],
            'non-string named parameter' => [[], ['named_param_setting' => true, 'named_key' => [self::KEY]], []],
            'comma-separated header' => [['HTTP_AUTHORIZATION' => 'a, ' . self::KEY], [], ['a', self::KEY]],
        ];
    }

    /**
     * The flood filter budget and the key login read the same candidates.
     *
     * @dataProvider presentedKeys
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testKeyCandidatesAreReadOneWay(array $server, array $options, array $expected): void
    {
        $controller = $this->controller($server, null, $options);
        $this->assertSame($expected, $this->call($controller, '__presentedAuthKeys'));
        $this->assertSame(in_array(self::KEY, $expected, true), $this->call($controller, '__carriesApiKey'));
    }

    public function testPasswordConfirmationRidesTheCheckedKey(): void
    {
        $source = file_get_contents(__DIR__ . '/../Controller/UsersController.php');
        $this->assertStringNotContainsString("header('Authorization')", $source);
        $this->assertSame(3, substr_count($source, '$this->_authenticatedByKey()'));
        $pwChange = substr($source, strpos($source, 'private function __pw_change('));
        $pwChange = substr($pwChange, 0, strpos($pwChange, "\n    }\n"));
        $this->assertStringNotContainsString('else if (!$this->_isRest())', $pwChange);
    }
}

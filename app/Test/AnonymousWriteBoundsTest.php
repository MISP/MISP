<?php
/** Run with app/Vendor/bin/phpunit app/Test/AnonymousWriteBoundsTest.php. No DB needed. */
require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

/**
 * A failed login and a self-registration are written by anonymous requests:
 * what they store is bounded before anything is written.
 *
 * Loads the real Bruteforce, UserLoginProfile and UsersController under
 * minimal stubs, one process per test.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class AnonymousWriteBoundsTest extends TestCase
{
    protected function setUp(): void
    {
        if (!defined('APP')) {
            define('APP', __DIR__ . '/../');
        }
        if (!defined('DS')) {
            define('DS', DIRECTORY_SEPARATOR);
        }
        eval('class App { public static function uses($c, $p = null) {} }');
        eval('#[\AllowDynamicProperties] class AppModel { public $validationErrors = []; }');
        eval('#[\AllowDynamicProperties] class Controller {
            public $viewVars = [];
            public function set($key, $value = null) { $this->viewVars[$key] = $value; }
            public function loadModel($name) { $this->$name = ClassRegistry::init($name); }
        }');
        eval('class Configure {
            public static $values = [];
            public static function read($key = null, $default = null) { return self::$values[$key] ?? $default; }
            public static function check($key) { return isset(self::$values[$key]); }
        }');
        eval('class ClassRegistry {
            public static $instances = [];
            public static function init($name) { return self::$instances[$name]; }
        }');
        foreach (['BadRequestException', 'ForbiddenException', 'MethodNotAllowedException', 'NotFoundException'] as $class) {
            eval("class $class extends Exception {}");
        }
        eval('function __($s, ...$args) { return $args ? vsprintf($s, $args) : $s; }');
        require_once __DIR__ . '/../Model/Bruteforce.php';
        require_once __DIR__ . '/../Model/UserLoginProfile.php';
    }

    private static function bruteforce()
    {
        return (new ReflectionClass('Bruteforce'))->newInstanceWithoutConstructor();
    }

    public static function usernames(): array
    {
        return [
            'ordinary address' => ['analyst@example.org', true],
            '255 characters' => [str_repeat('a', 243) . '@example.org', true],
            '255 multibyte characters' => [str_repeat('ä', 255), true],
            '256 characters' => [str_repeat('a', 244) . '@example.org', false],
            'short name padded with spaces' => ['abc' . str_repeat(' ', 300), false],
            'array' => [['analyst@example.org'], false],
            'null' => [null, false],
        ];
    }

    /**
     * @dataProvider usernames
     */
    public function testUsernameBound($username, $accepted)
    {
        $this->assertSame($accepted, self::bruteforce()->acceptsUsername($username));
    }

    public function testFailedLoginProfileIsCapped()
    {
        $profile = new class extends UserLoginProfile {
            public function __construct() {}
            public function _getUserProfile()
            {
                return ['user_agent' => str_repeat('é', 8000), 'ip' => '192.0.2.1', 'accept_lang' => str_repeat('x', 8000), 'geoip' => 'None'];
            }
        };
        $capped = $profile->profileForLog();
        $this->assertSame(UserLoginProfile::LOG_VALUE_MAX_LENGTH, mb_strlen($capped['user_agent']));
        $this->assertSame(UserLoginProfile::LOG_VALUE_MAX_LENGTH, strlen($capped['accept_lang']));
        $this->assertSame('192.0.2.1', $capped['ip']);
        $this->assertLessThan(8192, strlen(json_encode($capped)));
    }

    private function usersController(array $data, $method, &$reached)
    {
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/UsersController.php';
        $reached = new ArrayObject();
        ClassRegistry::$instances['Bruteforce'] = new class($reached) extends Bruteforce {
            private $reached;
            public function __construct($reached) { $this->reached = $reached; }
            public function isBlocklisted($username)
            {
                $this->reached[] = 'isBlocklisted';
                throw new RuntimeException('past the bound');
            }
            public function insert($username) { $this->reached[] = 'insert'; }
        };
        $controller = (new ReflectionClass('UsersController'))->newInstanceWithoutConstructor();
        $controller->request = new class($data, $method) {
            public $data;
            private $method;
            public function __construct($data, $method) { $this->data = $data; $this->method = $method; }
            public function is($type) { return in_array($this->method, (array)$type, true); }
        };
        $controller->Auth = new class {
            public function user($key = null) { return null; }
        };
        $controller->IndexFilter = new class {
            public function isRest() { return true; }
        };
        return $controller;
    }

    public static function unboundedNames(): array
    {
        return [
            'oversized' => [str_repeat('a', 70000)],
            'padded with spaces' => ['abc' . str_repeat(' ', 70000)],
            'array' => [['analyst@example.org']],
        ];
    }

    /**
     * @dataProvider unboundedNames
     */
    public function testLoginRefusesAnUnboundedNameBeforeAnyWrite($email)
    {
        $controller = $this->usersController(['User' => ['email' => $email, 'password' => 'x']], 'post', $reached);
        try {
            $controller->login();
            $this->fail('login() went on');
        } catch (BadRequestException $e) {
            $this->assertSame([], $reached->getArrayCopy());
        }
    }

    public function testLoginOptionsWithoutCredentialsIsNotAFailedLogin()
    {
        $controller = $this->usersController([], 'options', $reached);
        $controller->webroot = '/';
        $controller->Session = new class {
            public function read($key) { return null; }
        };
        $controller->Auth = new class {
            public $authenticate = ['Form' => []];
            public $authError = 'Not authorised';
            public function login($user) { return false; }
        };
        $controller->User = new class {
            public function init() {}
            public function find() { throw new RuntimeException('Unexpected user lookup'); }
        };
        $controller->Flash = new class {
            public function error($message) { throw new RuntimeException($message); }
        };

        $controller->login();

        $this->assertSame([], $reached->getArrayCopy());
        $this->assertTrue($controller->viewVars['formLoginEnabled']);
    }

    public function testLoginTakesA255CharacterName()
    {
        $controller = $this->usersController(['User' => ['email' => str_repeat('a', 243) . '@example.org', 'password' => 'x']], 'post', $reached);
        try {
            $controller->login();
        } catch (RuntimeException $e) {
            $this->assertSame('past the bound', $e->getMessage());
        }
        $this->assertSame(['isBlocklisted'], $reached->getArrayCopy());
    }

    private function registrationError($data)
    {
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/UsersController.php';
        if (!class_exists('Validation', false)) {
            eval('class Validation {
                public static function uuid($v) { return (bool)preg_match("/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i", $v); }
            }');
        }
        $controller = (new ReflectionClass('UsersController'))->newInstanceWithoutConstructor();
        $method = new ReflectionMethod($controller, '__registrationFieldError');
        $method->setAccessible(true);
        return $method->invoke($controller, $data);
    }

    public static function refusedRegistrations(): array
    {
        return [
            'oversized message' => [['email' => 'a@example.org', 'message' => str_repeat('m', 10001)]],
            'oversized PGP key' => [['email' => 'a@example.org', 'pgp' => str_repeat('k', 65537)]],
            'oversized e-mail' => [['email' => str_repeat('a', 244) . '@example.org']],
            'oversized organisation name' => [['email' => 'a@example.org', 'org_name' => str_repeat('o', 256)]],
            'organisation uuid that is not one' => [['email' => 'a@example.org', 'org_uuid' => 'not-a-uuid']],
            'array message' => [['email' => 'a@example.org', 'message' => ['m']]],
            'array flag' => [['email' => 'a@example.org', 'perm_admin' => [str_repeat('x', 1000)]]],
            'not a record' => ['email=a@example.org'],
        ];
    }

    /**
     * @dataProvider refusedRegistrations
     */
    public function testRegistrationFieldsAreBounded($data)
    {
        $this->assertIsString($this->registrationError($data));
    }

    public function testRegistrationStoresTrimmedFieldsAndBooleanFlags()
    {
        Configure::$values = ['Security.allow_self_registration' => true, 'Security.self_registration_message' => 'Welcome'];
        $controller = $this->usersController(['User' => [
            'email' => ' a@example.org ',
            'message' => ' hello ',
            'custom_perms' => '1',
            'perm_admin' => '0',
            'perm_sync' => 'yes',
            'org_uuid' => '',
        ]], 'post', $reached);
        $controller->User = new class {
            public $validate = ['email' => ['unique' => []]];
            public $validationErrors = [];
            public function set($data) {}
            public function validates($options = []) { return true; }
        };
        $inbox = new class {
            public $saved;
            public function create() {}
            public function save($data) { return $this->saved = $data; }
        };
        ClassRegistry::$instances['Inbox'] = $inbox;
        $controller->RestResponse = new class {
            public function saveSuccessResponse(...$args) { return 'saved'; }
        };
        $controller->response = new class {
            public function type() { return 'json'; }
        };
        $this->assertSame('saved', $controller->register());
        $stored = json_decode($inbox->saved['Inbox']['data'], true);
        $this->assertSame('a@example.org', $stored['email']);
        $this->assertSame('hello', $inbox->saved['Inbox']['comment']);
        $this->assertSame(['custom_perms' => true, 'perm_sync' => true, 'perm_admin' => false], array_intersect_key($stored, ['custom_perms' => 1, 'perm_sync' => 1, 'perm_admin' => 1]));
    }

    public function testOversizedRegistrationIsRefusedBeforeTheInbox()
    {
        Configure::$values = ['Security.allow_self_registration' => true, 'Security.self_registration_message' => 'Welcome'];
        $controller = $this->usersController(['email' => 'a@example.org', 'message' => str_repeat('m', 200000)], 'post', $reached);
        $controller->User = new class {
            public $validate = ['email' => ['unique' => []]];
            public function set($data) { throw new RuntimeException('reached the model'); }
        };
        $this->expectException(BadRequestException::class);
        $controller->register();
    }

    public function testOrdinaryRegistrationPasses()
    {
        $this->assertNull($this->registrationError([
            'email' => 'a@example.org',
            'org_name' => 'Example',
            'org_uuid' => '5f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0',
            'message' => str_repeat('m', 10000) . '   ',
            'pgp' => str_repeat('k', 65536),
            'custom_perms' => '1',
            'perm_publish' => true,
            'perm_admin' => 0,
        ]));
        $this->assertNull($this->registrationError(['email' => 'a@example.org', 'org_uuid' => '']));
    }
}

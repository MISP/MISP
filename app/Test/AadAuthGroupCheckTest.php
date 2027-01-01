<?php
/**
 * AadAuth group check: nested groups and Graph objects without a displayName.
 *
 * Pure PHPUnit: no CakePHP bootstrap, no DB, no network. The private
 * _checkAdGroup() is driven through reflection with a fake HttpSocket.
 */

require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

class AadAuthGroupCheckTest extends TestCase
{
    /** @var array URLs requested from Graph */
    public static $requested = [];

    /** @var array Graph pages by URL */
    public static $pages = [];

    const DIRECT = 'https://graph.test/v1.0/me/memberOf';
    const NESTED = 'https://graph.test/v1.0/me/transitiveMemberOf';

    /** @var ReflectionClass */
    private $class;

    /**
     * The plugin needs CakePHP classes that other tests stub differently, so
     * its source is loaded under a namespace with its own stubs.
     */
    public static function setUpBeforeClass(): void
    {
        if (class_exists('AadAuthGroupCheck\AadAuthenticateAuthenticate', false)) {
            return;
        }
        eval('namespace AadAuthGroupCheck;
            class App { public static function uses($class, $package) {} }
            class BaseAuthenticate { public $settings = []; }
            class CakeLog { public static function write($level, $message) {} }
            class Configure { public static function read($key) { return null; } }
            class HttpSocket {
                public function get($url, $query, $options) {
                    \AadAuthGroupCheckTest::$requested[] = $url;
                    return new HttpSocketResponse(json_encode(\AadAuthGroupCheckTest::$pages[$url]));
                }
            }
            class HttpSocketResponse {
                public $code = 200;
                public $body;
                public function __construct($body) { $this->body = $body; }
                public function isOk() { return true; }
            }
            class LogStub { public function saveOrFailSilently($log) {} }
        ');
        $source = file_get_contents(__DIR__ . '/../Plugin/AadAuth/Controller/Component/Auth/AadAuthenticateAuthenticate.php');
        eval('namespace AadAuthGroupCheck;' . substr($source, strlen('<?php')));
    }

    protected function setUp(): void
    {
        self::$requested = [];
        self::$pages = [];
        $this->class = new ReflectionClass('AadAuthGroupCheck\AadAuthenticateAuthenticate');
    }

    private function check(array $config = [])
    {
        $config += [
            'auth_provider_user' => 'https://graph.test',
            'misp_user' => 'Misp Users',
            'misp_orgadmin' => 'Misp Org Admins',
            'misp_siteadmin' => 'Misp Site Admins',
            'check_nested_groups' => false,
        ];
        foreach ($config as $name => $value) {
            $property = $this->class->getProperty($name);
            $property->setAccessible(true);
            $property->setValue(null, $value);
        }
        $auth = $this->class->newInstanceWithoutConstructor();
        $auth->Log = new \AadAuthGroupCheck\LogStub();
        $method = $this->class->getMethod('_checkAdGroup');
        $method->setAccessible(true);
        return $method->invoke($auth, ['access_token' => 'token']);
    }

    public function testOnlyDirectGroupsAreAskedForByDefault(): void
    {
        self::$pages[self::DIRECT] = ['value' => [['displayName' => 'Security Team']]];

        $this->assertFalse($this->check());
        $this->assertSame([self::DIRECT], self::$requested);
    }

    public function testNestedGroupsAreAskedForWhenEnabled(): void
    {
        self::$pages[self::NESTED] = ['value' => [['displayName' => 'Security Team'], ['displayName' => 'Misp Users']]];

        $this->assertSame('Misp Users', $this->check(['check_nested_groups' => true]));
        $this->assertSame([self::NESTED], self::$requested);
    }

    public function testObjectsWithoutANameDoNotHideAMatchingGroup(): void
    {
        self::$pages[self::DIRECT] = ['value' => [
            ['displayName' => null],
            ['displayName' => ''],
            ['id' => '1'],
            ['displayName' => 'Misp Users'],
        ]];

        // A role group that is not configured is null and must not match a null name.
        $this->assertSame('Misp Users', $this->check(['misp_siteadmin' => null]));
    }

    public function testAMatchOnALaterPageIsFound(): void
    {
        $next = self::NESTED . '?page=2';
        self::$pages[self::NESTED] = ['value' => [['displayName' => null]], '@odata.nextLink' => $next];
        self::$pages[$next] = ['value' => [['displayName' => 'Misp Org Admins']]];

        $this->assertSame('Misp Org Admins', $this->check(['check_nested_groups' => true]));
        $this->assertSame([self::NESTED, $next], self::$requested);
    }
}

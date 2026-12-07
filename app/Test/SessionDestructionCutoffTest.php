<?php
/**
 * User::checkForSessionDestruction() and User::revokeSession() unit tests.
 *
 * Pure PHPUnit: App, AppModel and RedisTool are stubbed so the real
 * app/Model/User.php can be loaded without the CakePHP bootstrap.
 */

require_once __DIR__ . '/../Vendor/autoload.php';

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package)
        {
        }
    }
}

if (!class_exists('AppModel', false)) {
    class AppModel
    {
        public $useTable = null;

        public function __construct($id = false, $table = null, $ds = null)
        {
        }
    }
}

if (!class_exists('RedisTool', false)) {
    class RedisTool
    {
        public static $instance = null;

        public static function init()
        {
            if (self::$instance === null) {
                throw new Exception('Redis unavailable');
            }
            return self::$instance;
        }
    }
}

require_once __DIR__ . '/../Model/User.php';

use PHPUnit\Framework\TestCase;

class SessionDestructionCutoffTest extends TestCase
{
    protected function setUp(): void
    {
        RedisTool::$instance = null;
    }

    private function setCutoffs($userCutoff, $allCutoff, array $revoked = []): void
    {
        $values = [
            'misp:session_destroy:5' => $userCutoff,
            'misp:session_destroy:all' => $allCutoff,
        ];
        foreach ($revoked as $sessionId) {
            $values['misp:session_revoked:' . $sessionId] = '1';
        }
        RedisTool::$instance = new class ($values) {
            public $values;
            public $writes = [];

            public function __construct(array $values)
            {
                $this->values = $values;
            }

            public function mGet(array $keys)
            {
                return array_map(function ($key) {
                    return $this->values[$key] ?? false;
                }, $keys);
            }

            public function set($key, $value, $options = null)
            {
                $this->writes[] = [$key, $value, $options];
                $this->values[$key] = $value;
                return true;
            }
        };
    }

    private static function user()
    {
        // User::__construct() needs a datasource
        return (new ReflectionClass('User'))->newInstanceWithoutConstructor();
    }

    private function check($sessionCreated, $sessionId = null): bool
    {
        return self::user()->checkForSessionDestruction(5, $sessionCreated, $sessionId);
    }

    public function testNoCutoff(): void
    {
        $this->setCutoffs(false, false);
        $this->assertFalse($this->check(100));
    }

    public function testOnlyUserCutoff(): void
    {
        $this->setCutoffs('200', false);
        $this->assertTrue($this->check(150));
        $this->assertFalse($this->check(250));
    }

    public function testOnlyGlobalCutoff(): void
    {
        $this->setCutoffs(false, '200');
        $this->assertTrue($this->check(150));
        $this->assertFalse($this->check(250));
    }

    public function testUserCutoffNewerThanGlobalDestroysSessionBetween(): void
    {
        $this->setCutoffs('300', '100');
        $this->assertTrue($this->check(200));
        $this->assertTrue($this->check(50));
        $this->assertFalse($this->check(350));
    }

    public function testGlobalCutoffNewerThanUser(): void
    {
        $this->setCutoffs('100', '300');
        $this->assertTrue($this->check(200));
        $this->assertFalse($this->check(350));
    }

    public function testRedisUnavailableDoesNotDestroy(): void
    {
        $this->assertFalse($this->check(100));
        $this->assertFalse($this->check(100, 'sid-a'));
    }

    public function testRevokedSessionIsDestroyed(): void
    {
        $this->setCutoffs(false, false, ['sid-a']);
        $this->assertTrue($this->check(100, 'sid-a'));
        $this->assertFalse($this->check(100, 'sid-b'));
        $this->assertFalse($this->check(100));
    }

    public function testLogoutMarkerEndsTheRestoredSession(): void
    {
        $this->setCutoffs(false, false);
        self::user()->revokeSession('sid-a');
        $ttl = (int)ini_get('session.gc_maxlifetime') + 3600;
        $this->assertSame(
            [['misp:session_revoked:sid-a', 1, ['ex' => $ttl]]],
            RedisTool::$instance->writes
        );
        $this->assertGreaterThanOrEqual(3600, $ttl);
        $this->assertTrue($this->check(100, 'sid-a'));
        $this->assertFalse($this->check(100, 'sid-b'));
    }

    public function testCutoffHelperEndsOlderSessionsOfThatUser(): void
    {
        $this->setCutoffs(false, false);
        self::user()->setSessionDestroyCutoff(5, 200);
        $this->assertSame([['misp:session_destroy:5', 200, null]], RedisTool::$instance->writes);
        $this->assertTrue($this->check(150));
        $this->assertFalse($this->check(250));
        self::user()->setSessionDestroyCutoff('all', 300);
        $this->assertTrue($this->check(250));
    }

    public function testCutoffHelperFailsLoudlyWithoutRedis(): void
    {
        $this->expectException(Exception::class);
        self::user()->setSessionDestroyCutoff(5, 200);
    }

    public function testRevokeWithoutSessionIdOrRedisIsANoOp(): void
    {
        self::user()->revokeSession('sid-a');
        $this->setCutoffs(false, false);
        self::user()->revokeSession('');
        self::user()->revokeSession(null);
        $this->assertSame([], RedisTool::$instance->writes);
    }
}

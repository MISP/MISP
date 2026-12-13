<?php
/**
 * A sharing group's server entry names this instance by MISP.baseurl or by
 * MISP.external_baseurl, and capture keeps it as server 0 either way, as the
 * save check already assumed.
 *
 * Loads the real Server and SharingGroup models under minimal stubs, one
 * process per test (Configure is stubbed differently across app/Test).
 */

use PHPUnit\Framework\TestCase;

class SharingGroupLocalInstanceUrlTest extends TestCase
{
    const BASEURL = 'http://misp.internal:8080';
    const EXTERNAL = 'https://MISP.example.org/';

    const SYNC_USER = [
        'id' => 1,
        'org_id' => 1,
        'Organisation' => ['uuid' => '11111111-1111-1111-1111-111111111111'],
        'Role' => ['perm_site_admin' => 0, 'perm_sync' => 1, 'perm_sharing_group' => 1],
    ];

    private function load($baseurl = self::BASEURL, $external = self::EXTERNAL)
    {
        require_once __DIR__ . '/../Vendor/autoload.php';
        $stubs = [
            'App' => 'class App { public static function uses($c, $p = null) {} public static function import(...$a) {} }',
            'Model' => 'class Model {}',
            'AppModel' => 'class AppModel extends Model {}',
            'Configure' => 'class Configure {
                public static $values = [];
                public static function read($key = null, $default = null) { return self::$values[$key] ?? $default; }
            }',
            'Validation' => 'class Validation {
                public static function uuid($v) { return (bool)preg_match("/^[0-9a-f-]{36}$/i", (string)$v); }
            }',
        ];
        foreach ($stubs as $class => $code) {
            if (!class_exists($class, false)) {
                eval($code);
            }
        }
        if (!function_exists('__')) {
            eval('function __($s, ...$args) { return $args ? vsprintf($s, $args) : $s; }');
        }
        require_once __DIR__ . '/../Model/Server.php';
        require_once __DIR__ . '/../Model/SharingGroup.php';
        Configure::$values = ['MISP.baseurl' => $baseurl, 'MISP.external_baseurl' => $external];
    }

    /**
     * A Server whose table holds one row, for https://partner.test
     */
    private function server()
    {
        $server = new class extends Server {
            public $alias = 'Server';
            public $finds = 0;

            public function __construct()
            {
            }

            public function find($type = 'first', $query = [])
            {
                $this->finds++;
                $url = $query['conditions']['url'] ?? null;
                return $url === 'https://partner.test' ? ['Server' => ['id' => 7, 'url' => $url]] : [];
            }
        };
        return $server;
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testMatchRule()
    {
        $this->load();
        $cases = [
            ['http://misp.internal:8080', true],
            ['https://misp.example.org', true],
            ['https://misp.example.org/', true],
            ['HTTPS://Misp.Example.ORG', true],
            ['https://misp.example.org/misp', false],
            ['https://partner.test', false],
            ['', false],
            ['/', false],
            [null, false],
            [['https://misp.example.org'], false],
        ];
        foreach ($cases as [$url, $expected]) {
            $this->assertSame($expected, Server::isLocalInstanceUrl($url), var_export($url, true));
        }
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testUnsetSettingsMatchNothing()
    {
        $this->load(null, '');
        foreach (['', '/', null, 'https://misp.example.org'] as $url) {
            $this->assertFalse(Server::isLocalInstanceUrl($url), var_export($url, true));
        }
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testCaptureServerMapsEitherUrlToThisInstance()
    {
        $this->load();
        $server = $this->server();
        $this->assertSame(0, $server->captureServer(['url' => 'https://misp.example.org'], self::SYNC_USER));
        $this->assertSame(0, $server->captureServer([['url' => self::BASEURL]], self::SYNC_USER));
        $this->assertSame(0, $server->finds);
        $this->assertSame(7, $server->captureServer(['url' => 'https://partner.test'], self::SYNC_USER));
        $this->assertFalse($server->captureServer(['url' => 'https://unknown.test'], self::SYNC_USER));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testEntryWithoutUrlIsNotThisInstance()
    {
        $this->load('', '');
        $server = $this->server();
        $this->assertFalse($server->captureServer(['url' => ''], self::SYNC_USER));
        $this->assertFalse($server->captureServer(['name' => 'no url'], self::SYNC_USER));
        $this->assertSame(0, $server->finds);
    }

    private function captureEntry($url)
    {
        $rows = new class {
            public $Server;
            public $saved = [];

            public function find($type = 'first', $query = [])
            {
                return [];
            }

            public function create()
            {
            }

            public function save($data)
            {
                $this->saved[] = $data;
                return true;
            }
        };
        $rows->Server = $this->server();
        $sg = (new ReflectionClass('SharingGroup'))->newInstanceWithoutConstructor();
        $sg->SharingGroupServer = $rows;
        $entry = [
            'all_orgs' => true,
            'server_id' => '3',
            'Server' => ['id' => '3', 'url' => $url, 'name' => $url],
        ];
        $found = $sg->captureSGServers(self::SYNC_USER, ['SharingGroupServer' => [$entry]], 5, false);
        return [$found, $rows->saved];
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testCapturedGroupKeepsEntryNamingExternalBaseurl()
    {
        $this->load();
        [$found, $saved] = $this->captureEntry('https://misp.example.org');
        $this->assertCount(1, $saved);
        $this->assertSame(0, $saved[0]['server_id']);
        $this->assertSame(1, $saved[0]['all_orgs']);
        $this->assertTrue($found, 'the all-orgs entry for this instance counts');
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testDroppedAllOrgsEntryIsNotThisInstance()
    {
        $this->load();
        [$found, $saved] = $this->captureEntry('https://unknown.test');
        $this->assertSame([], $saved);
        $this->assertFalse($found, 'a dropped entry must leave the creator-org fallback on');
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSaveCheckUsesTheSameRule()
    {
        $this->load();
        $sg = new class extends SharingGroup {
            public function __construct()
            {
            }

            public function find($type = 'first', $query = [])
            {
                return null;
            }
        };
        $check = new ReflectionMethod('SharingGroup', 'checkIfAuthorisedToSave');
        $check->setAccessible(true);
        $group = function ($url) {
            return [
                'uuid' => '22222222-2222-2222-2222-222222222222',
                'SharingGroupOrg' => [],
                'SharingGroupServer' => [['all_orgs' => 1, 'Server' => ['url' => $url]]],
            ];
        };
        $this->assertTrue($check->invoke($sg, self::SYNC_USER, $group('https://misp.example.org')));
        $this->assertTrue($check->invoke($sg, self::SYNC_USER, $group('HTTP://MISP.INTERNAL:8080/')));
        $this->assertFalse($check->invoke($sg, self::SYNC_USER, $group('https://partner.test')));
        $this->assertFalse($check->invoke($sg, self::SYNC_USER, $group('')));
    }
}

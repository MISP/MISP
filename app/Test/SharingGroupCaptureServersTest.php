<?php
/**
 * Captured sharing-group server entries keep their all_orgs flag, whether it
 * sits next to the Server entry (sync payloads) or inside it.
 *
 * Pure PHPUnit, no CakePHP bootstrap, no DB (the app/Test convention).
 */

require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package)
        {
        }

        public static function import(...$args)
        {
        }
    }
}
if (!class_exists('Model', false)) {
    class Model
    {
    }
}
if (!class_exists('AppModel', false)) {
    class AppModel extends Model
    {
    }
}
if (!class_exists('Validation', false)) {
    class Validation
    {
        public static function uuid($value)
        {
            return preg_match('/^[0-9a-f-]{36}$/i', (string)$value);
        }
    }
}

require_once __DIR__ . '/../Model/SharingGroup.php';

class SharingGroupCaptureServersTestServer
{
    const IDS = ['https://receiver.test' => 0, 'https://remote.test' => 7];

    public function captureServer($server, $user)
    {
        return self::IDS[$server['url']] ?? false;
    }
}

class SharingGroupCaptureServersTestRows
{
    public $Server;

    /** @var array|null the existing row find() returns */
    public $existing;

    public $saved = [];

    public function __construct()
    {
        $this->Server = new SharingGroupCaptureServersTestServer();
    }

    public function find($type = 'first', $query = [])
    {
        return $this->existing === null ? [] : ['SharingGroupServer' => $this->existing];
    }

    public function create()
    {
    }

    public function save($data)
    {
        $this->saved[] = $data;
        return true;
    }
}

class SharingGroupCaptureServersTestModel extends SharingGroup
{
    public function __construct()
    {
        $this->SharingGroupServer = new SharingGroupCaptureServersTestRows();
    }
}

class SharingGroupCaptureServersTest extends TestCase
{
    const USER = ['id' => 1, 'org_id' => 1, 'Role' => ['perm_site_admin' => 0, 'perm_sync' => 1]];

    private function capture(array $entries, bool $force, $existing = null)
    {
        $sg = new SharingGroupCaptureServersTestModel();
        $sg->SharingGroupServer->existing = $existing;
        $found = $sg->captureSGServers(self::USER, ['SharingGroupServer' => $entries], 5, $force);
        return [$found, $sg->SharingGroupServer->saved];
    }

    private function syncEntry($url, $allOrgs)
    {
        return ['all_orgs' => $allOrgs, 'server_id' => '3', 'Server' => ['id' => '3', 'url' => $url, 'name' => $url]];
    }

    public function testSyncShapeKeepsAllOrgsOnNewRow()
    {
        [$found, $saved] = $this->capture([$this->syncEntry('https://receiver.test', true)], false);
        $this->assertCount(1, $saved);
        $this->assertSame(0, $saved[0]['server_id']);
        $this->assertEquals(1, $saved[0]['all_orgs']);
        $this->assertTrue($found);
    }

    public function testAllOrgsInsideServerStillHonoured()
    {
        [, $saved] = $this->capture([['Server' => ['url' => 'https://remote.test', 'all_orgs' => 1]]], false);
        $this->assertSame(7, $saved[0]['server_id']);
        $this->assertEquals(1, $saved[0]['all_orgs']);
    }

    public function testNoAllOrgsStoresZero()
    {
        [$found, $saved] = $this->capture([$this->syncEntry('https://receiver.test', false)], false);
        $this->assertEquals(0, $saved[0]['all_orgs']);
        $this->assertFalse($found);
    }

    public function testUpdateSetsAllOrgsOnExistingRow()
    {
        $existing = ['id' => 9, 'sharing_group_id' => 5, 'server_id' => 7, 'all_orgs' => false];
        [, $saved] = $this->capture([$this->syncEntry('https://remote.test', true)], true, $existing);
        $this->assertCount(1, $saved);
        $this->assertSame(9, $saved[0]['id']);
        $this->assertEquals(1, $saved[0]['all_orgs']);
    }

    public function testResyncLeavesAllOrgsRowAlone()
    {
        $existing = ['id' => 9, 'sharing_group_id' => 5, 'server_id' => 0, 'all_orgs' => true];
        [, $saved] = $this->capture([$this->syncEntry('https://receiver.test', true)], true, $existing);
        $this->assertSame([], $saved);
    }

    public function testUnknownServerIsDropped()
    {
        [, $saved] = $this->capture([$this->syncEntry('https://unknown.test', true)], false);
        $this->assertSame([], $saved);
    }
}

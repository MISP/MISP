<?php
/**
 * The local instance's SharingGroupServer entry (server_id 0) has no row in the servers table.
 * Sharing group responses name it, so `Server` is an object in JSON rather than `[]`.
 *
 * Loads the real SharingGroup model under minimal stubs, one process per test.
 */

use PHPUnit\Framework\TestCase;

class SharingGroupLocalInstanceServerTest extends TestCase
{
    private function sharingGroup($baseurl, $external)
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
        ];
        foreach ($stubs as $class => $code) {
            if (!class_exists($class, false)) {
                eval($code);
            }
        }
        require_once __DIR__ . '/../Model/SharingGroup.php';
        Configure::$values = ['MISP.baseurl' => $baseurl, 'MISP.external_baseurl' => $external];
        return new class extends SharingGroup {
            public function __construct()
            {
            }
        };
    }

    private function group()
    {
        return [
            'SharingGroup' => ['id' => 1, 'name' => 'Example SG'],
            'SharingGroupServer' => [
                ['server_id' => '0', 'all_orgs' => false, 'Server' => []],
                ['server_id' => '7', 'all_orgs' => true, 'Server' => ['id' => '7', 'name' => 'Partner']],
            ],
        ];
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testLocalInstanceEntryIsAnObjectInJson()
    {
        $sg = $this->sharingGroup('http://misp.internal', '')->addLocalInstanceServer($this->group());

        $json = json_decode(json_encode($sg));
        $this->assertIsObject($json->SharingGroupServer[0]->Server);
        $this->assertSame(
            ['id' => '0', 'name' => 'Local instance', 'url' => 'http://misp.internal'],
            $sg['SharingGroupServer'][0]['Server']
        );
        $this->assertSame(['id' => '7', 'name' => 'Partner'], $sg['SharingGroupServer'][1]['Server']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testExternalBaseurlNamesTheLocalInstance()
    {
        $sg = $this->sharingGroup('http://misp.internal', 'https://misp.example.org')->addLocalInstanceServer($this->group());

        $this->assertSame('https://misp.example.org', $sg['SharingGroupServer'][0]['Server']['url']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testGroupWithoutServerEntriesIsUnchanged()
    {
        $model = $this->sharingGroup('http://misp.internal', '');
        $group = ['SharingGroup' => ['id' => 2]];

        $this->assertSame($group, $model->addLocalInstanceServer($group));
        $group['SharingGroupServer'] = [];
        $this->assertSame($group, $model->addLocalInstanceServer($group));
    }
}

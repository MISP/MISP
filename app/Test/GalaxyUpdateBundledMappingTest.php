<?php
/**
 * The misp-galaxy update writes bundled clusters only into the bundled
 * galaxies, matched by the uuids of the galaxy files. Pure PHPUnit, no
 * CakePHP bootstrap: the model's queries are answered from in-memory rows,
 * while the galaxy files are the real ones from the misp-galaxy submodule.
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
    }
}

if (!defined('DS')) {
    define('DS', DIRECTORY_SEPARATOR);
}
if (!defined('APP')) {
    define('APP', dirname(__DIR__) . DS);
}
if (!class_exists('JsonTool', false)) {
    require_once __DIR__ . '/../Lib/Tools/JsonTool.php';
}
if (!class_exists('FileAccessTool', false)) {
    require_once __DIR__ . '/../Lib/Tools/FileAccessTool.php';
}

require_once __DIR__ . '/../Model/Galaxy.php';

/**
 * Answers find/deleteAll/updateAll from in-memory rows, for conditions made
 * of `Alias.field => value or list of values`.
 */
#[\AllowDynamicProperties]
class GalaxyUpdateFakeTable
{
    public $alias;
    public $rows;

    public function __construct($alias, array $rows = [])
    {
        $this->alias = $alias;
        $this->rows = $rows;
    }

    public function find($type = 'first', $query = array())
    {
        $rows = $this->matching($query['conditions'] ?? []);
        if ($type === 'column') {
            return array_column($rows, $this->column($query['fields'][0]));
        }
        if ($type === 'list') {
            return array_column(
                $rows,
                $this->column($query['fields'][1]),
                $this->column($query['fields'][0])
            );
        }
        $alias = $this->alias;
        return array_map(function ($row) use ($alias) {
            return [$alias => $row];
        }, $rows);
    }

    public function deleteAll($conditions, $cascade = true, $callbacks = false)
    {
        $doomed = array_column($this->matching($conditions), 'id');
        $this->rows = array_values(array_filter(
            $this->rows,
            function ($row) use ($doomed) {
                return !in_array($row['id'], $doomed, true);
            }
        ));
        return true;
    }

    public function updateAll($fields, $conditions)
    {
        $targets = array_column($this->matching($conditions), 'id');
        foreach ($this->rows as &$row) {
            if (in_array($row['id'], $targets, true)) {
                foreach ($fields as $field => $value) {
                    $row[$this->column($field)] = $value;
                }
            }
        }
        return true;
    }

    public function ids()
    {
        $ids = array_column($this->rows, 'id');
        sort($ids);
        return $ids;
    }

    private function matching(array $conditions)
    {
        $rows = array_filter($this->rows, function ($row) use ($conditions) {
            foreach ($conditions as $field => $value) {
                $values = is_array($value) ? $value : [$value];
                if (!in_array($row[$this->column($field)], $values)) {
                    return false;
                }
            }
            return true;
        });
        usort($rows, function ($a, $b) {
            return $a['id'] <=> $b['id'];
        });
        return $rows;
    }

    private function column($field)
    {
        $parts = explode('.', $field);
        return end($parts);
    }
}

class GalaxyUpdateBundledMappingTest extends \PHPUnit\Framework\TestCase
{
    const CUSTOM_UUID = '5f0c5b8e-6a4d-4b1e-9c2a-3e7d1f0a9b64';

    public function testACustomGalaxyOfABundledTypeIsNotUpdated()
    {
        $file = $this->bundledFiles()[0];
        $galaxy = $this->galaxyWithRows([
            $this->bundledRow(16, $file),
            $this->customRow(437, self::CUSTOM_UUID, $file['type']),
        ]);

        list($map, $others) = $this->loadGalaxies($galaxy);

        $this->assertSame(16, $map[$file['type']]);
        $this->assertNotContains(437, array_column($galaxy->saved, 'id'));
        $this->assertSame([437], array_values($others));
    }

    public function testAGalaxyHoldingABundledUuidBecomesThatGalaxy()
    {
        list($first, $second) = $this->bundledFiles();
        $squat = $this->customRow(500, $second['uuid'], $first['type']);
        $squat['icon'] = $second['icon'];
        $squat['version'] = 9999999999;
        $galaxy = $this->galaxyWithRows([
            $this->bundledRow(16, $first),
            $squat,
        ]);

        list($map, $others) = $this->loadGalaxies($galaxy);

        $this->assertSame(16, $map[$first['type']]);
        $this->assertSame(500, $map[$second['type']] ?? null);
        $saved = $galaxy->savedRow(500);
        $this->assertNotNull($saved, 'the galaxy was not rewritten');
        $this->assertTrue($saved['default']);
        $this->assertSame(0, $saved['org_id']);
        $this->assertSame(0, $saved['orgc_id']);
        $this->assertSame(3, $saved['distribution']);
        $this->assertSame($second['type'], $saved['type']);
        $this->assertSame($second['name'], $saved['name']);
        $this->assertSame($second['version'], $saved['version']);
        $this->assertSame([500], array_values($others));
    }

    public function testACustomClusterDoesNotStandInForTheBundledOne()
    {
        $clusters = new GalaxyUpdateFakeTable('GalaxyCluster', [
            $this->cluster(1907, 16, 'u-1', 'Lemon Duck', true),
            $this->cluster(9001, 16, 'u-9', 'Lemon Duck', false),
        ]);
        $galaxy = $this->galaxyWithRows([], $clusters);

        $existing = $this->invoke($galaxy, '__getPreExistingClusters', [
            ['cryptominers' => 16],
            ['type' => 'cryptominers', 'values' => []],
        ]);

        $this->assertSame([1907], array_column($existing, 'id'));
    }

    public function testRepairRemovesOnlyBundledCopiesOutsideTheBundledGalaxy()
    {
        $clusters = new GalaxyUpdateFakeTable('GalaxyCluster', [
            // the bundled galaxies: 16 for type t, 500 for type t2
            $this->cluster(1, 16, 'u-1', 'one', true),
            $this->cluster(2, 16, 'u-2', 'two', true),
            $this->cluster(107, 500, 'u-5', 'five', true, 't2'),
            // copies written into a custom galaxy of type t
            $this->cluster(101, 437, 'u-1', 'one', true),
            $this->cluster(102, 437, 'u-2', 'two', true),
            // the custom galaxy's own cluster
            $this->cluster(103, 437, 'u-9', 'mine', false),
            // default, but its uuid is not in the bundled galaxy
            $this->cluster(104, 437, 'u-8', 'eight', true),
            // a retired galaxy whose type is no longer shipped
            $this->cluster(105, 300, 'u-1', 'one', true, 'retired'),
            // a copy of type t inside the galaxy that now is t2's
            $this->cluster(106, 500, 'u-2', 'two', true),
        ]);
        $clusters->GalaxyElement = new GalaxyUpdateFakeTable(
            'GalaxyElement',
            [
                ['id' => 1, 'galaxy_cluster_id' => 1],
                ['id' => 2, 'galaxy_cluster_id' => 101],
                ['id' => 3, 'galaxy_cluster_id' => 103],
                ['id' => 4, 'galaxy_cluster_id' => 106],
            ]
        );
        $relations = new GalaxyUpdateFakeTable('GalaxyClusterRelation', [
            $this->relation(1, 101, 'u-1', 2),
            $this->relation(2, 1, 'u-1', 102),
            $this->relation(3, 103, 'u-9', 1),
            $this->relation(4, 1, 'u-1', 2),
        ]);
        $relations->GalaxyClusterRelationTag = new GalaxyUpdateFakeTable(
            'GalaxyClusterRelationTag',
            [
                ['id' => 1, 'galaxy_cluster_relation_id' => 1, 'tag_id' => 5],
                ['id' => 2, 'galaxy_cluster_relation_id' => 4, 'tag_id' => 5],
            ]
        );
        $clusters->GalaxyClusterRelation = $relations;
        $galaxy = $this->galaxyWithRows([], $clusters);

        $this->invoke($galaxy, '__removeMisplacedClusters', [
            ['t' => 16, 't2' => 500],
            [437 => 437, 300 => 300, 500 => 500],
        ]);

        $this->assertSame([1, 2, 103, 104, 105, 107], $clusters->ids());
        $this->assertSame([1, 3], $clusters->GalaxyElement->ids());
        $this->assertSame([2, 3, 4], $relations->ids());
        $this->assertSame(
            [0, 1, 2],
            array_column($relations->rows, 'referenced_galaxy_cluster_id')
        );
        $this->assertSame([2], $relations->GalaxyClusterRelationTag->ids());
    }

    /**
     * @return array[] The shipped galaxy files, in file name order
     */
    private function bundledFiles()
    {
        $files = glob(APP . 'files/misp-galaxy/galaxies/*.json');
        if (count($files) < 2) {
            $this->markTestSkipped('misp-galaxy submodule not checked out');
        }
        sort($files);
        return array_map(function ($file) {
            return json_decode(file_get_contents($file), true);
        }, $files);
    }

    private function bundledRow($id, array $file)
    {
        return [
            'id' => $id,
            'uuid' => $file['uuid'],
            'type' => $file['type'],
            'version' => $file['version'],
            'icon' => $file['icon'] ?? '',
            'default' => true,
            'org_id' => 0,
            'orgc_id' => 0,
            'distribution' => 3,
        ];
    }

    private function customRow($id, $uuid, $type)
    {
        return [
            'id' => $id,
            'uuid' => $uuid,
            'type' => $type,
            'version' => 1790000000,
            'icon' => '',
            'default' => false,
            'org_id' => 7,
            'orgc_id' => 7,
            'distribution' => 3,
        ];
    }

    private function cluster(
        $id,
        $galaxyId,
        $uuid,
        $value,
        $default,
        $type = 't'
    ) {
        return [
            'id' => $id,
            'galaxy_id' => $galaxyId,
            'uuid' => $uuid,
            'value' => $value,
            'type' => $type,
            'version' => 1,
            'default' => $default,
        ];
    }

    private function relation($id, $clusterId, $clusterUuid, $referencedId)
    {
        return [
            'id' => $id,
            'galaxy_cluster_id' => $clusterId,
            'galaxy_cluster_uuid' => $clusterUuid,
            'referenced_galaxy_cluster_id' => $referencedId,
        ];
    }

    private function loadGalaxies($galaxy)
    {
        $others = [];
        $method = new ReflectionMethod(Galaxy::class, '__load_galaxies');
        $method->setAccessible(true);
        $map = $method->invokeArgs($galaxy, [false, &$others]);
        return [$map, $others];
    }

    private function invoke($galaxy, $name, array $args)
    {
        $method = new ReflectionMethod(Galaxy::class, $name);
        $method->setAccessible(true);
        return $method->invokeArgs($galaxy, $args);
    }

    private function galaxyWithRows(array $rows, $clusters = null)
    {
        $galaxy = new class ($rows) extends Galaxy {
            public $id = false;
            public $GalaxyCluster;
            public $rows;
            public $saved = [];
            private $nextId = 1000;

            public function __construct(array $rows)
            {
                $this->rows = $rows;
            }

            public function find($type = 'first', $query = array())
            {
                $rows = $this->rows;
                usort($rows, function ($a, $b) {
                    return $a['id'] <=> $b['id'];
                });
                if ($type === 'list') {
                    list($key, $value) = $query['fields'];
                    return array_column($rows, $value, $key);
                }
                return array_map(function ($row) {
                    return ['Galaxy' => $row];
                }, $rows);
            }

            public function create($data = array(), $filterKey = false)
            {
                $this->id = false;
                return [];
            }

            public function save(
                $data = null,
                $validate = true,
                $fieldList = array()
            ) {
                if (empty($data['id'])) {
                    $data['id'] = $this->nextId++;
                }
                $this->saved[] = $data;
                $this->id = $data['id'];
                $this->rows = array_values(array_filter(
                    $this->rows,
                    function ($row) use ($data) {
                        return $row['id'] !== $data['id'];
                    }
                ));
                $this->rows[] = $data;
                return ['Galaxy' => $data];
            }

            public function savedRow($id)
            {
                foreach ($this->saved as $row) {
                    if ($row['id'] === $id) {
                        return $row;
                    }
                }
                return null;
            }
        };
        $galaxy->GalaxyCluster = $clusters;
        return $galaxy;
    }
}

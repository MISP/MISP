<?php

use PHPUnit\Framework\TestCase;

/**
 * GalaxyCluster::captureCluster() puts a cluster into a local galaxy and gives
 * it that galaxy's type and cluster tag, whatever type the payload names.
 *
 * Loads the real model under minimal stubs, one process per test. The probe's
 * find() and save() stand for the galaxy_clusters table, the Galaxy stub for
 * the galaxies table.
 */
class GalaxyClusterCaptureTypeTest extends TestCase
{
    private const UUID = '5f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0';
    private const LOCAL_GALAXY = '0c4c7d6a-2b1e-4f39-9d7e-1a2b3c4d5e6f';
    private const PAYLOAD_GALAXY = '7e9f1a2b-3c4d-4e5f-8a6b-7c8d9e0f1a2b';
    private const STIX_TAG = 'misp-galaxy:stix-malware="' . self::UUID . '"';

    private static function load()
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('AppModel', false)) {
            eval('#[\AllowDynamicProperties] class AppModel {
                public $validationErrors = [];
            }');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static function check($key) { return true; }
                public static function read($key = null) {
                    return $key === "MISP.enableOrgBlocklisting" ? false : null;
                }
            }');
        }
        if (!class_exists('ClassRegistry', false)) {
            eval('class ClassRegistry {
                public static function init($name) {
                    return new class {
                        public function checkIfBlocked($uuid) { return false; }
                    };
                }
            }');
        }
        if (!function_exists('__')) {
            eval('function __($s, ...$args) { return vsprintf($s, $args); }');
        }
        // Not on every release line, only where GalaxyCluster uses it
        if (is_file(__DIR__ . '/../Lib/Tools/ComplexQueryTool.php')) {
            require_once __DIR__ . '/../Lib/Tools/ComplexQueryTool.php';
        }
        require_once __DIR__ . '/../Lib/Tools/LegacyStixGalaxies.php';
        require_once __DIR__ . '/../Lib/Tools/LegacyStixIngest.php';
        require_once __DIR__ . '/../Model/GalaxyCluster.php';
        if (!class_exists('GalaxyClusterCaptureProbe', false)) {
            eval('class GalaxyClusterCaptureProbe extends GalaxyCluster {
                public $records = [];
                public $saved = [];
                public function find($type = "first", $query = [])
                {
                    $conditions = $query["conditions"];
                    $uuid = $conditions["GalaxyCluster.uuid"]
                        ?? $conditions["uuid"];
                    foreach ($this->records as $record) {
                        if ($record["uuid"] === $uuid) {
                            return ["GalaxyCluster" => $record];
                        }
                    }
                    return [];
                }
                public function create($data = [], $filterKey = false)
                {
                }
                public function save($data = null, $options = [])
                {
                    $fields = array_merge($options["fieldList"], ["id"]);
                    $row = array_intersect_key(
                        $data["GalaxyCluster"],
                        array_flip($fields)
                    );
                    $this->saved[] = $row;
                    foreach ($this->records as $i => $record) {
                        if ($record["uuid"] === $row["uuid"]) {
                            $this->records[$i] = $row + $record;
                            return true;
                        }
                    }
                    $id = 100 + count($this->records);
                    $this->records[] = $row + ["id" => $id];
                    return true;
                }
            }');
        }
    }

    private static function model(array $galaxies, array $clusters = [])
    {
        self::load();
        $model = (new ReflectionClass('GalaxyClusterCaptureProbe'))
            ->newInstanceWithoutConstructor();
        $model->records = $clusters;
        $model->GalaxyElement = new class {
            public $deleted = [];
            public $captured = [];
            public function deleteAll(
                $conditions,
                $cascade = true,
                $callbacks = false
            ) {
                $this->deleted[] = $conditions;
                return true;
            }
            public function captureElements($user, $elements, $clusterId)
            {
                $this->captured[$clusterId] = $elements;
            }
        };
        $model->Galaxy = new class($galaxies) {
            private $rows;
            public function __construct(array $rows)
            {
                $this->rows = $rows;
            }
            public function find($type, $query)
            {
                $id = $query['conditions']['Galaxy.id'];
                if (!isset($this->rows[$id])) {
                    return [];
                }
                return ['Galaxy' => $this->rows[$id]];
            }
            public function captureGalaxy($user, array $galaxy)
            {
                foreach ($this->rows as $row) {
                    if ($row['uuid'] === $galaxy['uuid']) {
                        return ['Galaxy' => $row];
                    }
                }
                return false;
            }
        };
        return $model;
    }

    private static function galaxy($id, $uuid, $type, $default = false)
    {
        return [$id => [
            'id' => $id,
            'uuid' => $uuid,
            'type' => $type,
            'default' => $default,
        ]];
    }

    private static function heldCluster($galaxyId, $type, $tagName)
    {
        return [
            'id' => 12,
            'uuid' => self::UUID,
            'galaxy_id' => $galaxyId,
            'type' => $type,
            'tag_name' => $tagName,
            'value' => 'Emotet',
            'version' => 1,
            'locked' => true,
            'org_id' => 1,
            'published' => false,
        ];
    }

    private static function capture($model, array $payload)
    {
        $user = [
            'id' => 5,
            'org_id' => 1,
            'Organisation' => ['id' => 1],
            'Role' => ['perm_site_admin' => true, 'perm_sync' => true],
        ];
        return $model->captureCluster($user, ['GalaxyCluster' => $payload + [
            'uuid' => self::UUID,
            'value' => 'Emotet',
            'version' => 2,
            'default' => false,
            'distribution' => 3,
        ]]);
    }

    private function savedOnce($model, array $result)
    {
        $this->assertTrue($result['success'], implode('; ', $result['errors']));
        $this->assertCount(1, $model->saved);
        return $model->saved[0];
    }

    public static function payloadTypesUnlikeTheGalaxy(): array
    {
        return [
            'pushed from an instance not yet folded' => [
                'stix-malware',
                'stix-2.1-malware',
                self::STIX_TAG,
                'misp-galaxy:stix-2.1-malware="' . self::UUID . '"',
            ],
            'any custom galaxy' => [
                'b',
                'a',
                'misp-galaxy:b="' . self::UUID . '"',
                'misp-galaxy:a="' . self::UUID . '"',
            ],
        ];
    }

    /**
     * @dataProvider payloadTypesUnlikeTheGalaxy
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAnUpdatedClusterKeepsTheTypeOfItsLocalGalaxy(
        $galaxyType,
        $payloadType,
        $localTag,
        $payloadTag
    ): void {
        $model = self::model(
            self::galaxy(7, self::LOCAL_GALAXY, $galaxyType)
                + self::galaxy(3, self::PAYLOAD_GALAXY, $payloadType),
            [self::heldCluster(7, $galaxyType, $localTag)]
        );

        $saved = $this->savedOnce($model, self::capture($model, [
            'type' => $payloadType,
            'tag_name' => $payloadTag,
            'galaxy_id' => 3,
            'Galaxy' => ['uuid' => self::PAYLOAD_GALAXY],
        ]));

        $this->assertSame(12, $saved['id']);
        $this->assertSame(7, $saved['galaxy_id']);
        $this->assertSame($galaxyType, $saved['type']);
        $this->assertSame($localTag, $saved['tag_name']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testANewClusterTakesTheTypeOfTheGalaxyItGoesInto(): void
    {
        $model = self::model(
            self::galaxy(7, self::LOCAL_GALAXY, 'stix-malware')
        );

        $saved = $this->savedOnce($model, self::capture($model, [
            'type' => 'stix-2.1-malware',
            'Galaxy' => [
                'uuid' => self::LOCAL_GALAXY,
                'type' => 'stix-2.1-malware',
            ],
        ]));

        $this->assertArrayNotHasKey('id', $saved);
        $this->assertSame(7, $saved['galaxy_id']);
        $this->assertSame('stix-malware', $saved['type']);
        $this->assertSame(self::STIX_TAG, $saved['tag_name']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAPayloadOfTheGalaxyTypeIsSavedAsItCame(): void
    {
        $model = self::model(
            self::galaxy(7, self::LOCAL_GALAXY, 'stix-malware'),
            [self::heldCluster(7, 'stix-malware', self::STIX_TAG)]
        );

        $saved = $this->savedOnce($model, self::capture($model, [
            'type' => 'stix-malware',
            'tag_name' => self::STIX_TAG,
            'value' => 'Emotet (Heodo)',
            'galaxy_id' => 7,
            'Galaxy' => ['uuid' => self::LOCAL_GALAXY],
        ]));

        $this->assertSame(7, $saved['galaxy_id']);
        $this->assertSame('stix-malware', $saved['type']);
        $this->assertSame(self::STIX_TAG, $saved['tag_name']);
        $this->assertSame('Emotet (Heodo)', $saved['value']);
        $this->assertSame(2, $saved['version']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAClusterWhoseGalaxyIsGoneKeepsItsGalaxyAndType(): void
    {
        $model = self::model(
            self::galaxy(3, self::PAYLOAD_GALAXY, 'stix-2.1-malware'),
            [self::heldCluster(99, 'stix-malware', self::STIX_TAG)]
        );

        $saved = $this->savedOnce($model, self::capture($model, [
            'type' => 'stix-2.1-malware',
            'galaxy_id' => 3,
            'Galaxy' => ['uuid' => self::PAYLOAD_GALAXY],
        ]));

        $this->assertSame(99, $saved['galaxy_id']);
        $this->assertSame('stix-malware', $saved['type']);
        $this->assertSame(self::STIX_TAG, $saved['tag_name']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testANewLegacyClusterGetsItsSpecVersion(): void
    {
        $model = self::model(
            self::galaxy(7, self::LOCAL_GALAXY, 'stix-malware', true)
        );

        $saved = $this->savedOnce($model, self::capture($model, [
            'type' => 'stix-2.1-malware',
            'Galaxy' => [
                'uuid' => self::LOCAL_GALAXY,
                'type' => 'stix-2.1-malware',
            ],
            'GalaxyElement' => [['key' => 'synonyms', 'value' => 'Geodo']],
        ]));

        $this->assertSame('stix-malware', $saved['type']);
        $this->assertSame([100 => [
            ['key' => 'synonyms', 'value' => 'Geodo'],
            ['key' => 'spec_version', 'value' => '2.1'],
        ]], $model->GalaxyElement->captured);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testANewerLegacyPayloadKeepsTheSpecVersion(): void
    {
        $model = self::model(
            self::galaxy(7, self::LOCAL_GALAXY, 'stix-malware', true)
                + self::galaxy(3, self::PAYLOAD_GALAXY, 'stix-2.1-malware'),
            [self::heldCluster(7, 'stix-malware', self::STIX_TAG)]
        );

        $this->savedOnce($model, self::capture($model, [
            'type' => 'stix-2.1-malware',
            'galaxy_id' => 3,
            'Galaxy' => [
                'uuid' => self::PAYLOAD_GALAXY,
                'type' => 'stix-2.1-malware',
            ],
            'GalaxyElement' => [['key' => 'synonyms', 'value' => 'Geodo']],
        ]));

        $this->assertSame([12 => [
            ['key' => 'synonyms', 'value' => 'Geodo'],
            ['key' => 'spec_version', 'value' => '2.1'],
        ]], $model->GalaxyElement->captured);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testALegacyPayloadWithoutElementsKeepsThem(): void
    {
        $model = self::model(
            self::galaxy(7, self::LOCAL_GALAXY, 'stix-malware', true),
            [self::heldCluster(7, 'stix-malware', self::STIX_TAG)]
        );

        $this->savedOnce($model, self::capture($model, [
            'type' => 'stix-2.1-malware',
            'Galaxy' => [
                'uuid' => self::PAYLOAD_GALAXY,
                'type' => 'stix-2.1-malware',
            ],
        ]));

        $this->assertSame([], $model->GalaxyElement->deleted);
        $this->assertSame([], $model->GalaxyElement->captured);
    }
}

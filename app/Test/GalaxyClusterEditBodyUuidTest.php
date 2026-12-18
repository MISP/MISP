<?php

use PHPUnit\Framework\TestCase;

/**
 * galaxy_clusters/edit and galaxies/edit authorise the record named in the URL,
 * but the models save the record named by the body's uuid: the two must be the
 * same record.
 *
 * Loads the real controllers under minimal stubs, one process per test.
 */
class GalaxyClusterEditBodyUuidTest extends TestCase
{
    private const OWN = '5f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0';
    private const OTHER = '00000042-1111-4222-8333-944455556666';

    private function namesAnother($controllerName, $method, $alias, array $data)
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('Controller', false)) {
            eval('#[\AllowDynamicProperties] class Controller {}');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static function read($key = null, $default = null) { return $default; }
            }');
        }
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . "/../Controller/$controllerName.php";

        $controller = (new ReflectionClass($controllerName))->newInstanceWithoutConstructor();
        $reflection = new ReflectionMethod($controller, $method);
        $reflection->setAccessible(true);
        return $reflection->invoke($controller, [$alias => $data], ['id' => 12, 'uuid' => self::OWN]);
    }

    public static function targets(): array
    {
        $cases = [];
        foreach ([
            'cluster' => ['GalaxyClustersController', '__bodyNamesAnotherCluster', 'GalaxyCluster'],
            'galaxy' => ['GalaxiesController', '__bodyNamesAnotherGalaxy', 'Galaxy'],
        ] as $kind => $target) {
            foreach ([
                "another $kind's uuid" => [['uuid' => self::OTHER], true],
                'uuid as a list' => [['uuid' => [self::OWN, self::OTHER]], true],
                'uuid as a one-element list' => [['uuid' => [self::OWN]], true],
                'empty uuid' => [['uuid' => ''], true],
                'uuid as a number' => [['uuid' => 42], true],
                'its own uuid' => [['uuid' => self::OWN], false],
                'its uuid in upper case' => [['uuid' => strtoupper(self::OWN)], false],
                'no uuid' => [[], false],
                'a null uuid' => [['uuid' => null], false],
                'only a stale id' => [['id' => 99], false],
            ] as $name => [$data, $refused]) {
                $cases["$kind: $name"] = array_merge($target, [$data, $refused]);
            }
        }
        return $cases;
    }

    /**
     * @dataProvider targets
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testOnlyTheAuthorisedRecordMayBeNamed($controller, $method, $alias, array $data, $refused): void
    {
        $this->assertSame($refused, $this->namesAnother($controller, $method, $alias, $data + ['description' => 'changed']));
    }
}

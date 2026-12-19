<?php

use PHPUnit\Framework\TestCase;

/**
 * galaxyElements/deleteSelection authorises each element through its cluster:
 * only the element that was authorised may be deleted, never the posted value.
 *
 * Loads the real GalaxyElementsController under minimal stubs, one process
 * per test. Elements 3 and 4 are in the user's cluster 1; 7 and 8 are in
 * another organisation's cluster 2.
 */
class GalaxyElementsDeleteSelectionTest extends TestCase
{
    private const ELEMENTS = [3 => 1, 4 => 1, 7 => 2, 8 => 2];

    private function deleteSelection($posted): array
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
        foreach (['BadRequestException', 'NotFoundException', 'MethodNotAllowedException'] as $class) {
            if (!class_exists($class, false)) {
                eval("class $class extends Exception {}");
            }
        }
        if (!class_exists('CakeResponse', false)) {
            eval('class CakeResponse { public function __construct(array $options = []) {} }');
        }
        if (!function_exists('__')) {
            eval('function __($s, ...$args) { return vsprintf($s, $args); }');
        }
        if (!function_exists('__n')) {
            eval('function __n($s, $p, $n, ...$args) { return vsprintf($n == 1 ? $s : $p, $args); }');
        }
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/GalaxyElementsController.php';

        $model = new class(self::ELEMENTS) {
            public $deleted = [];
            public $GalaxyCluster;
            private $elements;

            public function __construct(array $elements)
            {
                $this->elements = $elements;
                $this->GalaxyCluster = new class {
                    public function fetchIfAuthorized($user, $clusterId, $perms, $throw, $full)
                    {
                        $cluster = ['GalaxyCluster' => ['id' => $clusterId]];
                        return (int)$clusterId === 1 ? $cluster : $cluster + ['authorized' => false];
                    }

                    public function editCluster($user, $cluster, $data, $fromPull)
                    {
                    }
                };
            }

            // Mirrors MySQL: a list is an IN (...) and the lowest id comes first.
            public function find($type, array $options)
            {
                $wanted = array_map('intval', (array)$options['conditions']['GalaxyElement.id']);
                $found = array_intersect(array_keys($this->elements), $wanted);
                if (empty($found)) {
                    return [];
                }
                $id = min($found);
                return ['GalaxyElement' => ['id' => (string)$id, 'galaxy_cluster_id' => (string)$this->elements[$id]]];
            }

            // Mirrors Model::delete(): the existence check uses the first id, the delete takes them all.
            public function delete($id)
            {
                $this->deleted = array_merge($this->deleted, (array)$id);
                return true;
            }
        };

        $controller = (new ReflectionClass('GalaxyElementsController'))->newInstanceWithoutConstructor();
        $controller->GalaxyElement = $model;
        $controller->Auth = new class {
            public function user()
            {
                return ['id' => 1, 'org_id' => 1];
            }
        };
        $controller->request = new class {
            public $data = [];

            public function is($type)
            {
                return in_array($type, ['post', 'ajax'], true);
            }
        };
        $controller->request->data = ['GalaxyElement' => ['id' => $posted]];
        $controller->deleteSelection();
        return $model->deleted;
    }

    public static function nestedLists(): array
    {
        return [
            'a nested list' => [[[3, 7, 8]]],
            'a nested list after a valid id' => [[4, [3, 7]]],
            'a nested list as JSON' => ['[[3,7,8]]'],
            'an object with a list as JSON' => ['[{"a":3,"b":7}]'],
        ];
    }

    /**
     * @dataProvider nestedLists
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testANestedListIsRefusedAndNothingIsDeleted($posted): void
    {
        $this->expectException(BadRequestException::class);
        $this->deleteSelection($posted);
    }

    public static function otherInvalidIds(): array
    {
        return [
            'a digit-led string' => [['7abc']],
            'a negative id' => [[-7]],
            'a float' => [[7.0]],
            'a boolean' => [[true]],
            'a null' => [[null]],
        ];
    }

    /**
     * @dataProvider otherInvalidIds
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAnIdThatIsNotAnIntegerIsRefused($posted): void
    {
        $this->expectException(BadRequestException::class);
        $this->deleteSelection($posted);
    }

    public static function selections(): array
    {
        return [
            'own elements only' => [['3', 4], [3, 4]],
            'own and foreign elements' => [[3, '7', 4, 8], [3, 4]],
            'foreign elements only' => [[7, 8], []],
            'a single id' => ['4', [4]],
            'a JSON list' => ['["3",8]', [3]],
        ];
    }

    /**
     * @dataProvider selections
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testOnlyAuthorisedElementsAreDeletedByTheirOwnId($posted, array $expected): void
    {
        $this->assertSame($expected, $this->deleteSelection($posted));
    }
}

<?php

use PHPUnit\Framework\TestCase;

/**
 * sharing_groups/addServer, removeServer, addOrg and removeOrg answer 404
 * (NotFoundException) for a server or organisation that does
 * not resolve, not 405: the method is allowed, the object is missing.
 *
 * Loads the real SharingGroupsController under minimal stubs, one process per
 * test. Sharing group 1 is editable, server 3 and organisation 4 exist.
 */
class SharingGroupQuickEditNotFoundTest extends TestCase
{
    private function call($action, $sgId, $objectId, array $body = [])
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} public static function import(...$a) {} }');
        }
        if (!class_exists('Controller', false)) {
            eval('#[\AllowDynamicProperties] class Controller {}');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure { public static function read($key = null, $default = null) { return $default; } }');
        }
        if (!class_exists('NotFoundException', false)) {
            eval('class NotFoundException extends Exception {}');
        }
        if (!class_exists('MethodNotAllowedException', false)) {
            eval('class MethodNotAllowedException extends Exception {}');
        }
        if (!class_exists('Validation', false)) {
            eval('class Validation { public static function uuid($v) { return false; } }');
        }
        if (!function_exists('__')) {
            eval('function __($s, ...$args) { return vsprintf($s, $args); }');
        }
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/SharingGroupsController.php';

        $model = new class {
            public $SharingGroupOrg;
            public $SharingGroupServer;

            public function __construct()
            {
                $this->SharingGroupOrg = new class {
                    public $Organisation;

                    public function __construct()
                    {
                        $this->Organisation = new class {
                            public function fetchOrg($id)
                            {
                                return (string)$id === '4' ? ['id' => 4] : false;
                            }
                        };
                    }
                };
                $this->SharingGroupServer = new class {
                    public $Server;

                    public function __construct()
                    {
                        $this->Server = new class {
                            public function fetchServer($id)
                            {
                                return (string)$id === '3' ? ['Server' => ['id' => 3]] : false;
                            }
                        };
                    }
                };
            }

            public function fetchSG($id, $user, $simple)
            {
                return (string)$id === '1' ? ['SharingGroup' => ['id' => 1], 'SharingGroupOrg' => [], 'SharingGroupServer' => []] : false;
            }
        };
        $controller = (new ReflectionClass('SharingGroupsController'))->newInstanceWithoutConstructor();
        $controller->SharingGroup = $model;
        $controller->Auth = new class {
            public function user($key = null)
            {
                return ['id' => 1, 'org_id' => 1];
            }
        };
        $controller->request = new class {
            public $data = [];

            public function allowMethod($methods)
            {
            }
        };
        $controller->request->data = $body;
        try {
            $controller->$action($sgId, $objectId);
        } catch (Throwable $e) {
            return get_class($e);
        }
        return 'no exception';
    }

    public static function missingObjects(): array
    {
        return [
            'addServer, local instance id 0' => ['addServer', 1, 0],
            'addServer, unknown id' => ['addServer', 1, 99],
            'addServer, unknown id in the body' => ['addServer', 1, false, ['server_id' => 99]],
            'removeServer, local instance id 0' => ['removeServer', 1, 0],
            'removeServer, unknown id' => ['removeServer', 1, 99],
            'addOrg, unknown organisation' => ['addOrg', 1, 99],
            'removeOrg, unknown organisation' => ['removeOrg', 1, 99],
        ];
    }

    /**
     * @dataProvider missingObjects
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testMissingObjectAnswersNotFound($action, $sgId, $objectId, array $body = []): void
    {
        $this->assertSame('NotFoundException', $this->call($action, $sgId, $objectId, $body));
    }
}

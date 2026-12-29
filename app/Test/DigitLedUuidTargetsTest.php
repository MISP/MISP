<?php

use PHPUnit\Framework\TestCase;

/**
 * Actions that authorise an event named by id or uuid must act on that
 * event's integer id afterwards. MySQL casts a digit-led uuid to the integer
 * in front of the first dash when it meets an integer column, so a later
 * condition or write fed the raw input would reach another event.
 *
 * Event X (id 12) carries the uuid 00000042-...; event 42 belongs to someone
 * else and carries the same tag. Loads the real classes under minimal stubs,
 * one process per test.
 */
class DigitLedUuidTargetsTest extends TestCase
{
    private const UUID = '00000042-1111-4222-8333-944455556666';
    private const X = [
        'id' => '12',
        'uuid' => self::UUID,
        'org_id' => '1',
        'orgc_id' => '1',
        'info' => 'X',
        'distribution' => '0',
    ];
    private const OTHER = [
        'id' => '42',
        'uuid' => '0badc0de-1111-4222-8333-944455556666',
        'org_id' => '2',
        'orgc_id' => '2',
        'info' => 'other',
        'distribution' => '0',
    ];

    private function stubs(): void
    {
        if (!defined('APP')) {
            define('APP', __DIR__ . '/../');
        }
        if (!class_exists('App', false)) {
            eval('class App {
                public static function uses($c, $p = null) {}
                public static function import($t = null, $n = null, $p = true) {}
            }');
        }
        if (!class_exists('Controller', false)) {
            eval('#[\AllowDynamicProperties] class Controller {
                public $viewVars = [];
                public function set($key, $value = null) { $this->viewVars[$key] = $value; }
            }');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static function read($key = null, $default = null) { return $default; }
            }');
        }
        if (!class_exists('Inflector', false)) {
            eval('class Inflector {
                public static function camelize($s) { return str_replace(" ", "", ucwords(str_replace("_", " ", $s))); }
                public static function tableize($s) { return strtolower($s) . "s"; }
            }');
        }
        if (!class_exists('JsonTool', false)) {
            eval('class JsonTool {
                public static function decode($v) { return json_decode($v, true, 512, JSON_THROW_ON_ERROR); }
            }');
        }
        foreach (['MethodNotAllowedException', 'NotFoundException', 'ForbiddenException', 'HttpException'] as $class) {
            if (!class_exists($class, false)) {
                eval("class $class extends Exception {}");
            }
        }
        if (!class_exists('CakeResponse', false)) {
            eval('class CakeResponse {
                public $options;
                public function __construct(array $options = []) { $this->options = $options; }
            }');
        }
        if (!function_exists('__')) {
            eval('function __($s, ...$args) { return vsprintf($s, $args); }');
        }
    }

    /**
     * An event store that mimics MySQL: a digit-led string compared with an
     * integer column matches the row whose id is its leading integer.
     */
    private static function eventStore(): object
    {
        return new class {
            public $events = [];
            public $fetched = [];
            public $locked = [];
            public $touched = [];

            public function fetchSimpleEvent($user, $id, $params = [])
            {
                $this->fetched[] = $id;
                foreach ($this->events as $event) {
                    $match = is_numeric($id) ? (int)$event['id'] === (int)$id : $event['uuid'] === $id;
                    if ($match && $event['orgc_id'] === (string)$user['org_id']) {
                        return ['Event' => $event];
                    }
                }
                return [];
            }

            public function assertNotProtectedFromSyncUser($user, $event)
            {
            }

            public function insertLock($user, $id)
            {
                $this->locked[] = $id;
            }

            public function unpublishEvent($event)
            {
            }

            public function touch($id)
            {
                $this->touched[] = $id;
            }
        };
    }

    private static function eventTagStore(): object
    {
        return new class {
            public $rows = [
                ['id' => '100', 'event_id' => '12', 'tag_id' => '5', 'local' => '1'],
                ['id' => '200', 'event_id' => '42', 'tag_id' => '5', 'local' => '1'],
            ];
            public $conditions = [];
            public $deleted = [];
            public $Tag;
            public $Event;

            public function __construct()
            {
                $this->Tag = new class {
                    public function find($type, $options = [])
                    {
                        return ['Tag' => ['id' => '5', 'name' => 'tlp:green']];
                    }
                };
            }

            public function find($type, array $options)
            {
                $this->conditions[] = $options['conditions'];
                foreach ($this->rows as $row) {
                    foreach ($options['conditions'] as $field => $value) {
                        $column = substr(strrchr('.' . $field, '.'), 1);
                        $matches = is_string($value) && is_numeric($row[$column])
                            ? (int)$value === (int)$row[$column]
                            : $value == $row[$column];
                        if (!$matches) {
                            continue 2;
                        }
                    }
                    return ['EventTag' => $row, 'Tag' => ['id' => '5', 'name' => 'tlp:green']];
                }
                return [];
            }

            public function delete($id)
            {
                $this->deleted[] = $id;
                return true;
            }
        };
    }

    private static function user(): array
    {
        return ['id' => '1', 'org_id' => '1', 'Role' => ['perm_site_admin' => false, 'perm_tagger' => true]];
    }

    private function removeTag($routeId, array $body): array
    {
        $this->stubs();
        if (!class_exists('ClassRegistry', false)) {
            eval('class ClassRegistry {
                public static $log;
                public static function init($name) { return self::$log; }
            }');
        }
        require_once __DIR__ . '/../Lib/Tools/RequestRearrangeTool.php';
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/EventsController.php';

        $log = new class {
            public $entries = [];

            public function createLogEntry($user, $action, $model, $id, ...$rest)
            {
                $this->entries[] = [$model, $id];
            }
        };
        ClassRegistry::$log = $log;
        $event = self::eventStore();
        $event->events = [self::X, self::OTHER];
        $eventTag = self::eventTagStore();
        $event->EventTag = $eventTag;
        $eventTag->Event = $event;

        $controller = (new ReflectionClass('EventsController'))->newInstanceWithoutConstructor();
        $controller->Event = $event;
        $controller->ACL = new class {
            public function canModifyTag($user, $event, $local)
            {
                return true;
            }
        };
        $controller->Auth = new class {
            public function user($field = null)
            {
                return $field === null ? DigitLedUuidTargetsTest::userForStub() : DigitLedUuidTargetsTest::userForStub()[$field];
            }
        };
        $controller->request = new class {
            public $data = [];

            public function is($type)
            {
                return $type === 'post';
            }
        };
        $controller->request->data = $body;
        $response = $controller->removeTag($routeId, '5');
        return [
            'response' => json_decode($response->options['body'], true),
            'conditions' => $eventTag->conditions,
            'deleted' => $eventTag->deleted,
            'locked' => $event->locked,
            'log' => $log->entries,
        ];
    }

    public static function userForStub(): array
    {
        return self::user();
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testRemoveTagByUuidActsOnTheAuthorisedEvent(): void
    {
        $r = $this->removeTag(self::UUID, ['Event' => ['Event' => ['id' => self::UUID]]]);
        $this->assertCount(1, $r['conditions']);
        $this->assertSame(12, $r['conditions'][0]['event_id']);
        $this->assertTrue($r['response']['saved']);
        $this->assertSame(['100'], $r['deleted']);
        $this->assertSame([12], $r['locked']);
        $this->assertSame([['Event', 12]], $r['log']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testRemoveTagByNumericIdStillWorks(): void
    {
        $r = $this->removeTag('12', []);
        $this->assertEquals(12, $r['conditions'][0]['event_id']);
        $this->assertTrue($r['response']['saved']);
        $this->assertSame(['100'], $r['deleted']);
    }

    private function saveFreeText($id): array
    {
        $this->stubs();
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/EventsController.php';

        $event = self::eventStore();
        $event->events = [self::X, self::OTHER];
        $event->routed = [];
        $event = new class($event) {
            public $store;
            public $routed = [];

            public function __construct($store)
            {
                $this->store = $store;
            }

            public function __call($name, $args)
            {
                return $this->store->$name(...$args);
            }

            public function processFreeTextDataRouter($user, $attributes, $id, $comment, $proposals)
            {
                $this->routed[] = $id;
                return 'saved';
            }
        };

        $controller = (new ReflectionClass('EventsController'))->newInstanceWithoutConstructor();
        $controller->Event = $event;
        $controller->ACL = new class {
            public function canModifyEvent($user, $event)
            {
                return true;
            }
        };
        $controller->Auth = new class {
            public function user($field = null)
            {
                return DigitLedUuidTargetsTest::userForStub();
            }
        };
        $controller->Flash = new class {
            public function success($m)
            {
            }
        };
        $controller->RestResponse = new class {
            public function viewData($m, $t)
            {
                return $m;
            }
        };
        $controller->response = new class {
            public function type()
            {
                return 'json';
            }
        };
        $controller->request = new class {
            public $data = ['Attribute' => ['JsonObject' => '[]', 'default_comment' => '']];

            public function allowMethod($m)
            {
            }

            public function is($type)
            {
                return $type === 'ajax';
            }
        };
        $controller->saveFreeText($id);
        return ['routed' => $event->routed, 'locked' => $event->store->locked];
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSaveFreeTextPassesTheAuthorisedId(): void
    {
        $r = $this->saveFreeText(self::UUID);
        $this->assertSame([12], $r['routed']);
        $this->assertSame([12], $r['locked']);
    }

    private function freeText($id): array
    {
        $this->stubs();
        if (!class_exists('AppModel', false)) {
            eval('class AppModel {
                public $findCalls = [];
                public function find($type, $options = []) { $this->findCalls[] = $options; return []; }
            }');
        }
        require_once __DIR__ . '/../Model/Event.php';
        $event = (new ReflectionClass('Event'))->newInstanceWithoutConstructor();
        $thrown = null;
        try {
            $event->processFreeTextData(self::user(), [], $id);
        } catch (InvalidArgumentException $e) {
            $thrown = $e;
        }
        return ['thrown' => $thrown, 'find' => $event->findCalls];
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testProcessFreeTextDataRefusesAUuid(): void
    {
        $r = $this->freeText(self::UUID);
        $this->assertInstanceOf(InvalidArgumentException::class, $r['thrown']);
        $this->assertSame([], $r['find']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testProcessFreeTextDataAcceptsAnId(): void
    {
        foreach (['12', 12] as $id) {
            $r = $this->freeText($id);
            $this->assertNull($r['thrown']);
            $this->assertCount(1, $r['find']);
            $this->assertSame($id, $r['find'][0]['conditions']['id']);
        }
    }

    private function detach($id, array $events, ?array $tagRows = null): array
    {
        $this->stubs();
        if (!class_exists('AppModel', false)) {
            eval('class AppModel {
                public $Log;
                protected function loadLog() { return $this->Log; }
            }');
        }
        require_once __DIR__ . '/../Model/Galaxy.php';

        $event = self::eventStore();
        $event->events = $events;
        $eventTag = self::eventTagStore();
        $eventTag->Event = $event;
        if ($tagRows !== null) {
            $eventTag->rows = $tagRows;
        }
        $log = new class {
            public $entries = [];

            public function createLogEntry($user, $action, $model, $id, $title = '')
            {
                $this->entries[] = $id;
            }
        };
        $galaxy = (new ReflectionClass('Galaxy'))->newInstanceWithoutConstructor();
        $galaxy->Log = $log;
        $galaxy->GalaxyCluster = new class($eventTag) {
            public $Tag;

            public function __construct($eventTag)
            {
                $this->Tag = new stdClass();
                $this->Tag->EventTag = $eventTag;
            }

            public function find($type, $options = [])
            {
                return ['GalaxyCluster' => ['id' => '9', 'value' => 'cluster']];
            }
        };
        $user = self::user();
        $user['Role']['perm_site_admin'] = true;
        $user['Role']['perm_tag_editor'] = true;
        $user['org_id'] = '1';
        $thrown = null;
        try {
            $galaxy->detachClusterByTagId($user, $id, 'event', '5');
        } catch (NotFoundException $e) {
            $thrown = $e;
        }
        return [
            'thrown' => $thrown,
            'conditions' => $eventTag->conditions,
            'deleted' => $eventTag->deleted,
            'touched' => $event->touched,
            'log' => $log->entries,
        ];
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testDetachClusterByUuidActsOnTheAuthorisedEvent(): void
    {
        $r = $this->detach(self::UUID, [self::X, self::OTHER]);
        $this->assertNull($r['thrown']);
        $this->assertSame(12, $r['conditions'][0]['EventTag.event_id']);
        $this->assertSame(['100'], $r['deleted']);
        $this->assertSame([12], $r['touched']);
        $this->assertSame([12], $r['log']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testDetachClusterByUuidNeverReachesAnotherEventsTag(): void
    {
        $r = $this->detach(self::UUID, [self::X, self::OTHER]);
        $this->assertNotContains('200', $r['deleted']);
        $this->assertNotContains(42, $r['touched']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testDetachClusterWithoutTheTagOnXFindsNothing(): void
    {
        $r = $this->detachOnlyOther();
        $this->assertInstanceOf(NotFoundException::class, $r['thrown']);
        $this->assertSame('Galaxy not attached.', $r['thrown']->getMessage());
        $this->assertSame([], $r['deleted']);
        $this->assertSame([], $r['touched']);
    }

    private function detachOnlyOther(): array
    {
        return $this->detach(self::UUID, [self::X, self::OTHER], [
            ['id' => '200', 'event_id' => '42', 'tag_id' => '5', 'local' => '1'],
        ]);
    }

    private function addKey($id): array
    {
        $this->stubs();
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/CryptographicKeysController.php';

        $event = self::eventStore();
        $event->events = [self::X, self::OTHER];
        $crud = new class {
            public $saved;

            public function add($params)
            {
                $this->saved = $params['beforeSave'](['CryptographicKey' => ['key_data' => 'k']]);
            }
        };
        $controller = (new ReflectionClass('CryptographicKeysController'))->newInstanceWithoutConstructor();
        $controller->CryptographicKey = new stdClass();
        $controller->CryptographicKey->Event = $event;
        $controller->CRUD = $crud;
        $controller->ACL = new class {
            public function canModifyEvent($user, $event)
            {
                return true;
            }
        };
        $controller->restResponsePayload = 'done';
        $controller->Auth = new class {
            public function user($field = null)
            {
                return $field === null ? DigitLedUuidTargetsTest::userForStub() : DigitLedUuidTargetsTest::userForStub()[$field];
            }
        };
        $controller->add('Event', $id);
        return $crud->saved['CryptographicKey'];
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testCryptographicKeyIsAttachedToTheAuthorisedEvent(): void
    {
        $saved = $this->addKey(self::UUID);
        $this->assertSame(12, $saved['parent_id']);
        $this->assertSame('Event', $saved['parent_type']);
    }
}

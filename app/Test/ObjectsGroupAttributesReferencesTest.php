<?php

use PHPUnit\Framework\TestCase;

/**
 * objects/groupAttributesIntoObject lists the object references that converting
 * the selected attributes would drop: only references to the authorised
 * selection, and only from objects the user can see.
 *
 * Loads the real ObjectsController under minimal stubs, one process per test.
 * The user modifies event 1 (attributes 10 and 11, object 100); attribute 99
 * and object 300 are in another organisation's event, object 200 in a private
 * event extending event 1.
 */
class ObjectsGroupAttributesReferencesTest extends TestCase
{
    private const ATTRIBUTES = [
        10 => ['event_id' => 1, 'category' => 'Network activity', 'type' => 'ip-dst', 'value' => '10.0.0.10'],
        11 => ['event_id' => 1, 'category' => 'Network activity', 'type' => 'ip-dst', 'value' => '10.0.0.11'],
        99 => ['event_id' => 2, 'category' => 'Network activity', 'type' => 'ip-dst', 'value' => 'secret-99'],
    ];
    private const OBJECTS = [100 => 'own-object', 200 => 'hidden-object', 300 => 'other-object'];
    private const VISIBLE_OBJECTS = [100];
    private const REFERENCES = [
        ['id' => 1, 'object_id' => 100, 'referenced_id' => 10, 'referenced_type' => 0, 'relationship_type' => 'related-to', 'comment' => ''],
        ['id' => 2, 'object_id' => 200, 'referenced_id' => 10, 'referenced_type' => 0, 'relationship_type' => 'related-to', 'comment' => 'hidden comment'],
        ['id' => 3, 'object_id' => 100, 'referenced_id' => 11, 'referenced_type' => 1, 'relationship_type' => 'includes', 'comment' => ''],
        ['id' => 4, 'object_id' => 300, 'referenced_id' => 99, 'referenced_type' => 0, 'relationship_type' => 'related-to', 'comment' => 'other comment'],
    ];

    private function droppedReferences(string $selection): array
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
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
        if (!function_exists('__')) {
            eval('function __($s, ...$args) { return vsprintf($s, $args); }');
        }
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/ObjectsController.php';

        $attribute = function (int $id) {
            return ['Attribute' => ['id' => (string)$id, 'object_id' => '0'] + self::ATTRIBUTES[$id]];
        };
        $ids = function ($condition) {
            return array_map('intval', (array)$condition);
        };

        $model = new stdClass();
        $model->Event = new class {
            public $Attribute;

            public function find($type, array $options)
            {
                return ['Event' => ['id' => '1', 'orgc_id' => '1', 'user_id' => '1', 'publish_timestamp' => '0']];
            }
        };
        $model->Event->Attribute = new class {
            public function fetchDistributionData($user)
            {
                return [];
            }
        };
        $model->Attribute = new class($attribute, $ids) {
            public $distributionLevels = [];
            private $attribute;
            private $ids;

            public function __construct($attribute, $ids)
            {
                $this->attribute = $attribute;
                $this->ids = $ids;
            }

            // The user may see and modify event 1 only.
            public function fetchAttributes($user, array $options)
            {
                $conditions = $options['conditions'];
                $found = [];
                foreach (($this->ids)($conditions['Attribute.id']) as $id) {
                    if (isset(ObjectsGroupAttributesReferencesTest::attributes()[$id])
                        && ObjectsGroupAttributesReferencesTest::attributes()[$id]['event_id'] === (int)$conditions['Attribute.event_id']) {
                        $found[] = ($this->attribute)($id);
                    }
                }
                return $found;
            }

            public function find($type, array $options)
            {
                $id = (int)$options['conditions']['id'];
                return isset(ObjectsGroupAttributesReferencesTest::attributes()[$id]) ? ($this->attribute)($id) : [];
            }
        };
        $model->ObjectTemplate = new class {
            public function find($type, array $options)
            {
                return ['ObjectTemplate' => ['id' => '5'], 'ObjectTemplateElement' => []];
            }

            public function checkTemplateConformityBasedOnTypes(array $template, array $types)
            {
                return ['invalidTypes' => []];
            }
        };
        $model->ObjectReference = new class($ids) {
            private $ids;

            public function __construct($ids)
            {
                $this->ids = $ids;
            }

            public function find($type, array $options)
            {
                $conditions = $options['conditions'];
                $wanted = ($this->ids)($conditions['ObjectReference.referenced_id']);
                $found = [];
                foreach (ObjectsGroupAttributesReferencesTest::references() as $reference) {
                    if (!in_array($reference['referenced_id'], $wanted, true)) {
                        continue;
                    }
                    if (isset($conditions['ObjectReference.referenced_type'])
                        && (int)$conditions['ObjectReference.referenced_type'] !== $reference['referenced_type']) {
                        continue;
                    }
                    $found[] = ['ObjectReference' => array_map('strval', $reference)];
                }
                return $found;
            }
        };
        $model->findObject = function ($id) {
            $id = (int)$id;
            return isset(self::OBJECTS[$id]) ? ['Object' => ['id' => (string)$id, 'name' => self::OBJECTS[$id]]] : [];
        };
        $mispObject = new class($model, $ids) {
            private $model;
            private $ids;

            public function __construct($model, $ids)
            {
                $this->model = $model;
                $this->ids = $ids;
            }

            public function __get($name)
            {
                return $this->model->$name;
            }

            public function find($type, array $options)
            {
                return ($this->model->findObject)($options['conditions']['id']);
            }

            public function fetchObjectSimple(array $user, array $options = [])
            {
                $found = [];
                foreach (($this->ids)($options['conditions']['Object.id']) as $id) {
                    if (in_array($id, ObjectsGroupAttributesReferencesTest::visibleObjects(), true)) {
                        $found[] = ($this->model->findObject)($id);
                    }
                }
                return $found;
            }
        };

        $controller = (new ReflectionClass('ObjectsController'))->newInstanceWithoutConstructor();
        $controller->MispObject = $mispObject;
        $controller->Auth = new class {
            public function user()
            {
                return ['id' => 1, 'org_id' => 1, 'Role' => ['perm_site_admin' => false]];
            }
        };
        $controller->ACL = new class {
            public function canModifyEvent($user, $event)
            {
                return true;
            }
        };
        $controller->request = new class {
            public function is($type)
            {
                return $type === 'ajax';
            }
        };
        $controller->groupAttributesIntoObject(1, 5, $selection);
        return array_map(function ($reference) {
            $reference = $reference['ObjectReference'];
            return [(int)$reference['id'], $reference['object_name'] ?? null, $reference['attribute_name'] ?? null];
        }, array_values($controller->viewVars['object_references']));
    }

    public static function attributes(): array
    {
        return self::ATTRIBUTES;
    }

    public static function references(): array
    {
        return self::REFERENCES;
    }

    public static function visibleObjects(): array
    {
        return self::VISIBLE_OBJECTS;
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAnotherEventsAttributeIsNotListed(): void
    {
        $listed = $this->droppedReferences('[10,11,99]');
        $this->assertNotContains(4, array_column($listed, 0));
        $this->assertStringNotContainsString('secret-99', json_encode($listed));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAReferenceFromAnObjectTheUserCannotSeeIsLeftOut(): void
    {
        $listed = $this->droppedReferences('[10]');
        $this->assertNotContains(2, array_column($listed, 0));
        $this->assertStringNotContainsString('hidden-object', json_encode($listed));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAnObjectReferenceIsNotTakenForAnAttributeReference(): void
    {
        $listed = $this->droppedReferences('[10,11]');
        $this->assertNotContains(3, array_column($listed, 0));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testOnlyTheOwnReferenceIsListedWithItsLabels(): void
    {
        $this->assertSame(
            [[1, 'own-object', 'Network activity/ip-dst: "10.0.0.10"']],
            $this->droppedReferences('[10,11,99]')
        );
    }
}

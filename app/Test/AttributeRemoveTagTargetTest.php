<?php

use PHPUnit\Framework\TestCase;

/**
 * attributes/removeTag authorises one attribute and must remove the tag from
 * that attribute only, never from an id taken from elsewhere in the request.
 *
 * Loads the real AttributesController under minimal stubs, one process per
 * test. Attribute 5 is the user's; attribute 9 is another organisation's and
 * hidden. Both carry tag 7 (links 50 and 90). Lookups mirror MySQL: a
 * digit-led string matches the row of its leading integer.
 */
class AttributeRemoveTagTargetTest extends TestCase
{
    const OWN_UUID = '5c1e2d3c-4b5a-4968-8776-a5b4c3d2e1f5';
    const CAST_UUID = '00000005-1111-4222-8333-944455556666';

    private function removeTag($routeId, array $body = [])
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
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
        if (!class_exists('CakeResponse', false)) {
            eval('class CakeResponse { public $body; public function __construct(array $o = []) { $this->body = $o["body"] ?? null; } }');
        }
        if (!class_exists('Validation', false)) {
            eval('class Validation {
                public static function uuid($v) {
                    return is_string($v) && (bool)preg_match("/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i", $v);
                }
            }');
        }
        if (!class_exists('ClassRegistry', false)) {
            eval('class ClassRegistry {
                public static $logged = [];
                public static function init($name) { return new class { public function createLogEntry(...$a) { ClassRegistry::$logged[] = $a[3]; } }; }
            }');
        }
        if (!function_exists('__')) {
            eval('function __($s, ...$args) { return vsprintf($s, $args); }');
        }
        require_once __DIR__ . '/../Lib/Tools/RequestRearrangeTool.php';
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/AttributesController.php';

        $matches = function ($condition, $id) {
            foreach ((array)$condition as $value) {
                if (is_scalar($value) && (int)$value === $id) {
                    return true;
                }
            }
            return false;
        };
        $model = new class($matches) {
            public $AttributeTag;
            public $Event;
            public $touched = [];
            private $matches;

            public function __construct($matches)
            {
                $this->matches = $matches;
                $this->Event = new class {
                    public function insertLock(...$a)
                    {
                    }
                };
                $this->AttributeTag = new class($matches) {
                    public $deleted = [];
                    public $Tag;
                    private $matches;
                    private $rows = [50 => [5, 7], 90 => [9, 7]];

                    public function __construct($matches)
                    {
                        $this->matches = $matches;
                        $this->Tag = new class {
                            public function find($type, $options)
                            {
                                return ['Tag' => ['id' => 7, 'name' => 'tlp:amber']];
                            }
                        };
                    }

                    public function find($type, $options)
                    {
                        $c = $options['conditions'];
                        foreach ($this->rows as $id => [$attributeId, $tagId]) {
                            if (($this->matches)($c['attribute_id'], $attributeId) && (int)$c['tag_id'] === $tagId) {
                                return ['AttributeTag' => ['id' => $id, 'attribute_id' => $attributeId, 'tag_id' => $tagId, 'local' => false]];
                            }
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

            // Only attribute 5 is visible to the user.
            public function fetchAttributeSimple($user, array $options)
            {
                $c = $options['conditions'];
                $visible = isset($c['Attribute.uuid'])
                    ? $c['Attribute.uuid'] === AttributeRemoveTagTargetTest::OWN_UUID
                    : ($this->matches)($c['Attribute.id'], 5);
                if (!$visible) {
                    return [];
                }
                return [
                    'Attribute' => ['id' => '5', 'deleted' => false, 'event_id' => '1', 'object_id' => '0'],
                    'Event' => ['orgc_id' => '1', 'user_id' => '1'],
                ];
            }

            public function touch($attribute)
            {
                $this->touched[] = (int)$attribute['Attribute']['id'];
            }
        };

        $controller = (new ReflectionClass('AttributesController'))->newInstanceWithoutConstructor();
        $controller->MispAttribute = $model;
        $controller->Auth = new class {
            public function user($key = null)
            {
                return ['id' => 1, 'org_id' => 1, 'Role' => ['perm_site_admin' => false, 'perm_tagger' => true]];
            }
        };
        $controller->ACL = new class {
            public function canModifyTag($user, $attribute, $local)
            {
                return (int)$attribute['Event']['orgc_id'] === 1;
            }
        };
        $controller->IndexFilter = new class {
            public function isRest()
            {
                return true;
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
        $response = null;
        try {
            $response = $controller->removeTag($routeId, 7);
        } catch (NotFoundException $e) {
            $response = 'not found';
        }
        return [$response, $model->AttributeTag->deleted, $model->touched, ClassRegistry::$logged];
    }

    public static function foreignTargets(): array
    {
        return [
            'digit-led route, foreign body id' => ['5x', ['Attribute' => ['Attribute' => ['id' => 9]]]],
            'digit-led uuid route, foreign body id' => [self::CAST_UUID, ['Attribute' => ['Attribute' => ['id' => 9]]]],
            'listed own id, foreign body id' => [false, ['Attribute' => ['attribute' => [5], 'tag' => 7, 'Attribute' => ['id' => 9]]]],
        ];
    }

    /**
     * @dataProvider foreignTargets
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAnotherAttributesTagIsNeverRemoved($routeId, array $body): void
    {
        [, $deleted] = $this->removeTag($routeId, $body);
        $this->assertNotContains(90, $deleted);
    }

    public static function ownTargets(): array
    {
        return [
            'numeric route' => ['5', []],
            'numeric route, foreign body id ignored' => ['5', ['Attribute' => ['Attribute' => ['id' => 9]]]],
            'body id' => [false, ['attribute' => '5', 'tag' => 7]],
            'own uuid route' => [self::OWN_UUID, []],
        ];
    }

    /**
     * @dataProvider ownTargets
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testTheAuthorisedAttributesTagIsRemoved($routeId, array $body): void
    {
        [, $deleted, $touched, $logged] = $this->removeTag($routeId, $body);
        $this->assertSame([50], $deleted);
        $this->assertSame([5], $touched);
        $this->assertSame([5], array_map('intval', $logged));
    }
}

<?php
/**
 * Event::processModuleResultsData(): module results only attach attributes
 * and references to objects of the event they are saved into, whatever
 * object ids the client or the module sends.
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
if (!class_exists('AppModel', false)) {
    class AppModel
    {
    }
}

require_once __DIR__ . '/../Model/Event.php';

/** Matches the plain equality conditions the sink sends against fixed rows. */
function moduleResultForeignObjectMatch(array $rows, array $conditions)
{
    $found = [];
    foreach ($rows as $row) {
        foreach ($conditions as $field => $value) {
            $field = explode('.', $field);
            if (count($field) !== 2 || !array_key_exists($field[1], $row) || $row[$field[1]] != $value) {
                continue 2;
            }
        }
        $found[] = $row;
    }
    return $found;
}

class ModuleResultForeignObjectTestAttribute
{
    public $alias = 'Attribute';
    public $id;
    public $validationErrors = [];
    public $saved = [];
    public $rows = [];

    public function create()
    {
        $this->id = null;
    }

    public function save($data, $options = [])
    {
        $this->id = 1000 + count($this->saved);
        $this->saved[] = $data;
        return ['Attribute' => $data];
    }

    public function find($type, $options = [])
    {
        return $type === 'all' ? $this->rows : [];
    }

    public function massageValue($type, $value)
    {
        return $value;
    }

    public function logDropped()
    {
    }
}

class ModuleResultForeignObjectTestReference
{
    public $validationErrors = [];
    public $saved = [];

    public function hasAny($conditions)
    {
        return false;
    }

    public function find($type, $options = [])
    {
        return [];
    }

    public function getReferencedInfo($uuid, $event, $strict, $user)
    {
        return [500, $uuid, 0];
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

class ModuleResultForeignObjectTestObject
{
    public $alias = 'Object';
    public $id;
    public $validationErrors = [];
    public $saved = [];
    public $rows = [
        ['id' => 10, 'event_id' => 1, 'name' => 'domain-ip', 'uuid' => 'own-object', 'deleted' => 0,
            'distribution' => 0, 'sharing_group_id' => 0],
        ['id' => 20, 'event_id' => 2, 'name' => 'domain-ip', 'uuid' => 'foreign-object', 'deleted' => 0,
            'distribution' => 0, 'sharing_group_id' => 0],
    ];
    public $Attribute;
    public $ObjectReference;

    public function create()
    {
        $this->id = null;
    }

    public function save($data)
    {
        $this->id = 100 + count($this->saved);
        $this->saved[] = $data;
        return ['Object' => $data];
    }

    public function find($type, $options = [])
    {
        $found = moduleResultForeignObjectMatch($this->rows, $options['conditions']);
        return $found ? ['Object' => $found[0]] : [];
    }

    public function hasAny($conditions)
    {
        return !empty(moduleResultForeignObjectMatch($this->rows, $conditions));
    }
}

class ModuleResultForeignObjectTestSharingGroup
{
    public function restrictElementToUsableGroup($user, $element)
    {
        return $element;
    }
}

class ModuleResultForeignObjectTestEvent extends Event
{
    public $Attribute;
    public $Object;
    public $SharingGroup;

    public function __construct()
    {
        $this->Attribute = new ModuleResultForeignObjectTestAttribute();
        $this->Object = new ModuleResultForeignObjectTestObject();
        $this->Object->Attribute = $this->Attribute;
        $this->Object->ObjectReference = new ModuleResultForeignObjectTestReference();
        $this->SharingGroup = new ModuleResultForeignObjectTestSharingGroup();
    }

    public function find($type = 'first', $query = [])
    {
        return ['Event' => ['id' => 1, 'orgc_id' => 1, 'org_id' => 1]];
    }

    public function unpublishEvent($eventOrEventId, $proposalLock = false, $timestamp = null)
    {
        return true;
    }
}

class ModuleResultForeignObjectTest extends TestCase
{
    const USER = ['id' => 1, 'org_id' => 1, 'Role' => ['perm_site_admin' => 0]];

    /** @var ModuleResultForeignObjectTestEvent */
    private $event;

    protected function setUp(): void
    {
        $this->event = new ModuleResultForeignObjectTestEvent();
    }

    private function process(array $resolved)
    {
        return $this->event->processModuleResultsData(self::USER, $resolved, 1, '', false, false, true);
    }

    private static function resultAttribute(array $fields = [])
    {
        return $fields + [
            'type' => 'ip-dst', 'category' => 'Network activity', 'value' => '198.51.100.7',
            'object_relation' => 'ip', 'distribution' => 0, 'uuid' => 'new-attribute',
        ];
    }

    private static function resultObject(array $fields = [])
    {
        return $fields + [
            'name' => 'domain-ip', 'uuid' => 'new-object', 'distribution' => 0,
            'Attribute' => [self::resultAttribute()],
            'ObjectReference' => [[
                'object_uuid' => 'new-object', 'referenced_uuid' => 'referenced', 'relationship_type' => 'related-to',
            ]],
        ];
    }

    private function savedObjectIds()
    {
        return array_column($this->event->Attribute->saved, 'object_id');
    }

    private function referenceObjectIds()
    {
        return array_column($this->event->Object->ObjectReference->saved, 'object_id');
    }

    public static function foreignOrMalformedObjectIds()
    {
        return [
            'object of another event' => [20],
            'as a string' => ['20'],
            'float next to an own object' => [10.5],
            'digits with a suffix' => ['10abc'],
            'missing object' => [99],
        ];
    }

    /** @dataProvider foreignOrMalformedObjectIds */
    public function testTopLevelAttributeDropsAnObjectIdOutsideTheEvent($objectId)
    {
        $this->process(['Attribute' => [self::resultAttribute(['object_id' => $objectId])]]);
        $this->assertCount(1, $this->event->Attribute->saved);
        $saved = $this->event->Attribute->saved[0];
        $this->assertSame(0, $saved['object_id']);
        $this->assertNull($saved['object_relation']);
        $this->assertSame(1, $saved['event_id']);
    }

    public function testTopLevelAttributeKeepsAnObjectOfTheEvent()
    {
        $this->process(['Attribute' => [self::resultAttribute(['object_id' => '10'])]]);
        $this->assertSame([10], array_map('intval', $this->savedObjectIds()));
    }

    /** @dataProvider foreignOrMalformedObjectIds */
    public function testInitialObjectOutsideTheEventIsNotEnriched($objectId)
    {
        $this->process([
            'initialObject' => ['Object' => ['id' => $objectId, 'name' => 'domain-ip', 'uuid' => 'claimed']],
            'Object' => [self::resultObject(['id' => $objectId])],
        ]);
        $this->assertNotEmpty($this->event->Attribute->saved);
        foreach (array_merge($this->savedObjectIds(), $this->referenceObjectIds()) as $savedId) {
            $this->assertNotContains((int)$savedId, [10, 20], 'only the newly created object');
        }
        $this->assertCount(1, $this->event->Object->saved, 'the result becomes an object of its own');
        $this->assertSame(1, $this->event->Object->saved[0]['event_id']);
    }

    public function testInitialObjectOfTheEventIsEnriched()
    {
        $this->process([
            'initialObject' => ['Object' => ['id' => 10, 'name' => 'domain-ip', 'uuid' => 'claimed']],
            'Object' => [self::resultObject(['id' => 10])],
        ]);
        $this->assertSame([10], $this->savedObjectIds());
        $this->assertSame([10], $this->referenceObjectIds());
        $this->assertSame([], $this->event->Object->saved, 'no new object');
    }

    public function testInitialObjectComesFromTheDatabaseNotTheRequest()
    {
        $this->process([
            'initialObject' => ['Object' => ['id' => 10, 'name' => 'domain-ip', 'uuid' => 'claimed'],
                'Attribute' => [['object_relation' => 'ip', 'value' => '198.51.100.7']]],
            'Object' => [self::resultObject(['id' => 10])],
        ]);
        $this->assertSame([10], $this->savedObjectIds(), 'request-side attributes do not suppress a new one');
        $this->assertSame('own-object', $this->event->Object->ObjectReference->saved[0]['object_uuid']);
    }

    public function testAttributeRowPointingOutsideTheEventDoesNotSteerAnObject()
    {
        $this->event->Attribute->rows = [['Attribute' => ['object_id' => 20]]];
        $this->process(['Object' => [self::resultObject()]]);
        $this->assertNotContains(20, array_map('intval', $this->referenceObjectIds()));
        $this->assertNotContains(20, array_map('intval', $this->savedObjectIds()));
        $this->assertCount(1, $this->event->Object->saved);
    }

    public function testAttributeRowOfAnObjectInTheEventStillMatches()
    {
        $this->event->Attribute->rows = [['Attribute' => ['object_id' => 10]]];
        $this->process(['Object' => [self::resultObject()]]);
        $this->assertSame([], $this->event->Object->saved, 'matched the existing object');
        $this->assertSame([10], array_map('intval', $this->referenceObjectIds()));
    }
}

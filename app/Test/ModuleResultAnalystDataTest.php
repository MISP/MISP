<?php
/**
 * Event::processModuleResultsData(): notes, opinions and relationships a
 * module attaches to a new attribute or object are saved with it.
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

class ModuleResultAnalystDataTestModel
{
    public $alias;
    public $id;
    public $validationErrors = [];
    public $refuse = false;
    public $ObjectReference;

    public function __construct($alias)
    {
        $this->alias = $alias;
    }

    public function create()
    {
        $this->id = null;
    }

    public function save($data, $options = [])
    {
        $this->id = 7;
        return $this->refuse ? false : [$this->alias => $data];
    }

    public function field($name, $conditions = [])
    {
        return $conditions === [$this->alias . '.id' => 7] ? 'saved-' . strtolower($this->alias) : false;
    }

    public function find($type, $options = [])
    {
        return [];
    }

    public function hasAny($conditions)
    {
        return false;
    }

    public function defaultDistribution()
    {
        return 5;
    }

    public function massageValue($type, $value)
    {
        return $value;
    }

    public function logDropped()
    {
    }
}

class ModuleResultAnalystDataTestSharingGroup
{
    public function restrictElementToUsableGroup($user, $element)
    {
        return $element;
    }
}

class ModuleResultAnalystDataTestEvent extends Event
{
    public $Attribute;
    public $Object;
    public $SharingGroup;
    public $captured = [];

    public function __construct()
    {
        $this->Attribute = new ModuleResultAnalystDataTestModel('Attribute');
        $this->Object = new ModuleResultAnalystDataTestModel('Object');
        $this->Object->Attribute = $this->Attribute;
        $this->SharingGroup = new ModuleResultAnalystDataTestSharingGroup();
    }

    public function find($type = 'first', $query = [])
    {
        return ['Event' => ['id' => 1, 'distribution' => 0, 'sharing_group_id' => 0]];
    }

    public function unpublishEvent($eventOrEventId, $proposalLock = false, $timestamp = null)
    {
        return true;
    }

    public function captureAnalystData($user, $data, $parentObjectType, $parentObjectUUID)
    {
        $this->captured[] = [$data, $parentObjectType, $parentObjectUUID];
    }
}

class ModuleResultAnalystDataTest extends TestCase
{
    private const NOTE = ['id' => 3, 'uuid' => 'note', 'note' => 'Why', 'object_type' => 'Event', 'object_uuid' => 'elsewhere'];

    private function process(array $result, array $role = ['perm_analyst_data' => true], $refuse = false)
    {
        $event = new ModuleResultAnalystDataTestEvent();
        $event->Object->refuse = $event->Attribute->refuse = $refuse;
        $event->processModuleResultsData(['Role' => $role], $result, 1, '', false, false, true);
        return $event->captured;
    }

    private function object(array $analystData)
    {
        return ['Object' => [['uuid' => 'sent', 'name' => 'url'] + $analystData]];
    }

    public function testNoteOfANewObjectIsSavedOnThatObject()
    {
        $expected = ['object_type' => 'Object', 'object_uuid' => 'saved-object', 'uuid' => 'note', 'note' => 'Why'];
        $this->assertSame([[['Note' => [$expected]], 'Object', 'saved-object']], $this->process($this->object(['Note' => [self::NOTE]])));
    }

    public function testOpinionAndRelationshipAreSavedToo()
    {
        $captured = $this->process($this->object(['Opinion' => [['opinion' => 50]], 'Relationship' => [['relationship_type' => 'related-to']]]));
        $this->assertSame(['Opinion', 'Relationship'], array_keys($captured[0][0]));
    }

    public function testNoteOfANewAttributeIsSavedOnThatAttribute()
    {
        $captured = $this->process(['Attribute' => [['uuid' => 'sent', 'type' => 'url', 'value' => 'x', 'Note' => [self::NOTE]]]]);
        $this->assertCount(1, $captured);
        $this->assertSame('saved-attribute', $captured[0][0]['Note'][0]['object_uuid']);
    }

    public function testNothingIsSavedWithoutThePermission()
    {
        $this->assertSame([], $this->process($this->object(['Note' => [self::NOTE]]), ['perm_add' => true]));
    }

    public function testNothingIsSavedForARefusedObject()
    {
        $this->assertSame([], $this->process($this->object(['Note' => [self::NOTE]]), ['perm_analyst_data' => true], true));
    }

    public function testResultsWithoutAnalystDataAreUnchanged()
    {
        $this->assertSame([], $this->process($this->object([])));
        $this->assertSame([], $this->process($this->object(['Note' => 'text'])));
    }
}

<?php
/**
 * Event::captureAnalystData: which target a nested note, opinion or
 * relationship ends up with when its payload leaves the target out.
 *
 * Pure PHPUnit, no CakePHP bootstrap, no DB (the app/Test convention).
 */

require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

if (!defined('APP')) {
    define('APP', __DIR__ . '/../');
}
if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package)
        {
        }

        public static function import($type = null, $name = null, $parent = true)
        {
        }
    }
}
if (!class_exists('AppModel', false)) {
    class AppModel
    {
    }
}
// Same contract as the other stubs: init() never returns null
if (!class_exists('ClassRegistry', false)) {
    class ClassRegistry
    {
        public static $instances = array();

        public static function init($name)
        {
            if (!isset(self::$instances[$name])) {
                self::$instances[$name] = new EventCaptureFallbackModel();
            }
            return self::$instances[$name];
        }

        public static function reset()
        {
            self::$instances = array();
        }
    }
}
if (!class_exists('EventCaptureFallbackModel', false)) {
    class EventCaptureFallbackModel
    {
        public $responses = array();

        public function find($type, $opts = array())
        {
            return empty($this->responses) ? array() : array_shift($this->responses);
        }
    }
}

require_once __DIR__ . '/../Model/Event.php';
require_once __DIR__ . '/../Lib/Tools/JsonTool.php';
require_once __DIR__ . '/../Lib/Tools/JSONConverterTool.php';
require_once __DIR__ . '/../Lib/Tools/AnalystDataClosureTool.php';

class EventCaptureAnalystDataProbe extends Event
{
    public $Note;
    public $Opinion;
    public $Relationship;
}

class EventCaptureAnalystDataRecorder
{
    const ANALYST_DATA_TYPES = ['Note', 'Opinion', 'Relationship'];

    public $type;
    public $captured = [];
    public $rows = [];
    public $requests = [];

    public function __construct($type)
    {
        $this->type = $type;
    }

    public function fetchForExport(array $user, array $uuids): array
    {
        $this->requests[] = [$user, $uuids];
        $result = [];
        foreach ($this->rows as $row) {
            if (in_array($row['object_uuid'], $uuids, true)) {
                $result[$row['object_uuid']][$this->type][] = $row;
            }
        }
        return $result;
    }

    public function captureAnalystData($user, $analystData)
    {
        $this->captured[] = $analystData;
        return [];
    }
}

class EventCaptureAnalystDataTest extends TestCase
{
    const PARENT_UUID = '28635464-d6d0-499a-8467-47a06c447d63';

    const OTHER_UUID = 'bdfc376c-be54-44be-bc54-53cb08832a65';

    /** @var EventCaptureAnalystDataRecorder[] */
    private $recorders = [];

    /** @var array */
    private $saved = [];

    protected function setUp(): void
    {
        foreach (EventCaptureAnalystDataRecorder::ANALYST_DATA_TYPES as $type) {
            $this->saved[$type] = ClassRegistry::$instances[$type] ?? null;
            $this->recorders[$type] = new EventCaptureAnalystDataRecorder($type);
            ClassRegistry::$instances[$type] = $this->recorders[$type];
        }
    }

    protected function tearDown(): void
    {
        foreach ($this->saved as $type => $instance) {
            if ($instance === null) {
                unset(ClassRegistry::$instances[$type]);
            } else {
                ClassRegistry::$instances[$type] = $instance;
            }
        }
    }

    private function capture(array $note)
    {
        $event = new EventCaptureAnalystDataProbe();
        $event->captureAnalystData(['id' => 1], ['Note' => [$note]], 'Attribute', self::PARENT_UUID);
        $this->assertCount(1, $this->recorders['Note']->captured);
        return $this->recorders['Note']->captured[0];
    }

    public function testNoTargetTakesTheParent()
    {
        $row = $this->capture(['note' => 'x']);
        $this->assertSame('Attribute', $row['object_type']);
        $this->assertSame(self::PARENT_UUID, $row['object_uuid']);
    }

    public function testParentTypeWithoutUuidTakesTheParentUuid()
    {
        $row = $this->capture(['note' => 'x', 'object_type' => 'Attribute']);
        $this->assertSame(self::PARENT_UUID, $row['object_uuid']);
    }

    public function testOtherTypeWithoutUuidIsNotPairedWithTheParentUuid()
    {
        $row = $this->capture(['note' => 'x', 'object_type' => 'Event', 'object_uuid' => '']);
        $this->assertSame('Event', $row['object_type']);
        $this->assertSame('', $row['object_uuid']);

        $this->recorders['Note']->captured = [];
        $row = $this->capture(['note' => 'x', 'object_type' => 'Event']);
        $this->assertArrayNotHasKey('object_uuid', $row);
    }

    public function testValueTargetKeepsItsHashAndTakesNoUuid()
    {
        $hash = hash('sha256', 'evil.example');
        $row = $this->capture(['note' => 'x', 'object_type' => 'AttributeValue', 'object_sha256' => $hash]);
        $this->assertSame('AttributeValue', $row['object_type']);
        $this->assertSame($hash, $row['object_sha256']);
        $this->assertArrayNotHasKey('object_uuid', $row);
    }

    public function testGivenTargetIsKept()
    {
        $row = $this->capture(['note' => 'x', 'object_type' => 'Event', 'object_uuid' => self::OTHER_UUID]);
        $this->assertSame('Event', $row['object_type']);
        $this->assertSame(self::OTHER_UUID, $row['object_uuid']);
    }

    public function testJsonRoundTripKeepsTheCorrectionAndItsSources(): void
    {
        $event = [
            'Event' => ['uuid' => self::PARENT_UUID],
            'Attribute' => [['uuid' => 'capture'], ['uuid' => 'report']],
            'Note' => [
                ['uuid' => 'first', 'note' => 'Two independent observations'],
                ['uuid' => 'revision', 'note' => 'One shared observation'],
            ],
            'Opinion' => [['object_type' => 'Note', 'object_uuid' => 'first', 'opinion' => 15]],
        ];
        $links = [
            $this->link('earlier', 'Note', 'first', 'supersedes'),
            $this->link('a', 'Attribute', 'capture'),
            $this->link('b', 'Attribute', 'report'),
        ];
        $event['Attribute'][0]['RelationshipInbound'] = [$links[1]];
        $this->recorders['Relationship']->rows = $links;
        $model = new EventCaptureAnalystDataProbe();
        $model->attachAnalystDataClosure(['id' => 8], $event);
        $model->attachAnalystDataClosure(['id' => 8], $event);
        $payload = JSONConverterTool::convert($event, false, true)['Event'];
        $this->assertSame($links, $payload['Relationship']);
        $model->captureAnalystData(['id' => 1], $payload, 'Event', self::PARENT_UUID);
        $this->assertCount(2, $this->recorders['Note']->captured);
        $this->assertSame('first', $this->recorders['Opinion']->captured[0]['object_uuid']);
        $this->assertCount(3, $this->recorders['Relationship']->captured);
        foreach ($links as $i => $link) {
            $this->assertSame($link + ['note_type_name' => 'Relationship'], $this->recorders['Relationship']->captured[$i]);
        }
    }

    public static function analystDataOnAnalystData(): array
    {
        $cases = [];
        foreach (EventCaptureAnalystDataRecorder::ANALYST_DATA_TYPES as $parent) {
            foreach (EventCaptureAnalystDataRecorder::ANALYST_DATA_TYPES as $child) {
                $cases["$child on $parent"] = [$parent, $child];
            }
        }
        return $cases;
    }

    /** @dataProvider analystDataOnAnalystData */
    public function testEveryTypeOnEveryTypeRoundTrips(string $parentType, string $childType): void
    {
        $fields = [
            'Note' => ['note' => 'x'],
            'Opinion' => ['opinion' => 50],
            'Relationship' => [
                'relationship_type' => 'supports', 'related_object_type' => 'Attribute', 'related_object_uuid' => self::OTHER_UUID,
            ],
        ];
        $event = ['Event' => ['uuid' => self::PARENT_UUID]];
        $event[$parentType][] = ['uuid' => 'parent', 'object_type' => 'Event', 'object_uuid' => self::PARENT_UUID] + $fields[$parentType];
        $child = ['uuid' => 'child', 'object_type' => $parentType, 'object_uuid' => 'parent'] + $fields[$childType];
        $this->recorders[$childType]->rows = [$child];
        $model = new EventCaptureAnalystDataProbe();
        $model->attachAnalystDataClosure(['id' => 8], $event);
        $payload = JsonTool::decode(JSONConverterTool::convert($event))['Event'];
        $model->captureAnalystData(['id' => 1], $payload, 'Event', self::PARENT_UUID);
        $captured = array_column($this->recorders[$childType]->captured, null, 'uuid');
        $this->assertSame($child + ['note_type_name' => $childType], $captured['child']);
    }

    private function link($uuid, $type, $target, $verb = 'supported-by'): array
    {
        return [
            'uuid' => $uuid, 'object_type' => 'Note', 'object_uuid' => 'revision',
            'relationship_type' => $verb, 'related_object_type' => $type, 'related_object_uuid' => $target,
        ];
    }

    public function testLinksKeepTheirTargetsAndGoBesideTheirRecord(): void
    {
        $reader = ['id' => 17];
        $event = [
            'Event' => ['uuid' => self::PARENT_UUID],
            'EventReport' => [['uuid' => 'report', 'Note' => [['uuid' => 'revision']]]],
            'Relationship' => [['uuid' => 'original']],
            'RelationshipInbound' => [['uuid' => 'inbound', 'related_object' => ['Note' => ['uuid' => 'external']]]],
        ];
        $links = [$this->link('elsewhere', 'Attribute', self::OTHER_UUID), $this->link('cluster', 'GalaxyCluster', 'cluster')];
        $this->recorders['Relationship']->rows = $links;
        $model = new EventCaptureAnalystDataProbe();
        $model->attachAnalystDataClosure($reader, $event);
        $this->assertSame($links, $event['EventReport'][0]['Relationship']);
        $this->assertSame([['uuid' => 'original']], $event['Relationship']);
        $this->assertSame('inbound', $event['RelationshipInbound'][0]['uuid']);
        foreach ($this->recorders as $recorder) {
            // Parents only: no target is ever looked up
            $this->assertSame([[$reader, ['original', 'revision']], [$reader, ['elsewhere', 'cluster']]], $recorder->requests);
        }
    }

    public function testEachTypeIsFetchedInBatchesAndOnlyWhenThereIsAnalystData(): void
    {
        $event = ['Event' => ['uuid' => self::PARENT_UUID], 'Attribute' => [['uuid' => 'plain']]];
        $model = new EventCaptureAnalystDataProbe();
        $model->attachAnalystDataClosure(['id' => 1], $event);
        foreach ($this->recorders as $recorder) {
            $this->assertSame([], $recorder->requests);
        }
        for ($i = 0; $i < 999; $i++) {
            $event['Note'][] = ['uuid' => 'note-' . $i];
        }
        $event['Note'][0]['Opinion'] = [['uuid' => 'reply']];
        $event['Opinion'] = [['uuid' => 'last']];
        $model->attachAnalystDataClosure(['id' => 1], $event);
        foreach ($this->recorders as $recorder) {
            $this->assertCount(2, $recorder->requests);
            $this->assertCount(1000, $recorder->requests[0][1]);
            $this->assertSame('reply', $recorder->requests[0][1][1]);
            $this->assertSame(['last'], $recorder->requests[1][1]);
        }
        $this->assertArrayNotHasKey('Relationship', $event);
    }

    public function testEveryAnalystDataTypeIsRouted()
    {
        $event = new EventCaptureAnalystDataProbe();
        $event->captureAnalystData(['id' => 1], [
            'Opinion' => [['opinion' => 80]],
            'Relationship' => [['relationship_type' => 'related-to', 'object_type' => 'Event']],
        ], 'Attribute', self::PARENT_UUID);
        $this->assertSame(self::PARENT_UUID, $this->recorders['Opinion']->captured[0]['object_uuid']);
        $this->assertSame('Opinion', $this->recorders['Opinion']->captured[0]['note_type_name']);
        $this->assertArrayNotHasKey('object_uuid', $this->recorders['Relationship']->captured[0]);
    }
}

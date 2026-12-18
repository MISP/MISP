<?php
/**
 * MispObject::editObject(): an object edited into a sharing group is saved
 * with the group that was checked, whether the edit names it by id, sends the
 * group itself or leaves the distribution to the stored object.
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

require_once __DIR__ . '/../Model/MispObject.php';

class ObjectEditSharingGroupTestSharingGroup
{
    const USABLE = 5;
    const FOREIGN = 6;
    const USABLE_UUID = '5c0e7a1e-0000-4000-8000-000000000005';
    const SENT = 7;
    const SENT_UUID = '5c0e7a1e-0000-4000-8000-000000000007';

    /** @var array what captureSG() was given, per call */
    public $captured = [];

    public function captureSG($sg, $user, $server = false, $createLocal = false)
    {
        $this->captured[] = $sg;
        return ($sg['uuid'] ?? null) === self::SENT_UUID ? self::SENT : false;
    }

    /** As the real one: an id or the uuid of a group the user may use */
    public function checkIfAuthorised($user, $id)
    {
        $usable = [self::USABLE, (string)self::USABLE, self::USABLE_UUID];
        return in_array($id, $usable, true);
    }

    /** As the real one: a positive integer or digit string only */
    public function authorisedIdFromInput(array $user, $id)
    {
        if (is_string($id) && ctype_digit($id)) {
            $id = (int)$id;
        }
        return $id === self::USABLE ? $id : false;
    }
}

class ObjectEditSharingGroupTestEvent
{
    public function captureAnalystData($user, $data, $type, $uuid)
    {
    }
}

class ObjectEditSharingGroupTestLog
{
    public $entries = [];

    public function createLogEntry(
        $user,
        $action,
        $model,
        $modelId = 0,
        $title = '',
        $change = null
    ) {
        $this->entries[] = $title;
    }
}

class ObjectEditSharingGroupTestObject extends MispObject
{
    const UUID = '5c0e7a1e-0000-4000-8000-0000000000aa';

    public $SharingGroup;
    public $Event;
    public $validationErrors = [];
    public $log;
    /** @var array|null the stored object row */
    public $stored;
    public $saved = [];
    public $created = [];

    public function __construct()
    {
        $this->SharingGroup = new ObjectEditSharingGroupTestSharingGroup();
        $this->Event = new ObjectEditSharingGroupTestEvent();
        $this->log = new ObjectEditSharingGroupTestLog();
    }

    public function loadLog()
    {
        return $this->log;
    }

    public function find($type = 'first', $query = [])
    {
        return $this->stored === null ? [] : ['Object' => $this->stored];
    }

    public function save($data = null, $validate = true, $fieldList = [])
    {
        $this->saved[] = $data;
        return ['Object' => $data];
    }

    public function captureObject(
        $object,
        $eventId,
        $user,
        $unpublish = true,
        $breakOnDuplicate = false,
        $parentEvent = false
    ) {
        $this->created[] = $object;
        return true;
    }
}

class ObjectEditSharingGroupTest extends TestCase
{
    const USER = [
        'id' => 3, 'org_id' => 2,
        'Role' => ['perm_site_admin' => 0, 'perm_sharing_group' => 1],
    ];
    const EVENT = ['Event' => ['id' => 1]];
    const USABLE = ObjectEditSharingGroupTestSharingGroup::USABLE;
    const SENT = ObjectEditSharingGroupTestSharingGroup::SENT;
    const SENT_GROUP = [
        'uuid' => ObjectEditSharingGroupTestSharingGroup::SENT_UUID,
        'name' => 'sent',
    ];

    /** @var ObjectEditSharingGroupTestObject */
    private $object;

    protected function setUp(): void
    {
        $this->object = new ObjectEditSharingGroupTestObject();
        $this->object->stored = [
            'id' => 10, 'event_id' => 1,
            'uuid' => ObjectEditSharingGroupTestObject::UUID,
            'name' => 'domain-ip', 'meta-category' => 'network',
            'description' => 'd', 'template_uuid' => 't',
            'template_version' => 1, 'comment' => '', 'deleted' => 0,
            'timestamp' => 100, 'distribution' => 4,
            'sharing_group_id' => self::USABLE,
        ];
    }

    private function edit(array $fields)
    {
        $object = $fields + [
            'uuid' => ObjectEditSharingGroupTestObject::UUID,
            'timestamp' => 200,
        ];
        return $this->object->editObject(
            $object,
            self::EVENT,
            self::USER,
            false
        );
    }

    private function savedSharingGroupId()
    {
        $this->assertCount(1, $this->object->saved);
        return $this->object->saved[0]['sharing_group_id'];
    }

    private function captured()
    {
        return $this->object->SharingGroup->captured;
    }

    private function assertDropped($result)
    {
        $this->assertSame('Invalid sharing group choice.', $result);
        $this->assertSame([], $this->object->saved);
        $this->assertNotEmpty($this->object->log->entries);
    }

    public static function usableIds()
    {
        return ['int' => [5], 'digit string' => ['5']];
    }

    /** @dataProvider usableIds */
    public function testSharingGroupIdIsSavedAsChecked($id)
    {
        $result = $this->edit(['distribution' => 4, 'sharing_group_id' => $id]);
        $this->assertTrue($result);
        $this->assertSame(self::USABLE, $this->savedSharingGroupId());
        $this->assertSame([], $this->captured());
    }

    public static function unusableIds()
    {
        return [
            'foreign' => [ObjectEditSharingGroupTestSharingGroup::FOREIGN],
            'uuid' => [ObjectEditSharingGroupTestSharingGroup::USABLE_UUID],
            'float' => [5.5],
        ];
    }

    /** @dataProvider unusableIds */
    public function testUnusableSharingGroupIdDropsTheEdit($id)
    {
        $result = $this->edit(['distribution' => 4, 'sharing_group_id' => $id]);
        $this->assertDropped($result);
    }

    public function testSentSharingGroupIsCapturedOnce()
    {
        $result = $this->edit([
            'distribution' => 4,
            'sharing_group_id' => 99,
            'SharingGroup' => self::SENT_GROUP,
        ]);
        $this->assertTrue($result);
        $this->assertSame(self::SENT, $this->savedSharingGroupId());
        $this->assertSame([self::SENT_GROUP], $this->captured());
    }

    public function testStoredSharingGroupIsKeptWithoutDistribution()
    {
        $this->assertTrue($this->edit(['comment' => 'changed']));
        $this->assertSame(self::USABLE, $this->savedSharingGroupId());
        $this->assertSame(4, $this->object->saved[0]['distribution']);
        $this->assertSame([], $this->captured());
    }

    /** @dataProvider unusableIds */
    public function testUnusableIdWithoutDistributionDropsTheEdit($id)
    {
        $this->assertDropped($this->edit(['sharing_group_id' => $id]));
    }

    public function testSentSharingGroupWithoutDistributionIsCaptured()
    {
        $this->assertTrue($this->edit(['SharingGroup' => self::SENT_GROUP]));
        $this->assertSame(self::SENT, $this->savedSharingGroupId());
        $this->assertSame([self::SENT_GROUP], $this->captured());
    }

    public function testNewObjectGetsTheCheckedSharingGroupId()
    {
        $this->object->stored = null;
        $result = $this->edit(['distribution' => 4, 'sharing_group_id' => '5']);
        $this->assertTrue($result);
        $this->assertCount(1, $this->object->created);
        $created = $this->object->created[0];
        $this->assertSame(self::USABLE, $created['sharing_group_id']);
    }

    public function testOtherDistributionsLeaveTheGroupAlone()
    {
        $result = $this->edit(['distribution' => 1, 'sharing_group_id' => 6]);
        $this->assertTrue($result);
        $this->assertCount(1, $this->object->saved);
        $this->assertSame([], $this->captured());
    }
}

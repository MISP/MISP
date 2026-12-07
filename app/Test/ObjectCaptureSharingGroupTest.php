<?php
/**
 * An object keeps its sharing group only when the saving user may use that
 * group: on import, flat or wrapped in an Object block, and on objects/add and
 * objects/edit, where a sync account's group check accepts a SharingGroup
 * uuid sent next to any sharing_group_id.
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
if (!class_exists('Model', false)) {
    class Model
    {
    }
}
if (!class_exists('AppModel', false)) {
    class AppModel extends Model
    {
    }
}
if (!class_exists('Validation', false)) {
    class Validation
    {
        public static function uuid($value)
        {
            return preg_match('/^[0-9a-f-]{36}$/i', (string)$value);
        }
    }
}

require_once __DIR__ . '/../Model/SharingGroup.php';
require_once __DIR__ . '/../Model/MispObject.php';

class ObjectCaptureSharingGroupTestMembers
{
    /** @var array<int, bool> sharing group id => the user's org is a member */
    public $groups = [];

    public function checkIfAuthorised($id, $orgId = null)
    {
        return $orgId !== null && !empty($this->groups[$id]);
    }
}

class ObjectCaptureSharingGroupTestGroups extends SharingGroup
{
    const USABLE = 5;
    const FOREIGN = 6;
    const USABLE_UUID = '5c0e7a1e-0000-4000-8000-000000000005';
    const UNKNOWN_UUID = '5c0e7a1e-0000-4000-8000-000000000099';

    public $SharingGroupServer;
    public $SharingGroupOrg;

    public function __construct()
    {
        $this->SharingGroupServer = new ObjectCaptureSharingGroupTestMembers();
        $this->SharingGroupOrg = new ObjectCaptureSharingGroupTestMembers();
        $this->SharingGroupOrg->groups = [self::USABLE => true];
    }

    public function exists($id = null)
    {
        return in_array($id, [self::USABLE, self::FOREIGN], true);
    }

    public function hasAny($conditions = null)
    {
        return ($conditions['SharingGroup.uuid'] ?? null) === self::USABLE_UUID;
    }

    public function find($type = 'first', $query = [])
    {
        $conditions = $query['conditions'] ?? [];
        if (isset($conditions['SharingGroup.uuid'])) {
            return $conditions['SharingGroup.uuid'] === self::USABLE_UUID
                ? ['SharingGroup' => ['id' => self::USABLE]] : [];
        }
        return ['SharingGroup' => ['org_id' => 99]];
    }
}

class ObjectCaptureSharingGroupTestAttribute
{
    public $captured = [];
    public $saved = [];

    public function captureAttribute(
        $attribute,
        $eventId,
        $user,
        $objectId = 0,
        ...$rest
    ) {
        $this->captured[] = [
            'attribute' => $attribute,
            'object_id' => $objectId,
        ];
        return true;
    }

    public function saveAttributes($attributes, $user)
    {
        $this->saved = array_merge($this->saved, $attributes);
        return true;
    }

    public function primeValues(array $rows, $massaged = false)
    {
        return [];
    }

    public function releaseValues($primed)
    {
    }
}

class ObjectCaptureSharingGroupTestEvent
{
    public $Attribute;

    public function unpublishEvent($eventId)
    {
        return true;
    }

    public function captureAnalystData($user, $data, $type, $uuid)
    {
    }
}

class ObjectCaptureSharingGroupTestObject extends MispObject
{
    public $id;
    public $Event;
    public $Attribute;
    public $SharingGroup;
    /** @var array[] the Object rows handed to save() */
    public $saved = [];

    public function __construct()
    {
        $this->Attribute = new ObjectCaptureSharingGroupTestAttribute();
        $this->Event = new ObjectCaptureSharingGroupTestEvent();
        $this->Event->Attribute = $this->Attribute;
        $this->SharingGroup = new ObjectCaptureSharingGroupTestGroups();
    }

    public function create($data = [], $filterKey = false)
    {
        $this->id = null;
        return [];
    }

    public function save($data = null, $validate = true, $fieldList = [])
    {
        $this->id = 100 + count($this->saved);
        $row = $data['Object'];
        $this->saved[] = $row;
        return ['Object' => $row + ['uuid' => 'saved-object']];
    }
}

class ObjectCaptureSharingGroupTest extends TestCase
{
    const USABLE = ObjectCaptureSharingGroupTestGroups::USABLE;
    const FOREIGN = ObjectCaptureSharingGroupTestGroups::FOREIGN;
    const USABLE_UUID = ObjectCaptureSharingGroupTestGroups::USABLE_UUID;
    const UNKNOWN_UUID = ObjectCaptureSharingGroupTestGroups::UNKNOWN_UUID;
    const USER = ['id' => 3, 'org_id' => 2,
        'Role' => ['perm_site_admin' => false, 'perm_sync' => false]];
    const SYNC_USER = ['id' => 4, 'org_id' => 2,
        'Role' => ['perm_site_admin' => false, 'perm_sync' => true]];

    /** @var ObjectCaptureSharingGroupTestObject */
    private $model;

    protected function setUp(): void
    {
        $this->model = new ObjectCaptureSharingGroupTestObject();
    }

    private static function domainIp(array $fields = [])
    {
        return $fields + [
            'name' => 'domain-ip', 'meta-category' => 'network',
            'description' => 'domain-ip', 'template_version' => 1,
            'template_uuid' => '43b3b146-77eb-4931-b4cc-b66c60f28734',
            'uuid' => '5c0e7a1e-0000-4000-8000-00000000a001',
            'distribution' => 4,
            'sharing_group_id' => self::FOREIGN,
        ];
    }

    private static function objectAttribute()
    {
        return [
            'type' => 'domain', 'category' => 'Network activity',
            'object_relation' => 'domain', 'value' => 'example.com',
            'distribution' => 5,
        ];
    }

    private function savedGroup()
    {
        $this->assertCount(1, $this->model->saved);
        $row = $this->model->saved[0];
        return [$row['distribution'], $row['sharing_group_id']];
    }

    public static function unusableGroupIds()
    {
        return [
            'group the user is not in' => [self::FOREIGN],
            'as a digit string' => ['6'],
            'fractional' => [5.6],
            'missing' => [null],
        ];
    }

    /** @dataProvider unusableGroupIds */
    public function testWrappedObjectInUnusableGroupIsOrganisationOnly($id)
    {
        $object = ['Object' => self::domainIp(['sharing_group_id' => $id])];
        $this->model->captureObject($object, 1, self::USER);
        $this->assertSame([0, 0], $this->savedGroup());
    }

    public function testFlatObjectInForeignGroupFallsBackToOrganisationOnly()
    {
        $this->model->captureObject(self::domainIp(), 1, self::USER);
        $this->assertSame([0, 0], $this->savedGroup());
    }

    public function testWrappedObjectInUsableGroupKeepsIt()
    {
        $object = ['Object' => self::domainIp(['sharing_group_id' => '5'])];
        $this->model->captureObject($object, 1, self::USER);
        $this->assertEquals([4, self::USABLE], $this->savedGroup());
    }

    public function testObjectNotSharedWithAGroupIsUntouched()
    {
        $object = ['Object' => self::domainIp(['distribution' => 1])];
        $this->model->captureObject($object, 1, self::USER);
        $this->assertSame(
            [1, self::FOREIGN],
            $this->savedGroup()
        );
    }

    public function testNestedAttributesAreStillCaptured()
    {
        $object = ['Object' => self::domainIp([
            'Attribute' => [self::objectAttribute()],
        ])];
        $this->model->captureObject($object, 1, self::USER);
        $this->assertSame([0, 0], $this->savedGroup());
        $this->assertSame(
            [['attribute' => self::objectAttribute(), 'object_id' => 100]],
            $this->model->Attribute->captured
        );
    }

    public static function syncGroupBlocks()
    {
        return [
            'authorised uuid' => [self::USABLE_UUID],
            'uuid unknown here' => [self::UNKNOWN_UUID],
        ];
    }

    private static function syncRequest($uuid, $id)
    {
        return self::domainIp([
            'sharing_group_id' => $id,
            'SharingGroup' => ['uuid' => $uuid, 'name' => 'claimed'],
        ]);
    }

    /** @dataProvider syncGroupBlocks */
    public function testSyncGroupCheckLooksAtTheUuidOnly($uuid)
    {
        $groups = new ObjectCaptureSharingGroupTestGroups();
        $request = ['Object' => self::syncRequest(
            $uuid,
            self::FOREIGN
        )];
        $this->assertTrue(
            $groups->checkIfCanBeUsed(
                self::SYNC_USER,
                true,
                $request,
                'Object'
            ),
            'the sinks below are what keeps the object out of the group'
        );
    }

    /** @dataProvider syncGroupBlocks */
    public function testObjectsAddDoesNotStoreAForeignGroupBehindAUuid($uuid)
    {
        $object = [
            'Object' => self::syncRequest(
                $uuid,
                self::FOREIGN
            ),
            'Attribute' => [self::objectAttribute()],
        ];
        $this->model->saveObject($object, 1, false, self::SYNC_USER);
        $this->assertSame([0, 0], $this->savedGroup());
        $this->assertCount(1, $this->model->Attribute->saved);
    }

    public function testObjectsAddKeepsAUsableGroup()
    {
        $object = [
            'Object' => self::syncRequest(
                self::USABLE_UUID,
                self::USABLE
            ),
            'Attribute' => [self::objectAttribute()],
        ];
        $this->model->saveObject($object, 1, false, self::SYNC_USER);
        $this->assertEquals([4, self::USABLE], $this->savedGroup());
    }

    private static function storedObject(array $fields = [])
    {
        return [
            'Object' => $fields + self::domainIp([
                'id' => 10, 'event_id' => 1, 'comment' => '',
                'distribution' => 0, 'sharing_group_id' => 0,
            ]),
            'Attribute' => [],
        ];
    }

    /** @dataProvider syncGroupBlocks */
    public function testObjectsEditDoesNotStoreAForeignGroupBehindAUuid($uuid)
    {
        $this->model->deltaMerge(
            self::storedObject(),
            self::syncRequest($uuid, self::FOREIGN),
            false,
            self::SYNC_USER
        );
        $this->assertSame([0, 0], $this->savedGroup());
    }

    public function testObjectsEditKeepsAUsableGroup()
    {
        $this->model->deltaMerge(
            self::storedObject(),
            self::syncRequest(
                self::USABLE_UUID,
                (string)self::USABLE
            ),
            false,
            self::SYNC_USER
        );
        $this->assertEquals([4, self::USABLE], $this->savedGroup());
    }

    public function testObjectsEditWithoutADistributionLeavesTheStoredGroup()
    {
        $stored = self::storedObject([
            'distribution' => 4,
            'sharing_group_id' => self::FOREIGN,
        ]);
        $edit = ['comment' => 'edited'];
        $this->model->deltaMerge($stored, $edit, false, self::USER);
        $this->assertSame(
            [4, self::FOREIGN],
            $this->savedGroup()
        );
    }
}

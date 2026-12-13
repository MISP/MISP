<?php
/**
 * Event::processFreeTextData(): freetext rows are client data. An attribute
 * row is only kept in a sharing group the user may use (else it falls back to
 * the user's organisation) and never lands inside an object; a proposal row
 * only ever proposes a new attribute.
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
if (!class_exists('Inflector', false)) {
    require_once __DIR__ . '/../Lib/cakephp/lib/Cake/Utility/Inflector.php';
}

require_once __DIR__ . '/../Model/SharingGroup.php';
require_once __DIR__ . '/../Model/Event.php';

class FreetextImportScopeTestModel
{
    public $alias;
    public $id;
    public $validationErrors = [];
    public $saved = [];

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
        $this->id = 1000 + count($this->saved);
        $this->saved[] = $data;
        return [$this->alias => ['id' => $this->id] + $data];
    }

    public function sendProposalAlertEmail($id)
    {
        return true;
    }
}

/** The real fallback logic, with group membership from a fixed list. */
class FreetextImportScopeTestSharingGroup extends SharingGroup
{
    const USABLE = 5;
    const FOREIGN = 6;

    public $asked = [];

    public function __construct()
    {
    }

    public function checkIfAuthorised($user, $id, $adminCheck = true)
    {
        $this->asked[] = [$user, $id];
        return $id === self::USABLE;
    }
}

class FreetextImportScopeTestEvent extends Event
{
    public $Attribute;
    public $ShadowAttribute;
    public $SharingGroup;

    public function __construct()
    {
        $this->Attribute = new FreetextImportScopeTestModel('Attribute');
        $this->ShadowAttribute = new FreetextImportScopeTestModel('ShadowAttribute');
        $this->SharingGroup = new FreetextImportScopeTestSharingGroup();
    }

    public function find($type = 'first', $query = [])
    {
        return ['Event' => [
            'id' => 1, 'uuid' => 'own-event', 'orgc_id' => 1, 'org_id' => 1,
            'distribution' => 1, 'sharing_group_id' => 0, 'disable_correlation' => 0,
        ]];
    }

    public function unpublishEvent($eventOrEventId, $proposalLock = false, $timestamp = null)
    {
        return true;
    }
}

class FreetextImportScopeTest extends TestCase
{
    const USER = [
        'id' => 1, 'org_id' => 1, 'email' => 'user@example.test',
        'Role' => ['perm_site_admin' => 0],
    ];

    /** @var FreetextImportScopeTestEvent */
    private $event;

    protected function setUp(): void
    {
        $this->event = new FreetextImportScopeTestEvent();
    }

    private function import(array $row, $proposals = false)
    {
        $row += [
            'type' => 'ip-dst', 'category' => 'Network activity',
            'value' => '198.51.100.7', 'to_ids' => true,
        ];
        return $this->event->processFreeTextData(self::USER, [$row], 1, '', $proposals);
    }

    private function savedAttribute()
    {
        $this->assertCount(1, $this->event->Attribute->saved);
        return $this->event->Attribute->saved[0];
    }

    public static function unusableGroups()
    {
        return [
            'group of other organisations' => [FreetextImportScopeTestSharingGroup::FOREIGN],
            'float next to a usable group' => [5.5],
            'no group at all' => [null],
        ];
    }

    /** @dataProvider unusableGroups */
    public function testUnusableGroupFallsBackToTheOrganisation($groupId)
    {
        $this->import(['distribution' => 4, 'sharing_group_id' => $groupId]);
        $saved = $this->savedAttribute();
        $this->assertEquals(0, $saved['distribution']);
        $this->assertEquals(0, $saved['sharing_group_id']);
    }

    public function testEverySplitTypeLeavesTheForeignGroup()
    {
        $this->import([
            'type' => 'ip-src/ip-dst', 'distribution' => 4,
            'sharing_group_id' => FreetextImportScopeTestSharingGroup::FOREIGN,
        ]);
        $saved = $this->event->Attribute->saved;
        $this->assertSame(['ip-src', 'ip-dst'], array_column($saved, 'type'));
        $this->assertEquals([0, 0], array_column($saved, 'distribution'));
        $this->assertEquals([0, 0], array_column($saved, 'sharing_group_id'));
    }

    public function testUsableGroupIsKept()
    {
        $this->import(['distribution' => '4', 'sharing_group_id' => '5']);
        $saved = $this->savedAttribute();
        $this->assertEquals(4, $saved['distribution']);
        $this->assertEquals(5, $saved['sharing_group_id']);
        $this->assertSame(
            [[self::USER, 5]],
            $this->event->SharingGroup->asked,
            'asked for the importing user'
        );
    }

    public function testOtherDistributionsAreLeftAlone()
    {
        $this->import(['distribution' => 1]);
        $this->assertEquals(1, $this->savedAttribute()['distribution']);
        $this->assertSame([], $this->event->SharingGroup->asked);
    }

    public static function objectIds()
    {
        return [
            'object of another event' => [20],
            'as a string' => ['20'],
            'object of the same event' => [10],
            'float' => [10.5],
        ];
    }

    /** @dataProvider objectIds */
    public function testAttributeNeverLandsInAnObject($objectId)
    {
        $this->import(['object_id' => $objectId, 'object_relation' => 'ip']);
        $saved = $this->savedAttribute();
        $this->assertSame(0, $saved['object_id']);
        $this->assertNull($saved['object_relation']);
        $this->assertSame(1, $saved['event_id']);
    }

    public function testLoneObjectRelationIsDropped()
    {
        $this->import(['object_relation' => 'ip']);
        $saved = $this->savedAttribute();
        $this->assertSame(0, $saved['object_id']);
        $this->assertNull($saved['object_relation']);
    }

    public function testProposalOnlyProposesANewAttribute()
    {
        $this->import(['old_id' => 7, 'proposal_to_delete' => 1], true);
        $this->assertSame([], $this->event->Attribute->saved);
        $this->assertCount(1, $this->event->ShadowAttribute->saved);
        $saved = $this->event->ShadowAttribute->saved[0];
        $this->assertSame(0, $saved['old_id']);
        $this->assertSame(0, $saved['proposal_to_delete']);
        $this->assertSame(1, $saved['org_id']);
        $this->assertSame('own-event', $saved['event_uuid']);
    }
}

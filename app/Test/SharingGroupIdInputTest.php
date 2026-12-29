<?php
/**
 * Sharing group ids from request data are integers or digit strings: a float
 * must not read another group's cached authorisation, and module results only
 * keep a group the user may use.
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

class SharingGroupIdInputTestMembers
{
    /** @var array<int, bool> sharing group id => the user's org is a member */
    public $groups = [];

    public function checkIfAuthorised($id, $orgId = null)
    {
        return $orgId !== null && !empty($this->groups[$id]);
    }
}

class SharingGroupIdInputTestModel extends SharingGroup
{
    const USABLE = 5;
    const FOREIGN = 6;
    const USABLE_UUID = '5c0e7a1e-0000-4000-8000-000000000005';

    public function __construct()
    {
        $this->SharingGroupServer = new SharingGroupIdInputTestMembers();
        $this->SharingGroupOrg = new SharingGroupIdInputTestMembers();
        $this->SharingGroupOrg->groups = [self::USABLE => true];
    }

    public function exists($id = null)
    {
        return in_array($id, [self::USABLE, self::FOREIGN], true);
    }

    public function find($type = 'first', $query = [])
    {
        $conditions = $query['conditions'] ?? [];
        if (isset($conditions['SharingGroup.uuid'])) {
            return $conditions['SharingGroup.uuid'] === self::USABLE_UUID ? ['SharingGroup' => ['id' => self::USABLE]] : [];
        }
        return ['SharingGroup' => ['org_id' => 99]];
    }
}

class SharingGroupIdInputTestListModel extends SharingGroup
{
    public function __construct()
    {
    }

    public function authorizedIds(array $user, $useCache = true)
    {
        return ['5'];
    }

    public function find($type = 'first', $query = [])
    {
        $id = $query['conditions']['SharingGroup.id'] ?? null;
        // Stands in for the database: a boolean id reads as group 1, a digit string as its number
        $row = $id === true ? 1 : (is_string($id) && ctype_digit($id) ? (int)$id : $id);
        return in_array($row, [1, 5], true) ? [$row => 'group ' . $row] : [];
    }
}

class SharingGroupIdInputTest extends TestCase
{
    const USER = ['id' => 3, 'org_id' => 2, 'Role' => ['perm_site_admin' => false, 'perm_sync' => false]];

    /**
     * @dataProvider idInputs
     */
    public function testIdFromInput($input, $expected)
    {
        $this->assertSame($expected, SharingGroup::idFromInput($input));
    }

    public function idInputs()
    {
        return [
            'int' => [5, 5],
            'digit string' => ['5', 5],
            'leading zero' => ['05', 5],
            'float' => [5.6, false],
            'integral float' => [5.0, false],
            'decimal string' => ['5.6', false],
            'exponent string' => ['5e0', false],
            'padded string' => [' 5', false],
            'negative' => [-5, false],
            'zero' => [0, false],
            'empty' => ['', false],
            'bool' => [true, false],
            'array' => [[5], false],
            'null' => [null, false],
        ];
    }

    public function testFloatDoesNotReadCachedAuthorisation()
    {
        $sg = new SharingGroupIdInputTestModel();
        $this->assertTrue($sg->checkIfAuthorised(self::USER, SharingGroupIdInputTestModel::USABLE));
        $this->assertFalse($sg->checkIfAuthorised(self::USER, SharingGroupIdInputTestModel::USABLE + 0.6));
        $this->assertFalse($sg->checkIfAuthorised(self::USER, SharingGroupIdInputTestModel::FOREIGN));
    }

    public function testUuidAndDigitStringStillAuthorise()
    {
        $sg = new SharingGroupIdInputTestModel();
        $this->assertTrue($sg->checkIfAuthorised(self::USER, SharingGroupIdInputTestModel::USABLE_UUID));
        $this->assertTrue($sg->checkIfAuthorised(self::USER, '5'));
    }

    public function testAuthorisedIdFromInput()
    {
        $sg = new SharingGroupIdInputTestModel();
        $this->assertSame(5, $sg->authorisedIdFromInput(self::USER, '5'));
        $this->assertFalse($sg->authorisedIdFromInput(self::USER, 5.6));
        $this->assertFalse($sg->authorisedIdFromInput(self::USER, SharingGroupIdInputTestModel::FOREIGN));
        $this->assertFalse($sg->authorisedIdFromInput(self::USER, SharingGroupIdInputTestModel::USABLE_UUID));
    }

    public function testElementInForeignGroupFallsBackToOrganisationOnly()
    {
        $sg = new SharingGroupIdInputTestModel();
        foreach ([SharingGroupIdInputTestModel::FOREIGN, 5.6, null] as $id) {
            $element = $sg->restrictElementToUsableGroup(self::USER, ['distribution' => 4, 'sharing_group_id' => $id, 'value' => 'x']);
            $this->assertSame(['distribution' => 0, 'sharing_group_id' => 0, 'value' => 'x'], $element);
        }
    }

    public function testElementInUsableGroupKeepsIt()
    {
        $sg = new SharingGroupIdInputTestModel();
        $element = $sg->restrictElementToUsableGroup(self::USER, ['distribution' => '4', 'sharing_group_id' => '5']);
        $this->assertSame(['distribution' => '4', 'sharing_group_id' => 5], $element);
    }

    public function testElementNotSharedWithAGroupIsUntouched()
    {
        $sg = new SharingGroupIdInputTestModel();
        $element = ['distribution' => 1, 'sharing_group_id' => SharingGroupIdInputTestModel::FOREIGN];
        $this->assertSame($element, $sg->restrictElementToUsableGroup(self::USER, $element));
        $this->assertSame(['value' => 'x'], $sg->restrictElementToUsableGroup(self::USER, ['value' => 'x']));
    }

    /**
     * @dataProvider canUseInputs
     */
    public function testCanUseTakesIntegerIdsOnly($input, $expected)
    {
        $sg = new SharingGroupIdInputTestListModel();
        $this->assertSame($expected, $sg->canUse(self::USER, $input));
    }

    public function canUseInputs()
    {
        return [
            'member group' => [5, true],
            'member group as digit string' => ['5', true],
            'foreign group' => [6, false],
            'boolean true' => [true, false],
            'integral float' => [5.0, false],
            'array' => [[5], false],
            'empty' => [null, false],
        ];
    }

    public function testModuleResultSavesGoThroughTheGroupCheck()
    {
        $source = file_get_contents(__DIR__ . '/../Model/Event.php');
        $start = strpos($source, 'public function processModuleResultsData(');
        $end = strpos($source, 'public function processModuleResultsDataRouter(');
        $body = substr($source, $start, $end - $start);
        $this->assertSame(4, substr_count($body, 'restrictElementToUsableGroup('), 'attributes, objects, object attributes, reports');
    }
}

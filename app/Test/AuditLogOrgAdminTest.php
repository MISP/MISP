<?php
require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

/**
 * An org admin reads the audit rows written under their organisation, but a
 * row's change and model title only where the record is their
 * organisation's. Searches on the model title skip the rows where it is
 * hidden. Site admins see every value.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class AuditLogOrgAdminTest extends TestCase
{
    const OWN = 1;
    const FOREIGN_ATTRIBUTE = 2;
    const SERVER = 3;
    const FOREIGN_USER = 4;
    const OWN_TAG = 5;
    const FOREIGN_TAG = 6;
    const OTHER_ORG = 7;

    /** id => [action, model, model_id, event_id, model_title, change, org] */
    const ROWS = [
        self::OWN => [
            'edit', 'Attribute', 10, 1, 'secret-own',
            ['value' => ['', 'secret-own']], 7,
        ],
        self::FOREIGN_ATTRIBUTE => [
            'edit', 'Attribute', 20, 2, 'secret-foreign',
            ['value' => ['secret-old', 'secret-foreign']], 7,
        ],
        self::SERVER => [
            'add', 'Server', 1, null, 'https://secret-server.test',
            ['url' => ['', 'https://secret-server.test']], 7,
        ],
        self::FOREIGN_USER => [
            'edit', 'User', 200, null, 'b@orgb.test',
            ['email' => ['old@orgb.test', 'b@orgb.test']], 7,
        ],
        self::OWN_TAG => [
            'tag', 'Attribute', 10, 1, 'tlp:amber', ['tag_id' => 3], 7,
        ],
        self::FOREIGN_TAG => [
            'tag', 'Attribute', 20, 2, 'secret-tag', ['tag_id' => 4], 7,
        ],
        self::OTHER_ORG => [
            'edit', 'Attribute', 20, 2, 'secret-other-org',
            ['value' => ['', 'secret-other-org']], 8,
        ],
    ];

    const HIDDEN_VALUES = [
        'secret-foreign', 'secret-old', 'secret-server', 'orgb.test',
        'secret-tag',
    ];

    protected function setUp(): void
    {
        require_once __DIR__ . '/LogTargetAccessStubs.php';
        require_once __DIR__ . '/../Model/AuditLog.php';
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/AuditLogsController.php';
        LogTestWorld::reset();
    }

    private static function auditLog()
    {
        $model = new class extends AuditLog {
            use LogTestFind;

            public function __construct()
            {
                $this->alias = 'AuditLog';
                $none = new class {
                    public function find($type, $query = [])
                    {
                        return [];
                    }
                };
                $this->User = $none;
                $this->Organisation = $none;
            }
        };
        foreach (self::ROWS as $id => $row) {
            list($action, $name, $modelId, $eventId, $title, $change) = $row;
            $model->rows[] = [
                'id' => $id,
                'created' => '2026-12-01 10:00:0' . $id,
                'user_id' => 100,
                'org_id' => $row[6],
                'action' => $action,
                'model' => $name,
                'model_id' => $modelId,
                'model_title' => $title,
                'event_id' => $eventId,
                'change' => json_encode($change),
                'request_type' => 0,
                'authkey_id' => 0,
            ];
        }
        return $model;
    }

    private static function controller(
        array $user,
        $rest,
        array $named = [],
        array $query = []
    ) {
        return logTestController(
            'AuditLogsController',
            'AuditLog',
            self::auditLog(),
            $user,
            $rest,
            $named,
            $query
        );
    }

    private static function index(
        array $user,
        array $named = [],
        array $query = []
    ) {
        $list = self::controller($user, true, $named, $query)->admin_index();
        $rows = [];
        foreach ($list as $item) {
            $rows[$item['AuditLog']['id']] = $item['AuditLog'];
        }
        ksort($rows);
        return $rows;
    }

    public function testOrgAdminSeesValuesOfOwnRecordsOnly()
    {
        $rows = self::index(LogTestWorld::ADMIN);

        $this->assertSame([1, 2, 3, 4, 5, 6], array_keys($rows));
        $own = $rows[self::OWN];
        $this->assertSame(['value' => ['', 'secret-own']], $own['change']);
        $this->assertSame('secret-own', $own['model_title']);
        $this->assertStringContainsString('secret-own', $own['title']);
        $this->assertArrayNotHasKey('redacted', $own);
        $this->assertStringContainsString(
            'tlp:amber',
            $rows[self::OWN_TAG]['title']
        );

        $hidden = [
            self::FOREIGN_ATTRIBUTE, self::SERVER, self::FOREIGN_USER,
            self::FOREIGN_TAG,
        ];
        foreach ($hidden as $id) {
            $this->assertNull($rows[$id]['change'], "row $id");
            $this->assertNull($rows[$id]['model_title'], "row $id");
            $this->assertTrue($rows[$id]['redacted'], "row $id");
        }
        $json = json_encode($rows);
        foreach (self::HIDDEN_VALUES as $value) {
            $this->assertStringNotContainsString($value, $json);
        }
    }

    public function testSiteAdminSeesEveryValue()
    {
        $rows = self::index(LogTestWorld::SITE_ADMIN);

        $this->assertCount(7, $rows);
        $this->assertSame(
            'secret-foreign',
            $rows[self::FOREIGN_ATTRIBUTE]['model_title']
        );
        $this->assertSame(
            ['email' => ['old@orgb.test', 'b@orgb.test']],
            $rows[self::FOREIGN_USER]['change']
        );
        $this->assertArrayNotHasKey('redacted', $rows[self::SERVER]);
    }

    public static function searches(): array
    {
        return [
            'model title filter' => [[], ['model_title' => 'secret']],
            'model title filter, named' => [['model_title' => 'secret'], []],
            'quick filter' => [[], ['quickFilter' => 'secret']],
            'quick filter, named' => [['quickFilter' => 'SECRET'], []],
        ];
    }

    /**
     * @dataProvider searches
     */
    public function testSearchDoesNotMatchHiddenModelTitles(
        array $named,
        array $query
    ) {
        $admin = self::index(LogTestWorld::ADMIN, $named, $query);
        $this->assertSame([self::OWN], array_keys($admin));

        $site = self::index(LogTestWorld::SITE_ADMIN, $named, $query);
        $this->assertSame(
            [
                self::OWN, self::FOREIGN_ATTRIBUTE, self::SERVER,
                self::FOREIGN_TAG, self::OTHER_ORG,
            ],
            array_keys($site)
        );
    }

    public function testQuickFilterStillMatchesColumnsWithoutValues()
    {
        $query = ['quickFilter' => 'Server'];
        $rows = self::index(LogTestWorld::ADMIN, [], $query);
        $this->assertSame([self::SERVER], array_keys($rows));
        $this->assertNull($rows[self::SERVER]['change']);
    }

    public static function sorts(): array
    {
        return [
            'model title' => ['model_title', false],
            'qualified model title' => ['AuditLog.model_title', false],
            'change' => ['change', false],
            'created' => ['created', true],
            'qualified id' => ['AuditLog.id', true],
        ];
    }

    /**
     * @dataProvider sorts
     */
    public function testOrgAdminSortsOnlyOnColumnsWithoutValues($sort, $kept)
    {
        $named = ['sort' => $sort, 'direction' => 'asc'];
        $controller = self::controller(LogTestWorld::ADMIN, true, $named);
        $controller->admin_index();
        $expected = $kept ? [$sort => 'asc'] : ['AuditLog.id' => 'DESC'];
        $this->assertSame($expected, $controller->paginatedWith['order']);

        $controller = self::controller(LogTestWorld::SITE_ADMIN, true, $named);
        $controller->admin_index();
        $order = $controller->paginatedWith['order'];
        $this->assertSame([$sort => 'asc'], $order);
    }

    public function testFullChangeOfAHiddenRowIsEmpty()
    {
        $change = function (array $user, $id) {
            $controller = self::controller($user, false);
            $controller->fullChange($id);
            return $controller->viewVars['log']['AuditLog']['change'];
        };
        $admin = LogTestWorld::ADMIN;
        $this->assertNull($change($admin, self::FOREIGN_ATTRIBUTE));
        $this->assertSame(
            ['value' => ['', 'secret-own']],
            $change($admin, self::OWN)
        );
        $this->assertSame(
            ['value' => ['secret-old', 'secret-foreign']],
            $change(LogTestWorld::SITE_ADMIN, self::FOREIGN_ATTRIBUTE)
        );
    }

    public function testFullChangeKeepsTheOrganisationScope()
    {
        $this->expectException(NotFoundException::class);
        self::controller(LogTestWorld::ADMIN, false)
            ->fullChange(self::OTHER_ORG);
    }

    /**
     * Event 1 is owned by ORGA (org_id) but was created by ORGB (orgc_id).
     */
    public function testEventHistoryOwnerIsTheOwningOrganisation()
    {
        $event = ['Event' => LogTestWorld::$tables['events'][1]];
        $owner = self::eventIndexConditions(LogTestWorld::ADMIN, $event);
        $this->assertSame(['event_id' => 1], $owner['conditions']);
        $this->assertFalse($owner['fetched']);

        $creator = LogTestWorld::ADMIN;
        $creator['org_id'] = 8;
        $notOwner = self::eventIndexConditions($creator, $event);
        $this->assertTrue($notOwner['fetched']);
        $conditions = $notOwner['conditions']['AND'];
        $this->assertSame(1, $conditions['event_id']);
        $this->assertArrayHasKey('OR', $conditions);
    }

    private static function eventIndexConditions(array $user, array $event)
    {
        $controller = self::controller($user, false);
        $fetcher = new class {
            public $fetched = false;
            public function fetchEvent($user, $options)
            {
                $this->fetched = true;
                return [[
                    'Event' => ['id' => 1],
                    'Attribute' => [['id' => 10]],
                    'ShadowAttribute' => [],
                    'Object' => [],
                    'EventReport' => [],
                ]];
            }
        };
        $controller->AuditLog->Event = $fetcher;
        $method = new ReflectionMethod(
            'AuditLogsController',
            '__createEventIndexConditions'
        );
        $method->setAccessible(true);
        return [
            'conditions' => $method->invoke($controller, $event),
            'fetched' => $fetcher->fetched,
        ];
    }
}

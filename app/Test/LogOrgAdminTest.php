<?php
require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

/**
 * An org admin reads the application log rows written under their
 * organisation's name, but a row's title, change and description only where
 * the record is their organisation's. No filter, search or sort reaches the
 * hidden values. Site admins see every value.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class LogOrgAdminTest extends TestCase
{
    const OWN = 1;
    const FOREIGN_ATTRIBUTE = 2;
    const SERVER = 3;
    const FOREIGN_USER = 4;
    const OWN_USER = 5;
    const OTHER_ORG = 6;

    const FOREIGN_TITLE =
        'Attribute (20) from Event (2): Network activity/ip-dst secret-foreign';

    /** id => [model, model_id, title, change, description, org] */
    const ROWS = [
        self::OWN => [
            'Attribute', 10,
            'Attribute (10) from Event (1): Network activity/ip-dst secret-own',
            'value () => (secret-own)',
            'Attribute "secret-own" (10) updated',
            'ORGA',
        ],
        self::FOREIGN_ATTRIBUTE => [
            'Attribute', 20, self::FOREIGN_TITLE,
            'value (secret-old) => (secret-foreign)',
            'Attribute "secret-foreign" (20) updated',
            'ORGA',
        ],
        self::SERVER => [
            'Server', 1, 'Server (1): https://secret-server.test',
            'url () => (https://secret-server.test)',
            'Server "secret-server" (1) added',
            'ORGA',
        ],
        self::FOREIGN_USER => [
            'User', 200, 'User (200): b@orgb.test',
            'email (old@orgb.test) => (b@orgb.test)', '', 'ORGA',
        ],
        self::OWN_USER => [
            'User', 100, 'User (100): admin@orga.test',
            'email () => (admin@orga.test)', '', 'ORGA',
        ],
        self::OTHER_ORG => [
            'Attribute', 20, 'secret-other-org',
            'value () => (secret-other-org)',
            'Attribute "secret-other-org" (20) updated',
            'ORGB',
        ],
    ];

    /** Rows a search on "secret" matches when every value is searchable */
    const SECRET_ROWS = [
        self::OWN, self::FOREIGN_ATTRIBUTE, self::SERVER, self::OTHER_ORG,
    ];

    protected function setUp(): void
    {
        require_once __DIR__ . '/LogTargetAccessStubs.php';
        require_once __DIR__ . '/../Model/Log.php';
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/LogsController.php';
        LogTestWorld::reset();
    }

    private static function log()
    {
        $model = new class extends Log {
            use LogTestFind;

            public function __construct()
            {
                $this->alias = 'Log';
            }
        };
        foreach (self::ROWS as $id => $row) {
            list($name, $modelId, $title, $change, $description, $org) = $row;
            $model->rows[] = [
                'id' => $id,
                'created' => '2026-12-01 10:00:0' . $id,
                'model' => $name,
                'model_id' => $modelId,
                'action' => 'edit',
                'user_id' => 100,
                'email' => 'admin@orga.test',
                'org' => $org,
                'title' => $title,
                'change' => $change,
                'description' => $description,
                'ip' => '',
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
            'LogsController',
            'Log',
            self::log(),
            $user,
            $rest,
            $named,
            $query
        );
    }

    private static function rest(array $user, array $query = [])
    {
        return self::byId(self::controller($user, true, [], $query)->index());
    }

    private static function html(
        array $user,
        array $named = [],
        array $query = []
    ) {
        $controller = self::controller($user, false, $named, $query);
        $controller->index();
        return $controller;
    }

    private static function byId(array $list)
    {
        $rows = [];
        foreach ($list as $item) {
            $rows[$item['Log']['id']] = $item['Log'];
        }
        ksort($rows);
        return $rows;
    }

    public function testOrgAdminSeesValuesOfOwnRecordsOnly()
    {
        $rows = self::rest(LogTestWorld::ADMIN);

        $this->assertSame([1, 2, 3, 4, 5], array_keys($rows));
        $own = $rows[self::OWN];
        $this->assertSame('value () => (secret-own)', $own['change']);
        $this->assertStringContainsString('secret-own', $own['title']);
        $this->assertArrayNotHasKey('redacted', $own);
        $this->assertSame(
            'User (100): admin@orga.test',
            $rows[self::OWN_USER]['title']
        );

        $titles = [
            self::FOREIGN_ATTRIBUTE => 'Attribute (20)',
            self::SERVER => 'Server (1)',
            self::FOREIGN_USER => 'User (200)',
        ];
        foreach ($titles as $id => $title) {
            $this->assertSame($title, $rows[$id]['title'], "row $id");
            $this->assertSame('', $rows[$id]['change'], "row $id");
            $this->assertSame('', $rows[$id]['description'], "row $id");
            $this->assertTrue($rows[$id]['redacted'], "row $id");
        }
        $json = json_encode($rows);
        $hidden = [
            'secret-foreign', 'secret-old', 'secret-server', 'orgb.test',
        ];
        foreach ($hidden as $value) {
            $this->assertStringNotContainsString($value, $json);
        }
    }

    public function testHtmlIndexHidesTheSameValues()
    {
        $controller = self::html(LogTestWorld::ADMIN);
        $data = self::byId($controller->viewVars['data']);
        $this->assertSame([1, 2, 3, 4, 5], array_keys($data));
        $this->assertSame('', $data[self::FOREIGN_ATTRIBUTE]['change']);
        $this->assertSame(
            'value () => (secret-own)',
            $data[self::OWN]['change']
        );
    }

    public function testSiteAdminSeesEveryValue()
    {
        $rows = self::rest(LogTestWorld::SITE_ADMIN);
        $this->assertCount(6, $rows);
        $this->assertSame(
            self::FOREIGN_TITLE,
            $rows[self::FOREIGN_ATTRIBUTE]['title']
        );
        $this->assertSame(
            'email (old@orgb.test) => (b@orgb.test)',
            $rows[self::FOREIGN_USER]['change']
        );
        $this->assertArrayNotHasKey('redacted', $rows[self::SERVER]);
    }

    public static function restSearches(): array
    {
        return [
            'title' => [['title' => '%secret%']],
            'title, other case' => [['Title' => '%secret%']],
            'title, padded key' => [['title ' => '%secret%']],
            'change' => [['change' => '%secret%']],
            'description' => [['description' => '%secret%']],
            'quick filter' => [['quickFilter' => 'secret']],
        ];
    }

    /**
     * @dataProvider restSearches
     */
    public function testRestSearchDoesNotMatchHiddenValues(array $query)
    {
        $admin = self::rest(LogTestWorld::ADMIN, $query);
        $this->assertSame([self::OWN], array_keys($admin));
        $site = self::rest(LogTestWorld::SITE_ADMIN, $query);
        $this->assertSame(self::SECRET_ROWS, array_keys($site));
    }

    public function testRestExactTitleDoesNotMatchAHiddenTitle()
    {
        $query = ['title' => self::FOREIGN_TITLE];
        $this->assertSame([], self::rest(LogTestWorld::ADMIN, $query));
        $this->assertSame(
            [self::FOREIGN_ATTRIBUTE],
            array_keys(self::rest(LogTestWorld::SITE_ADMIN, $query))
        );
    }

    public function testFiltersOnColumnsWithoutValuesKeepHiddenRows()
    {
        $rows = self::rest(LogTestWorld::ADMIN, ['model' => 'Attribute']);
        $this->assertSame(
            [self::OWN, self::FOREIGN_ATTRIBUTE],
            array_keys($rows)
        );
        $this->assertSame('', $rows[self::FOREIGN_ATTRIBUTE]['change']);
    }

    public static function htmlSearches(): array
    {
        return [
            'title' => [['title' => 'secret'], []],
            'change' => [['change' => 'secret'], []],
            'description' => [['description' => 'secret'], []],
            'quick filter' => [[], ['quickFilter' => 'secret']],
        ];
    }

    /**
     * @dataProvider htmlSearches
     */
    public function testHtmlSearchDoesNotMatchHiddenValues(
        array $named,
        array $query
    ) {
        $controller = self::html(LogTestWorld::ADMIN, $named, $query);
        $data = self::byId($controller->viewVars['data']);
        $this->assertSame([self::OWN], array_keys($data));
        $this->assertSame(1, $controller->viewVars['headerCount']);

        $controller = self::html(LogTestWorld::SITE_ADMIN, $named, $query);
        $data = self::byId($controller->viewVars['data']);
        $this->assertSame(self::SECRET_ROWS, array_keys($data));
    }

    public function testHtmlExactTitleDoesNotMatchAHiddenTitle()
    {
        $query = ['title' => [self::FOREIGN_TITLE]];
        $controller = self::html(LogTestWorld::ADMIN, [], $query);
        $this->assertSame([], $controller->viewVars['data']);
        $this->assertSame(0, $controller->viewVars['headerCount']);

        $controller = self::html(LogTestWorld::SITE_ADMIN, [], $query);
        $this->assertCount(1, $controller->viewVars['data']);
    }

    public static function sorts(): array
    {
        return [
            'title' => ['Log.title', false],
            'change' => ['Log.change', false],
            'description' => ['description', false],
            'created' => ['Log.created', true],
            'email' => ['Log.email', true],
        ];
    }

    /**
     * @dataProvider sorts
     */
    public function testOrgAdminSortsOnlyOnColumnsWithoutValues($sort, $kept)
    {
        $named = ['sort' => $sort, 'direction' => 'asc'];
        $controller = self::html(LogTestWorld::ADMIN, $named);
        $expected = $kept ? [$sort => 'asc'] : ['Log.id' => 'DESC'];
        $this->assertSame($expected, $controller->paginatedWith['order']);

        $controller = self::html(LogTestWorld::SITE_ADMIN, $named);
        $order = $controller->paginatedWith['order'];
        $this->assertSame([$sort => 'asc'], $order);
    }
}

<?php
/**
 * MispQL statements run by MISP on a real database, compared with what the
 * table's own restSearch and queryDescribe answer. Every test creates the
 * users and rows it compares inside a transaction that is rolled back, and
 * scopes its statements to them, so other rows in the tables do not matter.
 * Roles are adjusted in memory.
 *
 * Skipped unless ATTRIBUTE_VALUE_DB_TESTS is set, and it boots the real
 * application, so it must run on its own:
 *     ATTRIBUTE_VALUE_DB_TESTS=1 ./app/Vendor/bin/phpunit app/Test/MispQLRunDbTest.php
 */

use PHPUnit\Framework\TestCase;

class MispQLRunDbTest extends TestCase
{
    // table => controller, the models its queryDescribe reads, its argument
    const DESCRIBED = [
        'attributes' => ['AttributesController', ['MispAttribute'], null],
        'events' => ['EventsController', ['Event'], null],
        'objects' => ['ObjectsController', ['MispObject'], null],
        'galaxy_clusters' => ['GalaxyClustersController', ['GalaxyCluster'], null],
        'event_reports' => ['EventReportsController', ['EventReport'], null],
        'notes' => ['AnalystDataController', [], 'Note'],
        'opinions' => ['AnalystDataController', [], 'Opinion'],
        'relationships' => ['AnalystDataController', [], 'Relationship'],
        'collections' => ['CollectionsController', ['Collection'], null],
        'tags' => ['TagsController', ['Tag'], null],
        'organisations' => ['OrganisationsController', ['Organisation'], null],
    ];

    private static $booted = false;

    /** @var array */
    private $admin;

    /** @var array a user without site admin rights, allowed complex queries */
    private $lesser;

    /** @var DboSource */
    private $db;

    /** @var DbFixture */
    private $fixture;

    /** @var array[] events of the admin's organisation, the first id lowest */
    private $events = [];

    /** @var string */
    private $token;

    /** @var int */
    private $serial = 0;

    /** @var mixed */
    private $hideOrganisations;

    /** @var mixed */
    private $currentUserId;

    protected function setUp(): void
    {
        if (!getenv('ATTRIBUTE_VALUE_DB_TESTS')) {
            $this->markTestSkipped('Needs the database, see the file header.');
        }
        if (!self::$booted) {
            if (class_exists('App', false)) {
                $this->markTestSkipped('Needs its own process: run this file alone.');
            }
            require_once __DIR__ . '/OracleBootstrap.php';
            require_once __DIR__ . '/DbFixtureSupport.php';
            App::uses('ClassRegistry', 'Utility');
            App::uses('ComponentCollection', 'Controller');
            App::uses('ACLComponent', 'Controller/Component');
            App::uses('RestSearchComponent', 'Controller/Component');
            App::uses('MispqlController', 'Controller');
            foreach (self::DESCRIBED as $described) {
                App::uses($described[0], 'Controller');
            }
            self::$booted = true;
        }
        $users = ClassRegistry::init('User');
        $this->hideOrganisations = Configure::read('Security.hide_organisation_index_from_users');
        // Read by the analyst data behaviours, as AppController::beforeFilter() sets it
        $this->currentUserId = Configure::read('CurrentUserId');
        $this->db = $users->getDataSource();
        $this->db->begin();
        $this->fixture = new DbFixture();
        $this->token = 'mq' . bin2hex(random_bytes(5));
        $this->admin = $this->fixture->admin();
        $this->lesser = $this->fixture->user((int)$this->admin['org_id']);
        $this->lesser['Role']['perm_complex_query'] = true;
        Configure::write('CurrentUserId', $this->admin['id']);
        $this->events = [];
        for ($i = 0; $i < 4; $i++) {
            $this->events[] = $this->fixture->event($this->admin);
        }
    }

    protected function tearDown(): void
    {
        if (!$this->db) {
            return;
        }
        $this->db->rollback();
        Configure::write('Security.hide_organisation_index_from_users', $this->hideOrganisations);
        Configure::write('CurrentUserId', $this->currentUserId);
        $this->db = null;
    }

    /**
     * Saved through the model without validation or callbacks.
     *
     * @return array the fields with id and uuid
     */
    private function insert($name, array $fields)
    {
        $model = ClassRegistry::init($name);
        $fields += ['uuid' => CakeText::uuid()];
        $model->create();
        $this->assertNotFalse(
            $model->save([$model->alias => $fields], ['validate' => false, 'callbacks' => false, 'atomic' => false]),
            "Could not create a $name"
        );
        return ['id' => (int)$model->id] + $fields;
    }

    private function now()
    {
        return date('Y-m-d H:i:s');
    }

    private function nameOf($kind)
    {
        return sprintf('%s %s %d', $this->token, $kind, ++$this->serial);
    }

    /**
     * @return int[] ids, ascending
     */
    private function attributes($type, $count, array $event = null)
    {
        $event = $event ?: $this->events[0];
        $model = ClassRegistry::init('MispAttribute');
        $ids = [];
        for ($i = 0; $i < $count; $i++) {
            $value = $type === 'domain'
                ? sprintf('%s%d.example', $this->token, ++$this->serial)
                : sprintf('2001:db8:%x:%x::%x', random_int(1, 65535), random_int(1, 65535), ++$this->serial);
            $model->create();
            $saved = $model->save(['Attribute' => [
                'event_id' => $event['id'],
                'category' => $model->typeDefinitions[$type]['default_category'],
                'type' => $type,
                'value' => $value,
                'distribution' => 5,
                'to_ids' => 0,
                'disable_correlation' => 1,
            ]]);
            $this->assertNotFalse($saved, $type . json_encode($model->validationErrors));
            $ids[] = (int)$model->id;
        }
        return $ids;
    }

    /**
     * @return int[] ids, ascending
     */
    private function objects($count, $name = 'file')
    {
        $ids = [];
        for ($i = 0; $i < $count; $i++) {
            $ids[] = $this->insert('MispObject', [
                'name' => $name,
                'meta-category' => 'file-encoding',
                'description' => '',
                'template_uuid' => CakeText::uuid(),
                'template_version' => 1,
                'event_id' => $this->events[0]['id'],
                'timestamp' => time(),
                'distribution' => 5,
                'comment' => '',
            ])['id'];
        }
        return $ids;
    }

    /**
     * @return int[] tag ids, ascending
     */
    private function tags($count)
    {
        $ids = [];
        for ($i = 0; $i < $count; $i++) {
            $ids[] = $this->fixture->tag(['name' => $this->token . ':' . chr(97 + $i)]);
        }
        return $ids;
    }

    /**
     * @return int[] ids, ascending
     */
    private function clusters($count)
    {
        $org = (int)$this->admin['org_id'];
        $galaxy = $this->insert('Galaxy', [
            'name' => $this->nameOf('galaxy'),
            'type' => $this->token,
            'description' => '',
            'version' => '1',
            'org_id' => $org,
            'orgc_id' => $org,
            'created' => $this->now(),
            'modified' => $this->now(),
        ]);
        $ids = [];
        for ($i = 0; $i < $count; $i++) {
            $value = $this->nameOf('cluster');
            $ids[] = $this->insert('GalaxyCluster', [
                'collection_uuid' => CakeText::uuid(),
                'type' => $galaxy['type'],
                'value' => $value,
                'tag_name' => sprintf('misp-galaxy:%s="%s"', $galaxy['type'], $value),
                'description' => '',
                'galaxy_id' => $galaxy['id'],
                'source' => '',
                'authors' => '[]',
                'version' => 1,
                'distribution' => 3,
                'org_id' => $org,
                'orgc_id' => $org,
            ])['id'];
        }
        return $ids;
    }

    /**
     * @return int[] ids, ascending
     */
    private function eventReports($count)
    {
        $ids = [];
        for ($i = 0; $i < $count; $i++) {
            $ids[] = $this->insert('EventReport', [
                'event_id' => $this->events[0]['id'],
                'name' => $this->nameOf('report'),
                'content' => 'content',
                'distribution' => 5,
                'timestamp' => time(),
            ])['id'];
        }
        return $ids;
    }

    /**
     * @return int[] ids, ascending
     */
    private function notes($count)
    {
        $org = ClassRegistry::init('Organisation')->find('first', [
            'recursive' => -1,
            'conditions' => ['Organisation.id' => $this->admin['org_id']],
            'fields' => ['Organisation.uuid'],
        ])['Organisation']['uuid'];
        $ids = [];
        for ($i = 0; $i < $count; $i++) {
            $ids[] = $this->insert('Note', [
                'object_uuid' => $this->events[0]['uuid'],
                'object_type' => 'Event',
                'authors' => $this->admin['email'],
                'org_uuid' => $org,
                'orgc_uuid' => $org,
                'created' => $this->now(),
                'modified' => $this->now(),
                'distribution' => 0,
                'note' => $this->nameOf('note'),
                'language' => 'en',
            ])['id'];
        }
        return $ids;
    }

    /**
     * @return int[] ids, ascending
     */
    private function collections($count)
    {
        $ids = [];
        for ($i = 0; $i < $count; $i++) {
            $ids[] = $this->insert('Collection', [
                'org_id' => $this->admin['org_id'],
                'orgc_id' => $this->admin['org_id'],
                'user_id' => $this->admin['id'],
                'created' => $this->now(),
                'modified' => $this->now(),
                'distribution' => 0,
                'name' => $this->nameOf('collection'),
                'type' => 'collection',
                'description' => '',
            ])['id'];
        }
        return $ids;
    }

    private function runner(array $user)
    {
        $controller = new MispqlController(new CakeRequest(null, false), new CakeResponse());
        $controller->User = ClassRegistry::init('User');
        $controller->RestSearch = new RestSearchComponent(new ComponentCollection());
        $runRestSearch = Closure::bind(function (...$arguments) {
            return $this->_runRestSearch(...$arguments);
        }, $controller, MispqlController::class);
        $tables = new MispQLTables([MispQLCakeBackend::class, 'orderFields']);
        $backend = new MispQLCakeBackend($user, $tables, new ACLComponent(new ComponentCollection()), $runRestSearch);
        return new MispQLRunner($tables, $backend);
    }

    private static function decoded($value)
    {
        return json_decode(json_encode($value), true);
    }

    /**
     * The rows the model's own restSearch returns for a body.
     */
    private function restSearchRows($model, array $user, array $body, $rowKey)
    {
        $query = $body['query'] ?? null;
        unset($body['query']);
        $count = 0;
        $view = false;
        $skipped = 0;
        $result = ClassRegistry::init($model)->restSearch(
            $user,
            $body['returnFormat'],
            $body,
            false,
            false,
            $count,
            $view,
            $skipped,
            $query
        );
        $reply = json_decode($result->intoString(), true);
        if (isset($reply['response'][$rowKey])) {
            return $reply['response'][$rowKey];
        }
        return array_map(function ($item) use ($rowKey) {
            return $item[$rowKey] + array_diff_key($item, [$rowKey => true]);
        }, $reply['response']);
    }

    public function testRowsAreTheRowsRestSearchReturns()
    {
        $attributes = $this->attributes('ip-src', 9);
        $tags = $this->tags(4);
        $clusters = $this->clusters(5);
        $reports = $this->eventReports(3);
        $notes = $this->notes(3);
        $collections = $this->collections(3);
        $objects = $this->objects(3);
        $organisations = [$this->fixture->org(), $this->fixture->org(), $this->fixture->org()];
        $statements = [
            'MispAttribute' => [
                "SELECT * FROM attributes WHERE type = 'ip-src' AND id >= $attributes[0] "
                    . 'ORDER BY id DESC LIMIT 4 OFFSET 4',
                'Attribute',
            ],
            'Tag' => ["SELECT * FROM tags WHERE name LIKE '$this->token:%' ORDER BY name LIMIT 3", 'Tag'],
            'GalaxyCluster' => [
                "SELECT * FROM galaxy_clusters WHERE id >= $clusters[0] LIMIT 2 OFFSET 2",
                'GalaxyCluster',
            ],
            'EventReport' => ["SELECT * FROM event_reports WHERE id >= $reports[0] LIMIT 2", 'EventReport'],
            'Note' => ["SELECT * FROM notes WHERE id >= $notes[0] LIMIT 2", 'Note'],
            'Collection' => ["SELECT * FROM collections WHERE id >= $collections[0] LIMIT 2", 'Collection'],
            'Organisation' => [
                "SELECT * FROM organisations WHERE id >= $organisations[0] ORDER BY name DESC LIMIT 3",
                'Organisation',
            ],
            'MispObject' => [
                "SELECT * FROM objects WHERE object_name = 'file' AND id >= $objects[0] LIMIT 2",
                'Object',
            ],
        ];
        $runner = $this->runner($this->admin);
        foreach ($statements as $model => list($statement, $rowKey)) {
            $reply = $runner->run($statement);
            $expected = $this->restSearchRows($model, $this->admin, $reply['request']['body'], $rowKey);
            $this->assertNotEmpty($expected, "$statement: nothing to compare");
            $this->assertSame($expected, self::decoded($reply['rows']), $statement);
            $this->assertNull($reply['total'], $statement);
            $this->assertSame(array_fill(0, count($expected), $rowKey), array_column($reply['records'], 'type'));
            $this->assertSame(array_map('strval', array_column($expected, 'id')), array_column($reply['records'], 'id'));
            if ($rowKey !== 'Tag') {
                $this->assertSame(array_column($expected, 'uuid'), array_column($reply['records'], 'uuid'), $statement);
            }
        }
    }

    public function testEventColumnsAndTotal()
    {
        $first = $this->events[0]['id'];
        $reply = $this->runner($this->admin)
            ->run("SELECT id, info, org FROM events WHERE id >= $first ORDER BY id LIMIT 3");
        $expected = $this->restSearchRows('Event', $this->admin, $reply['request']['body'], 'Event');
        $this->assertCount(3, $expected);
        $this->assertSame(1, $reply['request']['body']['metadata']);
        $this->assertSame(['id', 'info', 'Orgc.name'], $reply['columns']);
        $this->assertSame(array_map(function ($event) {
            return ['id' => $event['id'], 'info' => $event['info'], 'Orgc.name' => $event['Orgc']['name']];
        }, $expected), self::decoded($reply['rows']));
        $this->assertSame(array_map(function ($event) {
            return ['type' => 'Event', 'id' => $event['id'], 'uuid' => $event['uuid'], 'label' => $event['info']];
        }, $expected), $reply['records']);
        $events = ClassRegistry::init('Event')->find('count', ['conditions' => ['Event.id >=' => $first]]);
        $this->assertSame($events, $reply['total']);
    }

    public function testCounts()
    {
        $runner = $this->runner($this->admin);
        $first = $this->events[0]['id'];
        $this->tags(4);
        $attributes = $this->attributes('ip-src', 3);
        $events = ClassRegistry::init('Event')->find('count', ['conditions' => ['Event.id >=' => $first]]);
        $this->assertSame($events, $runner->run("SELECT COUNT(*) FROM events WHERE id >= $first")['count']);
        $tags = ClassRegistry::init('Tag')->find('count', ['conditions' => ['Tag.name LIKE' => "$this->token:%"]]);
        $this->assertSame(4, $tags);
        $this->assertSame($tags, $runner->run("SELECT COUNT(*) FROM tags WHERE name LIKE '$this->token:%'")['count']);
        $reply = $runner->run(sprintf(
            "SELECT COUNT(*) FROM attributes WHERE type = 'ip-src' AND id >= %d AND id <= %d",
            $attributes[0],
            $attributes[2]
        ));
        $this->assertIsInt($reply['count']);
    }

    public function testDescribeIsWhatEachTableDescribes()
    {
        $runner = $this->runner($this->admin);
        $tables = new MispQLTables([MispQLCakeBackend::class, 'orderFields']);
        foreach (self::DESCRIBED as $table => list($class, $models, $argument)) {
            $described = $this->queryDescribe($class, $models, $argument);
            $reply = self::decoded($runner->run("DESCRIBE $table"));
            foreach ($reply['fields'] as $name => $field) {
                $this->assertNotEmpty($field['description'] ?? null, "$table.$name says what it means");
                unset($reply['fields'][$name]['description']);
            }
            $this->assertSame($described['tables'][$table]['fields'], $reply['fields'], $table);
            $this->assertSame($described['limits'], $reply['limits'], $table);
            $sortable = $described['tables'][$table]['sortable'];
            foreach ($tables->sortable($table) as $name => $target) {
                $this->assertContains($target, $sortable, "$table: $name");
            }
        }
    }

    /**
     * @return array what the controller's queryDescribe action sends
     */
    private function queryDescribe($class, array $models, $argument)
    {
        $controller = new $class(new CakeRequest(null, false), new CakeResponse());
        foreach ($models as $model) {
            $controller->$model = ClassRegistry::init($model);
        }
        $user = $this->admin;
        $controller->Auth = new class($user) {
            private $user;

            public function __construct(array $user)
            {
                $this->user = $user;
            }

            public function user($key = null)
            {
                return $key === null ? $this->user : $this->user[$key];
            }
        };
        $controller->IndexFilter = new class {
            public function isRest()
            {
                return true;
            }
        };
        $controller->RestResponse = new class {
            public function viewData($data, $format = false)
            {
                return $data;
            }
        };
        return self::decoded($argument === null ? $controller->queryDescribe() : $controller->queryDescribe($argument));
    }

    public function testErrorsFromTheTablesValidators()
    {
        $runner = $this->runner($this->admin);
        $statement = "SELECT * FROM events WHERE colour = 'x' AND id = 'seven' LIMIT 1";
        try {
            $runner->run($statement);
            $this->fail('the statement ran');
        } catch (MispQLErrors $e) {
            $this->assertSame(
                [
                    ['unknown_field', 'colour', 'query.AND[0].<unknown>'],
                    ['bad_type', "id = 'seven'", 'query.AND[1].id'],
                ],
                array_map(function ($error) use ($statement) {
                    $fragment = mb_substr($statement, $error['start'], $error['end'] - $error['start']);
                    return [$error['code'], $fragment, $error['path']];
                }, $e->errors)
            );
        }
        $explained = $runner->explain(
            "SELECT * FROM tags WHERE id = 1 LIMIT 1; USE other; SELECT * FROM tags WHERE colour = 'x' LIMIT 1"
        );
        $this->assertSame([true, true, false], array_column($explained['statements'], 'validated'));
    }

    public function testMispFormatsComeBackAsRestSearchRanThem()
    {
        $domains = $this->attributes('domain', 3);
        $reply = $this->runner($this->admin)->run(
            "SELECT * FROM attributes WHERE type = 'domain' AND id >= $domains[0] LIMIT 2 FORMAT csv"
        );
        $this->assertSame(['export', 'Attribute'], [$reply['kind'], $reply['scope']]);
        $this->assertSame(['csv', 'csv'], [$reply['run']['returnFormat'], $reply['run']['responseType']]);
        $this->assertStringStartsWith('uuid,event_id,', $reply['run']['result']->intoString());
    }

    public function testTheRoleLimitIsAppliedAndReported()
    {
        $user = $this->lesser;
        $user['Role']['restsearch_limit_result'] = 30;
        $runner = $this->runner($user);
        $first = [
            'attributes' => $this->attributes('ip-src', 31)[0],
            'objects' => $this->objects(11)[0],
            'events' => $this->events[0]['id'],
        ];
        // Divided for objects and events, as on their own controllers
        foreach (['attributes' => 30, 'objects' => 10, 'events' => 3] as $table => $allowed) {
            $reply = $runner->run("SELECT id FROM $table WHERE id >= $first[$table]");
            $this->assertCount($allowed, $reply['rows'], $table);
            $this->assertSame(
                ["the role's restSearch limit stopped this search at $allowed rows"],
                $reply['warnings'],
                $table
            );
        }
        $this->assertSame([], $runner->run("SELECT id FROM attributes WHERE id >= $first[attributes] LIMIT 5")['warnings']);

        // Past the first page, restSearch would page by the role's limit
        foreach (['attributes' => 30, 'events' => 3] as $table => $allowed) {
            try {
                $runner->run("SELECT id FROM $table WHERE id >= $first[$table] LIMIT 50 OFFSET 50");
                $this->fail("$table: the statement ran");
            } catch (MispQLErrors $e) {
                $this->assertSame(
                    [['bad_clause', "the role's restSearch limit allows at most $allowed rows per request "
                        . "(LIMIT 50 asked); use LIMIT $allowed or smaller with OFFSET"]],
                    array_map(function ($error) {
                        return [$error['code'], $error['message']];
                    }, $e->errors),
                    $table
                );
            }
        }
        $this->assertSame(
            'search',
            $runner->run("SELECT id FROM attributes WHERE id >= $first[attributes] LIMIT 30 OFFSET 30")['kind']
        );
    }

    public function testTheEndpointsAndEachTableKeepTheirAcl()
    {
        $acl = new ACLComponent(new ComponentCollection());
        $this->assertTrue($acl->checkAccess($this->lesser, 'mispql', 'run', false));
        $without = $this->lesser;
        $without['Role']['perm_complex_query'] = false;
        foreach (['run', 'explain'] as $action) {
            try {
                $acl->checkAccess($without, 'mispql', $action, false);
                $this->fail("$action allowed without perm_complex_query");
            } catch (ForbiddenException $e) {
            }
        }

        Configure::write('Security.hide_organisation_index_from_users', true);
        $user = $this->lesser;
        $user['Role']['perm_sharing_group'] = false;
        $runner = $this->runner($user);
        $this->assertNotContains('organisations', $runner->run('SHOW TABLES')['tables']);
        $this->assertContains('attributes', $runner->run('SHOW TABLES')['tables']);
        $refused = [
            'SELECT * FROM organisations LIMIT 1',
            'SELECT COUNT(*) FROM organisations WHERE id > 0',
            'DESCRIBE organisations',
        ];
        foreach ($refused as $statement) {
            try {
                $runner->run($statement);
                $this->fail("$statement ran");
            } catch (ForbiddenException $e) {
            }
        }
        $user['Role']['perm_sharing_group'] = true;
        $this->assertCount(1, $this->runner($user)->run('SELECT * FROM organisations LIMIT 1')['rows']);
    }

    public function testWhoami()
    {
        $this->assertSame(
            [
                'email' => $this->lesser['email'],
                'role' => $this->lesser['Role']['name'],
                'org' => $this->lesser['Organisation']['name'],
            ],
            array_intersect_key($this->runner($this->lesser)->run('WHOAMI'), array_flip(['email', 'role', 'org']))
        );
    }
}

<?php
/**
 * Attribute finds and the restSearch filter builders match the value columns
 * on the dictionary ids: conditions in a find (callbacks on or 'before'),
 * the attribute-, event- and object-scope value filters (a short eventid list
 * bounding them), the event- and object-scope wildcards, the finds that named
 * the value field in their conditions or wrapped a value column in a
 * function, a proposal search checking its pattern per row, and the attribute
 * fetch, which resolves its conditions once and reads the values of its
 * correlations at once. Proposal finds check their patterns per row; the
 * event's paginated lists and the event index filters match on the ids. The
 * freetext related attributes and sightings by value resolve their values in
 * one statement; freetext feed correlations, the instance cache, similar
 * objects and fetched proposals read the values from the dictionary.
 * The tests hide the value virtual field and the text columns from every
 * attribute model (and from the proposal models where a test adds proposals)
 * and point the stored text away from the dictionary, so a condition left on
 * either finds nothing or fails.
 *
 * Every test runs in a transaction that is rolled back. Skipped unless
 * ATTRIBUTE_VALUE_DB_TESTS is set, and it boots the real application, so it
 * must run on its own:
 *     ATTRIBUTE_VALUE_DB_TESTS=1 ./app/Vendor/bin/phpunit app/Test/AttributeValueFilterDbTest.php
 */

use PHPUnit\Framework\TestCase;

class AttributeValueFilterDbTest extends TestCase
{
    const OBJECT_ID = 2147483000;

    private static $booted = false;

    /** @var MispAttribute */
    private $attribute;

    /** @var Event */
    private $event;

    /** @var DboSource */
    private $db;

    /** @var string */
    private $token;

    /** @var array */
    private $user;

    /** @var DbFixture */
    private $fixture;

    /** @var int[] */
    private $events;

    /** @var array name => attribute id */
    private $ids = [];

    /** @var bool */
    private $cachedMethods;

    /** @var bool */
    private $fullDebug;

    /** @var mixed */
    private $currentUserId;

    /** @var array spl_object_id => the virtual fields it had */
    private $virtualFields = [];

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
            require_once __DIR__ . '/AttributeValueTextSupport.php';
            require_once __DIR__ . '/DbFixtureSupport.php';
            App::uses('ClassRegistry', 'Utility');
            App::uses('AttributeValue', 'Model');
            App::uses('CakeText', 'Utility');
            AttributeValue::$strictConditions = true;
            self::$booted = true;
        }
        $this->attribute = ClassRegistry::init('MispAttribute');
        $this->event = $this->attribute->Event;
        $this->db = $this->attribute->getDataSource();
        if (!($this->db instanceof Mysql)) {
            // Skipped before the fixture exists: nothing for tearDown to clean up
            $this->db = null;
            $this->markTestSkipped('MySQL/MariaDB only.');
        }
        $this->cachedMethods = $this->db->cacheMethods;
        $this->fullDebug = $this->db->fullDebug;
        $this->db->begin();
        $this->token = 'avflt' . bin2hex(random_bytes(4));
        $this->fixture = new DbFixture();
        $this->user = $this->fixture->admin();
        // The analyst data behaviour reads the request's user from here
        $this->currentUserId = Configure::read('CurrentUserId');
        Configure::write('CurrentUserId', $this->user['id']);
        $this->events = [
            $this->fixture->event($this->user)['id'],
            $this->fixture->event($this->user)['id'],
        ];
        $this->createFixture();
        $this->hideTextColumnsAndValueField();
        $this->db->fullDebug = true;
    }

    protected function tearDown(): void
    {
        if (!$this->db) {
            return;
        }
        AttributeValue::$strictConditions = true;
        Configure::write('CurrentUserId', $this->currentUserId);
        $this->db->cacheMethods = $this->cachedMethods;
        $this->db->fullDebug = $this->fullDebug;
        foreach ($this->attributeModels() as $key => $model) {
            $model->schema(true);
            if (isset($this->virtualFields[$key])) {
                $model->virtualFields = $this->virtualFields[$key];
            }
        }
        foreach ($this->proposalModels() as $model) {
            $model->schema(true);
        }
        $this->db->rollback();
    }

    private function exec($sql)
    {
        $statement = $this->db->rawQuery($sql);
        if (!($statement instanceof PDOStatement)) {
            return [];
        }
        $rows = $statement->columnCount() > 0 ? $statement->fetchAll(PDO::FETCH_ASSOC) : [];
        $statement->closeCursor();
        return $rows;
    }

    private function createFixture()
    {
        $t = $this->token;
        list($first, $second) = $this->events;
        $this->ids['domain'] = $this->create($first, 'domain', "$t.example.org");
        $this->ids['composite'] = $this->create($first, 'domain|ip', "{$t}a.example|192.0.2.7");
        $this->ids['tick'] = $this->create($first, 'text', "{$t}`tick");
        $this->ids['object'] = $this->create($first, 'domain', "{$t}obj.example.org");
        $this->ids['other'] = $this->create($second, 'domain', "$t-two.example.org");
        $this->ids['regkey'] = $this->create($second, 'regkey|value', "HKLM\\Software\\$t|{$t}rv-data");

        $this->exec(sprintf(
            "UPDATE attributes SET object_id = %d, object_relation = 'domain' WHERE id = %d",
            self::OBJECT_ID,
            $this->ids['object']
        ));
        AttributeValueTextSupport::diverge($this->db, 'attributes', sprintf(
            "UPDATE attributes SET value1 = 'column-%1\$s', value2 = IF(value2 = '', '', 'column-%1\$s') WHERE id IN (%2\$s)",
            $t,
            implode(', ', $this->ids)
        ));
    }

    private function create($eventId, $type, $value)
    {
        $this->attribute->create();
        $saved = $this->attribute->save(['Attribute' => [
            'event_id' => $eventId,
            'category' => $this->attribute->typeDefinitions[$type]['default_category'],
            'type' => $type,
            'value' => $value,
            'distribution' => 5,
            'to_ids' => 0,
            'disable_correlation' => 1,
        ]]);
        $this->assertNotFalse($saved, json_encode($this->attribute->validationErrors));
        return (int)$this->attribute->id;
    }

    private function attributeModels()
    {
        // A later test can leave the registry holding another instance
        $models = [spl_object_id($this->attribute) => $this->attribute];
        foreach (ClassRegistry::keys() as $key) {
            $object = ClassRegistry::getObject($key);
            if ($object instanceof MispAttribute) {
                $models[spl_object_id($object)] = $object;
            }
        }
        return $models;
    }

    private function hideTextColumnsAndValueField()
    {
        $this->attribute->Event->Object->Attribute;
        $property = new ReflectionProperty('Model', '_schema');
        foreach ($this->attributeModels() as $key => $model) {
            $schema = $model->schema();
            unset($schema['value1'], $schema['value2']);
            $property->setValue($model, $schema);
            $this->virtualFields[$key] = $model->virtualFields;
            unset($model->virtualFields['value']);
        }
        $this->db->cacheMethods = false;
    }

    /**
     * Attributes for one test only, with their stored text diverged too.
     *
     * @param array $specs name => [event id, type, value]
     * @return void
     */
    private function addFixtures(array $specs)
    {
        foreach ($this->attributeModels() as $model) {
            $model->schema(true);
        }
        $added = [];
        foreach ($specs as $name => $spec) {
            $added[] = $this->ids[$name] = $this->create(...$spec);
        }
        AttributeValueTextSupport::diverge($this->db, 'attributes', sprintf(
            "UPDATE attributes SET value1 = 'column-%1\$s', value2 = IF(value2 = '', '', 'column-%1\$s') WHERE id IN (%2\$s)",
            $this->token,
            implode(', ', $added)
        ));
        $this->hideTextColumnsAndValueField();
    }

    private function proposalModels()
    {
        $models = [];
        foreach (ClassRegistry::keys() as $key) {
            $object = ClassRegistry::getObject($key);
            if ($object instanceof ShadowAttribute) {
                $models[spl_object_id($object)] = $object;
            }
        }
        return $models;
    }

    /**
     * Proposals in the first event with the token as their comment, their
     * stored text diverged and their text columns hidden.
     *
     * @param array $specs name => [type, value]
     * @return array name => proposal id
     */
    private function addProposals(array $specs)
    {
        $event = $this->event->find('first', [
            'recursive' => -1,
            'conditions' => ['Event.id' => $this->events[0]],
            'fields' => ['Event.id', 'Event.uuid', 'Event.orgc_id'],
        ])['Event'];
        $proposal = ClassRegistry::init('ShadowAttribute');
        foreach ($this->proposalModels() as $model) {
            $model->schema(true);
        }
        $ids = [];
        foreach ($specs as $name => $spec) {
            list($type, $value) = $spec;
            $proposal->create();
            $saved = $proposal->save(['ShadowAttribute' => [
                'event_id' => $event['id'],
                'event_uuid' => $event['uuid'],
                'event_org_id' => $event['orgc_id'],
                'org_id' => $event['orgc_id'],
                'old_id' => 0,
                'type' => $type,
                'category' => $this->attribute->typeDefinitions[$type]['default_category'],
                'value' => $value,
                'comment' => $this->token,
            ]]);
            $this->assertNotFalse($saved, json_encode($proposal->validationErrors));
            $ids[$name] = (int)$proposal->id;
        }
        AttributeValueTextSupport::diverge($this->db, 'shadow_attributes', sprintf(
            "UPDATE shadow_attributes SET value1 = 'column-%1\$s', value2 = IF(value2 = '', '', 'column-%1\$s') WHERE id IN (%2\$s)",
            $this->token,
            implode(', ', $ids)
        ));
        $property = new ReflectionProperty('Model', '_schema');
        foreach ($this->proposalModels() as $model) {
            $schema = $model->schema();
            unset($schema['value1'], $schema['value2']);
            $property->setValue($model, $schema);
        }
        return $ids;
    }

    /**
     * A default correlation between two attributes, as the engine writes it.
     *
     * @param int $a
     * @param int $b
     * @return void
     */
    private function correlate($a, $b)
    {
        $rows = array_column($this->exec(sprintf(
            'SELECT a.id, a.event_id, a.object_id, a.distribution, e.org_id, e.distribution AS event_distribution FROM attributes a JOIN events e ON e.id = a.event_id WHERE a.id IN (%d, %d)',
            $a,
            $b
        )), null, 'id');
        $columns = [];
        $values = [];
        foreach (['' => $rows[$a], '1_' => $rows[$b]] as $prefix => $row) {
            foreach (['attribute_id' => 'id', 'object_id' => 'object_id', 'event_id' => 'event_id', 'org_id' => 'org_id', 'distribution' => 'distribution', 'object_distribution' => 'distribution', 'event_distribution' => 'event_distribution'] as $column => $source) {
                $columns[] = '`' . $prefix . $column . '`';
                $values[] = (int)$row[$source];
            }
        }
        $this->exec(sprintf(
            'INSERT INTO default_correlations (%s, value_id) VALUES (%s, 1)',
            implode(', ', $columns),
            implode(', ', $values)
        ));
    }

    /**
     * @return EventsController With the test's user signed in.
     */
    private function eventsController()
    {
        App::uses('EventsController', 'Controller');
        $controller = new EventsController(new CakeRequest(null, false), new CakeResponse());
        $controller->Event = $this->event;
        $controller->Auth = $this->auth();
        return $controller;
    }

    /**
     * @return object An Auth component with the test's user signed in.
     */
    private function auth()
    {
        return new class($this->user) {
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
    }

    private function ids(...$names)
    {
        $ids = [];
        foreach ($names as $name) {
            $ids[] = $this->ids[$name];
        }
        sort($ids);
        return $ids;
    }

    private function select(array $conditions, $callbacks = true)
    {
        $ids = array_map('intval', $this->attribute->find('column', [
            'conditions' => ['AND' => [['Attribute.id' => array_values($this->ids)], $conditions]],
            'fields' => ['Attribute.id'],
            'callbacks' => $callbacks,
        ]));
        sort($ids);
        return $ids;
    }

    /**
     * A read that no hook carries to the ids reads the text columns: their
     * diverged text while they exist, an unknown column once they are dropped.
     */
    private function assertReadsTheTextColumns($table, callable $read, array $whileTheyExist)
    {
        if (AttributeValueTextSupport::present($this->db, $table)) {
            $this->assertSame($whileTheyExist, $read());
            return;
        }
        try {
            $read();
        } catch (PDOException $e) {
            $this->assertStringContainsString('Unknown column', $e->getMessage());
            return;
        }
        $this->fail('A read of the dropped text columns returned rows');
    }

    private function eventIds(array $params)
    {
        $ids = array_map('intval', $this->event->filterEventIds($this->user, $params));
        sort($ids);
        return $ids;
    }

    private function statements($pattern)
    {
        $out = [];
        foreach ($this->db->getLog(false, false)['log'] as $entry) {
            if (preg_match($pattern, $entry['query'])) {
                $out[] = $entry['query'];
            }
        }
        return $out;
    }

    private function clearLog()
    {
        $this->db->getLog(false, true);
    }

    /**
     * @return int Patterns resolved ahead: dictionary scans of their own,
     *   not a dictionary subquery inside the find.
     */
    private function resolvedPatterns()
    {
        return count($this->statements('/^(?:\/\*.*?\*\/ )?SELECT `id` FROM `attribute_values` WHERE `value` LIKE/'));
    }

    /**
     * Objects 0 and 2 in the first event, 1 in the second; object 2 has no
     * attributes. Generated ids: an explicit one would move the table's
     * AUTO_INCREMENT, which a rollback keeps.
     * @return int[]
     */
    private function createObjects()
    {
        list($first, $second) = $this->events;
        $objects = [];
        foreach ([$first, $second, $first] as $eventId) {
            $this->exec(sprintf(
                "INSERT INTO objects (name, `meta-category`, template_uuid, template_version, event_id, uuid, timestamp, distribution, comment, deleted) VALUES ('domain-ip', 'network', '%s', 1, %d, '%s', %d, 5, '', 0)",
                CakeText::uuid(),
                $eventId,
                CakeText::uuid(),
                time()
            ));
            $objects[] = (int)$this->exec('SELECT LAST_INSERT_ID() AS id')[0]['id'];
        }
        $this->exec(sprintf('UPDATE attributes SET object_id = %d WHERE id = %d', $objects[0], $this->ids['object']));
        $this->exec(sprintf('UPDATE attributes SET object_id = %d WHERE id = %d', $objects[1], $this->ids['regkey']));
        return $objects;
    }

    private function objectIds(array $params, array $objects, ?array $user = null)
    {
        $user = $user ?? $this->user;
        $object = $this->attribute->Event->Object;
        $conditions = $object->buildFilterConditions($user, $params);
        $found = $object->fetchObjects($user, [
            'conditions' => ['AND' => [['Object.id' => $objects], $conditions]],
            'metadata' => 1,
        ]);
        $ids = array_map('intval', array_column(array_column($found, 'Object'), 'id'));
        sort($ids);
        return $ids;
    }

    private function fetchedIds(array $params)
    {
        // No id list here, it would bound the find by itself
        $conditions = $this->attribute->buildFilterConditions($this->user, $params, true);
        $found = $this->attribute->fetchAttributes($this->user, [
            'conditions' => $conditions,
            'flatten' => 1,
        ]);
        $ids = array_map('intval', array_column(array_column($found, 'Attribute'), 'id'));
        sort($ids);
        return $ids;
    }

    public function testAFindMatchesTheValueColumnsOnTheIds()
    {
        $t = $this->token;

        $this->assertSame($this->ids('domain'), $this->select(['Attribute.value1' => strtoupper("$t.example.org")]));
        $this->assertSame($this->ids('composite'), $this->select(['Attribute.value' => "{$t}a.example|192.0.2.7"]));
        $this->assertSame($this->ids('regkey'), $this->select(['Attribute.value2 LIKE' => "{$t}rv%"]));
        $this->assertSame(
            $this->ids('composite', 'tick', 'object', 'other', 'regkey'),
            $this->select(['Attribute.value1 !=' => "$t.example.org"])
        );
        $this->assertSame($this->ids('domain'), $this->select(['Attribute.value1' => "$t.example.org"], 'before'));
        // Without callbacks there is no beforeFind
        $this->assertReadsTheTextColumns('attributes', function () use ($t) {
            return $this->select(['Attribute.value1' => "$t.example.org"], false);
        }, []);
    }

    public function testTheAttributeScopeValueFilterMatchesOnTheIds()
    {
        $t = $this->token;
        $cases = [
            [strtoupper("$t.example.org"), ['domain']],
            [["$t.example.org", "$t-two.example.org"], ['domain', 'other']],
            ["%{$t}rv%", ['regkey']],
            ["!$t.example.org", ['composite', 'tick', 'object', 'other', 'regkey']],
            [['OR' => ["%$t%"], 'NOT' => ["%.example.org"]], ['composite', 'tick', 'regkey']],
            ["192.0.2.7", ['composite']],
        ];
        foreach ($cases as $case) {
            list($value, $expected) = $case;
            $params = ['value' => $value];
            $conditions = $this->event->set_filter_value($params, [], ['filter' => 'value', 'context' => 'Attribute']);
            $this->assertSame($this->ids(...$expected), $this->select($conditions), json_encode($value));
        }
    }

    public function testTheEventScopeValueFilterMatchesOnTheIds()
    {
        $t = $this->token;
        list($first, $second) = $this->events;
        $cases = [
            [strtoupper("$t.example.org"), [$first]],
            [["$t.example.org", "$t-two.example.org"], [$first, $second]],
            ["!$t.example.org", [$second]],
            ["{$t}`tick", [$first]],
            ["%{$t}rv%", [$second]],
            [['AND' => ["$t.example.org", "{$t}`tick"]], [$first]],
            [['AND' => ["$t.example.org", "$t-two.example.org"]], []],
        ];
        foreach ($cases as $case) {
            list($value, $expected) = $case;
            $this->clearLog();
            $this->assertSame($expected, $this->eventIds(['eventid' => $this->events, 'value' => $value]), json_encode($value));
            $events = $this->statements('/`events` AS `Event`/');
            $this->assertNotEmpty($events);
            foreach ($events as $sql) {
                $this->assertStringContainsString('value1_id', $sql);
                $this->assertNotRegExp('/value[12](?!_id)|USE INDEX/', $sql);
            }
        }
    }

    public function testADefangedValueAlsoFindsItsRefangedForm()
    {
        $t = $this->token;
        list($first, $second) = $this->events;
        $this->addFixtures([
            'url' => [$first, 'url', "http://$t.example.org/path"],
            'ipv6' => [$second, 'ip-dst', '2001:db8::1'],
            // Not a type that is refanged when saved
            'defanged' => [$second, 'text', "$t-two[.]example[.]org"],
        ]);
        $cases = [
            ["{$t}[.]example[.]org", ['domain'], [$first]],
            ["hxxp://{$t}[.]example[.]org/path", ['url'], [$first]],
            ["%hxxp://{$t}[.]example%", ['url'], [$first]],
            ['2001[:]0db8[:][:]1', ['ipv6'], [$second]],
            ["{$t}-two[.]example[.]org", ['other', 'defanged'], [$second]],
            ["{$t}-two.example.org", ['other'], [$second]],
            ["!{$t}[.]example[.]org", ['composite', 'tick', 'object', 'other', 'regkey', 'url', 'ipv6', 'defanged'], [$second]],
        ];
        foreach ($cases as $case) {
            list($value, $attributes, $events) = $case;
            $params = ['value' => $value];
            $conditions = $this->event->set_filter_value($params, [], ['filter' => 'value', 'context' => 'Attribute']);
            $this->assertSame($this->ids(...$attributes), $this->select($conditions), $value);
            $this->assertSame($events, $this->eventIds(['eventid' => $this->events, 'value' => $value]), $value);
        }
        // Each value of an AND may match in either form
        $both = ['AND' => ["{$t}[.]example[.]org", "hxxp://{$t}[.]example[.]org/path"]];
        $this->assertSame([$first], $this->eventIds(['eventid' => $this->events, 'value' => $both]));

        $controller = $this->eventsController();
        foreach (['__quickFilter' => "{$t}[.]example", '__filterOnAttributeValue' => "{$t}[.]example"] as $name => $value) {
            $method = new ReflectionMethod($controller, $name);
            $method->setAccessible(true);
            $found = $method->invoke($controller, $value);
            $found = $name === '__quickFilter' ? $found : $found[0];
            $this->assertSame([$first], array_values(array_unique(array_map('intval', $found))), $name);
        }
    }

    public function testAShortEventidListBoundsTheValueSubquery()
    {
        $t = $this->token;
        list($first, $second) = $this->events;
        $uuid = $this->event->find('first', [
            'recursive' => -1,
            'conditions' => ['Event.id' => $first],
            'fields' => ['Event.uuid'],
        ])['Event']['uuid'];
        $cases = [
            [['eventid' => $this->events], false],
            [[], true],
            [['eventid' => [$first, $second, $uuid]], true],
        ];
        foreach ($cases as $case) {
            list($params, $resolved) = $case;
            $this->clearLog();
            $this->assertSame([$second], $this->eventIds($params + ['value' => "%{$t}rv%"]), json_encode($params));
            $this->assertCount($resolved ? 1 : 0, $this->statements('/`attribute_values` WHERE `value` LIKE .* LIMIT \d+$/'), json_encode($params));
            $this->assertCount($resolved ? 0 : 1, $this->statements('/`events` AS `Event`.*attribute_values/s'), json_encode($params));
        }
    }

    public function testTheEventScopeWildcardResolvesThePatternOnce()
    {
        $t = $this->token;
        list($first, $second) = $this->events;

        $this->assertSame([$second], $this->eventIds(['wildcard' => "%{$t}rv%"]));

        $this->clearLog();
        $this->assertSame([$first, $second], $this->eventIds(['wildcard' => "%$t%"]));
        $this->assertCount(1, $this->statements('/FROM `attribute_values` WHERE `value` LIKE/'));
    }

    public function testTheObjectScopeValueFilterMatchesOnTheIds()
    {
        $t = $this->token;
        list($first, $second) = $this->events;
        $objects = $this->createObjects();
        list($a, $b, $empty) = $objects;
        $cases = [
            [['value' => "{$t}OBJ.example.org"], [$a]],
            [['value' => "%{$t}rv%"], [$b]],
            [['value' => ["{$t}obj.example.org", "{$t}rv-data"]], [$a, $b]],
            [['value' => ['AND' => ["{$t}obj.example.org", "{$t}rv-data"]]], []],
            // An object without attributes matches no value, also a negated one
            [['value' => "!{$t}obj.example.org", 'eventid' => $this->events], [$b]],
            [['value' => "%{$t}%", 'type' => 'regkey|value'], [$b]],
            [['type' => 'domain', 'value' => "%{$t}%", 'eventid' => [$first]], [$a]],
        ];
        foreach ($cases as $case) {
            list($params, $expected) = $case;
            $this->clearLog();
            $this->assertSame($expected, $this->objectIds($params, $objects), json_encode($params));
            $statements = $this->statements('/`objects`(?: AS)? `Object`/');
            $this->assertCount(1, $statements);
            $this->assertNotRegExp('/value[12](?!_id)/', $statements[0]);
            // Not repeated inside the subquery of another attribute filter
            $this->assertNotRegExp('/SELECT `Attribute`.`object_id` FROM(?:(?!GROUP BY).)*value1_id/s', $statements[0]);
        }
    }

    public function testAShortEventidListBoundsTheObjectValueSubquery()
    {
        $t = $this->token;
        list($first, $second) = $this->events;
        $objects = $this->createObjects();
        $uuid = $this->event->field('uuid', ['Event.id' => $first]);
        $cases = [
            [['eventid' => $this->events], false],
            [[], true],
            [['eventid' => [$first, $second, $uuid]], true],
        ];
        foreach ($cases as $case) {
            list($params, $resolved) = $case;
            $this->clearLog();
            $this->assertSame([$objects[1]], $this->objectIds($params + ['value' => "%{$t}rv%"], $objects), json_encode($params));
            $this->assertSame($resolved ? 1 : 0, $this->resolvedPatterns(), json_encode($params));
            $this->assertCount($resolved ? 0 : 1, $this->statements('/`objects`(?: AS)? `Object`.*attribute_values/s'), json_encode($params));
        }
    }

    public function testTheObjectScopeWildcardMatchesThroughTheAttributes()
    {
        $t = $this->token;
        $objects = $this->createObjects();
        list($a, $b) = $objects;

        $this->assertSame([$b], $this->objectIds(['wildcard' => "%{$t}rv%"], $objects));
        $this->clearLog();
        $this->assertSame([$a, $b], $this->objectIds(['wildcard' => "%$t%"], $objects));
        $this->assertSame(1, $this->resolvedPatterns());

        // The event info matches objects without attributes too
        $this->exec(sprintf("UPDATE events SET info = '%s-info' WHERE id = %d", $t, $this->events[0]));
        $this->assertSame([$a, $objects[2]], $this->objectIds(['wildcard' => "$t-info"], $objects));
    }

    public function testTheObjectScopeWildcardMatchesOnlyTheAttributesAnObjectShows()
    {
        $t = $this->token;
        list($first) = $this->events;
        $objects = $this->createObjects();
        $this->addFixtures([
            'hidden' => [$first, 'domain', "{$t}hidden.example"],
            'gone' => [$first, 'domain', "{$t}gone.example"],
        ]);
        $this->exec(sprintf('UPDATE attributes SET object_id = %d, distribution = 0 WHERE id = %d', $objects[0], $this->ids['hidden']));
        $this->exec(sprintf('UPDATE attributes SET object_id = %d, deleted = 1 WHERE id = %d', $objects[0], $this->ids['gone']));
        $this->exec(sprintf('UPDATE events SET distribution = 1, published = 1 WHERE id = %d', $first));
        $outsider = $this->fixture->user($this->fixture->org());

        $this->assertSame([$objects[0]], $this->objectIds(['wildcard' => "%{$t}obj%"], $objects, $outsider));
        $this->assertSame([], $this->objectIds(['wildcard' => "%{$t}hidden%"], $objects, $outsider));
        $this->assertSame([], $this->objectIds(['wildcard' => "%{$t}gone%"], $objects, $outsider));
        $this->assertSame([$objects[0]], $this->objectIds(['wildcard' => "%{$t}hidden%"], $objects));
    }

    public function testAShortEventidListBoundsTheAttributeScopeValuePattern()
    {
        $t = $this->token;
        list($first, $second) = $this->events;
        $uuid = $this->event->field('uuid', ['Event.id' => $first]);
        $cases = [
            [['eventid' => $this->events, 'value' => "%{$t}rv%"], ['regkey'], false],
            [['eventid' => [$first], 'value1' => "%{$t}%"], ['domain', 'composite', 'tick', 'object'], false],
            [['eventid' => [$first, $uuid], 'value' => "%{$t}rv%"], [], true],
            [['value' => "%{$t}rv%"], ['regkey'], true],
        ];
        foreach ($cases as $case) {
            list($params, $expected, $resolved) = $case;
            $this->clearLog();
            $this->assertSame($this->ids(...$expected), $this->fetchedIds($params), json_encode($params));
            $this->assertSame($resolved ? 1 : 0, $this->resolvedPatterns(), json_encode($params));
        }
    }

    public function testAFetchResolvesItsValueConditionsOnce()
    {
        $t = $this->token;
        $count = 0;
        $this->clearLog();
        $found = $this->attribute->fetchAttributes($this->user, [
            'conditions' => ['Attribute.value LIKE' => "%$t%"],
            'flatten' => 1,
        ], $count, true);
        $this->assertSame(count($this->ids), $count);
        $this->assertCount(count($this->ids), $found);
        $this->assertSame(1, $this->resolvedPatterns());

        // restSearch, in pages of two
        $memoryLimit = ini_get('memory_limit');
        $coefficient = Configure::read('MISP.default_attribute_memory_coefficient');
        try {
            ini_set('memory_limit', '1024M');
            Configure::write('MISP.default_attribute_memory_coefficient', 2 / 1024);
            $this->clearLog();
            $tmp = $this->attribute->restSearch($this->user, 'json', [
                'value' => "%$t%",
                'to_ids' => [0, 1],
                'published' => [0, 1],
                'limit' => 100,
            ]);
            $response = json_decode($tmp->intoString(), true)['response']['Attribute'];
        } finally {
            ini_set('memory_limit', $memoryLimit);
            Configure::write('MISP.default_attribute_memory_coefficient', $coefficient);
        }
        $ids = array_map('intval', array_column($response, 'id'));
        sort($ids);
        $this->assertSame($this->ids(...array_keys($this->ids)), $ids);
        $this->assertGreaterThanOrEqual(3, count($this->statements('/`attributes` AS `Attribute`.* LIMIT 2$/s')));
        $this->assertSame(1, $this->resolvedPatterns());
    }

    public function testComplexSearchKeepsItsPageAndCountsInOneQuery()
    {
        $ids = $this->ids(...array_keys($this->ids));
        $memoryLimit = ini_get('memory_limit');
        $coefficient = Configure::read('MISP.default_attribute_memory_coefficient');
        try {
            ini_set('memory_limit', '1024M');
            Configure::write('MISP.default_attribute_memory_coefficient', 2 / 1024);
            $paging = ['limit' => 4, 'page' => 2];
            $query = ['id' => ['IN' => $ids]];
            $tmp = $this->attribute->restSearch($this->user, 'json', $paging,
                false, false, $count, $renderView, $skipped, $query);
            $this->clearLog();
            $total = $this->attribute->restSearch($this->user, 'count', $paging,
                false, false, $count, $renderView, $skipped, $query);
        } finally {
            ini_set('memory_limit', $memoryLimit);
            Configure::write('MISP.default_attribute_memory_coefficient', $coefficient);
        }
        $rows = json_decode($tmp->intoString(), true)['response']['Attribute'];
        $this->assertSame(array_slice($ids, 4, 4), array_map('intval', array_column($rows, 'id')));
        $this->assertSame(count($ids), (int)$total->intoString());
        $this->assertSame(count($ids), $count);
        $this->assertCount(1, $this->statements('/SELECT COUNT\(\*\) AS `count` FROM .*`attributes` AS `Attribute`/s'));
        $this->assertSame([], $this->statements('/`attributes` AS `Attribute`.* LIMIT \d+$/s'));
    }

    public function testBatchingGoesOnPastTheRowsAWarninglistDrops()
    {
        $t = $this->token;
        // In batches of two: [domain, composite] [tick, object] [other, regkey]
        $ids = $this->ids(...array_keys($this->ids));
        $warninglist = ClassRegistry::init('Warninglist');
        $this->attribute->Warninglist = $warninglist;
        $enabled = new ReflectionProperty('Warninglist', 'enabledCache');
        $entries = new ReflectionProperty('Warninglist', 'entriesCache');
        $enabled->setValue($warninglist, [[
            'Warninglist' => ['id' => 0, 'name' => $t, 'type' => 'string', 'category' => 'false_positive'],
            'types' => ['ALL'],
        ]]);
        // The end of the first batch, and the whole second one
        $entries->setValue($warninglist, [0 => array_fill_keys(["{$t}a.example", "{$t}`tick", "{$t}obj.example.org"], true)]);
        $memoryLimit = ini_get('memory_limit');
        $coefficient = Configure::read('MISP.default_attribute_memory_coefficient');
        $search = function (array $paging) use ($ids) {
            $tmp = $this->attribute->restSearch($this->user, 'json', $paging + ['enforceWarninglist' => 1],
                false, false, $count, $renderView, $skipped, ['id' => ['IN' => $ids]]);
            $rows = json_decode($tmp->intoString(), true)['response']['Attribute'];
            return [array_map('intval', array_column($rows, 'id')), $count, $skipped];
        };
        try {
            ini_set('memory_limit', '1024M');
            Configure::write('MISP.default_attribute_memory_coefficient', 2 / 1024);
            $export = $search([]);
            $first = $search(['limit' => 4, 'page' => 1]);
            $second = $search(['limit' => 4, 'page' => 2]);
            // A warninglist drops rows after the fetch: counted by walking them
            $counted = $this->attribute->restSearch($this->user, 'count', ['enforceWarninglist' => 1],
                false, false, $count, $renderView, $skipped, ['id' => ['IN' => $ids]]);
        } finally {
            ini_set('memory_limit', $memoryLimit);
            Configure::write('MISP.default_attribute_memory_coefficient', $coefficient);
            $enabled->setValue($warninglist, null);
            $entries->setValue($warninglist, []);
        }
        // Every row kept, counted as the rows read, and the dropped ones of every batch
        $this->assertSame([$this->ids('domain', 'other', 'regkey'), 6, 3], $export);
        $this->assertSame([$this->ids('domain'), 4, 3], $first);
        $this->assertSame([$this->ids('other', 'regkey'), 2, 0], $second);
        $this->assertSame(3, (int)$counted->intoString());
    }

    public function testIdBreaksTheTiesOfAnOrder()
    {
        $ids = $this->ids(...array_keys($this->ids));
        $this->exec(sprintf('UPDATE attributes SET timestamp = 1700000000 WHERE id IN (%s)', implode(', ', $ids)));
        $this->clearLog();
        $paged = [];
        foreach ([1, 2, 3] as $page) {
            $tmp = $this->attribute->restSearch($this->user, 'json', ['limit' => 2, 'page' => $page, 'order' => 'timestamp desc'],
                false, false, $count, $renderView, $skipped, ['id' => ['IN' => $ids]]);
            $rows = json_decode($tmp->intoString(), true)['response']['Attribute'];
            $paged = array_merge($paged, array_map('intval', array_column($rows, 'id')));
        }
        $this->assertSame(array_reverse($ids), $paged);
        $this->assertCount(3, $this->statements('/ORDER BY `Attribute`\.`timestamp` desc, `Attribute`\.`id` desc\s+LIMIT/'));
        // An order that sorts by id already is left alone
        $params = $this->attribute->restSearch($this->user, 'json', ['order' => ['type', 'id desc']], true);
        $this->assertSame(['Attribute.type asc', 'Attribute.id desc'], $params['order']);
    }

    public function testAFetchReadsTheValuesOfItsCorrelationsAtOnce()
    {
        $sides = [$this->ids['domain'], $this->ids['other'], $this->ids['composite']];
        $this->correlate($sides[0], $sides[1]);
        $this->correlate($sides[2], $sides[1]);

        $this->clearLog();
        $found = $this->attribute->fetchAttributes($this->user, [
            'conditions' => ['Attribute.id' => $sides],
            'includeCorrelations' => true,
            'flatten' => 1,
        ]);
        $this->assertCount(2, $this->statements('/FROM `attribute_values` WHERE `id` IN/'));

        $fields = ['id','event_id','object_id','object_relation','category','type','value','uuid','timestamp','distribution','sharing_group_id','to_ids','comment'];
        $sgids = $this->attribute->SharingGroup->authorizedIds($this->user);
        $related = [];
        foreach ($found as $row) {
            $related[$row['Attribute']['id']] = $row['Attribute']['RelatedAttribute'];
            // As getRelatedAttributes() gives them with the values filled in per find
            $this->assertSame(
                $this->attribute->Correlation->getRelatedAttributes($this->user, $sgids, $row['Attribute'], $fields, true),
                $row['Attribute']['RelatedAttribute']
            );
        }
        $this->assertSame(["$this->token-two.example.org"], array_column($related[$this->ids['domain']], 'value'));
        $this->assertSame(["$this->token.example.org", "{$this->token}a.example|192.0.2.7"], array_column($related[$this->ids['other']], 'value'));
        $this->assertArrayNotHasKey('value1_id', $related[$this->ids['other']][0]);
    }

    public function testTheValueFieldConditionsMatchOnTheIds()
    {
        $t = $this->token;
        list($first) = $this->events;

        $result = $this->event->applyModuleTagChanges($this->user, $first, 'domain', strtoupper("$t.example.org"), []);
        $this->assertTrue($result['matched']);

        $method = new ReflectionMethod('Event', '__findCurrentObjectId');
        $method->setAccessible(true);
        $this->assertEquals(self::OBJECT_ID, $method->invoke($this->event, $first, [
            ['object_relation' => 'domain', 'value' => "{$t}OBJ.example.org", 'type' => 'domain'],
        ]));

        $method = new ReflectionMethod('Event', '__findOriginalUUID');
        $method->setAccessible(true);
        $found = $method->invoke($this->event, 'domain|ip', "{$t}a.example|192.0.2.7", $first);
        $this->assertSame((string)$this->ids['composite'], $found['id']);

        $page = $this->event->fetchPaginatedAttributes($this->user, $first, ['searchFor' => "{$t}a.example|192"]);
        $this->assertSame([(string)$this->ids['composite']], array_column($page['Attribute'], 'id'));
        $this->assertSame("{$t}a.example|192.0.2.7", $page['Attribute'][0]['value']);

        // The command line attribute list, outside any event
        $attributes = $this->attribute->fetchAttributes($this->user, [
            'conditions' => ['Attribute.value LIKE' => "%{$t}_tick"],
            'flatten' => 1,
        ]);
        $this->assertSame([(string)$this->ids['tick']], array_column(array_column($attributes, 'Attribute'), 'id'));
    }

    public function testStrictConditionsDecideAFormThatCannotBeMoved()
    {
        $condition = ['LOWER(Attribute.value1) LIKE' => "column-{$this->token}"];

        AttributeValue::$strictConditions = false;
        // Left on the text columns
        $this->assertReadsTheTextColumns('attributes', function () use ($condition) {
            return $this->select($condition);
        }, $this->ids(...array_keys($this->ids)));

        AttributeValue::$strictConditions = true;
        $this->expectException('ValueConditionException');
        $this->select($condition);
    }

    public function testTheOriginalUuidOfAnObjectAttributeIsFoundOnTheIds()
    {
        $objects = $this->createObjects();
        $uuid = $this->exec(sprintf('SELECT uuid FROM objects WHERE id = %d', $objects[0]))[0]['uuid'];
        list($first) = $this->events;

        $method = new ReflectionMethod('Event', '__findOriginalUUID');
        $method->setAccessible(true);
        $found = $method->invoke($this->event, 'domain', strtoupper("{$this->token}obj.example.org"), $first);
        $this->assertSame(['uuid' => $uuid], $found);
    }

    public function testTheHashSearchesMatchOnTheIds()
    {
        $t = $this->token;
        $md5 = md5($t);
        list($first) = $this->events;
        $this->addFixtures([
            'md5' => [$first, 'md5', $md5],
            'file' => [$first, 'filename|md5', "$t.exe|$md5"],
        ]);

        // downloadSample: every sample of a hash, then the samples alone
        $this->assertSame($this->ids('md5', 'file'), $this->select(['OR' => [
            'AND' => ['Attribute.value1 LIKE' => $md5, 'Attribute.value2' => ''],
            'Attribute.value2 LIKE' => $md5,
        ]]));
        $this->assertSame($this->ids('file'), $this->select(['AND' => ['Attribute.value2 LIKE' => $md5]]));
    }

    public function testAProposalSearchDeclaredBoundedChecksItsPatternPerRow()
    {
        $t = $this->token;
        list($first) = $this->events;
        $event = $this->event->find('first', [
            'recursive' => -1,
            'conditions' => ['Event.id' => $first],
            'fields' => ['Event.uuid', 'Event.orgc_id'],
        ])['Event'];
        $proposal = ClassRegistry::init('ShadowAttribute');
        $ids = [];
        foreach (['text' => "{$t}prop text", 'regkey|value' => "HKLM\\Software\\x|{$t}prop-data", 'comment' => "{$t}other"] as $type => $value) {
            $proposal->create();
            $saved = $proposal->save(['ShadowAttribute' => [
                'event_id' => $first,
                'event_uuid' => $event['uuid'],
                'event_org_id' => $event['orgc_id'],
                'org_id' => $event['orgc_id'],
                'old_id' => 0,
                'type' => $type,
                'category' => $type === 'regkey|value' ? 'Persistence mechanism' : 'Other',
                'value' => $value,
                'comment' => $t,
            ]]);
            $this->assertNotFalse($saved, json_encode($proposal->validationErrors));
            $ids[] = (int)$proposal->id;
        }
        AttributeValueTextSupport::diverge($this->db, 'shadow_attributes', sprintf(
            "UPDATE shadow_attributes SET value1 = 'column', value2 = IF(value2 = '', '', 'column') WHERE id IN (%s)",
            implode(', ', $ids)
        ));
        $search = function ($bounded) use ($proposal, $t) {
            $conditions = $this->attribute->loadAttributeValue()->rewriteConditions(['OR' => [
                'ShadowAttribute.value1 LIKE' => "%{$t}PROP%",
                'ShadowAttribute.value2 LIKE' => "%{$t}PROP%",
                'LOWER(ShadowAttribute.comment) LIKE' => '%nothing%',
            ]], 'ShadowAttribute', $bounded);
            $found = array_map('intval', $proposal->find('column', [
                'conditions' => ['AND' => [$conditions, ['ShadowAttribute.comment' => $t]]],
                'fields' => ['ShadowAttribute.id'],
            ]));
            sort($found);
            return $found;
        };

        $this->clearLog();
        $this->assertSame([$ids[0], $ids[1]], $search(true));
        $this->assertSame(0, $this->resolvedPatterns());
        $this->assertCount(1, $this->statements('/`shadow_attributes` AS `ShadowAttribute`.*IN \(SELECT `id` FROM `attribute_values` WHERE `value` LIKE/s'));

        $this->clearLog();
        $this->assertSame([$ids[0], $ids[1]], $search(false));
        $this->assertSame(1, $this->resolvedPatterns());
    }

    public function testAProposalFindMatchesTheValueColumnsOnTheIds()
    {
        $t = $this->token;
        $ids = $this->addProposals([
            'text' => ['text', "{$t}Prop text"],
            'regkey' => ['regkey|value', "HKLM\\Software\\x|{$t}prop-data"],
            'other' => ['comment', "{$t}other"],
        ]);
        $proposal = ClassRegistry::init('ShadowAttribute');
        // Scoped by the comment: an id list would bound the find by itself
        $select = function (array $conditions, $callbacks = true) use ($proposal, $t) {
            $found = array_map('intval', $proposal->find('column', [
                'conditions' => ['AND' => [['ShadowAttribute.comment' => $t], $conditions]],
                'fields' => ['ShadowAttribute.id'],
                'callbacks' => $callbacks,
            ]));
            sort($found);
            return $found;
        };

        // Case-insensitive now, as for attributes
        $this->assertSame([$ids['text']], $select(['ShadowAttribute.value1' => strtoupper("{$t}prop text")]));
        $this->assertSame([$ids['regkey']], $select(['ShadowAttribute.value' => "HKLM\\Software\\x|{$t}prop-data"]));
        $this->assertSame([$ids['text'], $ids['regkey']], $select(['ShadowAttribute.value1 !=' => "{$t}other"]));
        $this->assertSame([$ids['text']], $select(['ShadowAttribute.value1' => "{$t}prop text"], 'before'));
        $this->assertReadsTheTextColumns('shadow_attributes', function () use ($select, $t) {
            return $select(['ShadowAttribute.value1' => "{$t}prop text"], false);
        }, []);

        // Every proposal find is bounded: an unanchored pattern is checked per row
        $this->clearLog();
        $this->assertSame([$ids['regkey']], $select(['ShadowAttribute.value2 LIKE' => "%{$t}PROP%"]));
        $this->assertSame(0, $this->resolvedPatterns());
        $this->assertCount(1, $this->statements('/`shadow_attributes` AS `ShadowAttribute`.*IN \(SELECT `id` FROM `attribute_values` WHERE `value` LIKE/s'));
        $this->clearLog();
        $this->assertSame([$ids['text']], $select(['ShadowAttribute.value1 LIKE' => "{$t}prop%"]));
        $this->assertSame(1, $this->resolvedPatterns());

        // The proposal index's searchall
        $term = '%' . strtolower("{$t}PROP") . '%';
        $this->clearLog();
        $found = $proposal->find('all', [
            'conditions' => ['AND' => [['ShadowAttribute.comment' => $t], ['OR' => [
                'ShadowAttribute.value1 LIKE' => $term,
                'ShadowAttribute.value2 LIKE' => $term,
                'LOWER(ShadowAttribute.comment) LIKE' => $term,
                'LOWER(Event.info) LIKE' => $term,
                'LOWER(Org.name) LIKE' => $term,
                'LOWER(ShadowAttribute.uuid) LIKE' => $term,
            ]]]],
            'fields' => ['ShadowAttribute.id', 'ShadowAttribute.value'],
            'contain' => ['Event' => ['fields' => ['id']], 'Org' => ['fields' => ['name']]],
            'order' => ['ShadowAttribute.id' => 'ASC'],
        ]);
        $this->assertSame(
            ["{$t}Prop text", "HKLM\\Software\\x|{$t}prop-data"],
            array_column(array_column($found, 'ShadowAttribute'), 'value')
        );
        $this->assertSame(0, $this->resolvedPatterns());
    }

    public function testThePaginatedListsMatchTheirSearchOnTheIds()
    {
        $t = $this->token;
        list($first, $second) = $this->events;
        // value1 only, as in 2.x: the second proposal holds the term in value2
        $ids = $this->addProposals([
            'new' => ['text', "{$t}Prop new"],
            'second' => ['regkey|value', "HKLM\\Software\\x|{$t}prop-data"],
        ]);
        $page = $this->event->fetchPaginatedAttributes($this->user, $first, ['proposal' => 1, 'searchFor' => "{$t}PROP"]);
        $this->assertSame(1, $page['total']);
        $this->assertSame([$ids['new']], array_map('intval', array_column($page['Attribute'], 'proposal_id')));
        $this->assertSame(["{$t}Prop new"], array_column($page['Attribute'], 'value'));

        $page = $this->event->fetchPaginatedAttributes($this->user, $first, ['searchFor' => "{$t}A.EXAMPLE|192"]);
        $this->assertSame([(string)$this->ids['composite']], array_column($page['Attribute'], 'id'));

        $objects = $this->createObjects();
        $objectIds = function ($eventId, $searchFor) {
            $page = $this->event->fetchPaginatedObjects($this->user, $eventId, ['searchFor' => $searchFor]);
            return array_map('intval', array_column($page['Object'], 'id'));
        };
        $this->assertSame([$objects[0]], $objectIds($first, "{$t}OBJ"));
        $this->assertSame([$objects[1]], $objectIds($second, $t));
        // value1 only, as in 2.x
        $this->assertSame([], $objectIds($second, "{$t}rv"));
        $page = $this->event->fetchPaginatedObjects($this->user, $first, ['searchFor' => "{$t}obj"]);
        $this->assertSame(["{$t}obj.example.org"], array_column($page['Object'][0]['Attribute'], 'value'));
    }

    public function testThePaginatedListsResolveTheirSearchOnce()
    {
        $t = $this->token;
        list($first, $second) = $this->events;
        $objects = $this->createObjects();
        // More events than a bound takes
        $many = array_merge($this->events, range(2147480000, 2147480099));
        foreach ([[[$first], 0], [$many, 1]] as $case) {
            list($eventIds, $resolved) = $case;
            $this->clearLog();
            $page = $this->event->fetchPaginatedAttributes($this->user, $first, ['eventIds' => $eventIds, 'searchFor' => "{$t}a.example"]);
            $this->assertSame([(string)$this->ids['composite']], array_column($page['Attribute'], 'id'));
            $this->assertSame(1, $page['total']);
            $this->assertSame($resolved, $this->resolvedPatterns(), count($eventIds) . ' events');

            $this->clearLog();
            $page = $this->event->fetchPaginatedObjects($this->user, $first, ['eventIds' => $eventIds, 'searchFor' => "{$t}obj"]);
            $this->assertSame([$objects[0]], array_map('intval', array_column($page['Object'], 'id')));
            $this->assertSame($resolved, $this->resolvedPatterns(), count($eventIds) . ' events');
            // One search for the count and the page
            $this->assertCount(1, $this->statements('/SELECT DISTINCT `Attribute`.`object_id` FROM/'));
            $this->assertCount(0, $this->statements('/`objects` AS `Object`.*attribute_values/s'));
        }
    }

    public function testTheObjectSearchMatchesOnlyTheAttributesAnObjectShows()
    {
        $t = $this->token;
        list($first) = $this->events;
        $objects = $this->createObjects();
        $this->addFixtures([
            'hidden' => [$first, 'domain', "{$t}hidden.example"],
            'gone' => [$first, 'domain', "{$t}gone.example"],
        ]);
        $this->exec(sprintf('UPDATE attributes SET object_id = %d, distribution = 0 WHERE id = %d', $objects[0], $this->ids['hidden']));
        $this->exec(sprintf('UPDATE attributes SET object_id = %d, deleted = 1 WHERE id = %d', $objects[0], $this->ids['gone']));
        $this->exec(sprintf('UPDATE events SET distribution = 1, published = 1 WHERE id = %d', $first));
        $outsider = $this->fixture->user($this->fixture->org());
        $search = function (array $user, $searchFor, $deleted = 0) use ($first) {
            $page = $this->event->fetchPaginatedObjects($user, $first, ['searchFor' => $searchFor, 'deleted' => $deleted]);
            return array_map('intval', array_column($page['Object'], 'id'));
        };

        // Only the attributes the object shows to the user decide
        $this->assertSame([$objects[0]], $search($outsider, "{$t}obj"));
        $this->assertSame([], $search($outsider, "{$t}hidden"));
        $this->assertSame([$objects[0]], $search($this->user, "{$t}hidden"));
        // A soft-deleted attribute only where deleted ones are shown
        $this->assertSame([], $search($this->user, "{$t}gone"));
        $this->assertSame([$objects[0]], $search($this->user, "{$t}gone", 1));
    }

    public function testTheEventIndexValueFiltersMatchOnTheIds()
    {
        $t = $this->token;
        list($first, $second) = $this->events;
        $this->exec(sprintf("UPDATE attributes SET comment = '%s-note' WHERE id = %d", $t, $this->ids['domain']));
        $controller = $this->eventsController();
        $call = function ($method, ...$args) use ($controller) {
            $method = new ReflectionMethod($controller, $method);
            $method->setAccessible(true);
            return $method->invokeArgs($controller, $args);
        };
        $assertOnIds = function () {
            $statements = $this->statements('/`attributes` AS `Attribute`/');
            $this->assertNotEmpty($statements);
            foreach ($statements as $sql) {
                $this->assertStringContainsString('value1_id', $sql);
                $this->assertNotRegExp('/value[12](?!_id)/', $sql);
            }
        };
        $sorted = function (array $ids) {
            $ids = array_values(array_map('intval', $ids));
            sort($ids);
            return $ids;
        };

        // searchattribute: each pattern resolved once, for value1 and value2 together
        $this->clearLog();
        list($include, $exclude) = $call('__filterOnAttributeValue', strtoupper("{$t}rv|!{$t}-two"));
        $this->assertSame([[$second], [$second]], [$sorted($include), $sorted($exclude)]);
        $this->assertSame(2, $this->resolvedPatterns());
        $assertOnIds();

        // searchall: the value conditions on the ids, the comment on its column
        $this->clearLog();
        $this->assertSame([$second], $sorted($call('__quickFilter', strtoupper("{$t}rv"))));
        $this->assertSame(1, $this->resolvedPatterns());
        $assertOnIds();
        $this->assertSame([$first], $sorted($call('__quickFilter', "$t-note")));

        // searchvalue: exact, on either part
        foreach ([[strtoupper("$t.example.org"), $first], ["{$t}rv-data", $second]] as $case) {
            list($value, $eventId) = $case;
            $controller->paginate = [];
            $urlparams = '';
            $this->clearLog();
            $method = new ReflectionMethod($controller, '__setIndexFilterConditions');
            $method->setAccessible(true);
            $method->invokeArgs($controller, [['searchvalue' => $value], &$urlparams]);
            $this->assertSame([['Event.id' => [(string)$eventId]]], $controller->paginate['conditions']['AND'], $value);
            $assertOnIds();
        }

        // A scalar that is not text searches its text, as Cake rendered it on the 2.x columns
        $found = [];
        foreach ([true, '1'] as $value) {
            $controller->paginate = [];
            $urlparams = '';
            $method->invokeArgs($controller, [['searchvalue' => $value], &$urlparams]);
            $found[] = $controller->paginate['conditions']['AND'];
        }
        $this->assertSame($found[1], $found[0]);
    }

    public function testTheIndexReadsTheValuesOfItsCorrelationsAtOnce()
    {
        $sides = [$this->ids['domain'], $this->ids['other'], $this->ids['composite']];
        $this->correlate($sides[0], $sides[1]);
        $this->correlate($sides[2], $sides[1]);
        $rows = $this->attribute->find('all', [
            'conditions' => ['Attribute.id' => $sides],
            'recursive' => -1,
        ]);
        $sgids = $this->attribute->SharingGroup->authorizedIds($this->user);

        $this->clearLog();
        $related = $this->attribute->relatedAttributesOf($this->user, $sgids, $rows, []);
        $this->assertCount(1, $this->statements('/FROM `attribute_values` WHERE `id` IN/'));
        foreach ($rows as $row) {
            // As getRelatedAttributes() gives them with every column, filled in per find
            $this->assertSame(
                $this->attribute->Correlation->getRelatedAttributes($this->user, $sgids, $row['Attribute'], [], true),
                $related[$row['Attribute']['id']]
            );
        }
        $other = $related[$this->ids['other']];
        $this->assertSame(["$this->token.example.org", "{$this->token}a.example|192.0.2.7"], array_column($other, 'value'));
        $this->assertSame(['192.0.2.7'], array_values(array_filter(array_column($other, 'value2'))));
        $this->assertArrayNotHasKey('value1_id', $other[0]);
    }

    public function testTheFreetextRelatedAttributesResolveAndFillOnce()
    {
        $t = $this->token;
        $this->exec(sprintf('UPDATE attributes SET disable_correlation = 0 WHERE id IN (%s)', implode(', ', $this->ids)));
        $resultArray = [
            ['value' => strtoupper("$t.example.org"), 'default_type' => 'domain'],
            ['value' => "{$t}a.example|$t-ip", 'default_type' => 'domain|ip'],
            // Port types correlate on their first part only
            ['value' => "{$t}rv-data|80", 'default_type' => 'hostname|port'],
            ['value' => "$t-two.example.org", 'default_type' => 'domain'],
            ['value' => "$t-none.example", 'default_type' => 'domain'],
        ];
        $expected = ['domain', 'composite', 'regkey', 'other', null];

        $this->clearLog();
        $this->attribute->fetchRelated($this->user, $resultArray);
        $this->assertCount(1, $this->statements('/SELECT 0 AS `term`, `id` FROM `attribute_values`/'));
        $this->assertCount(1, $this->statements('/FROM `attribute_values` WHERE `id` IN/'));
        $this->assertCount(2, $this->statements('/`attribute_values`/'));

        $fields = ['Attribute.uuid', 'Attribute.type', 'Attribute.category', 'Attribute.value', 'Attribute.comment'];
        foreach ($expected as $key => $name) {
            if ($name === null) {
                $this->assertSame([], $resultArray[$key]['related']);
                continue;
            }
            // As a fetch of that attribute gives it, with the values filled in per find
            $this->assertSame(
                $this->attribute->fetchAttributes($this->user, [
                    'conditions' => ['Attribute.id' => $this->ids[$name]],
                    'fields' => $fields,
                    'flatten' => 1,
                ]),
                $resultArray[$key]['related'],
                $name
            );
        }
        $this->assertSame("{$t}a.example|192.0.2.7", $resultArray[1]['related'][0]['Attribute']['value']);
    }

    public function testSightingsByValueResolveTheirValuesOnce()
    {
        $t = $this->token;
        $this->clearLog();
        $added = ClassRegistry::init('Sighting')->saveSightings(
            false,
            // Only text can match a value: the others are left out, not refused
            ['x' => strtoupper("$t.example.org"), "{$t}rv-data", "$t-none.example", true, ["{$t}a.example"], "{$t}a.example"],
            time(),
            $this->user,
            0
        );

        $this->assertSame(3, $added);
        $this->assertCount(1, $this->statements('/SELECT 0 AS `term`, `id` FROM `attribute_values`/'));
        $sighted = array_map('intval', array_column($this->exec(sprintf(
            'SELECT attribute_id FROM sightings WHERE attribute_id IN (%s) ORDER BY attribute_id',
            implode(', ', $this->ids)
        )), 'attribute_id'));
        $this->assertSame($this->ids('domain', 'composite', 'regkey'), $sighted);
    }

    public function testFreetextFeedCorrelationsReadTheValuesFromTheDictionary()
    {
        $t = $this->token;
        list($first, $second) = $this->events;
        $data = [
            ['value' => "$t.example.org"],
            ['value' => "{$t}rv-data"],
            ['value' => strtoupper("$t-two.example.org")],
            ['value' => "{$t}a.example"],
        ];

        $this->clearLog();
        $result = ClassRegistry::init('Feed')->getFreetextFeedCorrelations($data, 0, $this->user);

        $this->assertEquals([$first], $result[0]['correlations']);
        $this->assertEquals([$second], $result[1]['correlations']);
        // Matched on the exact text, as in 2.x
        $this->assertArrayNotHasKey('correlations', $result[2]);
        $this->assertEquals([$first], $result[3]['correlations']);
        $this->assertSame([], $this->statements('/`Attribute`\.`value[12]`(?!_id)/'));
    }

    public function testTheInstanceCacheHashesTheDictionaryValues()
    {
        $t = $this->token;
        // A value2 of spaces is empty, as 2.x compared it to ''
        $spaces = ClassRegistry::init('AttributeValue')->intern('   ');
        $this->exec(sprintf('UPDATE attributes SET value2_id = %d WHERE id = %d', $spaces, $this->ids['regkey']));
        $uuids = array_column($this->exec(sprintf('SELECT id, uuid FROM events WHERE id IN (%s)', implode(', ', $this->events))), 'uuid', 'id');
        list($first, $second) = $this->events;
        $values = [
            'domain' => [$first, "$t.example.org"],
            'composite' => [$first, "{$t}a.example", '192.0.2.7'],
            'tick' => [$first, "{$t}`tick"],
            'object' => [$first, "{$t}obj.example.org"],
            'other' => [$second, "$t-two.example.org"],
            'regkey' => [$second, "HKLM\\Software\\$t"],
        ];
        $expected = [];
        foreach ($this->ids(...array_keys($values)) as $id) {
            $parts = $values[array_search($id, $this->ids, true)];
            foreach (array_slice($parts, 1) as $value) {
                $expected[] = md5($value) . ',' . $uuids[$parts[0]];
            }
        }

        App::uses('AttributesController', 'Controller');
        $controller = new AttributesController(new CakeRequest(null, false), new CakeResponse());
        // Cake maps virtual fields back through the instance registered under the alias
        $attribute = ClassRegistry::getObject('Attribute');
        $controller->MispAttribute = $attribute;
        $controller->Auth = $this->auth();
        $controller->RestResponse = new class {
            public $data;

            public function viewData($data, ...$options)
            {
                return $this->data = $data;
            }
        };
        $virtualFields = $attribute->virtualFields;
        $controller->getInstanceCache(min($this->ids) - 1);

        $this->assertSame($expected, explode("\n", trim($controller->RestResponse->data)));
        $this->assertSame($virtualFields, $attribute->virtualFields);
    }

    public function testSimilarObjectsMatchTheValuesOnTheIds()
    {
        $t = $this->token;
        list($first) = $this->events;
        $objects = $this->createObjects();
        $template = $this->exec(sprintf('SELECT template_uuid FROM objects WHERE id = %d', $objects[0]))[0]['template_uuid'];

        $this->clearLog();
        list($count, $similar) = $this->event->Object->findSimilarObjects(
            $this->user,
            $first,
            [['value' => strtoupper("{$t}obj.example.org"), 'object_relation' => 'domain', 'type' => 'domain']],
            ['ObjectTemplate' => ['uuid' => $template]]
        );

        $this->assertSame(1, $count);
        $this->assertSame([$objects[0]], array_map('intval', array_column(array_column($similar, 'Object'), 'id')));
        $this->assertNotEmpty($this->statements('/`Attribute`\.`value1_id` IN/'));
    }

    public function testFetchedProposalsReadTheirValuesFromTheDictionary()
    {
        $proposal = $this->addProposals(['domain' => ['domain', "{$this->token}-proposed.example"]])['domain'];
        $this->exec(sprintf('UPDATE shadow_attributes SET old_id = %d WHERE id = %d', $this->ids['domain'], $proposal));

        $this->clearLog();
        $found = $this->attribute->fetchAttributes($this->user, [
            'conditions' => ['Attribute.id' => $this->ids['domain']],
            'includeProposals' => true,
            'flatten' => 1,
        ]);

        $row = $found[0]['ShadowAttribute'][0];
        $this->assertSame(
            ['id', 'old_id', 'event_id', 'type', 'category', 'value1', 'value2', 'to_ids', 'uuid', 'org_id', 'event_org_id', 'comment', 'timestamp', 'proposal_to_delete', 'disable_correlation', 'value'],
            array_keys($row)
        );
        $this->assertSame(["{$this->token}-proposed.example", '', "{$this->token}-proposed.example"], [$row['value1'], $row['value2'], $row['value']]);
        $this->assertSame([], $this->statements('/`ShadowAttribute`\.`value[12]`(?!_id)/'));
    }
}

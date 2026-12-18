<?php
/**
 * SqlPortabilityCheckTrait: class 1, an alias PostgreSQL receives unquoted;
 * class 2, an ungrouped column; class 3, a boolean used as an integer;
 * class 4, a MySQL-only function. Run through both shipped drivers,
 * connectionless.
 */

require_once __DIR__ . '/DatasourceCapabilitiesTest.php';

use PHPUnit\Framework\TestCase;

if (!class_exists('SqlPortabilityTestModel', false)) {
    class SqlPortabilityTestModel extends Model
    {
        public $virtualFields = array();

        public function isVirtualField($field)
        {
            if (strpos($field, '.') !== false) {
                list($alias, $field) = explode('.', $field, 2);
                if ($alias !== $this->alias) {
                    return false;
                }
            }
            return isset($this->virtualFields[$field]);
        }

        public function getVirtualField($field = null)
        {
            if ($field === null) {
                return $this->virtualFields;
            }
            if (!$this->isVirtualField($field)) {
                return null;
            }
            $name = strpos($field, '.') === false ? $field : explode('.', $field, 2)[1];
            return $this->virtualFields[$name];
        }
    }
}

if (!trait_exists('SqlPortabilityTestDescriptions', false)) {
    /**
     * What describe() and listSources() answer in place of a connection.
     */
    trait SqlPortabilityTestDescriptions
    {
        /** @var array table => column => type */
        public $descriptions = array();

        /** @var array The tables describe() was asked about */
        public $described = array();

        /** @var array|null What listSources() lists; null: the described tables */
        public $sources = null;

        public function describing(array $descriptions)
        {
            $this->descriptions = $descriptions;
            $this->connected = true;
            return $this;
        }

        public function describe($model)
        {
            $this->described[] = $model;
            if (!isset($this->descriptions[$model])) {
                throw new PDOException("Table '$model' doesn't exist");
            }
            $columns = array();
            foreach ($this->descriptions[$model] as $column => $type) {
                $columns[$column] = array('type' => $type);
            }
            return $columns;
        }

        public function listSources($data = null)
        {
            return $this->sources ?? array_keys($this->descriptions);
        }

        public function __destruct()
        {
            // Nothing to close.
        }
    }

    class SqlPortabilityTestMysql extends MigrationTestMysqlExtended
    {
        use SqlPortabilityTestDescriptions;
    }

    class SqlPortabilityTestPostgres extends DatasourceTestPostgresObserverExtended
    {
        use SqlPortabilityTestDescriptions;
    }
}

class SqlPortabilityCheckTest extends TestCase
{
    private $debug;

    protected function setUp(): void
    {
        // DboSource::fields() needs Hash. Loaded here, at run time, so the
        // real class never displaces another test file's stub.
        if (!class_exists('Hash', false)) {
            require_once CAKE . 'Utility/Hash.php';
        }
        $this->debug = Configure::read('debug');
        Configure::write('debug', 1);
    }

    protected function tearDown(): void
    {
        Configure::write('debug', $this->debug);
    }

    /** @return array name => datasource, describing MISP's boolean columns */
    private function drivers()
    {
        return array(
            'mysql' => (new SqlPortabilityTestMysql())->describing(self::schema()),
            'postgres' => (new SqlPortabilityTestPostgres())->describing(self::schema()),
        );
    }

    /** @return array table => column => type */
    private static function schema()
    {
        static $schema;
        if ($schema === null) {
            $fixture = json_decode(file_get_contents(__DIR__ . '/SqlPortability/boolean_columns.json'), true);
            $schema = array('sightings' => array('type' => 'integer'));
            foreach ($fixture['tables'] as $table => $columns) {
                $schema[$table] = array('id' => 'integer') + array_fill_keys($columns, 'boolean');
            }
            $schema['attributes'] += array('distribution' => 'integer', 'timestamp' => 'integer');
        }
        return $schema;
    }

    private function model($alias = 'Attribute')
    {
        return new SqlPortabilityTestModel($alias, array('id', 'event_id', 'value1', 'first_seen'));
    }

    /**
     * Field lists, the reference that is a finding in each (null: none), and
     * the one Postgres::fields() leaves bare if that is a different one: an
     * alias the field declares bare itself. Includes the shapes where MySQL's
     * fields() quotes what PostgreSQL's does not, and the reverse.
     */
    public static function fieldShapes()
    {
        return array(
            'plain name' => array(array('Attribute.event_id'), null),
            'every column' => array(array('Attribute.*'), null),
            'bare function' => array(array('MAX(Attribute.id) AS m'), null),
            'distinct in a function, which MySQL leaves bare' => array(array('COUNT(DISTINCT Attribute.event_id) AS c'), null),
            'second function, which MySQL leaves bare' => array(array('GREATEST(MAX(Attribute.id), MAX(Event.id)) AS g'), null),
            'COUNT(*) alone' => array(array('COUNT(*) AS count'), null),
            'quoted by $db->name() on MySQL' => array(array('`Attribute`.`event_id` AS probe_id'), null),
            'quoted by $db->name() on PostgreSQL' => array(array('"Attribute"."event_id" AS probe_id'), null),
            'alias in a string literal' => array(array("COALESCE(MAX(Attribute.id), 'Event.x') AS c"), null),
            'lower-case alias, which folds to itself' => array(array('COUNT(DISTINCT probe.probe_id + 0) AS c'), null),
            'alias declared bare inside the field' => array(array('(SELECT COUNT(*) FROM tags AS Tag WHERE Tag.id > 0) AS c'), null, 'Tag.id'),
            'alias declared bare without AS' => array(array('(SELECT COUNT(*) FROM tags Tag WHERE Tag.id > 0) AS c'), null, 'Tag.id'),
            'a number' => array(array('ROUND(1.5 * 2) AS r'), null),
            'name AS alias, which MySQL quotes' => array(array('Attribute.event_id AS event_id'), 'Attribute.event_id'),
            'DISTINCT name AS alias' => array(array('DISTINCT Attribute.event_id AS event_id'), 'Attribute.event_id'),
            'arithmetic in a function' => array(array('MIN(FLOOR(Attribute.first_seen / 1000000)) AS f'), 'Attribute.first_seen'),
            'CASE in an aggregate' => array(array('SUM(CASE WHEN Event.published = 1 THEN 1 ELSE 0 END) AS p'), 'Event.published'),
            'after a list opening with COUNT(*)' => array(array('COUNT(*) AS n', 'MAX(Attribute.id) AS m'), 'Attribute.id'),
            'outer alias in a field subquery' => array(array('(SELECT COUNT(*) FROM tags AS Tag WHERE Tag.id = Attribute.id) AS c'), 'Attribute.id', 'Tag.id'),
            'a name Cake takes for a constant' => array(array('MAX(Attribute.nullable) AS m'), 'Attribute.nullable'),
            'a string literal beside a bare alias' => array(array("CONCAT('x', Attribute.id) AS c"), 'Attribute.id'),
        );
    }

    /**
     * The shapes pinned against Cake's own Postgres::fields(), so the check
     * cannot drift from what PostgreSQL actually receives.
     *
     * @dataProvider fieldShapes
     */
    public function testTheShapesAreWhatPostgresFieldsRenders(array $fields, $finding, $consistent = null)
    {
        $rendered = implode(', ', (new MigrationTestPostgres())->fields($this->model(), null, $fields));
        $outsideQuotes = preg_replace('/\'[^\']*\'|"[^"]*"|`[^`]*`/', 'q', $rendered);
        preg_match_all('/(?<![\w.])[A-Za-z_]*[A-Z]\w*\.[A-Za-z_]\w*/', $outsideQuotes, $bare);
        $expected = array_filter(array($finding, $consistent));
        $found = array_unique($bare[0]);
        sort($expected);
        sort($found);
        $this->assertSame($expected, $found, $rendered);
    }

    /**
     * @dataProvider fieldShapes
     */
    public function testFieldsRaiseOnBothDriversWhenPostgresLeavesAnAliasBare(array $fields, $bare, $consistent = null)
    {
        foreach ($this->drivers() as $name => $db) {
            try {
                $db->fields($this->model(), null, $fields);
                $this->assertNull($bare, $name . ': no finding for ' . json_encode($fields));
            } catch (SqlPortabilityException $e) {
                $this->assertNotNull($bare, $name . ': ' . $e->getMessage());
                $this->assertSame(SqlPortabilityException::UNQUOTED_ALIAS, $e->portabilityClass);
                $this->assertSame(strstr($bare, '.', true), $this->aliasNamed($e));
                $this->assertContains($e->fragment, $fields, $name);
                $this->assertSame('Attribute', $e->modelAlias);
            }
        }
    }

    public function testAnExpressionObjectInTheFieldsIsCheckedAsItsSql()
    {
        foreach ($this->drivers() as $name => $db) {
            $db->fields($this->model(), null, array($db->expression('MAX(Attribute.id) AS m')));
            try {
                $db->fields($this->model(), null, array($db->expression('MAX(Attribute.id + 1) AS m')));
                $this->fail($name);
            } catch (SqlPortabilityException $e) {
                $this->assertSame('MAX(Attribute.id + 1) AS m', $e->fragment);
            }
        }
    }

    public function testAFieldListGivenAsAStringIsSplitTheWayCakeSplitsIt()
    {
        if (!class_exists('CakeText', false)) {
            require_once CAKE . 'Utility/CakeText.php';
        }
        if (!method_exists('CakeText', 'tokenize')) {
            $this->markTestSkipped('Another test file stubbed CakeText without tokenize().');
        }
        $db = new MigrationTestMysqlExtended();
        $db->fields($this->model(), null, 'Attribute.id, MAX(Attribute.event_id) AS m');
        $this->expectException('SqlPortabilityException');
        $db->fields($this->model(), null, 'Attribute.id, MAX(Attribute.event_id + 1) AS m');
    }

    /**
     * A virtual field reaches SQL through DboSource::_quoteFields(), which
     * quotes on both engines.
     */
    public function testVirtualFieldsAreLeftToCake()
    {
        $model = $this->model();
        $model->virtualFields = array('later' => 'MAX(Attribute.first_seen + 1)');
        foreach ($this->drivers() as $db) {
            $db->fields($model, null, array('later', 'Attribute.later'));
        }
        $this->addToAssertionCount(1);
    }

    /**
     * The unquoted fields() call Cake makes for itself, and an empty list,
     * are not select lists anyone wrote.
     */
    public function testUnquotedAndEmptyFieldListsAreNotChecked()
    {
        foreach ($this->drivers() as $db) {
            $db->fields($this->model(), null, array('MAX(Attribute.id + 1) AS m'), false);
        }
        $this->addToAssertionCount(1);
    }

    public function testNothingIsCheckedWithDebugOff()
    {
        foreach (array(0, false, null) as $off) {
            Configure::write('debug', $off);
            foreach ($this->drivers() as $db) {
                $db->fields($this->model(), null, array('DISTINCT Attribute.event_id AS event_id'));
                $db->buildStatement($this->query(array('conditions' => array($db->expression('Attribute.id > 0')))), $this->model());
            }
        }
        $this->addToAssertionCount(1);
    }

    // ------------------------------------------------------------ statements

    private function query(array $query)
    {
        return $query + array(
            'fields' => array('`Attribute`.`id`'),
            'table' => 'attributes',
            'alias' => 'Attribute',
            'joins' => array(),
            'conditions' => array(),
            'order' => null,
            'group' => null,
            'limit' => null,
            'offset' => null,
        );
    }

    /**
     * Statement parts, and the alias each leaves bare on PostgreSQL (null:
     * none). Condition strings, join conditions and GROUP BY / ORDER BY keys
     * are Cake's to quote.
     */
    public function statementShapes()
    {
        $subquery = function ($field) {
            return '(SELECT ' . $field . ' FROM `attributes` AS `Attribute` WHERE `Attribute`.`deleted` = 0)';
        };
        $join = function ($table) {
            return array('table' => $table, 'alias' => 'Probe', 'type' => 'INNER', 'conditions' => array('Probe.event_id = Attribute.event_id'));
        };
        return array(
            'condition strings' => array(array('conditions' => array('Attribute.event_id = Event.id', 'Attribute.id >' => 0)), null),
            'grouped and ordered' => array(array('fields' => array('`Attribute`.`event_id`'), 'group' => array('Attribute.event_id'), 'order' => array('MAX(Attribute.id) DESC')), null),
            'derived table, fields quoted' => array(array('joins' => array($join($subquery('`Attribute`.`event_id`')))), null),
            'derived table, its own bare alias' => array(array('joins' => array($join('(SELECT Tag.id FROM tags AS Tag)'))), null),
            'derived table, field left bare' => array(array('joins' => array($join($subquery('Attribute.event_id')))), 'Attribute'),
            'derived main table' => array(array('table' => $subquery('Attribute.event_id + 0')), 'Attribute'),
            'raw join string' => array(array('joins' => array('LEFT JOIN tags AS Tag ON Tag.id = Attribute.tag_id')), 'Attribute'),
        );
    }

    public function testStatementsRaiseOnBothDriversWhenPostgresReceivesABareAlias()
    {
        foreach ($this->statementShapes() as $label => list($parts, $alias)) {
            foreach ($this->drivers() as $name => $db) {
                try {
                    $sql = $db->buildStatement($this->query($parts), $this->model());
                    $this->assertNull($alias, "$name, $label: no finding in $sql");
                    $this->assertStringStartsWith('SELECT ', $sql);
                } catch (SqlPortabilityException $e) {
                    $this->assertSame(SqlPortabilityException::UNQUOTED_ALIAS, $e->portabilityClass, $e->getMessage());
                    $this->assertSame($alias, $this->aliasNamed($e), "$name, $label: " . $e->getMessage());
                }
            }
        }
    }

    public function testExpressionObjectsAreCheckedWhereverCakePassesThemOn()
    {
        foreach ($this->drivers() as $name => $db) {
            $bare = $db->expression('Attribute.first_seen IS NOT NULL');
            $quoted = $db->expression($db->name('Attribute.first_seen') . ' IS NOT NULL');
            foreach (array(
                'conditions' => array('conditions' => array('AND' => array(array('OR' => array($bare))))),
                'having' => array('having' => array($bare)),
                'order' => array('order' => array($bare)),
                'join conditions' => array('joins' => array(array('table' => 'events', 'alias' => 'Event', 'conditions' => array($bare)))),
            ) as $where => $parts) {
                try {
                    $db->buildStatement($this->query($parts), $this->model());
                    $this->fail("$name, $where");
                } catch (SqlPortabilityException $e) {
                    $this->assertSame('Attribute.first_seen IS NOT NULL', $e->fragment, "$name, $where");
                }
            }
            $db->buildStatement($this->query(array('conditions' => array($quoted))), $this->model());
        }
    }

    /**
     * Such a subquery is mostly embedded in a condition string, and Cake
     * re-quotes that on both engines.
     */
    public function testFieldsHandedStraightToBuildStatementAreLeftToTheOuterStatement()
    {
        foreach ($this->drivers() as $db) {
            $sql = $db->buildStatement($this->query(array('fields' => array('Attribute.event_id'))), $this->model());
            $this->assertStringStartsWith('SELECT Attribute.event_id FROM', $sql);
        }
    }

    public function testTheMessageNamesTheAliasTheFoldAndTheFix()
    {
        try {
            (new MigrationTestMysqlExtended())->fields($this->model('Event'), null, array('SUM(CASE WHEN Event.published = 1 THEN 1 ELSE 0 END) AS p'));
            $this->fail('no finding');
        } catch (SqlPortabilityException $e) {
            $this->assertStringContainsString('class 1, in a Event query', $e->getMessage());
            $this->assertStringContainsString('alias Event unquoted and folds it to event', $e->getMessage());
            $this->assertStringContainsString("\$db->name('Event.column')", $e->getMessage());
            $this->assertStringEndsWith('Fragment: SUM(CASE WHEN Event.published = 1 THEN 1 ELSE 0 END) AS p', $e->getMessage());
        }
    }

    // -------------------------------------------------------------- class 2

    /**
     * Field lists as written (each driver renders them through fields()),
     * the other statement parts, and the column that is a finding with its
     * clause (null: none).
     */
    public function groupingShapes()
    {
        $tag = array('table' => 'tags', 'alias' => 'Tag', 'type' => 'INNER', 'conditions' => array('Tag.id = Attribute.id'));
        $event = array('table' => 'events', 'alias' => 'Event', 'type' => 'LEFT', 'conditions' => array('Attribute.event_id = Event.id'));
        $derived = array('table' => '(SELECT id, name FROM tags)', 'alias' => 'Probe', 'type' => 'INNER', 'conditions' => array('Probe.id = Attribute.id'));
        return array(
            'no aggregate' => array(array('Attribute.id', 'Event.id'), array('joins' => array($event)), null),
            'an aggregate alone' => array(array('COUNT(DISTINCT Attribute.id) AS n'), array(), null),
            'a key contain adds beside an aggregate' => array(array('COUNT(DISTINCT Attribute.id) AS n', 'Event.id'), array('joins' => array($event)), array('Event.id', 'select list')),
            'a grouped column' => array(array('Attribute.type', 'COUNT(*) AS n'), array('group' => array('Attribute.type')), null),
            'an ungrouped column' => array(array('Attribute.type', 'Attribute.value1', 'COUNT(*) AS n'), array('group' => 'Attribute.type'), array('Attribute.value1', 'select list')),
            'two keys in one GROUP BY string' => array(array('Attribute.type', 'Attribute.value1', 'COUNT(*) AS n'), array('group' => 'Attribute.type, Attribute.value1'), null),
            'its own primary key grouped, which MariaDB refuses' => array(array('Attribute.id', 'Attribute.type', 'MAX(Event.id) AS e'), array('group' => array('Attribute.id'), 'joins' => array($event)), null),
            'a joined table, its primary key grouped' => array(array('Tag.id', 'Tag.name', 'COUNT(DISTINCT Attribute.id) AS occurrences'), array('group' => array('Tag.id'), 'joins' => array($tag)), null),
            'a primary key groups its own table only' => array(array('Tag.name', 'Attribute.type', 'COUNT(*) AS n'), array('group' => array('Tag.id'), 'joins' => array($tag)), array('Attribute.type', 'select list')),
            'a derived table has no primary key' => array(array('Probe.id', 'Probe.name', 'COUNT(*) AS n'), array('group' => array('Probe.id'), 'joins' => array($derived)), array('Probe.name', 'select list')),
            'a default order beside GROUP BY' => array(array('Attribute.type', 'COUNT(*) AS n'), array('group' => 'Attribute.type', 'order' => array(array('Attribute.event_id' => 'DESC'))), array('Attribute.event_id', 'ORDER BY')),
            'a default order beside an aggregate' => array(array('COUNT(*) AS n'), array('order' => array('Attribute.event_id DESC')), array('Attribute.event_id', 'ORDER BY')),
            'order => false' => array(array('COUNT(*) AS n'), array('order' => array(false)), null),
            'ORDER BY a select alias and a grouped column' => array(array('Tag.name', 'COUNT(*) AS occurrences'), array('group' => 'Tag.id', 'joins' => array($tag), 'order' => array('occurrences DESC', 'Tag.name ASC')), null),
            'ORDER BY an aggregate' => array(array('Attribute.type', 'COUNT(*) AS n'), array('group' => 'Attribute.type', 'order' => array('MAX(Attribute.id) DESC')), null),
            'ORDER BY an aggregate makes an aggregate query' => array(array('Attribute.type'), array('order' => array('MAX(Attribute.id) DESC')), array('Attribute.type', 'select list')),
            'an aggregate inside a field subquery' => array(array('Attribute.id', '(SELECT COUNT(*) FROM tags AS Tag WHERE Tag.id > 0) AS c'), array(), null),
            'a window function' => array(array('Attribute.id', 'COUNT(*) OVER (PARTITION BY Attribute.event_id) AS c'), array(), null),
            'an aggregate in a string literal' => array(array('Attribute.id', "CONCAT('MAX(', `Attribute`.`type`) AS c"), array(), null),
            'HAVING' => array(array('Attribute.type'), array('having' => array('COUNT(*) >' => 1)), array('Attribute.type', 'select list')),
            'DISTINCT, ordered by the selected column' => array(array('DISTINCT Attribute.event_id'), array('order' => array('Attribute.event_id DESC')), null),
            'DISTINCT, a default order on another column' => array(array('DISTINCT Attribute.value1'), array('order' => array(array('Attribute.event_id' => 'DESC'))), array('Attribute.event_id', 'ORDER BY of a SELECT DISTINCT')),
            'DISTINCT, ordered by a bare selected name' => array(array('DISTINCT Attribute.event_id'), array('order' => 'event_id'), null),
            'DISTINCT, ordered by an expression' => array(array('DISTINCT Attribute.value1'), array('order' => array('LOWER(Attribute.value1)')), null),
            'COUNT(DISTINCT) is no SELECT DISTINCT' => array(array('Attribute.type', 'COUNT(DISTINCT Attribute.id) AS n'), array('group' => 'Attribute.type', 'order' => 'Attribute.value1'), array('Attribute.value1', 'ORDER BY')),
            'DISTINCT beside GROUP BY, grouped but not selected' => array(array('DISTINCT Attribute.type', 'COUNT(*) AS n'), array('group' => array('Attribute.type', 'Attribute.value1'), 'order' => 'Attribute.value1'), array('Attribute.value1', 'ORDER BY of a SELECT DISTINCT')),
        );
    }

    public function testUngroupedColumnsRaiseOnBothDrivers()
    {
        foreach ($this->groupingShapes() as $label => list($fields, $parts, $finding)) {
            foreach ($this->drivers() as $name => $db) {
                $this->assertGroupingFinding($finding, function () use ($db, $fields, $parts) {
                    $model = $this->model();
                    $parts['fields'] = $db->fields($model, null, $fields);
                    return $db->buildStatement($this->query($parts), $model);
                }, "$name, $label");
            }
        }
    }

    /**
     * Fields handed straight to buildStatement(), as Cake-built subqueries
     * and MISP's own pass them, and the shapes fields() would render
     * differently on PostgreSQL.
     */
    public function testUngroupedColumnsInFieldsHandedStraightToBuildStatement()
    {
        $model = $this->model();
        $tag = function ($table) {
            return 'LEFT JOIN ' . $table . ' AS Tag ON (`Tag`.`id` = `Attribute`.`id`)';
        };
        foreach (array(
            'every column, primary key grouped' => array(array('fields' => array('`Attribute`.*', 'COUNT(*) AS n'), 'group' => 'Attribute.id'), null),
            'every column, another key grouped' => array(array('fields' => array('Attribute.*', 'COUNT(*) AS n'), 'group' => 'Attribute.event_id'), array('Attribute.*', 'select list')),
            'GROUP BY a select alias' => array(array('fields' => array('`Attribute`.`type` AS kind', 'COUNT(*) AS n'), 'group' => 'kind'), null),
            'a bare GROUP BY name' => array(array('fields' => array('type', 'COUNT(*) AS n'), 'group' => 'type'), null),
            'a bare primary key name' => array(array('fields' => array('Attribute.type', 'COUNT(*) AS n'), 'group' => 'id'), null),
            'grouped by an expression' => array(array('fields' => array('(FLOOR(`Attribute`.`first_seen` / 1000)) AS d', 'COUNT(*) AS n'), 'group' => '(FLOOR(`Attribute`.`first_seen` / 1000))'), null),
            'PostgreSQL rendering' => array(array('fields' => array('"Attribute"."type" AS "Attribute__type"', '"Attribute"."value1" AS "Attribute__value1"', 'COUNT(*) AS n'), 'group' => 'Attribute.type'), array('Attribute.value1', 'select list')),
            'a raw join string' => array(array('fields' => array('`Tag`.`name`', 'COUNT(*) AS n'), 'joins' => array($tag('tags')), 'group' => 'Tag.id'), null),
            'a raw join string to a derived table' => array(array('fields' => array('`Tag`.`name`', 'COUNT(*) AS n'), 'joins' => array($tag('(SELECT id, name FROM tags)')), 'group' => 'Tag.id'), array('Tag.name', 'select list')),
            'ORDER BY an expression object' => array(array('fields' => array('`Attribute`.`type`'), 'group' => 'Attribute.type', 'order' => array(new DboSqlFragment('expression', 'MAX(`Attribute`.`id`)'))), null),
            'DISTINCT every column, ordered by one' => array(array('fields' => array('DISTINCT `Attribute`.*'), 'order' => 'Attribute.event_id'), null),
            'DISTINCT, ordered by a select alias' => array(array('fields' => array('DISTINCT `Attribute`.`event_id` AS e'), 'order' => 'e DESC'), null),
            'an aggregate only in an ORDER BY expression object' => array(array('fields' => array('`Attribute`.`type`'), 'order' => array(new DboSqlFragment('expression', 'MAX(`Attribute`.`id`)'))), array('Attribute.type', 'select list')),
        ) as $label => list($parts, $finding)) {
            foreach ($this->drivers() as $name => $db) {
                $this->assertGroupingFinding($finding, function () use ($db, $parts, $model) {
                    return $db->buildStatement($this->query($parts), $model);
                }, "$name, $label");
            }
        }
    }

    /**
     * The primary key comes from the join's model where the statement carries
     * one, as Cake's own belongsTo joins do.
     */
    public function testAJoinedModelGivesItsOwnPrimaryKey()
    {
        $tag = new SqlPortabilityTestModel('Tag', array('uuid', 'name'), 'tags');
        $tag->primaryKey = 'uuid';
        $join = array('table' => $tag, 'alias' => 'Tag', 'type' => 'LEFT', 'conditions' => '`Tag`.`uuid` = `Attribute`.`value1`');
        foreach ($this->drivers() as $name => $db) {
            foreach (array('Tag.uuid' => null, 'Tag.id' => array('Tag.name', 'select list')) as $group => $finding) {
                $this->assertGroupingFinding($finding, function () use ($db, $join, $group) {
                    $parts = array('fields' => array('`Tag`.`name`', 'COUNT(*) AS n'), 'joins' => array($join), 'group' => $group);
                    return $db->buildStatement($this->query($parts), $this->model());
                }, "$name, $group");
            }
        }
    }

    public function testVirtualFieldsInOrderAndGroupAreExpressions()
    {
        $model = $this->model();
        $model->virtualFields = array('kind' => 'LOWER(Attribute.type)');
        foreach ($this->drivers() as $db) {
            $parts = array('fields' => array('(LOWER(`Attribute`.`type`)) AS `Attribute__kind`', 'COUNT(*) AS n'), 'group' => 'kind', 'order' => array('Attribute.kind ASC', 'kind'));
            $db->buildStatement($this->query($parts), $model);
        }
        $this->addToAssertionCount(1);
    }

    /**
     * #11232: ShadowAttribute's default order beside its own GROUP BY.
     */
    public function testTheMessageNamesTheColumnTheClauseAndTheFix()
    {
        $model = $this->model('ShadowAttribute');
        $db = new MigrationTestMysqlExtended();
        $parts = array(
            'alias' => 'ShadowAttribute',
            'table' => 'shadow_attributes',
            'fields' => $db->fields($model, null, array('ShadowAttribute.event_id', 'COUNT(*) AS count')),
            'group' => array('ShadowAttribute.event_id'),
            'order' => array(array('ShadowAttribute.event_id' => 'DESC', 'ShadowAttribute.type' => 'ASC')),
        );
        try {
            $db->buildStatement($this->query($parts), $model);
            $this->fail('no finding');
        } catch (SqlPortabilityException $e) {
            $this->assertSame(SqlPortabilityException::UNGROUPED_COLUMN, $e->portabilityClass);
            $this->assertSame('ShadowAttribute.type', $e->fragment);
            $this->assertStringContainsString('class 2, in a ShadowAttribute query', $e->getMessage());
            $this->assertStringContainsString('refuse ShadowAttribute.type in the ORDER BY', $e->getMessage());
            $this->assertStringContainsString("'order' => false", $e->getMessage());
        }
    }

    /**
     * Captured from the value-intelligence code before and after the #11423
     * fix; see the fixture's "about".
     */
    public function capturedShapes()
    {
        $shapes = json_decode(file_get_contents(__DIR__ . '/SqlPortability/grouping_shapes.json'), true);
        $cases = array();
        foreach (array('raise', 'pass') as $outcome) {
            foreach ($shapes[$outcome] as $shape) {
                $cases["$outcome: {$shape['label']}"] = array(
                    $shape['query'],
                    $shape['finding'] ?? null,
                    $shape['boolean'] ?? null,
                    $shape['function'] ?? null,
                    $shape['dialect'] ?? array(),
                );
            }
        }
        return $cases;
    }

    /**
     * @dataProvider capturedShapes
     */
    public function testCapturedValueStatementsBeforeAndAfterTheirFix(array $query, $finding, $boolean, $function, array $dialect)
    {
        list($query, $model) = $this->revived($query);
        foreach ($this->drivers() as $name => $db) {
            $this->primed($db, $dialect);
            $this->assertGroupingFinding($finding, function () use ($db, $query, $model) {
                return $db->buildStatement($this->query($query), $model);
            }, $name);
        }
    }

    /**
     * @param array $query A captured statement
     * @return array [the statement with its objects, its model]
     */
    private function revived(array $query)
    {
        $revive = function ($value) use (&$revive) {
            if (!is_array($value)) {
                return $value;
            }
            if (array_keys($value) === array('expression')) {
                return new DboSqlFragment('expression', $value['expression']);
            }
            if (isset($value['model'], $value['primaryKey'])) {
                $model = new SqlPortabilityTestModel($value['model'], array(), $value['table']);
                $model->primaryKey = $value['primaryKey'];
                return $model;
            }
            return array_map($revive, $value);
        };
        $model = $this->model($query['model']);
        unset($query['model']);
        return array($revive($query), $model);
    }

    public function testNoGroupingCheckWithDebugOff()
    {
        Configure::write('debug', 0);
        foreach ($this->drivers() as $db) {
            $db->buildStatement($this->query(array('fields' => array('`Attribute`.`type`', 'COUNT(*) AS n'))), $this->model());
        }
        $this->addToAssertionCount(1);
    }

    // -------------------------------------------------------------- class 3

    /**
     * Statement parts written for one driver, and the use that is a finding
     * (null: none). Fields go through fields(), written so that class 1
     * passes them: names quoted with $db->name() or a bare FUNC(Alias.col).
     */
    private function booleanShapes($db)
    {
        $n = function ($name) use ($db) {
            return $db->name($name);
        };
        $join = function ($table, $alias, $conditions) {
            return array('table' => $table, 'alias' => $alias, 'type' => 'LEFT', 'conditions' => $conditions);
        };
        $event = $join('events', 'Event', array('Attribute.event_id = Event.id'));
        $attributeTag = $join('attribute_tags', 'AttributeTag', array('AttributeTag.attribute_id = Attribute.id'));
        $tag = $join('tags', 'Tag', array('Tag.id = AttributeTag.tag_id'));
        $tagModel = new SqlPortabilityTestModel('Tag', array('id', 'hide_tag'), 'tags');
        $cakeJoin = function ($conditions) use ($join, $tagModel) {
            return $join($tagModel, 'Tag', $conditions);
        };
        $shadow = 'SELECT old_id FROM shadow_attributes WHERE deleted = ';
        $built = 'SELECT ' . $n('ShadowAttribute.old_id') . ' FROM ' . $n('shadow_attributes') . ' AS ' . $n('ShadowAttribute')
            . ' WHERE ' . $n('ShadowAttribute.deleted') . ' = 0';
        return array(
            '#11423: a flag compared to 1' => array(array('fields' => array('COUNT(DISTINCT CASE WHEN ' . $n('Event.published') . ' = 1 THEN ' . $n('Event.id') . ' END) AS published'), 'joins' => array($event)), 'Event.published = 1'),
            'fixed: compared to TRUE' => array(array('fields' => array('COUNT(DISTINCT CASE WHEN ' . $n('Event.published') . ' = TRUE THEN ' . $n('Event.id') . ' END) AS published'), 'joins' => array($event)), null),
            '#11423: a flag compared to 0' => array(array('fields' => array('SUM(CASE WHEN ' . $n('Attribute.to_ids') . ' = 0 THEN 1 ELSE 0 END) AS no')), 'Attribute.to_ids = 0'),
            'fixed: compared to FALSE' => array(array('fields' => array('SUM(CASE WHEN ' . $n('Attribute.to_ids') . ' = FALSE THEN 1 ELSE 0 END) AS no')), null),
            '#11423: MIN of a flag' => array(array('fields' => array('MIN(AttributeTag.local) AS local'), 'joins' => array($attributeTag)), 'MIN(AttributeTag.local)'),
            'fixed: MIN of a CASE' => array(array('fields' => array('MIN(CASE WHEN ' . $n('AttributeTag.local') . ' = TRUE THEN 1 ELSE 0 END) AS local'), 'joins' => array($attributeTag)), null),
            'SUM of a flag' => array(array('fields' => array('SUM(Attribute.to_ids) AS flagged')), 'SUM(Attribute.to_ids)'),
            'MAX(DISTINCT) of a flag' => array(array('fields' => array('MAX(DISTINCT Event.published) AS published'), 'joins' => array($event)), 'MAX(DISTINCT Event.published)'),
            '#11423: SUM of a condition' => array(array('fields' => array('SUM(' . $n('Attribute.first_seen') . ' IS NOT NULL) AS dated')), 'SUM(Attribute.first_seen IS NOT NULL)'),
            'fixed: SUM of a CASE' => array(array('fields' => array('SUM(CASE WHEN ' . $n('Attribute.first_seen') . ' IS NOT NULL THEN 1 ELSE 0 END) AS dated')), null),
            'an integer column compared to an integer' => array(array('fields' => array('SUM(CASE WHEN ' . $n('Attribute.distribution') . ' = 5 THEN 1 ELSE 0 END) AS shared')), null),
            'MIN of an integer column' => array(array('fields' => array('MIN(Attribute.timestamp) AS first')), null),
            '#11423: a flag in a condition string' => array(array('conditions' => array('Attribute.id IN (' . $shadow . '0)')), 'deleted = 0'),
            'fixed: FALSE in the condition string' => array(array('conditions' => array('Attribute.id IN (' . $shadow . 'FALSE)')), null),
            'a flag compared to a string literal' => array(array('conditions' => array("Attribute.deleted = '0'")), null),
            'SQL in a string literal' => array(array('conditions' => array("Attribute.comment = 'deleted = 0'")), null),
            'an alias the subquery declares' => array(array('conditions' => array('EXISTS (SELECT 1 FROM tags AS InUseTag WHERE InUseTag.hide_tag = 0)')), 'InUseTag.hide_tag = 0'),
            "a joined table's flag" => array(array('conditions' => array('Tag.is_galaxy = 1'), 'joins' => array($attributeTag, $tag)), 'Tag.is_galaxy = 1'),
            'the integer first' => array(array('conditions' => array('1 = Attribute.to_ids')), '1 = Attribute.to_ids'),
            '<>' => array(array('conditions' => array('Attribute.deleted <> 0')), 'Attribute.deleted <> 0'),
            '!=' => array(array('conditions' => array('OR' => array('Event.published != 1')), 'joins' => array($event)), 'Event.published != 1'),
            'IN a list of integers' => array(array('conditions' => array('Attribute.to_ids IN (0, 1)')), 'Attribute.to_ids IN (0, 1)'),
            "Cake's own key => value pairs" => array(array('conditions' => array('Attribute.deleted' => 0, 'Event.published !=' => 1), 'joins' => array($event)), null),
            'SQL in a condition key' => array(array('group' => 'Attribute.id', 'having' => array('SUM(Attribute.to_ids) >' => 0)), 'SUM(Attribute.to_ids)'),
            'an expression object' => array(array('conditions' => array(new DboSqlFragment('expression', $n('Attribute.deleted') . ' = 0'))), 'Attribute.deleted = 0'),
            'a quoted name outside a subquery' => array(array('conditions' => array($n('Attribute.deleted') . ' = 0')), 'Attribute.deleted = 0'),
            "a built subquery's rendering" => array(array('conditions' => array('Attribute.id IN (' . $built . ')')), null),
            'MIN of a flag in a built subquery' => array(array('conditions' => array('Attribute.id IN (SELECT MIN(' . $n('ShadowAttribute.deleted') . ') FROM ' . $n('shadow_attributes') . ' AS ' . $n('ShadowAttribute') . ')')), 'MIN(ShadowAttribute.deleted)'),
            "Cake's rendering of an association join" => array(array('joins' => array($cakeJoin($n('Tag.id') . ' = ' . $n('Attribute.id') . ' AND ' . $n('Tag.hide_tag') . ' = 0'))), null),
            'an unqualified flag in an association join' => array(array('joins' => array($cakeJoin($n('Tag.id') . ' = ' . $n('Attribute.id') . ' AND hide_tag = 0'))), 'hide_tag = 0'),
            "a quoted flag in the developer's own join" => array(array('joins' => array($join('tags', 'Tag', array($n('Tag.hide_tag') . ' = 0')))), 'Tag.hide_tag = 0'),
            'a raw join string' => array(array('joins' => array('LEFT JOIN tags AS Tag ON (Tag.id = 1 AND Tag.exportable = 0)')), 'Tag.exportable = 0'),
            'a derived main table' => array(array('table' => '(SELECT id FROM attributes WHERE to_ids = 1)'), 'to_ids = 1'),
            'ORDER BY' => array(array('order' => array('Attribute.to_ids = 1 DESC')), 'Attribute.to_ids = 1'),
            'GROUP BY' => array(array('fields' => array('COUNT(*) AS n'), 'group' => array('(Attribute.deleted = 0)')), 'Attribute.deleted = 0'),
            'an alias without a table' => array(array('conditions' => array('Probe.deleted = 0'), 'joins' => array($join('(SELECT 1 AS deleted)', 'Probe', array('Probe.deleted = Attribute.deleted')))), null),
            'a table the connection does not list' => array(array('conditions' => array('EXISTS (SELECT 1 FROM scratch WHERE scratch.flag = 1)')), null),
            'a column the table does not have' => array(array('conditions' => array('Attribute.flagged = 1')), null),
        );
    }

    public function testBooleansUsedAsIntegersRaiseOnBothDrivers()
    {
        $model = $this->model();
        foreach ($this->drivers() as $name => $db) {
            foreach ($this->booleanShapes($db) as $label => list($parts, $use)) {
                $this->assertBooleanFinding($use, function () use ($db, $model, $parts) {
                    if (isset($parts['fields'])) {
                        $parts['fields'] = $db->fields($model, null, $parts['fields']);
                    }
                    return $db->buildStatement($this->query($parts), $model);
                }, "$name, $label");
            }
        }
    }

    /**
     * The value-intelligence statements of the class 2 tests, class 3 alone:
     * MISP 3.0.0's raise on their first boolean use, the fixed ones pass
     * (and pass the whole check, in the class 2 test).
     *
     * @dataProvider capturedShapes
     */
    public function testCapturedValueStatementsUseNoBooleanAsAnInteger(array $query, $finding, $boolean, $function, array $dialect)
    {
        list($query, $model) = $this->revived($query);
        foreach ($this->drivers() as $name => $db) {
            $check = new ReflectionMethod($db, 'checkBooleans');
            $check->setAccessible(true);
            $this->assertBooleanFinding($boolean, function () use ($check, $db, $query, $model) {
                $check->invoke($db, $this->query($query), $model);
                return 'SELECT (not built)';
            }, $name);
        }
    }

    public function testTheBooleanMessageNamesTheUseAndTheFix()
    {
        $db = $this->drivers()['mysql'];
        try {
            $db->buildStatement($this->query(array('conditions' => array('Attribute.id IN (SELECT old_id FROM shadow_attributes WHERE deleted = 0)'))), $this->model());
            $this->fail('no finding');
        } catch (SqlPortabilityException $e) {
            $this->assertSame(SqlPortabilityException::BOOLEAN_AS_INTEGER, $e->portabilityClass);
            $this->assertSame('Attribute.id IN (SELECT old_id FROM shadow_attributes WHERE deleted = 0)', $e->fragment);
            $this->assertStringContainsString('class 3, in a Attribute query', $e->getMessage());
            $this->assertStringContainsString('refuses deleted = 0: it uses a boolean as an integer', $e->getMessage());
            $this->assertStringContainsString('TRUE or FALSE', $e->getMessage());
            $this->assertStringContainsString('CASE WHEN ... THEN 1 ELSE 0 END', $e->getMessage());
        }
    }

    /**
     * Each table is described once, and only one the connection lists;
     * one it cannot describe, or an unconnected datasource, has no booleans.
     */
    public function testBooleanColumnsComeFromDescribe()
    {
        $query = $this->query(array(
            'conditions' => array(
                'object_id = 0',
                'EXISTS (SELECT 1 FROM objects AS Obj JOIN scratch ON scratch.id = Obj.id WHERE Obj.deleted = 0)',
            ),
            'joins' => array(array('table' => 'events', 'alias' => 'Event', 'type' => 'LEFT', 'conditions' => array('Event.id = 1'))),
        ));
        $db = (new SqlPortabilityTestMysql())->describing(array(
            'attributes' => array('id' => 'integer', 'object_id' => 'integer'),
            'objects' => array('id' => 'integer', 'deleted' => 'boolean'),
        ));
        $db->sources = array('attributes', 'events', 'objects');
        foreach (array('first', 'second') as $run) {
            try {
                $db->buildStatement($query, $this->model());
                $this->fail("$run run: no finding");
            } catch (SqlPortabilityException $e) {
                $this->assertStringContainsString('refuses Obj.deleted = 0', $e->getMessage(), $run);
            }
        }
        $this->assertSame(array('attributes', 'events', 'objects'), $db->described, 'once each; events fails, scratch is not listed');

        $offline = new SqlPortabilityTestMysql();
        $offline->descriptions = $db->descriptions;
        $offline->buildStatement($query, $this->model());
        $this->assertSame(array(), $offline->described, 'unconnected');
    }

    public function testNoBooleanCheckWithDebugOff()
    {
        Configure::write('debug', 0);
        foreach ($this->drivers() as $db) {
            $db->buildStatement($this->query(array('conditions' => array('Attribute.deleted = 0'))), $this->model());
        }
        $this->addToAssertionCount(1);
    }

    // -------------------------------------------------------------- class 4

    /**
     * Statement parts written for one driver, and the call that is a finding
     * (null: none). Fields go through fields(), written so that class 1
     * passes them.
     */
    private function functionShapes($db)
    {
        $n = function ($name) use ($db) {
            return $db->name($name);
        };
        $join = function ($table, $alias, $conditions) {
            return array('table' => $table, 'alias' => $alias, 'type' => 'LEFT', 'conditions' => $conditions);
        };
        $event = $join('events', 'Event', array('Attribute.event_id = Event.id'));
        $ts = $n('Attribute.timestamp');
        return array(
            '#11423: DATE_FORMAT(FROM_UNIXTIME())' => array(array('fields' => array("DATE_FORMAT(FROM_UNIXTIME($ts), '%Y-%m') AS month", 'COUNT(*) AS n'), 'group' => 'month'), 'DATE_FORMAT()'),
            '#11423: SUBSTRING_INDEX(GROUP_CONCAT())' => array(array('fields' => array('SUBSTRING_INDEX(GROUP_CONCAT(' . $n('Event.id') . " ORDER BY $ts DESC), ',', 1) AS event_id"), 'joins' => array($event), 'group' => 'Attribute.comment'), 'SUBSTRING_INDEX()'),
            '#11423: IF()' => array(array('fields' => array('(IF(' . $n('Attribute.object_id') . " > 0, 'o', 'a')) AS kind")), 'IF()'),
            'fixed: CASE WHEN' => array(array('fields' => array('(CASE WHEN ' . $n('Attribute.object_id') . " > 0 THEN 'o' ELSE 'a' END) AS kind")), null),
            '#11423: YEAR(FROM_UNIXTIME())' => array(array('fields' => array("YEAR(FROM_UNIXTIME($ts)) AS year", 'COUNT(*) AS n'), 'group' => 'year'), 'YEAR()'),
            'fixed: EXTRACT(YEAR FROM)' => array(array('fields' => array('EXTRACT(YEAR FROM ' . $n('Event.date') . ') AS year'), 'joins' => array($event)), null),
            '#11423: COUNT(DISTINCT a, b)' => array(array('fields' => array('COUNT(DISTINCT ' . $n('Attribute.comment') . ', ' . $n('Event.orgc_id') . ') AS comments'), 'joins' => array($event)), 'COUNT(DISTINCT Attribute.comment, Event.orgc_id)'),
            'COUNT(DISTINCT) of one expression' => array(array('fields' => array("COUNT(DISTINCT CONCAT('o', " . $n('Attribute.object_id') . ')) AS units')), null),
            'IFNULL in a condition string' => array(array('conditions' => array('IFNULL(Attribute.first_seen, 0) > 0')), 'IFNULL()'),
            'fixed: COALESCE' => array(array('conditions' => array('COALESCE(Attribute.first_seen, 0) > 0')), null),
            'in a condition key' => array(array('conditions' => array('YEAR(Attribute.first_seen) >' => 2020)), 'YEAR()'),
            'in an expression object' => array(array('conditions' => array(new DboSqlFragment('expression', 'FIND_IN_SET(' . $n('Attribute.type') . ", 'ip-src,ip-dst')"))), 'FIND_IN_SET()'),
            'in GROUP BY' => array(array('fields' => array('COUNT(*) AS n'), 'group' => array('MONTH(Attribute.timestamp)')), 'MONTH()'),
            'in ORDER BY' => array(array('order' => array("FIELD(Attribute.type, 'ip-src', 'ip-dst')")), 'FIELD()'),
            'in HAVING' => array(array('fields' => array('COUNT(*) AS n'), 'group' => 'Attribute.type', 'having' => array('MAX(UNIX_TIMESTAMP(Attribute.timestamp)) >' => 0)), 'UNIX_TIMESTAMP()'),
            'in a join condition' => array(array('joins' => array($join('events', 'Event', array('Event.id = Attribute.event_id', 'DATEDIFF(Event.date, Attribute.timestamp) < 7')))), 'DATEDIFF()'),
            'in a raw join string' => array(array('joins' => array('LEFT JOIN tags AS Tag ON (Tag.id = ' . $n('Attribute.id') . ' AND LCASE(Tag.name) = ' . $n('Attribute.value1') . ')')), 'LCASE()'),
            'in a derived table' => array(array('joins' => array($join('(SELECT id, INET_ATON(value1) AS ip FROM attributes)', 'Probe', array('Probe.id = Attribute.id')))), 'INET_ATON()'),
            'in a string literal' => array(array('conditions' => array("Attribute.comment = 'IF(a, b, c)'")), null),
            'a longer name ending in one' => array(array('conditions' => array("NULLIF(Attribute.comment, '') IS NULL")), null),
            'lower case, a space before the parenthesis' => array(array('conditions' => array('ifnull (Attribute.first_seen, 0) > 0')), 'IFNULL()'),
            'the first in text order' => array(array('conditions' => array('IFNULL(UNIX_TIMESTAMP(Event.date), 0) > 0'), 'joins' => array($event)), 'IFNULL()'),
        );
    }

    public function testMySqlOnlyFunctionsRaiseOnBothDrivers()
    {
        $model = $this->model();
        foreach ($this->drivers() as $name => $db) {
            foreach ($this->functionShapes($db) as $label => list($parts, $use)) {
                $this->assertFunctionFinding($use, function () use ($db, $model, $parts) {
                    if (isset($parts['fields'])) {
                        $parts['fields'] = $db->fields($model, null, $parts['fields']);
                    }
                    return $db->buildStatement($this->query($parts), $model);
                }, "$name, $label");
            }
        }
    }

    /**
     * SqlDialect's spellings pass on both drivers, as a field and inside a
     * condition: PostgreSQL's are portable, MySQL's are recorded on the
     * connection that rendered them. Another connection, or a MySQL-only
     * call around them, still raises (each case: its MySQL spelling's first
     * call).
     */
    public function testSqlDialectSpellingsPassWhereverTheyAreEmbedded()
    {
        $cases = array(
            'formatYearMonth(fromUnixtime())' => array(function ($d, $n) {
                return $d->formatYearMonth($d->fromUnixtime($n('Attribute.timestamp')));
            }, 'DATE_FORMAT()'),
            'yearOf(fromUnixtime())' => array(function ($d, $n) {
                return $d->yearOf($d->fromUnixtime($n('Attribute.timestamp')));
            }, 'YEAR()'),
            'unixTimestamp()' => array(function ($d, $n) {
                return $d->unixTimestamp($n('Event.publish_timestamp'));
            }, 'UNIX_TIMESTAMP()'),
            'latestBy()' => array(function ($d, $n) {
                return $d->latestBy($n('Event.id'), $n('Attribute.timestamp'));
            }, 'SUBSTRING_INDEX()'),
            'countDistinctPair()' => array(function ($d, $n) {
                return $d->countDistinctPair($n('Attribute.comment'), $n('Event.orgc_id'));
            }, 'COUNT(DISTINCT Attribute.comment, Event.orgc_id)'),
            'sha256Prefix()' => array(function ($d, $n) {
                return $d->sha256Prefix($n('Attribute.value1'), 8);
            }, 'UNHEX()'),
        );
        $model = $this->model();
        foreach ($cases as $label => list($render, $handWritten)) {
            foreach ($this->drivers() as $name => $db) {
                $sql = $render(new SqlDialect($db), array($db, 'name'));
                $parts = array(
                    'fields' => $db->fields($model, null, array($sql . ' AS probe')),
                    'conditions' => array("($sql) IS NOT NULL"),
                );
                $this->assertFunctionFinding(null, function () use ($db, $model, $parts) {
                    return $db->buildStatement($this->query($parts), $model);
                }, "$name, $label");
                $this->assertFunctionFinding('IFNULL()', function () use ($db, $model, $sql) {
                    return $db->buildStatement($this->query(array('conditions' => array("IFNULL($sql, 0) > 0"))), $model);
                }, "$name, $label, inside IFNULL()");
                if ($name === 'mysql') {
                    $other = $this->drivers()['mysql'];
                    $this->assertFunctionFinding($handWritten, function () use ($other, $model, $parts) {
                        return $other->buildStatement($this->query($parts), $model);
                    }, "$name, $label, on another connection");
                }
            }
        }
    }

    public function testNothingIsRecordedWithDebugOff()
    {
        $model = $this->model();
        $db = $this->drivers()['mysql'];
        Configure::write('debug', 0);
        $sql = (new SqlDialect($db))->fromUnixtime($db->name('Attribute.timestamp'));
        Configure::write('debug', 1);
        $this->assertFunctionFinding('FROM_UNIXTIME()', function () use ($db, $model, $sql) {
            return $db->buildStatement($this->query(array('conditions' => array("$sql IS NOT NULL"))), $model);
        }, 'rendered with debug off');
    }

    /**
     * The value-intelligence statements, class 4 alone: MISP 3.0.0's raise on
     * their first MySQL-only call, the fixed ones pass once the SqlDialect
     * calls that rendered them are recorded.
     *
     * @dataProvider capturedShapes
     */
    public function testCapturedValueStatementsCallNoMySqlOnlyFunction(array $query, $finding, $boolean, $function, array $dialect)
    {
        list($query, $model) = $this->revived($query);
        foreach ($this->drivers() as $name => $db) {
            $this->primed($db, $dialect);
            $check = new ReflectionMethod($db, 'checkFunctions');
            $check->setAccessible(true);
            $this->assertFunctionFinding($function, function () use ($check, $db, $query, $model) {
                $check->invoke($db, $this->query($query), $model);
                return 'SELECT (not built)';
            }, $name);
        }
    }

    public function testTheFunctionMessageNamesTheCallAndTheFix()
    {
        $db = $this->drivers()['mysql'];
        foreach (array(
            'IFNULL(Attribute.first_seen, 0) > 0' => 'refuses IFNULL(), MySQL-only SQL: use COALESCE() instead.',
            "SUBSTRING_INDEX(Attribute.value1, ':', 1) = 'x'" => 'refuses SUBSTRING_INDEX(), MySQL-only SQL: render it through SqlDialect',
        ) as $condition => $explanation) {
            try {
                $db->buildStatement($this->query(array('conditions' => array($condition))), $this->model());
                $this->fail('no finding');
            } catch (SqlPortabilityException $e) {
                $this->assertSame(SqlPortabilityException::MYSQL_ONLY_FUNCTION, $e->portabilityClass);
                $this->assertSame($condition, $e->fragment);
                $this->assertStringContainsString('class 4, in a Attribute query', $e->getMessage());
                $this->assertStringContainsString($explanation, $e->getMessage());
            }
        }
    }

    public function testNoFunctionCheckWithDebugOff()
    {
        Configure::write('debug', 0);
        foreach ($this->drivers() as $db) {
            $db->buildStatement($this->query(array('conditions' => array('IFNULL(Attribute.first_seen, 0) > 0'))), $this->model());
        }
        $this->addToAssertionCount(1);
    }

    /**
     * Records the MySQL SQL of SqlDialect calls on a connection, as the
     * dialect does on the connection it renders for.
     *
     * @param DboSource $db
     * @param array $calls Each [method, argument...], an array argument a call
     */
    private function primed($db, array $calls)
    {
        $dialect = new SqlDialect(new MigrationTestMysqlExtended());
        $render = function (array $call) use (&$render, $dialect, $db) {
            $method = array_shift($call);
            foreach ($call as $i => $argument) {
                if (is_array($argument)) {
                    $call[$i] = $render($argument);
                }
            }
            $sql = $dialect->$method(...$call);
            $db->recordDialectFragment($sql);
            return $sql;
        };
        foreach ($calls as $call) {
            $render($call);
        }
    }

    /**
     * @param string|null $use The call named in the message, or null for none
     * @param callable $build Returns the SQL
     * @param string $label
     */
    private function assertFunctionFinding($use, callable $build, $label)
    {
        try {
            $sql = $build();
            $this->assertNull($use, "$label: no finding in $sql");
            $this->assertStringStartsWith('SELECT ', $sql, $label);
        } catch (SqlPortabilityException $e) {
            $this->assertSame(SqlPortabilityException::MYSQL_ONLY_FUNCTION, $e->portabilityClass, "$label: " . $e->getMessage());
            $this->assertNotNull($use, "$label: " . $e->getMessage());
            $this->assertStringContainsString(" refuses $use, ", $e->getMessage(), $label);
        }
    }

    /**
     * @param string|null $use The use named in the message, or null for none
     * @param callable $build Returns the SQL
     * @param string $label
     */
    private function assertBooleanFinding($use, callable $build, $label)
    {
        try {
            $sql = $build();
            $this->assertNull($use, "$label: no finding in $sql");
            $this->assertStringStartsWith('SELECT ', $sql, $label);
        } catch (SqlPortabilityException $e) {
            $this->assertSame(SqlPortabilityException::BOOLEAN_AS_INTEGER, $e->portabilityClass, "$label: " . $e->getMessage());
            $this->assertNotNull($use, "$label: " . $e->getMessage());
            $this->assertStringContainsString(" refuses $use: ", $e->getMessage(), $label);
        }
    }

    /**
     * @param array|null $finding [column, clause], or null for none
     * @param callable $build Returns the SQL
     * @param string $label
     */
    private function assertGroupingFinding($finding, callable $build, $label)
    {
        try {
            $sql = $build();
            $this->assertNull($finding, "$label: no finding in $sql");
            $this->assertStringStartsWith('SELECT ', $sql, $label);
        } catch (SqlPortabilityException $e) {
            $this->assertSame(SqlPortabilityException::UNGROUPED_COLUMN, $e->portabilityClass, "$label: " . $e->getMessage());
            $this->assertNotNull($finding, "$label: " . $e->getMessage());
            $this->assertStringContainsString(
                sprintf(' %s in the %s', $finding[0], $finding[1]),
                $e->getMessage(),
                $label
            );
        }
    }

    private function aliasNamed(SqlPortabilityException $e)
    {
        return preg_match('/alias (\w+) unquoted/', $e->getMessage(), $match) ? $match[1] : null;
    }
}

<?php
/**
 * SqlPortabilityCheckTrait, class 1: an alias PostgreSQL receives unquoted.
 * Run through both shipped drivers, connectionless.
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

    /** @return array name => datasource */
    private function drivers()
    {
        return array(
            'mysql' => new MigrationTestMysqlExtended(),
            'postgres' => new DatasourceTestPostgresObserverExtended(),
        );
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
                $cases["$outcome: {$shape['label']}"] = array($shape['query'], $shape['finding'] ?? null);
            }
        }
        return $cases;
    }

    /**
     * @dataProvider capturedShapes
     */
    public function testCapturedValueStatementsBeforeAndAfterTheirFix(array $query, $finding)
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
        $query = $revive($query);
        foreach ($this->drivers() as $name => $db) {
            $this->assertGroupingFinding($finding, function () use ($db, $query, $model) {
                return $db->buildStatement($this->query($query), $model);
            }, $name);
        }
    }

    public function testNoGroupingCheckWithDebugOff()
    {
        Configure::write('debug', 0);
        foreach ($this->drivers() as $db) {
            $db->buildStatement($this->query(array('fields' => array('`Attribute`.`type`', 'COUNT(*) AS n'))), $this->model());
        }
        $this->addToAssertionCount(1);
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

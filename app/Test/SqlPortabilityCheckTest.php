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
            return $this->isVirtualField($field) ? $this->virtualFields[$field] : null;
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
            'grouped and ordered' => array(array('group' => array('Attribute.event_id'), 'order' => array('MAX(Attribute.id) DESC')), null),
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

    private function aliasNamed(SqlPortabilityException $e)
    {
        return preg_match('/alias (\w+) unquoted/', $e->getMessage(), $match) ? $match[1] : null;
    }
}

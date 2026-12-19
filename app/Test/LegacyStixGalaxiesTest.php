<?php
/**
 * Folding the Legacy STIX galaxies (stix-2.0-<t>, stix-2.1-<t>) into the STIX
 * galaxies (stix-<t>): clusters, their cluster tags and the tag links. Pure
 * PHPUnit: every model the routine reads or writes is an in-memory table.
 */

require_once __DIR__ . '/../Vendor/autoload.php';

// The shared __() stub is not on every release line
if (is_file(__DIR__ . '/TranslationStubs.php')) {
    require_once __DIR__ . '/TranslationStubs.php';
} elseif (!function_exists('__')) {
    function __($singular, ...$args)
    {
        return $args ? vsprintf($singular, $args) : $singular;
    }
}

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package)
        {
        }
    }
}

require_once __DIR__ . '/../Lib/Tools/LegacyStixGalaxies.php';

/**
 * The datasource the fake tables share: quoting, transactions and
 * insertMulti() into any table by name.
 */
class LegacyStixFakeDb
{
    /** @var LegacyStixFakeTable[] table name => table */
    public $tables = [];
    public $transactions = 0;
    public $rollbacks = 0;

    public function value($value, $type = null)
    {
        if (is_int($value)) {
            return $value;
        }
        return "'" . str_replace("'", "''", (string)$value) . "'";
    }

    public function begin()
    {
        $this->transactions++;
        return true;
    }

    public function commit()
    {
        return true;
    }

    public function rollback()
    {
        $this->rollbacks++;
        return true;
    }

    public function insertMulti($table, $fields, $values)
    {
        foreach ($values as $value) {
            $this->tables[$table]->insert(array_combine($fields, $value));
        }
        return true;
    }

    /**
     * @return array table => rows, for comparing whole states
     */
    public function state()
    {
        $state = [];
        foreach ($this->tables as $name => $table) {
            $state[$name] = $table->rows;
        }
        return $state;
    }
}

/**
 * Answers find/updateAll/deleteAll from in-memory rows, for conditions made
 * of `Alias.field [op] => value or list of values`, and for one self-join
 * whose conditions compare `Sibling.x` with `Alias.x`.
 */
class LegacyStixFakeTable
{
    public $alias;
    public $table;
    public $columns;
    public $rows = [];
    public $deletes = [];
    public $finds = 0;
    /** @var bool Whether updateAll() answers false, as a failed write does */
    public $failUpdates = false;
    /** @var LegacyStixFakeDb */
    private $db;

    public function __construct(LegacyStixFakeDb $db, $table, $alias, array $columns, array $rows = [])
    {
        $this->db = $db;
        $this->table = $table;
        $this->alias = $alias;
        $this->columns = $columns;
        foreach ($rows as $row) {
            $this->insert($row);
        }
        $db->tables[$table] = $this;
    }

    public function getDataSource()
    {
        return $this->db;
    }

    public function insert(array $row)
    {
        if (empty($row['id'])) {
            $row['id'] = empty($this->rows) ? 1 : max(array_keys($this->rows)) + 1;
        }
        $this->rows[$row['id']] = $row + array_fill_keys($this->columns, null);
        ksort($this->rows);
    }

    public function nameCondition($names)
    {
        return ['Tag.name' => $names];
    }

    public function find($type = 'first', $query = [])
    {
        $this->finds++;
        $rows = $this->matching($query['conditions'] ?? []);
        if (!empty($query['joins'])) {
            $rows = array_values(array_filter($rows, function ($row) use ($query) {
                return $this->hasSibling($row, $query['joins'][0]);
            }));
        }
        if (isset($query['order'])) {
            $direction = strtoupper(reset($query['order']));
            usort($rows, function ($a, $b) use ($direction) {
                return $direction === 'DESC' ? $b['id'] <=> $a['id'] : $a['id'] <=> $b['id'];
            });
        }
        if (isset($query['limit'])) {
            $rows = array_slice($rows, 0, $query['limit']);
        }
        if ($type === 'count') {
            return count($rows);
        }
        $fields = array_map([$this, 'column'], $query['fields'] ?? $this->columns);
        if ($type === 'column') {
            return array_column($rows, $fields[0]);
        }
        if ($type === 'list') {
            return array_column($rows, $fields[1], $fields[0]);
        }
        $alias = $this->alias;
        $found = array_map(function ($row) use ($alias, $fields) {
            return [$alias => array_intersect_key($row, array_flip($fields))];
        }, $rows);
        if ($type === 'first') {
            return $found[0] ?? [];
        }
        return $found;
    }

    public function updateAll($fields, $conditions)
    {
        if ($this->failUpdates) {
            return false;
        }
        foreach ($this->matching($conditions) as $row) {
            foreach ($fields as $field => $value) {
                $this->rows[$row['id']][$this->column($field)] = $this->unquote($value);
            }
        }
        return true;
    }

    public function deleteAll($conditions, $cascade = true, $callbacks = false)
    {
        $this->deletes[] = [$cascade, $callbacks];
        foreach ($this->matching($conditions) as $row) {
            unset($this->rows[$row['id']]);
        }
        return true;
    }

    private function matching(array $conditions)
    {
        return array_values(array_filter($this->rows, function ($row) use ($conditions) {
            foreach ($conditions as $key => $value) {
                $parts = explode(' ', $key, 2);
                $field = $this->column($parts[0]);
                $operator = $parts[1] ?? '=';
                if (!array_key_exists($field, $row)) {
                    throw new RuntimeException("Unknown column $key in $this->table.");
                }
                if (!$this->compare($row[$field], $operator, $value)) {
                    return false;
                }
            }
            return true;
        }));
    }

    private function compare($actual, $operator, $expected)
    {
        switch ($operator) {
            case '=':
                return in_array($actual, is_array($expected) ? $expected : [$expected]);
            case '>':
                return $actual > $expected;
            case 'LIKE':
                $pattern = '/^' . str_replace('%', '.*', preg_quote($expected, '/')) . '$/s';
                return preg_match($pattern, (string)$actual) === 1;
        }
        throw new RuntimeException("Unsupported operator $operator.");
    }

    private function hasSibling(array $row, array $join)
    {
        foreach ($this->rows as $other) {
            $all = true;
            foreach ($join['conditions'] as $condition) {
                if (!preg_match('/^(\w+)\.(\w+) (=|!=) (\w+)\.(\w+)$/', $condition, $match)) {
                    throw new RuntimeException("Unsupported join condition $condition.");
                }
                $equal = $other[$match[2]] == $row[$match[5]];
                if ($equal !== ($match[3] === '=')) {
                    $all = false;
                    break;
                }
            }
            if ($all) {
                return true;
            }
        }
        return false;
    }

    private function column($field)
    {
        $parts = explode('.', $field);
        return end($parts);
    }

    private function unquote($value)
    {
        if (is_string($value) && strlen($value) >= 2 && $value[0] === "'" && substr($value, -1) === "'") {
            return str_replace("''", "'", substr($value, 1, -1));
        }
        return $value;
    }
}

class LegacyStixFakeLog
{
    public $entries = [];

    public function createLogEntry($user, $action, $model, $modelId = 0, $title = '', $change = '')
    {
        $this->entries[] = compact('user', 'action', 'model', 'modelId', 'title', 'change');
    }
}

class LegacyStixFakeInspector
{
    /** @var LegacyStixFakeDb */
    private $db;

    public function __construct(LegacyStixFakeDb $db)
    {
        $this->db = $db;
    }

    public function tables()
    {
        return array_keys($this->db->tables);
    }

    public function hasColumn($table, $column)
    {
        return isset($this->db->tables[$table]) && in_array($column, $this->db->tables[$table]->columns, true);
    }
}

class LegacyStixGalaxiesUnderTest extends LegacyStixGalaxies
{
    /** @var LegacyStixFakeDb */
    private $db;
    private $models;

    public function __construct(LegacyStixFakeDb $db, array $models)
    {
        parent::__construct(new LegacyStixFakeInspector($db));
        $this->db = $db;
        $this->models = $models;
    }

    protected function model($name)
    {
        if (!isset($this->models[$name])) {
            throw new RuntimeException("No fake for model $name.");
        }
        return $this->models[$name];
    }

    protected function tableModel($table)
    {
        return $this->db->tables[$table];
    }
}

class LegacyStixGalaxiesTest extends \PHPUnit\Framework\TestCase
{
    const U1 = '1a2b3c4d-0000-4000-8000-000000000001';
    const U2 = '1a2b3c4d-0000-4000-8000-000000000002';
    const U3 = '1a2b3c4d-0000-4000-8000-000000000003';

    const GALAXY_COLUMNS = ['id', 'uuid', 'name', 'type', 'namespace', 'default', 'org_id', 'orgc_id', 'distribution'];
    const CLUSTER_COLUMNS = [
        'id', 'uuid', 'collection_uuid', 'type', 'value', 'tag_name', 'description', 'galaxy_id', 'source', 'authors',
        'version', 'distribution', 'sharing_group_id', 'org_id', 'orgc_id', 'default', 'locked', 'extends_uuid',
        'extends_version', 'published', 'deleted',
    ];

    /** @var LegacyStixFakeDb */
    private $db;
    /** @var LegacyStixFakeLog */
    private $log;

    protected function setUp(): void
    {
        $this->db = new LegacyStixFakeDb();
        $this->log = new LegacyStixFakeLog();
        $this->table('galaxies', 'Galaxy', self::GALAXY_COLUMNS);
        $this->table('galaxy_clusters', 'GalaxyCluster', self::CLUSTER_COLUMNS);
        $this->table('galaxy_elements', 'GalaxyElement', ['id', 'galaxy_cluster_id', 'key', 'value']);
        $this->table('tags', 'Tag', ['id', 'name', 'colour', 'exportable', 'org_id', 'is_galaxy', 'is_custom_galaxy']);
        $this->table('servers', 'Server', ['id', 'name', 'push_rules', 'pull_rules']);
        $this->table('events', 'Event', ['id', 'info', 'published', 'timestamp']);
        $this->table('attributes', 'Attribute', ['id', 'event_id', 'value1', 'timestamp']);
        $this->table('event_tags', 'EventTag', ['id', 'event_id', 'tag_id', 'local', 'relationship_type']);
        $this->table('attribute_tags', 'AttributeTag', [
            'id', 'attribute_id', 'event_id', 'tag_id', 'local', 'relationship_type',
        ]);
        $this->table('favourite_tags', 'FavouriteTag', ['id', 'tag_id', 'user_id']);
        $this->table('feeds', 'Feed', ['id', 'name', 'tag_id', 'rules']);
    }

    public function testAClusterMovesIntoTheStixGalaxyWithOnlyItsTypeTagNameAndSpecVersionChanged()
    {
        $this->stixGalaxy(16, 'malware');
        $this->legacyGalaxy(437, '2.1', 'malware');
        $this->cluster(9001, 437, self::U1, 'stix-2.1-malware', [
            'value' => 'Lemon Duck',
            'collection_uuid' => '8d3e6ac0-1b0c-4b4e-9b6a-5c3f9a1b2c3d',
            'distribution' => 4,
            'sharing_group_id' => 3,
            'version' => 1790000000,
            'published' => true,
            'locked' => true,
        ]);
        $this->element(9001, 'synonyms', 'LemonDuck');
        $before = $this->rows('galaxy_clusters')[9001];

        $this->fold();

        $after = $this->rows('galaxy_clusters')[9001];
        $this->assertSame(16, $after['galaxy_id']);
        $this->assertSame('stix-malware', $after['type']);
        $this->assertSame('misp-galaxy:stix-malware="' . self::U1 . '"', $after['tag_name']);
        $this->assertSame('', $after['collection_uuid']);
        $unchanged = array_diff_key($before, array_flip(['galaxy_id', 'type', 'tag_name', 'collection_uuid']));
        $this->assertSame($unchanged, array_intersect_key($after, $unchanged));
        $this->assertSame(['synonyms' => ['LemonDuck'], 'spec_version' => ['2.1']], $this->meta(9001));
    }

    public function testAClusterTypedForTheOtherVersionTakesTheVersionOfItsOwnType()
    {
        $this->stixGalaxy(16, 'malware');
        $this->stixGalaxy(17, 'tool');
        $this->legacyGalaxy(437, '2.0', 'malware');
        $this->legacyGalaxy(438, '2.0', 'tool');
        $this->cluster(9001, 437, self::U1, 'stix-2.1-malware');
        $this->cluster(9002, 438, self::U2, 'custom-tool');

        $this->fold();

        $this->assertSame(['spec_version' => ['2.1']], $this->meta(9001));
        $this->assertSame(
            ['spec_version' => ['2.0']],
            $this->meta(9002),
            'from the galaxy when the cluster type says nothing'
        );
        $this->assertSame('stix-malware', $this->rows('galaxy_clusters')[9001]['type']);
        $this->assertSame('stix-tool', $this->rows('galaxy_clusters')[9002]['type']);
    }

    public function testAClusterWithASpecVersionKeepsItsOwn()
    {
        $this->stixGalaxy(16, 'malware');
        $this->legacyGalaxy(437, '2.1', 'malware');
        $this->cluster(9001, 437, self::U1, 'stix-2.1-malware');
        $this->element(9001, 'spec_version', '2.0');

        $this->fold();

        $this->assertSame(['spec_version' => ['2.0']], $this->meta(9001));
    }

    public function testTheLegacyTagIsRenamedInPlaceWhenNoStixTagExists()
    {
        $this->stixGalaxy(16, 'malware');
        $this->legacyGalaxy(437, '2.1', 'malware');
        $this->cluster(9001, 437, self::U1, 'stix-2.1-malware');
        $this->tag(50, 'misp-galaxy:stix-2.1-malware="' . self::U1 . '"', ['colour' => '#0088cc']);
        $this->insert('event_tags', ['event_id' => 1, 'tag_id' => 50, 'local' => 0]);
        $this->insert('event_tags', ['event_id' => 2, 'tag_id' => 50, 'local' => 1]);
        $this->insert('attribute_tags', ['attribute_id' => 5, 'event_id' => 1, 'tag_id' => 50, 'local' => 0]);
        $links = [$this->rows('event_tags'), $this->rows('attribute_tags')];

        $this->fold();

        $tag = $this->rows('tags')[50];
        $this->assertSame('misp-galaxy:stix-malware="' . self::U1 . '"', $tag['name']);
        $this->assertSame('#0088cc', $tag['colour']);
        $this->assertSame([50], array_keys($this->rows('tags')));
        $this->assertSame($links, [$this->rows('event_tags'), $this->rows('attribute_tags')]);
        $this->assertSame($this->rows('galaxy_clusters')[9001]['tag_name'], $tag['name']);
    }

    public function testLegacyTagsMergeIntoTheExistingStixTag()
    {
        $this->stixGalaxy(16, 'malware');
        $this->legacyGalaxy(437, '2.1', 'malware');
        $this->cluster(9001, 437, self::U1, 'stix-2.1-malware');
        $this->tag(50, 'misp-galaxy:stix-2.1-malware="' . self::U1 . '"');
        $this->tag(51, 'misp-galaxy:stix-2.0-malware="' . self::U1 . '"');
        $this->tag(60, 'misp-galaxy:stix-malware="' . self::U1 . '"', ['colour' => '#123456']);
        // event 1 holds the cluster locally under the new name and globally under the old one
        $this->insert('event_tags', ['id' => 1, 'event_id' => 1, 'tag_id' => 60, 'local' => 1]);
        $this->insert('event_tags', ['id' => 2, 'event_id' => 1, 'tag_id' => 50, 'local' => 0]);
        $this->insert('event_tags', ['id' => 3, 'event_id' => 2, 'tag_id' => 51, 'local' => 0]);
        $this->insert('event_tags', ['id' => 4, 'event_id' => 3, 'tag_id' => 50, 'local' => 1]);
        $this->insert('event_tags', ['id' => 5, 'event_id' => 3, 'tag_id' => 51, 'local' => 1]);
        $this->insert('attribute_tags', [
            'id' => 1, 'attribute_id' => 5, 'event_id' => 2, 'tag_id' => 51, 'local' => 0,
        ]);
        $this->insert('favourite_tags', ['id' => 1, 'user_id' => 3, 'tag_id' => 50]);
        $this->insert('favourite_tags', ['id' => 2, 'user_id' => 3, 'tag_id' => 60]);
        $this->insert('feeds', ['id' => 1, 'name' => 'feed', 'tag_id' => 51, 'rules' => '']);
        $pullRules = json_encode([
            'tags' => ['OR' => ['misp-galaxy:stix-2.1-malware="' . self::U1 . '"'], 'NOT' => []],
        ]);
        $this->server(1, [
            'tags' => ['OR' => ['50', '60', '7'], 'NOT' => [51]],
            'orgs' => ['OR' => [], 'NOT' => []],
        ], $pullRules);

        $this->fold();

        $this->assertSame([60], array_keys($this->rows('tags')));
        $this->assertSame('misp-galaxy:stix-malware="' . self::U1 . '"', $this->rows('tags')[60]['name']);
        $this->assertSame('#123456', $this->rows('tags')[60]['colour']);
        $this->assertSame(
            [2 => [1, 60, 0], 3 => [2, 60, 0], 4 => [3, 60, 1]],
            array_map(function ($row) {
                return [$row['event_id'], $row['tag_id'], $row['local']];
            }, $this->rows('event_tags')),
            'the global link is kept over the local one, then the oldest'
        );
        $this->assertSame(60, $this->rows('attribute_tags')[1]['tag_id']);
        $this->assertSame([1], array_keys($this->rows('favourite_tags')));
        $this->assertSame(60, $this->rows('favourite_tags')[1]['tag_id']);
        $this->assertSame(60, $this->rows('feeds')[1]['tag_id']);
        $this->assertSame(
            ['tags' => ['OR' => ['60', '7'], 'NOT' => [60]], 'orgs' => ['OR' => [], 'NOT' => []]],
            json_decode($this->rows('servers')[1]['push_rules'], true)
        );
        $this->assertSame($pullRules, $this->rows('servers')[1]['pull_rules']);
    }

    public function testAnEventTaggedUnderTheOtherVersionFindsTheReTypedClusterAgain()
    {
        $this->stixGalaxy(16, 'malware');
        $this->legacyGalaxy(437, '2.0', 'malware');
        // imported as 2.0, then updated in place by a 2.1 import of the same object
        $this->cluster(9001, 437, self::U1, 'stix-2.1-malware');
        $this->tag(50, 'misp-galaxy:stix-2.0-malware="' . self::U1 . '"');
        $this->tag(51, 'misp-galaxy:stix-2.1-malware="' . self::U1 . '"');
        $this->insert('event_tags', ['id' => 1, 'event_id' => 1, 'tag_id' => 50, 'local' => 0]);
        $this->insert('event_tags', ['id' => 2, 'event_id' => 2, 'tag_id' => 51, 'local' => 0]);

        $this->fold();

        $cluster = $this->rows('galaxy_clusters')[9001];
        $this->assertSame([51], array_keys($this->rows('tags')), 'the tag of the current tag_name survives');
        foreach ($this->rows('event_tags') as $link) {
            $this->assertSame($cluster['tag_name'], $this->rows('tags')[$link['tag_id']]['name']);
        }
        $this->assertSame(['spec_version' => ['2.1']], $this->meta(9001));
    }

    public function testSoftDeletedClustersAndForksMoveAndTheEmptiedGalaxyIsDeleted()
    {
        $this->stixGalaxy(16, 'malware');
        $this->legacyGalaxy(437, '2.1', 'malware');
        $this->cluster(9001, 437, self::U1, 'stix-2.1-malware', ['deleted' => true]);
        $this->cluster(9002, 437, self::U2, 'stix-2.1-malware', ['extends_uuid' => self::U1, 'extends_version' => 3]);

        $this->fold();

        foreach ([9001, 9002] as $id) {
            $this->assertSame(16, $this->rows('galaxy_clusters')[$id]['galaxy_id']);
        }
        $this->assertTrue($this->rows('galaxy_clusters')[9001]['deleted']);
        $this->assertSame(self::U1, $this->rows('galaxy_clusters')[9002]['extends_uuid']);
        $this->assertSame([16], array_keys($this->rows('galaxies')));
        $this->assertSame([[false, false]], $this->db->tables['galaxies']->deletes, 'no cascade to the clusters');
    }

    public function testALegacyGalaxyWhoseStixGalaxyIsNotLoadedIsLeftAsItIs()
    {
        $this->stixGalaxy(16, 'malware');
        // made by an import before the galaxies were loaded: not a destination
        $this->stixGalaxy(500, 'tool', false);
        $this->legacyGalaxy(438, '2.1', 'tool');
        $this->cluster(9002, 438, self::U2, 'stix-2.1-tool');
        $this->tag(52, 'misp-galaxy:stix-2.1-tool="' . self::U2 . '"');
        $this->insert('event_tags', ['event_id' => 1, 'tag_id' => 52, 'local' => 0]);
        $before = $this->db->state();

        $this->assertSame([], $this->fold());

        $this->assertSame($before, $this->db->state());
        $this->assertSame([], $this->log->entries);
    }

    public function testNothingButTheFoldedGalaxyItsClustersAndTheirTagsChanges()
    {
        $this->stixGalaxy(16, 'malware');
        $this->legacyGalaxy(437, '2.1', 'malware');
        $this->cluster(9001, 437, self::U1, 'stix-2.1-malware');
        $this->tag(50, 'misp-galaxy:stix-2.1-malware="' . self::U1 . '"');
        $this->insert('event_tags', ['event_id' => 1, 'tag_id' => 50, 'local' => 0]);
        $this->insert('attribute_tags', ['attribute_id' => 5, 'event_id' => 1, 'tag_id' => 50, 'local' => 0]);
        $this->insert('events', ['id' => 1, 'info' => 'e', 'published' => true, 'timestamp' => 1765000000]);
        $this->insert('attributes', ['id' => 5, 'event_id' => 1, 'value1' => 'x', 'timestamp' => 1765000001]);
        // a sector galaxy, a cluster of another galaxy and tags of other forms
        $this->legacyGalaxy(439, '2.1', 'sector');
        $this->cluster(9003, 439, self::U3, 'stix-2.1-sector');
        $this->tag(53, 'misp-galaxy:stix-2.1-sector="' . self::U3 . '"');
        $this->tag(54, 'misp-galaxy:stix-2.1-malware="Lemon Duck"');
        $this->tag(55, 'misp-galaxy:stix-2.1-malware="' . self::U2 . '"');
        $this->tag(56, 'tlp:green');
        $this->insert('event_tags', ['event_id' => 1, 'tag_id' => 55, 'local' => 0]);
        $before = $this->db->state();

        $this->fold();

        $after = $this->db->state();
        foreach (['events', 'attributes', 'event_tags', 'attribute_tags', 'servers', 'feeds'] as $table) {
            $this->assertSame($before[$table], $after[$table], $table);
        }
        unset($before['galaxies'][437], $before['galaxy_clusters'][9001], $before['tags'][50]);
        unset($after['galaxy_clusters'][9001], $after['tags'][50], $after['galaxy_elements']);
        unset($before['galaxy_elements']);
        $this->assertSame($before, $after);
    }

    public function testASecondRunChangesNothing()
    {
        $this->stixGalaxy(16, 'malware');
        $this->legacyGalaxy(437, '2.0', 'malware');
        $this->legacyGalaxy(438, '2.1', 'malware');
        $this->cluster(9001, 437, self::U1, 'stix-2.0-malware');
        $this->cluster(9002, 438, self::U1, 'stix-2.1-malware');
        $this->tag(50, 'misp-galaxy:stix-2.0-malware="' . self::U1 . '"');
        $this->tag(51, 'misp-galaxy:stix-2.1-malware="' . self::U1 . '"');
        $this->insert('event_tags', ['event_id' => 1, 'tag_id' => 50, 'local' => 0]);
        $this->insert('event_tags', ['event_id' => 1, 'tag_id' => 51, 'local' => 0]);
        $this->server(1, ['tags' => ['OR' => ['51'], 'NOT' => []]]);

        $this->fold();
        $once = $this->db->state();
        $this->assertCount(1, $this->log->entries);

        $this->assertSame([], $this->fold());

        $this->assertSame($once, $this->db->state());
        $this->assertCount(1, $this->log->entries, 'nothing logged when there was nothing to do');
        $this->assertCount(1, $this->rows('tags'));
        $this->assertCount(1, $this->rows('event_tags'));
    }

    public function testFindingNoLegacyGalaxyCostsOneQuery()
    {
        $this->stixGalaxy(16, 'malware');

        $this->assertSame([], $this->fold());

        $this->assertSame(1, $this->db->tables['galaxies']->finds);
        $this->assertSame(0, $this->db->tables['galaxy_clusters']->finds);
        $this->assertSame(0, $this->db->tables['tags']->finds);
        $this->assertSame([], $this->log->entries);
    }

    public function testEveryClusterIsReachedPastTheBatchSize()
    {
        $this->stixGalaxy(16, 'malware');
        $this->legacyGalaxy(437, '2.1', 'malware');
        $count = LegacyStixGalaxies::BATCH * 2 + 3;
        for ($i = 1; $i <= $count; $i++) {
            $this->cluster($i, 437, sprintf('1a2b3c4d-0000-4000-8000-%012d', $i), 'stix-2.1-malware');
        }

        $report = $this->fold();

        $this->assertSame([16], array_unique(array_column($this->rows('galaxy_clusters'), 'galaxy_id')));
        $this->assertSame($count, $report[437]['clusters']);
        $this->assertTrue($report[437]['deleted']);
        $this->assertSame(3, $this->db->transactions, 'one transaction per batch');
    }

    public function testOneLogEntrySummarisesTheRun()
    {
        $this->stixGalaxy(16, 'malware');
        $this->stixGalaxy(17, 'tool');
        $this->legacyGalaxy(437, '2.1', 'malware');
        $this->legacyGalaxy(438, '2.0', 'tool');
        $this->cluster(9001, 437, self::U1, 'stix-2.1-malware');
        $this->cluster(9002, 438, self::U2, 'stix-2.0-tool');
        $this->tag(50, 'misp-galaxy:stix-2.1-malware="' . self::U1 . '"');

        $report = $this->fold();

        $this->assertCount(1, $this->log->entries);
        $entry = $this->log->entries[0];
        $this->assertSame(
            ['SYSTEM', 'update', 'Galaxy', 0],
            [$entry['user'], $entry['action'], $entry['model'], $entry['modelId']]
        );
        $this->assertSame(
            [437 => [16, 1, 1, 0, true], 438 => [17, 1, 0, 0, true]],
            array_map(function ($outcome) {
                return [
                    $outcome['into'], $outcome['clusters'], $outcome['renamed'],
                    $outcome['merged'], $outcome['deleted'],
                ];
            }, $report)
        );
    }

    public function testAFailedWriteStopsTheRunAndIsLoggedWithWhatItChangedBefore()
    {
        $this->stixGalaxy(16, 'malware');
        $this->stixGalaxy(17, 'tool');
        $this->legacyGalaxy(437, '2.1', 'malware');
        $this->legacyGalaxy(438, '2.0', 'tool');
        $this->cluster(9001, 437, self::U1, 'stix-2.1-malware');
        $this->cluster(9002, 438, self::U2, 'stix-2.0-tool');
        $this->tag(50, 'misp-galaxy:stix-2.0-tool="' . self::U2 . '"');
        $this->db->tables['tags']->failUpdates = true;

        $report = $this->fold();

        $this->assertSame(1, $this->db->rollbacks);
        $this->assertArrayNotHasKey(437, $this->rows('galaxies'));
        $this->assertArrayHasKey(438, $this->rows('galaxies'), 'the galaxy that failed is kept');
        $this->assertTrue($report[437]['deleted']);
        $this->assertCount(1, $this->log->entries);
        $entry = $this->log->entries[0];
        $this->assertSame('error', $entry['action']);
        $this->assertStringContainsString('Could not write to tags.', $entry['title']);
        $this->assertStringContainsString('stix-2.1-malware (id 437', $entry['change']);
    }

    public function testAFailureBeforeAnythingChangedIsLoggedToo()
    {
        $this->stixGalaxy(16, 'malware');
        $this->legacyGalaxy(437, '2.1', 'malware');
        $this->cluster(9001, 437, self::U1, 'stix-2.1-malware');
        $this->db->tables['galaxy_clusters']->failUpdates = true;

        $this->fold();

        $this->assertArrayHasKey(437, $this->rows('galaxies'));
        $this->assertCount(1, $this->log->entries);
        $this->assertSame('error', $this->log->entries[0]['action']);
        $this->assertStringContainsString('Could not write to galaxy_clusters.', $this->log->entries[0]['title']);
    }

    public function testTheMappingCoversBothVersionsOfTheTenStixTypesInUuidForm()
    {
        $this->assertCount(20, LegacyStixGalaxies::legacyTypes());
        $this->assertSame('stix-location', LegacyStixGalaxies::stixType('stix-2.0-location'));
        $this->assertSame('2.0', LegacyStixGalaxies::specVersion('stix-2.0-location'));
        $this->assertSame('stix-acs-marking', LegacyStixGalaxies::stixType('stix-2.1-acs-marking'));
        $this->assertSame('2.1', LegacyStixGalaxies::specVersion('stix-2.1-acs-marking'));
        foreach (['stix-malware', 'stix-2.1-sector', 'stix-2.2-malware', 'mitre-attack-pattern', null] as $other) {
            $this->assertNull(LegacyStixGalaxies::stixType($other), (string)$other);
            $this->assertNull(LegacyStixGalaxies::specVersion($other), (string)$other);
        }

        $this->assertSame(
            'misp-galaxy:stix-threat-actor="' . self::U1 . '"',
            LegacyStixGalaxies::stixTagName('misp-galaxy:stix-2.0-threat-actor="' . self::U1 . '"')
        );
        $this->assertSame(
            'misp-galaxy:stix-course-of-action="' . self::U2 . '"',
            LegacyStixGalaxies::stixTagName('misp-galaxy:stix-2.1-course-of-action="' . self::U2 . '"')
        );
        $untouched = [
            'misp-galaxy:stix-malware="' . self::U1 . '"',
            'misp-galaxy:stix-2.1-malware="Lemon Duck"',
            'misp-galaxy:stix-2.1-sector="' . self::U1 . '"',
            'misp-galaxy:stix-2.1-malware="' . self::U1 . '" ',
            'misp-galaxy:mitre-malware="' . self::U1 . '"',
            'tlp:green',
        ];
        foreach ($untouched as $name) {
            $this->assertNull(LegacyStixGalaxies::stixTagName($name), $name);
        }
    }

    private function fold()
    {
        $models = [
            'Galaxy' => $this->db->tables['galaxies'],
            'GalaxyCluster' => $this->db->tables['galaxy_clusters'],
            'GalaxyElement' => $this->db->tables['galaxy_elements'],
            'Tag' => $this->db->tables['tags'],
            'Server' => $this->db->tables['servers'],
            'Log' => $this->log,
        ];
        return (new LegacyStixGalaxiesUnderTest($this->db, $models))->fold();
    }

    private function table($name, $alias, array $columns)
    {
        return new LegacyStixFakeTable($this->db, $name, $alias, $columns);
    }

    private function rows($table)
    {
        return $this->db->tables[$table]->rows;
    }

    private function stixGalaxy($id, $objectType, $default = true)
    {
        $this->db->tables['galaxies']->insert([
            'id' => $id,
            'uuid' => sprintf('00000000-0000-4000-8000-%012d', $id),
            'name' => 'STIX ' . $objectType,
            'type' => 'stix-' . $objectType,
            'namespace' => 'stix',
            'default' => $default,
            'org_id' => 0,
            'orgc_id' => 0,
            'distribution' => 3,
        ]);
    }

    private function legacyGalaxy($id, $version, $objectType)
    {
        $this->db->tables['galaxies']->insert([
            'id' => $id,
            'uuid' => sprintf('11111111-0000-5000-8000-%012d', $id),
            'name' => 'STIX ' . $version . ' ' . $objectType,
            'type' => 'stix-' . $version . '-' . $objectType,
            'namespace' => 'misp-stix',
            'default' => false,
            'org_id' => 7,
            'orgc_id' => 7,
            'distribution' => 1,
        ]);
    }

    private function cluster($id, $galaxyId, $uuid, $type, array $fields = [])
    {
        $this->db->tables['galaxy_clusters']->insert($fields + [
            'id' => $id,
            'uuid' => $uuid,
            'collection_uuid' => '',
            'type' => $type,
            'value' => 'cluster ' . $id,
            'tag_name' => 'misp-galaxy:' . $type . '="' . $uuid . '"',
            'description' => '',
            'galaxy_id' => $galaxyId,
            'source' => 'STIX import',
            'authors' => '[]',
            'version' => 1780000000,
            'distribution' => 1,
            'sharing_group_id' => null,
            'org_id' => 7,
            'orgc_id' => 7,
            'default' => false,
            'locked' => false,
            'extends_uuid' => '',
            'extends_version' => 0,
            'published' => false,
            'deleted' => false,
        ]);
    }

    private function tag($id, $name, array $fields = [])
    {
        $this->db->tables['tags']->insert($fields + [
            'id' => $id,
            'name' => $name,
            'colour' => '#ffffff',
            'exportable' => true,
            'org_id' => 0,
            'is_galaxy' => true,
            'is_custom_galaxy' => true,
        ]);
    }

    private function insert($table, array $row)
    {
        $this->db->tables[$table]->insert($row);
    }

    private function server($id, array $pushRules, $pullRules = '')
    {
        $this->db->tables['servers']->insert([
            'id' => $id,
            'name' => 'peer ' . $id,
            'push_rules' => json_encode($pushRules),
            'pull_rules' => $pullRules,
        ]);
    }

    private function element($clusterId, $key, $value)
    {
        $this->db->tables['galaxy_elements']->insert([
            'galaxy_cluster_id' => $clusterId,
            'key' => $key,
            'value' => $value,
        ]);
    }

    /**
     * @return array key => [values], in insertion order
     */
    private function meta($clusterId)
    {
        $meta = [];
        foreach ($this->rows('galaxy_elements') as $element) {
            if ($element['galaxy_cluster_id'] === $clusterId) {
                $meta[$element['key']][] = $element['value'];
            }
        }
        return $meta;
    }
}

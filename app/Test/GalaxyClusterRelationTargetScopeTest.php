<?php

use PHPUnit\Framework\TestCase;

/**
 * A galaxy cluster relation can be readable to someone who cannot see the
 * cluster it points to. The TargetCluster contain carries the reader's
 * cluster ACL, so that the hidden target comes back empty while the relation
 * itself still does.
 *
 * Loads the real models under minimal stubs, one process per test. The probe
 * find() records its query; the SQL case renders it through Cake's real
 * ContainableBehavior and MySQL datasource, without a connection.
 */
class GalaxyClusterRelationTargetScopeTest extends TestCase
{
    private static function stubFramework()
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!function_exists('__')) {
            eval('function __($s, ...$args) { return vsprintf($s, $args); }');
        }
    }

    private static function load()
    {
        self::stubFramework();
        if (!class_exists('AppModel', false)) {
            eval('#[\AllowDynamicProperties] class AppModel {
                public $validationErrors = [];
            }');
        }
        require_once __DIR__ . '/../Model/GalaxyClusterRelation.php';
        if (!class_exists('GalaxyClusterRelationTargetProbe', false)) {
            eval('class GalaxyClusterRelationTargetProbe
                extends GalaxyClusterRelation
            {
                public $queries = [];
                public function find($type = "first", $query = [])
                {
                    $this->queries[] = $query;
                    return [];
                }
            }');
        }
    }

    private static function user($siteAdmin = false)
    {
        return [
            'id' => 5,
            'org_id' => 2,
            'Role' => ['perm_site_admin' => $siteAdmin],
        ];
    }

    private static function model()
    {
        self::load();
        $model = (new ReflectionClass('GalaxyClusterRelationTargetProbe'))
            ->newInstanceWithoutConstructor();
        $model->alias = 'GalaxyClusterRelation';
        $model->SharingGroup = new class {
            public function authorizedIds($user)
            {
                return [-1];
            }
        };
        $model->SourceCluster = new class {
            public function cacheGalaxyClusterOwnerIDs($user)
            {
                return [-1];
            }

            public function buildConditions($user, $a = false, $alias = false)
            {
                return ['AND' => ["$alias.visible_to" => $user['org_id']]];
            }
        };
        $model->TargetCluster = new class {
            public $calls = [];

            public function buildConditions($user, $a = false, $alias = false)
            {
                $this->calls[] = [$a, $alias];
                return ['AND' => ["$alias.visible_to" => $user['org_id']]];
            }
        };
        return $model;
    }

    private static function contain($model)
    {
        return end($model->queries)['contain'];
    }

    public static function targetContains(): array
    {
        $viewContain = [
            'SharingGroup',
            'TargetCluster',
            'GalaxyClusterRelationTag' => ['Tag'],
        ];
        return [
            'a listed contain' => [['contain' => $viewContain], false, []],
            'the full default' => [[], true, []],
            'a keyed contain with its own children' => [
                ['contain' => ['TargetCluster' => ['Galaxy']]],
                false,
                ['Galaxy'],
            ],
        ];
    }

    /**
     * @dataProvider targetContains
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testTheTargetContainCarriesTheReadersClusterAcl(
        array $options,
        $full,
        array $nested
    ): void {
        $model = self::model();
        $model->fetchRelations(self::user(), $options, $full);
        $contain = self::contain($model);

        $this->assertNotContains(
            'TargetCluster',
            array_filter($contain, 'is_string'),
            'no unscoped TargetCluster left in the contain'
        );
        $this->assertArrayHasKey('TargetCluster', $contain);
        $acl = ['AND' => ['TargetCluster.visible_to' => 2]];
        $this->assertSame(
            ['conditions' => $acl] + $nested,
            $contain['TargetCluster']
        );
        $this->assertSame(
            [[true, 'TargetCluster']],
            $model->TargetCluster->calls
        );
        $this->assertContains('SourceCluster', $contain);
        if (isset($options['contain']['GalaxyClusterRelationTag'])) {
            $this->assertContains('SharingGroup', $contain);
            $this->assertSame(
                ['Tag'],
                $contain['GalaxyClusterRelationTag']
            );
        }
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSiteAdminsGetTheTargetUnscoped(): void
    {
        $model = self::model();
        $model->fetchRelations(self::user(true), [], true);
        $contain = self::contain($model);

        $this->assertTrue(
            in_array('TargetCluster', $contain, true)
                || isset($contain['TargetCluster'])
        );
        $this->assertArrayNotHasKey(
            'conditions',
            (array)($contain['TargetCluster'] ?? [])
        );
        $this->assertSame([], $model->TargetCluster->calls);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testNoTargetContainNoTargetAclLookup(): void
    {
        $model = self::model();
        $model->fetchRelations(self::user(), ['contain' => ['SharingGroup']]);
        $contain = self::contain($model);

        $this->assertSame(['SharingGroup', 'SourceCluster'], $contain);
        $this->assertSame([], $model->TargetCluster->calls);
    }

    /**
     * Just enough of Cake's Model for ContainableBehavior::beforeFind() and
     * DboSource::read() to build a query; no test here loads the real one.
     */
    private static function loadSql()
    {
        require_once __DIR__ . '/MigrationSchemaStubs.php';
        self::stubFramework();
        if (!class_exists('Model', false)) {
            eval('#[\AllowDynamicProperties] class Model
            {
                public $alias;
                public $name;
                public $table;
                public $tablePrefix = "";
                public $schemaName = null;
                public $primaryKey = "id";
                public $recursive = 1;
                public $useDbConfig = "default";
                public $cacheQueries = false;
                public $findQueryType = null;
                public $belongsTo = [];
                public $hasOne = [];
                public $hasMany = [];
                public $hasAndBelongsToMany = [];
                public $__backAssociation = [];
                public $__backOriginalAssociation = [];
                public $__backInnerAssociation = [];
                public $columns = ["id"];

                public function associations()
                {
                    return ["belongsTo", "hasOne", "hasMany",
                        "hasAndBelongsToMany"];
                }

                public function unbindModel($params, $reset = true)
                {
                    foreach ($params as $type => $names) {
                        foreach ($names as $name) {
                            unset($this->{$type}[$name]);
                        }
                    }
                    return true;
                }

                public function getVirtualField($field = null)
                {
                    return $field === null ? [] : null;
                }

                public function isVirtualField($field)
                {
                    return false;
                }

                public function schema($field = false)
                {
                    $column = ["type" => "string"];
                    return array_fill_keys($this->columns, $column);
                }

                public function getColumnType($column)
                {
                    return "string";
                }

                public function hasField($name, $checkVirtual = false)
                {
                    return false;
                }

                public function find($type = "first", $query = [])
                {
                    return [];
                }
            }');
        }
        if (!class_exists('AppModel', false)) {
            eval('class AppModel extends Model {}');
        }
        foreach (['Utility/Hash', 'Model/ModelBehavior',
            'Model/Behavior/ContainableBehavior'] as $file) {
            require_once CAKE . $file . '.php';
        }
        require_once __DIR__ . '/../Lib/Tools/ComplexQueryTool.php';
        require_once __DIR__ . '/../Model/GalaxyCluster.php';
        require_once __DIR__ . '/../Model/GalaxyClusterRelation.php';
        if (!class_exists('RelationSqlCapture', false)) {
            eval('class RelationSqlCapture extends OfflineMysql
            {
                public $sql = [];
                public function fetchAll($sql, $params = [], $options = [])
                {
                    $this->sql[] = $sql;
                    throw new RuntimeException("captured");
                }
            }');
            eval('class GalaxyClusterRelationSqlProbe
                extends GalaxyClusterRelation
            {
                public $db;
                public function find($type = "first", $query = [])
                {
                    $query += ["conditions" => null, "fields" => null,
                        "joins" => [], "limit" => null, "offset" => null,
                        "order" => null, "page" => 1, "group" => null,
                        "callbacks" => true];
                    $this->findQueryType = $type;
                    $containable = new ContainableBehavior();
                    $containable->setup($this);
                    $query = $containable->beforeFind($this, $query);
                    try {
                        $this->db->read($this, $query);
                    } catch (RuntimeException $e) {
                        if ($e->getMessage() !== "captured") {
                            throw $e;
                        }
                    }
                    return [];
                }
            }');
        }
    }

    private static function sqlModel()
    {
        self::loadSql();
        $new = function ($class, $alias, $table, array $columns) {
            $model = (new ReflectionClass($class))
                ->newInstanceWithoutConstructor();
            $model->alias = $alias;
            $model->name = $alias;
            $model->table = $table;
            $model->columns = $columns;
            return $model;
        };
        $sharingGroup = function () use ($new) {
            $class = get_class(new class extends Model {
                public function authorizedIds($user)
                {
                    return [7];
                }
            });
            return $new($class, 'SharingGroup', 'sharing_groups', ['id']);
        };
        $relation = $new(
            'GalaxyClusterRelationSqlProbe',
            'GalaxyClusterRelation',
            'galaxy_cluster_relations',
            ['id', 'galaxy_cluster_id', 'referenced_galaxy_cluster_id',
                'referenced_galaxy_cluster_uuid', 'distribution']
        );
        $relation->db = new RelationSqlCapture();
        $relation->SharingGroup = $sharingGroup();
        foreach (['SourceCluster', 'TargetCluster'] as $alias) {
            $cluster = $new('GalaxyCluster', $alias, 'galaxy_clusters', [
                'id', 'uuid', 'value', 'galaxy_id', 'org_id',
                'distribution', 'sharing_group_id',
            ]);
            $cluster->SharingGroup = $sharingGroup();
            $cluster->Galaxy = new class {
                public function fetchGalaxies($user, $options)
                {
                    return [11, 12];
                }
            };
            $relation->{$alias} = $cluster;
        }
        return $relation;
    }

    /**
     * @return string[] the TargetCluster join's ON clause, then the WHERE
     */
    private static function targetJoinAndWhere($sql): array
    {
        [$head, $where] = explode(' WHERE ', $sql, 2) + [1 => ''];
        $start = strpos($head, ' AS `TargetCluster` ON ');
        if ($start === false) {
            return ['', $where];
        }
        $join = substr($head, $start);
        $next = strpos($join, ' LEFT JOIN ');
        return [$next === false ? $join : substr($join, 0, $next), $where];
    }

    public static function readers(): array
    {
        return [
            'a reader' => [false],
            'a site admin' => [true],
        ];
    }

    /**
     * @dataProvider readers
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testTheTargetAclLandsInTheJoinNotTheWhereClause(
        $siteAdmin
    ): void {
        $model = self::sqlModel();
        $model->fetchRelations(self::user($siteAdmin), [
            'conditions' => ['GalaxyClusterRelation.id' => 3],
        ], true);
        $this->assertCount(1, $model->db->sql);
        $sql = $model->db->sql[0];
        [$on, $where] = self::targetJoinAndWhere($sql);

        $key = '`GalaxyClusterRelation`.`referenced_galaxy_cluster_id` = '
            . '`TargetCluster`.`id`';
        $this->assertStringStartsWith(
            ' AS `TargetCluster` ON (' . $key,
            $on,
            $sql
        );
        $this->assertStringContainsString('LEFT JOIN `misp`.`galaxy_clusters`'
            . ' AS `TargetCluster`', $sql);
        $this->assertStringNotContainsString('`TargetCluster`.', $where);
        if ($siteAdmin) {
            $this->assertSame(' AS `TargetCluster` ON (' . $key . ')', $on);
            return;
        }
        foreach ([
            '`TargetCluster`.`galaxy_id` IN (11, 12)',
            '`TargetCluster`.`org_id` = 2',
            '`TargetCluster`.`distribution` > 0',
            '`TargetCluster`.`sharing_group_id` = (7)',
        ] as $acl) {
            $this->assertStringContainsString($acl, $on, $sql);
        }
    }

    /**
     * Cuts a function's body out of a token stream.
     */
    private static function withoutFunctions(array $tokens, array $names)
    {
        $kept = [];
        $skipping = false;
        $depth = 0;
        foreach ($tokens as $i => $token) {
            if (!$skipping && is_array($token) && $token[0] === T_FUNCTION) {
                for ($j = $i + 1; is_array($tokens[$j])
                    && $tokens[$j][0] === T_WHITESPACE; $j++);
                if (is_array($tokens[$j])
                    && in_array($tokens[$j][1], $names, true)
                ) {
                    $skipping = true;
                    $depth = 0;
                }
            }
            if (!$skipping) {
                $kept[] = $token;
                continue;
            }
            $text = is_array($token) ? $token[1] : $token;
            if ($text === '{' || (is_array($token) && in_array(
                $token[0],
                [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES],
                true
            ))) {
                $depth++;
            } elseif ($text === '}' && --$depth === 0) {
                $skipping = false;
            }
        }
        return $kept;
    }

    /**
     * Every contain naming TargetCluster either goes through
     * GalaxyClusterRelation::targetClusterContain() or is handed to
     * fetchRelations(), which rewrites it.
     */
    public function testEveryTargetClusterContainIsScoped(): void
    {
        $root = dirname(__DIR__);
        $offenders = [];
        foreach (['Controller', 'Model', 'Lib'] as $dir) {
            $files = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator(
                    "$root/$dir",
                    FilesystemIterator::SKIP_DOTS
                )
            );
            foreach ($files as $file) {
                if ($file->getExtension() !== 'php') {
                    continue;
                }
                $source = file_get_contents($file->getPathname());
                if (strpos($source, 'TargetCluster') === false) {
                    continue;
                }
                $tokens = token_get_all($source);
                if (basename($file) === 'GalaxyClusterRelation.php') {
                    $tokens = self::withoutFunctions(
                        $tokens,
                        ['fetchRelations', 'targetClusterContain']
                    );
                }
                $chunk = '';
                $line = null;
                foreach ($tokens as $token) {
                    if (is_array($token)) {
                        if (in_array(
                            $token[0],
                            [T_COMMENT, T_DOC_COMMENT],
                            true
                        )) {
                            continue;
                        }
                        if ($token[0] !== T_WHITESPACE) {
                            $line = $line ?? $token[2];
                        }
                        $chunk .= $token[1];
                        continue;
                    }
                    if (!in_array($token, [';', '{', '}'], true)) {
                        $chunk .= $token;
                        continue;
                    }
                    if (preg_match('/([\'"])TargetCluster\1/', $chunk)
                        && preg_match('/contain/i', $chunk)
                        && !preg_match(
                            '/targetClusterContain\s*\(|fetchRelations\s*\(/',
                            $chunk
                        )
                    ) {
                        $offenders[] = substr(
                            $file->getPathname(),
                            strlen($root) + 1
                        ) . ':' . $line;
                    }
                    $chunk = '';
                    $line = null;
                }
            }
        }
        $this->assertSame([], $offenders);
    }
}

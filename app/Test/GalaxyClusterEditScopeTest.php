<?php

use PHPUnit\Framework\TestCase;

/**
 * GalaxyCluster::editCluster() and Galaxy::editGalaxy() look the edited record up
 * by uuid within what the user can see: a sync account's exemption for locked
 * clusters never reaches one it cannot see.
 *
 * Loads the real models under minimal stubs, one process per test. The stub
 * find() matches uuids like an `=`/`IN` condition and hides the victim record
 * whenever the user's visibility conditions are applied.
 */
class GalaxyClusterEditScopeTest extends TestCase
{
    private const VICTIM = '00000042-1111-4222-8333-944455556666';
    private const OWN = '5f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0';

    private static function load()
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('AppModel', false)) {
            eval('#[\AllowDynamicProperties] class AppModel { public $validationErrors = []; }');
        }
        if (!class_exists('ClassRegistry', false)) {
            eval('class ClassRegistry {
                public static function init($name) {
                    return new class { public function checkIfAuthorised($user, $id) { return true; } };
                }
            }');
        }
        if (!function_exists('__')) {
            eval('function __($s, ...$args) { return vsprintf($s, $args); }');
        }
        require_once __DIR__ . '/../Lib/Tools/ComplexQueryTool.php';
        require_once __DIR__ . '/../Model/GalaxyCluster.php';
        require_once __DIR__ . '/../Model/Galaxy.php';
        foreach (['GalaxyCluster' => 'GalaxyClusterScopeProbe', 'Galaxy' => 'GalaxyScopeProbe'] as $parent => $probe) {
            if (!class_exists($probe, false)) {
                eval("class $probe extends $parent {
                    public \$records = [];
                    public \$saved = [];
                    public function buildConditions(\$user, \$a = false, \$b = false)
                    {
                        return empty(\$user['Role']['perm_site_admin']) ? ['AND' => ['visible-to' => \$user['org_id']]] : [];
                    }
                    public function find(\$type = 'first', \$query = [])
                    {
                        \$wanted = (array)(\$query['conditions']['$parent.uuid'] ?? []);
                        foreach (\$this->records as \$record) {
                            if (!in_array(\$record['uuid'], \$wanted, true)) {
                                continue;
                            }
                            if (isset(\$query['conditions']['AND']) && empty(\$record['visible'])) {
                                continue;
                            }
                            return ['$parent' => \$record];
                        }
                        return [];
                    }
                    public function save(\$data = null, \$validate = true, \$fieldList = [])
                    {
                        \$this->saved[] = \$data;
                        return true;
                    }
                }");
            }
        }
    }

    private static function user(array $role, $orgId = 1)
    {
        return ['id' => 5, 'org_id' => $orgId, 'Role' => $role + ['perm_galaxy_editor' => true, 'perm_sync' => false, 'perm_site_admin' => false]];
    }

    private static function clusterModel()
    {
        self::load();
        $model = (new ReflectionClass('GalaxyClusterScopeProbe'))->newInstanceWithoutConstructor();
        $model->records = [
            ['id' => 42, 'uuid' => self::VICTIM, 'orgc_id' => 2, 'org_id' => 2, 'locked' => true, 'distribution' => 0, 'visible' => false],
            ['id' => 12, 'uuid' => self::OWN, 'orgc_id' => 1, 'org_id' => 1, 'locked' => true, 'distribution' => 0, 'visible' => true],
        ];
        $model->GalaxyElement = new class { public function updateElements(...$args) {} };
        $model->GalaxyClusterRelation = new class { public function saveRelations(...$args) {} };
        return $model;
    }

    private static function edit($model, array $user, $uuid)
    {
        return $model->editCluster($user, ['GalaxyCluster' => ['uuid' => $uuid, 'distribution' => 3, 'value' => 'x']]);
    }

    public static function hiddenTargets(): array
    {
        return [
            'the victim\'s uuid' => [self::VICTIM],
            'a list holding the victim\'s uuid' => [[self::VICTIM, self::OWN]],
        ];
    }

    /**
     * @dataProvider hiddenTargets
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testASyncAccountCannotEditALockedClusterItCannotSee($uuid): void
    {
        $model = self::clusterModel();
        $this->assertNotEmpty(self::edit($model, self::user(['perm_sync' => true]), $uuid));
        $this->assertSame([], $model->saved);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testACreatorOrgCannotEditItsClusterHeldOutOfSight(): void
    {
        $model = self::clusterModel();
        $model->records[0]['orgc_id'] = 1;
        $this->assertNotEmpty(self::edit($model, self::user([]), self::VICTIM));
        $this->assertSame([], $model->saved);
    }

    public static function allowedEdits(): array
    {
        return [
            'site admin, any cluster' => [['perm_site_admin' => true], self::VICTIM, 42],
            'sync account, its own visible cluster' => [['perm_sync' => true], self::OWN, 12],
            'editor, its own visible cluster' => [[], self::OWN, 12],
        ];
    }

    /**
     * @dataProvider allowedEdits
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testVisibleClustersStillSave(array $role, $uuid, $id): void
    {
        $model = self::clusterModel();
        $this->assertSame([], self::edit($model, self::user($role), $uuid));
        $this->assertSame($id, $model->saved[0]['GalaxyCluster']['id']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testACreatorOrgCannotEditItsGalaxyHeldOutOfSight(): void
    {
        self::load();
        $model = (new ReflectionClass('GalaxyScopeProbe'))->newInstanceWithoutConstructor();
        $model->records = [
            ['id' => 42, 'uuid' => self::VICTIM, 'orgc_id' => 1, 'org_id' => 2, 'default' => false, 'distribution' => 0, 'visible' => false],
            ['id' => 12, 'uuid' => self::OWN, 'orgc_id' => 1, 'org_id' => 1, 'default' => false, 'distribution' => 0, 'visible' => true],
        ];
        $this->assertNotEmpty($model->editGalaxy(self::user([]), ['Galaxy' => ['uuid' => self::VICTIM, 'distribution' => 3]]));
        $this->assertNotEmpty($model->editGalaxy(self::user([]), ['Galaxy' => ['uuid' => [self::VICTIM]]]));
        $this->assertSame([], $model->saved);
        $this->assertSame([], $model->editGalaxy(self::user([]), ['Galaxy' => ['uuid' => self::OWN, 'name' => 'renamed']]));
        $this->assertSame(12, $model->saved[0]['Galaxy']['id']);
    }
}

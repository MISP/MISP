<?php
/**
 * Who may change an existing sharing group's own fields: managing a group
 * needs the sharing-group permission, not only membership of the owner org.
 *
 * Pure PHPUnit, no CakePHP bootstrap, no DB (the app/Test convention).
 */

require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package)
        {
        }

        public static function import(...$args)
        {
        }
    }
}
if (!class_exists('Model', false)) {
    class Model
    {
    }
}
if (!class_exists('AppModel', false)) {
    class AppModel extends Model
    {
    }
}
if (!class_exists('Validation', false)) {
    class Validation
    {
        public static function uuid($value)
        {
            return preg_match('/^[0-9a-f-]{36}$/i', (string)$value);
        }
    }
}

require_once __DIR__ . '/../Model/SharingGroup.php';

class SharingGroupUpdatePermissionTestModel extends SharingGroup
{
    public function __construct()
    {
    }
}

class SharingGroupUpdatePermissionTest extends TestCase
{
    const OWNER_ORG = 1;
    const OTHER_ORG = 2;

    private function user($orgId, $admin, $sync, $sharingGroup)
    {
        return [
            'id' => 10,
            'org_id' => $orgId,
            'Role' => [
                'perm_site_admin' => $admin ? 1 : 0,
                'perm_sync' => $sync ? 1 : 0,
                'perm_sharing_group' => $sharingGroup ? 1 : 0,
            ],
        ];
    }

    private function group($local)
    {
        return ['SharingGroup' => [
            'id' => 5,
            'org_id' => self::OWNER_ORG,
            'local' => $local,
        ]];
    }

    private function may(array $user, array $group)
    {
        $sg = new SharingGroupUpdatePermissionTestModel();
        return $sg->checkIfAuthorisedToUpdate($user, $group);
    }

    public function testSiteAdminMayUpdate()
    {
        $user = $this->user(self::OTHER_ORG, true, false, false);
        $this->assertTrue($this->may($user, $this->group(1)));
    }

    public function testSyncUserMayUpdateNonLocalGroup()
    {
        $user = $this->user(self::OTHER_ORG, false, true, false);
        $this->assertTrue($this->may($user, $this->group(0)));
    }

    public function testSyncUserMayNotUpdateLocalGroup()
    {
        $user = $this->user(self::OWNER_ORG, false, true, true);
        $this->assertFalse($this->may($user, $this->group(1)));
    }

    public function testOwnerOrgUserWithSharingGroupPermissionMayUpdate()
    {
        $user = $this->user(self::OWNER_ORG, false, false, true);
        $this->assertTrue($this->may($user, $this->group(1)));
    }

    public function testOwnerOrgUserWithoutSharingGroupPermissionMayNotUpdate()
    {
        $user = $this->user(self::OWNER_ORG, false, false, false);
        $this->assertFalse($this->may($user, $this->group(1)));
    }

    public function testOtherOrgUserWithSharingGroupPermissionMayNotUpdate()
    {
        $user = $this->user(self::OTHER_ORG, false, false, true);
        $this->assertFalse($this->may($user, $this->group(1)));
    }
}

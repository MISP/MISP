<?php
/**
 * AadAuthenticate enforcement of the AAD group to MISP role relation.
 *
 * Pure PHPUnit, no CakePHP bootstrap, no DB, no network: the private methods
 * are driven by reflection, with Microsoft Graph and the models replaced.
 */

require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

/**
 * Separate processes, so that the stubs do not leak into other tests.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class AadAuthRoleTest extends TestCase
{
    const GRAPH = 'https://graph.example/';
    const GUID = '11111111-2222-3333-4444-55555555abcd';

    const TENANT = 'aaaaaaaa-2222-3333-4444-555555555555';
    const FOREIGN_TENANT = 'bbbbbbbb-2222-3333-4444-555555555555';

    private $model;
    private $auth;

    protected function setUp(): void
    {
        require_once __DIR__ . '/AadAuthRoleSupport.php';
        $this->model = new AadAuthRoleFakeUserModel();
        $this->model->Role = new AadAuthRoleFakeRoleModel();
        ClassRegistry::$instances['User'] = $this->model;
        $this->auth = (new ReflectionClass('AadAuthRoleTestAuth'))->newInstanceWithoutConstructor();
        $this->auth->model = $this->model;
        $this->auth->socket = new AadAuthRoleFakeSocket();
        $this->auth->Log = new AadAuthRoleFakeLog();
        $this->auth->settings['userModel'] = 'User';
        $this->configure();
    }

    protected function tearDown(): void
    {
        ClassRegistry::$instances = array();
    }

    private function configure(array $extra = array())
    {
        $conf = array_merge(array(
            'auth_provider_user' => self::GRAPH,
            'auth_provider' => 'https://login.example/',
            'redirect_uri' => 'https://misp.example/users/login',
            'auth_property_name' => 'mail',
            'check_ad_groups' => true,
            'client_id' => 'misp-app',
            'ad_tenant' => self::TENANT,
            'allowed_tenants' => null,
            'misp_user' => 'Misp Users',
            'misp_orgadmin' => 'Misp Org Admins',
            'misp_siteadmin' => 'Misp Site Admins',
            'update_user_role' => false,
            'role_ids' => array('siteadmin' => 1, 'orgadmin' => 2, 'user' => 3),
        ), $extra);
        foreach ($conf as $name => $value) {
            $property = new ReflectionProperty('AadAuthenticateAuthenticate', $name);
            $property->setAccessible(true);
            $property->setValue(null, $value);
        }
    }

    private function call($name, array $args)
    {
        $method = new ReflectionMethod('AadAuthenticateAuthenticate', $name);
        $method->setAccessible(true);
        return $method->invokeArgs($this->auth, $args);
    }

    private function reconcile($roleId, $accessLevel, $disabled = false)
    {
        $this->model->row = array('id' => 7, 'org_id' => 9, 'role_id' => $roleId, 'disabled' => $disabled);
        $user = $this->model->row;
        $user['Role'] = $this->model->Role->roles[$roleId];
        return $this->call('_reconcileRole', array($user, $accessLevel, 'alice@example.com'));
    }

    private function accessLevel(array $groups, ?array $secondPage = null)
    {
        $url = self::GRAPH . '/v1.0/me/memberOf';
        $first = array('value' => $groups);
        if ($secondPage !== null) {
            $first['@odata.nextLink'] = $url . '?page=2';
            $this->auth->socket->pages[$url . '?page=2'] = array('value' => $secondPage);
        }
        $this->auth->socket->pages[$url] = $first;
        return $this->call('_checkAdGroup', array(array('access_token' => 'token')));
    }

    private static function group($name, $id = 'other')
    {
        return array('id' => $id, 'displayName' => $name);
    }

    public function testMismatchIsRejectedWhenUpdateIsOff(): void
    {
        $this->assertFalse($this->reconcile(1, 'user'));
        $this->assertFalse($this->reconcile(3, 'siteadmin'));
        $this->assertFalse($this->reconcile(2, 'user'));
        $this->assertSame(array(), $this->model->updates);
    }

    public function testMatchingRoleIsKept(): void
    {
        foreach (array(false, true) as $update) {
            $this->configure(array('update_user_role' => $update));
            $this->assertEquals(1, $this->reconcile(1, 'siteadmin')['role_id']);
            $this->assertEquals(2, $this->reconcile(2, 'orgadmin')['role_id']);
            $this->assertEquals(3, $this->reconcile(3, 'user')['role_id']);
        }
        $this->assertSame(array(), $this->model->updates);
    }

    public function testOtherRoleOfTheSameLevelIsOnlyReplacedWhenUpdateIsOn(): void
    {
        $this->assertEquals(4, $this->reconcile(4, 'user')['role_id']);
        $this->assertSame(array(), $this->model->updates);

        $this->configure(array('update_user_role' => true));
        $this->assertEquals(3, $this->reconcile(4, 'user')['role_id']);
        $this->assertSame(array(array(7, 'role_id', 3)), $this->model->updates);
    }

    public function testMismatchUpdatesRoleWhenUpdateIsOn(): void
    {
        $this->configure(array('update_user_role' => true));
        $user = $this->reconcile(1, 'user');
        $this->assertSame(array(array(7, 'role_id', 3)), $this->model->updates);
        $this->assertEquals(3, $user['role_id']);
        $this->assertFalse($user['Role']['perm_site_admin']);
    }

    public function testInvalidTargetRoleIsRejected(): void
    {
        foreach (array(1, 99) as $roleId) {
            $this->configure(array(
                'update_user_role' => true,
                'role_ids' => array('siteadmin' => 1, 'orgadmin' => 2, 'user' => $roleId),
            ));
            $this->assertFalse($this->reconcile(2, 'user'));
            $this->assertFalse($this->reconcile(1, 'user'));
            $this->assertFalse($this->reconcile(4, 'user'));
        }
        $this->assertSame(array(), $this->model->updates);
    }

    public function testDisabledUserIsNotUpdated(): void
    {
        $this->configure(array('update_user_role' => true));
        $this->assertFalse($this->reconcile(3, 'siteadmin', true));
        $this->assertSame(array(), $this->model->updates);
    }

    public function testSiteAdminPromotionRespectsHostOrgLimit(): void
    {
        $this->configure(array('update_user_role' => true));
        Configure::write('Security.limit_site_admins_to_host_org', true);
        Configure::write('MISP.host_org_id', 1);
        $this->assertFalse($this->reconcile(3, 'siteadmin'));
        $this->assertSame(array(), $this->model->updates);
        $this->assertEquals(2, $this->reconcile(3, 'orgadmin')['role_id']);

        Configure::write('MISP.host_org_id', 9);
        $this->assertEquals(1, $this->reconcile(3, 'siteadmin')['role_id']);
    }

    public function testHighestGroupWinsRegardlessOfOrderAndPage(): void
    {
        $users = self::group('Misp Users');
        $admins = self::group('Misp Site Admins');
        $this->assertSame('siteadmin', $this->accessLevel(array($users, $admins)));
        $this->assertSame('siteadmin', $this->accessLevel(array($users), array($admins)));
        $this->assertSame('user', $this->accessLevel(array($users)));
        $this->assertFalse($this->accessLevel(array(self::group('Other'))));
    }

    public function testUnsetGroupMatchesNothing(): void
    {
        $this->configure(array('misp_siteadmin' => null, 'misp_orgadmin' => ''));
        $this->assertFalse($this->accessLevel(array(self::group(null), self::group(''))));
    }

    public function testUpdateRequiresObjectIds(): void
    {
        $admins = array(self::group('Misp Site Admins', self::GUID));
        $this->configure(array('update_user_role' => true));
        $this->assertFalse($this->accessLevel($admins));

        $this->configure(array('update_user_role' => true, 'misp_siteadmin' => self::GUID));
        $this->assertFalse($this->accessLevel($admins));

        $this->configure(array(
            'update_user_role' => true,
            'misp_siteadmin' => self::GUID,
            'misp_orgadmin' => null,
            'misp_user' => null,
        ));
        $this->assertSame('siteadmin', $this->accessLevel($admins));
    }

    public function testObjectIdIsNotMatchedAgainstTheName(): void
    {
        $this->configure(array('misp_siteadmin' => self::GUID));
        $this->assertFalse($this->accessLevel(array(self::group(self::GUID))));
        $this->assertSame('siteadmin', $this->accessLevel(array(self::group('Any', strtoupper(self::GUID)))));
    }

    /**
     * Second stage of the login, for a site admin account and a tenant that has a matching group
     */
    private function login($tenantId, $mail, array $claims = array())
    {
        $claims += array('tid' => $tenantId, 'aud' => 'misp-app');
        $payload = rtrim(strtr(base64_encode(json_encode($claims)), '+/', '-_'), '=');
        $this->auth->socket->tokens = array('access_token' => 'token', 'id_token' => "e30.$payload.sig");
        $this->auth->socket->pages = array(
            self::GRAPH . '/v1.0/me' => array('mail' => $mail),
            self::GRAPH . '/v1.0/me/memberOf' => array('value' => array(self::group('Misp Site Admins'))),
        );
        $this->model->row = array('id' => 7, 'org_id' => 9, 'role_id' => 1, 'disabled' => false);
        $_GET = array('code' => 'code', 'state' => 'state');
        $_SESSION['AadAuth']['state'] = 'state';
        return $this->call('_getUserAad', array(new CakeRequest()));
    }

    public function testSpecificTenantNeedsNoAllowlist(): void
    {
        $this->assertEquals(7, $this->login(self::TENANT, 'alice@example.com')['id']);
    }

    public function testMultiTenantIsRejectedWithoutAllowlist(): void
    {
        foreach (array('common', 'Organizations', 'consumers', 'common/') as $tenant) {
            foreach (array(null, array(), '') as $allowed) {
                $this->configure(array('ad_tenant' => $tenant, 'allowed_tenants' => $allowed));
                $this->assertFalse($this->login(self::TENANT, 'alice@example.com'));
            }
        }
    }

    public function testMultiTenantOnlyAcceptsAllowedTenants(): void
    {
        $this->configure(array(
            'ad_tenant' => 'common',
            'allowed_tenants' => array(strtoupper(self::TENANT) => array('Example.com')),
        ));
        $this->assertEquals(7, $this->login(self::TENANT, 'alice@EXAMPLE.com')['id']);
        $this->assertFalse($this->login(self::FOREIGN_TENANT, 'alice@example.com'));
        $this->assertFalse($this->login(null, 'alice@example.com'));
        $this->assertFalse($this->login(self::TENANT, 'alice@example.com', array('aud' => 'other-app')));
    }

    public function testAllowedTenantCannotUseTheDomainOfAnother(): void
    {
        $this->configure(array(
            'ad_tenant' => 'common',
            'allowed_tenants' => array(
                self::TENANT => array('example.com'),
                self::FOREIGN_TENANT => array('partner.example'),
            ),
        ));
        $this->assertEquals(7, $this->login(self::FOREIGN_TENANT, 'bob@partner.example')['id']);
        foreach (array('alice@example.com', 'a@partner.example@example.com', 'a@sub.partner.example', 'partner.example', '') as $mail) {
            $this->assertFalse($this->login(self::FOREIGN_TENANT, $mail));
        }
    }

    public function testMissingIdTokenIsRejected(): void
    {
        $this->configure(array(
            'ad_tenant' => 'common',
            'allowed_tenants' => array(self::TENANT => array('example.com')),
        ));
        foreach (array(array(), array('id_token' => 'x'), array('id_token' => 'a.b.c')) as $authdata) {
            $this->assertFalse($this->call('_isTenantAllowed', array($authdata, 'alice@example.com')));
        }
    }
}

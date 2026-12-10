<?php

use PHPUnit\Framework\TestCase;

/**
 * A module import saves attributes, or proposals for those who cannot modify
 * the event, so events/importModule needs perm_add like the freetext import.
 * A read-only API key fails it as well: its perm_* are zeroed at login.
 *
 * Loads the real ACLComponent and AuthKey under minimal stubs, one process
 * per test.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class ImportModuleAddPermissionTest extends TestCase
{
    private const PERMS = [
        'perm_add', 'perm_modify', 'perm_modify_org', 'perm_publish',
        'perm_delegate', 'perm_sync', 'perm_admin', 'perm_audit', 'perm_full',
        'perm_auth', 'perm_site_admin', 'perm_regexp_access', 'perm_tagger',
        'perm_template', 'perm_sharing_group', 'perm_tag_editor',
        'perm_sighting', 'perm_object_template', 'perm_publish_zmq',
        'perm_publish_kafka', 'perm_decaying', 'perm_galaxy_editor',
        'perm_warninglist', 'perm_view_feed_correlations',
        'perm_analyst_data', 'perm_skip_otp', 'perm_server_sign',
        'perm_sync_internal', 'perm_sync_authoritative', 'perm_ai_tools',
    ];

    /** The stock roles, as INSTALL/MYSQL.sql seeds them. */
    private const READ_ONLY = ['perm_audit', 'perm_auth'];
    private const USER = [
        'perm_add', 'perm_modify', 'perm_modify_org', 'perm_audit',
        'perm_auth', 'perm_tagger', 'perm_sighting', 'perm_decaying',
        'perm_galaxy_editor', 'perm_analyst_data',
    ];

    private function load(): void
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('Component', false)) {
            eval('class Component {}');
        }
        if (!class_exists('AppModel', false)) {
            eval('#[\AllowDynamicProperties] class AppModel {}');
        }
        if (!class_exists('Inflector', false)) {
            eval('class Inflector {
                public static function camelize($s) {
                    return str_replace("_", "", ucwords($s, "_"));
                }
            }');
        }
        foreach (['ForbiddenException', 'NotFoundException'] as $class) {
            if (!class_exists($class, false)) {
                eval("class $class extends Exception {}");
            }
        }
        require_once __DIR__ . '/../Controller/Component/ACLComponent.php';
        require_once __DIR__ . '/../Model/AuthKey.php';
    }

    private function user(array $granted): array
    {
        $role = [];
        foreach (self::PERMS as $perm) {
            $role[$perm] = in_array($perm, $granted, true) ? 1 : 0;
        }
        return [
            'id' => 5,
            'org_id' => 1,
            'email' => 'user@example.org',
            'Role' => $role,
        ];
    }

    /** The user as an advanced API key logs it in, through AuthKey itself. */
    private function keyUser(array $granted, bool $readOnly): array
    {
        $this->load();
        $authKey = (new ReflectionClass('AuthKey'))
            ->newInstanceWithoutConstructor();
        $method = new ReflectionMethod($authKey, 'setUserData');
        $method->setAccessible(true);
        return $method->invoke($authKey, $this->user($granted), ['AuthKey' => [
            'id' => 3,
            'expiration' => 0,
            'allowed_ips' => null,
            'read_only' => $readOnly,
        ]]);
    }

    private function readOnlyKeys(): array
    {
        return [
            'read-only key of a User' => $this->keyUser(self::USER, true),
            'read-only key of a site admin' =>
                $this->keyUser(self::PERMS, true),
        ];
    }

    private function refused(): array
    {
        return ['Read Only role' => $this->user(self::READ_ONLY)]
            + $this->readOnlyKeys();
    }

    private function allowed(): array
    {
        return [
            'User' => $this->keyUser(self::USER, false),
            'site admin' => $this->keyUser(self::PERMS, false),
        ];
    }

    private function acl(): ACLComponent
    {
        $this->load();
        return (new ReflectionClass('ACLComponent'))
            ->newInstanceWithoutConstructor();
    }

    private function canAccess(array $user, string $action): bool
    {
        return $this->acl()->canUserAccess($user, 'events', $action);
    }

    private function rule(string $action): array
    {
        $this->load();
        return ACLComponent::ACL_LIST['events'][$action];
    }

    /** EventsController methods that call __pushFreetext(). */
    private function freetextPushers(): array
    {
        $path = __DIR__ . '/../Controller/EventsController.php';
        $tokens = token_get_all(file_get_contents($path));
        $method = null;
        $callers = [];
        foreach ($tokens as $i => $token) {
            if (!is_array($token)) {
                continue;
            }
            if ($token[0] === T_FUNCTION) {
                for ($j = $i + 1; $j < count($tokens); $j++) {
                    $next = $tokens[$j];
                    if (is_array($next) && $next[0] === T_STRING) {
                        $method = $next[1];
                        break;
                    }
                    $text = is_array($next) ? $next[1] : $next;
                    if ($text !== '&' && trim($text) !== '') {
                        break;
                    }
                }
                continue;
            }
            if ($token[0] !== T_STRING || $token[1] !== '__pushFreetext') {
                continue;
            }
            $before = $tokens[$i - 1];
            if (is_array($before) && $before[0] === T_OBJECT_OPERATOR) {
                $callers[$method] = true;
            }
        }
        return array_keys($callers);
    }

    public function testReadOnlyRoleIsRefused()
    {
        $user = $this->user(self::READ_ONLY);
        $this->assertFalse($this->canAccess($user, 'importModule'));
        $this->expectException('ForbiddenException');
        $this->acl()->checkAccess($user, 'events', 'importModule', false);
    }

    public function testReadOnlyKeysAreRefused()
    {
        foreach ($this->readOnlyKeys() as $label => $user) {
            $this->assertTrue($user['authkey_read_only'], $label);
            $this->assertSame(0, $user['Role']['perm_add'], $label);
            $this->assertFalse($this->canAccess($user, 'importModule'), $label);
        }
    }

    public function testNormalKeysAreAllowed()
    {
        foreach ($this->allowed() as $label => $user) {
            $this->assertTrue($this->canAccess($user, 'importModule'), $label);
        }
    }

    public function testImportModuleMatchesFreeTextImport()
    {
        $this->assertSame(['perm_add'], $this->rule('freeTextImport'));
        $this->assertSame(
            $this->rule('freeTextImport'),
            $this->rule('importModule')
        );
        foreach ($this->refused() + $this->allowed() as $label => $user) {
            $this->assertSame(
                $this->canAccess($user, 'freeTextImport'),
                $this->canAccess($user, 'importModule'),
                $label
            );
        }
    }

    public function testHandleModuleResultsMatchesFreeTextImport()
    {
        $this->assertSame(
            $this->rule('freeTextImport'),
            $this->rule('handleModuleResults')
        );
        foreach ($this->refused() as $label => $user) {
            $this->assertFalse(
                $this->canAccess($user, 'handleModuleResults'),
                $label
            );
        }
        foreach ($this->allowed() as $label => $user) {
            $this->assertTrue(
                $this->canAccess($user, 'handleModuleResults'),
                $label
            );
        }
    }

    public function testNoFreetextPushIsOpenToEveryRole()
    {
        $this->load();
        $callers = $this->freetextPushers();
        $this->assertContains('freeTextImport', $callers);
        $this->assertContains('importModule', $callers);
        foreach ($callers as $action) {
            $this->assertArrayHasKey(
                $action,
                ACLComponent::ACL_LIST['events'],
                $action
            );
            $this->assertNotContains('*', $this->rule($action), $action);
            foreach ($this->refused() as $label => $user) {
                $this->assertFalse(
                    $this->canAccess($user, $action),
                    "$action: $label"
                );
            }
        }
    }

    public function testEveryEventsAclEntryNamesAnAction()
    {
        $this->load();
        $methods = [];
        foreach (['EventsController', 'AppController'] as $class) {
            $path = __DIR__ . '/../Controller/' . $class . '.php';
            $tokens = token_get_all(file_get_contents($path));
            foreach ($tokens as $i => $token) {
                if (!is_array($token) || $token[0] !== T_FUNCTION) {
                    continue;
                }
                for ($j = $i + 1; $j < count($tokens); $j++) {
                    if (is_array($tokens[$j]) && $tokens[$j][0] === T_STRING) {
                        $methods[strtolower($tokens[$j][1])] = true;
                        break;
                    }
                }
            }
        }
        foreach (array_keys(ACLComponent::ACL_LIST['events']) as $action) {
            $this->assertArrayHasKey(
                strtolower($action),
                $methods,
                "events/$action has an ACL entry but no action"
            );
        }
    }
}

<?php
/**
 * Organisations, roles, users, events and tags a DB test creates for itself,
 * so that it needs nothing from the database but the schema. Rows are saved
 * through the models without validation or callbacks.
 *
 * Create them inside the test's transaction. cleanup() deletes them by id,
 * for tests whose code commits that transaction; after a rollback it finds
 * nothing to delete.
 */
class DbFixture
{
    const USER = [
        'perm_add' => 1,
        'perm_modify' => 1,
        'perm_auth' => 1,
        'perm_tagger' => 1,
        'perm_sighting' => 1,
        'perm_analyst_data' => 1,
    ];

    const SYNC = self::USER + [
        'perm_modify_org' => 1,
        'perm_publish' => 1,
        'perm_sync' => 1,
        'perm_tag_editor' => 1,
        'perm_sharing_group' => 1,
    ];

    /** @var string */
    private $token;

    /** @var int */
    private $count = 0;

    /** @var array model name => int[] */
    private $created = [];

    public function __construct()
    {
        $this->token = 'fx' . bin2hex(random_bytes(5));
    }

    /**
     * @param bool $local
     * @return int
     */
    public function org($local = true)
    {
        $now = date('Y-m-d H:i:s');
        return $this->save('Organisation', [
            'name' => $this->name('org'),
            'uuid' => CakeText::uuid(),
            'local' => $local ? 1 : 0,
            'date_created' => $now,
            'date_modified' => $now,
        ]);
    }

    /**
     * @param array $perms perm_* => 0|1; the ones left out are 0
     * @return int
     */
    public function role(array $perms)
    {
        return $this->save('Role', ['name' => $this->name('role')] + $perms);
    }

    /**
     * @param int $orgId
     * @param array $perms perm_* => 0|1; the ones left out are 0
     * @return array the user as User::getAuthUser() returns it
     */
    public function user($orgId, array $perms = self::USER)
    {
        $id = $this->save('User', [
            'email' => $this->name('user') . '@fixture.test',
            'password' => '*',
            'org_id' => $orgId,
            'role_id' => $this->role($perms),
            'termsaccepted' => 1,
            'date_created' => time(),
            'date_modified' => time(),
        ]);
        return ClassRegistry::init('User')->getAuthUser($id);
    }

    /**
     * A site admin, in an organisation of its own unless one is given.
     *
     * @param int|null $orgId
     * @return array the user as User::getAuthUser() returns it
     */
    public function admin($orgId = null)
    {
        $perms = [];
        foreach (array_keys(ClassRegistry::init('Role')->schema()) as $field) {
            if (strpos($field, 'perm_') === 0) {
                $perms[$field] = 1;
            }
        }
        return $this->user($orgId ?: $this->org(), $perms);
    }

    /**
     * An event owned and created by the user's organisation; distribution 0
     * and unpublished unless $fields says otherwise.
     *
     * @param array $user as User::getAuthUser() returns it
     * @param array $fields Event fields to set
     * @return array the saved Event fields, id included
     */
    public function event(array $user, array $fields = [])
    {
        $event = $fields + [
            'org_id' => (int)$user['org_id'],
            'orgc_id' => (int)$user['org_id'],
            'user_id' => (int)$user['id'],
            'date' => date('Y-m-d'),
            'info' => $this->name('event'),
            'uuid' => CakeText::uuid(),
            'analysis' => 0,
            'distribution' => 0,
            'sharing_group_id' => 0,
            'threat_level_id' => 4,
            'published' => 0,
            'timestamp' => time(),
        ];
        $event['id'] = $this->save('Event', $event);
        return $event;
    }

    /**
     * A remote server whose organisation is the one given.
     *
     * @param int $remoteOrgId
     * @param array $fields Server fields to set, e.g. internal or push_rules
     * @return array the server as a push reads it, RemoteOrg included
     */
    public function server($remoteOrgId, array $fields = [])
    {
        $id = $this->save('Server', $fields + [
            'name' => $this->name('server'),
            'url' => 'https://' . $this->token . '.invalid',
            'authkey' => str_repeat('a', 40),
            'org_id' => $remoteOrgId,
            'remote_org_id' => $remoteOrgId,
            'push' => 1,
            'pull' => 0,
            'self_signed' => 0,
            'pull_rules' => '[]',
            'push_rules' => '[]',
        ]);
        return ClassRegistry::init('Server')->find('first', [
            'recursive' => -1,
            'conditions' => ['Server.id' => $id],
            'contain' => ['RemoteOrg'],
        ]);
    }

    /**
     * A sharing group of the owner's; the owner is a member too.
     *
     * @param int $ownerOrgId
     * @param int[] $orgIds the other member organisations
     * @param array $servers server id => all_orgs; 0 is this instance
     * @param bool $roaming
     * @return int
     */
    public function sharingGroup($ownerOrgId, array $orgIds = [], array $servers = [], $roaming = false)
    {
        $owner = ClassRegistry::init('Organisation')->find('first', [
            'recursive' => -1,
            'conditions' => ['Organisation.id' => $ownerOrgId],
            'fields' => ['Organisation.uuid'],
        ]);
        $now = date('Y-m-d H:i:s');
        $id = $this->save('SharingGroup', [
            'name' => $this->name('sharing group'),
            'releasability' => '',
            'description' => '',
            'uuid' => CakeText::uuid(),
            'organisation_uuid' => $owner['Organisation']['uuid'],
            'org_id' => $ownerOrgId,
            'active' => 1,
            'local' => 1,
            'roaming' => $roaming ? 1 : 0,
            'created' => $now,
            'modified' => $now,
        ]);
        foreach (array_unique(array_merge([$ownerOrgId], $orgIds)) as $orgId) {
            $this->save('SharingGroupOrg', ['sharing_group_id' => $id, 'org_id' => $orgId, 'extend' => 0]);
        }
        foreach ($servers as $serverId => $allOrgs) {
            $this->save('SharingGroupServer', ['sharing_group_id' => $id, 'server_id' => $serverId, 'all_orgs' => $allOrgs ? 1 : 0]);
        }
        return $id;
    }

    /**
     * @param array $fields Tag fields to set
     * @return int
     */
    public function tag(array $fields = [])
    {
        return $this->save('Tag', $fields + [
            'name' => $this->name('tag'),
            'colour' => '#000000',
            'exportable' => 1,
        ]);
    }

    /**
     * @return void
     */
    public function cleanup()
    {
        foreach (['SharingGroupServer', 'SharingGroupOrg', 'SharingGroup', 'Server', 'Tag', 'Event', 'User', 'Role', 'Organisation'] as $name) {
            if (!empty($this->created[$name])) {
                $model = ClassRegistry::init($name);
                $model->deleteAll([$model->alias . '.id' => $this->created[$name]], false, false);
            }
        }
        $this->created = [];
    }

    /**
     * @param string $kind
     * @return string unique to this fixture
     */
    private function name($kind)
    {
        return sprintf('%s %s %d', $this->token, $kind, ++$this->count);
    }

    /**
     * @param string $name
     * @param array $data
     * @return int
     */
    private function save($name, array $data)
    {
        $model = ClassRegistry::init($name);
        $model->create();
        $saved = $model->save([$model->alias => $data], [
            'validate' => false,
            'callbacks' => false,
            'atomic' => false,
        ]);
        if (!$saved) {
            throw new RuntimeException("Could not create the $name fixture.");
        }
        $id = (int)$model->id;
        $this->created[$name][] = $id;
        return $id;
    }
}

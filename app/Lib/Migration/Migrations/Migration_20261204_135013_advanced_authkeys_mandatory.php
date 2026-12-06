<?php

App::uses('AbstractMigration', 'Migration');
App::uses('BlowfishConstantPasswordHasher', 'Controller/Component/Auth');

/**
 * Advanced authkeys are mandatory: legacy keys move to auth_keys, users.authkey goes
 */
class Migration_20261204_135013_advanced_authkeys_mandatory extends AbstractMigration
{
    public $description = 'Advanced authkeys mandatory: convert legacy keys, drop users.authkey';

    /**
     * Converts only where the legacy key was the one that authenticated: on an
     * advanced instance users.authkey holds keys never handed out. Each user
     * holding a legacy key keeps exactly that key working; their other keys,
     * inert under legacy keys, expire. Rerunnable: a converted key matches.
     *
     * @return bool
     */
    public function beforeUp()
    {
        if (!empty(Configure::read('Security.advanced_authkeys'))) {
            return true;
        }
        $User = ClassRegistry::init('User');
        $AuthKey = ClassRegistry::init('AuthKey');
        $legacyKeys = array_filter($User->find('list', [
            'fields' => ['User.id', 'User.authkey'],
            'recursive' => -1,
        ]));
        if (empty($legacyKeys)) {
            return true;
        }
        $liveKeys = $AuthKey->find('all', [
            'fields' => ['id', 'user_id', 'authkey', 'authkey_start', 'authkey_end'],
            'conditions' => [
                'user_id' => array_keys($legacyKeys),
                'OR' => ['expiration' => 0, 'expiration >' => time()],
            ],
            'recursive' => -1,
        ]);
        $hasher = new BlowfishConstantPasswordHasher();
        $converted = [];
        $toExpire = [];
        foreach ($liveKeys as $liveKey) {
            $row = $liveKey['AuthKey'];
            $key = $legacyKeys[$row['user_id']];
            if (
                substr($key, 0, 4) === $row['authkey_start'] &&
                substr($key, -4) === $row['authkey_end'] &&
                $hasher->check($key, $row['authkey'])
            ) {
                $converted[$row['user_id']] = true;
            } else {
                $toExpire[] = $row;
            }
        }

        $validity = Configure::read('Security.advanced_authkeys_validity');
        $mandateIps = Configure::read('Security.mandate_ip_allowlist_advanced_authkeys');
        Configure::write('Security.advanced_authkeys_validity', null);
        Configure::write('Security.mandate_ip_allowlist_advanced_authkeys', false);
        try {
            foreach ($legacyKeys as $userId => $key) {
                if (isset($converted[$userId])) {
                    continue;
                }
                $AuthKey->create();
                $saved = $AuthKey->save([
                    'user_id' => $userId,
                    'authkey' => $key,
                    'comment' => 'Converted from the legacy API key',
                ]);
                if (!$saved) {
                    return false;
                }
            }
        } finally {
            Configure::write('Security.advanced_authkeys_validity', $validity);
            Configure::write('Security.mandate_ip_allowlist_advanced_authkeys', $mandateIps);
        }

        $now = time();
        foreach ($toExpire as $row) {
            $AuthKey->create();
            $saved = $AuthKey->save([
                'id' => $row['id'],
                'user_id' => $row['user_id'],
                'expiration' => $now,
            ], ['validate' => false]);
            if (!$saved) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param SchemaBuilder $schema
     * @return void
     */
    public function up(SchemaBuilder $schema)
    {
        $schema->table('users')->dropColumn('authkey');
    }

    /**
     * @return bool
     */
    public function afterUp()
    {
        ClassRegistry::init('User')->schema(true);
        return true;
    }
}

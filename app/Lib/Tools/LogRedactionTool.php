<?php
App::uses('SystemSetting', 'Model');
App::uses('UserSetting', 'Model');

/**
 * Values no log engine (logs, audit_logs and their syslog, ZMQ and Kafka
 * copies) may write in clear. Every writer uses this one list.
 */
class LogRedactionTool
{
    const MASK = '*****';

    const SECRET_FIELDS = [
        'password',
        'api_key',
        'authkey',
        'headers',
        'api_token',
        'token',
        'key',
        'external_auth_key',
        'totp',
    ];

    /**
     * @param string $modelName
     * @param string|int $field
     * @param string|null $setting The setting name of a UserSetting or SystemSetting row
     * @return bool
     */
    public static function isSecret($modelName, $field, $setting = null)
    {
        if (in_array($field, self::SECRET_FIELDS, true)) {
            return true;
        }
        if ($field !== 'value' || !is_string($setting)) {
            return false;
        }
        if ($modelName === 'UserSetting') {
            return $setting === 'module_api_keys' || !empty(UserSetting::VALID_SETTINGS[$setting]['internal']);
        }
        if ($modelName === 'SystemSetting') {
            return SystemSetting::isSensitive($setting);
        }
        return false;
    }

    /**
     * Masks a proposer's address in the change of a proposal's log row.
     *
     * @param string $modelName
     * @param array|string|null $change AuditLog's field list, or Log's text
     * @param array $visibleEmails Addresses the reader may see
     * @return array|string|null
     */
    public static function hideProposerEmail($modelName, $change, array $visibleEmails)
    {
        if ($modelName !== 'ShadowAttribute' || empty($change)) {
            return $change;
        }
        $mask = function ($email) use ($visibleEmails) {
            return empty($email) || in_array($email, $visibleEmails, true) ? $email : self::MASK;
        };
        if (is_array($change)) {
            if (isset($change['email'])) {
                $change['email'] = is_array($change['email'])
                    ? array_map($mask, $change['email'])
                    : $mask($change['email']);
            }
            return $change;
        }
        // The last bracket is optional: a long change can be cut off.
        return preg_replace_callback(
            '/(^|, )email \(([^)]*)\) => \(([^)]*)/',
            function ($m) use ($mask) {
                return $m[1] . 'email (' . $mask($m[2]) . ') => (' . $mask($m[3]);
            },
            $change
        );
    }
}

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
        'authkey_hmac',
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
}

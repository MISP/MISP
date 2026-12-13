<?php

/**
 * Remembers successful API key checks in Redis, so a key verified a moment
 * ago skips bcrypt. The caller still reads the key row from the database on
 * every request, so revoked and expired keys fail at once.
 */
class AuthKeyCheckCache
{
    const PREFIX = 'misp:authkey_check:';

    const DEFAULT_TTL = 180;

    /** @var Redis|null */
    private $redis;

    /** @var string */
    private $secret;

    /** @var int */
    private $ttl;

    /**
     * @param Redis|null $redis
     * @param string|null $salt Security.salt
     * @param int $ttl Seconds an entry lives
     */
    public function __construct($redis, $salt, $ttl)
    {
        $this->redis = $redis;
        $this->secret = hash_hmac(
            'sha256',
            'misp:authkey_check',
            (string)$salt,
            true
        );
        $this->ttl = (int)$ttl;
    }

    /**
     * On unless explicitly set to a falsy value: unset and null mean on.
     *
     * @param mixed $setting Security.api_key_quick_lookup
     * @return bool
     */
    public static function isEnabled($setting)
    {
        return $setting === null || (bool)$setting;
    }

    /**
     * @param mixed $setting Security.api_key_quick_lookup_expiration
     * @return int
     */
    public static function ttl($setting)
    {
        if (is_numeric($setting) && (int)$setting > 0) {
            return (int)$setting;
        }
        return self::DEFAULT_TTL;
    }

    /**
     * @param int|string $keyId
     * @param string $storedHash The key's bcrypt hash from the database
     * @param string $authkey The presented key
     * @param callable $verify fn(string $authkey, string $storedHash): bool
     * @return bool
     */
    public function check($keyId, $storedHash, $authkey, callable $verify)
    {
        $mac = hash_hmac(
            'sha256',
            $storedHash . "\0" . $authkey,
            $this->secret
        );
        $cached = $this->read($keyId);
        if ($cached !== null && hash_equals($cached, $mac)) {
            return true;
        }
        // A mismatch is not refused early: wrong keys always pay bcrypt
        if (!$verify($authkey, $storedHash)) {
            return false;
        }
        $this->write($keyId, $mac);
        return true;
    }

    /**
     * @param int|string $keyId
     * @return string|null
     */
    private function read($keyId)
    {
        if ($this->redis === null) {
            return null;
        }
        try {
            $value = $this->redis->get(self::PREFIX . $keyId);
        } catch (Exception) {
            return null;
        }
        return is_string($value) ? $value : null;
    }

    /**
     * @param int|string $keyId
     * @param string $mac
     * @return void
     */
    private function write($keyId, $mac)
    {
        if ($this->redis === null) {
            return;
        }
        try {
            $this->redis->setex(self::PREFIX . $keyId, $this->ttl, $mac);
        } catch (Exception) {
            // The key is valid either way; only the cache entry is lost
        }
    }
}

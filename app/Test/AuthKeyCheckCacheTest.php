<?php
require_once __DIR__ . '/../Lib/Tools/AuthKeyCheckCache.php';

use PHPUnit\Framework\TestCase;

class AuthKeyCheckCacheFakeRedis
{
    /** @var array<string, string> */
    public $store = [];

    /** @var array<string, int> */
    public $ttls = [];

    /** @var bool */
    public $down = false;

    public function get($key)
    {
        if ($this->down) {
            throw new Exception('Redis is down');
        }
        return $this->store[$key] ?? false;
    }

    public function setex($key, $ttl, $value)
    {
        if ($this->down) {
            throw new Exception('Redis is down');
        }
        $this->store[$key] = $value;
        $this->ttls[$key] = $ttl;
        return true;
    }
}

class AuthKeyCheckCacheTest extends TestCase
{
    private const KEY_ID = 7;
    private const KEY = 'abcd' . 'k1k1k1k1k1k1k1k1k1k1k1k1k1k1k1k1' . 'wxyz';
    private const WRONG_MIDDLE = 'abcd' . 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz' . 'wxyz';
    private const ROTATED = 'abcd' . 'k2k2k2k2k2k2k2k2k2k2k2k2k2k2k2k2' . 'wxyz';

    /** @var int */
    private $bcryptCalls = 0;

    /** @var callable */
    private $verify;

    protected function setUp(): void
    {
        $this->bcryptCalls = 0;
        $this->verify = function ($authkey, $storedHash) {
            $this->bcryptCalls++;
            return password_verify($authkey, $storedHash);
        };
    }

    private static function hash(string $key): string
    {
        // Cost 4: these tests count bcrypt calls, not their price
        return password_hash($key, PASSWORD_BCRYPT, ['cost' => 4]);
    }

    private function check(AuthKeyCheckCache $cache, string $hash, string $key): bool
    {
        return $cache->check(self::KEY_ID, $hash, $key, $this->verify);
    }

    public function testValidKeyPaysBcryptOnceThenHitsTheCache(): void
    {
        $redis = new AuthKeyCheckCacheFakeRedis();
        $cache = new AuthKeyCheckCache($redis, 'salt', 180);
        $hash = self::hash(self::KEY);

        $this->assertTrue($this->check($cache, $hash, self::KEY));
        $this->assertTrue($this->check($cache, $hash, self::KEY));
        $this->assertTrue($this->check($cache, $hash, self::KEY));
        $this->assertSame(1, $this->bcryptCalls);

        $entry = AuthKeyCheckCache::PREFIX . self::KEY_ID;
        $this->assertSame(180, $redis->ttls[$entry]);
        $this->assertStringNotContainsString(self::KEY, $redis->store[$entry]);
    }

    public function testWrongMiddleIsRefusedWhileTheRealKeyIsCached(): void
    {
        $redis = new AuthKeyCheckCacheFakeRedis();
        $cache = new AuthKeyCheckCache($redis, 'salt', 180);
        $hash = self::hash(self::KEY);

        $this->assertFalse($this->check($cache, $hash, self::WRONG_MIDDLE));
        $this->assertSame([], $redis->store);

        $this->assertTrue($this->check($cache, $hash, self::KEY));
        $entry = $redis->store;
        $this->assertFalse($this->check($cache, $hash, self::WRONG_MIDDLE));
        $this->assertSame(3, $this->bcryptCalls, 'A mismatch pays bcrypt');
        $this->assertSame($entry, $redis->store);

        $this->assertTrue($this->check($cache, $hash, self::KEY));
        $this->assertSame(3, $this->bcryptCalls);
    }

    public function testRotatedKeyIgnoresTheOldEntry(): void
    {
        $redis = new AuthKeyCheckCacheFakeRedis();
        $cache = new AuthKeyCheckCache($redis, 'salt', 180);
        $oldHash = self::hash(self::KEY);
        $this->assertTrue($this->check($cache, $oldHash, self::KEY));

        // Same key id, new hash: the old entry no longer matches anything
        $newHash = self::hash(self::ROTATED);
        $this->assertFalse($this->check($cache, $newHash, self::KEY));
        $this->assertSame(2, $this->bcryptCalls);

        $this->assertTrue($this->check($cache, $newHash, self::ROTATED));
        $this->assertTrue($this->check($cache, $newHash, self::ROTATED));
        $this->assertSame(3, $this->bcryptCalls);
        $this->assertFalse($this->check($cache, $newHash, self::KEY));
    }

    public function testEntryIsBoundToTheSalt(): void
    {
        $redis = new AuthKeyCheckCacheFakeRedis();
        $hash = self::hash(self::KEY);
        $this->assertTrue(
            $this->check(new AuthKeyCheckCache($redis, 'salt', 180), $hash, self::KEY)
        );
        $this->assertTrue(
            $this->check(new AuthKeyCheckCache($redis, 'other', 180), $hash, self::KEY)
        );
        $this->assertSame(2, $this->bcryptCalls);
    }

    public function testWithoutRedisEveryCheckPaysBcrypt(): void
    {
        $cache = new AuthKeyCheckCache(null, 'salt', 180);
        $hash = self::hash(self::KEY);

        $this->assertTrue($this->check($cache, $hash, self::KEY));
        $this->assertTrue($this->check($cache, $hash, self::KEY));
        $this->assertFalse($this->check($cache, $hash, self::WRONG_MIDDLE));
        $this->assertSame(3, $this->bcryptCalls);
    }

    public function testOnUnlessExplicitlySetToAFalsyValue(): void
    {
        $this->assertTrue(AuthKeyCheckCache::isEnabled(null));
        $this->assertTrue(AuthKeyCheckCache::isEnabled(true));
        $this->assertTrue(AuthKeyCheckCache::isEnabled(1));
        // setSetting, the settings page and REST store a PHP false
        $this->assertFalse(AuthKeyCheckCache::isEnabled(false));
        // An env var 0 arrives as int 0, a hand-edited one may be a string
        $this->assertFalse(AuthKeyCheckCache::isEnabled(0));
        $this->assertFalse(AuthKeyCheckCache::isEnabled('0'));
        $this->assertFalse(AuthKeyCheckCache::isEnabled(''));
    }

    public function testTtlFallsBackToTheDefault(): void
    {
        $this->assertSame(600, AuthKeyCheckCache::ttl(600));
        $this->assertSame(600, AuthKeyCheckCache::ttl('600'));
        foreach ([null, false, 0, '0', -5, '', 'soon'] as $setting) {
            $this->assertSame(
                AuthKeyCheckCache::DEFAULT_TTL,
                AuthKeyCheckCache::ttl($setting),
                var_export($setting, true)
            );
        }
    }

    public function testRedisFailingMidwayFallsBackToBcrypt(): void
    {
        $redis = new AuthKeyCheckCacheFakeRedis();
        $cache = new AuthKeyCheckCache($redis, 'salt', 180);
        $hash = self::hash(self::KEY);
        $this->assertTrue($this->check($cache, $hash, self::KEY));

        $redis->down = true;
        $this->assertTrue($this->check($cache, $hash, self::KEY));
        $this->assertFalse($this->check($cache, $hash, self::WRONG_MIDDLE));
        $this->assertSame(3, $this->bcryptCalls);
    }
}

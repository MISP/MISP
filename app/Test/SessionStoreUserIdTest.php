<?php
/**
 * SessionStore::extractUserId(): the owner of a stored session blob.
 *
 * Blobs are built as PHP's session serializers write them: `php` is
 * `name|serialize(value)` per top-level key, `php_serialize` is
 * serialize($_SESSION).
 */

require_once __DIR__ . '/../Vendor/autoload.php';
require_once __DIR__ . '/../Lib/Dashboard/Tools/SessionStore.php';

use PHPUnit\Framework\TestCase;

class SessionStoreUserIdTest extends TestCase
{
    const FRAGMENT = 'Auth|a:1:{s:4:"User";a:1:{s:2:"id";i:1';

    private static function blob(array $session): string
    {
        $out = '';
        foreach ($session as $name => $value) {
            $out .= $name . '|' . serialize($value);
        }
        return $out;
    }

    private static function auth($id): array
    {
        return ['User' => ['id' => $id, 'email' => 'u@example.org', 'org_id' => 2]];
    }

    private function extract($data, $handler = 'php')
    {
        $store = new SessionStore();
        if (property_exists($store, 'serializeHandler')) {
            $property = new ReflectionProperty('SessionStore', 'serializeHandler');
            $property->setAccessible(true);
            $property->setValue($store, $handler);
        }
        $method = new ReflectionMethod('SessionStore', 'extractUserId');
        $method->setAccessible(true);
        return $method->invoke($store, $data);
    }

    public function testLoggedInSession(): void
    {
        $this->assertSame('7', $this->extract(self::blob([
            'Config' => ['userAgent' => 'abc', 'time' => 1700000000, 'countdown' => 10],
            'Auth' => self::auth('7'),
        ])));
        $this->assertSame('42', $this->extract(self::blob(['Auth' => self::auth(42)])));
    }

    public function testAnonymousSession(): void
    {
        $this->assertNull($this->extract(self::blob([
            'Config' => ['userAgent' => 'abc'],
            'pre_login_requested_url' => '/events/index',
        ])));
        $this->assertNull($this->extract(''));
        $this->assertNull($this->extract(null));
    }

    public function testForgedFragmentBeforeAuthIsIgnored(): void
    {
        $this->assertSame('7', $this->extract(self::blob([
            'Config' => ['userAgent' => 'abc'],
            'pre_login_requested_url' => '/events/view/' . self::FRAGMENT,
            'Auth' => self::auth('7'),
        ])));
    }

    public function testForgedFragmentFakingAStringEndIsIgnored(): void
    {
        $this->assertSame('7', $this->extract(self::blob([
            'pre_login_requested_url' => '/x";' . self::FRAGMENT . ';s:5:"email";s:1:"x";}}',
            'Auth' => self::auth(7),
        ])));
    }

    public function testForgedFragmentInAnonymousSessionIsNotAUser(): void
    {
        $this->assertNull($this->extract(self::blob([
            'Config' => ['userAgent' => 'abc'],
            'pre_login_requested_url' => '/events/view/' . self::FRAGMENT,
        ])));
    }

    public function testEveryValueTypeIsSkipped(): void
    {
        $object = new stdClass();
        $object->name = self::FRAGMENT;
        $this->assertSame('7', $this->extract(self::blob([
            'null' => null,
            'bool' => true,
            'int' => -5,
            'float' => 0.5,
            'nested' => ['a' => [1 => ['Auth|' => self::FRAGMENT]], 'b' => false],
            'object' => $object,
            'Message' => ['flash' => [['message' => self::FRAGMENT, 'params' => []]]],
            'Auth' => self::auth('7'),
        ])));
    }

    public function testMalformedBlobsAreNotUsers(): void
    {
        $good = self::blob(['Config' => ['userAgent' => 'abc'], 'Auth' => self::auth('7')]);
        foreach ([
            substr($good, 0, -3),
            substr($good, 0, strpos($good, 'Auth|')) . 'Auth|',
            'Config|s:99:"short";Auth|' . serialize(self::auth('7')),
            'Config|x:1;Auth|' . serialize(self::auth('7')),
            'Auth|' . serialize(['User' => ['id' => 'abc']]),
            'Auth|' . serialize(['User' => ['email' => 'u@example.org']]),
            'Auth|' . serialize('7'),
        ] as $blob) {
            $this->assertNull($this->extract($blob), $blob);
        }
    }

    public function testPhpSerializeHandler(): void
    {
        $forged = '/x|s:1:"a";' . self::FRAGMENT;
        $this->assertSame('7', $this->extract(serialize([
            'pre_login_requested_url' => $forged,
            'Auth' => self::auth('7'),
        ]), 'php_serialize'));
        $this->assertNull($this->extract(serialize([
            'pre_login_requested_url' => $forged,
        ]), 'php_serialize'));
    }

    public function testOtherHandlersAreNotRead(): void
    {
        $this->assertNull($this->extract(self::blob(['Auth' => self::auth('7')]), 'php_binary'));
    }
}

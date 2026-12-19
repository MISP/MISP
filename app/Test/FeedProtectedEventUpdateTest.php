<?php
/**
 * Feed::downloadEventFromFeed(): an event whose local copy is protected needs
 * a signature checked against the local keys, whatever the feed copy says.
 *
 * Pure PHPUnit, no CakePHP bootstrap, no DB, no GnuPG (the app/Test convention).
 */
require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

if (!defined('DS')) { define('DS', DIRECTORY_SEPARATOR); }
if (!defined('APP')) { define('APP', dirname(__DIR__) . DS); }

if (!class_exists('App', false)) {
    class App { public static function uses($class, $package) {} }
}
if (!class_exists('AppModel', false)) {
    class AppModel
    {
        public $data = [];
        public $validationErrors = [];
        public function find($type = 'first', $options = []) { return []; }
    }
}
if (!class_exists('Configure', false)) {
    class Configure
    {
        private static $values = [];
        public static function read($key) { return self::$values[$key] ?? null; }
        public static function write($key, $value) { self::$values[$key] = $value; }
    }
}
if (!class_exists('ClassRegistry', false)) {
    class ClassRegistry
    {
        public static $instances = [];
        public static function init($name) { return self::$instances[$name]; }
    }
}
if (!class_exists('NotFoundException', false)) {
    class NotFoundException extends RuntimeException {}
}
if (!class_exists('InvalidInputException', false)) {
    class InvalidInputException extends Exception {}
}
if (!class_exists('Validation', false)) {
    class Validation
    {
        public static function uuid($value) { return preg_match('/^[0-9a-f-]{36}$/i', $value); }
    }
}
if (!function_exists('__')) {
    function __($text, ...$args) { return $args ? vsprintf($text, $args) : $text; }
}
if (!class_exists('JsonTool', false)) {
    require_once __DIR__ . '/../Lib/Tools/JsonTool.php';
}
if (!class_exists('FileAccessTool', false)) {
    require_once __DIR__ . '/../Lib/Tools/FileAccessTool.php';
}
if (!class_exists('Feed', false)) {
    require_once __DIR__ . '/../Model/Feed.php';
}

class FeedProtectedEventUpdateTestKeys
{
    public $calls = [];
    public $exact = [];
    public $fingerprint = false;
    public function validateAndCheckLocalProtectedEvent($raw, array $user, $sig, array $event, $exact = null)
    {
        $this->calls[] = ['sig' => $sig, 'uuid' => $event['Event']['uuid']];
        $this->exact[] = $exact;
        return $this->fingerprint;
    }
}

class FeedProtectedEventUpdateTestEvents
{
    public $protected = [];
    public $lookups = [];
    public $CryptographicKey;
    public function hasAny($conditions = null)
    {
        $this->lookups[] = $conditions;
        return !empty($conditions['Event.protected'])
            && in_array($conditions['Event.uuid'], $this->protected, true);
    }
}

class FeedProtectedEventUpdateTest extends TestCase
{
    const FILE = '2c4c2a1b-7b52-4a41-9d6f-0a6cbb1e5f10';
    const LOCAL = '7f1e3d9a-5c2b-4e8f-a1d3-6b9c0e2f4a87';

    private $directory;
    private $events;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir() . '/feed-protected-' . bin2hex(random_bytes(8));
        mkdir($this->directory, 0700);
        $this->events = new FeedProtectedEventUpdateTestEvents();
        $this->events->CryptographicKey = new FeedProtectedEventUpdateTestKeys();
        ClassRegistry::$instances['Event'] = $this->events;
        ClassRegistry::$instances['MispAttribute'] = new stdClass();
    }

    protected function tearDown(): void
    {
        foreach (glob($this->directory . '/*') as $file) {
            unlink($file);
        }
        rmdir($this->directory);
    }

    private function feed()
    {
        return ['Feed' => ['id' => 9, 'url' => $this->directory, 'input_source' => 'local', 'rules' => '',
            'distribution' => 0, 'sharing_group_id' => 0, 'tag_id' => 0, 'tag_collection_id' => 0, 'lock_events' => 0]];
    }

    private function serve($copy, $signature = null, $file = self::FILE)
    {
        file_put_contents($this->directory . '/' . $file . '.json', json_encode($copy));
        if ($signature !== null) {
            file_put_contents($this->directory . '/' . $file . '.asc', $signature);
        }
    }

    private function copy($uuid, $protected)
    {
        return ['Event' => ['uuid' => $uuid, 'info' => 'Feed copy', 'date' => '2026-12-01',
            'timestamp' => '1796000000', 'distribution' => '0', 'protected' => $protected,
            'Orgc' => ['name' => 'Example', 'uuid' => '55172297-0240-5b08-b452-b0466a829b1e']]];
    }

    private function download($file = self::FILE)
    {
        $feed = new Feed();
        $fingerprint = false;
        $event = $feed->downloadEventFromFeed($this->feed(), $file, false, $error, $fingerprint);
        return [$event, $fingerprint];
    }

    private function assertRefused($file = self::FILE)
    {
        try {
            $this->download($file);
        } catch (Exception $e) {
            $this->addToAssertionCount(1);
            return;
        }
        $this->fail('The feed copy was accepted.');
    }

    public function testUnprotectedCopyOfALocalProtectedEventNeedsASignature()
    {
        $this->events->protected = [self::FILE];
        $this->serve($this->copy(self::FILE, false));
        $this->assertRefused();
        $this->assertSame([], $this->events->CryptographicKey->calls);
    }

    public function testUnprotectedCopyWithAnInvalidSignatureIsRefused()
    {
        $this->events->protected = [self::FILE];
        $this->serve($this->copy(self::FILE, false), 'SIGNATURE');
        $this->assertRefused();
        $this->assertSame([['sig' => 'SIGNATURE', 'uuid' => self::FILE]], $this->events->CryptographicKey->calls);
    }

    public function testUnprotectedCopyWithAValidSignatureIsAccepted()
    {
        $this->events->protected = [self::FILE];
        $this->events->CryptographicKey->fingerprint = 'AAAA1111AAAA1111AAAA1111AAAA1111AAAA1111';
        $this->serve($this->copy(self::FILE, false), 'SIGNATURE');
        [$event, $fingerprint] = $this->download();
        $this->assertSame(self::FILE, $event['Event']['uuid']);
        $this->assertSame('AAAA1111AAAA1111AAAA1111AAAA1111AAAA1111', $fingerprint);
    }

    public function testUnprotectedLocalEventsTakeUnsignedUpdates()
    {
        $this->serve($this->copy(self::FILE, false));
        [$event, $fingerprint] = $this->download();
        $this->assertSame(self::FILE, $event['Event']['uuid']);
        $this->assertFalse($fingerprint);
        $this->assertSame([], $this->events->CryptographicKey->calls);
    }

    public function testTheCopysOwnUuidDecidesNotTheFileName()
    {
        $this->events->protected = [self::LOCAL];
        $this->serve($this->copy(self::LOCAL, false));
        $this->assertRefused();
        $this->assertSame(self::LOCAL, end($this->events->lookups)['Event.uuid']);
    }

    public function testWrappedCopyOfALocalProtectedEventNeedsASignature()
    {
        $this->events->protected = [self::FILE];
        $this->serve(['response' => [$this->copy(self::FILE, false)]]);
        $this->assertRefused();
    }

    public function testTheExactSignatureFileIsTakenFirst()
    {
        $this->events->protected = [self::FILE];
        $this->events->CryptographicKey->fingerprint = 'AAAA1111AAAA1111AAAA1111AAAA1111AAAA1111';
        $this->serve($this->copy(self::FILE, true), 'SIGNATURE');
        file_put_contents($this->directory . '/' . self::FILE . '.v2.asc', 'EXACT');
        $this->download();
        $this->assertSame([['sig' => null, 'uuid' => self::FILE]], $this->events->CryptographicKey->calls);
        $this->assertSame(['EXACT'], $this->events->CryptographicKey->exact);
    }

    public function testWithoutTheExactSignatureFileTheLegacyOneIsChecked()
    {
        $this->events->CryptographicKey->fingerprint = 'AAAA1111AAAA1111AAAA1111AAAA1111AAAA1111';
        $this->serve($this->copy(self::FILE, true), 'SIGNATURE');
        $this->download();
        $this->assertSame([['sig' => 'SIGNATURE', 'uuid' => self::FILE]], $this->events->CryptographicKey->calls);
        $this->assertSame([null], $this->events->CryptographicKey->exact);
    }

    public function testACopyWithoutAUuidStringIsRefusedBeforeAnyLookup()
    {
        $copy = $this->copy(self::FILE, false);
        $copy['Event']['uuid'] = [self::LOCAL];
        $this->serve($copy);
        $this->assertRefused();
        $this->assertSame([], $this->events->lookups);
    }
}

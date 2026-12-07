<?php
/**
 * Protected event signatures over the exact bytes (x-pgp-signature-v2): what
 * receivers accept (sync, feeds, uploads), the signature_version marker that
 * makes them refuse the whitespace-free signature alone, the strict setting,
 * and the headers a sender emits per peer capability.
 *
 * Pure PHPUnit, no CakePHP bootstrap and no database. Framework classes are
 * stubbed below, each guarded so that a full-suite run sharing one process
 * keeps whichever stub loaded first. Signing and verification use the gpg
 * CLI against a throw-away homedir.
 */

require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

if (!defined('DS')) {
    define('DS', DIRECTORY_SEPARATOR);
}
if (!defined('APP')) {
    define('APP', dirname(__DIR__) . DS);
}

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package)
        {
        }
    }
}

if (!class_exists('AppModel', false)) {
    class AppModel
    {
        public $id = false;
        public $data = array();
        public $validationErrors = array();
    }
}

if (!class_exists('Component', false)) {
    class Component
    {
    }
}

if (!class_exists('Configure', false)) {
    class Configure
    {
        private static $values = array();

        public static function read($key)
        {
            return isset(self::$values[$key]) ? self::$values[$key] : null;
        }

        public static function check($key)
        {
            return isset(self::$values[$key]);
        }

        public static function write($key, $value)
        {
            self::$values[$key] = $value;
        }
    }
}

if (!class_exists('ClassRegistry', false)) {
    class ClassRegistry
    {
        public static $instances = array();

        public static function init($name)
        {
            return self::$instances[$name];
        }
    }
}

if (!class_exists('Validation', false)) {
    class Validation
    {
        public static function uuid($value)
        {
            return preg_match('/^[0-9a-f-]{36}$/i', $value);
        }
    }
}

if (!class_exists('NotFoundException', false)) {
    class NotFoundException extends RuntimeException
    {
    }
}

if (!class_exists('InvalidInputException', false)) {
    class InvalidInputException extends Exception
    {
    }
}

if (!function_exists('__')) {
    function __($string)
    {
        $args = func_get_args();
        $format = array_shift($args);
        return empty($args) ? $format : vsprintf($format, $args);
    }
}

foreach (array(
    'JsonTool' => 'Lib/Tools/JsonTool.php',
    'FileAccessTool' => 'Lib/Tools/FileAccessTool.php',
    'CryptGpgExtended' => 'Lib/Tools/CryptGpgExtended.php',
    'GpgTool' => 'Lib/Tools/GpgTool.php',
    'CryptographicKey' => 'Model/CryptographicKey.php',
    'ServerSyncTool' => 'Lib/Tools/ServerSyncTool.php',
    'RestResponseComponent' => 'Controller/Component/RestResponseComponent.php',
    'Feed' => 'Model/Feed.php',
) as $class => $file) {
    if (!class_exists($class, false)) {
        require_once __DIR__ . '/../' . $file;
    }
}

class ProtectedEventSignatureLog
{
    public $messages = array();

    public function createLogEntry($user, $action, $model, $id, $message)
    {
        $this->messages[] = $message;
    }
}

/**
 * The instance key and gpg handle come from the test homedir directly, so the
 * result does not depend on which Configure stub the process loaded.
 */
class ProtectedEventSignatureKey extends CryptographicKey
{
    public static $homedir;
    public static $email;
    public $fakeLog;
    public $notices = array();
    public $strict = false;
    private $testGpg;

    public function __construct()
    {
        $this->fakeLog = new ProtectedEventSignatureLog();
    }

    public function loadLog()
    {
        return $this->fakeLog;
    }

    public function log($msg, $type = LOG_ERR, $scope = null)
    {
        if ($type === LOG_NOTICE) {
            $this->notices[] = $msg;
        }
        return true;
    }

    public function requiresExactSignature()
    {
        return $this->strict;
    }

    public function getGpg()
    {
        if (!$this->testGpg) {
            $this->testGpg = new CryptGpgExtended([
                'homedir' => self::$homedir,
                'binary' => '/usr/bin/gpg',
            ]);
        }
        return $this->testGpg;
    }

    public function ingestInstanceKey()
    {
        $keys = $this->getGpg()->getKeys(self::$email);
        if (empty($keys)) {
            return false;
        }
        $this->getGpg()->addSignKey($keys[0], '');
        return $keys[0]->getPrimaryKey()->getFingerprint();
    }
}

/** Pushes through the real post(), into a socket that records the request. */
class ProtectedEventPushSync extends ServerSyncTool
{
    private $peerInfo;

    public function __construct(array $peerInfo, $key, $socket)
    {
        $this->peerInfo = $peerInfo;
        $properties = array(
            'socket' => $socket,
            'cryptographicKey' => $key,
            'server' => array('Server' => array(
                'id' => 4, 'name' => 'Peer', 'url' => 'https://peer.test'
            )),
            'request' => array('header' => array(
                'Accept' => 'application/json',
                'Content-Type' => 'application/json',
            )),
        );
        foreach ($properties as $name => $value) {
            $property = new ReflectionProperty('ServerSyncTool', $name);
            $property->setAccessible(true);
            $property->setValue($this, $value);
        }
    }

    public function info()
    {
        return $this->peerInfo;
    }

    public function debug($message)
    {
    }

    public function serverId()
    {
        return 4;
    }
}

class ProtectedEventPushSocket
{
    public $posts = array();

    /**
     * Throws once the request is recorded, so post() stops before it writes
     * to the instance's server-sync.log.
     */
    public function post($url, $data, $request)
    {
        $this->posts[] = array('url' => $url, 'data' => $data, 'request' => $request);
        throw new ProtectedEventPushRecorded();
    }
}

class ProtectedEventPushRecorded extends RuntimeException
{
}

class ProtectedEventLocalEvents
{
    public $CryptographicKey;

    public function hasAny($conditions = null)
    {
        return false;
    }

    public function find($type = 'first', $options = array())
    {
        return array();
    }
}

class ProtectedEventExactSignatureTest extends TestCase
{
    const UUID = '5f0b2d38-6c1c-4a39-a5de-0d2f0a1b2c3d';

    private static $homedir;
    private static $listed = array();
    private static $unlisted = array();

    /** @var ProtectedEventSignatureKey */
    private $model;
    private $feedDirectory;
    private $registered = array();

    public static function setUpBeforeClass(): void
    {
        $gpg = trim((string)shell_exec('command -v gpg 2>/dev/null'));
        if ($gpg === '') {
            self::markTestSkipped('gpg is not available.');
        }
        self::$homedir = sys_get_temp_dir() . '/misp-sig-test-' . bin2hex(random_bytes(6));
        mkdir(self::$homedir, 0700);
        self::$listed = self::generateKey('listed@example.test');
        self::$unlisted = self::generateKey('unlisted@example.test');
        ProtectedEventSignatureKey::$homedir = self::$homedir;
        ProtectedEventSignatureKey::$email = self::$listed['email'];
    }

    public static function tearDownAfterClass(): void
    {
        if (self::$homedir && is_dir(self::$homedir)) {
            shell_exec('gpgconf --homedir ' . escapeshellarg(self::$homedir) . ' --kill all 2>/dev/null');
            shell_exec('rm -rf ' . escapeshellarg(self::$homedir));
        }
    }

    protected function setUp(): void
    {
        $this->model = new ProtectedEventSignatureKey();
    }

    protected function tearDown(): void
    {
        foreach ($this->registered as $name) {
            unset(ClassRegistry::$instances[$name]);
        }
        if ($this->feedDirectory) {
            foreach (glob($this->feedDirectory . '/*') as $file) {
                unlink($file);
            }
            rmdir($this->feedDirectory);
        }
    }

    private static function gpgCommand($args)
    {
        return 'gpg --homedir ' . escapeshellarg(self::$homedir) . ' --batch --pinentry-mode loopback --passphrase "" ' . $args . ' 2>&1';
    }

    private static function generateKey($email)
    {
        exec(self::gpgCommand('--quick-gen-key ' . escapeshellarg($email) . ' ed25519 sign never'), $out, $code);
        if ($code !== 0) {
            self::fail("Key generation failed: " . implode("\n", $out));
        }
        $armored = shell_exec(self::gpgCommand('--armor --export ' . escapeshellarg($email)));
        $fpr = trim((string)shell_exec(
            'gpg --homedir ' . escapeshellarg(self::$homedir) . ' --with-colons --fingerprint ' . escapeshellarg($email) .
            ' 2>/dev/null | awk -F: \'/^fpr/ {print $10; exit}\''
        ));
        return array('email' => $email, 'public' => $armored, 'fingerprint' => $fpr);
    }

    /** Binary detached signature of $data by $key, base64 encoded. */
    private static function sign($data, array $key)
    {
        $in = tempnam(sys_get_temp_dir(), 'sigin');
        $out = $in . '.sig';
        file_put_contents($in, $data);
        exec(self::gpgCommand('-u ' . escapeshellarg($key['fingerprint']) . ' --detach-sign -o ' . escapeshellarg($out) . ' ' . escapeshellarg($in)), $o, $code);
        $sig = $code === 0 ? file_get_contents($out) : false;
        @unlink($in);
        @unlink($out);
        if ($sig === false) {
            self::fail('Signing failed: ' . implode("\n", $o));
        }
        return base64_encode($sig);
    }

    private static function gpgVerifies($data, $base64Signature)
    {
        $in = tempnam(sys_get_temp_dir(), 'verin');
        $sig = $in . '.sig';
        file_put_contents($in, $data);
        file_put_contents($sig, base64_decode($base64Signature));
        exec(self::gpgCommand('--verify ' . escapeshellarg($sig) . ' ' . escapeshellarg($in)), $o, $code);
        @unlink($in);
        @unlink($sig);
        return $code === 0;
    }

    private static function strip($data)
    {
        return preg_replace("/\s+/", "", $data);
    }

    private static function eventArray(array $overrides = array(), $marker = true)
    {
        $event = array(
            'uuid' => self::UUID,
            'info' => 'Protected event',
            'protected' => true,
            'Tag' => array(array('name' => 'tlp:amber')),
            'Attribute' => array(array(
                'uuid' => '6a1c3e48-1a2b-4c3d-8e9f-0a1b2c3d4e5f',
                'type' => 'comment',
                'value' => 'free text value',
                'comment' => 'a comment',
            )),
            'CryptographicKey' => array(array('type' => 'pgp', 'key_data' => self::$listed['public'])),
        );
        if ($marker) {
            $event = array_slice($event, 0, 3, true) + array('signature_version' => 2) + array_slice($event, 3, null, true);
        }
        return array('Event' => array_replace_recursive($event, $overrides));
    }

    private static function body(array $overrides = array(), $marker = true)
    {
        return json_encode(self::eventArray($overrides, $marker), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    }

    private static function eventFor(array $key, $revoked = 0)
    {
        return array('Event' => array(
            'uuid' => self::UUID,
            'CryptographicKey' => array(array('key_data' => $key['public'], 'revoked' => $revoked)),
        ));
    }

    private function validate($body, $legacy, $exact, $revoked = 0, $peer = null)
    {
        return $this->model->validateProtectedEvent(
            $body,
            array('id' => 1, 'email' => 'sync@peer.test'),
            $legacy,
            self::eventFor(self::$listed, $revoked),
            $exact,
            $peer
        );
    }

    private function register($name, $instance)
    {
        if (!property_exists('ClassRegistry', 'instances')) {
            $this->markTestSkipped('The loaded ClassRegistry stub cannot take instances.');
        }
        ClassRegistry::$instances[$name] = $instance;
        $this->registered[] = $name;
    }

    // Receivers: events/add, events/edit, pull

    public function testExactSignatureOverUntouchedBodyWithMarkerIsAccepted()
    {
        $body = self::body();
        $this->assertSame(self::$listed['fingerprint'], $this->validate($body, null, self::sign($body, self::$listed)));
        $this->assertSame(array(), $this->model->notices);
    }

    public function testExactSignatureRejectsWhitespaceInsertedInsideFreeText()
    {
        $body = self::body();
        $signature = self::sign($body, self::$listed);
        $legacy = self::sign(self::strip($body), self::$listed);
        $tampered = str_replace('tlp:amber', 'tlp:amb er', $body);
        $this->assertNotSame($body, $tampered);
        $this->assertFalse($this->validate($tampered, $legacy, $signature));
    }

    public function testInvalidExactSignatureIsNotRescuedByValidLegacySignature()
    {
        $body = self::body(array(), false);
        $legacy = self::sign(self::strip($body), self::$listed);
        $this->assertFalse($this->validate($body, $legacy, self::sign($body, self::$unlisted)));
        $this->assertFalse($this->validate($body, $legacy, base64_encode('garbage')));
    }

    public function testLegacySignatureAloneIsRefusedWhenBodyCarriesTheMarker()
    {
        $body = self::body();
        $this->assertFalse($this->validate($body, self::sign(self::strip($body), self::$listed), null));
        $this->assertContains(
            'The event was signed over its exact bytes, but that signature is missing.',
            $this->model->fakeLog->messages
        );
    }

    public function testLegacySignatureWithoutMarkerIsAcceptedAndLogged()
    {
        $body = self::body(array(), false);
        $this->assertSame(
            self::$listed['fingerprint'],
            $this->validate($body, self::sign(self::strip($body), self::$listed), null, 0, 'server #4 (Peer)')
        );
        $this->assertCount(1, $this->model->notices);
        $this->assertStringContainsString(self::UUID, $this->model->notices[0]);
        $this->assertStringContainsString('server #4 (Peer)', $this->model->notices[0]);
    }

    public function testLegacyNoticeNamesThePushingUserWithoutAPeer()
    {
        $body = self::body(array(), false);
        $this->validate($body, self::sign(self::strip($body), self::$listed), null);
        $this->assertStringContainsString('user sync@peer.test', $this->model->notices[0]);
    }

    public function testLegacyWithoutMarkerStillAcceptsWhitespaceInsertedIntoFreeTextResidualOfOlderSignedData()
    {
        $body = self::body(array(), false);
        $legacy = self::sign(self::strip($body), self::$listed);
        $tampered = str_replace('tlp:amber', 'tlp:amb er', $body);
        $this->assertNotSame($body, $tampered);
        $this->assertSame(self::$listed['fingerprint'], $this->validate($tampered, $legacy, null));
    }

    public function testExactSignatureSkipsTheWhitespaceScanOnIdentifiers()
    {
        $body = self::body(array('Attribute' => array(array('uuid' => ' 6a1c3e48-1a2b-4c3d-8e9f-0a1b2c3d4e5f'))));
        $this->assertStringContainsString('" 6a1c3e48', $body);
        $this->assertSame(self::$listed['fingerprint'], $this->validate($body, null, self::sign($body, self::$listed)));
    }

    public function testExactSignatureByRevokedKeyIsRefused()
    {
        $body = self::body();
        $this->assertFalse($this->validate($body, null, self::sign($body, self::$listed), 1));
    }

    public function markedBodies()
    {
        $nested = function () {
            $event = self::eventArray(array(), false);
            $event['Event']['Attribute'][0]['signature_version'] = 2;
            return json_encode($event, JSON_PRETTY_PRINT);
        };
        return array(
            'pretty printed' => array(function () {
                return self::body();
            }),
            'compact' => array(function () {
                return json_encode(self::eventArray());
            }),
            'inside a response list' => array(function () {
                return json_encode(array('response' => array(self::eventArray())), JSON_PRETTY_PRINT);
            }),
            'nested below Event' => array($nested),
            'last key' => array(function () {
                $event = self::eventArray(array(), false);
                $event['Event']['signature_version'] = 2;
                return json_encode($event);
            }),
            'whitespace inside the key' => array(function () {
                return str_replace('"signature_version"', '"signature_ version"', self::body());
            }),
            'whitespace before the colon' => array(function () {
                return str_replace('"signature_version":', "\"signature_version\"\n :", self::body());
            }),
        );
    }

    /**
     * @dataProvider markedBodies
     */
    public function testMarkerRefusesTheLegacySignatureWhateverTheBodyShape($body)
    {
        $body = $body();
        $this->assertFalse($this->validate($body, self::sign(self::strip($body), self::$listed), null));
        $this->assertSame(self::$listed['fingerprint'], $this->validate($body, null, self::sign($body, self::$listed)));
    }

    public function testMarkerTextInsideAValueDoesNotCount()
    {
        $body = self::body(array('info' => 'see "signature_version": 2'), false);
        $this->assertStringContainsString('\"signature_version\": 2', $body);
        $this->assertSame(
            self::$listed['fingerprint'],
            $this->validate($body, self::sign(self::strip($body), self::$listed), null)
        );
    }

    public function testStrictSettingRefusesLegacySignatureWithoutMarker()
    {
        $this->model->strict = true;
        $body = self::body(array(), false);
        $this->assertFalse($this->validate($body, self::sign(self::strip($body), self::$listed), null));
        $this->assertStringContainsString('exact bytes', end($this->model->fakeLog->messages));
        $this->assertSame(array(), $this->model->notices);
        $this->assertSame(self::$listed['fingerprint'], $this->validate($body, null, self::sign($body, self::$listed)));
    }

    public function testLocalCheckPassesTheExactSignatureOn()
    {
        $events = new ProtectedEventLocalEvents();
        $this->register('Event', $events);
        $body = self::body();
        $tampered = str_replace('free text', 'free  text', $body);
        $exact = self::sign($body, self::$listed);
        $legacy = self::sign(self::strip($body), self::$listed);
        $event = self::eventArray();
        $this->assertSame(
            self::$listed['fingerprint'],
            $this->model->validateAndCheckLocalProtectedEvent($body, array(), null, $event, $exact)
        );
        $this->assertFalse($this->model->validateAndCheckLocalProtectedEvent($tampered, array(), $legacy, $event, $exact));
    }

    // Senders

    public function testSignatureHeadersCarryTheSignaturesEachPeerCapabilityNeeds()
    {
        $data = self::body();
        $this->assertNotSame($data, self::strip($data));

        $both = $this->model->signatureHeaders($data, null);
        $this->assertSame(array('x-pgp-signature', 'x-pgp-signature-v2'), array_keys($both));
        $this->assertTrue(self::gpgVerifies(self::strip($data), $both['x-pgp-signature']));
        $this->assertFalse(self::gpgVerifies($data, $both['x-pgp-signature']));
        $this->assertTrue(self::gpgVerifies($data, $both['x-pgp-signature-v2']));
        $this->assertFalse(self::gpgVerifies(self::strip($data), $both['x-pgp-signature-v2']));

        $new = $this->model->signatureHeaders($data, true);
        $this->assertSame(array('x-pgp-signature-v2'), array_keys($new));
        $this->assertTrue(self::gpgVerifies($data, $new['x-pgp-signature-v2']));

        $old = $this->model->signatureHeaders($data, false);
        $this->assertSame(array('x-pgp-signature'), array_keys($old));
        $this->assertTrue(self::gpgVerifies(self::strip($data), $old['x-pgp-signature']));
        $this->assertFalse(self::gpgVerifies($data, $old['x-pgp-signature']));
    }

    private function push(array $peerInfo, array $event)
    {
        $socket = new ProtectedEventPushSocket();
        $sync = new ProtectedEventPushSync($peerInfo, $this->model, $socket);
        try {
            $sync->createEvent($event);
        } catch (ProtectedEventPushRecorded $e) {
        }
        $this->assertCount(1, $socket->posts);
        return $socket->posts[0];
    }

    public function testPushToAPeerAdvertisingSignatureV2SendsOnlyTheExactSignature()
    {
        $event = self::eventArray(array('id' => 12), false);
        $post = $this->push(array('version' => '2.5.60', 'signature_v2' => true), $event);
        $headers = $post['request']['header'];
        $this->assertArrayHasKey('x-pgp-signature-v2', $headers);
        $this->assertArrayNotHasKey('x-pgp-signature', $headers);
        $this->assertSame('application/json', $headers['Accept']);
        $this->assertSame(2, json_decode($post['data'], true)['Event']['signature_version']);
        $this->assertTrue(self::gpgVerifies($post['data'], $headers['x-pgp-signature-v2']));
        $this->assertSame(
            self::$listed['fingerprint'],
            $this->validate($post['data'], null, $headers['x-pgp-signature-v2'])
        );
    }

    public function testPushToAPeerWithoutTheFlagSendsOnlyTheLegacySignature()
    {
        $event = self::eventArray(array('id' => 12), false);
        foreach (array(array('version' => '2.5.59'), array('version' => '3.0.0', 'signature_v2' => false)) as $info) {
            $post = $this->push($info, $event);
            $headers = $post['request']['header'];
            $this->assertArrayHasKey('x-pgp-signature', $headers);
            $this->assertArrayNotHasKey('x-pgp-signature-v2', $headers);
            $this->assertSame(2, json_decode($post['data'], true)['Event']['signature_version']);
            $this->assertTrue(self::gpgVerifies(self::strip($post['data']), $headers['x-pgp-signature']));
        }
    }

    public function testPushOfAnUnprotectedEventIsNeitherSignedNorMarked()
    {
        $event = self::eventArray(array('id' => 12, 'protected' => false), false);
        $post = $this->push(array('version' => '2.5.60', 'signature_v2' => true), $event);
        $this->assertArrayNotHasKey('x-pgp-signature', $post['request']['header']);
        $this->assertArrayNotHasKey('x-pgp-signature-v2', $post['request']['header']);
        $this->assertArrayNotHasKey('signature_version', json_decode($post['data'], true)['Event']);
    }

    public function testSignedApiResponsesCarryBothSignatures()
    {
        $this->register('CryptographicKey', $this->model);
        $component = (new ReflectionClass('RestResponseComponent'))->newInstanceWithoutConstructor();
        $sign = new ReflectionMethod($component, 'sign');
        $sign->setAccessible(true);
        $body = self::body();
        $headers = $sign->invoke($component, $body);
        $this->assertSame(array('x-pgp-signature', 'x-pgp-signature-v2'), array_keys($headers));
        $this->assertTrue(self::gpgVerifies(self::strip($body), $headers['x-pgp-signature']));
        $this->assertTrue(self::gpgVerifies($body, $headers['x-pgp-signature-v2']));
    }

    // Feeds

    private function feedFetch($body, $exact = null, $legacy = null)
    {
        $this->feedDirectory = sys_get_temp_dir() . '/feed-exact-' . bin2hex(random_bytes(8));
        mkdir($this->feedDirectory, 0700);
        file_put_contents($this->feedDirectory . '/' . self::UUID . '.json', $body);
        if ($exact !== null) {
            file_put_contents($this->feedDirectory . '/' . self::UUID . '.v2.asc', $exact);
        }
        if ($legacy !== null) {
            file_put_contents($this->feedDirectory . '/' . self::UUID . '.asc', $legacy);
        }
        $events = new ProtectedEventLocalEvents();
        $events->CryptographicKey = $this->model;
        $this->register('Event', $events);
        $this->register('MispAttribute', new stdClass());
        $feed = array('Feed' => array(
            'id' => 9, 'name' => 'Example feed', 'url' => $this->feedDirectory, 'input_source' => 'local', 'rules' => '',
            'distribution' => 0, 'sharing_group_id' => 0, 'tag_id' => 0, 'tag_collection_id' => 0, 'lock_events' => 0,
        ));
        $fingerprint = false;
        try {
            (new Feed())->downloadEventFromFeed($feed, self::UUID, false, $error, $fingerprint);
        } catch (Exception $e) {
            $this->assertSame('Protected event ' . self::UUID . ' signature validation failed.', $e->getMessage());
            return false;
        }
        return $fingerprint;
    }

    public function testFeedTakesTheExactSignatureFileFirst()
    {
        $body = self::body();
        $exact = self::sign($body, self::$listed);
        $this->assertSame(self::$listed['fingerprint'], $this->feedFetch($body, $exact));
        $this->assertSame(self::$listed['fingerprint'], $this->feedFetch($body, $exact, 'not a signature'));
    }

    public function testFeedRefusesWhitespaceAddedToAnExactlySignedFile()
    {
        $body = self::body(array(), false);
        $exact = self::sign($body, self::$listed);
        $legacy = self::sign(self::strip($body), self::$listed);
        $tampered = str_replace('a comment', 'a  comment', $body);
        $this->assertFalse($this->feedFetch($tampered, $exact, $legacy));
    }

    public function testFeedFallsBackToTheLegacyFileUnderTheMarkerRule()
    {
        $marked = self::body();
        $this->assertFalse($this->feedFetch($marked, null, self::sign(self::strip($marked), self::$listed)));

        $unmarked = self::body(array(), false);
        $this->assertSame(
            self::$listed['fingerprint'],
            $this->feedFetch($unmarked, null, self::sign(self::strip($unmarked), self::$listed))
        );
        $this->assertStringContainsString('feed #9 (Example feed)', end($this->model->notices));
    }

    public function testStrictSettingRefusesTheLegacyFeedFile()
    {
        $this->model->strict = true;
        $body = self::body(array(), false);
        $this->assertFalse($this->feedFetch($body, null, self::sign(self::strip($body), self::$listed)));
    }

    // Uploads (add_misp_export)

    public function testUploadAcceptsAnExactSignature()
    {
        $body = self::body(array('Attribute' => array(array('uuid' => ' 6a1c3e48-1a2b-4c3d-8e9f-0a1b2c3d4e5f'))));
        $this->assertSame(
            self::$listed['fingerprint'],
            $this->model->validateString($body, self::sign($body, self::$listed), array('id' => 1))
        );
        $this->assertFalse(
            $this->model->validateString(str_replace('a comment', 'a  comment', $body), self::sign($body, self::$listed))
        );
    }

    public function testUploadHoldsALegacyJsonSignatureToTheProtectedEventRules()
    {
        $plain = self::body(array(), false);
        $this->assertSame(
            self::$listed['fingerprint'],
            $this->model->validateString($plain, self::sign(self::strip($plain), self::$listed), array('email' => 'u@x.test'))
        );
        $this->assertStringContainsString('user u@x.test', end($this->model->notices));

        $marked = self::body();
        $this->assertFalse($this->model->validateString($marked, self::sign(self::strip($marked), self::$listed)));

        $spaced = self::body(array('Attribute' => array(array('uuid' => ' 6a1c3e48-1a2b-4c3d-8e9f-0a1b2c3d4e5f'))), false);
        $this->assertFalse($this->model->validateString($spaced, self::sign(self::strip($spaced), self::$listed)));
    }

    public function testUploadOfXmlKeepsTheLegacySignatureUnlessStrict()
    {
        $xml = "<response>\n  <Event>\n    <uuid> " . self::UUID . "</uuid>\n"
            . "    <signature_version>2</signature_version>\n  </Event>\n</response>\n";
        $legacy = self::sign(self::strip($xml), self::$listed);
        $this->assertSame(self::$listed['fingerprint'], $this->model->validateString($xml, $legacy, null, true));
        $this->assertSame(
            self::$listed['fingerprint'],
            $this->model->validateString($xml, self::sign($xml, self::$listed), null, true)
        );
        $this->model->strict = true;
        $this->assertFalse($this->model->validateString($xml, $legacy, null, true));
        $this->assertSame(
            self::$listed['fingerprint'],
            $this->model->validateString($xml, self::sign($xml, self::$listed), null, true)
        );
    }

    public function testStrictSettingRefusesALegacyJsonUpload()
    {
        $this->model->strict = true;
        $plain = self::body(array(), false);
        $this->assertFalse($this->model->validateString($plain, self::sign(self::strip($plain), self::$listed)));
        $this->assertSame(
            self::$listed['fingerprint'],
            $this->model->validateString($plain, self::sign($plain, self::$listed))
        );
    }

    // restSearch with sign

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSignedRestSearchMarksProtectedEvents()
    {
        foreach (array(
            'TmpFileTool' => 'Lib/Tools/TmpFileTool.php',
            'JSONConverterTool' => 'Lib/Tools/JSONConverterTool.php',
            'JsonExport' => 'Lib/Export/JsonExport.php',
            'Event' => 'Model/Event.php',
        ) as $class => $file) {
            if (!class_exists($class, false)) {
                require_once __DIR__ . '/../' . $file;
            }
        }
        $model = new class extends Event {
            public function __construct()
            {
            }

            public function restSearchFilterMassage($filters, $nonRestrictive, $user)
            {
                return $filters;
            }

            public function addFiltersFromUserSettings($user, $filters)
            {
                return $filters;
            }

            public function filterEventIds($user, &$params = array(), &$result_count = 0, $complexConditions = null)
            {
                return array(1 => 1, 2 => 1);
            }

            public function clusterEventIds($exportTool, $eventIds)
            {
                return array(array_keys($eventIds));
            }

            public function fetchEvent($user, $options = array(), $useCache = false)
            {
                return array(
                    array('Event' => array('id' => 1, 'uuid' => ProtectedEventExactSignatureTest::UUID, 'protected' => true)),
                    array('Event' => array('id' => 2, 'uuid' => '7f1e3d9a-5c2b-4e8f-a1d3-6b9c0e2f4a87', 'protected' => false)),
                );
            }
        };
        $search = function ($filters) use ($model) {
            $result = json_decode($model->restSearch(array('id' => 1), 'json', $filters)->intoString(), true);
            return array_map(function ($event) {
                return array_key_exists('signature_version', $event['Event']) ? $event['Event']['signature_version'] : null;
            }, $result['response']);
        };
        $this->assertSame(array(2, null), $search(array('sign' => 1)));
        $this->assertSame(array(null, null), $search(array()));
    }
}

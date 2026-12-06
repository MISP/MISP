<?php
/**
 * Pure unit tests for the opt-in Feed.settings.stream_large_events path
 * (MISP/MISP#11317): no CakePHP bootstrap, DB or network. A real CurlClient
 * is loaded (its download()/get() are overridden below to avoid a real
 * HTTP call), behind minimal HttpSocket/HttpSocketResponse stubs so the
 * type hints in Feed.php resolve.
 */
require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

/**
 * Every test method runs in its own fresh process (@runInSeparateProcess):
 * this file's stubs for App/AppModel/Configure/ClassRegistry/HttpSocket/
 * HttpSocketResponse are defined lazily, by this function, instead of at
 * file top-level. Other test files (e.g. LinOTPAuthenticateTlsTest) define
 * their own, differently-shaped stubs under the same names - if these were
 * defined at file top-level instead, PHPUnit's own test discovery (which
 * requires every *Test.php file up front, in the same process, before
 * running anything) would make whichever file sorts first alphabetically
 * win the class_exists() race for the entire run, silently breaking the
 * other file's tests. Deferring the definitions into a function that only
 * runs inside this test's own isolated process avoids that. A plain
 * function, not a method: PHP does not allow a class declaration nested
 * inside a method body.
 */
function feed_stream_large_events_test_bootstrap(): void
{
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
            public $data = [];
            public $validationErrors = [];
            public function find($type = 'first', $options = [])
            {
                return [];
            }
            public function beforeValidate($options = [])
            {
                return true;
            }
            public function checkMISPVersion()
            {
                return ['1', '2', '3'];
            }
            public function checkMIPSCommit()
            {
                return null;
            }
            public function invalidate($field, $message)
            {
                $this->validationErrors[$field] = $message;
            }
        }
    }
    if (!class_exists('Configure', false)) {
        class Configure
        {
            private static $values = [];
            public static function read($key)
            {
                return self::$values[$key] ?? null;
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
            public static $instances = [];
            public static function init($name)
            {
                return self::$instances[$name] ?? null;
            }
        }
    }
    if (!class_exists('NotFoundException', false)) {
        class NotFoundException extends RuntimeException
        {
        }
    }
    if (!class_exists('Validation', false)) {
        class Validation
        {
            public static function uuid($value)
            {
                return (bool)preg_match('/^[0-9a-f-]{36}$/i', $value);
            }
        }
    }
    if (!function_exists('__')) {
        function __($text, ...$args)
        {
            return $args ? vsprintf($text, $args) : $text;
        }
    }

    // Minimal stand-ins for the two CakePHP core classes HttpSocketExtended
    // and CurlClient really extend/use, so the real files below load
    // unchanged and `HttpSocket $x` / `CurlClient $x` type hints in
    // Feed.php are satisfied by real instances - only the actual network
    // call is faked, in FakeStreamingCurlClient below.
    if (!class_exists('HttpSocketResponse', false)) {
        class HttpSocketResponse
        {
            public $code;
            public $body = '';
            public $headers = [];
            public function isRedirect()
            {
                return $this->code >= 300 && $this->code < 400;
            }
            public function getHeader($name)
            {
                foreach ($this->headers as $k => $v) {
                    if (strcasecmp((string)$k, $name) === 0) {
                        return $v;
                    }
                }
                return null;
            }
        }
    }
    if (!class_exists('HttpSocket', false)) {
        class HttpSocket
        {
            public function __construct($params = [])
            {
            }
        }
    }

    if (!class_exists('JsonTool', false)) {
        require_once __DIR__ . '/../Lib/Tools/JsonTool.php';
    }
    if (!class_exists('FileAccessTool', false)) {
        require_once __DIR__ . '/../Lib/Tools/FileAccessTool.php';
    }
    if (!class_exists('HttpSocketExtended', false)) {
        require_once __DIR__ . '/../Lib/Tools/HttpSocketExtended.php';
    }
    if (!class_exists('CurlClient', false)) {
        require_once __DIR__ . '/../Lib/Tools/CurlClient.php';
    }
    if (!class_exists('Feed', false)) {
        require_once __DIR__ . '/../Model/Feed.php';
    }
    if (!class_exists('FakeStreamingCurlClient', false)) {
        /**
         * Stands in for the curl extension during a test: download()
         * copies a local fixture to the destination instead of making a
         * real HTTP request, get() returns a fixed body. Both record
         * what they were asked to fetch.
         */
        class FakeStreamingCurlClient extends CurlClient
        {
            public $fixturePath;
            public $responseCode = 200;
            public $responseHeaders = [];
            public $getBody = '';
            public $downloadCalls = [];
            public $getCalls = [];

            public function __construct()
            {
                // Deliberately skips CurlClient::__construct(): nothing
                // it sets up (curl option defaults) is used once
                // download()/get() are faked.
            }

            public function download($uri, $destination, array $request = [])
            {
                $this->downloadCalls[] = $uri;
                if ($this->responseCode === 200 && $this->fixturePath !== null) {
                    copy($this->fixturePath, $destination);
                } else {
                    FileAccessTool::writeToFile($destination, '');
                }
                $response = new HttpSocketResponseExtended();
                $response->code = $this->responseCode;
                $response->headers = $this->responseHeaders;
                $response->body = '';
                return $response;
            }

            public function get($uri = null, $query = [], $request = [])
            {
                $this->getCalls[] = $uri;
                $response = new HttpSocketResponseExtended();
                $response->code = $this->responseCode;
                $response->headers = $this->responseHeaders;
                $response->body = $this->getBody;
                return $response;
            }
        }
    }

    // Stand-ins for the piece of the Event model that protected-event
    // signature verification reaches for: ClassRegistry::init('Event') and
    // its CryptographicKey sub-model.
    if (!class_exists('FakeCryptographicKey', false)) {
        class FakeCryptographicKey
        {
            public $calls = [];
            public $fingerprintToReturn = 'FINGERPRINT123';
            public function validateAndCheckLocalProtectedEvent($rawData, $arg2, $sig, $data)
            {
                $this->calls[] = ['rawData' => $rawData, 'sig' => $sig];
                return $this->fingerprintToReturn;
            }
        }
    }
    if (!class_exists('FakeEventModel', false)) {
        class FakeEventModel
        {
            /** @var FakeCryptographicKey */
            public $CryptographicKey;
            public function __construct()
            {
                $this->CryptographicKey = new FakeCryptographicKey();
            }
        }
    }
}

class FeedStreamLargeEventsTest extends TestCase
{
    /** @var string|null */
    private $tmpFixture;

    protected function setUp(): void
    {
        feed_stream_large_events_test_bootstrap();
    }

    protected function tearDown(): void
    {
        if ($this->tmpFixture !== null && file_exists($this->tmpFixture)) {
            unlink($this->tmpFixture);
        }
        $this->tmpFixture = null;
    }

    private function callPrivate(object $object, string $method, array $args)
    {
        $ref = new ReflectionMethod($object, $method);
        $ref->setAccessible(true);
        return $ref->invokeArgs($object, $args);
    }

    private function feedFixture(array $overrides = []): array
    {
        return array_replace_recursive([
            'Feed' => [
                'url' => 'https://feed.example/events',
                'headers' => null,
                'settings' => ['stream_large_events' => true],
            ],
        ], $overrides);
    }

    private function writeEventFixture(array $event): string
    {
        $path = tempnam(sys_get_temp_dir(), 'feed_fixture_');
        file_put_contents($path, json_encode($event));
        $this->tmpFixture = $path;
        return $path;
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testStreamLargeEventsReadsSettingFromFeedArray(): void
    {
        $feed = new Feed();
        $this->assertTrue($this->callPrivate($feed, 'streamLargeEvents', [$this->feedFixture()]));
        $this->assertFalse($this->callPrivate($feed, 'streamLargeEvents', [
            ['Feed' => ['url' => 'https://feed.example/events', 'headers' => null, 'settings' => []]],
        ]));
        $this->assertFalse($this->callPrivate($feed, 'streamLargeEvents', [
            ['Feed' => ['url' => 'https://feed.example/events', 'headers' => null, 'settings' => null]],
        ]));
    }

    /**
     * The regression this guards: JsonMachine's default decoder yields JSON
     * objects as stdClass. Without ExtJsonDecoder(true), every Attribute and
     * Object in the streamed event comes back as stdClass instead of a plain
     * array, and __prepareEvent()/Event::_add() (which index into them with
     * []) fail with "Cannot use object of type stdClass as array".
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testDownloadAndParseEventFromFeedStreamingProducesPlainArraysNotStdClass(): void
    {
        $uuid = '11111111-2222-3333-4444-555555555555';
        $fixture = $this->writeEventFixture([
            'Event' => [
                'uuid' => $uuid,
                'info' => 'Large feed event',
                'protected' => false,
                'Attribute' => [
                    ['uuid' => 'aaaaaaaa-0000-0000-0000-000000000001', 'type' => 'ip-src', 'value' => '1.2.3.4'],
                    ['uuid' => 'aaaaaaaa-0000-0000-0000-000000000002', 'type' => 'ip-src', 'value' => '5.6.7.8'],
                ],
                'Object' => [
                    [
                        'uuid' => 'bbbbbbbb-0000-0000-0000-000000000001',
                        'name' => 'file',
                        'Attribute' => [
                            ['uuid' => 'cccccccc-0000-0000-0000-000000000001', 'type' => 'filename', 'value' => 'evil.exe'],
                        ],
                    ],
                ],
            ],
        ]);

        $client = new FakeStreamingCurlClient();
        $client->fixturePath = $fixture;

        $feed = new Feed();
        $error = null;
        $fingerprint = false;
        $data = $this->callPrivate($feed, 'downloadAndParseEventFromFeedStreaming', [
            $this->feedFixture(),
            $uuid,
            $client,
            false,
            &$error,
            &$fingerprint,
        ]);

        $this->assertSame([$this->feedFixture()['Feed']['url'] . '/' . $uuid . '.json'], $client->downloadCalls);
        $this->assertSame($uuid, $data['Event']['uuid']);
        $this->assertIsArray($data['Event']['Attribute']);
        $this->assertIsArray($data['Event']['Attribute'][0], 'Attribute item must be a plain array, not stdClass');
        $this->assertSame('1.2.3.4', $data['Event']['Attribute'][0]['value']);
        $this->assertIsArray($data['Event']['Object'][0], 'Object item must be a plain array, not stdClass');
        $this->assertIsArray(
            $data['Event']['Object'][0]['Attribute'][0],
            'Nested Object.Attribute item must be a plain array, not stdClass'
        );
        $this->assertSame('evil.exe', $data['Event']['Object'][0]['Attribute'][0]['value']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testDownloadFeedResourceToFileRejectsZipContentType(): void
    {
        $client = new FakeStreamingCurlClient();
        $client->responseHeaders = ['Content-Type' => 'application/zip'];

        $feed = new Feed();
        $this->expectException(Exception::class);
        $this->expectExceptionMessageMatches('/ZIP-compressed/');
        $this->callPrivate($feed, 'downloadFeedResourceToFile', [
            $this->feedFixture(),
            'https://feed.example/events/some-uuid.json',
            $client,
        ]);
    }

    /**
     * A protected event's signature can only be checked against its full raw
     * body, so the streaming path falls back to reading the already-
     * downloaded temp file whole for this one case - this guards that the
     * fallback actually runs (fetches the .asc signature, verifies against
     * the exact raw bytes, and carries the resulting fingerprint back out),
     * not that it was skipped for being too hard to wire up.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testDownloadAndParseEventFromFeedStreamingVerifiesProtectedEventSignature(): void
    {
        $uuid = '22222222-3333-4444-5555-666666666666';
        $event = [
            'Event' => [
                'uuid' => $uuid,
                'info' => 'Protected event',
                'protected' => true,
                'Attribute' => [],
                'Object' => [],
            ],
        ];
        $fixture = $this->writeEventFixture($event);
        $rawJson = file_get_contents($fixture);

        $client = new FakeStreamingCurlClient();
        $client->fixturePath = $fixture;
        $client->getBody = '-----BEGIN PGP SIGNATURE-----fake-----END PGP SIGNATURE-----';

        ClassRegistry::$instances['Event'] = new FakeEventModel();

        $feed = new Feed();
        $error = null;
        $fingerprint = false;
        $data = $this->callPrivate($feed, 'downloadAndParseEventFromFeedStreaming', [
            $this->feedFixture(),
            $uuid,
            $client,
            false,
            &$error,
            &$fingerprint,
        ]);

        $this->assertSame($uuid, $data['Event']['uuid']);
        $this->assertSame('FINGERPRINT123', $fingerprint);
        $this->assertSame(
            [$this->feedFixture()['Feed']['url'] . '/' . $uuid . '.asc'],
            $client->getCalls,
            'the .asc signature must be fetched for a protected event'
        );
        $cryptoCalls = ClassRegistry::$instances['Event']->CryptographicKey->calls;
        $this->assertCount(1, $cryptoCalls);
        $this->assertSame($rawJson, $cryptoCalls[0]['rawData'], 'must verify against the exact raw bytes, not the decoded array');
        $this->assertSame($client->getBody, $cryptoCalls[0]['sig']);
    }
}

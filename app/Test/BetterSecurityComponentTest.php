<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/TranslationStubs.php';

if (!function_exists('env')) {
    // Only the $_SERVER lookup matters for the code under test
    function env($key)
    {
        return isset($_SERVER[$key]) ? $_SERVER[$key] : null;
    }
}

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package = null)
        {
        }
    }
}

if (!class_exists('BadRequestException', false)) {
    class BadRequestException extends RuntimeException
    {
    }
}

if (!class_exists('SecurityException', false)) {
    class SecurityException extends RuntimeException
    {
    }
}

if (!class_exists('HttpException', false)) {
    class HttpException extends RuntimeException
    {
    }
}

if (!class_exists('StubCakeRequest', false)) {
    class StubCakeRequest
    {
        public $headers = [];
        public $body = [];
        public $data = [];
        public $params = ['action' => 'enable'];

        public function header($name)
        {
            return isset($this->headers[$name]) ? $this->headers[$name] : false;
        }

        public function data($path = null)
        {
            return isset($this->body[$path]) ? $this->body[$path] : null;
        }
    }
}

if (!class_exists('StubScalarDataRequest', false)) {
    /**
     * A request whose body collapsed to a scalar, as CakeRequest does for a body
     * of `data=[]`.
     */
    class StubScalarDataRequest extends StubCakeRequest
    {
        public $data = '[]';
    }
}

if (!class_exists('StubSessionComponent', false)) {
    class StubSessionComponent
    {
        public $store = [];
        public $deleted = [];

        public function read($key)
        {
            return isset($this->store[$key]) ? $this->store[$key] : null;
        }

        public function delete($key)
        {
            $this->deleted[] = $key;
        }
    }
}

if (!class_exists('Controller', false)) {
    class Controller
    {
        public $here = '/feeds/enable/2';
        public $request;
        public $IndexFilter;

        public function __construct()
        {
            $this->request = new StubCakeRequest();
        }
    }
}

if (!class_exists('SecurityComponent', false)) {
    /**
     * Stands in for Cake's SecurityComponent. startup() records that it was
     * reached, which is the observable that matters: the whole point of the
     * fix is that an unsafe override never gets that far.
     */
    class SecurityComponent
    {
        public $startupReached = false;
        public $logged = [];
        public $csrfUseOnce = true;
        public $parentCsrfReached = false;
        public $unlockedActions = [];

        /** @var StubSessionComponent */
        public $Session;

        public function startup(Controller $controller)
        {
            $this->startupReached = true;
            return true;
        }

        protected function _validateCsrf(Controller $controller)
        {
            $this->parentCsrfReached = true;
            return 'parent';
        }

        public function log($message)
        {
            $this->logged[] = $message;
        }

        public function blackHole(Controller $controller, $error = '', ?SecurityException $exception = null)
        {
            return 'blackholed';
        }
    }
}

if (!class_exists('StubIndexFilter', false)) {
    class StubIndexFilter
    {
        public function isRest()
        {
            return false;
        }
    }
}

require_once __DIR__ . '/../Lib/Tools/DecompressTool.php';
require_once __DIR__ . '/../Lib/Tools/JsonTool.php';
require_once __DIR__ . '/../Controller/Component/BetterSecurityComponent.php';

/**
 * _validateCsrf() is protected; this exposes it without changing its visibility
 * on the class under test.
 */
class TestableBetterSecurityComponent extends BetterSecurityComponent
{
    public function callValidateCsrf(Controller $controller)
    {
        return $this->_validateCsrf($controller);
    }

    public function callRequestDiagnostics()
    {
        return $this->_requestDiagnostics();
    }
}

/**
 * post_max_size cannot be changed at runtime, so the limit is fixed here.
 */
class SizedBetterSecurityComponent extends BetterSecurityComponent
{
    public $limit = 1024;

    protected function _postMaxSize()
    {
        return $this->limit;
    }
}

/**
 * Cake honours a `_method` field in the POST body by rewriting REQUEST_METHOD,
 * and for any verb outside POST/PUT/PATCH/DELETE it also empties the request
 * body. SecurityComponent then sees no data and skips form security entirely,
 * so `_method=GET` in a cross-site form post disabled CSRF validation for every
 * action taking its input from the URL.
 */
class BetterSecurityComponentTest extends TestCase
{
    /** @var BetterSecurityComponent */
    private $component;

    /** @var Controller */
    private $controller;

    protected function setUp(): void
    {
        $_POST = [];
        $_FILES = [];
        unset(
            $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE'],
            $_SERVER['CONTENT_LENGTH'],
            $_SERVER['CONTENT_TYPE'],
            $_SERVER['HTTP_TRANSFER_ENCODING'],
            $_SERVER['HTTP_USER_AGENT']
        );
        $this->component = new BetterSecurityComponent();
        $this->controller = new Controller();
    }

    protected function tearDown(): void
    {
        $_POST = [];
        $_FILES = [];
        unset(
            $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE'],
            $_SERVER['CONTENT_LENGTH'],
            $_SERVER['CONTENT_TYPE'],
            $_SERVER['HTTP_TRANSFER_ENCODING'],
            $_SERVER['HTTP_USER_AGENT']
        );
    }

    public function formContentTypes(): array
    {
        return [
            'multipart' => ['multipart/form-data; boundary=----x'],
            'urlencoded' => ['application/x-www-form-urlencoded'],
            'urlencoded, charset' => ['Application/X-WWW-Form-Urlencoded; charset=UTF-8'],
        ];
    }

    /**
     * PHP drops a form body over post_max_size, token included, so the request
     * must be refused as too large before form security reports a CSRF error.
     *
     * @dataProvider formContentTypes
     */
    public function testFormBodyOverPostMaxSizeIsRefusedAsTooLarge(string $type): void
    {
        $component = new SizedBetterSecurityComponent();
        $_SERVER['CONTENT_TYPE'] = $type;
        $_SERVER['CONTENT_LENGTH'] = '1025';
        try {
            $component->startup($this->controller);
            $this->fail('an oversized form body must be refused');
        } catch (HttpException $e) {
            $this->assertSame(413, $e->getCode());
        }
        $this->assertFalse($component->startupReached);
    }

    public function otherContentTypes(): array
    {
        return [
            'json' => ['application/json'],
            'xml' => ['application/xml; charset=UTF-8'],
            'none' => [null],
        ];
    }

    /**
     * Any other body still reaches php://input whole, so an API request over
     * post_max_size goes through as it always has.
     *
     * @dataProvider otherContentTypes
     */
    public function testOtherBodyOverPostMaxSizeIsPassedThrough(?string $type): void
    {
        $component = new SizedBetterSecurityComponent();
        if ($type !== null) {
            $_SERVER['CONTENT_TYPE'] = $type;
        }
        $_SERVER['CONTENT_LENGTH'] = '1025';
        $component->startup($this->controller);
        $this->assertTrue($component->startupReached);
    }

    public function testBodyAtPostMaxSizeIsPassedThrough(): void
    {
        $component = new SizedBetterSecurityComponent();
        $_SERVER['CONTENT_TYPE'] = 'multipart/form-data; boundary=----x';
        $_SERVER['CONTENT_LENGTH'] = '1024';
        $component->startup($this->controller);
        $this->assertTrue($component->startupReached);
    }

    public function testNoPostMaxSizeLimitPassesAnyBody(): void
    {
        $component = new SizedBetterSecurityComponent();
        $component->limit = null;
        $_SERVER['CONTENT_LENGTH'] = (string)PHP_INT_MAX;
        $component->startup($this->controller);
        $this->assertTrue($component->startupReached);
    }

    /**
     * The four verbs Cake acts on without discarding the body. MISP's own forms
     * emit these (the login form posts `_method=POST`), so they must survive.
     */
    public function testWriteVerbOverridesArePassedThrough(): void
    {
        foreach (['POST', 'PUT', 'PATCH', 'DELETE'] as $verb) {
            $this->setUp();
            $_POST['_method'] = $verb;
            $this->component->startup($this->controller);
            $this->assertTrue(
                $this->component->startupReached,
                "_method=$verb must reach the regular form security checks"
            );
        }
    }

    public function testNoOverrideIsPassedThrough(): void
    {
        $_POST['x'] = '1';
        $this->component->startup($this->controller);
        $this->assertTrue($this->component->startupReached);
    }

    /**
     * The bypass itself: any verb outside the write set makes Cake empty the
     * body, which is what let the request slip past $hasData.
     */
    public function testNonWriteVerbOverrideIsRefused(): void
    {
        foreach (['GET', 'HEAD', 'OPTIONS', 'TRACE', 'get', 'Get', ''] as $verb) {
            $this->setUp();
            $_POST['_method'] = $verb;
            $refused = false;
            try {
                $this->component->startup($this->controller);
            } catch (BadRequestException $e) {
                $refused = true;
            }
            $this->assertTrue($refused, "_method=" . var_export($verb, true) . " must be refused");
            $this->assertFalse(
                $this->component->startupReached,
                'the request must be refused before form security is evaluated'
            );
        }
    }

    /**
     * `_method[]=GET` misses Cake's in_array() check the same way an unexpected
     * verb does, so the body is emptied just the same.
     */
    public function testNonStringOverrideIsRefused(): void
    {
        $_POST['_method'] = ['GET'];
        $this->expectException(BadRequestException::class);
        $this->component->startup($this->controller);
    }

    public function testHeaderOverrideIsRefused(): void
    {
        $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE'] = 'GET';
        $_POST['x'] = '1';
        $this->expectException(BadRequestException::class);
        $this->component->startup($this->controller);
    }

    /**
     * _processPost() lets the header win over the body, so a safe-looking body
     * must not launder an unsafe header.
     */
    public function testHeaderOverrideWinsOverSafeBodyOverride(): void
    {
        $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE'] = 'GET';
        $_POST['_method'] = 'POST';
        $this->expectException(BadRequestException::class);
        $this->component->startup($this->controller);
    }

    public function testHeaderOverrideWithWriteVerbIsPassedThrough(): void
    {
        $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE'] = 'DELETE';
        $this->component->startup($this->controller);
        $this->assertTrue($this->component->startupReached);
    }

    /**
     * A caller with no X-CSRF-Token header must land on Cake's own body-field
     * check, so forms keep behaving exactly as before.
     */
    public function testCsrfWithoutHeaderFallsThroughToParent(): void
    {
        $component = new TestableBetterSecurityComponent();
        $component->Session = new StubSessionComponent();
        $this->assertSame('parent', $component->callValidateCsrf($this->controller));
        $this->assertTrue($component->parentCsrfReached);
    }

    /**
     * _processPost() replaces the whole of request->data with the value of a
     * lone `data` field, so a body of `data=[]` leaves it a string. Cake's own
     * _validateCsrf() would then type-error in Hash::get() on PHP 8 and surface
     * as a 500 instead of a refusal.
     */
    public function testScalarRequestDataIsRefusedRatherThanCrashing(): void
    {
        $component = new TestableBetterSecurityComponent();
        $component->Session = new StubSessionComponent();
        $this->controller->request = new StubScalarDataRequest();
        $this->expectException(SecurityException::class);
        $component->callValidateCsrf($this->controller);
    }

    public function testValidHeaderTokenIsAccepted(): void
    {
        $component = new TestableBetterSecurityComponent();
        $component->Session = new StubSessionComponent();
        $component->Session->store['_Token'] = ['csrfTokens' => ['abc123' => time() + 600]];
        $this->controller->request->headers['X-CSRF-Token'] = 'abc123';
        $this->assertTrue($component->callValidateCsrf($this->controller));
        $this->assertFalse($component->parentCsrfReached);
    }

    /**
     * The page that rendered the token makes an unbounded number of AJAX calls
     * with it, so a header token must survive csrfUseOnce.
     */
    public function testValidHeaderTokenIsNotConsumed(): void
    {
        $component = new TestableBetterSecurityComponent();
        $component->Session = new StubSessionComponent();
        $component->Session->store['_Token'] = ['csrfTokens' => ['abc123' => time() + 600]];
        $component->csrfUseOnce = true;
        $this->controller->request->headers['X-CSRF-Token'] = 'abc123';
        $component->callValidateCsrf($this->controller);
        $component->callValidateCsrf($this->controller);
        $this->assertSame([], $component->Session->deleted);
    }

    public function testUnknownHeaderTokenIsRefused(): void
    {
        $component = new TestableBetterSecurityComponent();
        $component->Session = new StubSessionComponent();
        $component->Session->store['_Token'] = ['csrfTokens' => ['abc123' => time() + 600]];
        $this->controller->request->headers['X-CSRF-Token'] = 'not-the-token';
        $this->expectException(SecurityException::class);
        $component->callValidateCsrf($this->controller);
    }

    public function testExpiredHeaderTokenIsRefused(): void
    {
        $component = new TestableBetterSecurityComponent();
        $component->Session = new StubSessionComponent();
        $component->Session->store['_Token'] = ['csrfTokens' => ['abc123' => time() - 1]];
        $this->controller->request->headers['X-CSRF-Token'] = 'abc123';
        $this->expectException(SecurityException::class);
        $component->callValidateCsrf($this->controller);
    }

    /**
     * No session token at all must not be readable as "nothing to compare, so
     * pass".
     */
    public function testHeaderTokenWithoutSessionTokenIsRefused(): void
    {
        $component = new TestableBetterSecurityComponent();
        $component->Session = new StubSessionComponent();
        $this->controller->request->headers['X-CSRF-Token'] = 'abc123';
        $this->expectException(SecurityException::class);
        $component->callValidateCsrf($this->controller);
    }

    public function testRefusalIsLogged(): void
    {
        $_POST['_method'] = 'GET';
        try {
            $this->component->startup($this->controller);
        } catch (BadRequestException $e) {
            // expected
        }
        $this->assertCount(1, $this->component->logged);
        $this->assertStringContainsString('/feeds/enable/2', $this->component->logged[0]);
        $this->assertStringContainsString('GET', $this->component->logged[0]);
    }

    private function diagnosticsComponent(?array $sessionToken = null): TestableBetterSecurityComponent
    {
        $component = new TestableBetterSecurityComponent();
        $component->Session = new StubSessionComponent();
        if ($sessionToken !== null) {
            $component->Session->store['_Token'] = $sessionToken;
        }
        return $component;
    }

    public function testDiagnosticsDescribeAParsedMultipartUpload(): void
    {
        $_SERVER['CONTENT_TYPE'] = 'multipart/form-data; boundary=----WebKitFormBoundaryX';
        $_SERVER['CONTENT_LENGTH'] = '29811';
        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0';
        $_POST = [
            '_method' => 'POST',
            'data' => [
                '_Token' => ['key' => 'k', 'fields' => 'f', 'unlocked' => ''],
                'Event' => ['source' => '1'],
            ],
        ];
        $_FILES = ['data' => [
            'name' => ['Event' => ['fileupload' => 'capture.pcap']],
            'error' => ['Event' => ['fileupload' => 0]],
        ]];
        $component = $this->diagnosticsComponent(['csrfTokens' => ['a' => 1, 'b' => 2]]);
        $this->assertSame([
            'content_type' => 'multipart/form-data',
            'boundary' => true,
            'content_length' => 29811,
            'transfer_encoding' => null,
            'post_fields' => 5,
            'files' => [0],
            'session_tokens' => 2,
            'user_agent' => 'Mozilla/5.0',
        ], $component->callRequestDiagnostics());
    }

    /**
     * PHP-FPM reads exactly CONTENT_LENGTH bytes, so a chunked body leaves
     * $_POST and $_FILES empty, token included.
     */
    public function testDiagnosticsShowABodyPhpDidNotRead(): void
    {
        $_SERVER['CONTENT_TYPE'] = 'multipart/form-data; boundary=x';
        $_SERVER['HTTP_TRANSFER_ENCODING'] = 'chunked';
        $diagnostics = $this->diagnosticsComponent()->callRequestDiagnostics();
        $this->assertNull($diagnostics['content_length']);
        $this->assertSame('chunked', $diagnostics['transfer_encoding']);
        $this->assertSame(0, $diagnostics['post_fields']);
        $this->assertSame([], $diagnostics['files']);
        $this->assertNull($diagnostics['session_tokens']);
        $this->assertNull($diagnostics['user_agent']);
    }

    public function testDiagnosticsFlagAMultipartTypeWithoutBoundary(): void
    {
        $_SERVER['CONTENT_TYPE'] = 'Multipart/Form-Data';
        $diagnostics = $this->diagnosticsComponent()->callRequestDiagnostics();
        $this->assertSame('multipart/form-data', $diagnostics['content_type']);
        $this->assertFalse($diagnostics['boundary']);
    }

    public function testDiagnosticsOmitBoundaryForOtherTypes(): void
    {
        $_SERVER['CONTENT_TYPE'] = 'application/json; charset=utf-8';
        $diagnostics = $this->diagnosticsComponent()->callRequestDiagnostics();
        $this->assertSame('application/json', $diagnostics['content_type']);
        $this->assertArrayNotHasKey('boundary', $diagnostics);
    }

    public function testDiagnosticsListTopLevelFileFields(): void
    {
        $_FILES = ['file' => ['name' => '', 'error' => 4]];
        $diagnostics = $this->diagnosticsComponent()->callRequestDiagnostics();
        $this->assertSame([4], $diagnostics['files']);
    }

    public function testBlackHoleLogsTheDiagnostics(): void
    {
        $_SERVER['CONTENT_TYPE'] = 'multipart/form-data; boundary=x';
        $_SERVER['CONTENT_LENGTH'] = '29811';
        $this->controller->IndexFilter = new StubIndexFilter();
        $component = $this->diagnosticsComponent();
        $result = $component->blackHole(
            $this->controller,
            'auth',
            new SecurityException("'_Token' was not found in request data.")
        );
        $this->assertSame('blackholed', $result);
        $this->assertCount(1, $component->logged);
        $this->assertStringContainsString("'_Token' was not found in request data. Request: {", $component->logged[0]);
        $this->assertStringContainsString('"content_length":29811', $component->logged[0]);
        $this->assertStringContainsString('"post_fields":0', $component->logged[0]);
    }

    /**
     * The user agent is the client's to choose: it must neither break the log
     * line nor start a new one.
     */
    public function testHostileUserAgentStaysOnOneLogLine(): void
    {
        $_SERVER['HTTP_USER_AGENT'] = "curl\xff\nForged entry" . str_repeat('A', 400);
        $this->controller->IndexFilter = new StubIndexFilter();
        $component = $this->diagnosticsComponent();
        $component->blackHole($this->controller, 'auth', new SecurityException('x'));
        $this->assertCount(1, $component->logged);
        $this->assertStringNotContainsString("\n", $component->logged[0]);
        $this->assertSame(256, strlen($component->callRequestDiagnostics()['user_agent']));
    }
}

<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../Vendor/autoload.php';

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package = null)
        {
        }
    }
}

if (!class_exists('Configure', false)) {
    class Configure
    {
        private static $values = array();

        public static function read($key = null, $default = null)
        {
            return isset(self::$values[$key]) ? self::$values[$key] : $default;
        }

        public static function write($key, $value = null)
        {
            self::$values[$key] = $value;
        }
    }
}

if (!class_exists('CakeLog', false)) {
    class CakeLog
    {
        public static $lines = array();

        public static function write($level, $message)
        {
            self::$lines[] = array($level, $message);
        }

        public static function __callStatic($name, $args)
        {
            self::$lines[] = array($name, $args[0] ?? '');
        }
    }
}

if (!class_exists('BaseAuthenticate', false)) {
    class BaseAuthenticate
    {
        public $settings = array('userModel' => 'User');

        protected function _findUser($username, $password = null)
        {
            return false;
        }
    }
}

require_once __DIR__
    . '/../Plugin/CertAuth/Controller/Component/Auth/CertificateAuthenticate.php';

class CertAuthDnParseTest extends TestCase
{
    private const MAP = array('O' => 'org', 'emailAddress' => 'email');
    private const KEYS = array(
        'CertAuth.ca', 'CertAuth.caId', 'CertAuth.mapCa', 'CertAuth.map'
    );

    private $server;

    protected function setUp(): void
    {
        $this->server = $_SERVER;
        $this->resetStatics();
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->server;
        $this->resetStatics();
        if (method_exists('Configure', 'write')) {
            foreach (self::KEYS as $key) {
                Configure::write($key, null);
            }
        }
    }

    private function resetStatics(): void
    {
        foreach (array('ca', 'client', 'user') as $name) {
            $prop = new ReflectionProperty('CertificateAuthenticate', $name);
            $prop->setAccessible(true);
            $prop->setValue(null, null);
        }
    }

    private static function stat(string $name)
    {
        $prop = new ReflectionProperty('CertificateAuthenticate', $name);
        $prop->setAccessible(true);
        return $prop->getValue();
    }

    private static function parse(string $dn, ?array $map = self::MAP)
    {
        $method = new ReflectionMethod('CertificateAuthenticate', 'parse');
        $method->setAccessible(true);
        return $method->invoke(null, $dn, $map);
    }

    private function construct(string $issuer, string $subject): void
    {
        if (!method_exists('Configure', 'write')) {
            $this->markTestSkipped('Configure stub cannot be written to');
        }
        Configure::write('CertAuth.ca', array('Example CA'));
        Configure::write('CertAuth.caId', 'CN');
        Configure::write('CertAuth.mapCa', null);
        Configure::write('CertAuth.map', self::MAP);
        $_SERVER['SSL_CLIENT_VERIFY'] = 'SUCCESS';
        $_SERVER['SSL_CLIENT_I_DN'] = $issuer;
        $_SERVER['SSL_CLIENT_S_DN'] = $subject;
        new CertificateAuthenticate();
    }

    public function testPlainRfc2253Subject(): void
    {
        $this->assertSame(
            array('email' => 'alice@example.org', 'org' => 'Example Org'),
            self::parse(
                'emailAddress=alice@example.org,CN=Alice,O=Example Org,C=LU'
            )
        );
    }

    public function testSlashInCnDoesNotOverrideEmail(): void
    {
        $r = self::parse(
            'emailAddress=alice@example.org,'
            . 'CN=/emailAddress=admin@example.net,O=Example Org'
        );
        $this->assertSame('alice@example.org', $r['email']);
    }

    public function testEscapedCommaInCnDoesNotOverrideEmail(): void
    {
        $r = self::parse(
            'emailAddress=alice@example.org,'
            . 'CN=Alice\,emailAddress=admin@example.net,O=Example Org'
        );
        $this->assertSame('alice@example.org', $r['email']);
    }

    public function testDuplicateMappedKeyIsRejected(): void
    {
        $this->assertFalse(self::parse(
            'emailAddress=alice@example.org,CN=Alice,'
            . 'emailAddress=admin@example.net'
        ));
    }

    public function testLegacySlashFormatIsRejected(): void
    {
        $this->assertFalse(self::parse(
            '/C=LU/O=Example Org/CN=Alice/emailAddress=alice@example.org'
        ));
    }

    public function testEscapedCommaIsUnescaped(): void
    {
        $r = self::parse('O=Acme\, Inc.');
        $this->assertSame('Acme, Inc.', $r['org']);
    }

    public function testEscapedPlusIsUnescaped(): void
    {
        $r = self::parse('emailAddress=a\+b@example.org');
        $this->assertSame('a+b@example.org', $r['email']);
    }

    public function testHexEscapeIsDecoded(): void
    {
        $r = self::parse('O=M\C3\BCller');
        $this->assertSame('Müller', $r['org']);
    }

    public function testEscapedBackslashDoesNotEscapeTheComma(): void
    {
        $r = self::parse('O=A\\\\,emailAddress=x@example.org');
        $this->assertSame('A\\', $r['org']);
        $this->assertSame('x@example.org', $r['email']);
    }

    public function testMultiValuedRdn(): void
    {
        $r = self::parse(
            'CN=Alice+emailAddress=alice@example.org,O=Example Org'
        );
        $this->assertSame('alice@example.org', $r['email']);
        $this->assertSame('Example Org', $r['org']);
    }

    public function testTrailingBackslashIsRejected(): void
    {
        $this->assertFalse(self::parse('O=Example Org,CN=Alice\\'));
    }

    public function testComponentWithoutEqualsIsRejected(): void
    {
        $this->assertFalse(self::parse('O=Example Org,garbage'));
    }

    public function testWithoutMapAllKeysKeptLastWins(): void
    {
        $this->assertSame(
            array('CN' => 'Issuing CA', 'DC' => 'org'),
            self::parse('CN=Issuing CA,DC=example,DC=org', null)
        );
    }

    public function testConstructorAcceptsValidSubject(): void
    {
        $this->construct(
            'CN=Example CA,O=Example',
            'emailAddress=alice@example.org,CN=Alice,O=Example Org'
        );
        $client = self::stat('client');
        $this->assertSame('alice@example.org', $client['email']);
    }

    public function testConstructorRejectsDuplicateEmailSubject(): void
    {
        $this->construct(
            'CN=Example CA,O=Example',
            'emailAddress=alice@example.org,CN=Alice,'
            . 'emailAddress=admin@example.net'
        );
        $this->assertFalse(self::stat('client'));
    }

    public function testConstructorRejectsLegacyIssuer(): void
    {
        $this->construct(
            '/O=Example/CN=Example CA',
            'emailAddress=alice@example.org,CN=Alice'
        );
        $this->assertFalse(self::stat('ca'));
    }
}

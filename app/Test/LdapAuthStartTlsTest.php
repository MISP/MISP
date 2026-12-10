<?php
/**
 * LdapAuthenticate::ldapConnect() StartTLS handling.
 *
 * Pure PHPUnit: the ldap_* functions are stubbed when the extension is absent
 * and the test is skipped when it is loaded.
 */

require_once __DIR__ . '/../Vendor/autoload.php';

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package)
        {
        }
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

        public static function write($key, $value)
        {
            self::$values[$key] = $value;
        }
    }
}

if (!class_exists('CakeLog', false)) {
    class CakeLog
    {
        public static function __callStatic($name, $args)
        {
        }
    }
}

if (!class_exists('UnauthorizedException', false)) {
    class UnauthorizedException extends Exception
    {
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

if (!function_exists('ldap_connect')) {
    $GLOBALS['ldapStartTlsStub'] = array('calls' => array(), 'tls' => true);

    function ldap_connect($uri = null)
    {
        $GLOBALS['ldapStartTlsStub']['calls'][] = 'connect';
        return new stdClass();
    }

    function ldap_set_option($conn, $option, $value)
    {
        return true;
    }

    function ldap_start_tls($conn)
    {
        $GLOBALS['ldapStartTlsStub']['calls'][] = 'start_tls';
        return $GLOBALS['ldapStartTlsStub']['tls'];
    }

    function ldap_error($conn)
    {
        $GLOBALS['ldapStartTlsStub']['calls'][] = 'error';
        return 'Connect error';
    }
}

foreach (array(
    'LDAP_OPT_DEBUG_LEVEL', 'LDAP_OPT_NETWORK_TIMEOUT',
    'LDAP_OPT_X_TLS_CACERTDIR', 'LDAP_OPT_X_TLS_CACERTFILE',
    'LDAP_OPT_X_TLS_REQUIRE_CERT', 'LDAP_OPT_X_TLS_CRLCHECK',
    'LDAP_OPT_X_TLS_PROTOCOL_MIN', 'LDAP_OPT_PROTOCOL_VERSION',
    'LDAP_OPT_REFERRALS', 'LDAP_OPT_X_TLS_DEMAND',
    'LDAP_OPT_X_TLS_CRL_PEER', 'LDAP_OPT_X_TLS_PROTOCOL_TLS1_2',
) as $i => $name) {
    if (!defined($name)) {
        define($name, 1000 + $i);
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

require_once __DIR__ . '/../Plugin/LdapAuth/Controller/Component/Auth/LdapAuthenticate.php';

use PHPUnit\Framework\TestCase;

class LdapAuthStartTlsTest extends TestCase
{
    protected function setUp(): void
    {
        if (!isset($GLOBALS['ldapStartTlsStub'])) {
            $this->markTestSkipped('The real ldap extension is loaded.');
        }
        $GLOBALS['ldapStartTlsStub'] = array('calls' => array(), 'tls' => true);
    }

    private function connect($server, $starttls, $tls = true)
    {
        $GLOBALS['ldapStartTlsStub']['tls'] = $tls;
        $property = new ReflectionProperty('LdapAuthenticate', 'conf');
        $property->setAccessible(true);
        $property->setValue(null, array(
            'debug' => false,
            'ldapNetworkTimeout' => 5,
            'ldapTlsCustomCaCert' => null,
            'ldapTlsRequireCert' => 1,
            'ldapTlsCrlCheck' => 1,
            'ldapTlsProtocolMin' => 1,
            'ldapServer' => $server,
            'ldapProtocol' => 3,
            'ldapAllowReferrals' => false,
            'starttls' => $starttls,
        ));
        $auth = (new ReflectionClass('LdapAuthenticate'))
            ->newInstanceWithoutConstructor();
        $method = new ReflectionMethod('LdapAuthenticate', 'ldapConnect');
        $method->setAccessible(true);
        return $method->invoke($auth);
    }

    private function calls()
    {
        return $GLOBALS['ldapStartTlsStub']['calls'];
    }

    public function testFailedStartTlsRefusesAndLogsError(): void
    {
        try {
            $this->connect('ldap://ldap.example.com', true, false);
            $this->fail('A refused StartTLS must not yield a connection.');
        } catch (UnauthorizedException $e) {
            $this->assertTrue(true);
        }
        $this->assertContains('start_tls', $this->calls());
        $this->assertContains('error', $this->calls());
    }

    public function testSuccessfulStartTlsReturnsConnection(): void
    {
        $conn = $this->connect('ldap://ldap.example.com', true, true);
        $this->assertNotEmpty($conn);
        $this->assertContains('start_tls', $this->calls());
        $this->assertNotContains('error', $this->calls());
    }

    public function testLdapsUriSkipsStartTls(): void
    {
        foreach (array(
            'ldaps://ldap.example.com',
            'LDAPS://ldap.example.com',
            '  ldaps://ldap.example.com',
        ) as $server) {
            $conn = $this->connect($server, true, false);
            $this->assertNotEmpty($conn, $server);
            $this->assertNotContains('start_tls', $this->calls(), $server);
        }
    }

    public function testStartTlsDisabledSkipsStartTls(): void
    {
        $conn = $this->connect('ldap://ldap.example.com', false, false);
        $this->assertNotEmpty($conn);
        $this->assertNotContains('start_tls', $this->calls());
    }
}

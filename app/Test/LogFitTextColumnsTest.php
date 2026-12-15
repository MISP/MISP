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

require_once __DIR__ . '/../Lib/Tools/JsonTool.php';

class LogFitTextColumnsModelStub
{
    public $data = array();
}

/**
 * Over-long log entries must be truncated before validation: since every
 * model validates text against its column size, an entry rejected there makes
 * createLogEntry() throw, and the request that logged it fails with a 500.
 */
class LogFitTextColumnsTest extends TestCase
{
    private static function log(array $data)
    {
        if (!class_exists('AppModel', false)) {
            class_alias('LogFitTextColumnsModelStub', 'AppModel');
        }
        require_once __DIR__ . '/../Model/Log.php';
        $log = (new ReflectionClass('Log'))->newInstanceWithoutConstructor();
        $log->data = array('Log' => $data);
        return $log;
    }

    public function testLongChangeIsTruncatedBeforeValidation()
    {
        // 80,000 bytes of two-byte characters, as logged by
        // MispAttribute::logDropped() for an attribute with a long comment
        $log = self::log(array('change' => str_repeat("\xC3\xA9", 40000)));
        $this->assertTrue($log->beforeValidate());
        $change = $log->data['Log']['change'];
        $this->assertLessThanOrEqual(65535, strlen($change));
        $this->assertStringEndsWith('...', $change);
        $this->assertTrue(mb_check_encoding($change, 'UTF-8'), 'cut inside a character');
    }

    public function testTitleAndDescriptionAreTruncatedToo()
    {
        $log = self::log(array(
            'title' => str_repeat('t', 70000),
            'description' => str_repeat('d', 70000),
        ));
        $log->beforeValidate();
        $this->assertSame(65535, strlen($log->data['Log']['title']));
        $this->assertSame(65535, strlen($log->data['Log']['description']));
    }

    public function testChangeArrayIsFlattenedThenTruncated()
    {
        $log = self::log(array('change' => array('comment' => array('', str_repeat('x', 70000)))));
        $log->beforeValidate();
        $this->assertIsString($log->data['Log']['change']);
        $this->assertSame(65535, strlen($log->data['Log']['change']));
        $this->assertStringStartsWith('comment () => (xxx', $log->data['Log']['change']);
    }

    public function testFourByteCharactersAreReplacedBeforeValidation()
    {
        $log = self::log(array('title' => "shield \xF0\x9F\x9B\xA1"));
        $log->beforeValidate();
        $this->assertSame("shield \xEF\xBF\xBD", $log->data['Log']['title']);
    }

    public function testShortValuesAreUnchanged()
    {
        $data = array('title' => 'Attribute dropped', 'change' => "caf\xC3\xA9", 'description' => '');
        $log = self::log($data);
        $log->beforeValidate();
        $this->assertSame($data, $log->data['Log']);
    }
}

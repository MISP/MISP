<?php

use PHPUnit\Framework\TestCase;

/**
 * Event::_edit() picks the row by the data's uuid; a caller that also passes
 * the event's id or uuid must be naming that same row.
 *
 * Loads the real Event model under minimal stubs, one process per test.
 */
class EventEditSameEventTest extends TestCase
{
    private const STORED = ['id' => '12', 'uuid' => '5f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0'];

    private function isSameEvent($id)
    {
        if (!defined('APP')) {
            define('APP', __DIR__ . '/../');
        }
        if (!class_exists('App', false)) {
            eval('class App {
                public static function uses($c, $p = null) {}
                public static function import($t = null, $n = null, $p = true) {}
            }');
        }
        if (!class_exists('AppModel', false)) {
            eval('class AppModel {}');
        }
        if (!class_exists('Validation', false)) {
            eval('class Validation {
                public static function uuid($v) {
                    return (bool)preg_match("/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i", $v);
                }
            }');
        }
        require_once __DIR__ . '/../Model/Event.php';

        $event = (new ReflectionClass('Event'))->newInstanceWithoutConstructor();
        $method = new ReflectionMethod($event, '__isSameEvent');
        $method->setAccessible(true);
        return $method->invoke($event, self::STORED, $id);
    }

    public static function sameEvent(): array
    {
        return [
            'its id as a string' => ['12'],
            'its id as an integer' => [12],
            'its uuid' => [self::STORED['uuid']],
            'its uuid in upper case' => [strtoupper(self::STORED['uuid'])],
        ];
    }

    /**
     * @dataProvider sameEvent
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testTheSameEventMatches($id): void
    {
        $this->assertTrue($this->isSameEvent($id));
    }

    public static function anotherEvent(): array
    {
        return [
            'another id' => ['42'],
            'another integer id' => [42],
            'another uuid' => ['00000012-1111-4222-8333-944455556666'],
            'its id followed by text' => ['12abc'],
            'its id as a list' => [['12']],
            'a negative id' => [-12],
        ];
    }

    /**
     * @dataProvider anotherEvent
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAnotherEventDoesNotMatch($id): void
    {
        $this->assertFalse($this->isSameEvent($id));
    }
}

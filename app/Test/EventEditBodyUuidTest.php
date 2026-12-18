<?php

use PHPUnit\Framework\TestCase;

/**
 * events/edit authorises the event named in the URL, but Event::_edit() saves
 * the row named by the body's uuid: the two must be the same event.
 *
 * Loads the real EventsController under minimal stubs, one process per test.
 */
class EventEditBodyUuidTest extends TestCase
{
    private const EVENT = ['Event' => ['id' => 12, 'uuid' => '5f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0']];
    private const OTHER = '00000042-1111-4222-8333-944455556666';

    private function namesAnotherEvent(array $data)
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('Controller', false)) {
            eval('#[\AllowDynamicProperties] class Controller {}');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static function read($key = null, $default = null) { return $default; }
            }');
        }
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/EventsController.php';

        $controller = (new ReflectionClass('EventsController'))->newInstanceWithoutConstructor();
        $method = new ReflectionMethod($controller, '__bodyNamesAnotherEvent');
        $method->setAccessible(true);
        return $method->invoke($controller, $data, self::EVENT);
    }

    public static function otherTargets(): array
    {
        return [
            'another event\'s uuid' => [['uuid' => self::OTHER]],
            'uuid as a list' => [['uuid' => [self::EVENT['Event']['uuid'], self::OTHER]]],
            'uuid as a one-element list' => [['uuid' => [self::EVENT['Event']['uuid']]]],
            'empty uuid' => [['uuid' => '']],
            'uuid as a number' => [['uuid' => 42]],
        ];
    }

    /**
     * @dataProvider otherTargets
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testABodyNamingAnyOtherRowIsRefused(array $event): void
    {
        $this->assertTrue($this->namesAnotherEvent(['Event' => $event + ['info' => 'changed']]));
    }

    public static function sameTarget(): array
    {
        return [
            'the event\'s own uuid' => [['uuid' => self::EVENT['Event']['uuid']]],
            'its uuid in upper case' => [['uuid' => strtoupper(self::EVENT['Event']['uuid'])]],
            'no uuid' => [[]],
            'a null uuid' => [['uuid' => null]],
            'only a stale id' => [['id' => 99]],
        ];
    }

    /**
     * @dataProvider sameTarget
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testABodyForTheAuthorisedEventPasses(array $event): void
    {
        $this->assertFalse($this->namesAnotherEvent(['Event' => $event + ['info' => 'changed']]));
    }
}

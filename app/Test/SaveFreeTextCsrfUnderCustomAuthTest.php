<?php

use PHPUnit\Framework\TestCase;

/**
 * events/saveFreeText keeps its CSRF token check whether or not CustomAuth is
 * enabled: browser sessions opened by the CustomAuth header carry the cookie
 * a cross-site form would ride.
 *
 * Runs the real EventsController::beforeFilter() under stubs, one process per
 * test.
 */
class SaveFreeTextCsrfUnderCustomAuthTest extends TestCase
{
    private function runBeforeFilter(string $action, bool $customAuth)
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static $values = [];
                public static function read($key = null) { return self::$values[$key] ?? null; }
                public static function write($key, $value) { self::$values[$key] = $value; }
            }');
        }
        if (!class_exists('AppController', false)) {
            eval('class AppController {
                public function beforeFilter() {}
                protected function _csrfTokenHeaderOnly(array $actions)
                {
                    if (in_array($this->request->params["action"], $actions, true)) {
                        $this->Security->validatePost = false;
                    }
                }
            }');
        }
        require_once __DIR__ . '/../Controller/EventsController.php';
        Configure::write('Plugin.CustomAuth_enable', $customAuth);

        $controller = (new ReflectionClass('EventsController'))
            ->newInstanceWithoutConstructor();
        $controller->Security = new class {
            public $csrfCheck = true;
            public $validatePost = true;
            public $unlockedActions = [];
            public $doNotGenerateToken = false;
        };
        $controller->request = new class($action) {
            public $params;
            public $action;
            public function __construct($action)
            {
                $this->params = ['action' => $action];
                $this->action = $action;
            }
        };
        $controller->beforeFilter();
        return $controller->Security;
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSaveFreeTextKeepsTokenCheckUnderCustomAuth()
    {
        $security = $this->runBeforeFilter('saveFreeText', true);
        $this->assertTrue($security->csrfCheck);
        $this->assertTrue($security->validatePost);
    }

    public static function actionsAndSettings(): array
    {
        $cases = [];
        foreach (['saveFreeText', 'freeTextImport', 'add'] as $action) {
            foreach ([true, false] as $enabled) {
                $cases[$action . ($enabled ? ' on' : ' off')] =
                    [$action, $enabled];
            }
        }
        return $cases;
    }

    /**
     * @dataProvider actionsAndSettings
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testNothingIsSwitchedOff(string $action, bool $enabled)
    {
        $security = $this->runBeforeFilter($action, $enabled);
        $this->assertTrue($security->csrfCheck);
    }

    public function testTokenCheckIsSwitchedOffOnlyWhereItAlwaysWas()
    {
        $found = [];
        foreach (glob(__DIR__ . '/../Controller/*.php') as $file) {
            $count = preg_match_all(
                '/csrfCheck\s*=\s*false/', file_get_contents($file)
            );
            if ($count) {
                $found[basename($file)] = $count;
            }
        }
        ksort($found);
        $this->assertSame([
            'AppController.php' => 1,
            'AttributesController.php' => 1,
            'LogsController.php' => 1,
        ], $found);
    }
}

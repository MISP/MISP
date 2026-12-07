<?php

use PHPUnit\Framework\TestCase;

/**
 * objects/get_row takes a template id and a row index from the route: both must
 * be plain non-negative integers before anything is looked up or rendered.
 *
 * Loads the real ObjectsController under minimal stubs, one process per test.
 * Template 1 has the relation `ip`; the template lookup casts its id the way
 * MySQL does, so `1abc` finds template 1.
 */
class ObjectsGetRowArgumentsTest extends TestCase
{
    private function getRow($templateId, $relation, $k)
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('Controller', false)) {
            eval('#[\AllowDynamicProperties] class Controller {
                public $viewVars = [];
                public function set($key, $value = null) { $this->viewVars[$key] = $value; }
            }');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static function read($key = null, $default = null) { return $default; }
            }');
        }
        foreach (['NotFoundException', 'BadRequestException', 'MethodNotAllowedException', 'ForbiddenException'] as $class) {
            if (!class_exists($class, false)) {
                eval("class $class extends Exception {}");
            }
        }
        if (!function_exists('__')) {
            eval('function __($s, ...$args) { return vsprintf($s, $args); }');
        }
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/ObjectsController.php';

        $model = new class {
            public $ObjectTemplate;
            public $Event;

            public function prepareTemplate($template)
            {
                if (empty($template)) {
                    throw new TypeError('usort(): Argument #1 ($array) must be of type array, null given');
                }
                return $template;
            }
        };
        $model->ObjectTemplate = new class {
            public function find($type, array $options)
            {
                if ((int)$options['conditions']['ObjectTemplate.id'] !== 1) {
                    return [];
                }
                return ['ObjectTemplate' => ['id' => 1], 'ObjectTemplateElement' => [['object_relation' => 'ip']]];
            }
        };
        $model->Event = new stdClass();
        $model->Event->Attribute = new class {
            public function fetchDistributionData($user)
            {
                return [];
            }
        };

        $controller = (new ReflectionClass('ObjectsController'))->newInstanceWithoutConstructor();
        $controller->MispObject = $model;
        $controller->Auth = new class {
            public function user($key = null)
            {
                return $key === null ? ['id' => 1, 'org_id' => 1] : null;
            }
        };
        $controller->get_row($templateId, $relation, $k);
        return $controller;
    }

    public static function invalidIndexes(): array
    {
        return [
            'script payload' => ['1]);alert(1);([1'],
            'negative' => ['-1'],
            'fraction' => ['1.5'],
            'exponent' => ['1e3'],
            'leading space' => [' 1'],
            'empty' => [''],
        ];
    }

    /**
     * @dataProvider invalidIndexes
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAnInvalidRowIndexIsRefused($k): void
    {
        $this->expectException(BadRequestException::class);
        $this->getRow('1', 'ip', $k);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testARowIndexReachesTheViewAsAnInteger(): void
    {
        $controller = $this->getRow('1', 'ip', '7');
        $this->assertSame(7, $controller->viewVars['k']);
        $this->assertSame('ip', $controller->viewVars['element']['object_relation']);
    }

    public static function invalidTemplates(): array
    {
        return [
            'digit-led id' => ['1abc'],
            'unknown id' => ['999'],
            'empty id' => [''],
        ];
    }

    /**
     * @dataProvider invalidTemplates
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAnInvalidTemplateIsNotFound($templateId): void
    {
        $this->expectException(NotFoundException::class);
        $this->getRow($templateId, 'ip', '1');
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAnUnknownRelationIsNotFound(): void
    {
        $this->expectException(NotFoundException::class);
        $this->getRow('1', 'domain', '1');
    }
}

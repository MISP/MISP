<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';

/** Records the options of every form field a template prints. */
class ObjectReviseBackFormHelper
{
    public $fields = [];

    public function __call($name, $args)
    {
        if ($name === 'input' || $name === 'file') {
            $this->fields[$args[0]] = ['kind' => $name] + ($args[1] ?? []);
        }
        return '';
    }
}

/** "Back to review" returns to the add or edit form with what was submitted. */
class ObjectReviseBackTest extends TestCase
{
    private const ELEMENTS = [
        ['object_relation' => 'ip', 'type' => 'ip-dst', 'ui-priority' => 2, 'multiple' => true, 'description' => '', 'categories' => ['Network activity']],
        ['object_relation' => 'domain', 'type' => 'domain', 'ui-priority' => 1, 'multiple' => false, 'description' => '', 'categories' => ['Network activity']],
    ];

    private const SUBMITTED = [
        'Object' => ['distribution' => '0', 'sharing_group_id' => '0', 'comment' => 'typed comment', 'first_seen' => '', 'last_seen' => ''],
        'Attribute' => [
            0 => ['save' => '1', 'object_relation' => 'ip', 'type' => 'ip-dst', 'category' => 'Network activity', 'value' => '192.0.2.1', 'to_ids' => '1', 'disable_correlation' => '0', 'distribution' => '0', 'sharing_group_id' => '0', 'comment' => 'first'],
            1 => ['save' => '0', 'object_relation' => 'domain', 'type' => 'domain', 'category' => 'Network activity', 'value' => '', 'to_ids' => '1', 'disable_correlation' => '0', 'distribution' => '5', 'sharing_group_id' => '0', 'comment' => ''],
            7 => ['save' => '1', 'object_relation' => 'ip', 'type' => 'ip-dst', 'category' => 'Network activity', 'value' => '192.0.2.2', 'to_ids' => '0', 'disable_correlation' => '1', 'distribution' => '1', 'sharing_group_id' => '0', 'comment' => 'second'],
        ],
    ];

    private $session;

    protected function setUp(): void
    {
        // The model has deprecated signatures, and a test in its own process fails on their notices
        error_reporting(E_ALL & ~E_DEPRECATED);
        if (!class_exists('Controller', false)) {
            eval('#[\AllowDynamicProperties] class Controller {
                public $viewVars = [];
                public function set($key, $value = null) { $this->viewVars[$key] = $value; }
                public function render($view = null, $layout = null) {}
            }');
        }
        if (!class_exists('AppModel', false)) {
            eval('#[\AllowDynamicProperties] class AppModel {}');
        }
        if (!class_exists('Validation', false)) {
            eval('class Validation {
                public static function uuid($check) { return false; }
            }');
        }
        if (!class_exists('CakeText', false)) {
            eval('class CakeText {
                public static function uuid() { return sprintf("00000000-0000-4000-8000-%012d", random_int(1, 999999999)); }
            }');
        }
        foreach (['NotFoundException', 'MethodNotAllowedException', 'ForbiddenException'] as $class) {
            if (!class_exists($class, false)) {
                eval("class $class extends Exception {}");
            }
        }
        require_once __DIR__ . '/../Controller/AppController.php';
        require_once __DIR__ . '/../Controller/ObjectsController.php';
        require_once __DIR__ . '/../Model/MispObject.php';

        $this->session = new class {
            private $data = [];
            public function read($key) { return $this->data[$key] ?? null; }
            public function write($key, $value) { $this->data[$key] = $value; }
            public function delete($key) { unset($this->data[$key]); }
        };
    }

    private function controller(string $method, array $data = [], array $named = [])
    {
        $template = ['ObjectTemplate' => ['id' => '5', 'uuid' => 'template', 'name' => 'ip-port', 'version' => '1', 'meta-category' => 'network'], 'ObjectTemplateElement' => self::ELEMENTS];
        $attribute = new class {
            public $distributionLevels = ['Organisation', 'Community', 'Connected', 'All', 'Sharing group', 'Inherit'];
            public $typeDefinitions = [
                'ip-dst' => ['default_category' => 'Network activity', 'to_ids' => 1],
                'domain' => ['default_category' => 'Network activity', 'to_ids' => 1],
            ];
            public $categoryDefinitions = [];
            public function validateAttribute() { return true; }
            public function fetchDistributionData() { return ['levels' => $this->distributionLevels, 'sgs' => [], 'initial' => 5]; }
        };
        $model = new class extends MispObject {
            public function __construct() {}
            public function findSimilarObjects($user, $eventId, $attributes, $template, $threshold = 15) { return [0, [], [], []]; }
            public function fetchObjects($user, array $options = []) { return [ObjectReviseBackTest::stored()]; }
            public function resolveUpdatedTemplate($template, $object, $update_template_available = false)
            {
                return ['updateable_attribute' => false, 'not_updateable_attribute' => false, 'original_template_unknown' => false, 'newer_template_version' => false, 'template' => $template];
            }
        };
        $model->Attribute = $attribute;
        $model->Event = new class {
            public $Attribute;
            public function fetchSimpleEvent() { return ['Event' => ['id' => '3', 'publish_timestamp' => '0']]; }
            public function insertLock() {}
        };
        $model->Event->Attribute = $attribute;
        $model->ObjectTemplate = new class($template) {
            private $template;
            public function __construct($template) { $this->template = $template; }
            public function find($type) { return $type === 'all' ? [$this->template] : $this->template; }
        };
        $model->ObjectReference = new class {
            public function find() { return []; }
        };

        $controller = (new ReflectionClass('ObjectsController'))->newInstanceWithoutConstructor();
        $controller->MispObject = $model;
        $controller->Session = $this->session;
        $controller->userRole = ['perm_modify' => true];
        $controller->theme = null;
        $controller->params = ['named' => $named];
        $controller->Auth = new class {
            public function user() { return ['id' => 1, 'org_id' => 1]; }
        };
        $controller->ACL = new class {
            public function canModifyEvent() { return true; }
        };
        $controller->IndexFilter = new class {
            public function isRest() { return false; }
        };
        $controller->request = new class($method, $data) {
            public $data;
            public $query = [];
            private $method;
            public function __construct($method, $data) { $this->method = $method; $this->data = $data; }
            public function is($type) { return $type === $this->method; }
        };
        return $controller;
    }

    public static function stored(): array
    {
        return [
            'Object' => ['id' => '12', 'event_id' => '3', 'name' => 'ip-port', 'template_uuid' => 'template', 'template_version' => '1', 'distribution' => '3', 'sharing_group_id' => '0', 'comment' => 'stored comment', 'first_seen' => null, 'last_seen' => null],
            'Event' => ['id' => '3'],
            'Attribute' => [
                ['id' => '40', 'uuid' => 'stored-domain', 'object_relation' => 'domain', 'type' => 'domain', 'category' => 'Network activity', 'value' => 'stored.example', 'to_ids' => '1', 'disable_correlation' => '0', 'distribution' => '5', 'sharing_group_id' => '0', 'comment' => ''],
            ],
        ];
    }

    /** Submits the form for review and returns the URL of its "Back to review" link. */
    private function backLink(array $submitted, string $action, $objectId = false): string
    {
        $review = $this->controller('post', $submitted);
        $review->revise_object($action, '3', '5', $objectId);
        $html = (new ViewTemplateHarness())->render('Objects/revise_object.ctp', ['baseurl' => ''] + $review->viewVars);
        $this->assertSame(1, preg_match('#<a href="([^"]*)"[^>]*>Back to review</a>#', $html, $match));
        return $match[1];
    }

    private function named(string $url): array
    {
        $this->assertSame(1, preg_match('#/cur_object_tmp_uuid:([0-9a-f-]{36})$#', $url, $match), "no revision in '$url'");
        return ['cur_object_tmp_uuid' => $match[1]];
    }

    private static function rows(array $template): array
    {
        $rows = [];
        foreach ($template['ObjectTemplateElement'] as $element) {
            $rows[] = [$element['object_relation'], $element['value'] ?? null, $element['comment'] ?? null, $element['distribution'] ?? null];
        }
        return $rows;
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testTheAddFormShowsWhatWasSubmitted(): void
    {
        $url = $this->backLink(self::SUBMITTED, 'add');
        $this->assertStringStartsWith('/objects/add/3/5/', $url);

        $form = $this->controller('get', [], $this->named($url));
        $form->add('3', '5');

        $this->assertSame('typed comment', $form->request->data['Object']['comment']);
        $this->assertSame('0', $form->request->data['Object']['distribution']);
        $this->assertSame([
            ['ip', '192.0.2.1', 'first', '0'],
            ['ip', '192.0.2.2', 'second', '1'],
            ['domain', null, null, null],
        ], self::rows($form->viewVars['template']));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAnotherRevisionIsNotShown(): void
    {
        $this->backLink(self::SUBMITTED, 'add');
        $form = $this->controller('get', [], ['cur_object_tmp_uuid' => 'ffffffff-0000-4000-8000-000000000000']);
        $form->add('3', '5');

        $this->assertSame([], $form->request->data);
        $this->assertSame([['ip', null, null, null], ['domain', null, null, null]], self::rows($form->viewVars['template']));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testTheEditFormShowsWhatWasSubmitted(): void
    {
        $submitted = self::SUBMITTED;
        $submitted['Object']['id'] = '99';
        $submitted['Attribute'][1] = ['save' => '1', 'uuid' => 'stored-domain', 'value' => 'changed.example'] + $submitted['Attribute'][1];
        $url = $this->backLink($submitted, 'edit', '12');
        $this->assertStringStartsWith('/objects/edit/12/', $url);

        $form = $this->controller('get', [], $this->named($url));
        $form->edit('12');

        $this->assertSame('typed comment', $form->request->data['Object']['comment']);
        $this->assertSame('12', $form->viewVars['object']['Object']['id']);
        $this->assertArrayNotHasKey('revised_object', $form->viewVars);
        $this->assertSame([
            ['ip', '192.0.2.1', 'first', '0'],
            ['ip', '192.0.2.2', 'second', '1'],
            ['domain', 'changed.example', '', '5'],
        ], self::rows($form->viewVars['template']));

        // The form helper prefers the request data over the defaults from the template
        $this->assertSame([0, 1, 2], $form->viewVars['enabledRows']);
        $this->assertSame(['192.0.2.1', '192.0.2.2', 'changed.example'], array_column($form->request->data['Attribute'], 'value'));
        $this->assertSame(['0', '1', '5'], array_column($form->request->data['Attribute'], 'distribution'));
    }

    private function fields(string $template, array $element): array
    {
        $view = new ViewTemplateHarness();
        $view->helpers['Form'] = new ObjectReviseBackFormHelper();
        $html = $view->render($template, [
            'k' => 0,
            'action' => 'add',
            'enabledRows' => [0],
            'template' => ['ObjectTemplate' => []],
            'distributionData' => ['levels' => [], 'sgs' => [], 'initial' => 5],
            'element' => $element,
        ]);
        return [$view->helpers['Form']->fields, $html];
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAnOrganisationOnlyAttributeKeepsItsDistribution(): void
    {
        if (!class_exists('MispAttribute', false)) {
            eval('class MispAttribute { const NON_CORRELATING_TYPES = []; }');
        }
        $element = self::ELEMENTS[0] + ['default_category' => 'Network activity', 'to_ids' => 1, 'disable_correlation' => 0];
        list($fields) = $this->fields('Elements/Objects/object_add_attributes.ctp', $element + ['distribution' => '0']);
        $this->assertSame('0', $fields['Attribute.0.distribution']['default']);
        list($fields) = $this->fields('Elements/Objects/object_add_attributes.ctp', $element);
        $this->assertSame(5, $fields['Attribute.0.distribution']['default']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAnUploadedFileIsAskedForAgainByName(): void
    {
        list($fields, $html) = $this->fields('Elements/Objects/object_value_field.ctp', ['type' => 'attachment', 'value' => 'a<b.txt', 'data' => 'eA==']);
        $this->assertSame('file', $fields['Attribute.0.Attachment']['kind']);
        $this->assertStringContainsString('Please select this file again: a&lt;b.txt', $html);
    }
}

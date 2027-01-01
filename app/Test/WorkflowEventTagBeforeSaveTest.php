<?php
use PHPUnit\Framework\TestCase;

/**
 * Exercise the actual EventTag callback and trigger with isolated Cake model doubles.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class WorkflowEventTagBeforeSaveTest extends TestCase
{
    protected function setUp(): void
    {
        if (!defined('APP')) {
            define('APP', __DIR__ . '/../');
        }
        require_once __DIR__ . '/TranslationStubs.php';
        class_alias(EventTagWorkflowFixture::class, 'App');
        class_alias(EventTagWorkflowFixture::class, 'AppModel');
        class_alias(EventTagWorkflowFixture::class, 'Configure');
        class_alias(EventTagWorkflowFixture::class, 'ClassRegistry');
        require_once APP . 'Model/EventTag.php';
        require_once APP . 'Model/WorkflowModules/trigger/Module_event_tag_before_save.php';
    }

    private function link()
    {
        $link = new EventTag();
        EventTagWorkflowFixture::$instance = $link;
        $link->Tag = $link->Event = $link;
        $link->data = ['EventTag' => ['event_id' => 7, 'tag_id' => 3, 'local' => false]];
        return $link;
    }

    public function testDisabledTriggerDoesNoWorkflowLookups()
    {
        $link = $this->link();
        $link->enabled = false;
        $this->assertTrue($link->beforeSave());
        $this->assertNull($link->context);
        $this->assertSame(0, $link->reads);
    }

    public function testBlockUsesEffectiveLocalityAndStoredData()
    {
        $link = $this->link();
        $link->data['EventTag'] += ['name' => 'fake', 'initiator' => 'different'];
        $link->forceLocal = true;
        $link->allow = false;
        $this->assertFalse($link->beforeSave());
        $this->assertSame('tag_id', $link->invalid);
        $this->assertSame('event-tag-before-save', $link->triggerId);
        $this->assertSame(['id' => 7, 'initiator' => 'creator', 'local_tags' => ['one']], $link->context['Event']);
        $this->assertSame(['tag_id' => 3, 'name' => 'Test', 'name_lower' => 'test', 'locality' => 'local'], $link->context['EventTag']);
        $this->assertSame(['EventTag.event_id' => 7, 'EventTag.local' => 1], $link->conditions);
    }

    public function testDifferentAndUnknownInitiators()
    {
        $link = $this->link();
        foreach ([12 => 'different', 0 => 'unknown'] as $id => $expected) {
            $link->actor = $id;
            $this->assertTrue($link->beforeSave());
            $this->assertSame($expected, $link->context['Event']['initiator']);
        }
        $link->actor = 12;
        $link->creator = '0';
        $this->assertTrue($link->beforeSave());
        $this->assertSame('unknown', $link->context['Event']['initiator']);
        $link->creator = false;
        $this->assertFalse($link->beforeSave());
    }

    public function testMissingTagCannotBeEvaluated()
    {
        $link = $this->link();
        $link->tagName = false;
        $this->assertFalse($link->beforeSave());
        $this->assertFalse($link->context);
        unset($link->data['EventTag']['tag_id']);
        $this->assertFalse($link->beforeSave());
    }

    public function testPartialUpdateExcludesTheAssociationBeingChanged()
    {
        $link = $this->link();
        $link->id = 6;
        $link->data['EventTag'] = ['local' => false];
        $this->assertTrue($link->beforeSave());
        $this->assertSame('global', $link->context['EventTag']['locality']);
        $this->assertSame(7, $link->context['Event']['id']);
        $this->assertSame(6, $link->conditions['EventTag.id !=']);
    }
}

class EventTagWorkflowFixture
{
    public static $instance;
    public $alias = 'EventTag';
    public $id, $Tag, $Event, $data, $context, $conditions, $triggerId, $invalid;
    public $tagName = 'Test', $actor = 11, $creator = '11', $reads = 0;
    public $enabled = true, $allow = true, $forceLocal = false;

    public static function uses($name, $package) {}
    public static function init($name) { return self::$instance; }
    public static function read($key) { return $key === 'CurrentUserId' ? self::$instance->actor : null; }
    public function beforeSave($options = []) { return true; }
    public function invalidate($field, $message) { $this->invalid = $field; }
    public function isTriggerCallable($id) { return $this->enabled; }

    public function enforceLocalOnly($link)
    {
        if ($this->forceLocal) {
            $link->data['EventTag']['local'] = true;
        }
    }

    public function field($field, $conditions)
    {
        $this->reads++;
        return $field === 'name' ? $this->tagName : $this->creator;
    }

    public function find($type, $options)
    {
        $this->reads++;
        $this->conditions = $options['conditions'];
        return $type === 'column' ? ['ONE'] : ['EventTag' => ['event_id' => 7, 'tag_id' => 3, 'local' => true]];
    }

    public function executeTrigger($id, $data, &$errors, $logging)
    {
        $this->triggerId = $id;
        $module = new Module_event_tag_before_save();
        $this->context = $module->normalizeData($data);
        return $module->blocking && $this->context !== false && $this->allow;
    }
}

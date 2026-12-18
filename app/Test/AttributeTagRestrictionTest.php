<?php

use PHPUnit\Framework\TestCase;

/**
 * Tags attached to an attribute by numeric id from request data go through
 * the user's restricted-tag lookup; ids must be plain positive integers.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class AttributeTagRestrictionTest extends TestCase
{
    private const USER = ['id' => 3, 'org_id' => 2, 'Role' => ['perm_tagger' => true, 'perm_site_admin' => false]];
    private const ATTACHABLE = 5;
    private const RESTRICTED = 9;
    private const CAPTURED = 7;

    private function model()
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($c, $p = null) {} }');
        }
        if (!class_exists('AppModel', false)) {
            eval('class AppModel {}');
        }
        require_once __DIR__ . '/../Model/AttributeTag.php';
        if (!class_exists('RecordingAttributeTag', false)) {
            eval('class RecordingAttributeTag extends AttributeTag {
                public $calls = [];
                public function attachTagToAttribute($attribute_id, $event_id, $tag_id, $local = false, $relationship_type = false, &$nothingToChange = false)
                {
                    $this->calls[] = ["attach", $tag_id];
                    return true;
                }
                public function detachTagFromAttribute($attribute_id, $event_id, $tag_id, $local, &$nothingToChange = false)
                {
                    $this->calls[] = ["detach", $tag_id];
                    return true;
                }
            }');
        }
        $model = new RecordingAttributeTag();
        $model->Tag = new class(self::ATTACHABLE, self::CAPTURED) {
            public $lookups = [];
            private $attachable;
            private $captured;
            public function __construct($attachable, $captured)
            {
                $this->attachable = $attachable;
                $this->captured = $captured;
            }
            public function attachableTagIdsForUser(array $user, array $tagIds)
            {
                $this->lookups[] = array_values($tagIds);
                return in_array($this->attachable, $tagIds, true) ? [$this->attachable => false] : [];
            }
            public function captureTag(array $tag, array $user)
            {
                return $this->captured;
            }
        };
        return $model;
    }

    private function handle($model, array $tags): array
    {
        $model->handleAttributeTags(self::USER, ['id' => 1, 'Tag' => $tags], 1, true);
        return $model->calls;
    }

    public function testRestrictedIdIsNotAttached()
    {
        $this->assertSame([], $this->handle($this->model(), [['id' => self::RESTRICTED]]));
    }

    public function testAttachableIdIsAttachedAsInteger()
    {
        $this->assertSame([['attach', self::ATTACHABLE]], $this->handle($this->model(), [['id' => (string)self::ATTACHABLE]]));
    }

    public function testNonCanonicalIdsAreNotAttached()
    {
        $tags = [['id' => '5.5'], ['id' => [5]], ['id' => true], ['id' => '5abc'], ['id' => 0], ['id' => -5], ['id' => 5.0]];
        $this->assertSame([], $this->handle($this->model(), $tags));
    }

    public function testIdsAreResolvedInOneLookup()
    {
        $model = $this->model();
        $this->handle($model, [['id' => self::ATTACHABLE], ['id' => self::RESTRICTED], ['name' => 'by-name']]);
        $this->assertSame([[self::ATTACHABLE, self::RESTRICTED]], $model->Tag->lookups);
    }

    public function testDetachByIdIsUnchanged()
    {
        $this->assertSame([['detach', self::RESTRICTED]], $this->handle($this->model(), [['id' => self::RESTRICTED, 'deleted' => 1]]));
    }

    public function testTagByNameIsCaptured()
    {
        $this->assertSame([['attach', self::CAPTURED]], $this->handle($this->model(), [['name' => 'by-name']]));
    }

    public function testCaptureAttributeChecksAttributeTagIds()
    {
        $source = file_get_contents(__DIR__ . '/../Model/MispAttribute.php');
        $this->assertStringNotContainsString('tag_ids', $source);
        $start = strpos($source, 'public function captureAttribute(');
        $this->assertNotFalse($start);
        $end = strpos($source, "\n    public function ", $start + 1);
        $body = substr($source, $start, $end - $start);
        $this->assertStringContainsString('attachableTagIdsForUser(', $body);
        $this->assertStringContainsString('tagIdFromInput(', $body);
    }
}

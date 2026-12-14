<?php

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../Vendor/autoload.php';

/**
 * Empty components in the "|"-separated event index filters (e.g. "a||b" or a trailing "|")
 * must be skipped, not read as a value. Runs the real EventsController::__setIndexFilterConditions()
 * body against an in-memory stub of the models it touches.
 */
class EventIndexFilterEmptyPiecesTest extends TestCase
{
    private static function stubClass()
    {
        $name = 'EventsControllerStubForIndexFilterPieces';
        if (!class_exists($name, false)) {
            if (!class_exists('Configure', false)) {
                eval('class Configure {
                    public static function read($key = null) {
                        return in_array($key, ["MISP.showorg", "MISP.tagging"], true) ? true : null;
                    }
                }');
            }
            if (!class_exists('Validation', false)) {
                eval('class Validation {
                    public static function uuid($v) { return (bool)preg_match("/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i", $v); }
                }');
            }
            $source = file_get_contents(__DIR__ . '/../Controller/EventsController.php');
            $start = strpos($source, 'private function __setIndexFilterConditions(');
            $open = strpos($source, '{', $start);
            $depth = 0;
            for ($i = $open, $n = strlen($source); $i < $n; $i++) {
                if ($source[$i] === '{') {
                    $depth++;
                } elseif ($source[$i] === '}' && --$depth === 0) {
                    break;
                }
            }
            $method = substr($source, $start, $i - $start + 1);
            eval('class ' . $name . ' {
                public $paginate = array("conditions" => array("AND" => array()));
                public $Event;
                public $Auth;
                private function _isSiteAdmin() { return true; }
                private function _isAdmin() { return true; }
                ' . $method . '
            }');
        }
        return $name;
    }

    private static function fakeEvent()
    {
        $event = new class {
            public $distributionLevels = [0 => 'Your organisation only', 1 => 'This community only', 2 => 'Connected communities', 3 => 'All communities'];
            public $analysisLevels = [0 => 'Initial', 1 => 'Ongoing', 2 => 'Completed'];
            public $ThreatLevel;
            public $Org;
            public $User;
            public $EventTag;
            public function visibleAttributeTagEventIds($user, $tagIds) { return []; }
        };
        $event->ThreatLevel = new class {
            public function listThreatLevels() { return [1 => 'High', 2 => 'Medium', 3 => 'Low', 4 => 'Undefined']; }
        };
        $event->Org = new class {
            public $virtualFields = [];
            public function find($type, $options)
            {
                return [
                    ['Org' => ['id' => 1, 'upper_name' => 'ORGA', 'lower_uuid' => '11111111-1111-1111-1111-111111111111']],
                    ['Org' => ['id' => 2, 'upper_name' => 'ORGB', 'lower_uuid' => '22222222-2222-2222-2222-222222222222']],
                ];
            }
        };
        $event->User = new class {
            private $emails = [1 => 'alice@example.com', 2 => 'bob@example.com', 3 => 'carol@example.com'];
            public function find($type, $options)
            {
                $needle = trim($options['conditions']['User.email LIKE'], '%');
                return array_keys(array_filter($this->emails, function ($email) use ($needle) {
                    return $needle === '' || strpos($email, $needle) !== false;
                }));
            }
        };
        $event->EventTag = new class {
            public $Tag;
            public function __construct()
            {
                $this->Tag = new class {
                    private $tags = ['tlp:white' => 1, 'tlp:green' => 2];
                    public function find($type, $options)
                    {
                        $name = $options['conditions']['Tag.name'] ?? null;
                        return isset($this->tags[$name]) ? ['Tag' => ['id' => $this->tags[$name], 'name' => $name]] : [];
                    }
                };
            }
            public function find($type, $options)
            {
                return array_map(function ($tagId) { return $tagId + 10; }, (array)$options['conditions']['EventTag.tag_id']);
            }
        };
        return $event;
    }

    private function runFilter($key, $value)
    {
        $class = self::stubClass();
        $stub = new $class();
        $stub->Event = self::fakeEvent();
        $stub->Auth = new class {
            public function user($key = null) { return $key === null ? ['id' => 1, 'org_id' => 1] : null; }
        };
        $urlparams = '';
        $nothing = false;
        $method = new ReflectionMethod($class, '__setIndexFilterConditions');
        $method->setAccessible(true);
        $warnings = [];
        set_error_handler(function ($errno, $errstr) use (&$warnings) {
            $warnings[] = $errstr;
            return true;
        });
        try {
            $method->invokeArgs($stub, [['search' . $key => $value], &$urlparams, &$nothing]);
        } finally {
            restore_error_handler();
        }
        return [$stub->paginate['conditions']['AND'], $nothing, $warnings];
    }

    private function requireSetting($key)
    {
        self::stubClass();
        if (!Configure::read($key)) {
            $this->markTestSkipped("Configure stub from another test does not enable $key");
        }
    }

    public function testOrgWithEmptyPieceStillMatchesTheListedOrgs()
    {
        $this->requireSetting('MISP.showorg');
        list($conditions, $nothing, $warnings) = $this->runFilter('org', 'ORGA||ORGB');
        $this->assertSame([], $warnings);
        $this->assertFalse($nothing);
        $this->assertSame([['OR' => [['Event.orgc_id' => 1], ['Event.orgc_id' => 2]]]], $conditions);
    }

    public function testEmailWithEmptyPieceDoesNotMatchEveryUser()
    {
        list($conditions, $nothing, $warnings) = $this->runFilter('email', 'alice||bob');
        $this->assertSame([], $warnings);
        $this->assertFalse($nothing);
        $this->assertSame([['Event.user_id' => [1, 2]]], $conditions);
    }

    public function testDistributionWithEmptyPieceAddsNoEmptyValue()
    {
        list($conditions, $nothing, $warnings) = $this->runFilter('distribution', '1||2');
        $this->assertSame([], $warnings);
        $this->assertSame([['OR' => [['Event.distribution' => '1'], ['Event.distribution' => '2']]]], $conditions);
    }

    public function testSharingGroupWithTrailingSeparator()
    {
        list($conditions, $nothing, $warnings) = $this->runFilter('sharinggroup', '5|');
        $this->assertSame([], $warnings);
        $this->assertSame([['OR' => [['Event.sharing_group_id' => '5']]]], $conditions);
    }

    public function testEventIdWithEmptyPiece()
    {
        list($conditions, $nothing, $warnings) = $this->runFilter('eventid', '1||2');
        $this->assertSame([], $warnings);
        $this->assertSame([['Event.id' => ['1', '2']]], $conditions);
    }

    public function testTagWithEmptyPiece()
    {
        $this->requireSetting('MISP.tagging');
        list($conditions, $nothing, $warnings) = $this->runFilter('tag', 'tlp:white||tlp:green');
        $this->assertSame([], $warnings);
        $this->assertFalse($nothing);
        $this->assertSame(['Event.id IN (11,12)'], $conditions);
    }
}

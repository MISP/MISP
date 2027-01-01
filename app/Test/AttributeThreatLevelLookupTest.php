<?php

use PHPUnit\Framework\TestCase;

class ThreatLevelLookupFakeModel
{
    public function find($type, array $query)
    {
        // find('all') returns a zero-indexed list, ids as MySQL strings.
        return [
            ['ThreatLevel' => ['id' => '1', 'name' => 'High']],
            ['ThreatLevel' => ['id' => '2', 'name' => 'Medium']],
            ['ThreatLevel' => ['id' => '3', 'name' => 'Low']],
            ['ThreatLevel' => ['id' => '4', 'name' => 'Undefined']],
        ];
    }
}

/**
 * attributes/restSearch attaches Event.ThreatLevel by the event's
 * threat_level_id. Runs the real MispAttribute::__threatLevelsById() body
 * against a fake ThreatLevel model.
 */
class AttributeThreatLevelLookupTest extends TestCase
{
    private static function lookup()
    {
        $name = 'MispAttributeStubForThreatLevelLookup';
        if (!class_exists($name, false)) {
            $source = file_get_contents(__DIR__ . '/../Model/MispAttribute.php');
            $start = strpos($source, 'private function __threatLevelsById(');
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
                public $Event;
                public function run() { return $this->__threatLevelsById(); }
                ' . $method . '
            }');
        }
        $stub = new $name();
        $stub->Event = new stdClass();
        $stub->Event->ThreatLevel = new ThreatLevelLookupFakeModel();
        return $stub->run();
    }

    public function testEachThreatLevelIdMapsToItsOwnName()
    {
        $threatLevels = self::lookup();

        foreach (['1' => 'High', '2' => 'Medium', '3' => 'Low', '4' => 'Undefined'] as $id => $name) {
            $this->assertSame(['id' => (string)$id, 'name' => $name], $threatLevels[$id]);
        }
    }

    public function testUndefinedIsNotLeftEmpty()
    {
        $threatLevels = self::lookup();

        $this->assertSame('Undefined', ($threatLevels['4'] ?? [])['name'] ?? null);
        $this->assertArrayNotHasKey(0, $threatLevels);
    }
}

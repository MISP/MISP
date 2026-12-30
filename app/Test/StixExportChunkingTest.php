<?php

use PHPUnit\Framework\TestCase;

/**
 * StixExport gives the converter its input as one or more JSON files. Each
 * must be valid JSON and nothing may get lost, whatever the mix of events,
 * objects and attributes. Runs in separate processes so its stubs never
 * leak into the ones of other test files.
 */
class StixExportChunkingTest extends TestCase
{
    private function load(): void
    {
        if (!defined('APP')) {
            define('APP', __DIR__ . '/../');
        }
        if (!class_exists('App', false)) {
            eval('class App {
                public static function uses($c, $p = null) {}
            }');
        }
        if (!class_exists('Configure', false)) {
            eval('class Configure {
                public static $values = [];
                public static function read($k)
                {
                    return self::$values[$k] ?? null;
                }
            }');
        }
        if (!class_exists('File', false)) {
            eval('class File {
                public $path;
                public function __construct($path) { $this->path = $path; }
                public function write($data)
                {
                    return file_put_contents($this->path, $data) !== false;
                }
                public function append($data)
                {
                    return file_put_contents(
                        $this->path, $data, FILE_APPEND
                    ) !== false;
                }
                public function close() { return true; }
                public function delete() { return unlink($this->path); }
            }');
        }
        if (!class_exists('JSONConverterTool', false)) {
            eval('class JSONConverterTool {
                public static function convert($event, $admin, $raw)
                {
                    return $event;
                }
                public static function convertObject($object, $admin, $raw)
                {
                    return $object;
                }
            }');
        }
        if (!class_exists('ProcessTool', false)) {
            eval('class ProcessTool {
                public static function execute($command, $stdin, $stderr)
                {
                    return \'{"header": "", "footer": "", "separator": ""}\';
                }
            }');
        }
        require_once __DIR__ . '/../Lib/Tools/JsonTool.php';
        require_once __DIR__ . '/../Lib/Tools/FileAccessTool.php';
        require_once __DIR__ . '/../Lib/Tools/TmpFileTool.php';
        require_once __DIR__ . '/../Lib/Export/StixExport.php';
        if (!class_exists('ChunkingStixExport', false)) {
            // The small limit makes it easy to hit the split into files.
            eval('class ChunkingStixExport extends StixExport {
                protected $__attributes_limit = 3;
                protected $__default_version = "2.1";
                protected $__sane_versions = ["2.1"];
                public $converted = [];
                protected function __initiate_framing_params()
                {
                    return ["framing"];
                }
                protected function __parse_misp_data()
                {
                    foreach ($this->__filenames as $filename) {
                        $this->converted[] = file_get_contents($filename);
                        file_put_contents($filename . ".out", "[]");
                    }
                    return \'{"success": 1}\';
                }
            }');
        }
        Configure::$values['MISP.tmpdir'] = sys_get_temp_dir();
    }

    private static function mispAttribute(string $uuid): array
    {
        return ['uuid' => $uuid, 'type' => 'ip-dst', 'value' => '192.0.2.1'];
    }

    private static function event(
        string $uuid,
        int $attributes,
        int $objectAttributes = 0
    ): array {
        $event = ['Event' => ['uuid' => $uuid], 'Attribute' => [], 'Object' => []];
        for ($i = 0; $i < $attributes; $i++) {
            $event['Attribute'][] = self::mispAttribute("$uuid-a$i");
        }
        if ($objectAttributes > 0) {
            $object = ['uuid' => "$uuid-o", 'Attribute' => []];
            for ($i = 0; $i < $objectAttributes; $i++) {
                $object['Attribute'][] = self::mispAttribute("$uuid-o$i");
            }
            $event['Object'][] = $object;
        }
        return $event;
    }

    /**
     * @param string $scope Event, Object or Attribute
     * @param array $items What the export handler gets, in order
     * @return array[] The decoded files given to the converter
     */
    private function export(string $scope, array $items): array
    {
        $export = new ChunkingStixExport();
        $export->header(['scope' => $scope, 'returnFormat' => 'stix2']);
        foreach ($items as $item) {
            $export->handler($item);
        }
        $export->footer();
        $chunks = [];
        foreach ($export->converted as $i => $content) {
            $decoded = json_decode($content, true);
            $this->assertIsArray($decoded, "File $i is not valid JSON: $content");
            // An event above the limit is written without the wrapper.
            $chunks[] = $decoded['response'] ?? [$decoded];
        }
        return $chunks;
    }

    private function assertUuids(
        array $chunks,
        array $expected,
        ?string $key = null
    ): void {
        $found = [];
        foreach ($chunks as $chunk) {
            foreach ($key === null ? $chunk : $chunk[$key] as $item) {
                $found[] = $item['Event']['uuid']
                    ?? $item['Object']['uuid']
                    ?? $item['uuid'];
            }
        }
        sort($found);
        $this->assertSame($expected, $found);
    }

    /**
     * Without attributes the counter stays at 0, which must not be taken for
     * a file that has nothing in it yet.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testEventsWithoutAttributes(): void
    {
        $this->load();
        $chunks = $this->export(
            'Event',
            [self::event('e1', 0), self::event('e2', 0), self::event('e3', 0)]
        );
        $this->assertCount(1, $chunks);
        $this->assertUuids($chunks, ['e1', 'e2', 'e3']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testEventsWithAndWithoutAttributes(): void
    {
        $this->load();
        $chunks = $this->export(
            'Event',
            [self::event('e1', 0), self::event('e2', 2), self::event('e3', 0)]
        );
        $this->assertCount(1, $chunks);
        $this->assertUuids($chunks, ['e1', 'e2', 'e3']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testAttributesOfObjectsCount(): void
    {
        $this->load();
        $chunks = $this->export(
            'Event',
            [self::event('e1', 1, 1), self::event('e2', 1, 1)]
        );
        $this->assertCount(2, $chunks);
        $this->assertUuids($chunks, ['e1', 'e2']);
    }

    /**
     * The event that does not fit into a file starts the next one, which has
     * to be kept when the export ends there.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testLastEventAfterSplit(): void
    {
        $this->load();
        $chunks = $this->export(
            'Event',
            [self::event('e1', 2), self::event('e2', 2)]
        );
        $this->assertCount(2, $chunks);
        $this->assertUuids($chunks, ['e1', 'e2']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testEventsWithoutAttributesAfterSplit(): void
    {
        $this->load();
        $chunks = $this->export('Event', [
            self::event('e1', 2),
            self::event('e2', 2),
            self::event('e3', 0),
            self::event('e4', 0),
        ]);
        $this->assertUuids($chunks, ['e1', 'e2', 'e3', 'e4']);
    }

    /**
     * An event above the limit gets a file of its own.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testEventAboveLimit(): void
    {
        $this->load();
        $chunks = $this->export('Event', [
            self::event('e1', 0),
            self::event('e2', 5),
            self::event('e3', 0),
            self::event('e4', 0),
        ]);
        $this->assertUuids($chunks, ['e1', 'e2', 'e3', 'e4']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testNoEvents(): void
    {
        $this->load();
        $this->assertSame([], $this->export('Event', []));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testObjectsWithoutAttributes(): void
    {
        $this->load();
        $object = static function (string $uuid, int $attributes): array {
            $object = ['Object' => ['uuid' => $uuid], 'Attribute' => []];
            for ($i = 0; $i < $attributes; $i++) {
                $object['Attribute'][] = self::mispAttribute("$uuid-a$i");
            }
            return $object;
        };
        $chunks = $this->export(
            'Object',
            [$object('o1', 0), $object('o2', 0), $object('o3', 1)]
        );
        $this->assertCount(1, $chunks);
        $this->assertUuids($chunks, ['o1', 'o2', 'o3']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testLastAttributeAfterSplit(): void
    {
        $this->load();
        $attributes = [];
        foreach (range(1, 4) as $i) {
            $attributes[] = [
                'Attribute' => self::mispAttribute("a$i"),
                'Event' => [
                    'timestamp' => 0,
                    'Org' => ['uuid' => 'org'],
                    'Orgc' => ['uuid' => 'orgc'],
                ],
            ];
        }
        $chunks = $this->export('Attribute', $attributes);
        $this->assertCount(2, $chunks);
        $this->assertUuids($chunks, ['a1', 'a2', 'a3', 'a4'], 'Attribute');
    }
}

<?php
/**
 * JSON printed into a <script> block is read by the HTML parser before the
 * script runs, so the values in it must not carry < > & ' " as they are.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';
require_once __DIR__ . '/../Lib/Tools/JsonTool.php';
require_once __DIR__ . '/../Lib/cakephp/lib/Cake/Utility/CakeNumber.php';

if (!class_exists('ObjectReferencesController')) {
    class ObjectReferencesController
    {
        const TARGET_SEARCH_WINDOW = 20000;
    }
}

class ScriptJsonEncodingTest extends TestCase
{
    const TEXT = "a</p><!--b'\"&c";

    /** @var ViewTemplateHarness */
    private $view;

    protected function setUp(): void
    {
        $this->view = new ViewTemplateHarness();
    }

    /**
     * @param string $html
     * @param string $name
     * @return string[] the JSON assigned to `var $name` in each place
     */
    private function assigned($html, $name)
    {
        preg_match_all('/var ' . $name . ' = (.*);$/m', $html, $matches);
        $this->assertNotEmpty($matches[1], "no var $name");
        return $matches[1];
    }

    private function assertScriptSafe($json)
    {
        $this->assertNotRegExp('/[<>&\']/', $json);
    }

    public function testEncodeForScript()
    {
        $value = ['k' => self::TEXT, 'n' => [1, true, null]];
        $json = JsonTool::encodeForScript($value);

        $this->assertScriptSafe($json);
        $this->assertStringContainsString('"', $json);
        $this->assertSame($value, json_decode($json, true));
    }

    public function testObjectReferenceForm()
    {
        $html = $this->view->render('ObjectReferences/ajax/add.ctp', [
            'baseurl' => '',
            'object' => [
                'Object' => ['id' => 3, 'uuid' => self::TEXT, 'name' => self::TEXT],
                'Event' => ['id' => 1],
            ],
        ]);

        preg_match('#<script type="application/json" id="objRefAddConfig">(.*?)</script>#s', $html, $m);
        $this->assertNotEmpty($m, 'no objRefAddConfig');
        $this->assertScriptSafe($m[1]);
        $this->assertSame(self::TEXT, json_decode($m[1], true)['selfUuid']);
    }

    public function testAnalystDataThread()
    {
        $note = [
            'uuid' => '5bd7f6e0-0000-4000-8000-000000000004',
            'note_type' => 0,
            'note_type_name' => 'Note',
            'note' => self::TEXT,
            'authors' => self::TEXT,
        ];
        $html = $this->view->render('Elements/genericElements/Analyst_data/thread.ctp', [
            'baseurl' => '',
            'seed' => 1,
            'me' => ['Role' => ['perm_modify' => true], 'Organisation' => ['uuid' => '5bd7f6e0-0000-4000-8000-000000000006']],
            'shortDist' => [0 => self::TEXT],
            'notes' => [$note],
            'opinions' => [],
            'relationships_outbound' => [],
            'relationships_inbound' => [],
            'allCounts' => ['notesOpinions' => 1, 'relationships_outbound' => 0, 'relationships_inbound' => 0],
            'object_type' => 'Event',
            'object_uuid' => '5bd7f6e0-0000-4000-8000-000000000005',
        ]);

        foreach (['shortDist', 'notes', 'relationships', 'relationships_inbound', 'relationship_related_object'] as $name) {
            foreach ($this->assigned($html, $name) as $json) {
                $this->assertScriptSafe($json);
            }
        }
        $this->assertSame([$note], json_decode($this->assigned($html, 'notes')[0], true));
    }

    /** Only tracked files when this is a git checkout, so untracked local files are ignored. */
    private function filesUnder($directory, $extension)
    {
        $root = realpath($directory);
        $output = [];
        $status = 1;
        exec('git -C ' . escapeshellarg($root) . ' ls-files -z -- . 2>/dev/null', $output, $status);
        $paths = [];
        if ($status === 0) {
            $paths = array_filter(explode("\0", implode("\n", $output)));
        }
        if (!empty($paths)) {
            $paths = array_map(function ($path) use ($root) {
                return $root . '/' . trim($path);
            }, $paths);
        } else {
            foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)) as $file) {
                $paths[] = $file->getPathname();
            }
        }
        return array_values(array_filter($paths, function ($path) use ($extension) {
            return pathinfo($path, PATHINFO_EXTENSION) === $extension;
        }));
    }

    public function testControllersPassScriptSafeJsonToViews()
    {
        $found = [];
        foreach ($this->filesUnder(__DIR__ . '/../Controller', 'php') as $path) {
            // Both are printed into <script> blocks as they are.
            if (preg_match_all("/set\('(passedArgs|tagJSON)',\s*json_encode\(/", file_get_contents($path), $m)) {
                $found[] = basename($path) . ': ' . implode(', ', $m[1]);
            }
        }
        $this->assertSame([], $found);
    }
}

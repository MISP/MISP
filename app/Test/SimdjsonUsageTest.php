<?php
// Only PECL simdjson's decoder is used. The forks that add an encoder
// (simdjson_plus, JakubOnderka/simdjson_php) corrupt the heap on some input.

require_once __DIR__ . '/../Lib/Tools/TmpFileTool.php';
require_once __DIR__ . '/../Lib/Tools/JsonTool.php';

use PHPUnit\Framework\TestCase;

class SimdjsonUsageTest extends TestCase
{
    /** Every simdjson name app/ may mention: 'path' => [name => count]. */
    const ALLOWED = [
        'Lib/Tools/JsonTool.php' => [
            'SimdJsonException' => 1,
            'simdjson_decode' => 2,
            'simdjson_encode' => 1,
            'simdjson_is_valid' => 1,
        ],
    ];

    /** Third-party code, data, configuration and the tests themselves. */
    const SKIPPED = [
        'Config', 'Lib/cakephp', 'Plugin/CakeResque', 'Plugin/DebugKit',
        'Test', 'Vendor', 'files', 'tmp', 'vendor',
    ];

    public function testOnlyPeclSimdjsonIsUsed()
    {
        $app = realpath(__DIR__ . '/..');
        $filter = function ($file) use ($app) {
            $path = substr($file->getPathname(), strlen($app) + 1);
            if ($file->isLink()) {
                return false;
            }
            if ($file->isDir()) {
                return !in_array($path, self::SKIPPED, true);
            }
            return in_array($file->getExtension(), ['php', 'ctp'], true);
        };
        $files = new RecursiveIteratorIterator(
            new RecursiveCallbackFilterIterator(
                new RecursiveDirectoryIterator(
                    $app,
                    FilesystemIterator::SKIP_DOTS
                ),
                $filter
            )
        );
        $found = [];
        foreach ($files as $file) {
            $path = substr($file->getPathname(), strlen($app) + 1);
            $names = $this->scan(file_get_contents($file->getPathname()));
            if ($names) {
                $found[$path] = $names;
            }
        }
        ksort($found);
        $this->assertSame(
            self::ALLOWED,
            $found,
            'Use JsonTool; only PECL functions behind peclSimdjson().'
        );
    }

    public function testTheScannerSeesEveryForm()
    {
        $source = <<<'PHP'
<?php
simdjson_encode($x);
\simdjson_encode_to_stream($x, $r);
if (function_exists('simdjson_decode')) {}
call_user_func("simdjson_decode", $x);
new SimdJsonBase64Encode($x);
$f = SIMDJSON_PRETTY_PRINT;
json_decode($x, true);
// simdjson_decode($x);
PHP;
        $this->assertSame(
            [
                'SIMDJSON_PRETTY_PRINT' => 1,
                'SimdJsonBase64Encode' => 1,
                'simdjson_decode' => 2,
                'simdjson_encode' => 1,
                'simdjson_encode_to_stream' => 1,
            ],
            $this->scan($source)
        );
    }

    public function testExtremeDoublesSurviveEncoding()
    {
        $doubles = [
            -1.7976931348623157e308, 1.7976931348623157e308,
            -2.2250738585072014e-308, -5e-324, -1.2345678901234567e-300,
        ];
        $this->assertSame(
            $doubles,
            JsonTool::decode(JsonTool::encode($doubles, true))
        );
        $file = JsonTool::encodeBigArray($doubles);
        $this->assertSame($doubles, JsonTool::decode($file->intoString()));
    }

    public function testMixedKeysDecode()
    {
        $this->assertSame(
            [1 => 'a', 'b' => 'c', 2 => 'd', '' => 'e'],
            JsonTool::decode('{"1": "a", "b": "c", "2": "d", "": "e"}')
        );
    }

    /**
     * @param string $source
     * @return array<string, int> simdjson names => count
     */
    private function scan($source)
    {
        $kinds = [T_STRING, T_CONSTANT_ENCAPSED_STRING];
        if (defined('T_NAME_FULLY_QUALIFIED')) {
            $kinds[] = T_NAME_FULLY_QUALIFIED;
        }
        $names = [];
        foreach (token_get_all($source) as $token) {
            if (!is_array($token) || !in_array($token[0], $kinds, true)) {
                continue;
            }
            $name = ltrim(trim($token[1], '\'"'), '\\');
            if (preg_match('/^(simdjson_|SimdJson|SIMDJSON_)/', $name)) {
                $names[$name] = ($names[$name] ?? 0) + 1;
            }
        }
        ksort($names);
        return $names;
    }
}

<?php
// simdjson_plus 1.0.0's encoder writes past its buffer for some doubles; JSON
// is encoded with json_encode() until a fixed release exists.

require_once __DIR__ . '/../Lib/Tools/TmpFileTool.php';
require_once __DIR__ . '/../Lib/Tools/JsonTool.php';

use PHPUnit\Framework\TestCase;

class SimdjsonEncoderTest extends TestCase
{
    /** Third-party code, data, configuration and the tests themselves. */
    const SKIPPED = [
        'Config', 'Lib/cakephp', 'Plugin/CakeResque', 'Plugin/DebugKit',
        'Test', 'Vendor', 'files', 'tmp', 'vendor',
    ];

    public function testNothingUsesTheSimdjsonEncoder()
    {
        $app = realpath(__DIR__ . '/..');
        $filter = function ($file) use ($app) {
            $path = substr($file->getPathname(), strlen($app) + 1);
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
            $lines = $this->scan(file_get_contents($file->getPathname()));
            if ($lines) {
                $found[] = $path . ' (line ' . implode(', ', $lines) . ')';
            }
        }
        $this->assertSame([], $found, 'Encode JSON with JsonTool::encode().');
    }

    public function testTheScannerSeesEveryForm()
    {
        $source = <<<'PHP'
<?php
simdjson_encode($x);
\simdjson_encode_to_stream($x, $r);
if (function_exists('simdjson_encode')) {}
call_user_func("simdjson_encode", $x);
simdjson_decode($x, true);
json_encode($x);
PHP;
        $this->assertSame([2, 3, 4, 5], $this->scan($source));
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

    /**
     * @param string $source
     * @return int[] lines naming a simdjson encoder function
     */
    private function scan($source)
    {
        $kinds = [T_STRING, T_CONSTANT_ENCAPSED_STRING];
        if (defined('T_NAME_FULLY_QUALIFIED')) {
            $kinds[] = T_NAME_FULLY_QUALIFIED;
        }
        $lines = [];
        foreach (token_get_all($source) as $token) {
            if (!is_array($token) || !in_array($token[0], $kinds, true)) {
                continue;
            }
            $name = ltrim(trim($token[1], '\'"'), '\\');
            if (strpos($name, 'simdjson_encode') === 0) {
                $lines[] = $token[2];
            }
        }
        return $lines;
    }
}

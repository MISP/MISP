<?php
// JSON is decoded to arrays across app/: an object decoded from input must
// never reach a model condition, field or value.

use PHPUnit\Framework\TestCase;

class JsonDecodeAssocTest extends TestCase
{
    /**
     * Calls that keep objects on purpose: re-encoding that must keep {} apart
     * from [], or a consumer that wants stdClass. 'path[::function]' => count.
     */
    const ALLOWED = [
        'Controller/ApiController.php::__generateCurlQuery' => 1,
        'Controller/ServersController.php::__eventBlockRuleError' => 1,
        'Controller/SharingGroupBlueprintsController.php::index' => 1,
        'Controller/SharingGroupBlueprintsController.php::view' => 1,
        'Lib/Tools/EventTemplateValidator.php::loadSchema' => 1,
        'Lib/Tools/EventTemplateValidator.php::validateStructure' => 1,
        'Lib/Tools/AnalystProfile/ShippedProfileTool.php::copy' => 1,
        'Lib/Tools/GatheringFeedTool.php::settings' => 1,
        'Lib/Tools/MispQL/MispQLRunner.php::rows' => 1,
        'Lib/Tools/StixImportOptions.php::encodeDocument' => 1,
        'Model/AnalystProfile.php::__loadShippedProfiles' => 1,
        'Model/Server.php::attachRuleDescriptions' => 1,
        'Model/SharingGroupBlueprint.php::beforeSave' => 1,
        'Plugin/LinOTPAuth/Controller/Component/Auth/LinOTPAuthenticate.php::_linotp_verify' => 1,
        'View/Elements/genericElements/SingleViews/Fields/jsonField.ctp' => 1,
        'View/Elements/Api/View/response.ctp' => 1,
        'View/Elements/Servers/pull_rules_builder.ctp' => 1,
        'View/Elements/genericElementsBS5/Forms/json_field.ctp' => 2,
    ];

    /** Third-party code, data, configuration and the tests themselves. */
    const SKIPPED = [
        'Config', 'Lib/cakephp', 'Plugin/CakeResque', 'Plugin/DebugKit',
        'Test', 'Vendor', 'files', 'tmp', 'vendor',
    ];

    public function testJsonIsDecodedToArrays()
    {
        $unexpected = [];
        foreach ($this->callsWithoutAssoc() as $key => $lines) {
            $allowed = isset(self::ALLOWED[$key]) ? self::ALLOWED[$key] : 0;
            if (count($lines) > $allowed) {
                $unexpected[] = $key . ' (line ' . implode(', ', $lines) . ')';
            }
        }
        $this->assertSame(
            [],
            $unexpected,
            'Decode JSON with json_decode($json, true) or JsonTool::decode().'
        );
    }

    public function testTheAllowListIsCurrent()
    {
        $found = array_map('count', $this->callsWithoutAssoc());
        foreach (self::ALLOWED as $key => $allowed) {
            $this->assertSame(
                $allowed,
                isset($found[$key]) ? $found[$key] : 0,
                "Update the allow list entry for $key"
            );
        }
    }

    public function testTheScannerSeesEveryForm()
    {
        $source = <<<'PHP'
<?php
class Probe {
    public function flagged($x, $r, $o) {
        json_decode($x);
        \json_decode($x);
        json_decode($x, false, 512, JSON_THROW_ON_ERROR);
        simdjson_decode($x);
        $r->input('json_decode');
        $f = function () use ($x) { return json_decode($x); };
    }
    abstract protected function declared();
    public function safe($x, $r, $o) {
        json_decode($x, true);
        json_decode(substr($x, 0, strlen($x)), TRUE, 512);
        json_decode($x, associative: true);
        simdjson_decode($x, true);
        $r->input('json_decode', true);
        $o->json_decode($x);
        Tool::json_decode($x);
    }
}
json_decode($x);
PHP;
        $this->assertSame(
            [
                'Probe.php::flagged' => [4, 5, 6, 7, 8, 9],
                'Probe.php' => [22],
            ],
            $this->scan($source, 'Probe.php')
        );
    }

    /**
     * @return array<string, int[]> 'path[::function]' => lines
     */
    private function callsWithoutAssoc()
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
        $directory = new RecursiveDirectoryIterator(
            $app,
            FilesystemIterator::SKIP_DOTS
        );
        $files = new RecursiveIteratorIterator(
            new RecursiveCallbackFilterIterator($directory, $filter)
        );
        $found = [];
        foreach ($files as $file) {
            $source = file_get_contents($file->getPathname());
            $path = substr($file->getPathname(), strlen($app) + 1);
            $found += $this->scan($source, $path);
        }
        ksort($found);
        return $found;
    }

    /**
     * @param string $source
     * @param string $path
     * @return array<string, int[]> 'path[::function]' => lines
     */
    private function scan($source, $path)
    {
        $tokens = token_get_all($source);
        $count = count($tokens);
        $names = [T_STRING];
        if (defined('T_NAME_FULLY_QUALIFIED')) {
            $names[] = T_NAME_FULLY_QUALIFIED;
        }
        $found = [];
        $functions = [];
        $pending = null;
        $depth = 0;
        for ($i = 0; $i < $count; ++$i) {
            $token = $tokens[$i];
            $text = is_array($token) ? $token[1] : $token;
            if (is_array($token) && $token[0] === T_FUNCTION) {
                $next = $tokens[$this->skipBlank($tokens, $i + 1)];
                if (is_array($next) && $next[0] === T_STRING) {
                    $pending = $next[1];
                }
                continue;
            }
            if ($this->opensBrace($token)) {
                ++$depth;
                if ($pending !== null) {
                    $functions[] = [$pending, $depth];
                    $pending = null;
                }
                continue;
            }
            if ($text === ';') {
                $pending = null;
                continue;
            }
            if ($text === '}') {
                if ($functions && end($functions)[1] === $depth) {
                    array_pop($functions);
                }
                --$depth;
                continue;
            }

            $name = strtolower(ltrim(trim($text, '\'"'), '\\'));
            if (is_array($token) && in_array($token[0], $names, true)
                && in_array($name, ['json_decode', 'simdjson_decode'], true)
            ) {
                $before = $tokens[$this->skipBlank($tokens, $i - 1, -1)];
                if (is_array($before)
                    && in_array($before[0], $this->memberTokens(), true)
                ) {
                    continue;
                }
                $open = $this->skipBlank($tokens, $i + 1);
            } elseif (is_array($token) && $name === 'json_decode'
                && $token[0] === T_CONSTANT_ENCAPSED_STRING
            ) {
                $open = $this->skipBlank($tokens, $i - 1, -1);
                $callee = $this->skipBlank($tokens, $open - 1, -1);
                if ($tokens[$open] !== '(' || !is_array($tokens[$callee])
                    || strtolower($tokens[$callee][1]) !== 'input'
                ) {
                    continue;
                }
            } else {
                continue;
            }
            if (!isset($tokens[$open]) || $tokens[$open] !== '(') {
                continue;
            }
            $arguments = $this->arguments($tokens, $open);
            $assoc = isset($arguments[1]) ? $arguments[1] : '';
            if ($assoc === 'true'
                || in_array('associative:true', $arguments, true)
            ) {
                continue;
            }
            $key = $functions ? $path . '::' . end($functions)[0] : $path;
            $found[$key][] = $token[2];
        }
        return $found;
    }

    private function memberTokens()
    {
        $tokens = [T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW];
        if (defined('T_NULLSAFE_OBJECT_OPERATOR')) {
            $tokens[] = T_NULLSAFE_OBJECT_OPERATOR;
        }
        return $tokens;
    }

    private function opensBrace($token)
    {
        $opening = [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES];
        return $token === '{'
            || (is_array($token) && in_array($token[0], $opening, true));
    }

    private function isBlank($token)
    {
        $blank = [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT];
        return is_array($token) && in_array($token[0], $blank, true);
    }

    private function skipBlank(array $tokens, $i, $step = 1)
    {
        while (isset($tokens[$i]) && $this->isBlank($tokens[$i])) {
            $i += $step;
        }
        return $i;
    }

    /**
     * @return string[] Lower-cased argument texts, blanks dropped.
     */
    private function arguments(array $tokens, $open)
    {
        $arguments = [''];
        $depth = 0;
        for ($i = $open, $count = count($tokens); $i < $count; ++$i) {
            $token = $tokens[$i];
            $text = is_array($token) ? $token[1] : $token;
            if ($text === '(' || $text === '[' || $this->opensBrace($token)) {
                if ($depth++ === 0) {
                    continue;
                }
            } elseif (in_array($text, [')', ']', '}'], true)) {
                if (--$depth === 0) {
                    break;
                }
            } elseif ($text === ',' && $depth === 1) {
                $arguments[] = '';
                continue;
            }
            if (!$this->isBlank($token)) {
                $arguments[count($arguments) - 1] .= strtolower($text);
            }
        }
        return $arguments;
    }
}

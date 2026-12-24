<?php

use PHPUnit\Framework\TestCase;

class StrictImportConverterStub
{
    public static $report;

    public static function uses() {}

    public static function pythonBin()
    {
        return 'python';
    }

    public static function execute()
    {
        return json_encode(['success' => 1, 'stix_conversion' => self::$report]);
    }

    public static function readAndDelete()
    {
        return '{"Event":{"Galaxy":[{}]}}';
    }
}

class StixStrictImportTest extends TestCase
{
    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testRejectsBeforeGalaxyCaptureOrEventLookup(): void
    {
        defined('APP') || define('APP', __DIR__ . '/../');
        defined('DS') || define('DS', DIRECTORY_SEPARATOR);
        foreach (['App', 'AppModel', 'ProcessTool', 'FileAccessTool'] as $name) {
            class_alias(StrictImportConverterStub::class, $name);
        }
        require_once __DIR__ . '/TranslationStubs.php';
        require_once APP . 'Lib/Tools/JsonTool.php';
        require_once APP . 'Model/Event.php';

        // No ClassRegistry or database is available. Reaching either is a failure.
        $event = new Event();
        $user = ['Organisation' => ['uuid' => '03f8fcd4-04cd-41b6-9a7a-fbff14440bb5']];
        foreach ([[1, 0], [0, 1]] as [$warnings, $errors]) {
            StrictImportConverterStub::$report = ['counts' => compact('warnings', 'errors')];
            $conversion = [];
            $result = $event->upload_stix(
                $user, 'upload', '2', '', false, 0, null, false, false, 0, null, false, $conversion, true
            );
            $this->assertFalse($result['saved']);
            $this->assertSame(StrictImportConverterStub::$report, $result['stix_conversion']);
            $this->assertSame($conversion, $result['stix_conversion']);
        }
    }
}

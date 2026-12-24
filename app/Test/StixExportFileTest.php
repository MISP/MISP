<?php

use PHPUnit\Framework\TestCase;

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package = null) {}
    }
}

require_once __DIR__ . '/../Lib/Tools/TmpFileTool.php';
require_once __DIR__ . '/../Lib/Tools/StixExportFile.php';

class StixExportFileTest extends TestCase
{
    public function testCountsAreSeparateFromTheDocument(): void
    {
        $file = new StixExportFile(['warnings' => 3, 'errors' => 1, 'detail' => 'internal']);
        $body = '{"type":"bundle","objects":[]}';
        $file->write($body);
        $this->assertSame([
            'X-MISP-STIX-Warnings' => '3',
            'X-MISP-STIX-Errors' => '1',
        ], $file->conversionHeaders());
        $this->assertSame($body, $file->intoString());
    }

    public function testOnlyPositiveCountsEmitHeaders(): void
    {
        foreach ([[], ['warnings' => 0, 'errors' => 0], ['errors' => -1, 'warnings' => 'detail']] as $counts) {
            $this->assertSame([], (new StixExportFile($counts))->conversionHeaders());
        }
        $file = new StixExportFile(['warnings' => 0, 'errors' => 2]);
        $this->assertSame(['X-MISP-STIX-Errors' => '2'], $file->conversionHeaders());
    }
}

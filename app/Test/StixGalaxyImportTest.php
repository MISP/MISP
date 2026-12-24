<?php
require_once __DIR__ . '/ViewTemplateHarness.php';
require_once __DIR__ . '/../Lib/Tools/StixGalaxyImport.php';

use PHPUnit\Framework\TestCase;

class StixGalaxyImportTest extends TestCase
{
    public function testCleanCaptureAddsNoReport(): void
    {
        $summary = new StixGalaxyImport();
        $summary->record(['failed' => 0, 'ignored' => 0, 'errors' => []]);
        $report = [];
        $summary->addTo($report);
        $this->assertSame([], $report);
    }

    public function testAggregateWithoutExposingInternalMessages(): void
    {
        $summary = new StixGalaxyImport();
        $summary->record(['failed' => 1, 'ignored' => 2, 'errors' => ['private']]);
        $summary->record(['failed' => 0, 'ignored' => 1, 'errors' => []]);
        $report = [
            'counts' => ['warnings' => 15, 'errors' => 2],
            'warnings' => array_fill(0, 10, 'Parser warning'),
        ];
        $summary->addTo($report);
        $this->assertSame(['failed' => 1, 'ignored' => 3, 'reported_errors' => 1], $report['galaxy_import']);
        $this->assertSame(['warnings' => 16, 'errors' => 2], $report['counts']);
        $this->assertCount(10, $report['warnings']);
        $this->assertStringContainsString('Galaxy cluster', $report['warnings'][0]);
        $this->assertStringNotContainsString('private', json_encode($report));
    }

    public function testGalaxyOnlyWarningAppearsInBrowserNotice(): void
    {
        $summary = new StixGalaxyImport();
        $summary->record(['failed' => 1, 'ignored' => 2, 'errors' => ['private']]);
        $report = [];
        $summary->addTo($report);
        $html = (new ViewTemplateHarness())->render('Elements/Flash/stix_import.ctp', [
            'message' => 'Imported',
            'params' => $report,
        ]);
        $this->assertStringContainsString('Warnings: 1', $html);
        $this->assertStringContainsString('Galaxy cluster import attempts failed: 1. Ignored: 2.', $html);
        $this->assertStringNotContainsString('private', $html);
    }

    public function testRelationErrorAloneTriggersWarning(): void
    {
        $summary = new StixGalaxyImport();
        $summary->record(['failed' => 0, 'ignored' => 0, 'errors' => ['Relation error']]);
        $report = [];
        $summary->addTo($report);
        $this->assertSame(1, $report['counts']['warnings']);
        $this->assertSame(1, $report['galaxy_import']['reported_errors']);
    }
}

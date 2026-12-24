<?php
require_once __DIR__ . '/ViewTemplateHarness.php';

use PHPUnit\Framework\TestCase;

class StixImportNoticeTest extends TestCase
{
    private function render(array $messages, int $warnings, int $errors): string
    {
        return (new ViewTemplateHarness())->render('Elements/Flash/stix_import.ctp', [
            'message' => 'Imported',
            'params' => [
                'counts' => ['warnings' => $warnings, 'errors' => $errors],
                'warnings' => $messages,
            ],
        ]);
    }

    public function testWarningDetailsAreEscapedAndShowTruncation(): void
    {
        $html = $this->render(['Unknown <field> & label'], 12, 0);
        $this->assertStringContainsString('Unknown &lt;field&gt; &amp; label', $html);
        $this->assertStringContainsString('Showing 1 of 12 warnings.', $html);
        $this->assertStringNotContainsString('Some content may be missing', $html);
    }

    public function testErrorsWithoutWarningText(): void
    {
        $html = $this->render([], 0, 3);
        $this->assertStringContainsString('Conversion errors: 3', $html);
        $this->assertStringContainsString('Some content may be missing', $html);
        $this->assertStringNotContainsString('<details', $html);
    }
}

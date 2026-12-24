<?php
App::uses('TmpFileTool', 'Tools');

/** Keep converter diagnostics out of the STIX document. */
class StixExportFile extends TmpFileTool
{
    private $counts;

    public function __construct(array $counts)
    {
        parent::__construct();
        $this->counts = $counts;
    }

    public function conversionHeaders(): array
    {
        $headers = [];
        foreach (['warnings' => 'X-MISP-STIX-Warnings', 'errors' => 'X-MISP-STIX-Errors'] as $key => $name) {
            $count = $this->counts[$key] ?? 0;
            if (is_int($count) && $count > 0) {
                $headers[$name] = (string)$count;
            }
        }
        return $headers;
    }
}

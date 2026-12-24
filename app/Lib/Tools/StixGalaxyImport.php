<?php
/**
 * Summarise capture attempts across the event and all its attributes.
 * A cluster can occur on several records. A successful capture can also
 * report errors saving relations. Never forward database error text.
 */
class StixGalaxyImport
{
    private $failed = 0;
    private $ignored = 0;
    private $errors = 0;

    public function record(array $result): void
    {
        $this->failed += $result['failed'];
        $this->ignored += $result['ignored'];
        $this->errors += count($result['errors']);
    }

    public function addTo(array &$conversion): void
    {
        if (!$this->failed && !$this->ignored && !$this->errors) {
            return;
        }
        $conversion += [
            'counts' => ['warnings' => 0, 'errors' => 0],
            'warnings' => [],
        ];
        $conversion['galaxy_import'] = [
            'failed' => $this->failed,
            'ignored' => $this->ignored,
            'reported_errors' => $this->errors,
        ];
        ++$conversion['counts']['warnings'];
        array_unshift($conversion['warnings'], __(
            'Galaxy cluster import attempts failed: %s. Ignored: %s. Errors reported, including relation errors: %s.',
            $this->failed,
            $this->ignored,
            $this->errors
        ));
        $conversion['warnings'] = array_slice($conversion['warnings'], 0, 10);
    }
}

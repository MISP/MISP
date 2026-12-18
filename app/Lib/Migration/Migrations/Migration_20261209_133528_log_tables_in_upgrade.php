<?php

App::uses('AbstractMigration', 'Migration');
App::uses('BackgroundJobsTool', 'Tools');
App::uses('Job', 'Model');
App::uses('LogTableUpgrade', 'Migration');
App::uses('TablePreflight', 'Migration');

/**
 * Bring logs and audit_logs to their 3.0 layout. Each is swapped for an
 * empty table at the target (LogTableUpgrade), which takes new log entries
 * at once, and the old rows are copied back newest first: here when few are
 * left and the run is on the CLI, otherwise by a background job while the
 * instance is live. Rewriting a 100-200 GB logs table in place would keep
 * the upgrade offline for hours.
 *
 * The swap is engine-specific DDL with its own lock wait, so it runs in
 * beforeUp(), where a busy table can defer, instead of being declared in up().
 */
class Migration_20261209_133528_log_tables_in_upgrade extends AbstractMigration
{
    public $description = 'Log tables: swap in the 3.0 layout, copy the old rows back with the instance live';

    /**
     * Nothing the session data is built from changes.
     *
     * @var bool
     */
    public $requiresLogout = false;

    const JOB_TYPE = 'log tables upgrade';

    /** A run from the CLI copies a table back itself up to this many rows. */
    const INLINE_ROWS = 1000000;

    /** @var LogTableUpgrade|null */
    private $upgrade = null;

    /** @var bool Whether this run holds LogTableUpgrade's lock. */
    private $locked = false;

    /** @var array Tables this run swapped. */
    private $swapped = array();

    /** @var array|null */
    private $decision = null;

    /**
     * Swap every table not yet at the target, under the lock that keeps a
     * LogTables run out; it stays held until afterUp().
     *
     * @return bool
     * @throws MigrationDeferredException
     */
    public function beforeUp()
    {
        $this->decision = null;
        $this->swapped = array();
        $this->upgrade = null;
        $upgrade = $this->upgrade();
        $tables = array_keys(LogTableUpgrade::TARGETS);
        $pending = array_filter($tables, function ($table) use ($upgrade) {
            return $upgrade->status($table)['state'] !== 'current';
        });
        if (empty($pending)) {
            return true;
        }
        if (!$upgrade->lock()) {
            $this->defer('Another Console/cake LogTables run is working on the log tables. Let it finish, then run the upgrade again.');
        }
        $this->locked = true;
        try {
            $states = array();
            foreach ($tables as $table) {
                $states[$table] = $upgrade->status($table)['state'];
                if ($states[$table] === 'conflict') {
                    $this->defer(self::conflict($table));
                }
            }
            foreach ($tables as $table) {
                if ($states[$table] !== 'old') {
                    continue;
                }
                try {
                    $upgrade->swap($table);
                } catch (RuntimeException $e) {
                    $this->defer($e->getMessage());
                }
                $this->swapped[] = $table;
            }
        } catch (Exception $e) {
            $this->release();
            throw $e;
        }
        return true;
    }

    /**
     * No DDL. The decision is noted, so that it reaches the update log and
     * the dry run.
     *
     * @param SchemaBuilder $schema
     * @return void
     */
    public function up(SchemaBuilder $schema)
    {
        foreach ($this->decision()['lines'] as $line) {
            $schema->note($line);
        }
    }

    /**
     * @return array
     */
    public function forecast()
    {
        return $this->decision()['lines'];
    }

    /**
     * @return bool
     * @throws Exception When a copy stops or the job cannot be queued; a
     *   re-run carries on from there.
     */
    public function afterUp()
    {
        $decision = $this->decision();
        try {
            foreach ($decision['tables'] as $table => $plan) {
                if ($plan['action'] === 'copy') {
                    $this->upgrade()->complete($table);
                }
            }
        } finally {
            // Before queueing: the job takes the lock on its own connection.
            $this->release();
        }
        if ($decision['job']) {
            $this->inspector()->flushSchemaCacheFiles();
            ClassRegistry::init('Job')->enqueueOnce(
                'SYSTEM',
                Job::WORKER_DEFAULT,
                self::JOB_TYPE,
                $this->id(),
                'Queued by the upgrade.',
                BackgroundJobsTool::DEFAULT_QUEUE,
                BackgroundJobsTool::CMD_ADMIN,
                array('jobLogTablesUpgrade')
            );
        }
        return true;
    }

    /**
     * What to do with each table, from where it stands.
     *
     * @param array $state 'tables' => table => array('state' (as
     *   LogTableUpgrade::status() gives it), 'rows', 'need' (what is left to
     *   copy, LogTableUpgrade::remaining()), 'swapped' (by this run)); 'free'
     *   (bytes free in the database server's data directory, null when it
     *   cannot be read), 'path', 'cli', 'backgroundJobs'
     * @return array 'tables' => table => array('action' ('none', 'copy',
     *   'queue', 'command' or 'short'), 'line'); 'lines'; 'job' (whether to
     *   queue the background copy)
     */
    public static function decide(array $state)
    {
        $tables = $lines = array();
        $job = false;
        foreach ($state['tables'] as $table => $tableState) {
            $tables[$table] = self::plan($table, $tableState, $state);
            $lines[] = $tables[$table]['line'];
            $job = $job || $tables[$table]['action'] === 'queue';
        }
        if (isset($state['tables']['logs']) && ($state['tables']['logs']['state'] === 'old' || $state['tables']['logs']['swapped'])) {
            $lines[] = 'Restart PHP-FPM or Apache when convenient: until then the web server keeps the old logs layout in its cache and replaces 4-byte characters such as emoji in new log entries.';
        }
        return array('tables' => $tables, 'lines' => $lines, 'job' => $job);
    }

    /**
     * @param string $table
     * @param array $tableState
     * @param array $state
     * @return array
     */
    private static function plan($table, array $tableState, array $state)
    {
        $legacy = LogTableUpgrade::legacyName($table);
        switch ($tableState['state']) {
            case 'current':
                return self::outcome('none', sprintf('%s: already at the 3.0 layout.', $table));
            case 'conflict':
                return self::outcome('none', self::conflict($table));
            case 'old':
                $head = sprintf('%s: swaps in an empty table at the 3.0 layout, which takes new log entries at once.', $table);
                break;
            default:
                $head = $tableState['swapped']
                    ? sprintf('%s: swapped for an empty table at the 3.0 layout, which takes new log entries from now on.', $table)
                    : sprintf('%s: at the 3.0 layout, with old rows left in %s.', $table, $legacy);
        }
        $rows = number_format($tableState['rows']);
        if ($state['free'] !== null && $state['free'] < $tableState['need']) {
            return self::outcome('short', $head . sprintf(
                ' Copying the old rows back needs about %s free in %s, and %s is: they stay in %s, and the log views show only newer entries, until there is room and Console/cake LogTables upgrade copies them.',
                TablePreflight::bytes($tableState['need']),
                $state['path'],
                TablePreflight::bytes($state['free']),
                $legacy
            ));
        }
        if ($state['cli'] && $tableState['rows'] <= self::INLINE_ROWS) {
            return self::outcome('copy', $head . sprintf(' Copies the old rows back now (about %s), then drops %s.', $rows, $legacy));
        }
        if (!$state['backgroundJobs']) {
            return self::outcome('command', $head . sprintf(
                ' Background jobs are off: copy the old rows back (about %s) with Console/cake LogTables upgrade, then drop %s with Console/cake LogTables finish. Until then the log views show only newer entries.',
                $rows,
                $legacy
            ));
        }
        return self::outcome('queue', $head . sprintf(
            ' A background job copies the old rows back (about %s), newest first, then drops %s; the log views fill in meanwhile, and the instance can be live.',
            $rows,
            $legacy
        ));
    }

    /**
     * @param string $table
     * @return string
     */
    private static function conflict($table)
    {
        $legacy = LogTableUpgrade::legacyName($table);
        return sprintf('%s is not at the 3.0 layout, but %s exists: rename or drop %s, then run the upgrade again.', $table, $legacy, $legacy);
    }

    /**
     * @param string $action
     * @param string $line
     * @return array
     */
    private static function outcome($action, $line)
    {
        return array('action' => $action, 'line' => $line);
    }

    /**
     * @return array
     */
    private function decision()
    {
        if ($this->decision === null) {
            $this->decision = self::decide($this->state());
        }
        return $this->decision;
    }

    /**
     * @return array
     */
    private function state()
    {
        $upgrade = $this->upgrade();
        $tables = array();
        foreach (array_keys(LogTableUpgrade::TARGETS) as $table) {
            $status = $upgrade->status($table);
            $tables[$table] = LogTableUpgrade::remaining($status) + array(
                'state' => $status['state'],
                'swapped' => in_array($table, $this->swapped, true),
            );
        }
        $free = $upgrade->freeSpace();
        return array(
            'tables' => $tables,
            'free' => $free === null ? null : $free['free'],
            'path' => $free === null ? null : $free['path'],
            'cli' => PHP_SAPI === 'cli',
            'backgroundJobs' => (bool)Configure::read('MISP.background_jobs'),
        );
    }

    /**
     * @return LogTableUpgrade
     */
    private function upgrade()
    {
        if ($this->upgrade === null) {
            $this->upgrade = new LogTableUpgrade($this->inspector());
        }
        return $this->upgrade;
    }

    /**
     * @return void
     */
    private function release()
    {
        if ($this->locked) {
            $this->locked = false;
            $this->upgrade()->unlock();
        }
    }
}

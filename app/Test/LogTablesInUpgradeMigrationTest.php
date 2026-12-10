<?php
/**
 * What the upgrade does with each log table: copy it back itself, queue the
 * background copy, print the command, or leave the rows where they are for
 * want of disk. The swap and the copy need a database; these drive the
 * decision alone.
 */

require_once __DIR__ . '/MigrationLedgerStubs.php';
require_once APPLIBS . 'Migration/LogTableUpgrade.php';
require_once APPLIBS . 'Migration/TablePreflight.php';
require_once APPLIBS . 'Migration/Migrations/Migration_20261209_133528_log_tables_in_upgrade.php';

use PHPUnit\Framework\TestCase;

class LogTablesInUpgradeMigrationTest extends TestCase
{
    const MIGRATION = 'Migration_20261209_133528_log_tables_in_upgrade';

    const GB = 1073741824;

    /** Both tables just swapped by a CLI run, a large logs, free disk unknown. */
    const SWAPPED = array(
        'tables' => array(
            'logs' => array('state' => 'copying', 'rows' => 250000000, 'need' => 200 * self::GB, 'swapped' => true),
            'audit_logs' => array('state' => 'copying', 'rows' => 5000, 'need' => 4000000, 'swapped' => true),
        ),
        'free' => null,
        'path' => null,
        'cli' => true,
        'backgroundJobs' => true,
    );

    /**
     * @param array $changes Merged one level deep, so a table can be changed alone.
     * @return array
     */
    private static function decide(array $changes = array())
    {
        $state = self::SWAPPED;
        foreach ($changes as $key => $value) {
            if ($key === 'tables') {
                foreach ($value as $table => $tableChanges) {
                    $state['tables'][$table] = $tableChanges + $state['tables'][$table];
                }
            } else {
                $state[$key] = $value;
            }
        }
        $class = self::MIGRATION;
        return $class::decide($state);
    }

    public function testALargeTableGoesToTheJobAndASmallOneIsCopiedHere()
    {
        $decision = self::decide();
        $this->assertSame('queue', $decision['tables']['logs']['action']);
        $this->assertStringContainsString('newest first, then drops logs_legacy', $decision['tables']['logs']['line']);
        $this->assertSame('copy', $decision['tables']['audit_logs']['action']);
        $this->assertStringContainsString('then drops audit_logs_legacy', $decision['tables']['audit_logs']['line']);
        $this->assertTrue($decision['job']);
    }

    public function testTwoSmallTablesQueueNothing()
    {
        $decision = self::decide(array('tables' => array('logs' => array('rows' => 1000000, 'need' => self::GB))));
        $this->assertSame('copy', $decision['tables']['logs']['action']);
        $this->assertFalse($decision['job']);
    }

    public function testARunFromTheWebLeavesEvenASmallCopyToTheJob()
    {
        $decision = self::decide(array('cli' => false));
        $this->assertSame('queue', $decision['tables']['audit_logs']['action']);
        $this->assertTrue($decision['job']);
    }

    public function testWithoutBackgroundJobsTheCommandsArePrinted()
    {
        $decision = self::decide(array('backgroundJobs' => false));
        $this->assertSame('command', $decision['tables']['logs']['action']);
        $this->assertStringContainsString('Console/cake LogTables upgrade', $decision['tables']['logs']['line']);
        $this->assertStringContainsString('Console/cake LogTables finish', $decision['tables']['logs']['line']);
        $this->assertSame('copy', $decision['tables']['audit_logs']['action']);
        $this->assertFalse($decision['job']);
    }

    public function testDiskKnownToBeShortLeavesTheRowsWhereTheyAre()
    {
        $decision = self::decide(array('free' => 50 * self::GB, 'path' => '/var/lib/mysql/'));
        $this->assertSame('short', $decision['tables']['logs']['action']);
        $line = $decision['tables']['logs']['line'];
        $this->assertStringContainsString('needs about 200', $line);
        $this->assertStringContainsString('/var/lib/mysql/', $line);
        $this->assertStringContainsString('Console/cake LogTables upgrade', $line);
        $this->assertSame('copy', $decision['tables']['audit_logs']['action']);
        $this->assertFalse($decision['job']);
    }

    public function testDiskThatCannotBeReadDoesNotStopTheCopy()
    {
        $this->assertSame('queue', self::decide(array('free' => null))['tables']['logs']['action']);
        $this->assertSame('queue', self::decide(array('free' => 300 * self::GB, 'path' => '/var/lib/mysql/'))['tables']['logs']['action']);
    }

    public function testTablesAtTheTargetAreLeftAlone()
    {
        $decision = self::decide(array('tables' => array(
            'logs' => array('state' => 'current', 'rows' => 0, 'need' => 0, 'swapped' => false),
            'audit_logs' => array('state' => 'current', 'rows' => 0, 'need' => 0, 'swapped' => false),
        )));
        $this->assertSame(array('logs: already at the 3.0 layout.', 'audit_logs: already at the 3.0 layout.'), $decision['lines']);
        $this->assertFalse($decision['job']);
    }

    public function testACopyAnEarlierRunLeftIsCarriedOn()
    {
        $decision = self::decide(array('tables' => array('logs' => array('swapped' => false))));
        $this->assertSame('queue', $decision['tables']['logs']['action']);
        $this->assertStringStartsWith('logs: at the 3.0 layout, with old rows left in logs_legacy.', $decision['tables']['logs']['line']);
    }

    public function testACopiedTableIsDroppedHereFromTheCli()
    {
        $decision = self::decide(array('tables' => array('logs' => array('state' => 'copied', 'rows' => 0, 'need' => 0, 'swapped' => false))));
        $this->assertSame('copy', $decision['tables']['logs']['action']);
        $this->assertFalse($decision['job']);
    }

    public function testTheDryRunSaysWhatTheSwapWillDo()
    {
        $decision = self::decide(array('tables' => array(
            'logs' => array('state' => 'old', 'swapped' => false),
            'audit_logs' => array('state' => 'old', 'swapped' => false),
        )));
        $this->assertStringStartsWith('logs: swaps in an empty table at the 3.0 layout', $decision['tables']['logs']['line']);
        $this->assertSame('queue', $decision['tables']['logs']['action']);
    }

    public function testOnlyASwapOfLogsAsksForAWebServerRestart()
    {
        $restart = function (array $decision) {
            return count(array_filter($decision['lines'], function ($line) {
                return strpos($line, 'Restart PHP-FPM or Apache') === 0;
            }));
        };
        $this->assertSame(1, $restart(self::decide()));
        $this->assertSame(1, $restart(self::decide(array('tables' => array('logs' => array('state' => 'old', 'swapped' => false))))));
        $this->assertSame(0, $restart(self::decide(array('tables' => array('logs' => array('swapped' => false))))));
    }

    public function testAConflictSaysWhatToRename()
    {
        $decision = self::decide(array('tables' => array('audit_logs' => array('state' => 'conflict', 'rows' => 0, 'need' => 0, 'swapped' => false))));
        $this->assertSame('none', $decision['tables']['audit_logs']['action']);
        $this->assertStringContainsString('rename or drop audit_logs_legacy', $decision['tables']['audit_logs']['line']);
    }

    public function testItIsNotOfflineAndKeepsSessions()
    {
        $class = self::MIGRATION;
        $migration = new $class();
        $this->assertFalse($migration->offline);
        $this->assertFalse($migration->requiresLogout);
    }

    public function testRemainingWorkFollowsTheCopiedIdRange()
    {
        $status = array('state' => 'copying', 'rows' => 1000, 'bytes' => 1000000, 'first' => 1, 'last' => 1000, 'next' => 251);
        $this->assertSame(array('rows' => 250, 'need' => (int)ceil(1000000 * LogTableUpgrade::SPACE_FACTOR * 0.25)), LogTableUpgrade::remaining($status));
        $this->assertSame(array('rows' => 0, 'need' => 0), LogTableUpgrade::remaining(array('state' => 'copied') + $status));
        $this->assertSame(array('rows' => 0, 'need' => 0), LogTableUpgrade::remaining(array('state' => 'current')));
        $this->assertSame(array('rows' => 7, 'need' => 99), LogTableUpgrade::remaining(array('state' => 'old', 'rows' => 7, 'need' => 99)));
    }
}

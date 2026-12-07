<?php
require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

/**
 * An organisation admin reads the values of a log row only when the record
 * the row is about is their organisation's, and a search on those values
 * matches no other row.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class LogTargetAccessTest extends TestCase
{
    protected function setUp(): void
    {
        require_once __DIR__ . '/LogTargetAccessStubs.php';
        LogTestWorld::reset();
    }

    public static function modes(): array
    {
        return ['logs' => [false], 'audit_logs' => [true]];
    }

    /**
     * @dataProvider modes
     */
    public function testOrgAdminReadsOnlyTheirOrganisationsRecords($byEventId)
    {
        $access = new LogTargetAccess(LogTestWorld::ADMIN, $byEventId);
        $readable = LogTestWorld::targets(LogTestWorld::READABLE);
        $hidden = LogTestWorld::targets(LogTestWorld::HIDDEN);

        $this->assertSame(
            array_fill(0, count($readable), true),
            $access->readable($readable)
        );
        $this->assertSame(
            array_fill(0, count($hidden), false),
            $access->readable($hidden)
        );
    }

    public function testRecordThatIsGoneIsHidden()
    {
        $access = new LogTargetAccess(LogTestWorld::ADMIN);
        unset(LogTestWorld::$tables['attributes'][10]);
        $result = $access->readable(LogTestWorld::targets([
            ['Attribute', 10, 1],
        ]));
        $this->assertSame([false], $result);
    }

    public function testAuditRowWithoutAnEventIsHidden()
    {
        $access = new LogTargetAccess(LogTestWorld::ADMIN, true);
        $result = $access->readable(LogTestWorld::targets([
            ['Attribute', 10, null],
            ['Event', 1, 0],
        ]));
        $this->assertSame([false, false], $result);
    }

    /**
     * @dataProvider modes
     */
    public function testSiteAdminReadsEverythingWithoutAQuery($byEventId)
    {
        $access = new LogTargetAccess(LogTestWorld::SITE_ADMIN, $byEventId);
        $targets = LogTestWorld::targets(
            array_merge(LogTestWorld::READABLE, LogTestWorld::HIDDEN)
        );
        $this->assertNotContains(false, $access->readable($targets));
        $this->assertSame([], $access->readableCondition('Log'));
        $this->assertSame(0, LogTestWorld::$queries);
    }

    /**
     * @dataProvider modes
     */
    public function testConditionAgreesWithReadable($byEventId)
    {
        $alias = $byEventId ? 'AuditLog' : 'Log';
        $access = new LogTargetAccess(LogTestWorld::ADMIN, $byEventId);
        $targets = LogTestWorld::targets(
            array_merge(LogTestWorld::READABLE, LogTestWorld::HIDDEN)
        );
        $condition = $access->readableCondition($alias);
        foreach ($access->readable($targets) as $key => $readable) {
            $this->assertSame(
                $readable,
                LogTestConditions::matches($condition, $targets[$key], $alias),
                json_encode($targets[$key])
            );
        }
    }

    public function testHiddenRowsFailsClosedOnRowsReadWithoutTheirTarget()
    {
        $access = new LogTargetAccess(LogTestWorld::ADMIN);
        $results = [
            ['Log' => ['model' => 'Attribute', 'model_id' => 10]],
            ['Log' => ['model' => 'Attribute', 'model_id' => 20]],
            ['Log' => ['title' => 'no target read']],
            [0 => ['count' => 3]],
        ];
        $this->assertSame([1, 2], $access->hiddenRows($results, 'Log'));
    }

    /**
     * @dataProvider modes
     */
    public function testQueriesPerPageDoNotGrowWithThePage($byEventId)
    {
        $all = LogTestWorld::targets(
            array_merge(LogTestWorld::READABLE, LogTestWorld::HIDDEN)
        );
        $counts = [];
        foreach ([1, 40] as $copies) {
            LogTestWorld::$queries = 0;
            $page = array_merge(...array_fill(0, $copies, $all));
            (new LogTargetAccess(LogTestWorld::ADMIN, $byEventId))
                ->readable($page);
            $counts[] = LogTestWorld::$queries;
        }
        $this->assertSame($counts[0], $counts[1]);
        // One per table holding records, then events, users, sharing groups.
        $this->assertLessThanOrEqual($byEventId ? 6 : 14, $counts[1]);
    }
}

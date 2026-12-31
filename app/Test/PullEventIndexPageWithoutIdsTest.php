<?php
/**
 * Server::getEventIdsFromServer() pages through a remote's event index. A page
 * that holds no event IDs, such as {"response":[]} from a remote whose
 * responses are rewritten on the way, counts as an empty page instead of
 * failing in max() (#11426).
 *
 * Pure PHPUnit, no CakePHP bootstrap, no DB (the app/Test convention):
 * getEventIndexFromServer() is replaced by one that returns the given pages,
 * and $all = true skips the blocklist and local-event filters.
 */

require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package)
        {
        }
    }
}
if (!class_exists('AppModel', false)) {
    class AppModel
    {
    }
}
if (!class_exists('Configure', false)) {
    class Configure
    {
        public static function read($key = null)
        {
            return null;
        }
    }
}
require_once __DIR__ . '/TranslationStubs.php';
require_once __DIR__ . '/../Lib/Tools/ServerSyncTool.php';
require_once __DIR__ . '/../Model/Server.php';

class PullEventIndexPageWithoutIdsSync extends ServerSyncTool
{
    public $messages = [];

    public function __construct()
    {
    }

    public function debug($message)
    {
        $this->messages[] = $message;
    }
}

class PullEventIndexPageWithoutIdsServer extends Server
{
    /** @var array Each page as [index as decoded from the response, X-Result-Count in pages or null] */
    public $pages = [];
    /** @var int[] The page numbers asked for */
    public $requested = [];

    public function getEventIndexFromServer(ServerSyncTool $serverSync, $ignoreFilterRules = false, array $pagination = [], &$resultCount = null)
    {
        $this->requested[] = $pagination['page'];
        if (empty($this->pages)) {
            throw new RuntimeException("Page {$pagination['page']} asked for, after the last given page");
        }
        list($index, $countInPages) = array_shift($this->pages);
        // The count is given in pages, so the tests don't depend on the page size.
        $resultCount = $countInPages === null ? null : (int)($countInPages * $pagination['limit']);
        return $index;
    }
}

class PullEventIndexPageWithoutIdsTest extends TestCase
{
    private function eventUuids(array $pages, &$requested = null, &$messages = null)
    {
        $server = (new ReflectionClass('PullEventIndexPageWithoutIdsServer'))->newInstanceWithoutConstructor();
        $server->pages = $pages;
        $sync = new PullEventIndexPageWithoutIdsSync();
        $method = new ReflectionMethod('Server', 'getEventIdsFromServer');
        $method->setAccessible(true);
        $uuids = $method->invoke($server, $sync, true);
        $requested = $server->requested;
        $messages = $sync->messages;
        return $uuids;
    }

    private static function events(...$ids)
    {
        $events = [];
        foreach ($ids as $id) {
            $events[] = ['id' => (string)$id, 'uuid' => "uuid-$id"];
        }
        return $events;
    }

    public function testWrappedEmptyPageEndsThePull()
    {
        // #11426: no X-Result-Count, and the page after the last one came back as {"response":[]}
        $uuids = $this->eventUuids([
            [self::events(1, 2, 3), null],
            [['response' => []], null],
        ], $requested, $messages);
        $this->assertSame(['uuid-1', 'uuid-2', 'uuid-3'], $uuids);
        $this->assertSame([1, 2], $requested);
        $this->assertCount(1, $messages);
        $this->assertStringContainsString('Page 2 of the event index holds no event IDs', $messages[0]);
    }

    public function testEmptyPageStillEndsThePull()
    {
        // What a stock remote sends for the page after the last one
        $uuids = $this->eventUuids([
            [self::events(1, 2, 3), null],
            [[], null],
        ], $requested, $messages);
        $this->assertSame(['uuid-1', 'uuid-2', 'uuid-3'], $uuids);
        $this->assertSame([1, 2], $requested);
        $this->assertSame([], $messages);
    }

    public function testPageWithoutIdsIsSkippedWhenTheCountPromisesMore()
    {
        // X-Result-Count promises a third page, so the page without event IDs
        // is skipped, as an empty page would be
        $uuids = $this->eventUuids([
            [self::events(1), 2.5],
            [['response' => []], 2.5],
            [self::events(7), 2.5],
        ], $requested);
        $this->assertSame(['uuid-1', 'uuid-7'], $uuids);
        $this->assertSame([1, 2, 3], $requested);
    }
}

<?php
require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

/**
 * A proposal's log rows show the proposer's address only to readers who may see it.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class ProposerEmailRedactionTest extends TestCase
{
    const OWN = ['7' => 'own@a.test'];

    protected function setUp(): void
    {
        if (!class_exists('App', false)) {
            eval('class App { public static function uses($class, $package) {} }');
        }
        require_once __DIR__ . '/../Lib/Tools/LogRedactionTool.php';
    }

    private function hide($change, $model = 'ShadowAttribute')
    {
        return LogRedactionTool::hideProposerEmail($model, $change, self::OWN);
    }

    public function testFieldListHidesForeignAddressOnly()
    {
        $this->assertSame(['value' => 'x', 'email' => '*****'], $this->hide(['value' => 'x', 'email' => 'eve@b.test']));
        $this->assertSame(['email' => ['', '*****']], $this->hide(['email' => ['', 'eve@b.test']]));
        $this->assertSame(['email' => 'own@a.test'], $this->hide(['email' => 'own@a.test']));
    }

    public function testTextHidesForeignAddressOnly()
    {
        $text = 'value () => (x), email () => (%s), to_ids () => (1)';
        $this->assertSame(sprintf($text, '*****'), $this->hide(sprintf($text, 'eve@b.test')));
        $this->assertSame(sprintf($text, 'own@a.test'), $this->hide(sprintf($text, 'own@a.test')));
        $this->assertSame('email (*****) => (own@a.test)', $this->hide('email (eve@b.test) => (own@a.test)'));
        $this->assertSame('email () => (*****', $this->hide('email () => (eve@b.te'));
    }

    public function testOtherModelsAndEmptyChangesAreUntouched()
    {
        $this->assertSame(['email' => 'eve@b.test'], $this->hide(['email' => 'eve@b.test'], 'Attribute'));
        $this->assertNull($this->hide(null));
        $this->assertSame('Compressed', $this->hide('Compressed'));
    }
}

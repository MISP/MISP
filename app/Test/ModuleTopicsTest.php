<?php
/**
 * The subjects a list of modules offers as a filter.
 */
require_once __DIR__ . '/ProfileModulesEditorStubs.php';
require_once __DIR__ . '/../Lib/Tools/ModuleTopics.php';

use PHPUnit\Framework\TestCase;

class ModuleTopicsTest extends TestCase
{
    use ProfileModulesEditorStubs;

    public function testReadsTheDeclaredTopics(): void
    {
        $this->assertSame(
            ['DNS and passive DNS', 'Routing and ASN'],
            ModuleTopics::of(['mispattributes' => ['topics' => [
                'DNS and passive DNS', ' Routing and ASN ', 'DNS and passive DNS', '', 7,
            ]]])
        );
    }

    public function testAModuleDeclaringNoneHasNone(): void
    {
        $this->assertSame([], ModuleTopics::of([]));
        $this->assertSame([], ModuleTopics::of(['mispattributes' => ['input' => ['url']]]));
        $this->assertSame([], ModuleTopics::of(['mispattributes' => ['topics' => 'DNS']]));
    }

    public function testOnlySubjectsThatNarrowAreOffered(): void
    {
        $lists = array_fill(0, 7, ['Everywhere', 'dns']);
        $lists[] = ['Everywhere', 'Malware'];
        $lists[] = ['Everywhere'];
        $this->assertSame(['dns', 'Malware'], ModuleTopics::narrowing($lists));
    }

    public function testAShortListOrOneWithoutTopicsOffersNone(): void
    {
        $this->assertSame([], ModuleTopics::narrowing(
            array_fill(0, ModuleTopics::SHORT_LIST - 1, ['DNS']) + [99 => ['Malware']]
        ));
        $this->assertSame([], ModuleTopics::narrowing(array_fill(0, 40, [])));
    }

    public function testTheEditorOffersLookupsWithTheirSubjects(): void
    {
        $lookups = ['m0', 'm1', 'm2', 'm3', 'm4', 'm5', 'm6', 'm7', 'm8'];
        $block = $this->editorBlock([], $this->catalogue(array_merge($lookups, ['webarchive_save'])));
        $this->assertSame($lookups, $block['add']['options']);
        $this->assertSame($lookups, array_keys($block['value_rows']));
        $this->assertSame(['DNS', 'Malware'], $block['add']['topic_options']);
        $this->assertSame(['DNS'], $block['add']['topics']['m1']);
    }

    public function testTheEditorsSubjectsAreOfTheModulesLeftToPick(): void
    {
        $block = $this->editorBlock(
            ['auto_run' => ['url' => ['m0' => 'ticked', 'm1' => 'ticked']]],
            $this->catalogue(['m0', 'm1', 'm2', 'm3', 'm4', 'm5', 'm6', 'm7', 'm8'])
        );
        $this->assertCount(7, $block['add']['options']);
        $this->assertSame([], $block['add']['topic_options']);
    }
}

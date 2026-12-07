<?php

use PHPUnit\Framework\TestCase;

/**
 * The value pages read attributes only through Value::readConditions() and
 * Value::fetchReadable(), which add the soft-deleted rule buildConditions() lacks.
 * ValueDeletedOccurrencesDbTest checks the rule itself.
 */
class ValueReadConditionsUsageTest extends TestCase
{
    private static function source($path)
    {
        return file_get_contents(__DIR__ . '/../' . $path);
    }

    public function testValueModelReadsAttributesThroughItsHelpers()
    {
        $source = self::source('Model/Value.php');
        $this->assertSame(1, substr_count($source, '$this->attributes()->buildConditions('), 'only readConditions()');
        $this->assertSame(1, preg_match_all('/->fetchAttributesSimple\(/', $source), 'only fetchReadable()');
        $this->assertSame(0, substr_count($source, '$attributes->buildConditions('));
    }

    public function testProposalReadsCarryTheDeletedRule()
    {
        $source = self::source('Model/Value.php');
        $this->assertSame(
            substr_count($source, '$model->buildConditions($user)'),
            substr_count($source, "self::deletedRule(\$user, 'ShadowAttribute')")
        );
    }

    public function testValueIntelligenceUsesTheValueConditions()
    {
        $source = self::source('Model/ValueIntelligence.php');
        $this->assertSame(0, preg_match_all('/\$attributes->buildConditions\(/', $source));
        $this->assertSame(0, preg_match_all("/model\('MispAttribute'\)->buildConditions\(/", $source));
    }
}

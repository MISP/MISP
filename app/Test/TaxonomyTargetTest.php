<?php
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

require_once __DIR__ . '/../Model/Taxonomy.php';

class TaxonomyTargetTest extends TestCase
{
    public function testAttributeVocabulariesQualifyForTheLocalTagCatalogue(): void
    {
        $this->assertTrue(Taxonomy::isTagTaxonomy(['namespace' => 'fimi-evidence', 'type' => ['attribute']]));
        $this->assertTrue(Taxonomy::isTagTaxonomy(['type' => 'attribute']));
        $this->assertTrue(Taxonomy::isTagTaxonomy(['type' => ['user', 'attribute']]));
    }

    public function testLegacyAndEventVocabulariesStillQualify(): void
    {
        $this->assertTrue(Taxonomy::isTagTaxonomy([]));
        $this->assertTrue(Taxonomy::isTagTaxonomy(['type' => 'event']));
        $this->assertTrue(Taxonomy::isTagTaxonomy(['type' => ['event', 'attribute']]));
    }

    public function testUnrelatedTargetsStayOutOfTheCatalogue(): void
    {
        foreach (['org', 'user', ['org', 'user'], [], 'other', [true]] as $types) {
            $this->assertFalse(Taxonomy::isTagTaxonomy(['type' => $types]));
        }
    }
}

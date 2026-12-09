<?php
/**
 * Legacy-shaped STIX data (stix-2.0-<t>, stix-2.1-<t>) captured once the STIX
 * galaxy stix-<t> is in the database: what it maps to, and what it leaves
 * alone. Pure PHPUnit: the STIX galaxies present are handed in.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../Vendor/autoload.php';

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package)
        {
        }
    }
}

require_once __DIR__ . '/../Lib/Tools/LegacyStixGalaxies.php';
require_once __DIR__ . '/../Lib/Tools/LegacyStixIngest.php';

class LegacyStixIngestTest extends TestCase
{
    private const UUID = '5f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0';

    /**
     * @param array $stixGalaxies STIX galaxy type => id
     * @param int $lookUps counts the look-ups of the STIX galaxies
     * @return LegacyStixIngest
     */
    private static function ingest(array $stixGalaxies, &$lookUps = 0)
    {
        return new LegacyStixIngest(
            function () use ($stixGalaxies, &$lookUps) {
                $lookUps++;
                return $stixGalaxies;
            }
        );
    }

    private static function allStixGalaxies()
    {
        $galaxies = [];
        foreach (LegacyStixGalaxies::STIX_TYPES as $i => $objectType) {
            $galaxies['stix-' . $objectType] = 100 + $i;
        }
        return $galaxies;
    }

    private static function tagName($type, $uuid = self::UUID)
    {
        return sprintf('misp-galaxy:%s="%s"', $type, $uuid);
    }

    public static function legacyClusterTags(): array
    {
        $tags = [];
        foreach (['2.0', '2.1'] as $version) {
            foreach (LegacyStixGalaxies::STIX_TYPES as $objectType) {
                $tags["$version $objectType"] = [
                    self::tagName("stix-$version-$objectType"),
                    self::tagName("stix-$objectType"),
                ];
            }
        }
        $uuid = strtoupper(self::UUID);
        $tags['any casing'] = [
            'MISP-GALAXY:STIX-2.1-Malware="' . $uuid . '"',
            self::tagName('stix-malware', $uuid),
        ];
        return $tags;
    }

    /**
     * @dataProvider legacyClusterTags
     */
    public function testALegacyClusterTagIsCapturedUnderItsStixGalaxy(
        $legacy,
        $stix
    ): void {
        $ingest = self::ingest(self::allStixGalaxies());
        $this->assertSame($stix, $ingest->tagName($legacy));
    }

    public static function tagsLeftAlone(): array
    {
        return [
            'STIX galaxy tag' => [self::tagName('stix-malware')],
            'sector' => [self::tagName('stix-2.1-sector')],
            'other spec version' => [self::tagName('stix-2.2-malware')],
            'value, not uuid' => ['misp-galaxy:stix-2.1-malware="Emotet"'],
            'uuid with trailing text' => [
                self::tagName('stix-2.1-malware') . ' x',
            ],
            'other namespace' => [self::tagName('mitre-malware')],
            'galaxy as a tag' => ['misp-galaxy:stix-2.1-malware'],
            'taxonomy tag' => ['tlp:green'],
            'plain tag' => ['stix-2.1-malware'],
            'empty' => [''],
        ];
    }

    /**
     * @dataProvider tagsLeftAlone
     */
    public function testATagOfAnyOtherShapeIsCapturedAsItIs($name): void
    {
        $ingest = self::ingest(self::allStixGalaxies());
        $this->assertSame($name, $ingest->tagName($name));
    }

    public function testALegacyClusterTagStaysAsItIsWithoutItsStixGalaxy(): void
    {
        $ingest = self::ingest(['stix-tool' => 7]);
        $legacy = self::tagName('stix-2.1-malware');
        $this->assertSame($legacy, $ingest->tagName($legacy));
        $this->assertSame(
            self::tagName('stix-tool'),
            $ingest->tagName(self::tagName('stix-2.0-tool'))
        );
    }

    public function testTheStixGalaxiesAreLookedUpOnceForLegacyNamesOnly(): void
    {
        $lookUps = 0;
        $ingest = self::ingest(self::allStixGalaxies(), $lookUps);
        foreach (self::tagsLeftAlone() as [$name]) {
            if (strpos($name, LegacyStixIngest::TAG_PREFIX) !== 0) {
                $ingest->tagName($name);
            }
        }
        $this->assertSame(0, $lookUps);
        foreach (self::legacyClusterTags() as [$legacy]) {
            $ingest->tagName($legacy);
        }
        $this->assertSame(1, $lookUps);
    }

    public function testALegacyGalaxyResolvesToItsStixGalaxy(): void
    {
        $ingest = self::ingest(['stix-malware' => 9, 'stix-location' => 11]);
        $this->assertSame(9, $ingest->stixGalaxyId('stix-2.1-malware'));
        $this->assertSame(9, $ingest->stixGalaxyId('stix-2.0-malware'));
        $this->assertSame(11, $ingest->stixGalaxyId('stix-2.0-location'));
        $this->assertNull($ingest->stixGalaxyId('stix-2.1-tool'));
    }

    public function testAGalaxyOfAnyOtherTypeResolvesToNothing(): void
    {
        $lookUps = 0;
        $ingest = self::ingest(['stix-malware' => 9], $lookUps);
        $types = [
            'stix-malware', 'stix-2.1-sector', 'stix-2.2-malware',
            'mitre-malware', '', null,
        ];
        foreach ($types as $type) {
            $this->assertNull($ingest->stixGalaxyId($type));
        }
        $this->assertSame(0, $lookUps);
    }

    public function testASyncedLegacyTagKeepsTheLinkToItsStixTag(): void
    {
        $outdated = self::ingest(['stix-malware' => 9])->outdatedLinks(
            [
                ['name' => self::tagName('stix-2.1-malware')],
                ['name' => 'TLP:GREEN'],
            ],
            [
                21 => self::tagName('stix-malware'),
                22 => 'tlp:green',
                23 => 'tlp:amber',
                24 => self::tagName('stix-2.0-malware'),
            ]
        );
        $this->assertSame([23], $outdated);
    }

    public function testWithoutItsStixGalaxyALegacyTagIsComparedAsItIs(): void
    {
        $outdated = self::ingest(['stix-tool' => 7])->outdatedLinks(
            [['name' => self::tagName('stix-2.1-malware')]],
            [
                21 => self::tagName('stix-malware'),
                24 => self::tagName('stix-2.1-malware'),
            ]
        );
        $this->assertSame([21], $outdated);
    }

    public static function legacyClustersInTheirStixGalaxy(): array
    {
        return [
            '2.1 cluster in a 2.1 galaxy' => [
                'stix-2.1-malware', 'stix-2.1-malware', 'stix-malware', '2.1',
            ],
            '2.0 cluster in a 2.0 galaxy' => [
                'stix-2.0-location', 'stix-2.0-location',
                'stix-location', '2.0',
            ],
            '2.1 cluster in a 2.0 galaxy' => [
                'stix-2.1-malware', 'stix-2.0-malware', 'stix-malware', '2.1',
            ],
            'cluster typed for the STIX galaxy in a 2.0 galaxy' => [
                'stix-malware', 'stix-2.0-malware', 'stix-malware', '2.0',
            ],
            '2.1 cluster with its galaxy named by type only' => [
                'stix-2.1-malware', null, 'stix-malware', '2.1',
            ],
        ];
    }

    /**
     * @dataProvider legacyClustersInTheirStixGalaxy
     */
    public function testALegacyClusterPlacedInItsStixGalaxyGetsItsSpecVersion(
        $clusterType,
        $galaxyType,
        $placedType,
        $version
    ): void {
        $payload = ['type' => $clusterType, 'GalaxyElement' => [
            ['key' => 'synonyms', 'value' => 'Geodo'],
        ]];
        if ($galaxyType !== null) {
            $payload['Galaxy'] = ['type' => $galaxyType];
        }
        $placed = ['type' => $placedType, 'default' => true];
        $this->assertSame(
            ['key' => 'spec_version', 'value' => $version],
            LegacyStixIngest::specVersionElement($payload, $placed)
        );
    }

    public function testALegacyClusterCarryingItsSpecVersionGetsNoOther(): void
    {
        $payload = [
            'type' => 'stix-2.1-malware',
            'Galaxy' => ['type' => 'stix-2.1-malware'],
            'GalaxyElement' => [['key' => 'spec_version', 'value' => '2.0']],
        ];
        $placed = ['type' => 'stix-malware', 'default' => true];
        $this->assertNull(
            LegacyStixIngest::specVersionElement($payload, $placed)
        );
    }

    public static function clustersGettingNoSpecVersion(): array
    {
        return [
            'legacy cluster left in its legacy galaxy' => [
                'stix-2.1-malware', 'stix-2.1-malware',
                'stix-2.1-malware', false,
            ],
            'legacy cluster in a custom galaxy of the STIX type' => [
                'stix-2.1-malware', 'stix-2.1-malware', 'stix-malware', false,
            ],
            'legacy cluster in another galaxy' => [
                'stix-2.1-malware', 'stix-2.1-malware', 'b', false,
            ],
            'legacy cluster in another STIX galaxy' => [
                'stix-2.1-malware', 'stix-2.1-malware', 'stix-tool', true,
            ],
            'STIX cluster' => [
                'stix-malware', 'stix-malware', 'stix-malware', true,
            ],
            'sector' => [
                'stix-2.1-sector', 'stix-2.1-sector', 'stix-sector', true,
            ],
            'custom cluster' => ['a', 'a', 'b', false],
        ];
    }

    /**
     * @dataProvider clustersGettingNoSpecVersion
     */
    public function testAnyOtherClusterGetsNoSpecVersion(
        $clusterType,
        $galaxyType,
        $placedType,
        $default
    ): void {
        $payload = [
            'type' => $clusterType,
            'Galaxy' => ['type' => $galaxyType],
            'GalaxyElement' => [],
        ];
        $placed = ['type' => $placedType, 'default' => $default];
        $this->assertNull(
            LegacyStixIngest::specVersionElement($payload, $placed)
        );
    }
}

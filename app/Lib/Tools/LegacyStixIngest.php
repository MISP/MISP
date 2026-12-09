<?php
App::uses('LegacyStixGalaxies', 'Tools');

/**
 * Maps legacy-shaped STIX data (stix-2.0-<t>, stix-2.1-<t>) to the STIX galaxy
 * stix-<t> as it is captured, once that galaxy is in the database: a peer not
 * yet folded and older MISP-made STIX documents still send that shape.
 */
class LegacyStixIngest
{
    const TAG_PREFIX = 'misp-galaxy:stix-2.';

    /** @var self|null The one for this request */
    private static $current;

    /** @var callable */
    private $lookUp;

    /** @var array|null STIX galaxy type => id, once looked up */
    private $stixGalaxies;

    /**
     * @param callable|null $lookUp Returns STIX galaxy type => id of the
     *   default galaxy of that type; the database when null
     */
    public function __construct($lookUp = null)
    {
        $this->lookUp = $lookUp ?: function () {
            $types = array_map(function ($objectType) {
                return 'stix-' . $objectType;
            }, LegacyStixGalaxies::STIX_TYPES);
            return (new LegacyStixGalaxies())->stixGalaxies($types);
        };
    }

    /**
     * @return self The mapping for this request: the STIX galaxies are
     *   looked up once, on the first legacy-shaped name or type
     */
    public static function current()
    {
        if (self::$current === null) {
            self::$current = new self();
        }
        return self::$current;
    }

    /**
     * @param string $name A tag name
     * @return string The name the tag is captured under: a legacy cluster tag
     *   (misp-galaxy:stix-2.1-malware="<uuid>") under its STIX galaxy
     *   (misp-galaxy:stix-malware="<uuid>") once that galaxy exists
     */
    public function tagName($name)
    {
        $prefixLength = strlen(self::TAG_PREFIX);
        if (
            !is_string($name) ||
            strncasecmp($name, self::TAG_PREFIX, $prefixLength) !== 0
        ) {
            return $name;
        }
        $parsed = LegacyStixGalaxies::parseLegacyTagName($name);
        if ($parsed === null || !$this->hasStixGalaxy($parsed['type'])) {
            return $name;
        }
        return LegacyStixGalaxies::clusterTagName(
            $parsed['type'],
            $parsed['uuid']
        );
    }

    /**
     * The tag links a sync payload no longer carries, both sides' names
     * compared as captured: a peer not yet folded sends the legacy name of a
     * tag this instance holds under its STIX galaxy.
     *
     * @param array $newerTags [{name}]: the tags the payload carries
     * @param array $links link id => tag name, for the links held
     * @return array The ids of the links whose tag the payload does not carry
     */
    public function outdatedLinks(array $newerTags, array $links)
    {
        $carried = [];
        foreach ($newerTags as $tag) {
            $carried[strtolower($this->tagName($tag['name']))] = true;
        }
        $outdated = [];
        foreach ($links as $id => $name) {
            if (!isset($carried[strtolower($this->tagName($name))])) {
                $outdated[] = $id;
            }
        }
        return $outdated;
    }

    /**
     * A legacy-typed cluster placed in its STIX galaxy keeps the STIX version
     * it was typed with as a spec_version element: from its own type, else
     * from its galaxy's.
     *
     * @param array $payload The payload cluster: type, Galaxy.type,
     *   GalaxyElement
     * @param array $galaxy The galaxy it went into: type, default
     * @return array|null {key, value}: the element it lacks, null when none
     */
    public static function specVersionElement(array $payload, array $galaxy)
    {
        if (empty($galaxy['default'])) {
            return null;
        }
        $placedType = $galaxy['type'] ?? null;
        $version = null;
        $types = [$payload['type'] ?? null, $payload['Galaxy']['type'] ?? null];
        foreach ($types as $type) {
            $stixType = LegacyStixGalaxies::stixType($type);
            if ($stixType !== null && $stixType === $placedType) {
                $version = LegacyStixGalaxies::specVersion($type);
                break;
            }
        }
        if ($version === null) {
            return null;
        }
        $key = LegacyStixGalaxies::SPEC_VERSION_KEY;
        $elements = $payload['GalaxyElement'] ?? [];
        foreach (is_array($elements) ? $elements : [] as $element) {
            if (
                is_string($element['key'] ?? null) &&
                strtolower($element['key']) === $key
            ) {
                return null;
            }
        }
        return ['key' => $key, 'value' => $version];
    }

    /**
     * @param string $type A galaxy type
     * @return int|null The id of the STIX galaxy a legacy galaxy type
     *   (stix-2.1-malware) resolves to, null for any other type or when that
     *   galaxy is not in the database
     */
    public function stixGalaxyId($type)
    {
        $stixType = LegacyStixGalaxies::stixType($type);
        if ($stixType === null || !$this->hasStixGalaxy($stixType)) {
            return null;
        }
        return (int)$this->stixGalaxies[$stixType];
    }

    /**
     * @param string $stixType
     * @return bool
     */
    private function hasStixGalaxy($stixType)
    {
        if ($this->stixGalaxies === null) {
            $this->stixGalaxies = call_user_func($this->lookUp);
        }
        return isset($this->stixGalaxies[$stixType]);
    }
}

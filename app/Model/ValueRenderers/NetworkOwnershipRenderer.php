<?php

/**
 * Who announces an address, and over what.
 *
 * The `asn` template leads with `last-seen` and the fact a reader came
 * for is `asn`, two relations later — which is why the chips this
 * replaces read so badly on it, and why nothing here reads *the first
 * relation of the object*.
 *
 * **`subnet-announced` repeats.** One object carries one prefix per
 * announcement, so a read that took the first value would draw a
 * single prefix and quietly assert it was the whole of what the holder
 * announces.
 *
 * The holder is read from the structured name fields only. `description`
 * is free text (mmdb_lookup fills it with its database's build notes), so
 * it is kept as a note and never headlined.
 */
class NetworkOwnershipRenderer extends ValueRendererBase
{
    public $id = 'network-ownership';

    public $templates = array('asn');

    public $modules = array(
        'bgpranking', 'censys_enrich', 'dshield', 'geoip_asn',
        'google_threat_intelligence', 'internetdata', 'ipapi_is', 'ipasn',
        'ipgeolocation', 'ipinfo', 'lamis_network', 'mmdb_lookup', 'modat',
        'peeringdb', 'qintel_qsentry', 'ripestat', 'robtex', 'url_dns',
        'urlscan', 'virustotal', 'virustotal_public', 'vpndetection', 'whisper',
        'whoisfreaks',
    );

    public $compact = 'Values/Renderers/network_ownership_compact';

    public $full = 'Values/Renderers/network_ownership_full';

    public $eventUse = self::EVENT_SET;

    /** Who holds it, in the order the templates prefer to say it. */
    const HOLDER = array('organization', 'name');

    public function __construct()
    {
        $this->description = __('The autonomous system an address is'
            . ' announced from, and its prefixes.');
    }

    public function sample()
    {
        return array('objects' => array(
            $this->sampleObject('ipasn', 'asn', array(
                'asn' => 'AS64500',
                'organization' => 'Example Networks',
                'description' => 'EXAMPLE-NET',
                'country' => 'LU',
                'subnet-announced' => array('203.0.113.0/24',
                    '198.51.100.0/24'),
            )),
        ));
    }

    public function matches(array $objects, array $attributes)
    {
        foreach ($objects as $object) {
            if ($this->value($object, 'asn') !== null) {
                return true;
            }
        }
        return false;
    }

    public function prepare(array $objects, array $attributes)
    {
        $systems = array();
        foreach ($objects as $object) {
            $asn = $this->value($object, 'asn');
            if ($asn === null) {
                continue;
            }
            $asn = $this->normaliseAsn($asn);
            $prefixes = $this->values($object, 'subnet-announced');
            if (!isset($systems[$asn])) {
                $systems[$asn] = array(
                    'asn' => $asn,
                    'holder' => $this->firstValue($object, self::HOLDER),
                    'note' => $this->value($object, 'description'),
                    'country' => $this->value($object, 'country'),
                    'prefixes' => array(),
                    'first' => $this->stamp(
                        $this->value($object, 'first-seen')
                    ),
                    'last' => $this->stamp(
                        $this->value($object, 'last-seen')
                    ),
                    'sources' => array(),
                );
            }
            foreach ($prefixes as $prefix) {
                $systems[$asn]['prefixes'][$prefix] = true;
            }
            $module = $object['module'] ?? null;
            if ($module !== null
                && !in_array($module, $systems[$asn]['sources'], true)
            ) {
                $systems[$asn]['sources'][] = $module;
            }
            /*
             * A second source that knows the holder fills a gap the
             * first left; it never overwrites an answer, because two
             * sources disagreeing about who holds an AS is a fact the
             * full form shows rather than one the compact form picks a
             * winner in.
             */
            $found = array(
                'holder' => $this->firstValue($object, self::HOLDER),
                'note' => $this->value($object, 'description'),
                'country' => $this->value($object, 'country'),
            );
            foreach ($found as $field => $one) {
                if ($systems[$asn][$field] === null) {
                    $systems[$asn][$field] = $one;
                }
            }
        }
        foreach ($systems as $asn => $system) {
            $systems[$asn]['prefixes'] = array_map(
                'strval',
                array_keys($system['prefixes'])
            );
        }
        $newest = $this->newest($objects);
        $headline = null;
        if ($newest !== null) {
            $asn = $this->value($newest, 'asn');
            $asn = $asn === null ? null : $this->normaliseAsn($asn);
            $headline = $asn !== null && isset($systems[$asn])
                ? $systems[$asn]
                : reset($systems);
        }
        return array(
            'systems' => array_values($systems),
            'headline' => $headline === false ? null : $headline,
            'sources' => $this->sources($objects),
        );
    }

    public function agreement(array $prepared)
    {
        $said = array();
        foreach ((array)($prepared['systems'] ?? array()) as $system) {
            $label = $system['holder'] === null
                ? $system['asn']
                : $system['asn'] . ' (' . $system['holder'] . ')';
            foreach ($system['sources'] as $module) {
                $said[] = array($system['asn'], $label, $module);
            }
        }
        return $this->agreementOf(__('Network'), $said);
    }

    /**
     * `AS15169` and `15169` are the same autonomous system, and two
     * modules spell it both ways — so without this the compact form
     * would draw one AS twice and call it two.
     *
     * @param string $asn
     * @return string
     */
    private function normaliseAsn($asn)
    {
        $asn = trim($asn);
        if (stripos($asn, 'AS') === 0 && ctype_digit(substr($asn, 2))) {
            return 'AS' . substr($asn, 2);
        }
        return ctype_digit($asn) ? 'AS' . $asn : $asn;
    }
}

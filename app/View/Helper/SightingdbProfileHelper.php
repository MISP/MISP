<?php
App::uses('AppHelper', 'View/Helper');

/**
 * A SightingDB connection as its index draws it, in both its card
 * (Sightingdb/index_card) and its table: where it is reached and how
 * safely, the namespace it looks values up in, who may query it, and the
 * on-demand test and search. Styled by the shared parts of index-cards.css
 * and by sightingdb-index.css (.sdk-*).
 */
class SightingdbProfileHelper extends AppHelper
{
    public $helpers = ['EventIndex'];

    /** Organisation tiles shown before the rest are folded into a count. */
    const ORG_TILES = 5;

    public function state(array $sightingdb)
    {
        if (!empty($sightingdb['enabled'])) {
            return sprintf(
                '<span class="dk-status is-on" title="%s"><i class="fas fa-power-off" aria-hidden="true"></i>%s</span>',
                h(__('Queried on attribute lookups')),
                h(__('Enabled'))
            );
        }
        return sprintf(
            '<span class="dk-status is-off" title="%s"><i class="fas fa-power-off" aria-hidden="true"></i>%s</span>',
            h(__('Not queried')),
            h(__('Disabled'))
        );
    }

    /**
     * @return string https (verified), unverified (certificate not checked) or http
     */
    public function transport(array $sightingdb)
    {
        if (!preg_match('/^https:\/\//i', trim((string)($sightingdb['host'] ?? '')))) {
            return 'http';
        }
        return empty($sightingdb['ssl_skip_verification']) ? 'https' : 'unverified';
    }

    /**
     * Its host and port, without the https:// it goes without saying; a
     * padlock tells how safely it is reached.
     */
    public function endpoint(array $sightingdb)
    {
        $host = trim((string)($sightingdb['host'] ?? ''));
        if ($host === '') {
            return '<span class="dk-none">' . h(__('No host')) . '</span>';
        }
        $port = (string)($sightingdb['port'] ?? '');
        $address = rtrim($host, '/') . ($port === '' ? '' : ':' . $port);
        $transport = $this->transport($sightingdb);
        $kinds = [
            'https' => ['fa-lock', '', __('Reached over HTTPS: %s')],
            'unverified' => ['fa-lock', ' is-weak', __('Reached over HTTPS without checking its certificate: %s')],
            'http' => ['fa-lock-open', ' is-weak', __('Plain HTTP: lookups travel unencrypted (%s)')],
        ];
        [$icon, $class, $title] = $kinds[$transport];
        return sprintf(
            '<span class="dk-url%s" title="%s"><i class="fas %s" aria-hidden="true"></i><span>%s</span></span>',
            $class,
            h(sprintf($title, $address)),
            $icon,
            h($transport === 'http' ? $address : preg_replace('/^https:\/\//i', '', $address))
        );
    }

    /**
     * The table's glyph for TLS, drawn as its other yes/no columns are.
     */
    public function tlsGlyph(array $sightingdb)
    {
        $glyphs = [
            'https' => ['fa-check-circle text-success', __('Certificate verified')],
            'unverified' => ['fa-triangle-exclamation dk-warn', __('Certificate not verified')],
            'http' => ['fa-lock-open dk-warn', __('Plain HTTP')],
        ];
        [$icon, $title] = $glyphs[$this->transport($sightingdb)];
        return sprintf('<i class="fas %s" style="font-size:1.2em" title="%s" aria-label="%s"></i>', $icon, h($title), h($title));
    }

    /**
     * The namespace values are looked up in; all of them when none is set.
     */
    public function namespaceName(array $sightingdb)
    {
        $namespace = trim((string)($sightingdb['namespace'] ?? ''));
        if ($namespace === '') {
            return sprintf(
                '<span class="dk-none" title="%s">%s</span>',
                h(__('No namespace: values are looked up in all of them')),
                h(__('All namespaces'))
            );
        }
        return sprintf(
            '<span class="dk-path" title="%s"><i class="fas fa-folder-tree" aria-hidden="true"></i><span>%s</span></span>',
            h(__('Namespace %s', $namespace)),
            h($namespace)
        );
    }

    /**
     * Who runs it, a free text: the organisation of this instance it names,
     * linked, or the name alone.
     *
     * @param array $sightingdb
     * @param array $owners SightingdbController's sightingdbOwners
     */
    public function owner(array $sightingdb, array $owners)
    {
        $name = trim((string)($sightingdb['owner'] ?? ''));
        if ($name === '') {
            return '<span class="dk-none">' . h(__('Owner not stated')) . '</span>';
        }
        return $this->_View->element('genericElementsBS5/Badges/organisation', [
            'org' => $owners[mb_strtolower($name)] ?? ['name' => $name],
            'orgTitle' => __('Runs the database'),
        ]);
    }

    /**
     * The organisations whose users it answers: every one when none is
     * listed; a single one by name, several as tiles.
     */
    public function audience(array $sightingdb)
    {
        $orgs = array_values(array_filter((array)($sightingdb['Organisation'] ?? []), function ($org) {
            return !empty($org['name']);
        }));
        if (empty($orgs)) {
            return sprintf(
                '<span class="sdk-everyone" title="%s"><i class="fas fa-globe" aria-hidden="true"></i>%s</span>',
                h(__('Not restricted: the users of every organisation see its sightings')),
                h(__('Every organisation'))
            );
        }
        if (count($orgs) === 1) {
            return $this->_View->element('genericElementsBS5/Badges/organisation', [
                'org' => $orgs[0],
                'orgTitle' => __('Only its users see these sightings'),
                'orgSize' => 20,
                'orgGrade' => false,
            ]);
        }
        $tiles = '';
        foreach (array_slice($orgs, 0, self::ORG_TILES) as $org) {
            $tiles .= sprintf('<span class="dk-tile" title="%s">%s</span>', h($org['name']), $this->EventIndex->orgTile($org, 20));
        }
        $rest = array_slice($orgs, self::ORG_TILES);
        if ($rest) {
            $tiles .= sprintf('<span class="dk-tile is-more" title="%s">+%d</span>', h(implode("\n", array_column($rest, 'name'))), count($rest));
        }
        return sprintf(
            '<span class="dk-tiles" title="%s">%s</span>',
            h(__('Only the users of %s organisations see these sightings', count($orgs))),
            $tiles
        );
    }

    /**
     * Its on-demand test and value search (Fields/on_demand, bound by
     * installOnDemandActions), the test as an icon alone when compact.
     */
    public function probe(array $row, $baseurl, $compact = false)
    {
        $test = $this->_View->element('genericElementsBS5/IndexTable/Fields/on_demand', [
            'row' => $row,
            'field' => [
                'data_path' => 'Sightingdb.id',
                'url' => $baseurl . '/sightingdb/requestStatus/%id%.json',
                'button' => $compact ? '' : __('Test'),
                'title' => __('Test the connection'),
                'icon' => 'plug',
            ],
        ]);
        $search = $this->_View->element('genericElementsBS5/IndexTable/Fields/on_demand', [
            'row' => $row,
            'field' => [
                'data_path' => 'Sightingdb.id',
                'url' => $baseurl . '/sightingdb/search/%id%.json',
                'button' => '',
                'title' => __('Look the value up'),
                'icon' => 'magnifying-glass',
                'text_input' => true,
                'placeholder' => __('Look up a value'),
            ],
        ]);
        return '<div class="sdk-probe">' . $test . $search . '</div>';
    }
}

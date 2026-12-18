<?php
App::uses('LazyRailCards', 'Tools/RailCards');
App::uses('WarninglistValueKind', 'Tools');

/**
 * Rail cards for a warninglist. $warninglist is ['Warninglist' => [...]]
 * without its entries, which can number in the millions.
 */
class WarninglistRailCards extends LazyRailCards
{
    const READ_CAP = 100000;
    const FIRST_ENTRIES = 6;

    protected function railCardUrl()
    {
        return '/warninglists/railCard/';
    }

    protected function lazyCards()
    {
        return [
            'warninglist-contents' => ['inventory', __('Contents'), 'fas fa-list-check', 'contents'],
        ];
    }

    /**
     * What the list holds (Warninglists/Rail/contents): its entries by kind
     * of value, the top-level domains of its domains or the sizes of its
     * ranges, and its first entries. Entries are read up to READ_CAP.
     *
     * @param array $warninglist
     * @return array
     */
    public function contents(array $warninglist)
    {
        $id = (int)$warninglist['Warninglist']['id'];
        $type = (string)$warninglist['Warninglist']['type'];
        $Entry = ClassRegistry::init('WarninglistEntry');
        $total = $Entry->find('count', [
            'recursive' => -1,
            'conditions' => ['WarninglistEntry.warninglist_id' => $id],
        ]);
        $values = $Entry->find('column', [
            'conditions' => ['WarninglistEntry.warninglist_id' => $id],
            'fields' => ['WarninglistEntry.value'],
            'order' => ['WarninglistEntry.id' => 'ASC'],
            'limit' => self::READ_CAP,
        ]);
        $read = count($values);

        $kinds = $tlds = $prefixes = [];
        foreach ($values as $value) {
            $kind = WarninglistValueKind::of($value, $type);
            $kinds[$kind] = ($kinds[$kind] ?? 0) + 1;
            if ($kind === 'domain') {
                $tld = WarninglistValueKind::tld($value);
                $tlds[$tld] = ($tlds[$tld] ?? 0) + 1;
            } else if ($kind === 'ipv4' || $kind === 'ipv6') {
                $prefix = WarninglistValueKind::prefix($value, $kind);
                if ($prefix !== null) {
                    $key = $kind . '/' . $prefix;
                    $prefixes[$key] = ($prefixes[$key] ?? 0) + 1;
                }
            }
        }
        unset($values);
        arsort($kinds);
        arsort($tlds);
        arsort($prefixes);

        $first = array_column($Entry->find('all', [
            'recursive' => -1,
            'conditions' => ['WarninglistEntry.warninglist_id' => $id],
            'fields' => ['WarninglistEntry.value', 'WarninglistEntry.comment'],
            'order' => ['WarninglistEntry.id' => 'ASC'],
            'limit' => self::FIRST_ENTRIES,
        ]), 'WarninglistEntry');

        list(, $title, $icon) = $this->head('warninglist-contents');
        return RailCard::element(
            'warninglist-contents',
            $title,
            $icon,
            'Warninglists/Rail/contents',
            [
                'type' => $type,
                'total' => $total,
                'read' => $read,
                'kinds' => $kinds,
                'tlds' => $tlds,
                'prefixes' => $prefixes,
                'first' => $first,
            ],
            $total === 0,
            [
                'link' => ['label' => __('Entries'), 'href' => '#tab-entries'],
                'empty' => __('This list has no entry.'),
                'lazy' => true,
            ]
        );
    }

    /**
     * Whether this list alone would flag $value, by its own matching rule.
     *
     * @param array $warninglist
     * @param string $value
     * @return array ['value', 'hit' => bool, 'matched' => string|null,
     *               'comment' => string|null, 'enabled' => bool]
     */
    public function test(array $warninglist, $value)
    {
        $Warninglist = ClassRegistry::init('Warninglist');
        $value = trim((string)$value);
        $type = $warninglist['Warninglist']['type'];
        if ($value === '') {
            $result = false;
        } else if ($type === 'string' || $type === 'hostname') {
            $result = $this->lookup($warninglist, $value);
        } else {
            $result = $Warninglist->checkValue($Warninglist->getFilteredEntries($warninglist), $value, '', $type);
        }
        $comment = null;
        if ($result !== false) {
            $candidates = [$result[0]];
            // CidrTool answers with the network; a single address is often stored bare
            if ($type === 'cidr' && preg_match('#^(.+)/(32|128)$#', $result[0], $m)) {
                $candidates[] = $m[1];
            }
            $entry = $Warninglist->WarninglistEntry->find('first', [
                'recursive' => -1,
                'conditions' => [
                    'WarninglistEntry.warninglist_id' => $warninglist['Warninglist']['id'],
                    'WarninglistEntry.value' => $candidates,
                ],
                'fields' => ['WarninglistEntry.value', 'WarninglistEntry.comment'],
            ]);
            if (!empty($entry)) {
                $result[0] = $entry['WarninglistEntry']['value'];
                $comment = $entry['WarninglistEntry']['comment'];
            }
        }
        return [
            'value' => $value,
            'hit' => $result !== false,
            'matched' => $result === false ? null : $result[0],
            'comment' => $comment === '' ? null : $comment,
            'enabled' => (bool)$warninglist['Warninglist']['enabled'],
        ];
    }

    /**
     * Warninglist::checkValue's string and hostname rules, answered through
     * the (warninglist_id, value) index instead of loading the whole list.
     *
     * @param array $warninglist
     * @param string $value
     * @return array|false [matched entry, value]
     */
    private function lookup(array $warninglist, $value)
    {
        $Entry = ClassRegistry::init('WarninglistEntry');
        $find = function (array $candidates) use ($Entry, $warninglist) {
            return $Entry->find('column', [
                'conditions' => [
                    'WarninglistEntry.warninglist_id' => $warninglist['Warninglist']['id'],
                    'WarninglistEntry.value' => array_values(array_unique($candidates)),
                ],
                'fields' => ['WarninglistEntry.value'],
            ]);
        };
        if ($warninglist['Warninglist']['type'] === 'string') {
            return in_array($value, $find([$value]), true) ? [$value, $value] : false;
        }
        $parts = explode('/', $value);
        $hostname = strpos($value, '//') === false ? $parts[0] : ($parts[2] ?? null);
        if ($hostname === null) {
            return false;
        }
        $suffixes = [];
        $rebuilt = '';
        foreach (array_reverse(explode('.', rtrim($hostname, '.'))) as $piece) {
            $rebuilt = $rebuilt === '' ? $piece : $piece . '.' . $rebuilt;
            $suffixes[] = $rebuilt;
        }
        $candidates = [];
        foreach ($suffixes as $suffix) {
            array_push($candidates, $suffix, ".$suffix", "$suffix.", ".$suffix.");
        }
        $listed = [];
        foreach ($find($candidates) as $entry) {
            $listed[strtolower(trim($entry, '.'))] = $entry;
        }
        foreach ($suffixes as $suffix) {
            if (isset($listed[$suffix])) {
                return [$listed[$suffix], $value];
            }
        }
        return false;
    }
}

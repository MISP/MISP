<?php
App::uses('RailCard', 'Tools/RailCards');
App::uses('NoticelistRules', 'Tools');

/**
 * Cards for a noticelist's page, from its entries as NoticelistsController::view
 * loads them, read against this instance's categories and types.
 */
class NoticelistRailCards
{
    /** @var array|null NoticelistRules::read() of the list last read */
    private $read;

    /** @var int|null */
    private $readId;

    /**
     * @param array $noticelist
     * @return array NoticelistRules::read()
     */
    public function read(array $noticelist)
    {
        $id = (int)$noticelist['Noticelist']['id'];
        if ($this->readId !== $id) {
            $Attribute = ClassRegistry::init('MispAttribute');
            $this->read = NoticelistRules::read(
                $noticelist['Noticelist']['NoticelistEntry'] ?? [],
                array_keys($Attribute->categoryDefinitions),
                array_keys($Attribute->typeDefinitions)
            );
            $this->readId = $id;
        }
        return $this->read;
    }

    /**
     * Which of this instance's categories and types make it speak up on the
     * attribute form, and which of its values never can
     * (Noticelists/Rail/coverage).
     *
     * @param array $noticelist
     * @return array
     */
    public function coverage(array $noticelist)
    {
        $read = $this->read($noticelist);
        $rules = $read['rules'];
        return RailCard::element(
            'noticelist-coverage',
            __('Coverage'),
            'fas fa-bullseye',
            'Noticelists/Rail/coverage',
            [
                'enabled' => !empty($noticelist['Noticelist']['enabled']),
                'rules' => $rules,
                'categories' => $read['categories'],
                'types' => $read['types'],
                'typeTotal' => count(ClassRegistry::init('MispAttribute')->typeDefinitions),
                'unknown' => $read['unknown'],
            ],
            empty($rules),
            [
                'link' => ['label' => __('Notices'), 'href' => '#tab-notices'],
                'empty' => __('This noticelist has no rule.'),
            ]
        );
    }

    /**
     * The tags its notices suggest, by taxonomy, with what this instance has
     * of them (Noticelists/Rail/tags).
     *
     * @param array $noticelist
     * @return array
     */
    public function tags(array $noticelist)
    {
        $tags = $written = [];
        foreach ($this->read($noticelist)['rules'] as $rule) {
            foreach ($rule['tags'] as $tag) {
                $name = self::tagName($tag);
                $tags[$name][] = $rule['position'];
                $written[$name][$tag] = true;
            }
        }
        $colours = empty($tags) ? [] : ClassRegistry::init('Tag')->find('list', [
            'fields' => ['Tag.name', 'Tag.colour'],
            'conditions' => ['Tag.name' => array_map('strval', array_keys($tags))],
        ]);
        $namespaces = [];
        foreach ($tags as $name => $positions) {
            $name = (string)$name;
            $namespace = strpos($name, ':') === false ? '' : strstr($name, ':', true);
            $namespaces[$namespace]['tags'][$name] = [
                'colour' => $colours[$name] ?? null,
                'rules' => array_values(array_unique($positions)),
                'written' => array_keys($written[$name]),
            ];
        }
        $taxonomies = [];
        $named = array_filter(array_map('strval', array_keys($namespaces)), 'strlen');
        if (!empty($named)) {
            $taxonomies = array_column(array_column(ClassRegistry::init('Taxonomy')->find('all', [
                'recursive' => -1,
                'fields' => ['Taxonomy.id', 'Taxonomy.namespace', 'Taxonomy.enabled'],
                'conditions' => ['Taxonomy.namespace' => $named],
            ]), 'Taxonomy'), null, 'namespace');
        }
        foreach ($namespaces as $namespace => &$group) {
            $group['taxonomy'] = $taxonomies[$namespace] ?? null;
        }
        unset($group);
        ksort($namespaces);
        return RailCard::element(
            'noticelist-tags',
            __('Suggested tags'),
            'fas fa-tags',
            'Noticelists/Rail/tags',
            ['namespaces' => $namespaces, 'total' => count($tags)],
            empty($tags),
            ['empty' => __('Its notices suggest no tag.')]
        );
    }

    /**
     * A tag as a taxonomy names it: the lists write some values in single
     * quotes, MISP's tags in double ones.
     *
     * @param string $tag
     * @return string
     */
    public static function tagName($tag)
    {
        return preg_replace("/^([^='\"]+)='(.*)'$/s", '$1="$2"', (string)$tag);
    }
}

<?php
App::uses('EventCardBatch', 'Tools/EventOverview');
App::uses('ValueLabelPriority', 'Tools/ValueIntelligence');

/**
 * An attribute's tags and clusters as the events index draws an event's: the
 * attribution, behaviour and classification lanes (Fields/event_lane). For the
 * attribute tables: the global index, an event's Attributes tab and an
 * object's attributes. With no markings column beside them, the markings lead
 * the classification lane.
 */
class AttributeLanes
{
    /** @var array user id => profile, plan, permitted: once per request */
    private static $readers = [];

    /**
     * @param array $rows attribute rows, flat or under $model
     * @param array $user
     * @param string|null $model the key holding each row's attribute
     * @return array $rows, each with its EventCard
     */
    public static function attach(array $rows, array $user, $model = null)
    {
        $attributes = [];
        foreach ($rows as $k => $row) {
            $attributes[$k] = $model === null ? $row : ($row[$model] ?? []);
        }
        foreach (self::cards($attributes, $user) as $k => $card) {
            $rows[$k]['EventCard'] = $card;
        }
        return $rows;
    }

    /**
     * @param array $attributes each with AttributeTag (each with its Tag) and
     *  Galaxy (each with its GalaxyCluster)
     * @param array $user
     * @return array keyed as $attributes: rows, markings, subject
     */
    public static function cards(array $attributes, array $user)
    {
        if (empty($attributes)) {
            return [];
        }
        $reader = self::reader($user);
        $items = array_map([self::class, 'item'], $attributes);
        $cards = EventCardBatch::lanes($items, $user, $reader['profile'], $reader['plan'], [
            'permitted' => $reader['permitted'],
            'withMarkings' => true,
        ]);
        foreach ($cards as $k => $card) {
            // Heads the lanes' popover
            $cards[$k]['subject'] = ['id' => 0, 'info' => (string)($attributes[$k]['value'] ?? '')];
        }
        return $cards;
    }

    /**
     * What the + ending an attribute's classification lane offers
     * (EventIndexHelper::laneAdd()): a tag, a cluster, then a relationship
     * on those it carries. The caller checks the right to tag.
     *
     * @param array $attribute with AttributeTag (its tags, less its clusters') and Galaxy
     * @param string $baseurl
     * @return array
     */
    public static function addMenu(array $attribute, $baseurl)
    {
        $id = (int)($attribute['id'] ?? 0);
        if (!$id || !empty($attribute['deleted'])) {
            return [];
        }
        $url = function ($action) use ($baseurl, $id) {
            return $baseurl . '/attributes/' . $action . '/' . $id;
        };
        $items = [
            ['label' => __('Add a tag'), 'icon' => 'fas fa-tag text-tag', 'url' => $url('editAttributeTags')],
            [
                'label' => __('Add a galaxy cluster'),
                'icon' => 'misp-icon misp-icon-galaxy misp-simple text-galaxy',
                'url' => $url('editAttributeGalaxies'),
            ],
        ];
        $relations = [];
        if (!empty($attribute['AttributeTag'])) {
            $relations[] = [
                'label' => __('Add a tag relationship'),
                'icon' => 'fas fa-link',
                'url' => $url('editAttributeTagRelationships'),
            ];
        }
        if (array_filter(array_column($attribute['Galaxy'] ?? [], 'GalaxyCluster'))) {
            $relations[] = [
                'label' => __('Add a cluster relationship'),
                'icon' => 'fas fa-link',
                'url' => $url('editAttributeGalaxyRelationships'),
            ];
        }
        return $relations ? array_merge($items, [null], $relations) : $items;
    }

    /**
     * An attribute shaped as EventCardBatch reads an event: its tags, and its
     * clusters each carrying their galaxy. A cluster's own tag is left out
     * where it is still listed among the tags (a remote attribute's).
     */
    private static function item(array $attribute)
    {
        $clusters = [];
        $clusterTags = [];
        foreach ($attribute['Galaxy'] ?? [] as $galaxy) {
            $meta = $galaxy;
            unset($meta['GalaxyCluster']);
            foreach ($galaxy['GalaxyCluster'] ?? [] as $cluster) {
                $clusters[] = $cluster + ['Galaxy' => $meta];
                if (!empty($cluster['tag_name'])) {
                    $clusterTags[mb_strtolower($cluster['tag_name'])] = true;
                }
            }
        }
        $tags = [];
        foreach ($attribute['AttributeTag'] ?? [] as $attributeTag) {
            $name = $attributeTag['Tag']['name'] ?? null;
            if ($name === null || isset($clusterTags[mb_strtolower($name)])) {
                continue;
            }
            // A feed's tags may come without an id
            $attributeTag['Tag'] += ['id' => 0];
            $tags[] = $attributeTag + ['local' => 0, 'relationship_type' => null];
        }
        return ['EventTag' => $tags, 'GalaxyCluster' => $clusters];
    }

    private static function reader(array $user)
    {
        $id = (int)($user['id'] ?? 0);
        if (!isset(self::$readers[$id])) {
            $AnalystProfile = ClassRegistry::init('AnalystProfile');
            $profile = $AnalystProfile->resolveFor($user);
            $plan = ValueLabelPriority::planFor($profile);
            self::$readers[$id] = [
                'profile' => $profile,
                'plan' => $plan,
                'permitted' => $AnalystProfile->pivotLabels($user, $plan)['permitted'],
            ];
        }
        return self::$readers[$id];
    }
}

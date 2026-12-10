<?php

App::uses('AppModel', 'Model');

/**
 * @property TagCollectionTag $TagCollectionTag
 */
class TagCollection extends AppModel
{
    public $useTable = 'tag_collections';

    public $displayField = 'name';

    public $actsAs = array(
        'AuditLog',
            'Trim',
            'SysLogLogable.SysLogLogable' => array(
                    'roleModel' => 'Role',
                    'roleKey' => 'role_id',
                    'change' => 'full'
            ),
            'Containable'
    );

    public $hasMany = array(
        'TagCollectionTag' => array(
            'dependent' => true
        )
    );

    public $belongsTo = array(
        'User',
        'Organisation' => array(
            'foreignKey' => 'org_id'
        )
    );

    public $validate = array(
        'name' => array(
            'valueNotEmpty' => array(
                'rule' => array('valueNotEmpty'),
            ),
            'unique' => array(
                    'rule' => 'isUnique',
                    'message' => 'A similar name already exists.',
            ),
        ),
        'uuid' => array(
            'uuid' => array(
                'rule' => 'uuid',
                'message' => 'Please provide a valid RFC 4122 UUID'
            ),
        ),
    );

    public function beforeValidate($options = array())
    {
        parent::beforeValidate();
        // generate UUID if it doesn't exist
        if (empty($this->data['TagCollection']['uuid'])) {
            $this->data['TagCollection']['uuid'] = CakeText::uuid();
        } else {
            $this->data['TagCollection']['uuid'] = strtolower($this->data['TagCollection']['uuid']);
        }
        return true;
    }

    public function fetchTagCollection(array $user, $params = array())
    {
        if (empty($user['Role']['perm_site_admin'])) {
            $params['conditions']['AND'][] = $this->createConditions($user);
        }
        if (empty($params['contain'])) {
            $params['contain'] = array(
                'Organisation' => [
                    'id',
                    'name',
                    'local'
                ],
                'User' => [
                    'fields' => [
                        'id',
                        'org_id',
                        'email'
                    ]
                ],
                'TagCollectionTag' => [
                    'Tag' => [
                        'id',
                        'name',
                        'org_id',
                        'user_id',
                        'hide_tag'
                    ]
                ]
            );
        }
        $tagCollections = $this->find('all', $params);
        $tagCollections = $this->cullBlockedTags($user, $tagCollections);
        return $tagCollections;
    }

    /**
     * The collections the tag picker modal offers, each with the tags it
     * would attach.
     *
     * @param array $user
     * @return array [{id, name, tags: [{id, name, colour, local_only}]}]
     */
    public function pickerList(array $user)
    {
        $collections = $this->fetchTagCollection($user, [
            'contain' => [
                'TagCollectionTag' => [
                    'Tag' => ['fields' => ['id', 'name', 'colour', 'org_id', 'user_id', 'hide_tag', 'local_only']],
                ],
            ],
            'order' => ['TagCollection.name' => 'ASC'],
        ]);
        $out = [];
        foreach ($collections as $c) {
            $tags = [];
            foreach ($c['TagCollectionTag'] as $cct) {
                $tag = $cct['Tag'] ?? null;
                if (empty($tag) || !empty($tag['hide_tag'])) {
                    continue;
                }
                $tags[] = [
                    'id' => (int)$tag['id'],
                    'name' => $tag['name'],
                    'colour' => $tag['colour'] ?: '#0088cc',
                    'local_only' => !empty($tag['local_only']),
                ];
            }
            $out[] = [
                'id' => (int)$c['TagCollection']['id'],
                'name' => $c['TagCollection']['name'],
                'tags' => $tags,
            ];
        }
        return $out;
    }

    /**
     * @param array $user
     * @param array $tagCollections
     * @return array|
     */
    public function cullBlockedTags(array $user, array $tagCollections)
    {
        if (empty($tagCollections)) {
            return [];
        }

        $single = false;
        if (!isset($tagCollections[0])) {
            $tagCollections = array(0 => $tagCollections);
            $single = true;
        }
        if (empty($user['Role']['perm_site_admin'])) {
            foreach ($tagCollections as $k => $tagCollection) {
                foreach ($tagCollection['TagCollectionTag'] as $k2 => $tagCollectionTag) {
                    if (
                        (!empty($tagCollectionTag['Tag']['org_id']) && $tagCollectionTag['Tag']['org_id'] != $user['org_id']) ||
                        (!empty($tagCollectionTag['Tag']['user_id']) && $tagCollectionTag['Tag']['user_id'] != $user['id']) ||
                        $tagCollectionTag['Tag']['hide_tag']
                    ) {
                        unset($tagCollections[$k]['TagCollectionTag'][$k2]);
                    }
                }
                $tagCollections[$k]['TagCollectionTag'] = array_values($tagCollections[$k]['TagCollectionTag']);
            }
        }
        return $single ? $tagCollections[0] : $tagCollections;
    }

    public function import($collections, $user)
    {
        $results = array('successes' => 0, 'fails' => 0);
        if (empty($collections)) {
            return $results;
        }
        if (isset($collections['TagCollection'])) {
            $collections = array($collections);
        }
        foreach ($collections as $collection) {
            $existingCollection = $this->find('first', array(
                'conditions' => array(
                    'TagCollection.uuid' => $collection['TagCollection']['uuid']
                ),
                'recursive' => -1
            ));
            if (!empty($existingCollection)) {
                continue;
            }
            if (isset($collection['TagCollection']['id'])) {
                unset($collection['TagCollection']['id']);
            }
            $this->create();
            $collection['TagCollection']['user_id'] = $user['id'];
            $collection['TagCollection']['org_id'] = $user['org_id'];
            if (!$this->save($collection)) {
                $results['fails']++;
            } else {
                $results['successes']++;
                if (!empty($collection['TagCollectionTag'])) {
                    foreach ($collection['TagCollectionTag'] as $tct) {
                        $tag_id = $this->TagCollectionTag->Tag->captureTag($tct['Tag'], $user);
                        $this->TagCollectionTag->create();
                        $this->TagCollectionTag->save(array(
                            'tag_collection_id' => $this->id,
                            'tag_id' => $tag_id
                        ));
                    }
                }
                if (!empty($collection['Galaxy'])) {
                    foreach ($collection['Galaxy'] as $galaxy) {
                        foreach ($galaxy['GalaxyCluster'] as $cluster) {
                            $tag_id = $this->TagCollectionTag->Tag->lookupTagIdFromName($cluster['tag_name']);
                            if ($tag_id === -1) {
                                $tag = array(
                                    'name' => $cluster['tag_name']
                                );
                                $tag_id = $this->TagCollectionTag->Tag->captureTag($tag, $user);
                            }
                            $this->TagCollectionTag->create();
                            $this->TagCollectionTag->save(array(
                                'tag_collection_id' => $this->id,
                                'tag_id' => $tag_id
                            ));
                        }
                    }
                }
            }
        }
        return $results;
    }

    /**
     * @param array $user
     * @return array[]
     */
    /**
     * What the index draws of each collection: its tags sorted into the
     * events index's lanes (attribution, behaviour, classification) and
     * markings, as the reader's analyst profile reads them, with the
     * galaxies its clusters belong to.
     *
     * @param array $collections TagCollection rows, each with its
     *  TagCollectionTag (each with its Tag)
     * @param array $user
     * @param array|null $profile the reader's analyst profile
     * @param array $plan ValueLabelPriority::planFor($profile)
     * @return array collection id => rows, markings, tags, clusters,
     *  galaxies (type => name)
     */
    public function indexCards(array $collections, array $user, $profile, array $plan)
    {
        App::uses('EventCardBatch', 'Tools/EventOverview');
        $items = [];
        foreach ($collections as $collection) {
            $tags = [];
            foreach ($collection['TagCollectionTag'] ?? [] as $tct) {
                if (!empty($tct['Tag']['id'])) {
                    $tags[] = ['Tag' => $tct['Tag'], 'local' => 0, 'relationship_type' => null];
                }
            }
            $items[(int)$collection['TagCollection']['id']] = ['EventTag' => $tags, 'GalaxyCluster' => []];
        }
        // One query for the clusters behind every galaxy tag, as on the events index
        $items = ClassRegistry::init('GalaxyCluster')->attachClustersToEventIndex($user, $items);
        $cards = EventCardBatch::lanes($items, $user, $profile, $plan);
        foreach ($items as $id => $item) {
            $galaxies = [];
            foreach ($item['GalaxyCluster'] as $cluster) {
                $type = mb_strtolower((string)($cluster['Galaxy']['type'] ?? $cluster['type'] ?? ''));
                if ($type !== '' && !isset($galaxies[$type])) {
                    $galaxies[$type] = (string)($cluster['Galaxy']['name'] ?? $type);
                }
            }
            $cards[$id] += [
                'tags' => count(array_filter($item['EventTag'], function ($tag) {
                    return empty($tag['Tag']['is_galaxy']);
                })),
                'clusters' => count(array_filter($item['EventTag'], function ($tag) {
                    return !empty($tag['Tag']['is_galaxy']);
                })),
                'galaxies' => $galaxies,
            ];
        }
        return $cards;
    }

    public function createConditions(array $user)
    {
        if ($user['Role']['perm_site_admin']) {
            return [];
        }

        return ['OR' => [
            'TagCollection.all_orgs' => 1,
            'TagCollection.org_id' => $user['org_id'],
        ]];
    }
}

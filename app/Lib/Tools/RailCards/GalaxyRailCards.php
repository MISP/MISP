<?php
App::uses('LazyRailCards', 'Tools/RailCards');
App::uses('GalaxyMatrixLayout', 'Tools');

/**
 * Rail cards for a galaxy. $galaxy is ['Galaxy' => [...]] with
 * kill_chain_order decoded, as GalaxiesController::view loads it.
 */
class GalaxyRailCards extends LazyRailCards
{
    const USAGE_LIMIT = 10;

    protected function railCardUrl()
    {
        return '/galaxies/railCard/';
    }

    protected function lazyCards()
    {
        return [
            'galaxy-composition' => ['inventory', __('Composition'), 'fas fa-layer-group', 'composition'],
            'galaxy-usage' => ['list', __('Most used'), 'fas fa-ranking-star', 'usage'],
        ];
    }

    /**
     * @param array $user
     * @param int $galaxyId
     * @return array conditions on GalaxyCluster for the galaxy's visible clusters
     */
    private function clusterConditions(array $user, $galaxyId)
    {
        $conditions = ClassRegistry::init('GalaxyCluster')->buildConditions($user);
        $conditions['AND'][] = ['GalaxyCluster.galaxy_id' => $galaxyId];
        return $conditions;
    }

    /**
     * Where the clusters come from (shipped or made here, and by whom), the
     * fields they carry and the galaxies they point to
     * (Galaxies/Rail/composition).
     *
     * @param array $user
     * @param array $galaxy
     * @return array
     */
    public function composition(array $user, array $galaxy)
    {
        $GalaxyCluster = ClassRegistry::init('GalaxyCluster');
        $galaxyId = (int)$galaxy['Galaxy']['id'];
        $conditions = $this->clusterConditions($user, $galaxyId);
        $rows = $GalaxyCluster->find('all', [
            'recursive' => -1,
            'conditions' => $conditions,
            'fields' => ['GalaxyCluster.default', 'GalaxyCluster.published', 'GalaxyCluster.deleted', 'COUNT(GalaxyCluster.id) AS n'],
            'group' => ['GalaxyCluster.default', 'GalaxyCluster.published', 'GalaxyCluster.deleted'],
        ]);
        $shipped = $local = $published = $deleted = 0;
        foreach ($rows as $row) {
            $c = $row['GalaxyCluster'];
            $n = (int)$row[0]['n'];
            if ($c['deleted']) {
                $deleted += $n;
                continue;
            }
            if ($c['default']) {
                $shipped += $n;
            } else {
                $local += $n;
                $published += $c['published'] ? $n : 0;
            }
        }
        $total = $shipped + $local;
        $live = $conditions;
        $live['AND'][] = ['GalaxyCluster.deleted' => 0];

        list(, $title, $icon) = $this->head('galaxy-composition');
        return RailCard::element(
            'galaxy-composition',
            $title,
            $icon,
            'Galaxies/Rail/composition',
            [
                'galaxyId' => $galaxyId,
                'total' => $total,
                'shipped' => $shipped,
                'local' => $local,
                'published' => $published,
                'fields' => $total ? $this->fieldCoverage($live) : [],
                'links' => $total ? $this->linkedGalaxies($user, $galaxyId) : [],
                'contributors' => $local ? $this->contributors($live) : [],
            ],
            $total === 0,
            [
                'link' => ['label' => __('Clusters'), 'href' => '#tab-clusters'],
                'empty' => __('This galaxy has no cluster.'),
                'lazy' => true,
                'note' => $deleted ? __n('%s deleted cluster is not counted.', '%s deleted clusters are not counted.', $deleted, number_format($deleted)) : null,
            ]
        );
    }

    /**
     * The meta fields of the galaxy's clusters, by how many clusters fill
     * each in.
     *
     * @param array $conditions on GalaxyCluster
     * @return array [['key', 'count']], most filled first
     */
    private function fieldCoverage(array $conditions)
    {
        $rows = ClassRegistry::init('GalaxyElement')->find('all', [
            'recursive' => -1,
            'fields' => ['GalaxyElement.key', 'COUNT(DISTINCT GalaxyElement.galaxy_cluster_id) AS n'],
            'joins' => [[
                'table' => 'galaxy_clusters',
                'alias' => 'GalaxyCluster',
                'type' => 'INNER',
                'conditions' => ['GalaxyCluster.id = GalaxyElement.galaxy_cluster_id'],
            ]],
            'conditions' => $conditions,
            'group' => ['GalaxyElement.key'],
            'callbacks' => false,
        ]);
        $fields = [];
        foreach ($rows as $row) {
            $fields[] = ['key' => (string)$row['GalaxyElement']['key'], 'count' => (int)$row[0]['n']];
        }
        usort($fields, function ($a, $b) {
            return [$b['count'], $a['key']] <=> [$a['count'], $b['key']];
        });
        return $fields;
    }

    /**
     * The galaxies the clusters' relations point to, with the kinds of
     * relation, counted in relations.
     *
     * @param array $user
     * @param int $galaxyId
     * @return array [['galaxy' => [id, name, icon], 'count', 'kinds' =>
     *     [kind => count]]], most linked first
     */
    private function linkedGalaxies(array $user, $galaxyId)
    {
        $Relation = ClassRegistry::init('GalaxyClusterRelation');
        $GalaxyCluster = ClassRegistry::init('GalaxyCluster');
        $rows = $Relation->find('all', [
            'recursive' => -1,
            'fields' => [
                'TargetCluster.galaxy_id',
                'GalaxyClusterRelation.referenced_galaxy_cluster_type',
                'COUNT(GalaxyClusterRelation.id) AS n',
            ],
            'joins' => [
                [
                    'table' => 'galaxy_clusters',
                    'alias' => 'SourceCluster',
                    'type' => 'INNER',
                    'conditions' => ['SourceCluster.id = GalaxyClusterRelation.galaxy_cluster_id'],
                ],
                [
                    'table' => 'galaxy_clusters',
                    'alias' => 'TargetCluster',
                    'type' => 'INNER',
                    'conditions' => ['TargetCluster.id = GalaxyClusterRelation.referenced_galaxy_cluster_id'],
                ],
            ],
            'conditions' => ['AND' => [
                $Relation->buildConditions($user),
                $GalaxyCluster->buildConditions($user, true, 'TargetCluster'),
                'SourceCluster.galaxy_id' => $galaxyId,
                'SourceCluster.deleted' => 0,
                'TargetCluster.deleted' => 0,
            ]],
            'group' => ['TargetCluster.galaxy_id', 'GalaxyClusterRelation.referenced_galaxy_cluster_type'],
            'callbacks' => false,
        ]);
        $byGalaxy = [];
        foreach ($rows as $row) {
            $target = (int)$row['TargetCluster']['galaxy_id'];
            $kind = (string)$row['GalaxyClusterRelation']['referenced_galaxy_cluster_type'];
            $n = (int)$row[0]['n'];
            if (!isset($byGalaxy[$target])) {
                $byGalaxy[$target] = ['count' => 0, 'kinds' => []];
            }
            $byGalaxy[$target]['count'] += $n;
            $byGalaxy[$target]['kinds'][$kind] = ($byGalaxy[$target]['kinds'][$kind] ?? 0) + $n;
        }
        if (empty($byGalaxy)) {
            return [];
        }
        $Galaxy = ClassRegistry::init('Galaxy');
        $galaxies = $Galaxy->find('all', [
            'recursive' => -1,
            'fields' => ['Galaxy.id', 'Galaxy.name', 'Galaxy.icon'],
            'conditions' => ['AND' => [
                $Galaxy->buildConditions($user),
                'Galaxy.id' => array_keys($byGalaxy),
            ]],
        ]);
        $links = [];
        foreach ($galaxies as $row) {
            $target = (int)$row['Galaxy']['id'];
            arsort($byGalaxy[$target]['kinds']);
            $links[] = ['galaxy' => $row['Galaxy']] + $byGalaxy[$target];
        }
        usort($links, function ($a, $b) {
            return $b['count'] <=> $a['count'];
        });
        return $links;
    }

    /**
     * The organisations that made the galaxy's local clusters.
     *
     * @param array $conditions on GalaxyCluster
     * @return array [['org' => [id, name, uuid], 'count']], most first
     */
    private function contributors(array $conditions)
    {
        $conditions['AND'][] = ['GalaxyCluster.default' => 0];
        $byOrg = ClassRegistry::init('GalaxyCluster')->find('all', [
            'recursive' => -1,
            'conditions' => $conditions,
            'fields' => ['GalaxyCluster.orgc_id', 'COUNT(GalaxyCluster.id) AS n'],
            'group' => ['GalaxyCluster.orgc_id'],
        ]);
        $orgs = ClassRegistry::init('Organisation')->find('all', [
            'recursive' => -1,
            'conditions' => ['Organisation.id' => array_column(array_column($byOrg, 'GalaxyCluster'), 'orgc_id')],
            'fields' => ['Organisation.id', 'Organisation.name', 'Organisation.uuid'],
        ]);
        $orgs = array_column(array_column($orgs, 'Organisation'), null, 'id');
        $rows = [];
        foreach ($byOrg as $row) {
            $orgId = $row['GalaxyCluster']['orgc_id'];
            $rows[] = [
                'org' => $orgs[$orgId] ?? ['id' => null, 'name' => __('Unknown organisation'), 'uuid' => ''],
                'count' => (int)$row[0]['n'],
            ];
        }
        usort($rows, function ($a, $b) {
            return $b['count'] <=> $a['count'];
        });
        return $rows;
    }

    /**
     * The galaxy's clusters carried by the most events the user can see, with
     * how many of its clusters are in use at all (Galaxies/Rail/usage).
     *
     * @param array $user
     * @param array $galaxy
     * @return array
     */
    public function usage(array $user, array $galaxy)
    {
        $clusters = ClassRegistry::init('GalaxyCluster')->find('all', [
            'recursive' => -1,
            'conditions' => $this->clusterConditions($user, $galaxy['Galaxy']['id']) + ['GalaxyCluster.deleted' => 0],
            'fields' => ['GalaxyCluster.id', 'GalaxyCluster.value', 'GalaxyCluster.tag_name', 'GalaxyCluster.default'],
        ]);
        // Tag names match whatever their case, as the database compares them
        $byTagName = [];
        foreach ($clusters as $cluster) {
            $byTagName[mb_strtolower($cluster['GalaxyCluster']['tag_name'])] = $cluster['GalaxyCluster'];
        }
        $Tag = ClassRegistry::init('Tag');
        $tags = empty($byTagName) ? [] : $Tag->find('list', [
            'conditions' => $Tag->nameCondition(array_keys($byTagName)),
            'fields' => ['Tag.id', 'Tag.name'],
        ]);
        $tags = array_filter(array_map('mb_strtolower', $tags), function ($name) use ($byTagName) {
            return isset($byTagName[$name]);
        });
        $EventTag = ClassRegistry::init('EventTag');
        $counts = $EventTag->countForTags(array_keys($tags), $user);
        $counts = array_filter(array_map('intval', $counts));
        arsort($counts);
        $top = array_slice($counts, 0, self::USAGE_LIMIT, true);
        $last = $EventTag->lastEventDateForTags(array_keys($top), $user);
        $externalIds = [];
        if (!empty($top)) {
            $topClusters = [];
            foreach (array_keys($top) as $tagId) {
                $topClusters[] = $byTagName[$tags[$tagId]]['id'];
            }
            $externalIds = ClassRegistry::init('GalaxyElement')->find('list', [
                'recursive' => -1,
                'fields' => ['GalaxyElement.galaxy_cluster_id', 'GalaxyElement.value'],
                'conditions' => [
                    'GalaxyElement.galaxy_cluster_id' => $topClusters,
                    'GalaxyElement.key' => 'external_id',
                ],
                'callbacks' => false,
            ]);
        }
        $rows = [];
        foreach ($top as $tagId => $count) {
            $cluster = $byTagName[$tags[$tagId]];
            $externalId = (string)($externalIds[$cluster['id']] ?? '');
            $rows[] = [
                'id' => (int)$cluster['id'],
                'tag_id' => (int)$tagId,
                'value' => $cluster['value'],
                'label' => GalaxyMatrixLayout::cellLabel($cluster['value'], $externalId),
                'external_id' => $externalId,
                'count' => $count,
                'last' => isset($last[$tagId]) ? strtotime($last[$tagId]) : null,
            ];
        }
        list(, $title, $icon) = $this->head('galaxy-usage');
        return RailCard::element(
            'galaxy-usage',
            $title,
            $icon,
            'Galaxies/Rail/usage',
            [
                'clusters' => count($byTagName),
                'inUse' => count($counts),
                'events' => $EventTag->eventCountForTags(array_keys($counts), $user),
                'rows' => $rows,
                'galaxyName' => $galaxy['Galaxy']['name'] ?? '',
            ],
            empty($rows),
            ['empty' => __('No event carries a cluster of this galaxy.'), 'lazy' => true]
        );
    }
}

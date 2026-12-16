<?php
App::uses('AppHelper', 'View/Helper');
App::uses('GalaxyClusterRelationFilters', 'Tools');

/**
 * A galaxy cluster relationship as its index draws it in both its card
 * (GalaxyClusterRelations/index_card) and its table, and as its delete modal
 * lists it: its two clusters as the cluster chips the galaxy pages draw, its
 * type, its tags, and MISP or the organisation behind it. Styled by
 * galaxy-cluster-relations-index.css (.gcrl-*).
 */
class GalaxyClusterRelationProfileHelper extends AppHelper
{
    /**
     * A cluster as a chip opening its page.
     *
     * @param array $cluster a SourceCluster or TargetCluster with its Galaxy
     * @param bool $galaxy whether the chip names the galaxy above the value
     */
    public function cluster(array $cluster, $galaxy = true)
    {
        return $this->_View->element('genericElementsBS5/Badges/galaxy_cluster', [
            'cluster' => $cluster,
            'link' => true,
            'showGalaxy' => $galaxy,
        ]);
    }

    /**
     * The cluster it points to, or the uuid of one this instance does not
     * hold (or does not show the user).
     */
    public function target(array $row, $galaxy = true)
    {
        if (!empty($row['TargetCluster']['value'])) {
            return $this->cluster($row['TargetCluster'], $galaxy);
        }
        $uuid = (string)($row['GalaxyClusterRelation']['referenced_galaxy_cluster_uuid'] ?? '');
        return sprintf(
            '<span class="gcrl-missing" title="%s"><small>%s</small><span><i class="fas fa-circle-question" aria-hidden="true"></i>%s</span></span>',
            h(__('Cluster %s: not on this instance, or not visible to you', $uuid)),
            h(substr($uuid, 0, 8) . '…'),
            h(__('Unknown cluster'))
        );
    }

    public function type(array $row)
    {
        return $this->_View->element('genericElementsBS5/IndexTable/Fields/relationship_type', [
            'row' => $row,
            'field' => ['data_path' => 'GalaxyClusterRelation.referenced_galaxy_cluster_type'],
        ]);
    }

    /**
     * Its tags as tag chips.
     */
    public function tags(array $row)
    {
        $tags = [];
        foreach ($row['GalaxyClusterRelationTag'] ?? [] as $relationTag) {
            if (!empty($relationTag['Tag']['name'])) {
                $tags[] = ['Tag' => $relationTag['Tag']];
            }
        }
        return empty($tags) ? '' : $this->_View->TagChip->collection($tags, ['searchUrl' => '']);
    }

    /**
     * MISP for a relationship the galaxy library ships, otherwise the
     * organisation that created its source cluster.
     */
    public function origin(array $row)
    {
        return $this->_View->element('genericElementsBS5/IndexTable/Fields/source_org', [
            'row' => $row,
            'field' => [
                'data_path' => 'SourceCluster.Orgc',
                'library_path' => 'GalaxyClusterRelation.default',
                'library_title' => __('Shipped with MISP, updated from the MISP galaxy library'),
                'org_title' => __('Created by %s, with its source cluster'),
            ],
        ]);
    }

    /**
     * The filters panel's list of origins, with the relationships each keeps.
     */
    public function contextList(array $counts, $set)
    {
        $line = function ($icon, $label) {
            return sprintf('<i class="fa-fw %s" aria-hidden="true"></i><span>%s</span>', $icon, h($label));
        };
        return GalaxyClusterRelationFilters::panelList($counts, $set, [
            'name' => 'context',
            'label' => __('Origin'),
            'icon' => 'fas fa-book',
            'always' => true,
            'labels' => [
                'default' => __('Galaxy library'),
                'custom' => __('Custom'),
            ],
            'html' => [
                'default' => $line('fas fa-book', __('Galaxy library')),
                'custom' => $line('fas fa-pen-ruler', __('Custom')),
            ],
        ]);
    }

    /**
     * The filters panel's list of relationship types, the most used first.
     */
    public function typeList(array $counts, $set)
    {
        return GalaxyClusterRelationFilters::panelList($counts, $set, [
            'name' => 'type',
            'label' => __('Relationship'),
            'icon' => 'fas fa-arrow-right-long',
        ]);
    }
}

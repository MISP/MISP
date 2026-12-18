<?php
App::uses('AppHelper', 'View/Helper');
App::uses('DescriptionText', 'Tools');

/**
 * Parses a description for genericElementsBS5/Cards/description and resolves
 * its links: a link carrying the record's own uuid becomes 'self', one
 * carrying the uuid of a cluster the user can see becomes 'cluster'.
 */
class DescriptionTextHelper extends AppHelper
{
    const MAX_LOOKUP = 50;

    /**
     * @param string|null $text
     * @param string|null $selfUuid
     * @return array see DescriptionText::parse()
     */
    public function parse($text, $selfUuid = null)
    {
        $parsed = DescriptionText::parse($text);
        $self = $selfUuid ? strtolower($selfUuid) : null;

        $uuids = [];
        foreach ($parsed['paragraphs'] as $segments) {
            foreach ($segments as $segment) {
                if ($segment['type'] === 'link') {
                    $uuid = DescriptionText::uuidOf($segment['url']);
                    if ($uuid !== null && $uuid !== $self) {
                        $uuids[$uuid] = true;
                    }
                }
            }
        }
        $clusters = $this->clustersByUuid(array_slice(array_keys($uuids), 0, self::MAX_LOOKUP));

        foreach ($parsed['paragraphs'] as $p => $segments) {
            foreach ($segments as $s => $segment) {
                if ($segment['type'] !== 'link') {
                    continue;
                }
                $uuid = DescriptionText::uuidOf($segment['url']);
                if ($uuid !== null && $uuid === $self) {
                    $parsed['paragraphs'][$p][$s]['type'] = 'self';
                } elseif ($uuid !== null && isset($clusters[$uuid])) {
                    $parsed['paragraphs'][$p][$s]['type'] = 'cluster';
                    $parsed['paragraphs'][$p][$s]['cluster'] = $clusters[$uuid];
                }
            }
        }
        return $parsed;
    }

    /**
     * @param string[] $uuids
     * @return array cluster rows (id, value, galaxy, icon) by uuid
     */
    private function clustersByUuid(array $uuids)
    {
        $user = $this->_View->get('me');
        if (empty($uuids) || empty($user['Role'])) {
            return [];
        }
        $GalaxyCluster = ClassRegistry::init('GalaxyCluster');
        $rows = $GalaxyCluster->fetchGalaxyClusters($user, [
            'conditions' => [
                'GalaxyCluster.uuid' => $uuids,
                'GalaxyCluster.deleted' => 0,
            ],
            'fields' => [
                'GalaxyCluster.id', 'GalaxyCluster.uuid', 'GalaxyCluster.value', 'GalaxyCluster.galaxy_id',
                'Galaxy.id', 'Galaxy.name', 'Galaxy.icon',
            ],
            'contain' => ['Galaxy'],
        ]);
        $clusters = [];
        foreach ($rows ?: [] as $row) {
            $galaxy = $row['Galaxy'] ?? $row['GalaxyCluster']['Galaxy'] ?? [];
            $clusters[strtolower($row['GalaxyCluster']['uuid'])] = [
                'id' => (int)$row['GalaxyCluster']['id'],
                'value' => $row['GalaxyCluster']['value'],
                'galaxy' => $galaxy['name'] ?? '',
                'galaxy_id' => $galaxy['id'] ?? null,
                'icon' => $galaxy['icon'] ?? null,
            ];
        }
        return $clusters;
    }
}

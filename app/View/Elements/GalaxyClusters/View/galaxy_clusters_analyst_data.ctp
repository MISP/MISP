<?php
$galaxyClusterUuid = $data['uuid'] ?? '';
if ($galaxyClusterUuid === '') {
    return;
}

echo $this->element('AnalystData/assessment_card', [
    'objectType' => 'GalaxyCluster',
    'objectUuid' => $galaxyClusterUuid,
    'prompt' => __('Notes, opinions and relationships record what analysts make of this cluster: how far to trust it and how it ties to other intelligence.'),
    'class' => 'mb-3',
]);

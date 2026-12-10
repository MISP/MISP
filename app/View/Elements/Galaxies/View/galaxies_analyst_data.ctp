<?php
echo $this->element('AnalystData/assessment_card', [
    'objectType' => 'Galaxy',
    'objectUuid' => $data['uuid'] ?? '',
    'prompt' => __('Notes, opinions and relationships record what analysts make of this galaxy: how far to trust its clusters and how it ties to other intelligence.'),
    'class' => 'mb-3',
]);

<?php
echo $this->element('AnalystData/assessment_card', [
    'objectType' => 'Collection',
    'objectUuid' => $data['Collection']['uuid'] ?? '',
    'prompt' => __('Notes, opinions and relationships record what analysts make of this collection: how far to trust it and how it ties to other intelligence.'),
    'class' => 'mb-3',
]);

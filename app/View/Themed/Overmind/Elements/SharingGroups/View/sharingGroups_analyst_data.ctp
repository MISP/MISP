<?php
echo $this->element('AnalystData/assessment_card', [
    'objectType' => 'SharingGroup',
    'objectUuid' => $data['SharingGroup']['uuid'] ?? '',
    'prompt' => __('Notes, opinions and relationships record what analysts make of this sharing group: how far to trust its members and what it is used for.'),
    'class' => 'mb-3',
]);

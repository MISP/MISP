<?php
echo $this->element('AnalystData/assessment_card', [
    'objectType' => 'Event',
    'objectUuid' => $data['Event']['uuid'] ?? '',
    'counts' => [
        'notes' => $data['Note'] ?? [],
        'opinions' => $data['Opinion'] ?? [],
        'relationships' => $data['Relationship'] ?? [],
    ],
    'prompt' => __('Notes, opinions and relationships record what analysts make of this event: how far to trust it and how it ties to other intelligence.'),
]);

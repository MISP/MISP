<?php
App::uses('ValueLabelPriority', 'Tools/ValueIntelligence');

$chips = [];
foreach ($data['EventTag'] ?? [] as $eventTag) {
    $namespace = ValueLabelPriority::namespaceOf($eventTag['Tag']['name'] ?? '');
    if (in_array($namespace, ['admiralty-scale', 'estimative-language'], true)) {
        $chips[] = $this->TagChip->chip($eventTag, ['searchUrl' => '']);
    }
}
echo $this->element('AnalystData/assessment_card', [
    'objectType' => 'Event',
    'objectUuid' => $data['Event']['uuid'] ?? '',
    'chips' => $chips,
    'counts' => [
        'notes' => $data['Note'] ?? [],
        'opinions' => $data['Opinion'] ?? [],
        'relationships' => $data['Relationship'] ?? [],
    ],
    'prompt' => __('Notes, opinions and relationships record what analysts make of this event: how far to trust it and how it ties to other intelligence.'),
]);

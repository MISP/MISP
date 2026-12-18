<?php
/*
 * Confirms deleting one galaxy cluster relationship (delete) or the ones
 * selected on the index (deleteSelection).
 *
 *   $relations    rows as GalaxyClusterRelation/relation_list takes them
 *   $url          the action posted to
 *   $hiddenField  false when the id travels in $url
 */
$relations = $relations ?? [];
$count = count($relations);
$actionable = count(array_filter($relations, function ($row) {
    return !empty($row['GalaxyClusterRelation']['_canDelete']);
}));
$skipped = $count - $actionable;

if (!$count) {
    $message = __('None of the selected relationships exist any more.');
} elseif (!$actionable) {
    $message = __n('You may not delete this relationship.', 'You may not delete any of these relationships.', $count);
} else {
    $message = __n('Delete this relationship?', 'Delete these %s relationships?', $actionable, $actionable);
}

echo $this->element('genericElements/assetLoader', [
    'css' => ['index-cards', 'galaxy-cluster-relations-index'],
]);
echo $this->element('genericElementsBS5/Modals/confirmation_form', [
    'model' => 'GalaxyClusterRelation',
    'url' => $baseurl . $url,
    'hiddenField' => $hiddenField ?? 'id',
    'eyebrow' => __('Galaxy cluster relationships'),
    'accent' => 'danger',
    'title' => $actionable
        ? __n('Delete a relationship', 'Delete %s relationships', $actionable, $actionable)
        : __n('Delete a relationship', 'Delete relationships', max(1, $count)),
    'message' => $message,
    'bodyHtml' => $count
        ? $this->element('GalaxyClusterRelations/relation_list', ['relations' => $relations, 'accent' => 'danger'])
            . ($skipped && $actionable ? $this->element('genericElementsBS5/Forms/field_hint', [
                'text' => __n('%s relationship is left out.', '%s relationships are left out.', $skipped, $skipped),
                'icon' => 'fas fa-circle-minus mt-1',
            ]) : '')
            . ($actionable ? $this->element('genericElementsBS5/Forms/field_hint', [
                'text' => __('Each source cluster changed is unpublished, to be published again with its remaining relationships.'),
                'icon' => 'fas fa-rotate mt-1',
            ]) : '')
        : '',
    'submitLabel' => __('Delete'),
    'submitIcon' => 'trash',
    'canProceed' => $actionable > 0,
]);

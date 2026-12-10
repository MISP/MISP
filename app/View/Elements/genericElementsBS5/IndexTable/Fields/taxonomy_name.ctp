<?php
/*
 * Taxonomy identity cell: its tile (Taxonomies/tile), then the namespace and
 * the description as name_description draws them. The tile's band reads
 * $taxonomyFacts, set by TaxonomiesController::index().
 *
 * Expected:
 * $data_path => 'Taxonomy.namespace, Taxonomy.description'
 */
$paths = array_map('trim', explode(',', $field['data_path']));
$namespace = Hash::get($row, $paths[0]);
if ($namespace === null || $namespace === '') {
    return;
}
$id = (int)Hash::get($row, 'Taxonomy.id');
?>
<div class="d-flex align-items-center gap-2 min-w-0">
    <?= $this->element('Taxonomies/tile', [
        'namespace' => $namespace,
        'palette' => ($taxonomyFacts ?? [])[$id]['palette'] ?? [],
        'size' => '2.25rem',
    ]) ?>
    <div class="flex-grow-1 min-w-0">
        <?= $this->element('genericElementsBS5/IndexTable/Fields/name_description', [
            'row' => $row,
            'field' => $field,
            'viewMode' => $viewMode ?? null,
            'viewUrl' => $viewUrl ?? null,
        ]) ?>
    </div>
</div>

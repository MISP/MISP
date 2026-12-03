<?php
/**
 * A new extension's fields, drawn as the event form draws them, in an inert
 * template: webroot/js/enrichment-extension-import.js moves them into the
 * strip and serialises them. Rendered after the form, so they post nothing.
 *
 * Params:
 *   extensionImport  array  Event::extensionImportChoice()
 *   threatLevels     array  id => name
 *   analysisLevels   array  id => name
 *   distributions    array  level => label, as the results' pickers offer them
 *   sgs              array  id => name, the sharing groups the user may pick
 */
$new = $extensionImport['new'];

$analysisMeta = [
    0 => ['tone' => 'var(--misp-tone-blue-solid, #0d6efd)', 'sub' => __('Raw intelligence')],
    1 => ['tone' => 'var(--misp-tone-orange-solid, #fd7e14)', 'sub' => __('Under investigation')],
    2 => ['tone' => 'var(--misp-tone-green-solid, #198754)', 'sub' => __('Verified & closed')],
];
$analysisOptions = [];
foreach ($analysisLevels as $analysisId => $analysisName) {
    $analysisOptions[] = ($analysisMeta[$analysisId] ?? [
        'tone' => 'var(--misp-tone-gray-solid, #6c757d)',
    ]) + ['value' => $analysisId, 'title' => $analysisName];
}

$threatMeta = [
    4 => ['tone' => 'var(--misp-tone-gray-solid, #41464b)', 'sub' => __('No risk')],
    3 => ['tone' => 'var(--misp-tone-yellow-solid, #ffc107)', 'sub' => __('Opportunistic')],
    2 => ['tone' => 'var(--misp-tone-orange-solid, #fd7e14)', 'sub' => __('Targeted campaign')],
    1 => ['tone' => 'var(--misp-tone-red-solid, #dc3545)', 'sub' => __('Active exploitation')],
];
$threatOptions = [];
foreach ($threatMeta as $threatId => $meta) {
    if (isset($threatLevels[$threatId])) {
        $threatOptions[] = $meta + ['value' => $threatId, 'title' => $threatLevels[$threatId]];
    }
}
foreach ($threatLevels as $threatId => $threatName) {
    if (!isset($threatMeta[$threatId])) {
        $threatOptions[] = [
            'value' => $threatId,
            'title' => $threatName,
            'tone' => 'var(--misp-tone-gray-solid, #6c757d)',
        ];
    }
}

// An extension does not inherit: every level but 5, and 4 only with a group to pick.
$levels = $distributions;
unset($levels[5]);
if (empty($sgs)) {
    unset($levels[4]);
}
$sharingGroupId = $new['sharing_group_id'] ?? (empty($sgs) ? null : array_key_first($sgs));
?>
<template data-extension-import-fields>
    <div class="eei-nf">
        <div class="eei-nf-info ov-form-group" data-nf="info">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'accent' => 'primary',
                'label' => __('Event Info'),
                'required' => true,
                'for' => 'eeiNfInfo',
            ]) ?>
            <?= $this->Form->textarea('ExtensionImport.info', [
                'class' => 'ov-form-line',
                'rows' => 1,
                'id' => 'eeiNfInfo',
                'value' => $new['info'],
                'data-f' => 'info',
            ]) ?>
        </div>

        <div class="eei-nf-date ov-form-group" data-nf="date">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'accent' => 'primary',
                'label' => __('Event Date (UTC)'),
                'required' => true,
                'for' => 'eeiNfDateDisplay',
            ]) ?>
            <?= $this->element('genericElementsBS5/Forms/date_field', [
                'field' => 'ExtensionImport.date',
                'id' => 'eeiNfDate',
                'value' => $new['date'],
                'required' => true,
                'requiredMsg' => __('Enter the event date.'),
                'invalidMsg' => __('Enter the event date as DD/MM/YYYY.'),
                'inputAttrs' => ['data-f' => 'date'],
            ]) ?>
        </div>

        <div class="eei-nf-dist ov-form-group" data-nf="distribution">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'accent' => 'primary',
                'label' => __('Distribution'),
            ]) ?>
            <?= $this->Form->select('ExtensionImport.distribution', $levels, [
                'value' => (int)$new['distribution'],
                'empty' => false,
                'class' => 'form-select form-select-sm',
                'id' => 'eeiNfDistribution',
                'aria-label' => __('Distribution'),
                'data-f' => 'distribution',
            ]) ?>
            <?php if (isset($levels[4])): ?>
                <div class="eei-nf-sg mt-2<?= (int)$new['distribution'] === 4 ? '' : ' d-none' ?>">
                    <?= $this->Form->select('ExtensionImport.sharing_group_id', $sgs, [
                        'value' => $sharingGroupId,
                        'empty' => false,
                        'class' => 'form-select tom-select',
                        'id' => 'eeiNfSharingGroup',
                        'aria-label' => __('Sharing Group'),
                        'data-f' => 'sharing_group_id',
                    ]) ?>
                </div>
            <?php endif; ?>
        </div>

        <div class="eei-nf-analysis ov-form-group" data-nf="analysis">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'accent' => 'primary',
                'label' => __('Analysis Level'),
            ]) ?>
            <?= $this->element('genericElementsBS5/Forms/choice_slider', [
                'field' => 'ExtensionImport.analysis',
                'id' => 'eeiNfAnalysis',
                'value' => (int)$new['analysis'],
                'ariaLabel' => __('Analysis level'),
                'options' => $analysisOptions,
                'selectAttrs' => ['data-f' => 'analysis'],
            ]) ?>
        </div>

        <div class="eei-nf-threat ov-form-group" data-nf="threat_level_id">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'accent' => 'primary',
                'label' => __('Threat Level'),
            ]) ?>
            <?= $this->element('genericElementsBS5/Forms/choice_slider', [
                'field' => 'ExtensionImport.threat_level_id',
                'id' => 'eeiNfThreat',
                'value' => (int)$new['threat_level_id'],
                'ariaLabel' => __('Threat level'),
                'options' => $threatOptions,
                'selectAttrs' => ['data-f' => 'threat_level_id'],
            ]) ?>
        </div>
    </div>
</template>

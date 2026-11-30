<?php
$collection = $data['Collection'] ?? $data;
$description = trim((string)($collection['description'] ?? ''));
$canEdit = !empty($isSiteAdmin) || !empty($mayModify);

$labelClass = 'text-body-secondary text-uppercase fw-bold';
$labelStyle = 'font-size:.7rem;';

// As the event view draws its own analysis level; set from the edit modal
$analysisStops = [
    ['value' => 0, 'title' => __('Initial'), 'tone' => 'var(--misp-tone-blue-solid, #0d6efd)', 'sub' => __('Raw intelligence')],
    ['value' => 1, 'title' => __('Ongoing'), 'tone' => 'var(--misp-tone-orange-solid, #fd7e14)', 'sub' => __('Under investigation')],
    ['value' => 2, 'title' => __('Completed'), 'tone' => 'var(--misp-tone-green-solid, #198754)', 'sub' => __('Verified & closed')],
];
?>
<div class="card mb-3 shadow-sm" data-tour="collection-general">
    <div class="card-body py-2 d-flex flex-column gap-3">

        <div>
            <div class="<?= $labelClass ?> mb-1" style="<?= $labelStyle ?>">
                <i class="fas fa-folder-open text-primary me-1"></i><?= __('Collection') ?>
            </div>
            <?php if ($description !== ''): ?>
                <div class="border-start border-3 border-primary bg-primary-subtle bg-opacity-25 rounded-end px-3 py-2 text-break">
                    <?= nl2br(h($description)) ?>
                </div>
            <?php else: ?>
                <span class="text-body-secondary fst-italic small"><?= __('No description') ?></span>
            <?php endif; ?>
        </div>

        <div>
            <div class="<?= $labelClass ?> mb-1" style="<?= $labelStyle ?>"><?= __('Analysis') ?></div>
            <?= $this->element('genericElementsBS5/Forms/choice_slider', [
                'field' => 'analysis',
                'value' => (int)($collection['analysis'] ?? 0),
                'options' => $analysisStops,
                'readonly' => true,
            ]) ?>
            <?php if ($canEdit && (int)($collection['distribution'] ?? 0) !== 0): ?>
                <?= $this->element('genericElementsBS5/Forms/field_hint', [
                    'text' => __('Partners see the change once the collection is published.'),
                ]) ?>
            <?php endif; ?>
        </div>

    </div>
</div>

<?php
/**
 * The ATT&CK techniques the summary's events carry, on the shared matrix,
 * each technique shaded by how many of those events carry it. Its root is
 * the [data-mx-inline] host: misp-matrix.js reloads it from $matrixUrl when
 * a tab changes, and UsersController::periodicSummaryMatrix() renders this
 * element alone for it.
 *
 * @var array $matrix EventMatrixTool::usage()
 * @var string $matrixUrl
 */
$texts = [
    'onEvent' => __('On an event'),
    'eventOne' => __('On 1 event'),
    'eventMany' => __('On %s events'),
    'subOf' => __('Sub-technique of %s'),
    'throughOne' => __('Through 1 sub-technique'),
    'throughMany' => __('Through %s sub-techniques'),
    'open' => __('Open the technique'),
    'openSub' => __('Open %s'),
    'close' => __('Close'),
    'failed' => __('Could not load the matrix.'),
];
$uid = 'ps-matrix-' . mt_rand();
?><div class="card shadow-sm mb-3 mx-inline ps-matrix" data-mx-inline
     data-url="<?= h($matrixUrl) ?>"
     data-mx-text="<?= h(json_encode($texts)) ?>">
    <div class="mx-inline-head">
        <div class="ps-matrix-title">
            <span class="rcard-tile rounded-2" style="background: color-mix(in srgb, var(--bs-galaxy) 13%, transparent); color: var(--bs-galaxy);"><i class="misp-icon misp-icon-galaxy misp-simple" aria-hidden="true"></i></span>
            <span class="fw-bold"><?= h($matrix['galaxy']['name'] ?? __('ATT&CK matrix')) ?></span>
        </div>
        <div class="mx-modal-legend">
            <span><?= __('Fewer events') ?></span>
            <?php foreach ([12, 28, 44, 60] as $shade): ?>
                <span class="mx-sw" style="background: color-mix(in srgb, var(--bs-galaxy) <?= $shade ?>%, var(--bs-body-bg));"></span>
            <?php endforeach; ?>
            <span><?= __('More events') ?></span>
        </div>
        <div class="form-check form-switch mx-modal-unused">
            <input class="form-check-input" type="checkbox" role="switch" id="<?= h($uid) ?>-unused" data-mx-hide-unused>
            <label class="form-check-label" for="<?= h($uid) ?>-unused"><?= __('Hide unused columns') ?></label>
        </div>
    </div>
    <div data-mx-inline-body>
        <?= $this->element('GalaxyMatrix/full', [
            'matrix' => $matrix,
            'lightIcon' => 'misp-icon misp-icon-attribute misp-simple',
            'heat' => true,
        ]) ?>
    </div>
</div>

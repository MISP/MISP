<?php
/**
 * What the Assessment made of some answers: each line counted, or set
 * aside with its reason, and the way to the Assessment.
 *
 * @var array $lines From the readout's `counted`
 */
if (empty($lines)) {
    return;
}
?>
<div class="vp-erd-assess">
    <div class="vp-erd-assess-h">
        <span class="vp-erd-k"><?= h(__('Assessment')) ?></span>
        <button type="button" class="vp-erd-assess-go" data-vp-erd-assess>
            <span><?= h(__('Open the Assessment')) ?></span>
            <i class="fas fa-arrow-right" aria-hidden="true"></i>
        </button>
    </div>
    <ul class="vp-erd-ledger">
        <?php foreach ($lines as $line): ?>
            <?php $counted = $line['state'] === 'counted'; ?>
            <li class="vp-erd-led vp-erd-is-<?= $counted ? 'counted' : 'aside' ?>">
                <span class="vp-erd-led-s">
                    <i class="fas <?= $counted ? 'fa-circle-check' : 'fa-circle-minus' ?>" aria-hidden="true"></i>
                    <span><?= h($counted ? __('Counted') : __('Not counted')) ?></span>
                </span>
                <span class="vp-erd-led-b">
                    <span class="vp-erd-led-t"><?= h($line['title']) ?></span>
                    <span class="vp-erd-led-n"><?= h($line['note']) ?></span>
                </span>
            </li>
        <?php endforeach; ?>
    </ul>
</div>

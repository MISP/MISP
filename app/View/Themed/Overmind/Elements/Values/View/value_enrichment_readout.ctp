<?php
/**
 * Summary's readout: what answered and what failed, the readings, whether
 * the sources agree, the shape of the resolutions and what the Assessment
 * made of the answers. Its data ships beside it for the page script; this
 * draws it as plain lines.
 *
 * @var array|null $readout From ValueEnrichmentReadoutTool::build
 */
if (empty($readout)) {
    return;
}
$head = $readout['head'];
$answered = count($head['answered']) + count($head['silent']);
$failed = $head['failed'];
?>
<div class="vp-erd" data-vp-erd>
    <script type="application/json" data-vp-erd-data><?= json_encode(
        array('agreement' => (object)$readout['agreement']) + $readout,
        JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP
    ) ?></script>
    <div class="vp-erd-root" data-vp-erd-root>
        <?php if ($answered > 0 || !empty($failed)): ?>
            <p class="vp-erd-line">
                <strong><?= h(sprintf(
                    __('%1$s of %2$s modules answered.'),
                    number_format($answered),
                    number_format($head['listed'])
                )) ?></strong>
                <?php if (!empty($failed)): ?>
                    <?= h(sprintf(__n('%s failed:', '%s failed:', count($failed)), number_format(count($failed)))) ?>
                    <?php foreach ($failed as $one): ?>
                        <button type="button" class="vp-e-sumchip" data-vp-e-findings="<?= h($one['module']) ?>"
                                title="<?= h(__('Read it in Sources')) ?>">
                            <span><?= h($one['module']) ?></span>
                            <span class="vp-e-sumchip-n"><?= h(empty($one['message'])
                                ? $one['word']
                                : $one['word'] . ': ' . $one['message']) ?></span>
                        </button>
                    <?php endforeach; ?>
                <?php endif; ?>
                <?php if (!empty($head['unanswered'])): ?>
                    <?= h(sprintf(
                        __('Nothing answered for %s.'),
                        implode(', ', array_column($head['unanswered'], 'label'))
                    )) ?>
                <?php endif; ?>
            </p>
        <?php endif; ?>
        <?php foreach ($readout['readings'] as $reading): ?>
            <p class="vp-erd-line">
                <?= h($reading['text']) ?>
                <span class="vp-e-sumsrc"><?= h(implode(' · ', $reading['sources'])) ?></span>
            </p>
        <?php endforeach; ?>
        <?php if (!empty($readout['shape'])): ?>
            <p class="vp-erd-line"<?= empty($readout['shape']['approx_note'])
                ? '' : ' title="' . h($readout['shape']['approx_note']) . '"' ?>>
                <?= h(__('Resolutions')) ?>: <?= h($readout['shape']['line']) ?>
            </p>
        <?php endif; ?>
        <?php foreach ($readout['agreement'] as $one): ?>
            <?php if ($one['state'] === 'single') {
                continue;
            } ?>
            <p class="vp-erd-line">
                <?= h($one['fact']) ?>:
                <?php foreach ($one['values'] as $value): ?>
                    <?= h($value['label']) ?>
                    <span class="vp-e-sumsrc"><?= h(implode(', ', $value['modules'])) ?></span>
                <?php endforeach; ?>
                <?= h($one['state'] === 'split' ? __('(the sources disagree)') : __('(the sources agree)')) ?>
            </p>
        <?php endforeach; ?>
        <?php if (!empty($readout['counted'])): ?>
            <?php foreach ($readout['counted'] as $line): ?>
                <p class="vp-erd-line">
                    <?= h($line['state'] === 'counted' ? __('Counted in the Assessment') : __('Not counted')) ?>:
                    <?= h($line['title']) ?> — <?= h($line['note']) ?>
                </p>
            <?php endforeach; ?>
        <?php endif; ?>
    </div>
</div>

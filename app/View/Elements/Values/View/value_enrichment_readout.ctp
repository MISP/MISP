<?php
/**
 * Summary's readout, above the timeline: how many modules answered and
 * which failed, up to three readings leading to their widgets, then a
 * line of checks (do the sources agree, the Assessment, why domains are
 * approximate). It replaces Summary's heading when it has anything to say.
 *
 * @var array|null $readout From ValueEnrichmentReadoutTool::build
 * @var array $shapes Summary's drawn shapes, each with `shape` and `topic`
 */
if (empty($readout)) {
    return;
}
$head = $readout['head'];
$answered = count($head['answered']) + count($head['silent']);
$failed = $head['failed'];
if ($answered === 0 && empty($failed)) {
    return;
}
$drawn = array_column($shapes, 'shape');
$agreement = $readout['agreement'];
$counted = (array)$readout['counted'];
$covered = array();
foreach ($readout['readings'] as $reading) {
    foreach ($reading['shapes'] as $id) {
        $covered[$id] = true;
    }
}
$icon = function ($name) {
    return '<i class="fas ' . h($name) . '" aria-hidden="true"></i>';
};
$values = function (array $values, $glue) {
    $out = array();
    foreach ($values as $value) {
        $out[] = '<span class="vp-erd-v"><span class="vp-erd-v-val">'
            . h($value['label']) . '</span><span class="vp-erd-v-mods">'
            . h(implode(' · ', $value['modules'])) . '</span></span>';
    }
    return implode($glue, $out);
};
$mode = $answered === 0 ? 'list' : (count($failed) > 3 ? 'wrap' : 'line');
$foldId = 'vp-erd-approx';

$facts = array('split' => array(), 'agree' => array(), 'single' => array());
foreach ($agreement as $id => $one) {
    if ($one['state'] === 'split' && isset($covered[$id])) {
        continue;
    }
    $facts[$one['state']][$id] = $one;
}
$nCounted = count(array_filter($counted, function ($line) {
    return $line['state'] === 'counted';
}));
$nAside = count($counted) - $nCounted;
$assessAt = null;
$loose = array();
foreach ($counted as $line) {
    if (in_array($line['shape'] ?? null, $drawn, true)) {
        $assessAt = $assessAt ?? $line['shape'];
    } else {
        $loose[] = $line;
    }
}
$approx = !empty($readout['shape']['approx']);
?>
<section class="vp-erd" data-vp-erd aria-label="<?= h(__('What the answers say')) ?>">
    <div class="vp-erd-head">
        <div class="vp-erd-count"<?= empty($head['answered']) && empty($head['silent'])
            ? '' : ' title="' . h(sprintf(__('Answered: %s'), implode(', ', array_merge(
                array_column($head['answered'], 'module'),
                array_column($head['silent'], 'module')
            )))) . '"' ?>>
            <span class="vp-erd-count-n"><?= sprintf(
                h(__('%1$s of %2$s')),
                '<b>' . h(number_format($answered)) . '</b>',
                h(number_format($head['listed']))
            ) ?></span>
            <span class="vp-erd-count-l"><?= h(__n('module answered', 'modules answered', $head['listed'])) ?></span>
            <?php if ($head['never'] > 0): ?>
                <span class="vp-erd-never" title="<?= h(__('Offered for this value, never asked. Not a failure.')) ?>"><?=
                    h(sprintf(__('%s not asked'), number_format($head['never']))) ?></span>
            <?php endif; ?>
        </div>
        <?php if (!empty($failed)): ?>
            <div class="vp-erd-fails" data-vp-erd-mode="<?= h($mode) ?>">
                <span class="vp-erd-fails-l"><?= $icon('fa-circle-xmark') ?><?=
                    h(sprintf(__('%s failed'), number_format(count($failed)))) ?></span>
                <div class="vp-erd-fails-list" data-vp-erd-mode="<?= h($mode) ?>">
                    <?php foreach ($failed as $one): ?>
                        <button type="button" class="vp-erd-fail" data-vp-e-findings="<?= h($one['module']) ?>"
                                title="<?= h(sprintf(__('Open %s in Sources'), $one['module'])
                                    . (empty($one['message']) ? '' : "\n" . $one['message'])) ?>">
                            <span class="vp-erd-fail-mod"><?= h($one['module']) ?></span>
                            <span class="vp-erd-fail-word"><?= h($one['word']) ?></span>
                            <?php if (!empty($one['message'])): ?>
                                <span class="vp-erd-fail-msg"><?= h($one['message']) ?></span>
                            <?php endif; ?>
                        </button>
                    <?php endforeach; ?>
                </div>
            </div>
        <?php endif; ?>
    </div>
    <?php if (!empty($head['silent']) || !empty($head['unanswered'])): ?>
        <div class="vp-erd-sub">
            <?php if (!empty($head['silent'])): ?>
                <span class="vp-erd-subl">
                    <span class="vp-erd-subl-l"><?= h(__('Answered with nothing')) ?></span>
                    <?php foreach ($head['silent'] as $one): ?>
                        <button type="button" class="vp-erd-silent" data-vp-e-findings="<?= h($one['module']) ?>"
                                title="<?= h(sprintf(__('Open %s in Sources'), $one['module'])) ?>"><?=
                            h($one['module']) ?></button>
                    <?php endforeach; ?>
                </span>
            <?php endif; ?>
            <?php if (!empty($head['unanswered'])): ?>
                <span class="vp-erd-subl">
                    <span class="vp-erd-subl-l"><?= h(__('No answer for')) ?></span>
                    <?php foreach ($head['unanswered'] as $one): ?>
                        <span class="vp-erd-gap"><?= h($one['label']) ?></span>
                    <?php endforeach; ?>
                </span>
            <?php endif; ?>
        </div>
    <?php endif; ?>

    <?php if (!empty($readout['readings'])): ?>
        <ol class="vp-erd-reads">
            <?php foreach ($readout['readings'] as $reading): ?>
                <?php
                $at = $reading['shapes'][0];
                $split = false;
                foreach ($reading['shapes'] as $id) {
                    $split = $split || ($agreement[$id]['state'] ?? null) === 'split';
                }
                $label = ValueEnrichmentReadoutTool::shapeLabel($at);
                ?>
                <li>
                    <button type="button" class="vp-erd-read<?= $split ? ' vp-erd-is-split' : '' ?>"
                            data-vp-erd-go="<?= h($at) ?>"
                            title="<?= h(sprintf(__('Show the %s widget'), $label)) ?>">
                        <span class="vp-erd-read-topic"><?= $split ? $icon('fa-not-equal') : '' ?><?= h($label) ?></span>
                        <span class="vp-erd-read-body">
                            <span class="vp-erd-read-text"><?= h($reading['text']) ?></span>
                            <?php if (!empty($reading['sources'])): ?>
                                <span class="vp-erd-read-src"><?= h(implode(' · ', $reading['sources'])) ?></span>
                            <?php endif; ?>
                        </span>
                        <span class="vp-erd-read-go"><?= $icon('fa-arrow-down') ?></span>
                    </button>
                </li>
            <?php endforeach; ?>
        </ol>
    <?php endif; ?>

    <?php if (!empty($agreement) || !empty($counted) || $approx): ?>
        <div class="vp-erd-checks">
            <div class="vp-erd-facts">
                <?php foreach (array('split', 'agree') as $state): ?>
                    <?php foreach ($facts[$state] as $id => $one): ?>
                        <button type="button" class="vp-erd-fact vp-erd-is-<?= h($state) ?>" data-vp-erd-go="<?= h($id) ?>"
                                title="<?= h(sprintf(__('Show the %s widget'), ValueEnrichmentReadoutTool::shapeLabel($id))) ?>">
                            <span class="vp-erd-tag"><?= $state === 'split'
                                ? $icon('fa-not-equal') . h(__('Disagree'))
                                : $icon('fa-check') . h(__('Agree')) ?></span>
                            <span class="vp-erd-fact-name"><?= h(sprintf(__('%s:'), $one['fact'])) ?></span>
                            <?= $values(
                                $state === 'split' ? $one['values'] : array($one['values'][0]),
                                '<span class="vp-erd-vs">' . $icon('fa-not-equal') . '</span>'
                            ) ?>
                        </button>
                    <?php endforeach; ?>
                <?php endforeach; ?>
                <?php if (!empty($facts['single'])): ?>
                    <span class="vp-erd-singles">
                        <span class="vp-erd-tag"><?= h(__('One source')) ?></span>
                        <?php foreach ($facts['single'] as $id => $one): ?>
                            <button type="button" class="vp-erd-single" data-vp-erd-go="<?= h($id) ?>"
                                    title="<?= h(sprintf(__('Show the %s widget'), ValueEnrichmentReadoutTool::shapeLabel($id))) ?>">
                                <span class="vp-erd-fact-name"><?= h(sprintf(__('%s:'), $one['fact'])) ?></span>
                                <?= $values(array($one['values'][0]), '') ?>
                            </button>
                        <?php endforeach; ?>
                    </span>
                <?php endif; ?>
            </div>
            <div class="vp-erd-tools">
                <?php if (!empty($counted)): ?>
                    <button type="button" class="vp-erd-tg"
                            <?= $assessAt === null ? 'data-vp-erd-assess' : 'data-vp-erd-go="' . h($assessAt) . '"' ?>
                            title="<?= h($assessAt === null
                                ? __('Open the Assessment')
                                : __('What the Assessment made of the answers, in their widget')) ?>">
                        <span class="vp-erd-tg-l"><?= h(__('Assessment')) ?></span>
                        <?php if ($nCounted > 0): ?>
                            <span class="vp-erd-tg-n vp-erd-is-counted"><span class="vp-erd-dot vp-erd-is-counted"></span><?=
                                h(sprintf(__('%s counted'), number_format($nCounted))) ?></span>
                        <?php endif; ?>
                        <?php if ($nAside > 0): ?>
                            <span class="vp-erd-tg-n vp-erd-is-aside"><span class="vp-erd-dot vp-erd-is-aside"></span><?=
                                h(sprintf(__('%s set aside'), number_format($nAside))) ?></span>
                        <?php endif; ?>
                        <?= $icon($assessAt === null ? 'fa-arrow-right vp-erd-tg-chev' : 'fa-arrow-down vp-erd-tg-chev') ?>
                    </button>
                <?php endif; ?>
                <?php if ($approx): ?>
                    <button type="button" class="vp-erd-tg" data-vp-erd-fold aria-expanded="false"
                            aria-controls="<?= h($foldId) ?>">
                        <?= $icon('fa-circle-info vp-erd-tg-info') ?>
                        <span class="vp-erd-tg-l"><?= h(__('Why are domains approximate?')) ?></span>
                        <?= $icon('fa-chevron-down vp-erd-tg-chev') ?>
                    </button>
                <?php endif; ?>
                <span class="vp-erd-scope" data-vp-erd-scope="<?= h(__('Covers every answer, not only the window %1$s → %2$s')) ?>" hidden></span>
            </div>
        </div>
        <?php if ($approx): ?>
            <div class="vp-erd-fold" id="<?= h($foldId) ?>" hidden>
                <div class="vp-erd-k"><?= h(__('Domains approximate')) ?></div>
                <p class="vp-erd-note"><?= h($readout['shape']['approx_note']) ?></p>
            </div>
        <?php endif; ?>
        <?php if (!empty($loose)): ?>
            <?= $this->element('Values/View/value_enrichment_assessed', array('lines' => $loose)) ?>
        <?php endif; ?>
    <?php endif; ?>
</section>

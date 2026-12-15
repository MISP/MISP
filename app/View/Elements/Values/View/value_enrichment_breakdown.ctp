<?php
/**
 * How each enrichment answer held for a value counted
 * (`ValueEnrichmentBreakdownTool`): a row per module that counts or could,
 * then the answers that are only context, the failures, and the graded
 * modules nobody asked. Drawn inside the verdict's popover.
 *
 * @var array $breakdown
 * @var string $value
 * @var array $profile `id` and `name`
 */
$tone = function (array $part) {
    if ($part['axis'] === 'lean') {
        return $part['argues'] === 'threat' ? 'is-threat' : 'is-harmless';
    }
    return $part['points'] < 0 ? 'is-lacks' : 'is-carries';
};
$signed = function ($n) {
    return $n > 0 ? '+' . $n : (string)$n;
};
$totals = $breakdown['totals'];
$moved = array();
if ($totals['lean'] !== 0) {
    $moved[] = sprintf($totals['argues'] === 'threat'
        ? __('the reading %s toward threat')
        : __('the reading %s toward harmless'), $signed($totals['lean']));
}
if ($totals['strength'] !== 0) {
    $moved[] = sprintf(__('the signal strength %s'), $signed($totals['strength']));
}
$empty = empty($breakdown['rows']) && empty($breakdown['context_only']) && empty($breakdown['failed']);
?>
<div class="vp-ebd-h">
    <b><?= h(__('How enrichment counted')) ?></b>
    <span><?= h(implode(' · ', array_filter(array(
        $profile['name'] ?? null,
        $breakdown['asked'] > 0
            ? sprintf(__n('%s module asked', '%s modules asked', $breakdown['asked']), $breakdown['asked'])
            : null,
    )))) ?></span>
</div>
<?php if ($empty): ?>
    <p class="vp-ebd-empty"><?= h(__('No module has answered for this value yet. Answers are asked for on the'
        . ' Enrichment tab.')) ?></p>
<?php endif; ?>
<?php foreach ($breakdown['rows'] as $row): ?>
    <div class="vp-ebd-row<?= $row['state'] === 'ok' ? '' : ' is-failed' ?>">
        <div class="vp-ebd-mod">
            <b><?= h($row['module']) ?></b>
            <span><?= h(sprintf($row['state'] === 'ok' ? __('asked %s') : __('failed %s'), $row['ago'])) ?></span>
        </div>
        <div class="vp-ebd-body">
            <div class="vp-ebd-said"<?= empty($row['said_full']) || $row['said_full'] === $row['said']
                ? '' : ' title="' . h($row['said_full']) . '"' ?>><?= h($row['said']) ?></div>
            <div class="vp-ebd-tags">
                <?php if ($row['kind'] !== null): ?>
                    <span class="vp-ebd-tag is-kind"><?= h($row['kind']) ?></span>
                <?php endif; ?>
                <span class="vp-ebd-tag"><?= h($row['grade'] === null
                    ? __('not graded')
                    : sprintf(__('graded %1$s · ×%2$s'), $row['grade'], number_format($row['factor'], 2))) ?></span>
                <?php if ($row['window'] !== null): ?>
                    <span class="vp-ebd-tag"><?= h($row['window']) ?></span>
                <?php endif; ?>
            </div>
            <?php if (!empty($row['parts'])): ?>
                <div class="vp-ebd-pts">
                    <?php foreach ($row['parts'] as $part): ?>
                        <span class="vp-ebd-pt" title="<?= h($part['title']) ?>">
                            <span class="vp-ebd-n <?= h($tone($part)) ?>"><?= h($signed($part['points'])) ?></span>
                            <span class="vp-ebd-cap"><?= h($part['caption']) ?></span>
                        </span>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
            <?php foreach ($row['reasons'] as $reason): ?>
                <div class="vp-ebd-why"><?= h($reason) ?></div>
            <?php endforeach; ?>
        </div>
    </div>
<?php endforeach; ?>
<?php if (!empty($breakdown['context_only']) || !empty($breakdown['failed'])): ?>
    <div class="vp-ebd-line">
        <?php if (!empty($breakdown['context_only'])): ?>
            <span>
                <?php foreach ($breakdown['context_only'] as $i => $module): ?><?= $i ? ', ' : '' ?><code><?=
                    h($module) ?></code><?php endforeach; ?>
                <?= h(__n('answered with context that is never scored', 'answered with context that is never scored',
                    count($breakdown['context_only']))) ?>
            </span>
        <?php endif; ?>
        <?php if (!empty($breakdown['failed'])): ?>
            <span>
                <?php foreach ($breakdown['failed'] as $i => $failed): ?><?= $i ? ', ' : '' ?><code title="<?=
                    h($failed['message']) ?>"><?= h($failed['module']) ?></code><?php endforeach; ?>
                <?= h(__('failed, and would not be scored anyway')) ?>
            </span>
        <?php endif; ?>
    </div>
<?php endif; ?>
<?php if (!empty($breakdown['idle'])): ?>
    <div class="vp-ebd-line">
        <span>
            <?php foreach ($breakdown['idle'] as $i => $idle): ?><?= $i ? ', ' : '' ?><code><?=
                h($idle['module']) ?></code> (<?= h($idle['grade']) ?>)<?php endforeach; ?>
            <?= h(__n('is graded but was not asked for this value: ask it on the Enrichment tab.',
                'are graded but were not asked for this value: ask them on the Enrichment tab.',
                count($breakdown['idle']))) ?>
        </span>
    </div>
<?php endif; ?>
<div class="vp-ebd-f">
    <span><?= h(empty($moved)
        ? __('Enrichment moved nothing on this value.')
        : sprintf(__('Enrichment moved %s.'), implode(__(' and '), $moved))) ?></span>
    <?php if (!empty($profile['id'])): ?>
        <a href="<?= $this->Html->url(array(
            'controller' => 'analystProfiles',
            'action' => 'view',
            $profile['id'],
            '?' => array('section' => 'signals', 'item' => 'enrichment.answer', 'value' => $value),
        )) ?>"><?= h(__('Grades and windows in the profile')) ?> &rarr;</a>
    <?php endif; ?>
</div>

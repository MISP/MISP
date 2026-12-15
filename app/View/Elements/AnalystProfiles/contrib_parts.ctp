<?php
/**
 * What one signal added on the value tried, a part per axis
 * (`AnalystProfileFormTool::contributionParts()`). The recompute redraws
 * the same markup (analyst-profile.js `repaintLedger`).
 *
 * @var array $parts
 */
?>
<?php foreach ($parts as $part): ?>
    <?php $points = (int)$part['points']; ?>
    <div class="ap-contrib<?= $part['axis'] === 'strength' ? ' is-weighs' : '' ?>"
         title="<?= h($part['title']) ?>">
        <div class="num fw-bold <?= $points > 0 ? 'd-up' : ($points < 0 ? 'd-dn' : 'd-0') ?>"><?=
            h($points > 0 ? '+' . $points : (string)$points) ?></div>
        <?php if (!empty($part['caption'])): ?>
            <div class="ap-contrib-cap"><?= h($part['caption']) ?></div>
        <?php endif; ?>
    </div>
<?php endforeach; ?>

<?php
/**
 * What one signal added on the value tried, a part per axis
 * (`AnalystProfileFormTool::contributionParts()`). The recompute redraws
 * the same markup (analyst-profile.js `repaintLedger`).
 *
 * With `$was`, the other profile's parts for the same signal: a part
 * that moved prints the old number in grey before the new one, and a
 * part only the other profile scored is drawn as having gone.
 *
 * @var array $parts
 * @var array|null $was
 */
$signed = function ($points) {
    return $points > 0 ? '+' . $points : (string)$points;
};
$byAxis = function (array $list) {
    $out = array();
    foreach ($list as $part) {
        $out[$part['axis']] = $part;
    }
    return $out;
};
$now = $byAxis($parts);
$before = isset($was) && is_array($was) ? $byAxis($was) : null;
$axes = $before === null
    ? array_keys($now)
    : array_values(array_unique(array_merge(array_keys($now), array_keys($before))));
?>
<?php foreach ($axes as $axis): ?>
    <?php
    $part = $now[$axis] ?? $before[$axis];
    $gone = !isset($now[$axis]);
    $points = $gone ? 0 : (int)$part['points'];
    $old = $before === null
        ? false
        : (isset($before[$axis]) ? (int)$before[$axis]['points'] : null);
    $moved = $old !== false && ($gone || $old !== $points);
    ?>
    <div class="ap-contrib<?= $axis === 'strength' ? ' is-weighs' : '' ?><?= $moved ? ' is-moved' : '' ?>"
         title="<?= h($part['title']) ?>">
        <div class="num fw-bold <?= $gone ? 'd-0' : ($points > 0 ? 'd-up' : ($points < 0 ? 'd-dn' : 'd-0')) ?>"><?php
            if ($moved): ?><span class="ap-pv-was"><?= h($old === null ? '—' : $signed($old)) ?></span><i class="fas fa-arrow-right ap-pv-to" aria-hidden="true"></i><?php
            endif; ?><?= h($gone ? '—' : $signed($points)) ?></div>
        <?php if ($gone): ?>
            <div class="ap-contrib-cap"><?= h(__('did not fire')) ?></div>
        <?php elseif (!empty($part['caption'])): ?>
            <div class="ap-contrib-cap"><?= h($part['caption']) ?></div>
        <?php endif; ?>
    </div>
<?php endforeach; ?>

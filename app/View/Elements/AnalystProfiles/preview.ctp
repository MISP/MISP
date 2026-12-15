<?php
/**
 * An open edit on the profile page, previewed: what `simulate` makes of
 * the value tried with the edit, against the saved profile. Each part is
 * a template the page lays over its own (analyst-profile-settings.js),
 * and lifts off again when the edit is cancelled or saved.
 *
 * - `read`: the value bar's readings, saved → edited where they moved;
 * - `contrib`: a signal's contribution cell, one per signal either side
 *   scored; a cell with none reads `none`;
 * - `strip`: the band strip from the edited document, the saved signal
 *   strength as its ghost mark;
 * - `curve`: the lifetime curve, the saved one under it;
 * - `note`: one line for the edit bar, saying what moved.
 *
 * @var array $base
 * @var array $values
 * @var array|null $detail
 * @var array|null $verdict
 * @var array|null $baseline_verdict
 * @var array $bands The edited document's band strip
 * @var array $curve From `__curveFor()`, edited
 * @var array $savedCurve From `__curveFor()`, saved
 */
App::uses('AnalystProfileFormTool', 'Tools/AnalystProfile');
App::uses('ValueLean', 'Tools/ValueIntelligence');

$benched = !empty($values) ? $values[0] : null;
?>
<?php if ($benched === null || $detail === null): ?>
    <div data-ap-preview data-ap-pv-empty>
        <template data-ap-pv="note"><?= h(__('Try a value above to see what this change does.')) ?></template>
    </div>
    <?php return; ?>
<?php endif; ?>
<?php
$axes = $detail['axes'];
$leanNow = $axes['lean']['after'];
$leanWas = $axes['lean']['before'];
$now = AnalystProfileFormTool::contributionParts($detail['rows'], $leanNow);
$was = AnalystProfileFormTool::contributionParts($detail['rows'], $leanWas, 'before');
$ids = array_values(array_unique(array_merge(array_keys($now), array_keys($was))));

// The edit bar's line: the readings that moved, in the order the bar reads them.
$moved = array();
if (!empty($axes['lean']['changed'])) {
    $moved[] = sprintf(__('lean %1$s → %2$s'),
        ValueLean::label($leanWas ?? 'none'), ValueLean::label($leanNow ?? 'none'));
}
if ($detail['totals']['before'] !== $detail['totals']['after']) {
    $moved[] = sprintf(__('signal strength %1$s → %2$s'),
        $detail['totals']['before'], $detail['totals']['after']);
}
if (!empty($axes['band']['changed'])) {
    $moved[] = sprintf(__('band %1$s → %2$s'),
        $axes['band']['before'] ?? __('none'), $axes['band']['after'] ?? __('none'));
}
$daysOf = function ($verdict) {
    return isset($verdict['relevance']['state'])
        ? ($verdict['relevance']['runway_days'] ?? null)
        : null;
};
$daysWas = $daysOf($baseline_verdict);
$daysNow = $daysOf($verdict);
if (!empty($axes['relevance']['changed'])) {
    $moved[] = sprintf(__('shelf life %1$s → %2$s'),
        $axes['relevance']['before'] ?? __('no clock'),
        $axes['relevance']['after'] ?? __('no clock'));
} elseif ($daysWas !== $daysNow) {
    $moved[] = sprintf(__('days left %1$s → %2$s'),
        $daysWas === null ? '—' : $daysWas, $daysNow === null ? '—' : $daysNow);
}
// The decay speed bends the line without moving its ends: the share left is what it moves.
$leftOf = function ($verdict) {
    return isset($verdict['relevance']['state'], $verdict['relevance']['runway'])
        ? (int)round($verdict['relevance']['runway'] * 100)
        : null;
};
if ($leftOf($baseline_verdict) !== $leftOf($verdict)) {
    $moved[] = sprintf(__('relevance left %1$s%% → %2$s%%'),
        $leftOf($baseline_verdict) ?? '—', $leftOf($verdict) ?? '—');
}
if (!empty($moved)) {
    $note = sprintf(__('Compared with the saved %1$s: %2$s.'), $base['name'],
        implode(' · ', $moved));
} elseif (!empty($detail['moved'])) {
    $note = sprintf(__n(
        'Compared with the saved %1$s: %2$s signal moves, no reading does.',
        'Compared with the saved %1$s: %2$s signals move, no reading does.',
        count($detail['moved'])), $base['name'], count($detail['moved']));
} else {
    $note = sprintf(__('Nothing moves compared with the saved %s.'), $base['name']);
}
$marks = array(
    'was' => $detail['totals']['before'] === $detail['totals']['after']
        ? null : $detail['totals']['before'],
    'now' => $detail['totals']['after'],
);
?>
<div data-ap-preview data-ap-pv-moved="<?= empty($moved) && empty($detail['moved']) ? '0' : '1' ?>"
     data-ap-pv-direction="<?= h($leanNow === null ? '' : ValueLean::directionStyle($leanNow)) ?>">
    <template data-ap-pv="note"><?= str_replace('→', '<i class="fas fa-arrow-right ap-pv-to" aria-hidden="true"></i><span class="visually-hidden">→</span>', h($note)) ?></template>
    <template data-ap-pv="read"><?= $this->element('AnalystProfiles/value_bar_read', array(
        'bench' => array('detail' => $detail, 'verdict' => $verdict),
        'benched' => $benched,
        'profile' => $base,
        'was' => $baseline_verdict,
    )) ?></template>
    <?php foreach ($ids as $id): ?>
        <template data-ap-pv="contrib" data-ap-id="<?= h($id) ?>"><?= $this->element('AnalystProfiles/contrib_parts', array(
            'parts' => $now[$id] ?? array(),
            'was' => $was[$id] ?? array(),
        )) ?></template>
    <?php endforeach; ?>
    <template data-ap-pv="none"><div class="wb-sub"><?= h(__('did not fire')) ?></div></template>
    <template data-ap-pv="strip"><div><?= $this->element('AnalystProfiles/strip_bar', array(
        'strip' => $bands,
        'marks' => $marks,
    )) ?></div></template>
    <?php if (!empty($curve)): ?>
        <template data-ap-pv="curve"><?= $this->element('AnalystProfiles/ttl_curve', array(
            'block' => $curve['block'],
            'section' => $curve['section'],
            'runway' => $curve['runway'],
            'was' => empty($savedCurve) ? null : $savedCurve,
        )) ?></template>
    <?php endif; ?>
</div>

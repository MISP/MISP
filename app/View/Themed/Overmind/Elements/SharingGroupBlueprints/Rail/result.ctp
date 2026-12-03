<?php
/*
 * The body of the blueprint's Sharing group rail card
 * (SharingGroupBlueprintRailCards::result()). Live: the group, its members as
 * tiles split local / remote, the latest of its events, then how it stands
 * against the rules. Otherwise one state, centred in the card: none yet (with
 * the organisations a first run brings in), deleted, or hidden from the
 * reader. Styled by sharing-group-blueprint-view.css (.sgbr-*).
 *
 *   $card['data']  see SharingGroupBlueprintRailCards::result()
 */
$data = $card['data'];
$state = $data['state'];
$wanted = $data['wanted'];
$sgIcon = 'misp-icon misp-icon-sharing-group misp-simple';
$blueprintId = (int)$data['blueprintId'];

$tiles = function (array $set) use ($baseurl) {
    $html = '<div class="sgbr-tiles">';
    foreach ($set['tiles'] as $org) {
        $html .= '<a class="sgbr-tile" href="' . h($baseurl . '/organisations/view/' . (int)$org['id']) . '" title="' . h($org['name']) . '">'
            . $this->EventIndex->orgTile($org, 28) . '</a>';
    }
    $hidden = $set['count'] - count($set['tiles']);
    if ($hidden > 0) {
        $html .= '<span class="sgbr-tile-more" title="' . h(__n('%s more organisation', '%s more organisations', $hidden, $hidden)) . '">+' . h(number_format($hidden)) . '</span>';
    }
    return $html . '</div>';
};
$split = function (array $set) {
    $remote = $set['count'] - $set['local'];
    $html = '<div class="sgbr-split" role="img" aria-label="' . h(__('%s local, %s remote', $set['local'], $remote)) . '">';
    foreach (['local' => $set['local'], 'remote' => $remote] as $kind => $count) {
        if ($count > 0) {
            $html .= '<span class="is-' . $kind . '" style="flex-grow:' . (int)$count . '"></span>';
        }
    }
    return $html . '</div>'
        . '<div class="sgbr-legend">'
        . '<span><i class="sgbr-dot is-local"></i><b>' . h(number_format($set['local'])) . '</b> ' . h(__('local')) . '</span>'
        . '<span><i class="sgbr-dot is-remote"></i><b>' . h(number_format($remote)) . '</b> ' . h(__('remote')) . '</span>'
        . '</div>';
};
$button = function ($url, $icon, $label, $tone) use ($baseurl) {
    return '<button type="button" class="btn btn-sm btn-outline-' . $tone . '" onclick="' . h('openModal(' . json_encode($baseurl . $url) . ", 'md')") . '">'
        . '<i class="' . h($icon) . ' me-1"></i>' . h($label) . '</button>';
};
?>
<?php if ($state !== 'live'): ?>
    <?php
    if ($state === 'none') {
        $mark = ['tone' => 'none', 'badge' => 'fas fa-plus'];
        $title = __('Not created yet');
        if ($wanted === null) {
            $text = __('The first run creates a sharing group named after the blueprint, but its rules cannot be evaluated yet.');
        } elseif ($wanted === 0) {
            $text = __('The first run creates a sharing group named after the blueprint. Its rules select no organisation yet, so it would start empty.');
        } else {
            $text = __n(
                'The first run creates a sharing group named after the blueprint, with the organisation its rules select.',
                'The first run creates a sharing group named after the blueprint, with the %s organisations its rules select.',
                $wanted,
                $wanted
            );
        }
    } elseif ($state === 'missing') {
        $mark = ['tone' => 'warn', 'badge' => 'fas fa-link-slash'];
        $title = __('Sharing group #%s is gone', $data['sgId']);
        $text = $wanted === null
            ? __('It was deleted after the blueprint created it. Runs fail until it is detached; the next one then creates a new group.')
            : __n(
                'It was deleted after the blueprint created it. Runs fail until it is detached; the next one then creates a new group with %s organisation.',
                'It was deleted after the blueprint created it. Runs fail until it is detached; the next one then creates a new group with %s organisations.',
                $wanted,
                $wanted
            );
    } else {
        $mark = ['tone' => 'muted', 'badge' => 'fas fa-eye-slash'];
        $title = __('Not visible to you');
        $text = __('The blueprint keeps sharing group #%s, which your organisation cannot see.', $data['sgId']);
    }
    ?>
    <div class="sgbr">
        <div class="sgbr-void">
            <div class="sgbr-void-mark is-<?= h($mark['tone']) ?>" aria-hidden="true">
                <i class="<?= h($sgIcon) ?>"></i>
                <span class="sgbr-void-badge"><i class="<?= h($mark['badge']) ?>"></i></span>
            </div>
            <p class="sgbr-void-title"><?= h($title) ?></p>
            <p class="sgbr-void-text"><?= h($text) ?></p>
            <?php if ($state === 'none' && !empty($data['joining']['count'])): ?>
                <div class="sgbr-void-join">
                    <span class="sgbr-fact-label"><?= __('Would join') ?></span>
                    <?= $tiles($data['joining']) ?>
                    <?= $split($data['joining']) ?>
                </div>
            <?php endif; ?>
            <?php if (!empty($data['canRun'])): ?>
                <?php if ($state === 'none' && $wanted !== null): ?>
                    <?= $button('/SharingGroupBlueprints/execute/' . $blueprintId, 'fas fa-recycle', __('Create it now'), 'success') ?>
                <?php elseif ($state === 'missing'): ?>
                    <?= $button('/SharingGroupBlueprints/detach/' . $blueprintId, 'fas fa-link-slash', __('Detach'), 'danger') ?>
                <?php endif; ?>
            <?php endif; ?>
        </div>
    </div>
    <?php return; ?>
<?php endif; ?>
<?php
$sg = $data['sg'];
$members = $data['members'];
$events = $data['events'];
$step = $data['step'];
$lastRun = $data['lastRun'];
$runLine = $lastRun
    ? __('A run last changed its members %s.', $lastRun['ago'])
    : __('No run that changed its members is on record.');
if ($step === null) {
    $stepLook = ['tone' => 'muted', 'icon' => 'fas fa-question', 'title' => __('Its rules cannot be evaluated')];
} elseif ($step['add'] + $step['remove'] === 0) {
    $stepLook = ['tone' => 'ok', 'icon' => 'fas fa-check', 'title' => __('In step with the rules')];
} else {
    $changes = $step['add'] + $step['remove'];
    $stepLook = ['tone' => 'warn', 'icon' => 'fas fa-arrows-rotate', 'title' => __n('%s change waits for a run', '%s changes wait for a run', $changes, $changes)];
}
?>
<?php $look = $this->DistributionLevel->get(4); ?>
<div class="sgbr" style="<?= h(sprintf(
    '--sgbr-tint:%s;--sgbr-ink:%s;--sgbr-line:%s',
    $this->DistributionLevel->themed($look, 'bg'),
    $this->DistributionLevel->themed($look, 'fg'),
    $this->DistributionLevel->themed($look, 'border', '40')
)) ?>">
    <a class="sgbr-id" href="<?= h($baseurl . '/sharing_groups/view/' . (int)$sg['id']) ?>">
        <span class="sgbr-id-tile"><i class="<?= h($sgIcon) ?>"></i></span>
        <span class="sgbr-id-text">
            <span class="sgbr-id-name"><?= h($sg['name']) ?></span>
            <?php if (!empty($sg['created'])): ?>
                <span class="sgbr-id-meta" title="<?= h(date('Y-m-d H:i', $sg['created']['ts'])) ?>">
                    <?= h(__('Created %s', $sg['created']['ago'])) ?>
                </span>
            <?php endif; ?>
        </span>
        <i class="fas fa-chevron-right sgbr-id-go" aria-hidden="true"></i>
    </a>

    <section class="sgbr-fact">
        <div class="sgbr-fact-head">
            <span class="sgbr-fact-label"><?= __('Members') ?></span>
            <span class="sgbr-fact-num"><?= h(number_format($members['count'])) ?></span>
        </div>
        <?php if ($members['count'] === 0): ?>
            <p class="sgbr-fact-none"><?= __('No member yet.') ?></p>
        <?php else: ?>
            <?= $tiles($members) ?>
            <?= $split($members) ?>
        <?php endif; ?>
    </section>

    <section class="sgbr-fact">
        <div class="sgbr-fact-head">
            <span class="sgbr-fact-label"><?= __('Events shared with it') ?></span>
            <span class="sgbr-fact-num"><?= h(number_format($events['count'])) ?></span>
        </div>
        <?php if (empty($events['last'])): ?>
            <p class="sgbr-fact-none"><?= __('No event uses it yet.') ?></p>
        <?php else: ?>
            <a class="sgbr-event" href="<?= h($baseurl . '/events/view/' . $events['last']['id']) ?>"
               title="<?= h(__('Latest event: %s', $events['last']['info'])) ?>">
                <span class="sgbr-event-id">#<?= h($events['last']['id']) ?></span>
                <span class="sgbr-event-info"><?= h($events['last']['info']) ?></span>
                <span class="sgbr-event-when" title="<?= h(date('Y-m-d', $events['last']['ts'])) ?>"><?= h($events['last']['ago']) ?></span>
            </a>
        <?php endif; ?>
    </section>

    <div class="sgbr-step is-<?= h($stepLook['tone']) ?>">
        <span class="sgbr-step-icon" aria-hidden="true"><i class="<?= h($stepLook['icon']) ?>"></i></span>
        <div class="sgbr-step-text">
            <strong><?= h($stepLook['title']) ?></strong>
            <?php if ($stepLook['tone'] === 'warn'): ?>
                <span class="sgbr-step-chips">
                    <?php if ($step['add']): ?>
                        <span class="sgbr-step-chip is-add"><?= h(__('+%s to add', $step['add'])) ?></span>
                    <?php endif; ?>
                    <?php if ($step['remove']): ?>
                        <span class="sgbr-step-chip is-remove"><?= h(__('−%s to remove', $step['remove'])) ?></span>
                    <?php endif; ?>
                </span>
            <?php endif; ?>
            <span><?= h($runLine) ?></span>
        </div>
    </div>
</div>

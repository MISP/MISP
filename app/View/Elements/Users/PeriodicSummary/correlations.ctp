<?php
/**
 * The body of the New correlations card: one row per value that ties this
 * period's events to other events, the events on either side drawn as the
 * indexes draw an event (#id, peek on hover).
 *
 * @var array $card RailCard::element(), its data ['correlations']
 *   PeriodicSummaryTool::digest()['new_correlations']
 */
$cap = 200;
$groups = [];
foreach ($card['data']['correlations'] as $correlation) {
    $key = $correlation['attribute_type'] . '|' . $correlation['attribute_value'];
    if (!isset($groups[$key])) {
        $groups[$key] = [
            'value' => $correlation['attribute_value'],
            'type' => $correlation['attribute_type'],
            'sources' => [],
            'targets' => [],
        ];
    }
    $source = $correlation['source_event'];
    $target = $correlation['target_event'];
    $groups[$key]['sources'][(int)$source['id']] = $source;
    $groups[$key]['targets'][(int)$target['id']] = $target;
}
uasort($groups, function ($a, $b) {
    $byTargets = count($b['targets']) <=> count($a['targets']);
    return $byTargets !== 0 ? $byTargets : strcmp($a['value'], $b['value']);
});
$total = count($groups);
$groups = array_slice($groups, 0, $cap, true);

$events = function (array $events, $limit) {
    $html = '';
    foreach (array_slice($events, 0, $limit, true) as $event) {
        $html .= $this->element('Events/peek_link', ['id' => $event['id'], 'info' => $event['info'] ?? '']);
    }
    if (count($events) > $limit) {
        $rest = array_slice($events, $limit, null, true);
        $html .= sprintf(
            '<span class="ps-more" title="%s">+%s</span>',
            h(implode(', ', array_map(function ($event) {
                return '#' . $event['id'] . ' ' . ($event['info'] ?? '');
            }, $rest))),
            count($rest)
        );
    }
    return $html;
};
$orgs = function (array $events) {
    $names = [];
    foreach ($events as $event) {
        if (!empty($event['Orgc']['name'])) {
            $names[$event['Orgc']['name']] = $event['Orgc'];
        }
    }
    return $names;
};
?>
<div class="table-responsive ps-table-wrap">
    <table class="table ix-table ps-corr mb-0">
        <thead>
            <tr>
                <th><?= __('Value') ?></th>
                <th><?= __('This period') ?></th>
                <th><?= __('Also in') ?></th>
                <th><?= __('Their creators') ?></th>
            </tr>
        </thead>
        <tbody>
            <?php foreach ($groups as $group): ?>
                <?php $targetOrgs = $orgs($group['targets']); ?>
                <tr>
                    <td class="ps-corr-value">
                        <span class="ps-mono" title="<?= h($group['value']) ?>"><?= h($group['value']) ?></span>
                        <span class="ps-corr-type"><?= h($group['type']) ?></span>
                    </td>
                    <td><span class="ps-evs"><?= $events($group['sources'], 4) ?></span></td>
                    <td><span class="ps-evs"><?= $events($group['targets'], 6) ?></span></td>
                    <td>
                        <span class="ps-orgs">
                            <?php foreach (array_slice($targetOrgs, 0, 3, true) as $org): ?>
                                <?= $this->element('genericElementsBS5/Badges/organisation', [
                                    'org' => $org,
                                    'orgName' => null,
                                    'orgTitle' => null,
                                    'orgDescription' => false,
                                    'orgSize' => 20,
                                    'orgFit' => false,
                                    'orgGrade' => true,
                                ]) ?>
                            <?php endforeach; ?>
                            <?php if (count($targetOrgs) > 3): ?>
                                <span class="ps-more" title="<?= h(implode(', ', array_slice(array_keys($targetOrgs), 3))) ?>">+<?= count($targetOrgs) - 3 ?></span>
                            <?php endif; ?>
                        </span>
                    </td>
                </tr>
            <?php endforeach; ?>
        </tbody>
    </table>
</div>
<?php if ($total > $cap): ?>
    <p class="ps-cap"><?= __('The %s values tying the most events are listed, of %s.', number_format($cap), number_format($total)) ?></p>
<?php endif; ?>

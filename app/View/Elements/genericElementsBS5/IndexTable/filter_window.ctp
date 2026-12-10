<?php
/**
 * The Filters panel of a picker bar, opened by the bar's Filters button
 * (index-filters.js): the bar's toggles, then its pickers in sections.
 *
 * A child's `group` names its section; children without one share a section.
 * A section draws its `list` children first, packed in columns, then the
 * rest as a grid of buttons. A child with `quick` sits beside the toggles
 * instead, as wide as its label.
 *
 * @var string $id
 * @var array $items picker, list, time, choices, value and value_match children, in bar order
 * @var array $toggles button children
 * @var IndexFilterState $state
 * @var callable $keysOf child => the unprefixed URL keys it sets
 * @var array $activeKeys unprefixed keys of the pickers that have a value
 * @var array $chipsData the filter_chips parameters of the bar's row, the
 *            panel repeats its chips since it covers that row
 * @var array $currentFilters
 * @var string $filterId
 * @var bool $deferred whether filters wait for Apply; the foot is then the
 *            draft index-filters.js draws instead of the applied chips
 * @var string $footEnd markup the index has escaped, at the end of the foot
 *            (`panel_foot_html`; not drawn under a draft)
 */
$sections = [];
$quickItems = [];
foreach ($items as $child) {
    if (!empty($child['quick'])) {
        $quickItems[] = $child;
        continue;
    }
    $sections[(string)($child['group'] ?? '')][] = $child;
}
$section = 0;
?>
<div class="ifp-panel" id="<?= h($id) ?>" role="region" aria-label="<?= h(__('Filters')) ?>" hidden>
    <div class="ifp-panel-body">
        <?php if ($toggles || $quickItems): ?>
            <div class="ifp-quicks">
                <?php foreach ($toggles as $child): ?>
                    <?= $this->element('genericElementsBS5/IndexTable/filter_quick', ['child' => $child]) ?>
                <?php endforeach; ?>
                <?php foreach ($quickItems as $child): ?>
                    <?= $this->element(
                        'genericElementsBS5/IndexTable/' . ($child['type'] === 'picker' ? 'filter_picker' : 'filter_time'),
                        ['child' => $child, 'state' => $state, 'deferred' => !empty($deferred)]
                    ) ?>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>

        <?php foreach ($sections as $group => $children): ?>
            <?php
            $keys = [];
            foreach ($children as $child) {
                $keys = array_merge($keys, $keysOf($child));
            }
            $set = count(array_intersect($activeKeys, $keys));
            if ($group === '') {
                $group = count($sections) === 1 ? __('Filters') : __('Other filters');
            }
            $lists = array_filter($children, function ($child) { return $child['type'] === 'list'; });
            $children = array_filter($children, function ($child) { return $child['type'] !== 'list'; });
            ?>
            <section class="ifp-sec">
                <div class="ifp-sec-label" data-ifp-swap="sec-<?= $section++ ?>"><?= h($group) ?><?php
                    if ($set): ?><span class="badge rounded-pill bg-primary"><?= $set ?></span><?php endif; ?></div>
                <?php if ($lists): ?>
                    <div class="ifp-lists">
                        <?php foreach ($lists as $child): ?>
                            <?= $this->element('genericElementsBS5/IndexTable/filter_list', [
                                'child' => $child,
                                'state' => $state,
                            ]) ?>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
                <?php if ($children): ?>
                <div class="ifp-grid">
                    <?php foreach ($children as $child): ?>
                        <?php if ($child['type'] === 'picker'): ?>
                            <?= $this->element('genericElementsBS5/IndexTable/filter_picker', [
                                'child' => $child,
                                'state' => $state,
                            ]) ?>
                        <?php elseif ($child['type'] === 'time' || $child['type'] === 'choices'): ?>
                            <?= $this->element('genericElementsBS5/IndexTable/filter_time', [
                                'child' => $child,
                                'state' => $state,
                                'deferred' => !empty($deferred),
                            ]) ?>
                        <?php elseif ($child['type'] === 'value'): ?>
                            <?= $this->element('genericElementsBS5/IndexTable/filter_value', [
                                'child' => $child,
                                'state' => $state,
                            ]) ?>
                        <?php else: ?>
                            <?= $this->element('genericElementsBS5/IndexTable/filter_value_match', [
                                'child' => $child,
                                'value' => urldecode((string)($currentFilters[$child['name']] ?? '')),
                                'inputId' => $filterId . '-value-match',
                                'picker' => true,
                            ]) ?>
                        <?php endif; ?>
                    <?php endforeach; ?>
                </div>
                <?php endif; ?>
            </section>
        <?php endforeach; ?>
    </div>

    <?php if (!empty($deferred)): ?>
        <div class="ifp-win-foot" data-ifp-draft></div>
    <?php else: ?>
        <div class="ifp-win-foot">
            <?= $this->element('genericElementsBS5/IndexTable/filter_chips', $chipsData + [
                'swap' => 'win-chips',
                'empty' => __('No filter active'),
            ]) ?>
            <?= $footEnd ?? '' ?>
        </div>
    <?php endif; ?>
</div>

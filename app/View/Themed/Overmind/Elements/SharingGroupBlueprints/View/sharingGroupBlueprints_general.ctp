<?php
/*
 * The blueprint's rules, read out: each top-level condition is a numbered
 * block with the organisations it selects, its filters in words and the
 * values they name resolved (organisations, countries, sharing groups), with
 * how many organisations carry each. Copy puts the rules' JSON on the
 * clipboard. Styles: css/sharing-group-blueprint-view.
 */
$blueprint = $data['SharingGroupBlueprint'] ?? [];
$rules = json_decode((string)($blueprint['rules'] ?? ''), true);
$matching = $matchingOrgCount ?? null;
$facts = ($ruleFacts ?? []) + ['branches' => [], 'values' => []];
$operandList = $operands ?? ['OR', 'AND', 'NOT'];
$knownFilters = [];
foreach (($validFilters ?? []) as $group) {
    $knownFilters = array_merge($knownFilters, array_keys($group));
}
$hasRules = is_array($rules) && !empty($rules);

$orgIcon = 'misp-icon misp-icon-organisation misp-simple';
$sgIcon = 'misp-icon misp-icon-sharing-group misp-simple';
$filters = [
    'org_id' => ['label' => __('Organisation'), 'icon' => $orgIcon, 'kind' => 'org'],
    'org_uuid' => ['label' => __('Organisation'), 'icon' => $orgIcon, 'kind' => 'org'],
    'org_name' => ['label' => __('Organisation'), 'icon' => $orgIcon, 'kind' => 'org'],
    'org_nationality' => ['label' => __('Country'), 'icon' => 'fas fa-flag', 'kind' => 'country'],
    'org_sector' => ['label' => __('Sector'), 'icon' => 'fas fa-industry', 'kind' => 'count'],
    'org_type' => ['label' => __('Type'), 'icon' => 'fas fa-shapes', 'kind' => 'count'],
    'sharing_group_id' => ['label' => __('Members of'), 'icon' => $sgIcon, 'kind' => 'sg'],
    'sharing_group_uuid' => ['label' => __('Members of'), 'icon' => $sgIcon, 'kind' => 'sg'],
];
$groupLooks = [
    'AND' => ['label' => __('All of'), 'hint' => __('an organisation has to match every line'), 'tone' => 'and'],
    'OR' => ['label' => __('Any of'), 'hint' => __('one matching line is enough'), 'tone' => 'or'],
    'NOT' => ['label' => __('None of'), 'hint' => __('an organisation matching a line is left out'), 'tone' => 'not'],
];

$problem = function ($text) {
    return '<div class="sgb-line is-problem"><span class="sgb-line-icon"><i class="fas fa-triangle-exclamation"></i></span>'
        . '<span>' . h($text) . '</span></div>';
};
$voidChip = function ($value, $title) {
    return '<span class="sgb-chip is-void" title="' . h($title) . '"><i class="fas fa-circle-question"></i>' . h($value) . '</span>';
};
$countBadge = function ($count) {
    return '<span class="sgb-chip-count" title="' . h(__n('%s organisation has this value', '%s organisations have this value', $count, $count)) . '">'
        . h(number_format($count)) . '</span>';
};
// A value as what it stands for on this instance.
$chip = function ($filter, $value) use ($facts, $filters, $baseurl, $voidChip, $countBadge, $sgIcon) {
    $value = is_scalar($value) ? (string)$value : json_encode($value);
    $fact = $facts['values'][$filter][mb_strtolower($value)] ?? null;
    switch ($filters[$filter]['kind'] ?? null) {
        case 'org':
            if (empty($fact['org'])) {
                return $voidChip($value, __('No organisation has this value'));
            }
            $org = $fact['org'];
            return '<a class="sgb-chip" href="' . h($baseurl . '/organisations/view/' . (int)$org['id']) . '" title="' . h($value) . '">'
                . '<span class="sgb-chip-tile">' . $this->EventIndex->orgTile($org, 16) . '</span>' . h($org['name']) . '</a>';
        case 'country':
            if ($fact === null) {
                return $voidChip($value, __('No organisation has this value'));
            }
            $flag = empty($fact['country_code']) ? '' : $this->Icon->countryFlag($fact['country_code'], $value);
            return '<span class="sgb-chip">' . ($flag === '' ? '<i class="fas fa-flag"></i>' : $flag) . h($value) . $countBadge($fact['count']) . '</span>';
        case 'count':
            if ($fact === null) {
                return $voidChip($value, __('No organisation has this value'));
            }
            return '<span class="sgb-chip">' . h($value) . $countBadge($fact['count']) . '</span>';
        case 'sg':
            if ($fact === null) {
                return $voidChip($value, __('No sharing group has this value'));
            }
            $name = h($fact['sg']['name']);
            if (!$fact['visible']) {
                return '<span class="sgb-chip is-warn" title="' . h(__('The owner organisation cannot see this sharing group, so it brings no organisation')) . '">'
                    . '<i class="fas fa-eye-slash"></i>' . $name . '</span>';
            }
            return '<a class="sgb-chip" href="' . h($baseurl . '/sharing_groups/view/' . $fact['sg']['id']) . '">'
                . '<i class="' . h($sgIcon) . '"></i>' . $name . $countBadge($fact['count']) . '</a>';
    }
    return '<span class="sgb-chip">' . h($value) . '</span>';
};

$line = function ($filter, $value) use ($filters, $knownFilters, $chip) {
    if (!in_array($filter, $knownFilters, true) || !isset($filters[$filter])) {
        return '<div class="sgb-line is-problem"><span class="sgb-line-icon"><i class="fas fa-triangle-exclamation"></i></span>'
            . '<span>' . h(__('Unknown filter, ignored')) . '</span><code class="sgb-line-key">' . h($filter) . '</code></div>';
    }
    $values = is_array($value) ? array_values($value) : [$value];
    $def = $filters[$filter];
    $chips = '';
    foreach ($values as $item) {
        $chips .= $chip($filter, $item);
    }
    $verb = $def['kind'] === 'sg' ? '' : (count($values) > 1 ? __('is one of') : __('is'));
    return '<div class="sgb-line">'
        . '<span class="sgb-line-icon"><i class="' . h($def['icon']) . '"></i></span>'
        . '<span class="sgb-line-field">' . h($def['label']) . '</span>'
        . ($verb === '' ? '' : '<span class="sgb-line-verb">' . h($verb) . '</span>')
        . '<span class="sgb-chips">' . $chips . '</span>'
        . '<code class="sgb-line-key">' . h($filter) . '</code>'
        . '</div>';
};

// Walks the rules the way SharingGroupBlueprint::__recursiveEvaluate() does.
$groupBlock = function ($operand, $node) use (&$groupBlock, $line, $problem, $operandList, $groupLooks) {
    $look = $groupLooks[$operand];
    $body = '';
    if (!is_array($node) || empty($node)) {
        $body = $problem(__('Empty branch, it selects nothing'));
    } else {
        foreach ($node as $key => $value) {
            if (!in_array($key, $operandList, true)) {
                $body .= $line($key, $value);
            } elseif ($operand === 'NOT') {
                $body .= $problem(__('A NOT branch cannot hold another branch: these rules cannot be evaluated'));
            } else {
                $body .= $groupBlock($key, $value);
            }
        }
    }
    return '<div class="sgb-group sgb-group-' . $look['tone'] . '">'
        . '<div class="sgb-group-head"><span class="sgb-op sgb-op-' . $look['tone'] . '">' . h($look['label']) . '</span>'
        . '<span class="sgb-group-hint">' . h($look['hint']) . '</span>'
        . '<code class="sgb-line-key">' . h($operand) . '</code></div>'
        . '<div class="sgb-group-body">' . $body . '</div></div>';
};

$conditionCount = $hasRules ? count($rules) : 0;
$rulesJson = $hasRules ? json_encode($rules, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) : '';
?>
<div class="card mb-3 shadow-sm sgb-rules">
    <div class="p-3 border-bottom">
        <div class="d-flex align-items-center gap-3 flex-wrap">
            <div class="d-flex align-items-center gap-2 me-auto">
                <div class="rounded-2 d-flex align-items-center justify-content-center bg-primary-subtle text-primary"
                     style="width:36px;height:36px;">
                    <i class="fas fa-sitemap"></i>
                </div>
                <div>
                    <div class="fw-bold lh-1"><?= __('Rules') ?></div>
                    <div class="small text-muted mt-1">
                        <?php if (!$hasRules): ?>
                            <?= __('None written yet') ?>
                        <?php elseif ($conditionCount === 1): ?>
                            <?= __('An organisation is selected when it meets this condition') ?>
                        <?php else: ?>
                            <?= h(__('An organisation is selected when it meets any of these %s conditions', $conditionCount)) ?>
                        <?php endif; ?>
                    </div>
                </div>
            </div>
            <?php if ($hasRules): ?>
                <button type="button" class="btn btn-sm btn-outline-secondary flex-shrink-0"
                        title="<?= h(__('Copy the rules as JSON')) ?>"
                        data-copy-value="<?= h($rulesJson) ?>"
                        data-copy-msg="<?= h(__('Rules copied to clipboard')) ?>"
                        onclick="copyValueToClipboard(this.dataset.copyValue, this.dataset.copyMsg)">
                    <i class="fas fa-copy me-1"></i><?= __('Copy') ?>
                </button>
            <?php endif; ?>
        </div>
    </div>

    <div class="card-body">
        <?php if (!$hasRules): ?>
            <div class="text-center text-body-secondary small py-3">
                <i class="fas fa-sitemap me-1 opacity-50"></i><?= __('No rule — the blueprint selects nothing.') ?>
            </div>
        <?php else: ?>
            <?php if ($matching === null): ?>
                <div class="alert alert-danger d-flex align-items-center gap-2 small py-2 px-3 mb-3" role="alert">
                    <i class="fas fa-triangle-exclamation"></i><?= __('These rules cannot be evaluated: a run fails until they are fixed.') ?>
                </div>
            <?php endif; ?>
            <ol class="sgb-conds">
                <?php $n = 0; ?>
                <?php foreach ($rules as $key => $value): ?>
                    <?php $selected = array_key_exists($key, $facts['branches']) ? $facts['branches'][$key] : null; ?>
                    <?php if ($n++ > 0): ?>
                        <li class="sgb-or" aria-hidden="true"><span><?= __('or') ?></span></li>
                    <?php endif; ?>
                    <li class="sgb-cond">
                        <span class="sgb-cond-num"><?= h($n) ?></span>
                        <div class="sgb-cond-main">
                            <?= in_array($key, $operandList, true) ? $groupBlock($key, $value) : $line($key, $value) ?>
                        </div>
                        <?php if ($selected === null): ?>
                            <div class="sgb-cond-count is-none" title="<?= h(__('This condition cannot be evaluated')) ?>">
                                <strong>—</strong>
                            </div>
                        <?php else: ?>
                            <div class="sgb-cond-count<?= $selected === 0 ? ' is-none' : '' ?>">
                                <strong><?= h(number_format($selected)) ?></strong>
                                <span><?= h(__n('organisation', 'organisations', $selected)) ?></span>
                            </div>
                        <?php endif; ?>
                    </li>
                <?php endforeach; ?>
            </ol>
        <?php endif; ?>
    </div>
</div>


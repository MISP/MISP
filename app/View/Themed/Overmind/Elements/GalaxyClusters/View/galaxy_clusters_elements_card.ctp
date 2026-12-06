<?php
/*
 * The cluster's elements, drawn by what they hold: a key with one value is a
 * fact, keys sharing a "prefix:" are one table, the other keys are lists of
 * chips, links or lines that fold past a few. The head filters all of them
 * (galaxy-cluster-view.js).
 */
App::uses('GalaxyClusterRailCards', 'Tools/RailCards');

$elements = $data['GalaxyElement'] ?? [];
$editUrl = empty($canEditElements) ? null : $baseurl . '/galaxy_elements/edit/' . (int)$data['id'];
$palette = $this->GalaxyColour->palette($data['Galaxy']['name'] ?? $data['Galaxy']['type'] ?? '');

$byKey = [];
foreach ($elements as $element) {
    $key = trim((string)($element['key'] ?? ''));
    $value = trim((string)($element['value'] ?? ''));
    if ($key === '' || $value === '') {
        continue;
    }
    $byKey[$key][] = $value;
}
$valueCount = array_sum(array_map('count', $byKey));

$isUrl = function ($value) {
    return (bool)preg_match('#^https?://\S+$#i', $value);
};

$facts = $prefixed = $lists = [];
foreach ($byKey as $key => $values) {
    $values = array_values(array_unique($values));
    if (strpos($key, ':') !== false) {
        list($prefix, $name) = explode(':', $key, 2);
        $prefixed[$prefix][$name] = $values;
    } elseif (count($values) === 1 && mb_strlen($values[0]) <= 120) {
        $facts[$key] = $values[0];
    } else {
        $lists[$key] = $values;
    }
}
ksort($prefixed, SORT_NATURAL | SORT_FLAG_CASE);
// Known facts in the rail's order, the others after them
$factOrder = array_flip(GalaxyClusterRailCards::FACT_KEYS);
uksort($facts, function ($a, $b) use ($factOrder) {
    return [$factOrder[$a] ?? 99, $a] <=> [$factOrder[$b] ?? 99, $b];
});

// A list is links, lines of text or chips; synonyms lead, links close
$kindOf = function (array $values) use ($isUrl) {
    if (count(array_filter($values, $isUrl)) === count($values)) {
        return 'links';
    }
    foreach ($values as $value) {
        if (mb_strlen($value) > 60) {
            return 'text';
        }
    }
    return 'chips';
};
$listKinds = array_map($kindOf, $lists);
$kindRank = ['chips' => 1, 'text' => 2, 'links' => 3];
uksort($lists, function ($a, $b) use ($lists, $listKinds, $kindRank) {
    return [$a !== 'synonyms', $kindRank[$listKinds[$a]], count($lists[$a]), $a]
        <=> [$b !== 'synonyms', $kindRank[$listKinds[$b]], count($lists[$b]), $b];
});
$foldAt = ['chips' => 12, 'text' => 4, 'links' => 6];

$keyHtml = function ($key, $label) {
    return '<span class="gce-k" title="' . h($key) . '">' . h($label) . '</span>';
};
// "Name:uuid" values (attributions) read by their name
$chip = function ($value, $extra) {
    $class = 'gce-chip' . ($extra ? ' gce-x' : '');
    if (preg_match('/^(.+?):([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $value, $m)) {
        return '<span class="' . $class . '" data-gce-v title="' . h($value) . '">' . h($m[1])
            . '<span class="gce-uuid">' . h($m[2]) . '</span></span>';
    }
    return '<span class="' . $class . '" data-gce-v title="' . h($value) . '">' . h($value) . '</span>';
};
$link = function ($url, $extra) {
    $parts = parse_url($url);
    $host = preg_replace('/^www\./i', '', $parts['host'] ?? $url);
    $path = ($parts['path'] ?? '') . (isset($parts['query']) ? '?' . $parts['query'] : '');
    $path = rtrim($path, '/');
    return '<a class="gce-link' . ($extra ? ' gce-x' : '') . '" data-gce-v href="' . h($url) . '" target="_blank" rel="noreferrer noopener" title="' . h($url) . '">'
        . '<i class="fas fa-arrow-up-right-from-square" aria-hidden="true"></i>'
        . '<span class="gce-host">' . h($host) . '</span>'
        . ($path === '' ? '' : '<span class="gce-path">' . h($path) . '</span>')
        . '</a>';
};
// ISO timestamps read as their day, the time beside it
$valueHtml = function ($value) use ($isUrl, $link) {
    if ($isUrl($value)) {
        return $link($value, false);
    }
    if (preg_match('/^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$/', $value, $m)) {
        $zone = ($m[5] ?? '') === 'Z' ? ' UTC' : (empty($m[5]) ? '' : ' ' . $m[5]);
        return '<span class="gce-date" title="' . h($value) . '">' . h($m[1])
            . '<small>' . h($m[2] . $zone) . '</small></span>';
    }
    return h($value);
};
?>

<div class="card mb-3 shadow-sm gce-card" id="cluster-elements" data-cluster-elements>
    <div class="gce-head p-3 border-bottom">
        <div class="gce-tile rounded-2" style="background:<?= h($palette['tintBg']) ?>;color:<?= h($palette['tintIcon']) ?>;">
            <i class="fas fa-list-ul" aria-hidden="true"></i>
        </div>
        <div class="gce-title">
            <div class="fw-bold lh-1"><?= __('Elements') ?></div>
            <div class="small text-body-secondary mt-1">
                <?= h(__n('%s value', '%s values', $valueCount, number_format($valueCount))) ?>
                &middot;
                <?= h(__n('%s key', '%s keys', count($byKey), number_format(count($byKey)))) ?>
            </div>
        </div>
        <?php if ($valueCount > 8): ?>
            <label class="gce-filter">
                <i class="fas fa-magnifying-glass" aria-hidden="true"></i>
                <input type="search" data-gce-filter placeholder="<?= h(__('Filter keys and values')) ?>"
                       aria-label="<?= h(__('Filter keys and values')) ?>" autocomplete="off">
            </label>
        <?php endif; ?>
        <?php if ($editUrl !== null): ?>
            <button type="button" class="btn btn-sm btn-outline-secondary gce-json" title="<?= h(__('Add, change or remove elements')) ?>"
                    onclick="openModal(<?= h(json_encode($editUrl)) ?>, 'lg');">
                <i class="fas fa-pen me-1" aria-hidden="true"></i><?= __('Edit') ?>
            </button>
        <?php endif; ?>
        <a href="#tab-json" class="btn btn-sm btn-outline-primary gce-json" title="<?= h(__('The elements as a JSON document')) ?>">
            <i class="fas fa-code me-1" aria-hidden="true"></i><?= __('JSON') ?>
        </a>
    </div>

    <?php if (empty($byKey)): ?>
        <div class="gce-empty">
            <i class="fas fa-list-ul" aria-hidden="true"></i>
            <span><?= __('This cluster has no element.') ?></span>
            <?php if ($editUrl !== null): ?>
                <button type="button" class="btn btn-sm btn-outline-primary mt-1" onclick="openModal(<?= h(json_encode($editUrl)) ?>, 'lg');">
                    <i class="fas fa-plus me-1" aria-hidden="true"></i><?= __('Add elements') ?>
                </button>
            <?php endif; ?>
        </div>
    <?php else: ?>
        <div class="gce-body">
            <?php if (!empty($facts)): ?>
                <dl class="gce-facts">
                    <?php foreach ($facts as $key => $value): ?>
                        <?php
                        $label = GalaxyClusterRailCards::keyLabel($key);
                        $isScore = is_numeric($value) && $value >= 0 && $value <= 100
                            && preg_match('/confidence|score|probability/i', $key);
                        $wide = mb_strlen($value) > 40;
                        ?>
                        <div class="gce-fact<?= $wide ? ' is-wide' : '' ?>" data-gce-group data-gce-key="<?= h(mb_strtolower($key . ' ' . $label)) ?>">
                            <dt><?= $keyHtml($key, $label) ?></dt>
                            <dd data-gce-v>
                                <?php if ($isScore): ?>
                                    <span class="gce-score"><?= h($value) ?><small>%</small></span>
                                    <span class="gce-meter" aria-hidden="true"><i style="width:<?= h((float)$value) ?>%"></i></span>
                                <?php else: ?>
                                    <?= $valueHtml($value) ?>
                                <?php endif; ?>
                            </dd>
                        </div>
                    <?php endforeach; ?>
                </dl>
            <?php endif; ?>

            <?php foreach ($prefixed as $prefix => $names): ?>
                <?php $label = GalaxyClusterRailCards::keyLabel($prefix); ?>
                <section class="gce-sec" data-gce-group data-gce-key="<?= h(mb_strtolower($prefix . ' ' . $label)) ?>">
                    <h4 class="gce-sec-h">
                        <?= $keyHtml($prefix . ':…', $label) ?>
                        <span class="gce-n"><?= h(number_format(count($names))) ?></span>
                    </h4>
                    <dl class="gce-pairs">
                        <?php foreach ($names as $name => $values): ?>
                            <div class="gce-pair" data-gce-v>
                                <dt title="<?= h($prefix . ':' . $name) ?>"><?= h($name) ?></dt>
                                <dd><?= implode('<span class="gce-sep">, </span>', array_map($valueHtml, $values)) ?></dd>
                            </div>
                        <?php endforeach; ?>
                    </dl>
                </section>
            <?php endforeach; ?>

            <?php foreach ($lists as $key => $values): ?>
                <?php
                $kind = $listKinds[$key];
                $label = GalaxyClusterRailCards::keyLabel($key);
                $extra = count($values) - $foldAt[$kind];
                ?>
                <section class="gce-sec gce-<?= h($kind) ?>" data-gce-group data-gce-key="<?= h(mb_strtolower($key . ' ' . $label)) ?>">
                    <h4 class="gce-sec-h">
                        <?= $keyHtml($key, $label) ?>
                        <span class="gce-n"><?= h(number_format(count($values))) ?></span>
                    </h4>
                    <div class="gce-vals">
                        <?php foreach ($values as $i => $value): ?>
                            <?php if ($kind === 'links'): ?>
                                <?= $link($value, $i >= $foldAt[$kind]) ?>
                            <?php elseif ($kind === 'text'): ?>
                                <p class="gce-line<?= $i >= $foldAt[$kind] ? ' gce-x' : '' ?>" data-gce-v title="<?= h($value) ?>"><?= $valueHtml($value) ?></p>
                            <?php else: ?>
                                <?= $chip($value, $i >= $foldAt[$kind]) ?>
                            <?php endif; ?>
                        <?php endforeach; ?>
                        <?php if ($extra > 0): ?>
                            <button type="button" class="gce-more" data-gce-more aria-expanded="false">
                                <span class="gce-more-closed"><?= h(__('+%s more', number_format($extra))) ?></span>
                                <span class="gce-more-open"><?= __('Show fewer') ?></span>
                            </button>
                        <?php endif; ?>
                    </div>
                </section>
            <?php endforeach; ?>

            <div class="gce-nomatch" data-gce-nomatch hidden>
                <i class="fas fa-magnifying-glass" aria-hidden="true"></i>
                <span><?= __('No key or value matches.') ?></span>
            </div>
        </div>
    <?php endif; ?>
</div>

<?php
/*
 * The body of the warninglist's Contents card
 * (WarninglistRailCards::contents()) on the shared Composition frame
 * (rail-cards.css, .cmp-*): its entries by kind of value (one vertical bar),
 * the top-level domains of its domains or the sizes of its ranges (a column
 * chart), then its first entries. The rows are warninglist-view.css (.wlc-*).
 *
 *   $card['data']  ['type', 'total', 'read', 'kinds', 'tlds', 'prefixes',
 *                   'first']
 */
App::uses('EventCardTool', 'Tools/EventOverview');
App::uses('WarninglistValueKind', 'Tools');

$data = $card['data'];
$total = (int)$data['total'];
$read = (int)$data['read'];
$kinds = $data['kinds'];
$tlds = $data['tlds'];
$prefixes = $data['prefixes'];
$first = $data['first'];
$type = (string)$data['type'];
$kindLimit = 3;
$chartLimit = 5;
$plural = function ($n, $one, $many) {
    return __n($one, $many, $n, number_format($n));
};
$share = function ($count, $of) {
    if (!$of) {
        return '0%';
    }
    $pct = $count / $of * 100;
    return $pct > 0 && $pct < 1 ? '<1%' : round($pct) . '%';
};

// The bar: the most common kinds, each a shade of the list colour, the rest muted
$labels = WarninglistValueKind::labels();
$named = array_slice(array_diff_key($kinds, ['other' => 0]), 0, $kindLimit, true);
$segments = [];
$tone = 0;
foreach ($named as $kind => $count) {
    $segments[] = ['tone' => 'wlc-t' . ++$tone, 'label' => $labels[$kind], 'count' => $count];
}
$rest = array_sum($kinds) - array_sum($named);
if ($rest > 0) {
    $segments[] = ['tone' => 'is-muted', 'label' => empty($named) ? $labels['other'] : __('Other'), 'count' => $rest];
}

// The chart: the top-level domains of a list of domains, the range sizes of a list of addresses
$domains = array_sum($tlds);
$ranges = array_sum($prefixes);
$chart = null;
if ($domains > 0 && $domains >= $ranges) {
    $columns = [];
    foreach (array_slice($tlds, 0, $chartLimit, true) as $tld => $count) {
        $columns[] = [
            'label' => h('.' . $tld),
            'count' => $count,
            'title' => __n('%s domain under .%s', '%s domains under .%s', $count, number_format($count), $tld),
        ];
    }
    $chart = [
        'title' => __('Top-level domains'),
        'count' => count($tlds),
        'of' => $domains,
        'columns' => $columns,
        'more' => array_slice(array_keys($tlds), $chartLimit),
        'moreLabel' => function ($n) use ($plural) {
            return $plural($n, 'and %s other top-level domain', 'and %s other top-level domains');
        },
        'morePrefix' => '.',
    ];
} else if ($ranges > 0) {
    $families = count(array_unique(array_map(function ($key) {
        return strtok($key, '/');
    }, array_keys($prefixes))));
    $columns = [];
    foreach (array_slice($prefixes, 0, $chartLimit, true) as $key => $count) {
        [$family, $prefix] = explode('/', $key);
        $prefix = (int)$prefix;
        $size = $family === 'ipv4'
            ? $plural(WarninglistValueKind::ipv4Size($prefix), '%s address each', '%s addresses each')
            : __('IPv6');
        $columns[] = [
            'label' => h('/' . $prefix) . ($families > 1 ? ' <small>' . h($family === 'ipv4' ? 'v4' : 'v6') . '</small>' : ''),
            'count' => $count,
            'title' => sprintf('%s · %s', __n('%s range of /%s', '%s ranges of /%s', $count, number_format($count), $prefix), $size),
        ];
    }
    $chart = [
        'title' => __('Range sizes'),
        'count' => count($prefixes),
        'of' => $ranges,
        'columns' => $columns,
        'more' => array_map(function ($key) {
            return str_replace(['ipv4/', 'ipv6/'], ['/', 'v6 /'], $key);
        }, array_slice(array_keys($prefixes), $chartLimit)),
        'moreLabel' => function ($n) use ($plural) {
            return $plural($n, 'and %s other size', 'and %s other sizes');
        },
        'morePrefix' => '',
    ];
}
if ($chart !== null) {
    $chartMax = max(array_column($chart['columns'], 'count'));
    $chartColumns = max(4, count($chart['columns']));
}

$rules = [];
$v4Addresses = 0;
foreach ($prefixes as $key => $count) {
    if (strpos($key, 'ipv4/') === 0) {
        $v4Addresses += $count * WarninglistValueKind::ipv4Size((int)substr($key, 5));
    }
}
if ($v4Addresses > 0) {
    $rules[] = [
        'fas fa-network-wired',
        __('%s IPv4 addresses', EventCardTool::compactCount($v4Addresses)),
        __('%s IPv4 addresses in its ranges, overlaps counted twice', number_format($v4Addresses)),
    ];
}
if ($read < $total) {
    $rules[] = ['fas fa-circle-info', __('Counted over the first %s', number_format($read)), __('Kinds, domains and ranges are counted over the first %s of its %s entries', number_format($read), number_format($total))];
}
?>
<div class="cmp-wrap wlc">
    <div class="cmp<?= $chart === null ? ' is-two' : '' ?>">
        <div class="cmp-origin">
            <div class="cmp-obar" role="img" aria-label="<?= h(implode(', ', array_map(function ($s) {
                return $s['label'] . ' ' . number_format($s['count']);
            }, $segments))) ?>">
                <?php foreach ($segments as $s): ?>
                    <span class="<?= h($s['tone']) ?>" style="flex-grow: <?= (int)$s['count'] ?>;" title="<?= h($s['label'] . ' · ' . number_format($s['count'])) ?>"></span>
                <?php endforeach; ?>
            </div>
            <div class="cmp-otext">
                <div class="cmp-lede">
                    <span class="cmp-num"><?= h(number_format($total)) ?></span>
                    <span class="cmp-num-label"><?= h(__n('entry', 'entries', $total)) ?></span>
                </div>
                <div>
                    <div class="cmp-legend">
                        <?php foreach ($segments as $s): ?>
                            <span title="<?= h($share($s['count'], $read)) ?>"><i class="cmp-dot <?= h($s['tone']) ?>" aria-hidden="true"></i><?= h($s['label']) ?> <b><?= h(number_format($s['count'])) ?></b></span>
                        <?php endforeach; ?>
                    </div>
                    <?php if (!empty($rules)): ?>
                        <ul class="cmp-rules">
                            <?php foreach ($rules as [$icon, $text, $title]): ?>
                                <li title="<?= h($title) ?>"><i class="<?= h($icon) ?>" aria-hidden="true"></i><?= h($text) ?></li>
                            <?php endforeach; ?>
                        </ul>
                    <?php endif; ?>
                </div>
            </div>
        </div>

        <?php if ($chart !== null): ?>
            <section class="cmp-sec cmp-fill">
                <h4 class="cmp-h"><?= h($chart['title']) ?> <span class="cmp-h-count">· <?= h(number_format($chart['count'])) ?></span></h4>
                <div class="cmp-chart" style="--n: <?= $chartColumns ?>;">
                    <?php foreach ($chart['columns'] as $column): ?>
                        <div class="cmp-col" title="<?= h($column['title']) ?>">
                            <span class="cmp-cpct"><?= h($share($column['count'], $chart['of'])) ?></span>
                            <span class="cmp-cbar" style="--p: <?= max(2, (int)round($column['count'] / $chartMax * 100)) ?>;"></span>
                        </div>
                    <?php endforeach; ?>
                </div>
                <div class="cmp-clabels" style="--n: <?= $chartColumns ?>;">
                    <?php foreach ($chart['columns'] as $column): ?>
                        <span><?= $column['label'] ?></span>
                    <?php endforeach; ?>
                </div>
                <?php if (!empty($chart['more'])): ?>
                    <?php $more = $chart['more']; ?>
                    <div class="cmp-more" title="<?= h(implode(', ', array_map(function ($m) use ($chart) {
                        return $chart['morePrefix'] . $m;
                    }, array_slice($more, 0, 30))) . (count($more) > 30 ? '…' : '')) ?>"><?= h($chart['moreLabel'](count($more))) ?></div>
                <?php endif; ?>
            </section>
        <?php endif; ?>

        <section class="cmp-sec cmp-side">
            <h4 class="cmp-h"><?= __('First entries') ?> <span class="cmp-h-count">· <?= h(number_format($total)) ?></span></h4>
            <ul class="wlc-rows">
                <?php foreach ($first as $entry): ?>
                    <?php
                    $value = (string)$entry['value'];
                    $comment = trim((string)($entry['comment'] ?? ''));
                    $kind = WarninglistValueKind::of($value, $type);
                    ?>
                    <li class="wlc-row" title="<?= h($value . ($comment !== '' ? "\n" . $comment : '')) ?>">
                        <?= $this->WarninglistProfile->kindTile($kind) ?>
                        <div class="wlc-main">
                            <div class="wlc-value"><?= h($value) ?></div>
                            <?php if ($comment !== ''): ?>
                                <div class="wlc-sub"><?= h($comment) ?></div>
                            <?php endif; ?>
                        </div>
                        <?= $this->WarninglistProfile->entryDetail($value, $kind) ?>
                    </li>
                <?php endforeach; ?>
            </ul>
            <?php if ($total > count($first)): ?>
                <a class="wlc-all" href="#tab-entries"><?= h(__('See all %s entries', number_format($total))) ?><i class="fas fa-arrow-right" aria-hidden="true"></i></a>
            <?php endif; ?>
        </section>
    </div>
</div>

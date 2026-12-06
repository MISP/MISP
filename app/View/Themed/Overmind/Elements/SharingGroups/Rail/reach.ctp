<?php
/*
 * The body of the sharing group's Reach rail card
 * (SharingGroupRailCards::reach()): rings around this instance, its local
 * members on the first, its remote members on the second, the other
 * instances outside; then the members, countries and sectors in lists whose
 * rows light their organisations up on the rings. Styled by
 * sharing-group-view.css (.sgr-*).
 *
 *   $card['data']  see SharingGroupRailCards::reach()
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$data = $card['data'];
$cx = 144;
$cy = 108;
$instances = $data['instances'];
$detailed = !empty($instances['detailed']);
$others = $instances['servers'] ?? [];
$receives = function (array $server) {
    return !isset($server['verdict']) || in_array($server['verdict'], ['all', 'member'], true);
};

/*
 * Positions on a ring, the first at the top, going clockwise. Dots shrink to
 * fit a crowded ring, lose their letters below 8px, and past the smallest
 * size the ring shows as many as it holds.
 */
$ring = function (array $orgs, $radius) use ($cx, $cy) {
    $count = count($orgs);
    if ($count === 0) {
        return ['dots' => [], 'r' => 9, 'hidden' => 0];
    }
    $circumference = 2 * M_PI * $radius;
    $dotR = $count * 20 <= $circumference ? 9 : max(3.5, ($circumference / $count - 2) / 2);
    $fits = (int)floor($circumference / ($dotR * 2 + 2));
    $shown = array_slice($orgs, 0, $fits);
    $dots = [];
    foreach ($shown as $i => $org) {
        $angle = deg2rad(-90 + 360 * $i / count($shown));
        $dots[] = [
            'org' => $org,
            'x' => round($cx + $radius * cos($angle), 1),
            'y' => round($cy + $radius * sin($angle), 1),
        ];
    }
    return ['dots' => $dots, 'r' => $dotR, 'hidden' => $count - count($shown)];
};
$inner = $ring($data['local'], 38);
$middle = $ring($data['remote'], 68);

$squares = [];
$drawn = array_slice($others, 0, 8);
foreach ($drawn as $i => $server) {
    $n = count($drawn);
    $angle = $n <= 2 ? [-35, -145][$i] : -90 + 360 * ($i + 0.5) / $n;
    $squares[] = [
        'server' => $server,
        'on' => $receives($server),
        'x' => round($cx + 98 * cos(deg2rad($angle)), 1),
        'y' => round($cy + 98 * sin(deg2rad($angle)), 1),
    ];
}

$dot = function (array $d, $r, $local) use ($baseurl) {
    $org = $d['org'];
    $letters = $r >= 8 ? EventCardTool::monogram($org)['letters'] : '';
    $name = $org['name'] . ' — ' . ($local ? __('local') : __('remote'))
        . ($org['owner'] ? ', ' . __('creator') : '') . ($org['you'] ? ', ' . __('your organisation') : '');
    return sprintf(
        '<a href="%s" class="sgr-dot %s" data-sgr-org="%d" data-sgr-country="%s" data-sgr-sector="%s">'
        . '<title>%s</title><circle cx="%s" cy="%s" r="%s"></circle>%s</a>',
        h($baseurl . '/organisations/view/' . $org['id']),
        $local ? 'is-local' : 'is-remote',
        $org['id'],
        h($org['country']),
        h($org['sector']),
        h($name),
        $d['x'],
        $d['y'],
        round($r, 1),
        $letters === '' ? '' : sprintf('<text x="%s" y="%s">%s</text>', $d['x'], $d['y'] + 2.5, h($letters))
    );
};

$localCount = count($data['local']);
$remoteCount = count($data['remote']);
$receiving = count(array_filter($others, $receives));
if ($data['roaming']) {
    $instanceLine = h(__('Roaming: any instance its members are on'));
} elseif (empty($others)) {
    $instanceLine = h(__('Stays on this instance'));
} elseif ($detailed) {
    $instanceLine = __n(
        '%s of %s other instance receives it',
        '%s of %s other instances receive it',
        count($others),
        '<b>' . $receiving . '</b>',
        count($others)
    );
} else {
    $instanceLine = __n('%s other instance listed', '%s other instances listed', count($others), '<b>' . count($others) . '</b>');
}

$listRows = function (array $tally, $field, $flags = false) use ($data) {
    $total = count($data['members']);
    $rows = [];
    foreach ($tally['counts'] as $value => $count) {
        $flag = '';
        if ($flags) {
            $code = $tally['codes'][$value] ?? null;
            $flag = $code ? $this->Icon->countryFlag($code, $value) : '<i class="fas fa-flag"></i>';
        }
        $rows[] = sprintf(
            '<li class="sgr-row" data-sgr-key="%s:%s"><span class="sgr-row-name">%s<span>%s</span></span>'
            . '<span class="sgr-row-bar"><i style="width:%s%%"></i></span><b>%d</b></li>',
            $field,
            h((string)$value),
            $flag,
            h((string)$value),
            max(4, round($count / $total * 100)),
            $count
        );
    }
    if ($tally['unset']) {
        $rows[] = sprintf(
            '<li class="sgr-row is-unset" data-sgr-key="%s:"><span class="sgr-row-name"><span>%s</span></span>'
            . '<span class="sgr-row-bar"><i style="width:%s%%"></i></span><b>%d</b></li>',
            $field,
            h(__('Not set')),
            max(4, round($tally['unset'] / $total * 100)),
            $tally['unset']
        );
    }
    return implode('', $rows);
};
$tabs = [
    'orgs' => [__('Organisations'), count($data['members'])],
    'countries' => [__('Countries'), count($data['countries']['counts'])],
    'sectors' => [__('Sectors'), count($data['sectors']['counts'])],
];
?>
<div class="sgr" data-sgr>
    <div class="sgr-rings">
        <svg width="288" height="216" viewBox="0 0 288 216" role="img"
             aria-label="<?= h(__('This instance at the centre, %s local member organisations on the first ring, %s remote ones on the second, the other instances outside', $localCount, $remoteCount)) ?>">
            <circle class="sgr-ring is-outer" cx="<?= $cx ?>" cy="<?= $cy ?>" r="98"></circle>
            <circle class="sgr-ring is-remote" cx="<?= $cx ?>" cy="<?= $cy ?>" r="68"></circle>
            <circle class="sgr-ring is-local" cx="<?= $cx ?>" cy="<?= $cy ?>" r="38"></circle>
            <g class="sgr-home">
                <title><?= h(__('This instance')) ?></title>
                <circle cx="<?= $cx ?>" cy="<?= $cy ?>" r="17"></circle>
                <path d="M137 111v-6l7-5 7 5v6h-4v-4h-6v4z"></path>
            </g>
            <?php foreach ($inner['dots'] as $d): ?>
                <?= $dot($d, $inner['r'], true) ?>
            <?php endforeach; ?>
            <?php foreach ($middle['dots'] as $d): ?>
                <?= $dot($d, $middle['r'], false) ?>
            <?php endforeach; ?>
            <?php foreach ($squares as $sq): ?>
                <?php
                $server = $sq['server'];
                $title = $server['name'] . ' — ' . ($sq['on'] ? __('receives it') : __('not sent'));
                $square = sprintf(
                    '<title>%s</title><rect x="%s" y="%s" width="22" height="22" rx="5"></rect>'
                    . '<path d="M%s %sh12M%s %sh12M%s %sh12"></path>',
                    h($title),
                    $sq['x'] - 11, $sq['y'] - 11,
                    $sq['x'] - 6, $sq['y'] - 5, $sq['x'] - 6, $sq['y'], $sq['x'] - 6, $sq['y'] + 5
                );
                ?>
                <?php if ($detailed): ?>
                    <a href="<?= h($baseurl . '/servers/edit/' . (int)$server['id']) ?>" class="sgr-server <?= $sq['on'] ? 'is-on' : 'is-off' ?>"><?= $square ?></a>
                <?php else: ?>
                    <g class="sgr-server is-on"><?= $square ?></g>
                <?php endif; ?>
            <?php endforeach; ?>
        </svg>
    </div>

    <div class="sgr-legend">
        <div class="sgr-legend-row">
            <span class="sgr-key is-local"></span>
            <span class="sgr-legend-text"><?= __n('%s local organisation', '%s local organisations', $localCount, '<b>' . $localCount . '</b>') ?></span>
            <?php if ($data['users'] !== null): ?>
                <span class="sgr-legend-aside"><?= h(__n('%s user', '%s users', $data['users'], number_format($data['users']))) ?></span>
            <?php endif; ?>
        </div>
        <div class="sgr-legend-row">
            <span class="sgr-key is-remote"></span>
            <span class="sgr-legend-text"><?= __n('%s remote organisation', '%s remote organisations', $remoteCount, '<b>' . $remoteCount . '</b>') ?></span>
            <?php if ($data['remoteCountries']): ?>
                <span class="sgr-legend-aside"><?= h(__n('%s country', '%s countries', $data['remoteCountries'], $data['remoteCountries'])) ?></span>
            <?php endif; ?>
        </div>
        <div class="sgr-legend-row">
            <span class="sgr-key is-server"></span>
            <span class="sgr-legend-text"><?= $instanceLine ?></span>
        </div>
        <?php if ($inner['hidden'] || $middle['hidden']): ?>
            <div class="sgr-legend-note"><?= h(__n('%s organisation is not drawn on the rings, for room', '%s organisations are not drawn on the rings, for room', $inner['hidden'] + $middle['hidden'], $inner['hidden'] + $middle['hidden'])) ?></div>
        <?php endif; ?>
    </div>

    <div class="sgr-details">
        <div class="sgr-tabs" role="tablist" aria-label="<?= h(__('Reach details')) ?>">
            <?php foreach ($tabs as $key => list($label, $count)): ?>
                <button type="button" class="sgr-tab<?= $key === 'orgs' ? ' is-on' : '' ?>" role="tab"
                        aria-selected="<?= $key === 'orgs' ? 'true' : 'false' ?>" data-sgr-tab="<?= h($key) ?>">
                    <?= h($label) ?> <span><?= h($count) ?></span>
                </button>
            <?php endforeach; ?>
        </div>
        <ul class="sgr-list" data-sgr-pane="orgs" role="tabpanel">
            <?php foreach ($data['members'] as $org): ?>
                <li class="sgr-row" data-sgr-key="org:<?= (int)$org['id'] ?>">
                    <span class="sgr-row-name">
                        <span class="sgr-key <?= $org['local'] ? 'is-local' : 'is-remote' ?>"></span>
                        <a href="<?= h($baseurl . '/organisations/view/' . $org['id']) ?>"><?= h($org['name']) ?></a>
                        <?php if ($org['owner']): ?><i class="fas fa-crown sgr-owner" title="<?= h(__('Created this sharing group')) ?>"></i><?php endif; ?>
                    </span>
                    <span class="sgr-row-meta"><?= h($org['country'] !== '' && !empty($org['country_code']) ? strtoupper($org['country_code']) : ($org['country'] !== '' ? $org['country'] : '')) ?></span>
                </li>
            <?php endforeach; ?>
        </ul>
        <ul class="sgr-list d-none" data-sgr-pane="countries" role="tabpanel">
            <?= $listRows($data['countries'], 'country', true) ?>
        </ul>
        <ul class="sgr-list d-none" data-sgr-pane="sectors" role="tabpanel">
            <?= $listRows($data['sectors'], 'sector') ?>
        </ul>
        <div class="sgr-hint"><?= __('Hover a dot for the organisation, a row to find it on the rings.') ?></div>
    </div>
</div>
<script>
(function () {
    document.querySelectorAll('[data-sgr]:not([data-sgr-bound])').forEach(function (card) {
        card.setAttribute('data-sgr-bound', '');
        var dots = card.querySelectorAll('.sgr-dot');
        var tabs = card.querySelectorAll('[data-sgr-tab]');
        tabs.forEach(function (tab) {
            tab.addEventListener('click', function () {
                tabs.forEach(function (other) {
                    var on = other === tab;
                    other.classList.toggle('is-on', on);
                    other.setAttribute('aria-selected', on ? 'true' : 'false');
                });
                card.querySelectorAll('[data-sgr-pane]').forEach(function (pane) {
                    pane.classList.toggle('d-none', pane.dataset.sgrPane !== tab.dataset.sgrTab);
                });
            });
        });
        // A row lights its organisations up on the rings.
        card.querySelectorAll('[data-sgr-key]').forEach(function (row) {
            var parts = row.dataset.sgrKey.split(':');
            var field = parts.shift();
            var value = parts.join(':');
            var matches = function (dot) {
                if (field === 'org') return dot.dataset.sgrOrg === value;
                return (field === 'country' ? dot.dataset.sgrCountry : dot.dataset.sgrSector) === value;
            };
            row.addEventListener('mouseenter', function () {
                card.classList.add('is-focusing');
                dots.forEach(function (dot) { dot.classList.toggle('is-lit', matches(dot)); });
            });
            row.addEventListener('mouseleave', function () {
                card.classList.remove('is-focusing');
                dots.forEach(function (dot) { dot.classList.remove('is-lit'); });
            });
        });
    });
})();
</script>

<?php
/*
 * Who is in the group. The controller drops the list when
 * Security.hide_organisations_in_sharing_groups hides it from this user,
 * leaving only the member count.
 *
 * One row per organisation: its name, its country, its sector and type, and
 * its membership. Its id and UUID are in the card its name opens on hover
 * (Badges/organisation_peek).
 */
$sharingGroup = $sg['SharingGroup'] ?? [];
$listed = isset($sg['SharingGroupOrg']);
$members = $sg['SharingGroupOrg'] ?? [];
$facts = ($memberFacts ?? []) + ['orgs' => []];
$ownerId = (int)($sg['Organisation']['id'] ?? $sharingGroup['org_id'] ?? 0);
$myOrgId = (int)($me['org_id'] ?? 0);

$cardHeader = function ($title, $subtitle, $extra = '') {
    return sprintf(
        '<div class="p-3 border-bottom"><div class="d-flex align-items-center gap-2 flex-wrap">'
        . '<div class="rounded-2 d-flex align-items-center justify-content-center bg-primary-subtle text-primary flex-shrink-0" style="width:36px;height:36px;">'
        . '<i class="misp-icon misp-icon-organisation misp-simple"></i></div>'
        . '<div class="me-auto"><div class="fw-bold lh-1">%s</div><div class="small text-muted mt-1">%s</div></div>%s'
        . '</div></div>',
        h($title),
        $subtitle,
        $extra
    );
};

if (!$listed) {
    $count = (int)($sharingGroup['org_count'] ?? 0);
    echo '<div class="card mb-3 shadow-sm" data-tour="sharing-group-members">'
        . $cardHeader(__('Member organisations'), h(__n('%s organisation', '%s organisations', $count, $count)))
        . '<div class="card-body text-center text-body-secondary small py-4"><i class="fas fa-eye-slash me-1 opacity-50"></i>'
        . h(__('The members of a sharing group are not shown on this instance.')) . '</div></div>';
    return;
}

$rows = [];
foreach ($members as $member) {
    $org = $member['Organisation'] ?? [];
    $orgId = (int)($org['id'] ?? $member['org_id'] ?? 0);
    if (!$orgId || isset($rows[$orgId])) {
        continue;
    }
    $rows[$orgId] = [
        'org' => $org,
        'id' => $orgId,
        'local' => !empty($org['local']),
        'extend' => !empty($member['extend']),
        'owner' => $orgId === $ownerId,
        'you' => $orgId === $myOrgId,
        'profile' => $facts['orgs'][$orgId] ?? ['nationality' => '', 'country_code' => null, 'sector' => '', 'type' => '', 'user_count' => null],
    ];
}
// The creator and the reader's organisation first, as the badge popover lists them.
uasort($rows, function ($a, $b) {
    $rank = function ($row) {
        return $row['owner'] ? 0 : ($row['you'] ? 1 : 2);
    };
    return $rank($a) - $rank($b) ?: strnatcasecmp($a['org']['name'] ?? '', $b['org']['name'] ?? '');
});
$rows = array_values($rows);

$total = count($rows);
$scopes = [
    'local' => ['label' => __('Local'), 'icon' => 'fas fa-house', 'count' => 0],
    'remote' => ['label' => __('Remote'), 'icon' => 'fas fa-globe', 'count' => 0],
    'extend' => ['label' => __('Can extend'), 'icon' => 'fas fa-user-plus', 'count' => 0],
];
foreach ($rows as $row) {
    $scopes[$row['local'] ? 'local' : 'remote']['count']++;
    $scopes['extend']['count'] += $row['extend'] ? 1 : 0;
}
$scopes = array_filter($scopes, function ($scope) {
    return $scope['count'] > 0;
});

$subtitle = [h(__n('%s organisation', '%s organisations', $total, $total))];
if (!empty($scopes['extend'])) {
    $subtitle[] = h(__n('%s can extend', '%s can extend', $scopes['extend']['count'], $scopes['extend']['count']));
}

$sortHeader = function ($key, $label) {
    return sprintf(
        '<th><a href="#" role="button" class="text-decoration-none" data-sgm-sort="%s">'
        . '<span class="sortable-header">%s<i class="sort-icon"></i></span></a></th>',
        h($key),
        h($label)
    );
};

$toolbar = '';
if ($total > 0) {
    $toolbar = ($total > 1
        ? '<div class="input-group input-group-sm" style="max-width:220px;">'
            . '<span class="input-group-text border-end-0 bg-body"><i class="fas fa-search text-muted small"></i></span>'
            . '<input type="search" class="form-control border-start-0 ps-0" data-sgm-search autocomplete="off"'
            . ' placeholder="' . h(__('Filter…')) . '" aria-label="' . h(__('Filter the members')) . '">'
            . '</div>'
        : '');
}
?>
<div class="card mb-3 shadow-sm" data-tour="sharing-group-members" data-sgm>
    <?= $cardHeader(__('Member organisations'), implode(' &middot; ', $subtitle), $toolbar) ?>

    <?php if (count($scopes) > 1): ?>
        <div class="d-flex flex-wrap gap-1 px-3 py-2 border-bottom" role="group" aria-label="<?= h(__('Filter the members')) ?>">
            <button type="button" class="btn btn-sm rounded-pill btn-primary" data-sgm-scope="" aria-pressed="true">
                <?= __('All') ?> <span class="opacity-75"><?= h($total) ?></span>
            </button>
            <?php foreach ($scopes as $key => $scope): ?>
                <button type="button" class="btn btn-sm rounded-pill btn-outline-secondary d-inline-flex align-items-center gap-1"
                        data-sgm-scope="<?= h($key) ?>" aria-pressed="false">
                    <i class="<?= h($scope['icon']) ?>"></i><?= h($scope['label']) ?>
                    <span class="opacity-75"><?= h($scope['count']) ?></span>
                </button>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <?php if ($total === 0): ?>
        <div class="card-body text-center text-body-secondary small py-4">
            <i class="fas fa-user-slash me-1 opacity-50"></i><?= __('No organisation is a member yet.') ?>
        </div>
    <?php else: ?>
        <?php // Uncapped, the table's fractional height would still scroll by a pixel. ?>
        <div class="table-responsive" style="<?= $total > 12 ? 'max-height:34rem;' : 'overflow-y:hidden;' ?>">
            <table class="table align-middle mb-0 ix-table">
                <thead>
                    <tr>
                        <?= $sortHeader('name', __('Organisation')) ?>
                        <?= $sortHeader('country', __('Country')) ?>
                        <?= $sortHeader('profile', __('Sector · Type')) ?>
                        <th><?= __('Membership') ?></th>
                    </tr>
                </thead>
                <tbody data-sgm-rows>
                    <?php foreach ($rows as $index => $row): ?>
                        <?php
                        $org = $row['org'];
                        $profile = $row['profile'];
                        $haystack = implode(' ', [
                            $org['name'] ?? '', $org['uuid'] ?? '', '#' . $row['id'],
                            $profile['nationality'], $profile['sector'], $profile['type'],
                        ]);
                        ?>
                        <tr data-sgm-row
                            data-order="<?= (int)$index ?>"
                            data-id="<?= (int)$row['id'] ?>"
                            data-uuid="<?= h($org['uuid'] ?? '') ?>"
                            data-name="<?= h($org['name'] ?? '') ?>"
                            data-country="<?= h($profile['nationality']) ?>"
                            data-profile="<?= h(implode(' · ', array_filter([$profile['sector'], $profile['type']], 'strlen'))) ?>"
                            data-local="<?= $row['local'] ? '1' : '0' ?>"
                            data-extend="<?= $row['extend'] ? '1' : '0' ?>"
                            data-text="<?= h(mb_strtolower($haystack)) ?>">
                            <td>
                                <?= $this->element('genericElementsBS5/Badges/organisation_peek', [
                                    'org' => $org,
                                    'local' => $row['local'],
                                    'profile' => $profile,
                                ]) ?>
                            </td>
                            <td><?= $this->element('genericElementsBS5/Badges/organisation_country', ['profile' => $profile]) ?></td>
                            <td><?= $this->element('genericElementsBS5/Badges/organisation_profile', ['profile' => $profile]) ?></td>
                            <td>
                                <div class="d-flex flex-wrap gap-1">
                                    <?= $this->element('genericElementsBS5/Badges/membership_pill', ['origin' => $row['local'] ? 'local' : 'remote']) ?>
                                    <?php if ($row['owner']): ?>
                                        <?= $this->element('genericElementsBS5/Badges/membership_pill', ['icon' => 'fas fa-crown', 'text' => __('Creator'), 'tone' => 'primary', 'title' => __('Created this sharing group')]) ?>
                                    <?php endif; ?>
                                    <?php if ($row['extend']): ?>
                                        <?= $this->element('genericElementsBS5/Badges/membership_pill', ['icon' => 'fas fa-user-plus', 'text' => __('Can extend'), 'title' => __('Can add organisations and instances to this group')]) ?>
                                    <?php endif; ?>
                                    <?php if ($row['you']): ?>
                                        <?= $this->element('genericElementsBS5/Badges/membership_pill', ['icon' => 'fas fa-circle-user', 'text' => __('You'), 'title' => __('Your organisation')]) ?>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <div class="text-center text-body-secondary small py-4 d-none" data-sgm-empty>
            <i class="fas fa-filter-circle-xmark me-1 opacity-50"></i><?= __('No organisation matches this filter.') ?>
        </div>
        <div class="card-footer bg-body small text-body-secondary py-2 px-3 d-none" data-sgm-footer></div>
        <script type="application/json" data-sgm-i18n><?= json_encode([
            'shown' => __('%s of %s organisations shown'),
        ], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?></script>
    <?php endif; ?>
</div>

<?php if ($total > 0): ?>
<script>
(function () {
    document.querySelectorAll('[data-sgm]:not([data-sgm-bound])').forEach(function (card) {
        card.setAttribute('data-sgm-bound', '');
        var body = card.querySelector('[data-sgm-rows]');
        var rows = Array.prototype.slice.call(body.querySelectorAll('[data-sgm-row]'));
        var search = card.querySelector('[data-sgm-search]');
        var scopeButtons = card.querySelectorAll('[data-sgm-scope]');
        var sortLinks = card.querySelectorAll('[data-sgm-sort]');
        var empty = card.querySelector('[data-sgm-empty]');
        var footer = card.querySelector('[data-sgm-footer]');
        var i18n = JSON.parse(card.querySelector('[data-sgm-i18n]').textContent);
        var state = { query: '', scope: '', sort: '', dir: 1 };

        function matches(row) {
            var d = row.dataset;
            if (state.scope === 'local' && d.local !== '1') return false;
            if (state.scope === 'remote' && d.local !== '0') return false;
            if (state.scope === 'extend' && d.extend !== '1') return false;
            return state.query === '' || d.text.indexOf(state.query) !== -1;
        }

        function apply() {
            var shown = 0;
            rows.forEach(function (row) {
                var on = matches(row);
                row.classList.toggle('d-none', !on);
                shown += on ? 1 : 0;
            });
            empty.classList.toggle('d-none', shown !== 0);
            var filtered = state.query !== '' || state.scope !== '';
            footer.classList.toggle('d-none', !filtered || shown === 0);
            footer.textContent = i18n.shown.replace('%s', shown).replace('%s', rows.length);
        }

        function sortRows() {
            var key = state.sort;
            rows.slice().sort(function (a, b) {
                if (key === '') {
                    return a.dataset.order - b.dataset.order;
                }
                var x = a.dataset[key], y = b.dataset[key];
                if (x === '' || y === '') {
                    // Organisations that leave the field blank go last either way.
                    return (x === '') - (y === '') || a.dataset.order - b.dataset.order;
                }
                return x.localeCompare(y, undefined, { sensitivity: 'base', numeric: true }) * state.dir
                    || a.dataset.order - b.dataset.order;
            }).forEach(function (row) { body.appendChild(row); });
            sortLinks.forEach(function (link) {
                var on = link.dataset.sgmSort === key;
                link.classList.toggle('asc', on && state.dir === 1);
                link.classList.toggle('desc', on && state.dir === -1);
            });
        }

        sortLinks.forEach(function (link) {
            link.addEventListener('click', function (event) {
                event.preventDefault();
                var key = link.dataset.sgmSort;
                if (state.sort !== key) {
                    state.sort = key;
                    state.dir = 1;
                } else if (state.dir === 1) {
                    state.dir = -1;
                } else {
                    state.sort = '';
                }
                sortRows();
            });
        });

        scopeButtons.forEach(function (button) {
            button.addEventListener('click', function () {
                state.scope = button.dataset.sgmScope;
                scopeButtons.forEach(function (other) {
                    var on = other === button;
                    other.classList.toggle('btn-primary', on);
                    other.classList.toggle('btn-outline-secondary', !on);
                    other.setAttribute('aria-pressed', on ? 'true' : 'false');
                });
                apply();
            });
        });

        if (search) {
            var debounce;
            search.addEventListener('input', function () {
                clearTimeout(debounce);
                debounce = setTimeout(function () {
                    state.query = search.value.trim().toLowerCase();
                    apply();
                }, 120);
            });
        }

    });

})();
</script>
<?php endif; ?>

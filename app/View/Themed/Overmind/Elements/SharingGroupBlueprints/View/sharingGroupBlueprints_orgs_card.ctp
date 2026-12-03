<?php
/*
 * The organisations the blueprint's rules select, drawn like a sharing
 * group's member list (SharingGroups/View/sharingGroups_members): the name
 * opens the organisation's card on hover, with its id and UUID, and the
 * membership pills say where it is from and what it is to the blueprint.
 * The header's search and pills filter the rows, shown a page at a time.
 */
$orgs = $matchingOrgs ?? null;
if ($orgs === null) {
    return;
}
$pageSize = 50;
$ownerId = (int)($data['SharingGroupBlueprint']['org_id'] ?? 0);
$myOrgId = (int)($me['org_id'] ?? 0);
$memberIds = $generatedMemberIds ?? null;
$codes = $countryCodes ?? [];

$rows = [];
$scopes = [
    'local' => ['label' => __('Local'), 'icon' => 'fas fa-house', 'count' => 0],
    'remote' => ['label' => __('Remote'), 'icon' => 'fas fa-globe', 'count' => 0],
    'joins' => ['label' => __('Joins on next run'), 'icon' => 'fas fa-right-to-bracket', 'count' => 0],
];
foreach ($orgs as $org) {
    $o = $org['Organisation'];
    $id = (int)$o['id'];
    $nationality = trim((string)($o['nationality'] ?? ''));
    $row = [
        'org' => $o,
        'id' => $id,
        'local' => !empty($o['local']),
        'owner' => $id === $ownerId,
        'you' => $id === $myOrgId,
        'joins' => $memberIds !== null && !in_array($id, $memberIds, true),
        'profile' => [
            'nationality' => $nationality,
            'country_code' => $nationality === '' ? null : ($codes[$nationality] ?? null),
            'sector' => trim((string)($o['sector'] ?? '')),
            'type' => trim((string)($o['type'] ?? '')),
        ],
    ];
    $scopes[$row['local'] ? 'local' : 'remote']['count']++;
    $scopes['joins']['count'] += $row['joins'] ? 1 : 0;
    $rows[] = $row;
}
$scopes = array_filter($scopes, function ($scope) {
    return $scope['count'] > 0;
});
$total = count($rows);
$pill = function (array $params) {
    return $this->element('genericElementsBS5/Badges/membership_pill', $params);
};
?>

<div class="card mb-3 shadow-sm" id="blueprint-orgs" data-bp-orgs data-page-size="<?= (int)$pageSize ?>"
     data-shown-text="<?= h(__('%s of %s shown')) ?>">
    <div class="p-3 border-bottom">
        <div class="d-flex align-items-center gap-2 flex-wrap">
            <div class="rounded-2 d-flex align-items-center justify-content-center bg-primary-subtle text-primary flex-shrink-0"
                 style="width:36px;height:36px;">
                <i class="misp-icon misp-icon-organisation misp-simple"></i>
            </div>
            <div class="me-auto">
                <div class="fw-bold lh-1"><?= __('Selected organisations') ?></div>
                <div class="small text-muted mt-1">
                    <?= h(__n('%s organisation the rules select', '%s organisations the rules select', $total, $total)) ?>
                </div>
            </div>
            <?php if ($total > 1): ?>
                <div class="input-group input-group-sm" style="max-width:220px;">
                    <span class="input-group-text border-end-0 bg-body"><i class="fas fa-search text-muted small"></i></span>
                    <input type="search" class="form-control border-start-0 ps-0" data-bo-search autocomplete="off"
                           placeholder="<?= h(__('Filter…')) ?>" aria-label="<?= h(__('Filter the organisations')) ?>">
                </div>
            <?php endif; ?>
        </div>
    </div>

    <?php if (count($scopes) > 1): ?>
        <div class="d-flex flex-wrap gap-1 px-3 py-2 border-bottom" role="group" aria-label="<?= h(__('Filter the organisations')) ?>">
            <button type="button" class="btn btn-sm rounded-pill btn-primary" data-bo-scope-filter="" aria-pressed="true">
                <?= __('All') ?> <span class="opacity-75"><?= h($total) ?></span>
            </button>
            <?php foreach ($scopes as $key => $scope): ?>
                <button type="button" class="btn btn-sm rounded-pill btn-outline-secondary d-inline-flex align-items-center gap-1"
                        data-bo-scope-filter="<?= h($key) ?>" aria-pressed="false">
                    <i class="<?= h($scope['icon']) ?>"></i><?= h($scope['label']) ?>
                    <span class="opacity-75"><?= h($scope['count']) ?></span>
                </button>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <?php if ($total === 0): ?>
        <?php // The card may be stretched to line up with "If run now": the message stays centred. ?>
        <div class="card-body d-flex flex-column align-items-center justify-content-center gap-2 text-center text-body-secondary small py-4">
            <i class="fas fa-user-slash fs-4 opacity-50"></i>
            <span class="fw-semibold"><?= __('The rules select no organisation.') ?></span>
        </div>
    <?php else: ?>
        <?php // Uncapped, the table's fractional height would still scroll by a pixel. ?>
        <div class="table-responsive" style="<?= $total > 12 ? 'max-height:34rem;' : 'overflow-y:hidden;' ?>" data-bo-table>
            <table class="table align-middle mb-0 ix-table">
                <thead>
                    <tr>
                        <th><?= __('Organisation') ?></th>
                        <th><?= __('Country') ?></th>
                        <th><?= __('Sector · Type') ?></th>
                        <th><?= __('Membership') ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($rows as $row): ?>
                        <?php
                        $o = $row['org'];
                        $profile = $row['profile'];
                        $profileLine = array_filter([$profile['sector'], $profile['type']], 'strlen');
                        $haystack = implode(' ', [
                            $o['name'] ?? '', $o['uuid'] ?? '', '#' . $row['id'],
                            $profile['nationality'], $profile['sector'], $profile['type'],
                        ]);
                        ?>
                        <tr data-bo-row
                            data-scope="<?= $row['local'] ? 'local' : 'remote' ?>"
                            data-joins="<?= $row['joins'] ? '1' : '0' ?>"
                            data-text="<?= h(mb_strtolower($haystack)) ?>">
                            <td>
                                <?= $this->element('genericElementsBS5/Badges/organisation_peek', [
                                    'org' => $o,
                                    'local' => $row['local'],
                                    'profile' => $profile,
                                ]) ?>
                            </td>
                            <td>
                                <?php if ($profile['nationality'] !== ''): ?>
                                    <span class="sgb-country">
                                        <?= empty($profile['country_code']) ? '<i class="fas fa-flag text-body-tertiary"></i>' : $this->Icon->countryFlag($profile['country_code'], $profile['nationality']) ?>
                                        <?= h($profile['nationality']) ?>
                                    </span>
                                <?php else: ?>
                                    <span class="text-body-tertiary">—</span>
                                <?php endif; ?>
                            </td>
                            <td class="sgb-profile">
                                <?php if (!empty($profileLine)): ?>
                                    <i class="fas fa-industry"></i><?= h(implode(' · ', $profileLine)) ?>
                                <?php else: ?>
                                    <span class="text-body-tertiary">—</span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <div class="d-flex flex-wrap gap-1">
                                    <?= $pill(['origin' => $row['local'] ? 'local' : 'remote']) ?>
                                    <?php if ($row['owner']): ?>
                                        <?= $pill(['icon' => 'fas fa-crown', 'text' => __('Owner'), 'tone' => 'primary', 'title' => __('Owns this blueprint')]) ?>
                                    <?php endif; ?>
                                    <?php if ($row['joins']): ?>
                                        <?= $pill(['icon' => 'fas fa-right-to-bracket', 'text' => __('Joins on next run'), 'title' => __('Not yet a member of the generated sharing group: the next run adds it')]) ?>
                                    <?php endif; ?>
                                    <?php if ($row['you']): ?>
                                        <?= $pill(['icon' => 'fas fa-circle-user', 'text' => __('You'), 'title' => __('Your organisation')]) ?>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <div class="flex-grow-1 d-flex flex-column align-items-center justify-content-center gap-2 text-center text-body-secondary small py-4 d-none" data-bo-empty>
            <i class="fas fa-filter-circle-xmark fs-4 opacity-50"></i>
            <span class="fw-semibold"><?= __('No organisation matches this filter.') ?></span>
        </div>
        <div class="card-footer bg-body d-flex align-items-center justify-content-between gap-2 py-2 px-3 small text-body-secondary d-none"
             data-bo-footer>
            <span data-bo-count></span>
            <button type="button" class="btn btn-sm btn-link text-decoration-none p-0" data-bo-more>
                <i class="fas fa-chevron-down me-1"></i><?= __('Show more') ?>
            </button>
        </div>
    <?php endif; ?>
</div>

<?php if ($total > 0): ?>
<script>
(function () {
    document.querySelectorAll('[data-bp-orgs]:not([data-bo-bound])').forEach(function (card) {
        card.setAttribute('data-bo-bound', '');
        var rows = Array.prototype.slice.call(card.querySelectorAll('[data-bo-row]'));
        var pageSize = parseInt(card.dataset.pageSize, 10) || 50;
        var search = card.querySelector('[data-bo-search]');
        var scopeButtons = card.querySelectorAll('[data-bo-scope-filter]');
        var table = card.querySelector('[data-bo-table]');
        var empty = card.querySelector('[data-bo-empty]');
        var footer = card.querySelector('[data-bo-footer]');
        var count = card.querySelector('[data-bo-count]');
        var more = card.querySelector('[data-bo-more]');
        var state = { query: '', scope: '', limit: pageSize };

        function matches(row) {
            var d = row.dataset;
            if (state.scope === 'joins' && d.joins !== '1') return false;
            if ((state.scope === 'local' || state.scope === 'remote') && d.scope !== state.scope) return false;
            return state.query === '' || d.text.indexOf(state.query) !== -1;
        }

        function render() {
            var matched = 0;
            rows.forEach(function (row) {
                var on = matches(row);
                if (on) {
                    matched++;
                }
                row.classList.toggle('d-none', !on || matched > state.limit);
            });
            var shown = Math.min(state.limit, matched);
            table.classList.toggle('d-none', matched === 0);
            empty.classList.toggle('d-none', matched !== 0);
            footer.classList.toggle('d-none', matched <= pageSize);
            more.classList.toggle('d-none', shown >= matched);
            count.textContent = card.dataset.shownText.replace('%s', shown).replace('%s', matched);
        }

        function apply() {
            state.limit = pageSize;
            render();
        }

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
        scopeButtons.forEach(function (button) {
            button.addEventListener('click', function () {
                state.scope = button.dataset.boScopeFilter;
                scopeButtons.forEach(function (other) {
                    var on = other === button;
                    other.classList.toggle('btn-primary', on);
                    other.classList.toggle('btn-outline-secondary', !on);
                    other.setAttribute('aria-pressed', on ? 'true' : 'false');
                });
                apply();
            });
        });
        more.addEventListener('click', function () {
            state.limit += pageSize;
            render();
        });
        apply();
    });
})();
</script>
<?php endif; ?>

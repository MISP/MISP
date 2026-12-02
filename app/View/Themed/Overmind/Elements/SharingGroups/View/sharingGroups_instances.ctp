<?php
/*
 * Where the group's data goes, as a route: this instance first, then the
 * connected ones. A site admin sees every server the group concerns, with
 * whether a push sends it the group's data and why ($instances['detailed'],
 * from SharingGroupsController::__instances()); anyone else, the instances
 * the group lists. Styled by sharing-group-view.css (.sgi-*).
 */
if (!isset($sg['SharingGroupOrg']) || empty($instances)) {
    return;
}
$roaming = !empty($sg['SharingGroup']['roaming']);
$local = $instances['local'];
$servers = $instances['servers'];
$detailed = !empty($instances['detailed']);

$host = function ($url) {
    $parts = parse_url((string)$url);
    if (empty($parts['host'])) {
        return (string)$url;
    }
    return $parts['host'] . (empty($parts['port']) ? '' : ':' . $parts['port']);
};
$localUrl = '';
foreach ($sg['SharingGroupServer'] ?? [] as $link) {
    if ((int)$link['server_id'] === 0) {
        $localUrl = $link['Server']['url'] ?? '';
    }
}
if ($localUrl === '') {
    $localUrl = Configure::read('MISP.external_baseurl') ?: Configure::read('MISP.baseurl');
}

$receiving = count(array_filter($servers, function ($server) {
    return in_array($server['verdict'] ?? '', ['all', 'member'], true);
}));
if ($roaming) {
    $subtitle = __('Roaming: wherever its members are');
} elseif ($detailed) {
    $subtitle = $receiving
        ? __n('Sent to %s other instance', 'Sent to %s other instances', $receiving, $receiving)
        : __('Stays on this instance');
} else {
    $subtitle = __n('%s other instance listed', '%s other instances listed', count($servers), count($servers));
}

$why = function (array $server) {
    $orgName = $server['remote_org']['name'] ?? __('its organisation');
    switch ($server['verdict']) {
        case 'all':
            return __('Listed for every organisation there');
        case 'member':
            return __('Run by %s, a member', $orgName);
        case 'unlisted':
            return __('Not listed in this group');
        default:
            return $server['listed']
                ? __('Listed, but %s is not a member', $orgName)
                : __('%s is not a member', $orgName);
    }
};
?>
<div class="card mb-3 shadow-sm flex-grow-1" data-tour="sharing-group-instances">
    <div class="p-3 border-bottom">
        <div class="d-flex align-items-center gap-2">
            <div class="rounded-2 d-flex align-items-center justify-content-center bg-primary-subtle text-primary flex-shrink-0" style="width:36px;height:36px;">
                <i class="fas fa-server"></i>
            </div>
            <div class="me-auto">
                <div class="fw-bold lh-1"><?= __('Instances') ?></div>
                <div class="small text-muted mt-1"><?= h($subtitle) ?></div>
            </div>
            <?php if ($roaming): ?>
                <span class="badge rounded-pill bg-info-subtle text-info-emphasis fw-normal"
                      title="<?= h(__('The group follows its members to any instance they are on')) ?>">
                    <i class="fas fa-street-view me-1"></i><?= __('Roaming') ?>
                </span>
            <?php endif; ?>
        </div>
    </div>

    <ol class="sgi-route">
        <li class="sgi-node is-home">
            <span class="sgi-dot" aria-hidden="true"><i class="fas fa-house"></i></span>
            <div class="sgi-body">
                <div class="sgi-name"><?= __('This instance') ?><span class="sgi-host"><?= h($host($localUrl)) ?></span></div>
                <div class="sgi-why">
                    <?php if ($local['all_orgs']): ?>
                        <?= __('Every organisation here can read it') ?>
                    <?php elseif ($local['members'] === 0): ?>
                        <?= __('No local organisation is a member: only site admins read it here') ?>
                    <?php else: ?>
                        <?= h(__n('%s local member organisation reads it', '%s local member organisations read it', $local['members'], $local['members'])) ?>
                    <?php endif; ?>
                </div>
            </div>
            <span class="sgi-verdict <?= $local['all_orgs'] ? 'is-all' : 'is-on' ?>">
                <?= $local['all_orgs'] ? __('All orgs') : __('Members') ?>
            </span>
        </li>

        <?php foreach ($servers as $server): ?>
            <?php
            $verdict = $server['verdict'] ?? null;
            $receives = in_array($verdict, ['all', 'member'], true);
            $state = $verdict === null
                ? ($server['all_orgs'] ? 'is-all' : 'is-on')
                : ($receives ? ($server['push'] ? ($verdict === 'all' ? 'is-all' : 'is-on') : 'is-paused') : 'is-off');
            ?>
            <li class="sgi-node <?= $receives || $verdict === null ? '' : 'is-off' ?>">
                <span class="sgi-dot" aria-hidden="true"><i class="fas fa-server"></i></span>
                <div class="sgi-body">
                    <div class="sgi-name">
                        <?php if ($detailed): ?>
                            <a href="<?= h($baseurl . '/servers/edit/' . $server['id']) ?>" title="<?= h(__('Edit this server')) ?>"><?= h($server['name']) ?></a>
                        <?php else: ?>
                            <?= h($server['name']) ?>
                        <?php endif; ?>
                        <span class="sgi-host" title="<?= h($server['url']) ?>"><?= h($host($server['url'])) ?></span>
                    </div>
                    <?php if ($verdict !== null): ?>
                        <div class="sgi-why"><?= h($why($server)) ?></div>
                        <div class="sgi-sync">
                            <?php if (!empty($server['remote_org']['name'])): ?>
                                <?= $this->element('genericElementsBS5/Badges/organisation', [
                                    'org' => $server['remote_org'],
                                    'orgSize' => 18,
                                    'orgTitle' => __('The organisation running %s', $server['name']),
                                ]) ?>
                            <?php endif; ?>
                            <span class="sgi-flag<?= $server['push'] ? ' is-on' : '' ?>" title="<?= h($server['push'] ? __('This instance pushes to it') : __('Push is off')) ?>">
                                <i class="fas fa-arrow-up"></i><?= __('Push') ?>
                            </span>
                            <span class="sgi-flag<?= $server['pull'] ? ' is-on' : '' ?>" title="<?= h($server['pull'] ? __('This instance pulls from it') : __('Pull is off')) ?>">
                                <i class="fas fa-arrow-down"></i><?= __('Pull') ?>
                            </span>
                        </div>
                    <?php else: ?>
                        <div class="sgi-why">
                            <?= h($server['all_orgs'] ? __('Every organisation there gets it') : __('Only the member organisations there get it')) ?>
                        </div>
                    <?php endif; ?>
                </div>
                <span class="sgi-verdict <?= $state ?>">
                    <?php if ($verdict === null): ?>
                        <?= $server['all_orgs'] ? __('All orgs') : __('Members') ?>
                    <?php elseif (!$receives): ?>
                        <?= __('Not sent') ?>
                    <?php elseif (!$server['push']): ?>
                        <span title="<?= h(__('It would receive the group, but push is off')) ?>"><?= __('Push off') ?></span>
                    <?php else: ?>
                        <?= $verdict === 'all' ? __('All orgs') : __('Members') ?>
                    <?php endif; ?>
                </span>
            </li>
        <?php endforeach; ?>

        <?php if (empty($servers)): ?>
            <li class="sgi-node is-end">
                <span class="sgi-dot" aria-hidden="true"><i class="fas fa-<?= $roaming ? 'street-view' : 'ban' ?>"></i></span>
                <div class="sgi-body">
                    <div class="sgi-why">
                        <?= h($roaming
                            ? __('It travels to any instance one of its members is on.')
                            : __('No other instance: it stays on this one.')) ?>
                    </div>
                </div>
            </li>
        <?php endif; ?>
    </ol>
</div>

<?php
/**
 * The events index's "Copy as…" menu, in the foot of the Filters panel
 * beside the chips it copies (events-index-copy.js): the page URL,
 * the body of a POST /events/index listing the same events, and for site
 * admins the filters as a server's pull rules. What it copies sits in a node
 * the bar swaps on every apply, so it always matches the filters on screen.
 *
 * @var IndexFilterState $state
 * @var array $labels filter name => chip label, for what pull rules drop
 */
App::uses('EventIndexFilterCopy', 'Tools');
$filters = EventIndexFilterCopy::filtersOf($state);
$now = time();
$copy = [
    'url' => $state->url([]),
    'api' => (object)EventIndexFilterCopy::apiBody($filters, $now),
];
$servers = [];
if ($isSiteAdmin) {
    $orgUuids = [];
    $refs = EventIndexFilterCopy::orgRefs($filters);
    if ($refs) {
        $ids = array_values(array_filter($refs, 'ctype_digit'));
        $names = array_values(array_diff($refs, $ids));
        $or = [];
        if ($ids) {
            $or['Organisation.id'] = $ids;
        }
        if ($names) {
            $or['LOWER(Organisation.name)'] = array_map('mb_strtolower', $names);
        }
        $orgs = ClassRegistry::init('Organisation')->find('all', [
            'conditions' => ['OR' => $or],
            'fields' => ['Organisation.id', 'Organisation.name', 'Organisation.uuid'],
            'recursive' => -1,
        ]);
        foreach ($orgs as $org) {
            $org = $org['Organisation'];
            $orgUuids[(string)$org['id']] = $org['uuid'];
            foreach ($names as $name) {
                if (mb_strtolower($name) === mb_strtolower($org['name'])) {
                    $orgUuids[$name] = $org['uuid'];
                }
            }
        }
    }
    $tagIds = EventIndexFilterCopy::tagIds($filters);
    $tagNames = $tagIds ? ClassRegistry::init('Tag')->find('list', [
        'conditions' => ['Tag.id' => $tagIds],
        'fields' => ['Tag.id', 'Tag.name'],
    ]) : [];
    $pull = EventIndexFilterCopy::pullRules($filters, $orgUuids, $tagNames, $now);
    $pull['usable'] = EventIndexFilterCopy::hasRules($pull['rules']);
    $pull['rules']['url_params'] = (object)$pull['rules']['url_params'];
    foreach ($pull['dropped'] as &$entry) {
        $entry['label'] = $labels[$entry['key']] ?? $entry['key'];
    }
    unset($entry);
    $copy['pull'] = $pull;

    $servers = ClassRegistry::init('Server')->find('all', [
        'fields' => ['Server.id', 'Server.name', 'Server.url', 'Server.pull'],
        'order' => ['Server.pull' => 'DESC', 'Server.name' => 'ASC'],
        'recursive' => -1,
    ]);
}
$strings = [
    'copiedUrl' => __('Page URL copied'),
    'copiedApi' => __('API request body copied'),
    'pullNote' => __('Fills in a server\'s pull rules, unsaved'),
    'nothingCarries' => __('None of these filters can be a pull rule'),
    'noFilter' => __('Filter the list first'),
    'notCarried' => __('Not carried over as is'),
];
?>
<div class="dropdown ifp-copy" data-ifp-copy-menu data-ifp-copy-strings="<?= h(json_encode($strings, JSON_UNESCAPED_UNICODE)) ?>">
    <button type="button" class="btn btn-sm btn-outline-secondary ifp-btn" data-bs-toggle="dropdown" data-bs-auto-close="outside" aria-expanded="false"
            title="<?= h(__('Copy these filters as a link, an API request or pull rules')) ?>">
        <i class="far fa-copy" aria-hidden="true"></i>
        <span><?= h(__('Copy as…')) ?></span>
        <i class="fas fa-chevron-down ifp-caret" aria-hidden="true"></i>
    </button>
    <div class="dropdown-menu dropdown-menu-end ifp-copy-menu">
        <span hidden data-ifp-swap="copy-as" data-ifp-copy-data="<?= h(json_encode($copy, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)) ?>"></span>
        <div data-ifp-copy-view="main">
            <button type="button" class="dropdown-item ifp-copy-item" data-ifp-copy="url">
                <i class="fas fa-link fa-fw" aria-hidden="true"></i>
                <span class="ifp-copy-text"><span><?= h(__('Page URL')) ?></span><small><?= h(__('This list and its filters, to bookmark or share')) ?></small></span>
            </button>
            <button type="button" class="dropdown-item ifp-copy-item" data-ifp-copy="api">
                <i class="fas fa-code fa-fw" aria-hidden="true"></i>
                <span class="ifp-copy-text"><span><?= h(__('API request body')) ?></span><small><?= h(__('JSON for POST /events/index')) ?></small></span>
            </button>
            <?php if ($isSiteAdmin): ?>
                <hr class="dropdown-divider">
                <button type="button" class="dropdown-item ifp-copy-item" data-ifp-copy-servers>
                    <i class="fas fa-server fa-fw" aria-hidden="true"></i>
                    <span class="ifp-copy-text"><span><?= h(__('Use as pull rules for server…')) ?></span><small data-ifp-copy-pull-note><?= h($strings['pullNote']) ?></small></span>
                    <i class="fas fa-chevron-right ifp-copy-go" aria-hidden="true"></i>
                </button>
            <?php endif; ?>
        </div>
        <?php if ($isSiteAdmin): ?>
            <div data-ifp-copy-view="servers" hidden>
                <div class="ifp-copy-head">
                    <button type="button" class="ifp-back" data-ifp-copy-back title="<?= h(__('Back')) ?>" aria-label="<?= h(__('Back')) ?>"><i class="fas fa-chevron-left" aria-hidden="true"></i></button>
                    <span><?= h(__('Use as pull rules for')) ?></span>
                </div>
                <?php if ($servers): ?>
                    <div class="ifp-copy-servers" data-ifp-copy-count="<?= count($servers) ?>">
                        <?php foreach ($servers as $server): ?>
                            <?php
                            $server = $server['Server'];
                            $host = preg_replace('~^https?://~i', '', rtrim((string)$server['url'], '/'));
                            $name = empty($server['name']) ? $host : $server['name'];
                            ?>
                            <button type="button" class="dropdown-item ifp-copy-item ifp-copy-server" data-ifp-copy-server="<?= (int)$server['id'] ?>" title="<?= h($name . ' · ' . $server['url']) ?>">
                                <i class="fas fa-server fa-fw" aria-hidden="true"></i>
                                <span class="ifp-copy-sname"><?= h($name) ?></span>
                                <small class="ifp-copy-host"><?= $host !== $name ? h($host) : '' ?></small>
                                <?php if (empty($server['pull'])): ?>
                                    <span class="ifp-copy-flag" title="<?= h(__('Pulling is switched off for this server')) ?>"><?= h(__('Pull off')) ?></span>
                                <?php endif; ?>
                            </button>
                        <?php endforeach; ?>
                    </div>
                <?php else: ?>
                    <p class="ifp-copy-empty"><?= h(__('No server is set up yet.')) ?>
                        <a href="<?= h($baseurl . '/servers/index') ?>"><?= h(__('Servers')) ?></a></p>
                <?php endif; ?>
                <div class="ifp-copy-dropped" data-ifp-copy-dropped hidden></div>
            </div>
        <?php endif; ?>
    </div>
</div>

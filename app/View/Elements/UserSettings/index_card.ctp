<?php
/*
 * One setting in the card view of the user settings index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on the
 * events index's card (events-index-cards.css); its own parts are .ust-* in
 * user-settings-index.css, drawn with the table by the UserSettingProfile
 * helper. Its owner is drawn as the users index draws a user.
 *
 * $showUser is false on the Settings tab of a user's page; $userUrl links the
 * owner, %id% its id.
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$setting = $row['UserSetting'] ?? [];
if (empty($setting['id'])) {
    return;
}
$sp = $this->UserSettingProfile;
$id = (int)$setting['id'];
$name = (string)($setting['setting'] ?? '');
$label = $sp->label($name);
$description = $descriptions[$name] ?? '';
$value = $sp->readValue($setting['value'] ?? null);
$user = $row['User'] ?? [];
$org = $user['Organisation'] ?? [];
$modified = (int)($setting['timestamp'] ?? 0);
$states = $sp->states($setting);
$code = $value['kind'] === 'object' || $value['kind'] === 'list' ? $value['copy'] : $value['preview'];
?>
<article class="dk-card ust-card<?= empty($setting['_internal']) ? '' : ' is-internal' ?>" data-user-setting-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-sliders" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?php if ($states !== ''): ?>
            <span class="ust-flags"><?= $states ?></span>
        <?php endif; ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="ust-name">
        <h3 class="dk-title" title="<?= h($label) ?>"><?= h($label) ?></h3>
        <code class="ust-key"><?= h($name) ?></code>
    </div>

    <?php if ($description !== ''): ?>
        <p class="ust-desc" title="<?= h($description) ?>"><?= h($description) ?></p>
    <?php endif; ?>

    <?php if (!empty($showUser) && !empty($user['email'])): ?>
        <div class="dk-org ust-owner<?= empty($user['disabled']) ? '' : ' is-off' ?>">
            <?= $this->UserProfile->avatar($user, 'is-sm') ?>
            <a href="<?= h(str_replace('%id%', (int)$user['id'], $userUrl ?? ($baseurl . '/users/view/%id%'))) ?>" title="<?= h(__('Set for %s', $user['email'])) ?>"><?= h($user['email']) ?></a>
            <?php if (!empty($org['name'])): ?>
                <span class="ust-org"><?= $this->element('genericElementsBS5/Badges/organisation', ['org' => $org, 'orgSize' => 18, 'orgGrade' => false]) ?></span>
            <?php endif; ?>
        </div>
    <?php endif; ?>

    <div class="ust-value is-<?= h($value['kind']) ?>">
        <div class="ust-value-head">
            <span class="ust-kind"><?= h($value['label']) ?></span>
            <?php if ($value['kind'] !== 'empty'): ?>
                <button type="button" class="ust-copy" title="<?= h(__('Copy the value')) ?>" aria-label="<?= h(__('Copy the value')) ?>"
                        data-copy-value="<?= h($value['copy']) ?>"
                        data-copy-msg="<?= h(__('Value copied to clipboard')) ?>"
                        onclick="copyValueToClipboard(this.dataset.copyValue, this.dataset.copyMsg)">
                    <i class="far fa-copy" aria-hidden="true"></i>
                </button>
            <?php endif; ?>
        </div>
        <?php if ($value['kind'] === 'empty'): ?>
            <span class="dk-none"><?= h(__('No value')) ?></span>
        <?php elseif ($value['kind'] === 'bool'): ?>
            <span class="ust-bool<?= $setting['value'] ? ' is-on' : '' ?>"><i class="fas <?= $setting['value'] ? 'fa-toggle-on' : 'fa-toggle-off' ?>" aria-hidden="true"></i><?= h($value['preview']) ?></span>
        <?php else: ?>
            <pre class="ust-code"><?= h($code) ?></pre>
        <?php endif; ?>
    </div>

    <div class="dk-foot">
        <?php if ($modified): ?>
            <span class="ust-when" title="<?= h(__('Last modified on %s', date('Y-m-d H:i', $modified))) ?>"><i class="fa-regular fa-clock" aria-hidden="true"></i><?= h(__('Modified %s', EventCardTool::ago($modified, time()))) ?></span>
        <?php endif; ?>
        <?php if (!empty($setting['_internal'])): ?>
            <span class="ust-mode" title="<?= h(__('MISP writes it as it goes: it is not edited by hand')) ?>"><i class="fas fa-gear" aria-hidden="true"></i><?= h(__('Managed by MISP')) ?></span>
        <?php elseif (empty($setting['_canDelete'])): ?>
            <span class="ust-mode" title="<?= h(__('You may not change it')) ?>"><i class="fas fa-lock" aria-hidden="true"></i><?= h(__('Read only')) ?></span>
        <?php endif; ?>
    </div>
</article>

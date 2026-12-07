<?php
/*
 * An organisation's badge whose hover (or focus) opens its card: name, origin,
 * country and profile, then its id and UUID to copy. The page loads
 * css/org-peek and js/org-peek.
 *
 *   $org      array  id, uuid, name (and what Badges/organisation reads)
 *   $local    bool   a local organisation
 *   $profile  array  'nationality', 'country_code' (ISO 3166-1 alpha-2 or
 *                    null), 'sector', 'type'; each may be empty
 */
$orgId = (int)($org['id'] ?? 0);
$profile = ($profile ?? []) + ['nationality' => '', 'country_code' => null, 'sector' => '', 'type' => ''];
$profileLine = array_filter([(string)$profile['sector'], (string)$profile['type']], 'strlen');
?>
<span class="org-peek-ref" data-org-peek>
    <?= $this->element('genericElementsBS5/Badges/organisation', ['org' => $org]) ?>
    <template>
        <div class="org-peek">
            <div class="org-peek-head">
                <span class="org-peek-tile"><?= $this->EventIndex->orgTile($org, 36) ?></span>
                <div class="min-w-0">
                    <a class="org-peek-name" href="<?= h($baseurl . '/organisations/view/' . $orgId) ?>"><?= h($org['name'] ?? '') ?></a>
                    <div class="org-peek-meta">
                        <span><i class="fas <?= !empty($local) ? 'fa-house' : 'fa-globe' ?>"></i><?= !empty($local) ? __('Local') : __('Remote') ?></span>
                        <?php if ((string)$profile['nationality'] !== ''): ?>
                            <span class="d-inline-flex align-items-center gap-1">
                                <?= empty($profile['country_code']) ? '<i class="fas fa-flag"></i>' : $this->Icon->countryFlag($profile['country_code'], $profile['nationality']) ?>
                                <?= h($profile['nationality']) ?>
                            </span>
                        <?php endif; ?>
                        <?php if (!empty($profileLine)): ?>
                            <span><i class="fas fa-industry"></i><?= h(implode(' · ', $profileLine)) ?></span>
                        <?php endif; ?>
                    </div>
                </div>
            </div>
            <div class="org-peek-id">
                <?= $this->element('genericElementsBS5/Badges/identity_pill', [
                    'id' => $orgId,
                    'uuid' => $org['uuid'] ?? '',
                ]) ?>
            </div>
        </div>
    </template>
</span>

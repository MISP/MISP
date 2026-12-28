<?php
$id = Hash::get($row, $field['data_path']);
if (empty($id) && !empty($row['id'])) {
    $id = $row['id'];
}
$actions  = $field['actions'] ?? [];
$seed     = mt_rand();
$tempboxId = 'TempBox-' . $seed;

$renderIcon = function ($icon) {
    $icon = (string)$icon;
    $isFullClass = strpos($icon, ' ') !== false || strpos($icon, 'misp-icon') !== false;
    $cls = $isFullClass ? $icon : 'fas fa-' . $icon;
    if (strpos($cls, 'fa-') !== false) {
        $cls .= ' fa-fw';
    }
    return '<i class="' . h($cls) . ' me-2"></i>';
};

// Values reach inline handlers as JSON literals: h() alone does not keep them
// inside a JS string. A js action's %id% is one too, so templates leave it unquoted.
$jsArg = function ($value) {
    return json_encode((string)$value, JSON_INVALID_UTF8_SUBSTITUTE);
};
$jsCall = function ($fn, ...$args) use ($jsArg) {
    return 'event.preventDefault(); ' . $fn . '(' . implode(', ', array_map($jsArg, $args)) . ');';
};


if ($field['data_path'] === 'Event.id') {
    $mayModify  = $this->Acl->canModifyEvent($row);
    $canPublish = $this->Acl->canPublishEvent($row);
} elseif ($field['data_path'] === 'Attribute.id') {
    if (!isset($mayModify)){
        $mayModify = $this->Acl->canModifyEvent($row);
    }
} elseif ($field['data_path'] === 'Collection.id' || !empty($data['Collection'])) {
    if (!isset($mayModify)){
        $mayModify = $this->Acl->canModifyCollection($row);
    }
} elseif ($field['data_path'] === 'TagCollection.id') {
    if (!isset($mayModify)){
        $mayModify = $this->Acl->canModifyTagCollection($row);
    }
} elseif ($field['data_path'] === 'SharingGroup.id') {
    if (!isset($mayModify)){
        $mayModify = $row['editable'] ?? false;
    }
} else {
    if (!isset($mayModify)){
        $mayModify = $isSiteAdmin ?? false;
}   }

$canPublish = $canPublish ?? false;
$isSiteAdmin = $isSiteAdmin ?? false;
$me = $me ?? [];
$visible = array_values(array_filter($actions, function ($action) use ($row, $isSiteAdmin, $mayModify, $canPublish, $me) {
    if (!isset($action['requirement'])) {
        return true;
    }
    if (is_callable($action['requirement'])) {
        return (bool)call_user_func($action['requirement'], $row);
    }
    $requirement = $action['requirement'];
    if ($requirement === 'check_edit_rights') {
        return $isSiteAdmin || $mayModify;
    } elseif ($requirement === 'check_publish_rights') {
        return $isSiteAdmin || ($mayModify && $canPublish);
    } elseif ($requirement === 'check_site_admin') {
        return (bool)$isSiteAdmin;
    } elseif ($requirement === 'check_edit_warninglists_rights') {
        return $row['Warninglist']['default'] == 0 && ($me['Role']['perm_warninglist'] || $me['Role']['perm_site_admin']);
    }
    return (bool)$requirement;
}));

/*
 * `disabled`: why the row offers nothing (a string, or a closure of the row
 * giving one or null). A menu left with no action says so the same way.
 */
$disabled = $field['disabled'] ?? null;
if ($disabled instanceof Closure) {
    $disabled = $disabled($row);
}
if (empty($disabled) && !array_filter($visible, function ($action) {
    return $action['type'] !== 'divider';
})) {
    $disabled = __('No action available');
}
?>

<div class="d-inline-flex align-items-center checkbox-actions-wrapper checkbox-index">
    <?php if (!empty($disabled)): ?>
    <span class="row-menu-off" tabindex="0" title="<?= h($disabled) ?>" aria-label="<?= h($disabled) ?>">
        <button class="btn btn-sm p-1 row-menu-toggle" type="button" disabled aria-disabled="true" tabindex="-1">
            <i class="fa-solid fa-ellipsis-vertical fs-5"></i>
        </button>
    </span>
    <?php else: ?>
    <div class="dropdown">
        <button
            class="btn btn-sm p-1 row-menu-toggle"
            type="button"
            data-bs-toggle="dropdown"
            aria-expanded="false">
            <i class="fa-solid fa-ellipsis-vertical fs-5"></i>
        </button>

        <ul class="dropdown-menu dropdown-menu-end">

            <?php foreach ($visible as $action): ?>

                <?php
                $url = $action['url'] ?? '';
                if ($url instanceof Closure) {
                    $url = (string)$url($row);
                }
                // Rows can come from a remote source: an id must stay one path segment
                $url = str_replace('%id%', rawurlencode((string)$id), $url);
                if (!empty($action['url_params_data_paths'])) {
                    foreach ($action['url_params_data_paths'] as $placeholder => $path) {
                        $val = Hash::get($row, $path);
                        $url = str_replace('%' . $placeholder . '%', rawurlencode((string)$val), $url);
                    }
                }
                ?>

                <li>

                    <?php if ($action['type'] === 'navigate'): ?>
                        <?php if (!empty($action['download'])): ?>
                            <a class="dropdown-item" href="<?= h($url) ?>" download="<?= h($title_for_layout) . h($id) . '.json' ?>">
                                <?= $renderIcon($action['icon']) ?>
                                <?= h($action['label']) ?>
                            </a>
                        <?php else: ?>
                            <a class="dropdown-item" href="<?= h($url) ?>">
                                <?= $renderIcon($action['icon']) ?>
                                <?= h($action['label']) ?>
                            </a>
                        <?php endif; ?>
                    <?php elseif ($action['type'] === 'toggle'): ?>
                        <?php
                            $statePath = $action['state_path'];
                            $toggleAction = null;

                            $state = Hash::get($row, $statePath);
                            $label = $state ? $action['label_on'] : $action['label_off'];
                            $iconClass = $state ? $action['icon_on'] : $action['icon_off'];

                            if ($toggleAction === null) {
                                // One endpoint per state rather than a single
                                // toggle endpoint: publish/unpublish, and
                                // whatever action_on/action_off name.
                                $toggleAction = $state
                                    ? ($action['action_on'] ?? 'unpublish')
                                    : ($action['action_off'] ?? 'publish');
                            }
                            $url = str_replace('%action%', $toggleAction, $url);
                        ?>
                        <?php if ($label === "Publish" || $label === "Unpublish"): ?>
                            <a class="dropdown-item" href="<?= h($url) ?>" onclick="<?= h($jsCall('openModal', $url, 'md')) ?>">
                                <?= $renderIcon($iconClass) ?>
                                <?= h($label) ?>
                            </a>
                        <?php else: ?>
                            <?= $this->Form->postLink(
                                $renderIcon($iconClass) . h($label),
                                $url,
                                [
                                    'escape' => false,
                                    'class' => 'dropdown-item'
                                ]
                            ) ?>
                        <?php endif; ?>

                    <?php elseif ($action['type'] === 'modal'): ?>
                        <?php
                        $classes = 'dropdown-item ' . ($action['class'] ?? '');
                        if (!empty($action['size'])) {
                            $onclick = $jsCall('openModal', $url, $action['size']);
                        } elseif (in_array($action['label'], [__('Delete'), __('Soft Delete'), __('Delete permanently'), __('Restore')], true)) {
                            // A confirmation: the class-less 500px medium, see setModalSize().
                            $onclick = $jsCall('openModal', $url, 'md');
                        } else {
                            $onclick = $jsCall('openModal', $url);
                        }
                        ?>
                        <a class="<?= trim($classes) ?>"
                           href="<?= h($url) ?>"
                           onclick="<?= h($onclick) ?>">
                            <?= $renderIcon($action['icon']) ?>
                            <?= h($action['label']) ?>
                        </a>

                    <?php elseif ($action['type'] === 'js'): ?>
                        <?php
                            $onclick = str_replace('%id%', $jsArg($id), $action['onclick']);
                        ?>
                        <a class="<?= trim('dropdown-item ' . ($action['class'] ?? '')) ?>"
                           href="#"
                           onclick="event.preventDefault(); <?= h($onclick) ?>">
                            <?= $renderIcon($action['icon']) ?>
                            <?= h($action['label']) ?>
                        </a>

                    <?php elseif ($action['type'] === 'copy'): ?>
                        <?php
                            $copyValue = Hash::get($row, $action['data_path'] ?? '');
                            $copyMessage = $action['copy_message'] ?? __('Copied to clipboard');
                        ?>
                        <a class="dropdown-item <?= h($action['class'] ?? '') ?>"
                           href="#"
                           onclick="<?= h($jsCall('copyValueToClipboard', $copyValue, $copyMessage)) ?>">
                            <?= $renderIcon($action['icon']) ?>
                            <?= h($action['label']) ?>
                        </a>

                    <?php elseif ($action['type'] === 'postLink'): ?>
                        <?= $this->Form->postLink(
                            $renderIcon($action['icon']) . h($action['label']),
                            $url,
                            [
                                'escape' => false,
                                'class' => trim('dropdown-item ' . ($action['class'] ?? '')),
                            ],
                            $action['confirm'] ?? false
                        ) ?>

                    <?php elseif ($action['type'] === 'intelGraph'): ?>
                        <?php // Run by intel-graph-actions.js on the records items($row) names ?>
                        <?= $this->element('intel_graph_entries', [
                            'items' => $action['items']($row),
                            'itemClass' => trim('dropdown-item ' . ($action['class'] ?? '')),
                            'iconClass' => 'me-2',
                        ]) ?>

                    <?php elseif ($action['type'] === 'divider'): ?>
                        <hr class="dropdown-divider">

                    <?php endif; ?>

                </li>

            <?php endforeach; ?>

        </ul>
    </div>
    <?php endif; ?>

    <span id="<?= $tempboxId ?>" class="d-none"></span>
</div>

<?php
/*
 * One side of the tag and galaxy picker modals: its heading, a line saying
 * where what it holds goes, and the list the picker's script fills
 * ([data-side-count], [data-side-list], [data-side-empty]).
 *
 * Local tags and clusters stay on this instance, except towards the servers
 * set as internal: the line names those to whoever may edit them.
 *
 * Required params:
 *   $side     string  'global' or 'local'
 *   $label    string  heading ("Global Tags")
 *   $empty    string  shown while the side is empty
 *   $tone     string  colour key: 'tag' or 'galaxy'
 * Optional params:
 *   $subject  string  what is being tagged: 'event' (default), 'attribute'
 *                     or 'attributes'
 *   $listGap  bool    space the list's entries (default false)
 */
$subject = $subject ?? 'event';
$isLocal = $side === 'local';

if (!$isLocal) {
    $reach = h([
        'event' => __('Travel with the event to every instance its distribution reaches.'),
        'attribute' => __('Travel with the attribute to every instance its distribution reaches.'),
        'attributes' => __('Travel with each attribute to every instance its distribution reaches.'),
    ][$subject] ?? '');
} else {
    $internal = ClassRegistry::init('Server')->find('list', [
        'conditions' => ['Server.internal' => 1],
        'fields' => ['Server.id', 'Server.name'],
        'order' => ['Server.name'],
        'recursive' => -1,
    ]);
    $mayEdit = $this->Acl->canAccess('servers', 'edit');
    $link = function ($url, $text) use ($tone) {
        return sprintf('<a href="%s" class="text-%s">%s</a>', h($url), h($tone), h($text));
    };
    if (empty($internal)) {
        $reach = h(__('Visible to everyone on this instance. Synchronisation leaves them out.'));
        if ($mayEdit) {
            $reach = __(
                'Visible to everyone on this instance. Synchronisation leaves them out, except towards a server %s.',
                $link($baseurl . '/servers/index', __('set as internal'))
            );
        }
    } elseif (!$mayEdit) {
        $reach = h(__('Visible to everyone on this instance and sent to its internal instances, never to other instances.'));
    } else {
        $names = [];
        foreach (array_slice($internal, 0, 3, true) as $id => $name) {
            $names[] = $link($baseurl . '/servers/edit/' . $id, $name);
        }
        if (count($internal) > 3) {
            $names[] = $link($baseurl . '/servers/index', __('%s more', count($internal) - 3));
        }
        $reach = __n(
            'Visible to everyone on this instance and sent to its internal instance %s, never to other instances.',
            'Visible to everyone on this instance and sent to its internal instances %s, never to other instances.',
            count($internal),
            implode(', ', $names)
        );
    }
}
?>
<div class="pk-side" data-side="<?= h($side) ?>">
    <div class="pk-side-head text-<?= h($tone) ?>">
        <i class="fas <?= $isLocal ? 'fa-user' : 'fa-globe' ?>"></i>
        <?= h($label) ?>
        <span class="pk-side-count" data-side-count></span>
    </div>
    <p class="pk-side-reach"><?= $reach ?></p>
    <div class="d-flex flex-wrap<?= empty($listGap) ? '' : ' gap-2' ?>" data-side-list></div>
    <div class="text-muted small fst-italic" data-side-empty><?= h($empty) ?></div>
</div>

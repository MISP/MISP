<?php
/*
 * The body of the noticelist's Suggested tags card
 * (NoticelistRailCards::tags()): the tags its notices advise, as MISP draws
 * them (TagChip helper, a block per taxonomy), then whether each taxonomy
 * is enabled here. MISP does not add them itself. The rest is
 * noticelist-view.css (.nlt-*).
 *
 *   $card['data']  ['namespaces' => namespace => ['taxonomy' => [id,
 *                   namespace, enabled]|null, 'tags' => name => ['colour',
 *                   'rules', 'written']], 'total']
 */
$data = $card['data'];
$tags = [];
foreach ($data['namespaces'] as $group) {
    foreach ($group['tags'] as $name => $tag) {
        $tags[] = ['name' => $name, 'colour' => $tag['colour'], 'rules' => $tag['rules'], 'written' => $tag['written']];
    }
}
?>
<div class="nlt">
    <?= $this->TagChip->collection($tags, [
        'searchUrl' => '',
        'wideAt' => 99,
        'class' => 'nlt-chips',
        'note' => function ($tag) {
            $rules = $tag['Tag']['rules'] ?? [];
            $note = __n('Suggested by notice %s', 'Suggested by notices %s', count($rules), implode(', ', $rules));
            $written = array_diff($tag['Tag']['written'] ?? [], [$tag['Tag']['name']]);
            if (!empty($written)) {
                $note .= "\n" . __('Written %s in the list', implode(', ', $written));
            }
            if (empty($tag['Tag']['colour'])) {
                $note .= "\n" . __('No such tag on this instance yet');
            }
            return $note;
        },
    ]) ?>
    <ul class="nlt-tax">
        <?php foreach ($data['namespaces'] as $namespace => $group): ?>
            <?php
            $taxonomy = $group['taxonomy'];
            if ($taxonomy === null) {
                $state = ['is-missing', 'fas fa-circle-question', __('Not on this instance'), __('No taxonomy of this namespace is loaded here')];
            } else if (!empty($taxonomy['enabled'])) {
                $state = ['is-on', 'fas fa-power-off', __('Enabled'), __('Its tags can be added')];
            } else {
                $state = ['is-off', 'fas fa-power-off', __('Disabled'), __('Enable the taxonomy to add its tags')];
            }
            ?>
            <li>
                <i class="fas fa-book" aria-hidden="true"></i>
                <?php if ($taxonomy !== null): ?>
                    <a class="nlt-name" href="<?= h($baseurl . '/taxonomies/view/' . (int)$taxonomy['id']) ?>" title="<?= h(__('Open the taxonomy')) ?>"><?= h($namespace) ?></a>
                <?php else: ?>
                    <span class="nlt-name"><?= h($namespace === '' ? __('No taxonomy') : $namespace) ?></span>
                <?php endif; ?>
                <span class="nlt-count"><?= h(__n('%s tag', '%s tags', count($group['tags']), count($group['tags']))) ?></span>
                <span class="nlt-state <?= $state[0] ?>" title="<?= h($state[3]) ?>"><i class="<?= $state[1] ?>" aria-hidden="true"></i><?= h($state[2]) ?></span>
            </li>
        <?php endforeach; ?>
    </ul>
    <p class="rcard-note nlt-note"><i class="fas fa-circle-info" aria-hidden="true"></i><span><?= __('Advice only: MISP does not add these tags itself.') ?></span></p>
</div>

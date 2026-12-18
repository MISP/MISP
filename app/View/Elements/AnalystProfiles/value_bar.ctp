<?php
/**
 * The value under assessment, above the sections: the box that picks it
 * and the three readings this profile gives it. The contributions, the
 * band marks and the lifetime curve in the sections read the same value;
 * every row of the comparison is one click away, in its modal.
 *
 * Trying a value is a GET of this page with `?value=`, so the readings
 * describe the saved profile; an open edit's preview redraws them
 * (value_bar_read.ctp).
 *
 * @var array $profile
 * @var array $bench
 * @var string|null $benched The value the readings are for
 * @var string $open The section on screen, kept across the reload
 */
App::uses('ValueUrlTool', 'Tools/ValueIntelligence');

$detail = $bench['detail'];
$pinned = $bench['comparison_set'];
$axes = $benched !== null && $detail !== null ? $detail['axes'] : null;
$here = $this->Html->url(array('action' => 'view', $profile['id']));
?>
<div class="card ap-vbar">
    <div class="ap-vbar-side">
    <div class="ap-vbar-row">
    <form class="ap-vbar-form" method="get" action="<?= h($here) ?>">
        <input type="hidden" name="section" value="<?= h($open) ?>" data-ap-vbar-section>
        <label class="ifp-query ap-vbar-q">
            <i class="fas fa-flask ifp-q-icon" aria-hidden="true"></i>
            <input type="search" name="value" value="<?= h((string)$benched) ?>"
                   list="ap-vbar-pinned" autocomplete="off" spellcheck="false"
                   aria-label="<?= h(__('Value under assessment')) ?>"
                   placeholder="<?= h(__('Try it on a value: an IP, a domain, a hash')) ?>">
        </label>
        <?php if (!empty($pinned)): ?>
            <datalist id="ap-vbar-pinned">
                <?php foreach ($pinned as $candidate): ?>
                    <option value="<?= h($candidate) ?>"></option>
                <?php endforeach; ?>
            </datalist>
        <?php endif; ?>
        <button type="submit" class="btn btn-sm btn-outline-primary"><?= h(__('Try it')) ?></button>
    </form>
    <?php if (!empty($pinned)): ?>
        <?php // Outside the form: each unpin is a postLink, which brings a form of its own. ?>
        <div class="dropdown ap-vbar-pins">
            <button type="button" class="btn btn-sm btn-outline-secondary dropdown-toggle"
                    data-bs-toggle="dropdown" aria-expanded="false"
                    title="<?= h(__('Your pinned values: open one here, or unpin it.')) ?>"
                    aria-label="<?= h(sprintf(__n('%s pinned value', '%s pinned values',
                        count($pinned)), count($pinned))) ?>">
                <i class="fas fa-thumbtack" aria-hidden="true"></i>
                <span><?= h(count($pinned)) ?></span>
            </button>
            <ul class="dropdown-menu dropdown-menu-end ap-pins">
                <li><h6 class="dropdown-header"><?= h(__('Pinned values')) ?></h6></li>
                <?php foreach ($pinned as $candidate): ?>
                    <?php $isCurrent = $candidate === $benched; ?>
                    <li class="ap-pin<?= $isCurrent ? ' is-current' : '' ?>">
                        <a class="ap-pin-v" data-ap-vbar-try title="<?= h($candidate) ?>"
                           href="<?= $this->Html->url(array('action' => 'view', $profile['id'],
                               '?' => array('value' => $candidate, 'section' => $open))) ?>"<?=
                            $isCurrent ? ' aria-current="true"' : '' ?>><?= h($candidate) ?></a>
                        <?= $this->Form->postLink(
                            __('unpin'),
                            array('action' => 'unpin', ValueUrlTool::encode($candidate)),
                            array('class' => 'ap-pin-x')
                        ) ?>
                    </li>
                <?php endforeach; ?>
            </ul>
        </div>
    <?php endif; ?>
    </div>
    <?php if ($axes !== null): ?>
        <?php
        // What to do with the value tried, under the box that picked it.
        $isPinned = in_array($benched, $pinned, true);
        ?>
        <div class="ap-vbar-acts">
            <a class="ap-vbar-act" data-ap-compare href="<?= h($this->Html->url(array(
                'action' => 'simulate', $profile['id'], '?' => array('value' => $benched)))) ?>"
               title="<?= h(__('This value under another profile and under this one, row by row.')) ?>">
                <i class="fas fa-code-compare" aria-hidden="true"></i><span class="ap-cmp-idle"><?=
                    h(__('Compare this value with another profile')) ?></span><span class="ap-cmp-edit"><?=
                    h(__('Compare your changes on every row')) ?></span>
            </a>
            <?= $this->Form->postLink(
                '<i class="fas fa-thumbtack" aria-hidden="true"></i>'
                    . ($isPinned
                        ? h(__('Pinned')) . ' <b class="ap-vbar-v">' . h($benched) . '</b>'
                        : h(__('Pin'))),
                array('action' => $isPinned ? 'unpin' : 'pin', ValueUrlTool::encode($benched)),
                array(
                    'class' => 'ap-vbar-act' . ($isPinned ? ' is-pinned' : ''),
                    'escape' => false,
                    'title' => $isPinned
                        ? sprintf(__('%s is pinned: tried on every profile you open. Click to unpin it.'), $benched)
                        : __('A pinned value is tried on every profile you open.'),
                )
            ) ?>
        </div>
    <?php endif; ?>
    </div>
    <?php if ($axes !== null): ?>
        <?= $this->element('AnalystProfiles/value_bar_read', array(
            'bench' => $bench,
            'benched' => $benched,
        )) ?>
    <?php endif; ?>
</div>

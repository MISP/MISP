<?php
/*
 * A record's description at the head of its General card: the card's label
 * row, the text in a reading column folded past $lines lines, and a margin
 * with its length, source, numbered references and actions.
 *
 * Required params:
 *   $text      string  the description, as stored
 *   $label     string  the record's kind, e.g. "Cluster"
 *   $icon      string  icon classes, colour class included
 *
 * Optional params:
 *   $iconStyle string  inline style for the icon
 *   $end       string  HTML for the right end of the label row (pills)
 *   $tint      string  CSS colour of the margin rule and the reference
 *                      numbers (default var(--bs-primary))
 *   $selfUuid  string  links to this uuid are drawn as the name in bold
 *   $source    array   authors (string), url (string), name (string, a
 *                      source that is not a URL)
 *   $editUrl   string  shows Edit, opening this URL in a modal
 *   $lines     int     fold height (default 9)
 *   $class     string  extra classes on the block
 */
App::uses('DescriptionText', 'Tools');

$parsed = $this->DescriptionText->parse($text ?? '', $selfUuid ?? null);
$paragraphs = $parsed['paragraphs'];
$references = $parsed['references'];
$domId = 'dt-' . substr(md5(uniqid('', true)), 0, 8);
$tint = $tint ?? 'var(--bs-primary)';
$end = $end ?? '';

$stats = [__n('%s word', '%s words', $parsed['words'], '<b>' . $parsed['words'] . '</b>')];
$foldStats = [__n('%s word', '%s words', $parsed['words'], $parsed['words'])];
if (count($paragraphs) > 1) {
    array_unshift($foldStats, __n('%s paragraph', '%s paragraphs', count($paragraphs), count($paragraphs)));
    $stats[] = __n('%s paragraph', '%s paragraphs', count($paragraphs), '<b>' . count($paragraphs) . '</b>');
}

$sourceHtml = '';
if (!empty($source)) {
    $authors = trim((string)($source['authors'] ?? ''));
    $url = trim((string)($source['url'] ?? ''));
    $name = trim((string)($source['name'] ?? ''));
    $host = $url !== '' ? (parse_url($url, PHP_URL_HOST) ?: $url) : '';
    $link = function ($label) use ($url) {
        return sprintf(
            '<a href="%s" target="_blank" rel="noopener noreferrer" title="%s">%s</a>',
            h($url),
            h($url),
            h($label)
        );
    };
    if ($authors !== '') {
        $by = $url !== '' ? $link($authors) : h($authors);
        $where = $url !== '' ? h($host) : h($name);
        $sourceHtml = $where !== '' ? __('From %s · %s', $by, $where) : __('From %s', $by);
    } elseif ($url !== '') {
        $sourceHtml = __('From %s', $link($host));
    } elseif ($name !== '') {
        $sourceHtml = __('From %s', h($name));
    }
}

$renderSegments = function (array $segments) use ($domId, $baseurl) {
    $html = '';
    $pending = [];
    $flush = function () use (&$pending, &$html, $domId) {
        if (empty($pending)) {
            return;
        }
        $links = [];
        foreach (DescriptionText::citeRuns($pending) as $run) {
            $links[] = sprintf(
                '<a href="#%s-r%d" data-ref="%d" data-ref-last="%d">%s</a>',
                $domId,
                $run[0],
                $run[0],
                end($run),
                count($run) === 2 ? $run[0] . '–' . $run[1] : $run[0]
            );
        }
        $html .= '<sup class="dt-cite">' . implode(',', $links) . '</sup>';
        $pending = [];
    };
    foreach ($segments as $segment) {
        if ($segment['type'] === 'cite') {
            $pending[] = $segment['n'];
            continue;
        }
        $flush();
        switch ($segment['type']) {
            case 'self':
                $html .= '<span class="dt-self">' . h($segment['text']) . '</span>';
                break;
            case 'cluster':
                $cluster = $segment['cluster'];
                $palette = $this->GalaxyColour->palette($cluster['galaxy']);
                $html .= sprintf(
                    '<a class="dt-cluster" href="%s" style="background-color:%s;color:%s;border-color:%s;" title="%s">'
                    . '<i class="%s"></i>%s</a>',
                    h($baseurl . '/galaxy_clusters/view/' . $cluster['id']),
                    h($palette['badgeBg']),
                    h($palette['badgeText']),
                    h($palette['badgeBorder']),
                    h(__('Cluster #%s · %s', $cluster['id'], $cluster['galaxy'])),
                    h(empty($cluster['icon']) ? 'fas fa-diagram-project' : $this->FontAwesome->getClass($cluster['icon'])),
                    h($cluster['value'])
                );
                break;
            case 'link':
                $html .= sprintf(
                    '<a class="dt-ext" href="%s" target="_blank" rel="noopener noreferrer">%s</a>',
                    h($segment['url']),
                    h($segment['text'])
                );
                break;
            default:
                $html .= nl2br(h($segment['text']), false);
        }
    }
    $flush();
    return $html;
};
?>
<div class="dt<?= empty($class) ? '' : ' ' . h($class) ?>" style="--dt-tint:<?= h($tint) ?>;">
    <div class="d-flex align-items-center justify-content-between flex-wrap gap-2 mb-1">
        <span class="text-body-secondary text-uppercase fw-bold" style="font-size:.7rem;">
            <i class="<?= h($icon ?? '') ?> me-1"<?= empty($iconStyle) ? '' : ' style="' . h($iconStyle) . '"' ?>></i><?= h($label ?? '') ?>
            <?php if (empty($paragraphs)): ?>
                <span class="dt-none">· <?= __('No description') ?></span>
            <?php endif; ?>
        </span>
        <?php if ($end !== ''): ?>
            <span class="d-flex flex-wrap align-items-center gap-1"><?= $end ?></span>
        <?php endif; ?>
    </div>
    <?php if (!empty($paragraphs)): ?>
        <div class="dt-grid">
            <div class="dt-text">
                <div class="dt-clamp" style="--dt-lines:<?= (int)($lines ?? 9) ?>;">
                    <?php foreach ($paragraphs as $segments): ?>
                        <p class="dt-p"><?= $renderSegments($segments) ?></p>
                    <?php endforeach; ?>
                </div>
                <div class="dt-toggle">
                    <button type="button" class="dt-more" aria-expanded="false" hidden
                            data-more="<?= h(__('Read more')) ?>" data-less="<?= h(__('Show less')) ?>">
                        <span class="dt-more-label"><?= __('Read more') ?></span>
                        <span class="dt-more-dim">· <?= h(implode(' · ', $foldStats)) ?></span>
                    </button>
                </div>
            </div>
            <aside class="dt-margin">
                <div>
                    <span class="dt-margin-label"><?= __('This text') ?></span>
                    <div class="dt-stat"><?= implode(' · ', $stats) ?></div>
                    <?php if ($sourceHtml !== ''): ?>
                        <div class="dt-stat"><?= $sourceHtml ?></div>
                    <?php endif; ?>
                </div>
                <?php if (!empty($references)): ?>
                    <div>
                        <span class="dt-margin-label"><?= __('References') ?></span>
                        <ol class="dt-refs">
                            <?php foreach ($references as $i => $reference): ?>
                                <li class="dt-ref" id="<?= $domId ?>-r<?= $i + 1 ?>" data-ref="<?= $i + 1 ?>">
                                    <span class="dt-n"><?= $i + 1 ?></span>
                                    <a href="<?= h($reference['url']) ?>" target="_blank" rel="noopener noreferrer"
                                       title="<?= h($reference['title']) ?>"><?= h($reference['title']) ?></a>
                                </li>
                            <?php endforeach; ?>
                        </ol>
                    </div>
                <?php endif; ?>
                <div class="dt-acts">
                    <button type="button" class="dt-btn dt-copy"
                            data-copy-value="<?= h($parsed['plain']) ?>"
                            data-copy-msg="<?= h(__('Description copied to clipboard')) ?>">
                        <i class="fas fa-copy"></i><?= __('Copy') ?>
                    </button>
                    <?php if (!empty($editUrl)): ?>
                        <button type="button" class="dt-btn" data-dt-edit="<?= h($editUrl) ?>">
                            <i class="fas fa-pen"></i><?= __('Edit') ?>
                        </button>
                    <?php endif; ?>
                </div>
            </aside>
        </div>
    <?php endif; ?>
</div>

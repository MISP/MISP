<?php
/*
 * The JSON tab: every element of the cluster as the document it expands to,
 * one line per row with its number, each object and array folding on its
 * opening line. The panel fills the screen under the tab strip and scrolls
 * on its own (galaxy-cluster-view.js).
 */
$document = $elementsJson ?? [];
$valueCount = count($data['GalaxyElement'] ?? []);
$palette = $this->GalaxyColour->palette($data['Galaxy']['name'] ?? $data['Galaxy']['type'] ?? '');
$flags = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;

$isList = function (array $array) {
    return $array === [] || array_keys($array) === range(0, count($array) - 1);
};
$scalar = function ($value) use ($flags) {
    if (is_string($value)) {
        $text = h(json_encode($value, $flags));
        if (preg_match('#^https?://\S+$#i', $value)) {
            return '<a class="gcj-s gcj-url" href="' . h($value) . '" target="_blank" rel="noreferrer noopener">' . $text . '</a>';
        }
        return '<span class="gcj-s">' . $text . '</span>';
    }
    if (is_bool($value) || $value === null) {
        return '<span class="gcj-b">' . json_encode($value) . '</span>';
    }
    return '<span class="gcj-n">' . h(json_encode($value)) . '</span>';
};

$line = 0;
$render = function ($key, $value, $depth, $last) use (&$render, &$line, $isList, $scalar, $flags) {
    $keyHtml = $key === null ? ''
        : '<span class="gcj-k">' . h(json_encode((string)$key, $flags)) . '</span><span class="gcj-p">: </span>';
    $comma = $last ? '' : '<span class="gcj-p">,</span>';
    if (!is_array($value)) {
        return '<div class="gcj-l" data-n="' . (++$line) . '" style="--d:' . $depth . '">' . $keyHtml . $scalar($value) . $comma . '</div>';
    }
    $list = $isList($value);
    list($open, $close) = $list ? ['[', ']'] : ['{', '}'];
    if (empty($value)) {
        return '<div class="gcj-l" data-n="' . (++$line) . '" style="--d:' . $depth . '">' . $keyHtml
            . '<span class="gcj-p">' . $open . $close . '</span>' . $comma . '</div>';
    }
    $count = count($value);
    // Folded, a list of plain values previews its first ones; the rest is counted
    $preview = [];
    if ($list && count(array_filter($value, 'is_array')) === 0) {
        $length = 0;
        foreach ($value as $item) {
            $length += mb_strlen(json_encode($item, $flags)) + 2;
            if (!empty($preview) && $length > 72) {
                break;
            }
            $preview[] = $scalar($item);
        }
    }
    $rest = $count - count($preview);
    if (!empty($preview)) {
        $summary = ' ' . implode('<span class="gcj-p">, </span>', $preview)
            . ($rest > 0 ? '<span class="gcj-p">, </span><button type="button" class="gcj-sum-b" data-gcj-tog>' . h(__('+%s', number_format($rest))) . '</button> ' : ' ');
    } else {
        $summary = '<button type="button" class="gcj-sum-b" data-gcj-tog>' . h($list
            ? __n('%s item', '%s items', $count, number_format($count))
            : __n('%s key', '%s keys', $count, number_format($count))) . '</button>';
    }
    $toggle = $depth === 0 ? ''
        : '<button type="button" class="gcj-tog" data-gcj-tog aria-expanded="true" aria-label="' . h(__('Fold')) . '"><i class="fas fa-chevron-down" aria-hidden="true"></i></button>';
    $html = '<div class="gcj-node" style="--d:' . $depth . '">'
        . '<div class="gcj-l gcj-open" data-n="' . (++$line) . '">'
        . $toggle
        . $keyHtml . '<span class="gcj-p">' . $open . '</span>'
        . '<span class="gcj-sum">' . $summary
        . '<span class="gcj-p">' . $close . '</span>' . $comma . '</span>'
        . '</div><div class="gcj-kids">';
    $i = 0;
    foreach ($value as $childKey => $child) {
        $html .= $render($list ? null : $childKey, $child, $depth + 1, ++$i === $count);
    }
    return $html . '</div><div class="gcj-l gcj-close" data-n="' . (++$line) . '"><span class="gcj-p">' . $close . '</span>' . $comma . '</div></div>';
};
$code = empty($document) ? '' : $render(null, $document, 0, true);
$pretty = json_encode(empty($document) ? new stdClass() : $document, JSON_PRETTY_PRINT | $flags);
$fileName = 'galaxy-cluster-' . ($data['uuid'] ?? $data['id']) . '-elements.json';
?>
<div class="card shadow-sm mb-3 gcj-card" data-gcj>
    <div class="gcj-head p-3 border-bottom">
        <div class="gcj-tile rounded-2" style="background:<?= h($palette['tintBg']) ?>;color:<?= h($palette['tintIcon']) ?>;">
            <i class="fas fa-code" aria-hidden="true"></i>
        </div>
        <div class="gcj-title">
            <div class="fw-bold lh-1"><?= __('Elements as JSON') ?></div>
            <div class="small text-body-secondary mt-1">
                <?= h(__n('%s value', '%s values', $valueCount, number_format($valueCount))) ?>
                &middot;
                <?= h(__n('%s key', '%s keys', count($document), number_format(count($document)))) ?>
                &middot;
                <?= h(__n('%s line', '%s lines', $line, number_format($line))) ?>
            </div>
        </div>
        <?php if ($code !== ''): ?>
            <div class="gcj-tools">
                <button type="button" class="btn btn-sm btn-outline-secondary" data-gcj-fold="1" title="<?= h(__('Fold every value under its key')) ?>">
                    <i class="fas fa-down-left-and-up-right-to-center" aria-hidden="true"></i><span><?= __('Fold') ?></span>
                </button>
                <button type="button" class="btn btn-sm btn-outline-secondary" data-gcj-fold="0" title="<?= h(__('Unfold everything')) ?>">
                    <i class="fas fa-up-right-and-down-left-from-center" aria-hidden="true"></i><span><?= __('Unfold') ?></span>
                </button>
                <button type="button" class="btn btn-sm btn-outline-secondary active" data-gcj-wrap aria-pressed="true" title="<?= h(__('Wrap long lines')) ?>">
                    <i class="fas fa-paragraph" aria-hidden="true"></i><span><?= __('Wrap') ?></span>
                </button>
                <button type="button" class="btn btn-sm btn-outline-secondary" data-gcj-copy data-done="<?= h(__('JSON copied to clipboard')) ?>" title="<?= h(__('Copy the document')) ?>">
                    <i class="fas fa-copy" aria-hidden="true"></i><span><?= __('Copy') ?></span>
                </button>
                <button type="button" class="btn btn-sm btn-outline-secondary" data-gcj-download="<?= h($fileName) ?>" title="<?= h(__('Save the document as a file')) ?>">
                    <i class="fas fa-download" aria-hidden="true"></i><span><?= __('Download') ?></span>
                </button>
            </div>
        <?php endif; ?>
    </div>
    <?php if ($code === ''): ?>
        <div class="gcj-empty">
            <i class="fas fa-code" aria-hidden="true"></i>
            <span><?= __('This cluster has no element.') ?></span>
        </div>
    <?php else: ?>
        <div class="gcj-code is-wrapped" data-gcj-code style="--gut:<?= max(2, strlen((string)$line)) + 1 ?>ch"><?= $code ?></div>
        <script type="application/json" data-gcj-raw><?= json_encode($pretty, JSON_HEX_TAG | JSON_HEX_AMP) ?></script>
    <?php endif; ?>
</div>

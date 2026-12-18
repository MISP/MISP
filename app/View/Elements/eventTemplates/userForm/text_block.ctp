<?php
    $content = isset($element['content']) ? (string)$element['content'] : '';
?>
<div class="et-note">
    <i class="fas fa-circle-info et-note-icon" aria-hidden="true"></i>
    <div class="et-note-text"><?= $this->EventTemplateMarkdown->render($content) ?></div>
</div>

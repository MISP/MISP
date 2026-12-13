<?php
$random = 'r-' . mt_rand();
$markdown = Hash::get($data, $field['path']);
echo $this->element('genericElements/assetLoader', [
    'js' => [
        'markdown-it',
        'mermaid',
    ],
]);
$invalidMarkdown = substr_count($markdown, PHP_EOL) <= 2;
?>

<div class="markdown <?= $random ?>">
    <?php if ($invalidMarkdown) : ?>
        <pre id="raw"><?= h($markdown) ?></pre>
    <?php endif; ?>
</div>

<?php if (!$invalidMarkdown) : ?>
    <script>
        $(function() {
            var originalRaw = <?= json_encode(is_array($markdown) ? $markdown : array($markdown), JSON_HEX_TAG); ?>[0];
            md = window.markdownit('default');
            md.disable(['link', 'image'])
            md.renderer.rules.table_open = function() {
                return '<table class="table table-striped">\n';
            };
            const fenceBackup = md.renderer.rules.fence.bind(md.renderer.rules)
            // https://github.com/tylingsoft/markdown-it-mermaid/blob/master/src/index.js
            md.renderer.rules.fence = function(tokens, idx, options, env, slf) {
                const token = tokens[idx]
                const code = token.content.trim()
                if (token.info === 'mermaid') {
                    return renderMermaid(code)
                }
                const firstLine = code.split(/\n/)[0].trim()
                if (firstLine === 'gantt' || firstLine === 'sequenceDiagram' || firstLine.match(/^graph (?:TB|BT|RL|LR|TD);?$/)) {
                    return renderMermaid(code)
                }
                return fenceBackup(tokens, idx, options, env, slf)
            }
            var mermaidTheme = 'neutral'
            mermaid.initialize({
                startOnLoad: false,
                theme: mermaidTheme,
                suppressErrorRendering: true,
            })
            var $md = $('.markdown.<?= $random ?>')
            $md.html(md.render(originalRaw))
        })

        function renderMermaid(code) {
            var id = 'm-' + Math.random().toString().split('.')[1]
            setTimeout(async function() {
                var $out
                try {
                    var graphId = 'mermaid-graph' + id
                    var result = await mermaid.render(graphId, code)
                    $out = $('<div class="mermaid">').html(result.svg)
                } catch (err) {
                    var message = err.message ? err.message : err.str
                    $out = $('<pre>').text('mermaid error:\n' + message)
                }
                $('#' + id).empty().append($out)
            }, 1)
            return '<div id="' + id + '"></div>'
        }
    </script>
<?php endif; ?>

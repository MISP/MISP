<?= $this->element('genericElementsBS5/Forms/modal_header', [
    'accent' => 'galaxy',
    'eyebrow' => __('Galaxy Cluster Elements'),
    'title' => __('Convert JSON into elements'),
    'titleIcon' => 'fas fa-code',
    'icon' => 'misp-icon misp-icon-galaxy misp-simple',
]) ?>

<!-- ── BODY ─────────────────────────────────────────────────── -->
<div class="p-4">

    <div class="alert alert-warning d-flex gap-2 py-2">
        <i class="fas fa-triangle-exclamation mt-1"></i>
        <div class="small">
            <?= __('The provided JSON is flattened into key/value elements and <u>added</u> to the current elements of this cluster.') ?>
        </div>
    </div>

    <div class="mb-3">
        <?= $this->element('genericElementsBS5/Forms/json_field', [
            'field' => false,
            'accent' => 'galaxy',
            'label' => __('JSON'),
            'shape' => 'object',
            'required' => true,
            'id' => 'flattenJsonData',
            'rows' => 12,
            'minHeight' => '240px',
            'placeholder' => "{\n    \"synonyms\": [\"…\"],\n    \"refs\": [\"https://…\"]\n}",
            'hint' => __('Every leaf of the document becomes one key/value element.'),
        ]) ?>
    </div>

    <div class="d-flex justify-content-end gap-3">
        <button type="button" class="btn btn-outline-secondary" data-bs-dismiss="modal">
            <?= __('Cancel') ?>
        </button>
        <button type="button" id="flattenJsonSubmit" class="btn btn-galaxy text-light"
                data-url="<?= h($baseurl . '/galaxy_elements/flattenJson/' . h($clusterId)) ?>">
            <i class="fas fa-check me-1"></i> <?= __('Convert') ?>
        </button>
    </div>

</div>

<script>
(function () {
    var btn = document.getElementById('flattenJsonSubmit');
    var field = document.getElementById('flattenJsonData');
    if (!btn) return;

    var msgFail = <?= json_encode(__('Could not convert JSON.')) ?>;
    var msgErr  = <?= json_encode(__('Request failed — please try again.')) ?>;

    btn.addEventListener('click', async function () {
        /* The box has already said what is wrong with the document, and
           nothing leaves until it parses. */
        var api = field.jsonField;
        if (api && !api.check()) { field.focus(); return; }
        var json = field.value.trim();
        btn.disabled = true;
        try {
            var body = 'data[GalaxyElement][jsonData]=' + encodeURIComponent(json);
            var r = await fetch(btn.dataset.url, {
                method: 'POST',
                headers: {
                    'X-Requested-With': 'XMLHttpRequest',
                    'Accept': 'application/json',
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'X-CSRF-Token': getCsrfToken(),
                },
                body: body,
            });
            var data = await r.json();
            if (data.saved) {
                var modalEl = document.getElementById('mainModal');
                if (modalEl) {
                    var m = bootstrap.Modal.getInstance(modalEl);
                    if (m) { m.hide(); }
                }
                showToast(data.message || data.success || 'Elements updated.', 'success');
                // An elements index on the page reloads in place; the cluster
                // view draws them in several places and reloads whole.
                var container = document.querySelector('.ajax-tab-content[data-url*="galaxy_elements/index"]');
                if (!container || !container.dataset.url) {
                    window.location.reload();
                    return;
                }
                fetch(container.dataset.url, { headers: { 'X-Requested-With': 'XMLHttpRequest' } })
                    .then(function (res) { return res.text(); })
                    .then(function (html) {
                        container.innerHTML = html;
                        container.querySelectorAll('script').forEach(function (o) {
                            var s = document.createElement('script');
                            if (o.src) { s.src = o.src; } else { s.textContent = o.textContent; }
                            document.head.appendChild(s);
                            document.head.removeChild(s);
                        });
                    });
            } else {
                showToast(data.errors || data.message || msgFail, 'danger');
                btn.disabled = false;
            }
        } catch (_e) {
            showToast(msgErr, 'danger');
            btn.disabled = false;
        }
    });
})();
</script>

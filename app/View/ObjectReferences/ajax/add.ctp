<?php
/*
 * GET /objectReferences/add/{objectId}: one relationship from this object,
 * composed as on the object form's Relationships step.
 */
$objectId = (int)$object['Object']['id'];
$eventId = (int)$object['Event']['id'];
$config = [
    'addUrl' => $baseurl . '/objectReferences/add/' . $objectId,
    'targetsUrl' => $baseurl . '/objectReferences/targets/' . $eventId,
    'selfUuid' => $object['Object']['uuid'],
    'messages' => [
        'failed' => __('The relationship could not be added.'),
        'request' => __('Request failed — please try again.'),
        'saved' => __('Relationship added.'),
    ],
];
?>
<form id="objRefAddForm" novalidate>
<?= $this->element('genericElementsBS5/Forms/modal_header', [
    'accent' => 'object',
    'eyebrow' => __('%s · object #%s', $object['Object']['name'], $objectId),
    'title' => __('Add a relationship'),
    'titleIcon' => 'fas fa-link',
    'description' => __('Point this object at another object or attribute.'),
    'icon' => 'fas fa-diagram-project',
]) ?>

<div class="container-fluid px-4 py-4">
    <?= $this->element('Objects/relationship_composer', [
        'idPrefix' => 'objRefAdd',
        'source' => $object['Object']['name'],
    ]) ?>

    <?= $this->element('genericElementsBS5/Forms/modal_footer', [
        'accent' => 'object',
        'submit' => [
            'label' => __('Add relationship'),
            'icon' => 'fas fa-link',
            'id' => 'objRefAddSubmit',
        ],
    ]) ?>
</div>
</form>

<script type="application/json" id="objRefAddConfig"><?= json_encode(
    $config, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP
) ?></script>
<script>
(function () {
    var form = document.getElementById('objRefAddForm');
    var cfg = JSON.parse(
        document.getElementById('objRefAddConfig').textContent
    );
    var submitBtn = document.getElementById('objRefAddSubmit');
    var root = form.querySelector('[data-rel-composer]');
    var composer = initRelationshipComposer(root, {
        targetsUrl: cfg.targetsUrl,
        selfUuid: cfg.selfUuid,
        onChange: sync,
        onError: function (message) { showToast(message, 'danger'); }
    });

    function sync() {
        if (!composer) { return; }
        var picked = composer.value();
        submitBtn.disabled = !(picked.type && picked.uuid);
    }

    submitBtn.disabled = true;
    composer.load();

    form.addEventListener('submit', function (e) {
        e.preventDefault();
        var picked = composer.value();
        if (submitBtn.disabled || !picked.type || !picked.uuid) { return; }
        submitBtn.disabled = true;
        var body = new URLSearchParams();
        body.set('data[ObjectReference][referenced_uuid]', picked.uuid);
        body.set('data[ObjectReference][relationship_type]', picked.type);
        body.set('data[ObjectReference][comment]', picked.comment);
        fetch(cfg.addUrl, {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded',
                'X-Requested-With': 'XMLHttpRequest',
                'X-CSRF-Token': getCsrfToken()
            },
            body: body.toString()
        })
            .then(function (r) { return r.ok ? r.json() : { saved: false }; })
            .then(function (res) {
                if (!res || !res.saved) {
                    showToast(
                        (res && res.errors) || cfg.messages.failed,
                        'danger'
                    );
                    sync();
                    return;
                }
                var modalEl = document.getElementById('mainModal');
                bootstrap.Modal.getInstance(modalEl).hide();
                showToast(cfg.messages.saved, 'success');
                reloadEventViewIndexTab();
            })
            .catch(function () {
                showToast(cfg.messages.request, 'danger');
                sync();
            });
    });
}());
</script>

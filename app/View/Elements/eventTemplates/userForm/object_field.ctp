<?php
    $id = isset($element['id']) ? (string)$element['id'] : '';
    $label = isset($element['label']) ? (string)$element['label'] : $id;
    $help = isset($element['help']) ? (string)$element['help'] : '';
    $mandatory = !empty($element['mandatory']);
    $repeatable = !empty($element['repeatable']);
    $spec = isset($objectRelationSpecs[$id]) ? $objectRelationSpecs[$id] : null;
    $objectName = (string)($element['object_template']['name'] ?? '');
    $missing = empty($spec) || !empty($spec['missing']);

    $domBase = 'et-in-' . preg_replace('/[^A-Za-z0-9_-]/', '-', $id);
    $relations = $missing ? [] : $spec['relations'];
    $req = !$missing && isset($spec['requirements']) && is_array($spec['requirements']) ? $spec['requirements'] : [];
    $required = isset($req['required']) && is_array($req['required']) ? $req['required'] : [];
    $requiredOneOf = isset($req['requiredOneOf']) && is_array($req['requiredOneOf']) ? $req['requiredOneOf'] : [];

    // What the reporter reads for a relation: the creator's label, or the
    // object template's relation name made readable.
    $relLabels = [];
    foreach ($relations as $rel) {
        $relLabels[$rel['object_relation']] = !empty($rel['label'])
            ? (string)$rel['label']
            : Inflector::humanize(str_replace('-', '_', $rel['object_relation']));
    }
    $named = function (array $names) use ($relLabels) {
        return array_map(function ($n) use ($relLabels) {
            return $relLabels[$n] ?? $n;
        }, $names);
    };
    $longNames = ['text', 'notes', 'description', 'comment', 'summary'];
    $dateTypes = ['datetime', 'date-of-birth', 'passport-expiration', 'issue-date-of-the-visa'];

    $entry = function ($n) use ($id, $domBase, $relations, $relLabels, $required, $longNames, $dateTypes, $repeatable, $objectName, $spec, $label) {
        ob_start();
        ?>
        <div class="et-entry et-object-entry">
            <div class="et-object-bar">
                <?= $this->element('Objects/meta_category', ['meta' => $spec['meta_category'] ?? '']) ?>
                <span class="et-object-name"><?= h($objectName !== '' ? $objectName : $label) ?></span>
                <?php if ($repeatable): ?><span class="et-object-n" data-et-entry-n></span><?php endif; ?>
                <span class="et-object-filled-indicator" data-et-filled-state="empty"><?= __('empty') ?></span>
                <?php if ($repeatable): ?>
                    <button type="button" class="btn btn-sm btn-outline-danger ms-auto et-remove-entry"
                            style="display:none;" title="<?= __('Remove this object') ?>">
                        <i class="fas fa-xmark me-1"></i><?= __('Remove') ?>
                    </button>
                <?php endif; ?>
            </div>
            <div class="et-object-fields">
                <?php foreach ($relations as $rel): ?>
                    <?php
                    $relation = $rel['object_relation'];
                    $relType = $rel['type'];
                    $controlId = $domBase . '-' . preg_replace('/[^A-Za-z0-9_-]/', '-', $relation) . '-' . $n;
                    $isLong = $relType === 'comment' || ($relType === 'text' && in_array($relation, $longNames, true));
                    $isFile = in_array($relType, ['attachment', 'malware-sample'], true);
                    $relHelp = !empty($rel['help']) ? (string)$rel['help'] : (string)($rel['description'] ?? '');
                    ?>
                    <div class="et-relation<?= $isLong ? ' is-wide' : '' ?>">
                        <?= $this->element('eventTemplates/userForm/field_head', [
                            'label' => $relLabels[$relation],
                            'accent' => 'object',
                            'required' => !empty($rel['mandatory']) || in_array($relation, $required, true),
                            'for' => $controlId . (in_array($relType, $dateTypes, true) ? 'Display' : ''),
                            'kind' => $relType,
                            'kindTitle' => __('Object attribute %s (%s)', $relation, $relType),
                            'help' => $relHelp,
                        ]) ?>
                        <?php if ($isFile): ?>
                            <?= $this->element('eventTemplates/userForm/file_input', [
                                'id' => $controlId,
                                'path' => $id . '.' . $relation,
                                'multiple' => !empty($rel['multiple']),
                                'accent' => 'object',
                            ]) ?>
                        <?php else: ?>
                            <?= $this->element('eventTemplates/userForm/value_input', [
                                'type' => $relType,
                                'path' => $id . '.' . $relation,
                                'id' => $controlId,
                                'accent' => 'object',
                                'choices' => $rel['values_list'] ?? [],
                                'suggest' => $rel['sane_default'] ?? [],
                                'long' => $isLong,
                            ]) ?>
                        <?php endif; ?>
                    </div>
                <?php endforeach; ?>
            </div>
        </div>
        <?php
        return ob_get_clean();
    };
?>
<div class="et-field et-object-field"
     data-et-element-id="<?= h($id) ?>"
     data-et-element-type="object_field"
     data-et-label="<?= h($label) ?>"
     data-et-mandatory="<?= $mandatory ? '1' : '0' ?>"
     data-et-repeatable="<?= $repeatable ? '1' : '0' ?>">
    <div class="et-object-head">
        <?= $this->element('eventTemplates/userForm/field_head', [
            'label' => $label,
            'accent' => 'object',
            'required' => $mandatory,
            'kind' => $missing ? $objectName : $objectName . ' · v' . (int)$spec['found_version'],
            'kindIcon' => 'misp-icon misp-icon-object misp-simple',
            'kindTitle' => $missing ? null : __('Creates a %s object', $objectName),
            'help' => $help,
        ]) ?>
        <?php if (!empty($required) || !empty($requiredOneOf)): ?>
            <div class="et-object-needs">
                <i class="fas fa-list-check" aria-hidden="true"></i>
                <span>
                    <?php if (!empty($required)): ?>
                        <?= __('Needs %s.', h(implode(', ', $named($required)))) ?>
                    <?php endif; ?>
                    <?php if (!empty($requiredOneOf)): ?>
                        <?= __('Needs at least one of %s.', h(implode(', ', $named($requiredOneOf)))) ?>
                    <?php endif; ?>
                </span>
            </div>
        <?php endif; ?>
    </div>

    <?php if ($missing): ?>
        <div class="alert alert-danger mb-0 small">
            <?= __('Referenced object template is not installed on this instance (uuid %s at pinned version %s).',
                !empty($spec['uuid']) ? h($spec['uuid']) : '?',
                !empty($spec['minimum_version']) ? (int)$spec['minimum_version'] : '?'
            ) ?>
        </div>
    <?php else: ?>
        <div class="et-entries">
            <?= $entry(0) ?>
        </div>
        <?php if ($repeatable): ?>
            <template class="et-entry-blank"><?= $entry('__N__') ?></template>
            <div class="et-object-foot">
                <button type="button" class="btn btn-sm btn-outline-secondary et-add-entry">
                    <i class="fas fa-plus me-1"></i><?= __('Add another %s', h($objectName !== '' ? $objectName : __('object'))) ?>
                </button>
            </div>
        <?php endif; ?>
    <?php endif; ?>
</div>

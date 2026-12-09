/*
 * An attribute's value, category or type changed in place, in the event
 * view's Attributes and Objects tabs (Fields/attribute_value, Badges/category
 * and Badges/type given `edit`). attributes/fieldOptions gives what an editor
 * starts from, the values a select allows or the uncut value, and refuses what
 * the edit form locks; attributes/editField saves.
 * A new value or type can change how the row reads (rendering, correlations,
 * warning lists), so the tab reloads after it; a new category only rewrites
 * the chip.
 */
(function () {
    'use strict';

    if (window.attributeInlineEditBound) {
        return;
    }
    window.attributeInlineEditBound = true;

    var LABELS = {
        category: 'Category',
        type: 'Type',
        value: 'Value'
    };

    function base() {
        return window.baseurl || '';
    }

    function token() {
        return typeof window.getCsrfToken === 'function'
            ? window.getCsrfToken()
            : (window.csrfToken || '');
    }

    function toast(message, variant) {
        if (typeof window.showToast === 'function') {
            window.showToast(message, variant);
        }
    }

    function reloadTab() {
        if (typeof window.reloadEventViewIndexTab === 'function') {
            window.reloadEventViewIndexTab();
        }
    }

    function errorText(errors) {
        if (!errors) {
            return '';
        }
        if (typeof errors === 'string') {
            return errors;
        }
        var parts = [];
        Object.keys(errors).forEach(function (key) {
            var list = Array.isArray(errors[key]) ? errors[key] : [errors[key]];
            list.forEach(function (text) {
                parts.push(String(text));
            });
        });
        return parts.join(' ');
    }

    function start(id, field) {
        return fetch(base() + '/attributes/fieldOptions/' + encodeURIComponent(id)
                + '/' + encodeURIComponent(field), {
            credentials: 'same-origin',
            headers: {
                'Accept': 'application/json',
                'X-Requested-With': 'XMLHttpRequest'
            }
        }).then(function (res) {
            if (!res.ok) {
                throw new Error(String(res.status));
            }
            return res.json();
        });
    }

    /*
     * Resolves to 'saved', 'nochange' or the error to show; rejects when the
     * request itself fails.
     */
    function post(id, field, value) {
        var body = new URLSearchParams();
        body.append('data[Attribute][' + field + ']', value);
        return fetch(base() + '/attributes/editField/' + encodeURIComponent(id), {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
                'Accept': 'application/json',
                'X-Requested-With': 'XMLHttpRequest',
                'X-CSRF-Token': token()
            },
            body: body
        })
            .then(function (res) {
                return res.json().catch(function () {
                    return null;
                });
            })
            .then(function (resp) {
                if (resp && resp.errors && resp.errors.value === 'nochange') {
                    return 'nochange';
                }
                if (resp && resp.saved) {
                    return 'saved';
                }
                return errorText(resp && resp.errors) || 'Could not change the ' + field + '.';
            });
    }

    /* ── Category and type: a select in place of the chip ─────────────── */

    function closeSelect(chip) {
        if (!chip.classList.contains('is-editing')) {
            return;
        }
        // Dropped first: removing the focused select fires its blur.
        chip.classList.remove('is-editing', 'is-saving');
        var select = chip.querySelector('.ai-edit-select');
        if (select) {
            select.remove();
        }
    }

    function flash(chip) {
        chip.classList.remove('is-saved');
        void chip.offsetWidth;
        chip.classList.add('is-saved');
    }

    function saveSelect(chip, select, field, value) {
        chip.classList.add('is-saving');
        select.disabled = true;
        post(chip.dataset.aiId, field, value)
            .then(function (outcome) {
                closeSelect(chip);
                if (outcome === 'nochange') {
                    return;
                }
                if (outcome !== 'saved') {
                    chip.focus();
                    toast(outcome, 'danger');
                    return;
                }
                var text = chip.querySelector(field === 'type' ? '.om-type' : '.om-category');
                if (text) {
                    text.textContent = value;
                }
                flash(chip);
                toast(LABELS[field] + ' changed to ' + value + '.', 'success');
                if (field === 'type') {
                    reloadTab();
                }
            })
            .catch(function () {
                closeSelect(chip);
                toast('Could not change the ' + field + '.', 'danger');
            });
    }

    function buildSelect(chip, data) {
        var field = chip.dataset.aiField;
        var select = document.createElement('select');
        select.className = 'form-select form-select-sm ai-edit-select';
        select.setAttribute('aria-label', LABELS[field]);
        (data.options || []).forEach(function (option) {
            var el = new Option(option.value, option.value, false, option.value === data.current);
            if (option.title) {
                el.title = option.title;
            }
            select.add(el);
        });
        chip.classList.add('is-editing');
        chip.insertBefore(select, chip.firstChild);
        select.focus();
        try {
            select.showPicker();
        } catch (e) {
            // Not offered everywhere: the select is open for the keyboard.
        }
        select.addEventListener('change', function () {
            if (select.value === data.current) {
                closeSelect(chip);
                chip.focus();
                return;
            }
            saveSelect(chip, select, field, select.value);
        });
        select.addEventListener('blur', function () {
            if (!chip.classList.contains('is-saving')) {
                closeSelect(chip);
            }
        });
        select.addEventListener('keydown', function (e) {
            if (e.key === 'Escape') {
                e.preventDefault();
                e.stopPropagation();
                closeSelect(chip);
                chip.focus();
            }
        });
    }

    function openSelect(chip) {
        if (chip.classList.contains('is-editing') || chip.classList.contains('is-loading')) {
            return;
        }
        chip.classList.add('is-loading');
        start(chip.dataset.aiId, chip.dataset.aiField)
            .then(function (data) {
                chip.classList.remove('is-loading');
                buildSelect(chip, data);
            })
            .catch(function () {
                chip.classList.remove('is-loading');
                toast('Could not load the possible values.', 'danger');
            });
    }

    /* ── Value: a text box in place of the value and its comment ──────── */

    function closeValue(box, button) {
        var editor = box.querySelector('.ai-value-editor');
        if (editor) {
            editor.remove();
        }
        box.classList.remove('is-editing');
        if (button && button.isConnected) {
            button.focus();
        }
    }

    function fit(input) {
        input.style.height = 'auto';
        input.style.height = input.scrollHeight + 2 + 'px';
    }

    function buildValue(box, button, current) {
        var editor = document.createElement('div');
        editor.className = 'ai-value-editor';
        editor.innerHTML = '<div class="ai-value-row">'
            + '<textarea class="form-control form-control-sm ai-value-input" rows="1" spellcheck="false"></textarea>'
            + '<div class="ai-value-actions">'
            + '<button type="button" class="btn btn-sm btn-primary ai-value-save"><i class="fas fa-check" aria-hidden="true"></i></button>'
            + '<button type="button" class="btn btn-sm btn-outline-secondary ai-value-cancel"><i class="fas fa-xmark" aria-hidden="true"></i></button>'
            + '</div></div>'
            + '<div class="ai-value-error" role="alert" hidden></div>';
        var input = editor.querySelector('.ai-value-input');
        var save = editor.querySelector('.ai-value-save');
        var cancel = editor.querySelector('.ai-value-cancel');
        var error = editor.querySelector('.ai-value-error');
        input.value = current;
        input.setAttribute('aria-label', LABELS.value);
        save.title = 'Save (Enter)';
        save.setAttribute('aria-label', 'Save');
        cancel.title = 'Cancel (Esc)';
        cancel.setAttribute('aria-label', 'Cancel');

        box.classList.add('is-editing');
        box.insertBefore(editor, box.firstChild);
        fit(input);
        input.focus();
        input.setSelectionRange(input.value.length, input.value.length);

        function busy(on) {
            input.disabled = on;
            save.disabled = on;
            cancel.disabled = on;
            editor.classList.toggle('is-saving', on);
        }

        function submit() {
            var value = input.value;
            if (value === current) {
                closeValue(box, button);
                return;
            }
            busy(true);
            error.hidden = true;
            post(button.dataset.aiId, 'value', value)
                .then(function (outcome) {
                    if (outcome === 'nochange') {
                        closeValue(box, button);
                        return;
                    }
                    if (outcome !== 'saved') {
                        busy(false);
                        error.textContent = outcome;
                        error.hidden = false;
                        input.focus();
                        return;
                    }
                    toast('Value saved.', 'success');
                    reloadTab();
                })
                .catch(function () {
                    busy(false);
                    error.textContent = 'Could not change the value.';
                    error.hidden = false;
                });
        }

        input.addEventListener('input', function () {
            fit(input);
        });
        // Enter saves; Shift+Enter starts a new line, for the multi-line types.
        input.addEventListener('keydown', function (e) {
            if (e.key === 'Escape') {
                e.preventDefault();
                e.stopPropagation();
                closeValue(box, button);
            } else if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                submit();
            }
        });
        save.addEventListener('click', submit);
        cancel.addEventListener('click', function () {
            closeValue(box, button);
        });
    }

    function openValue(button) {
        var box = button.closest('.attr-value');
        if (!box || box.classList.contains('is-editing') || button.classList.contains('is-loading')) {
            return;
        }
        button.classList.add('is-loading');
        start(button.dataset.aiId, 'value')
            .then(function (data) {
                button.classList.remove('is-loading');
                buildValue(box, button, String(data.current == null ? '' : data.current));
            })
            .catch(function () {
                button.classList.remove('is-loading');
                toast('Could not load the value.', 'danger');
            });
    }

    document.addEventListener('click', function (e) {
        if (!e.target.closest) {
            return;
        }
        var button = e.target.closest('.ai-value-edit');
        if (button) {
            e.preventDefault();
            openValue(button);
            return;
        }
        var chip = e.target.closest('.ai-edit');
        if (!chip || e.target.closest('.ai-edit-select')) {
            return;
        }
        e.preventDefault();
        openSelect(chip);
    });

    document.addEventListener('keydown', function (e) {
        if (e.key !== 'Enter' && e.key !== ' ') {
            return;
        }
        var chip = e.target.classList && e.target.classList.contains('ai-edit') ? e.target : null;
        if (!chip) {
            return;
        }
        e.preventDefault();
        openSelect(chip);
    });
}());

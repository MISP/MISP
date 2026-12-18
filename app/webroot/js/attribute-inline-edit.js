/*
 * An attribute's value, category or type changed in place, in the event
 * view's Attributes and Objects tabs (Fields/attribute_value, Badges/category
 * and Badges/type given `edit`). attributes/fieldOptions gives what an editor
 * starts from, the values the list under a chip offers or the uncut value,
 * and refuses what the edit form locks; attributes/editField saves.
 * A new value or type can change how the row reads (rendering, correlations,
 * warning lists), so the tab reloads after it; a new category only rewrites
 * the chip. A chip of a form (Badges/category given `select`) offers the
 * options of that form's <select> and only sets it.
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

    /* ── Category and type: a list under the chip ─────────────────────── */

    // From this many options on, the list gets a filter box.
    var FILTER_FROM = 7;
    var NOTES = {
        category: function (type) {
            return 'Only the categories that can hold ' + type + '.';
        },
        type: function (category) {
            return 'Only the ' + category + ' types this value fits.';
        }
    };
    var pick = null;
    var pickSeq = 0;

    function esc(text) {
        return String(text == null ? '' : text).replace(/[&<>"']/g, function (c) {
            return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c];
        });
    }

    function busyHint(chip, on) {
        var icon = chip.querySelector('.ai-edit-hint');
        if (icon) {
            icon.classList.toggle('fa-pen', !on);
            icon.classList.toggle('fa-circle-notch', on);
            icon.classList.toggle('fa-spin', on);
        }
    }

    function flash(chip) {
        chip.classList.remove('is-saved');
        void chip.offsetWidth;
        chip.classList.add('is-saved');
    }

    function closePick(refocus) {
        if (!pick) {
            return;
        }
        var state = pick;
        pick = null;
        state.pop.remove();
        state.chip.classList.remove('is-open');
        state.chip.setAttribute('aria-expanded', 'false');
        if (refocus && state.chip.isConnected) {
            state.chip.focus();
        }
    }

    // Under the chip, or over it when that leaves more room; the list
    // shrinks when neither side holds it whole.
    function placePick() {
        if (!pick) {
            return;
        }
        var rect = pick.chip.getBoundingClientRect();
        var vw = document.documentElement.clientWidth;
        var vh = document.documentElement.clientHeight;
        if (!pick.chip.isConnected || rect.bottom < 0 || rect.top > vh) {
            closePick(false);
            return;
        }
        var pop = pick.pop;
        pick.list.style.maxHeight = '';
        var height = pop.offsetHeight;
        var below = vh - rect.bottom - 12;
        var above = rect.top - 12;
        var under = height <= below || below >= above;
        var room = under ? below : above;
        if (height > room) {
            var list = pick.list.offsetHeight;
            pick.list.style.maxHeight = Math.max(96, list - (height - room)) + 'px';
            height = pop.offsetHeight;
        }
        var left = Math.max(8, Math.min(rect.left - 6, vw - pop.offsetWidth - 8));
        pop.style.left = left + 'px';
        pop.style.top = (under ? rect.bottom + 4 : rect.top - 4 - height) + 'px';
        pop.classList.toggle('is-above', !under);
    }

    function setActive(index, scroll) {
        var items = pick.list.querySelectorAll('.om-pick-opt');
        if (!items.length) {
            pick.active = -1;
            return;
        }
        index = Math.max(0, Math.min(items.length - 1, index));
        pick.active = index;
        items.forEach(function (item, i) {
            item.classList.toggle('is-active', i === index);
        });
        var owner = pick.input || pick.list;
        owner.setAttribute('aria-activedescendant', items[index].id);
        if (scroll) {
            items[index].scrollIntoView({block: 'nearest'});
        }
    }

    function renderPick() {
        var query = pick.input ? pick.input.value.trim().toLowerCase() : '';
        var current = pick.data.current;
        var shown = pick.data.options.filter(function (option) {
            return query === ''
                || option.value.toLowerCase().indexOf(query) !== -1
                || (option.title || '').toLowerCase().indexOf(query) !== -1;
        });
        if (query !== '') {
            // Matches on the name before matches on the description.
            shown.sort(function (a, b) {
                return (a.value.toLowerCase().indexOf(query) === -1 ? 1 : 0)
                    - (b.value.toLowerCase().indexOf(query) === -1 ? 1 : 0);
            });
        }
        pick.shown = shown;
        pick.list.innerHTML = shown.length ? shown.map(function (option, i) {
            var isCurrent = option.value === current;
            return '<li class="om-pick-opt' + (isCurrent ? ' is-current' : '') + '" role="option"'
                + ' id="' + pick.id + '-' + i + '" aria-selected="' + isCurrent + '"'
                + (option.title ? ' title="' + esc(option.title) + '"' : '') + '>'
                + '<i class="fas fa-check om-pick-check" aria-hidden="true"></i>'
                + '<span class="om-pick-name">' + esc(option.value) + '</span>'
                + (option.title ? '<span class="om-pick-desc">' + esc(option.title) + '</span>' : '')
                + '</li>';
        }).join('') : '<li class="om-pick-none">No ' + pick.field + ' matches.</li>';
        var at = -1;
        shown.forEach(function (option, i) {
            if (option.value === current && at === -1) {
                at = i;
            }
        });
        setActive(query === '' && at !== -1 ? at : 0, true);
    }

    function savePick(chip, field, value) {
        chip.classList.add('is-saving');
        busyHint(chip, true);
        post(chip.dataset.aiId, field, value)
            .then(function (outcome) {
                chip.classList.remove('is-saving');
                busyHint(chip, false);
                if (outcome === 'nochange') {
                    return;
                }
                if (outcome !== 'saved') {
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
                chip.classList.remove('is-saving');
                busyHint(chip, false);
                toast('Could not change the ' + field + '.', 'danger');
            });
    }

    function choose(index) {
        var option = pick.shown[index];
        if (!option) {
            return;
        }
        var chip = pick.chip;
        var field = pick.field;
        var unchanged = option.value === pick.data.current;
        closePick(true);
        if (unchanged) {
            return;
        }
        var select = localSelect(chip);
        if (select) {
            select.value = option.value;
            select.dispatchEvent(new Event('change', {bubbles: true}));
            var text = chip.querySelector('.om-category, .om-type');
            if (text) {
                text.textContent = option.value;
            }
            flash(chip);
            return;
        }
        savePick(chip, field, option.value);
    }

    // Without a filter box, a letter jumps to the next option starting with it.
    function jump(letter) {
        var count = pick.shown.length;
        for (var step = 1; step <= count; step++) {
            var i = (pick.active + step) % count;
            if (pick.shown[i].value.charAt(0).toLowerCase() === letter) {
                setActive(i, true);
                return;
            }
        }
    }

    function onPickKey(e) {
        if (!pick) {
            return;
        }
        var page = Math.max(1, Math.floor(pick.list.clientHeight / 28) - 1);
        var moves = {ArrowDown: 1, ArrowUp: -1, PageDown: page, PageUp: -page};
        if (moves[e.key]) {
            e.preventDefault();
            setActive(pick.active + moves[e.key], true);
        } else if ((e.key === 'Home' || e.key === 'End') && !pick.input) {
            e.preventDefault();
            setActive(e.key === 'Home' ? 0 : pick.shown.length - 1, true);
        } else if (e.key === 'Enter') {
            e.preventDefault();
            choose(pick.active);
        } else if (e.key === 'Escape' || e.key === 'Tab') {
            e.preventDefault();
            e.stopPropagation();
            closePick(true);
        } else if (!pick.input && e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
            jump(e.key.toLowerCase());
        }
    }

    function buildPick(chip, data) {
        var field = chip.dataset.aiField;
        var options = data.options || [];
        var id = 'ai-pick-' + (++pickSeq);
        var filter = options.length >= FILTER_FROM;
        var noun = field === 'type' ? 'types' : 'categories';
        var pop = document.createElement('div');
        pop.className = 'ai-pick om-pick is-' + field + (field === 'type' ? ' is-mono' : '');
        pop.setAttribute('role', 'dialog');
        pop.setAttribute('aria-label', 'Change the ' + field);
        pop.innerHTML = '<div class="om-pick-head">'
            + '<span class="om-pick-label">' + LABELS[field] + '</span>'
            + '<span class="om-pick-count">' + options.length + ' ' + noun + '</span>'
            + '</div>'
            + (filter ? '<div class="om-pick-search"><i class="fas fa-search" aria-hidden="true"></i>'
                + '<input type="search" class="form-control form-control-sm" autocomplete="off" spellcheck="false"'
                + ' role="combobox" aria-autocomplete="list" aria-expanded="true" aria-controls="' + id + '"'
                + ' aria-label="Filter the ' + noun + '" placeholder="Filter ' + noun + '…"></div>' : '')
            + '<ul class="om-pick-opts" role="listbox" id="' + id + '" aria-label="' + LABELS[field] + '"'
            + (filter ? '' : ' tabindex="0"') + '></ul>'
            + (data.context ? '<div class="om-pick-foot"><i class="fas fa-circle-info" aria-hidden="true"></i>'
                + '<span>' + esc(NOTES[field](data.context)) + '</span></div>' : '');
        // Inside a modal, or its focus trap takes the focus back from the list.
        (chip.closest('.modal') || document.body).appendChild(pop);

        pick = {
            chip: chip,
            field: field,
            data: {current: data.current, options: options},
            pop: pop,
            id: id,
            input: pop.querySelector('.om-pick-search input'),
            list: pop.querySelector('.om-pick-opts'),
            shown: [],
            active: -1
        };
        chip.classList.add('is-open');
        chip.setAttribute('aria-expanded', 'true');
        renderPick();
        placePick();
        (pick.input || pick.list).focus({preventScroll: true});

        pop.addEventListener('keydown', onPickKey);
        // Keeps the focus in the filter box while the mouse picks.
        pop.addEventListener('mousedown', function (e) {
            if (!e.target.closest('input')) {
                e.preventDefault();
            }
        });
        pop.addEventListener('mousemove', function (e) {
            var item = e.target.closest('.om-pick-opt');
            if (item && !item.classList.contains('is-active')) {
                setActive(Array.prototype.indexOf.call(pick.list.children, item), false);
            }
        });
        pop.addEventListener('click', function (e) {
            var item = e.target.closest('.om-pick-opt');
            if (item) {
                choose(Array.prototype.indexOf.call(pick.list.children, item));
            }
        });
        if (pick.input) {
            pick.input.addEventListener('input', renderPick);
        }
    }

    function localSelect(chip) {
        var id = chip.dataset.aiSelect;
        if (!id) {
            return null;
        }
        var scope = chip.closest('form') || document;
        var select = scope.querySelector('#' + CSS.escape(id));
        return select && select.tagName === 'SELECT' ? select : null;
    }

    function localOptions(select) {
        return Array.prototype.filter.call(select.options, function (option) {
            return option.value !== '';
        }).map(function (option) {
            return {value: option.value, title: option.title || ''};
        });
    }

    function openSelect(chip) {
        if (pick && pick.chip === chip) {
            closePick(true);
            return;
        }
        if (chip.classList.contains('is-loading') || chip.classList.contains('is-saving')) {
            return;
        }
        closePick(false);
        var select = localSelect(chip);
        if (select) {
            buildPick(chip, {
                current: select.value,
                options: localOptions(select),
                context: chip.dataset.aiContext || ''
            });
            return;
        }
        chip.classList.add('is-loading');
        busyHint(chip, true);
        start(chip.dataset.aiId, chip.dataset.aiField)
            .then(function (data) {
                chip.classList.remove('is-loading');
                busyHint(chip, false);
                buildPick(chip, data);
            })
            .catch(function () {
                chip.classList.remove('is-loading');
                busyHint(chip, false);
                toast('Could not load the possible values.', 'danger');
            });
    }

    document.addEventListener('mousedown', function (e) {
        if (pick && !pick.pop.contains(e.target) && !pick.chip.contains(e.target)) {
            closePick(false);
        }
    }, true);
    window.addEventListener('scroll', function (e) {
        if (pick && !(e.target instanceof Node && pick.pop.contains(e.target))) {
            placePick();
        }
    }, true);
    window.addEventListener('resize', placePick);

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
        if (!chip) {
            return;
        }
        e.preventDefault();
        openSelect(chip);
    });

    document.addEventListener('keydown', function (e) {
        if (e.key !== 'Enter' && e.key !== ' ' && e.key !== 'ArrowDown') {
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

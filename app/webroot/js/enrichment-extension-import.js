/*
 * Where an enrichment's results go when they cannot go into the enriched
 * event: into an extension the user's organisation owns.
 *
 * The results screens (Events/resolved_misp_format.ctp and
 * freetext_resolution.ctp, Overmind) carry the choice in
 * script[data-extension-import] and its labels in
 * script[data-extension-import-strings], plus four inputs in their form
 * (extension, extension_event, extension_tags, origin). They call:
 *
 *   EnrichmentExtensionImport.mount(container)   once rendered
 *   EnrichmentExtensionImport.answered(container, response)
 *   EnrichmentExtensionImport.failed(container)  the request never answered
 *
 * The submit becomes a split button naming the target, its ▾ opens the
 * choice; a strip above the buttons says what the target is, holds the new
 * extension's fields (template[data-extension-import-fields], the event
 * form's controls) and the extended-event tags the import adds. Results
 * wider than the origin's reach are marked capped; the server caps them on
 * save. Every distribution on the screen opens the same picker, which locks
 * those levels and says why. After the import the strip reports what became
 * of each result.
 */
(function () {
    'use strict';

    var LEVELS = [0, 1, 2, 3, 4, 5];
    var FIELDS = ['info', 'date', 'threat_level_id', 'analysis', 'distribution', 'sharing_group_id'];
    var STRINGS = {};
    var ctx = null;
    var pop = null;

    // ---------- helpers ----------
    function esc(s) {
        return String(s === null || s === undefined ? '' : s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    }
    function fill(s, vars) {
        return String(s).replace(/\{(\w+)\}/g, function (m, k) {
            return vars && vars[k] !== undefined ? vars[k] : m;
        });
    }
    function t(key, vars) { return fill(STRINGS[key], vars); }
    function n(count, one, many, vars) {
        return fill(STRINGS[count === 1 ? one : many], Object.assign({ n: count }, vars || {}));
    }
    function el(tag, cls, html) {
        var e = document.createElement(tag);
        if (cls) { e.className = cls; }
        if (html !== undefined) { e.innerHTML = html; }
        return e;
    }
    function readJson(container, selector) {
        var node = container.querySelector(selector);
        if (!node) { return null; }
        try { return JSON.parse(node.textContent); } catch (e) { return null; }
    }
    function age(ts) {
        var d = Math.max(0, Math.floor(Date.now() / 1000) - ts);
        var steps = [[31536000, 'year'], [2592000, 'month'], [604800, 'week'], [86400, 'day'], [3600, 'hour'], [60, 'minute']];
        for (var i = 0; i < steps.length; i++) {
            if (d >= steps[i][0]) {
                var k = Math.floor(d / steps[i][0]);
                return fill(STRINGS.ago, { n: k, unit: STRINGS.units[steps[i][1]][k === 1 ? 0 : 1] });
            }
        }
        return STRINGS.justNow;
    }
    function badge(level) {
        if (typeof window.distBadgeHtml === 'function') { return window.distBadgeHtml(level, false); }
        return '<span class="badge text-bg-secondary">' + esc(level) + '</span>';
    }
    function same(a, b) { return String(a).toLowerCase() === String(b).toLowerCase(); }

    // Tags as the rest of the theme draws them (js/tag-chips.js).
    function tagCollection(entries, opts) {
        if (!window.TagChips) {
            return entries.map(function (e) { return '<span>' + esc(e.name) + '</span>'; }).join(' ');
        }
        return window.TagChips.collection(entries.map(function (e) {
            return { name: e.name, colour: e.colour };
        }), Object.assign({ searchUrl: '' }, opts || {}));
    }
    function entryOf(c, name) {
        var list = c.choice.tags ? c.choice.tags.entries : [];
        return list.filter(function (e) { return same(e.name, name); })[0] || { name: name, colour: '' };
    }
    function unitsOf(root) {
        return [].slice.call(root.querySelectorAll('.hg-unit[data-tag-name]'));
    }

    // ---------- the target ----------
    function candOf(c, id) {
        return c.choice.candidates.filter(function (x) { return String(x.id) === String(id); })[0] || null;
    }
    function current(c) { return c.target === 'new' ? null : candOf(c, c.target); }
    function targetLevel(c) {
        if (c.target === 'new') {
            var d = Number(c.fields.distribution);
            return { d: d, sg: d === 4 ? Number(c.fields.sharing_group_id) : null, name: null };
        }
        var x = current(c);
        return {
            d: Number(x.distribution),
            sg: x.sharing_group_id === null ? null : Number(x.sharing_group_id),
            name: x.sharing_group_name || null,
        };
    }
    function sgName(c, id) {
        var o = c.sgs.filter(function (s) { return String(s.id) === String(id); })[0];
        return o ? o.name : STRINGS.aSharingGroup;
    }
    function levelName(c, lvl) {
        if (lvl.d === 4 && lvl.sg !== null) { return lvl.name || sgName(c, lvl.sg); }
        return STRINGS.levels[lvl.d];
    }
    function allowed(c, lvl) {
        var a = c.choice.allowed;
        if (a.distributions.map(Number).indexOf(lvl.d) < 0) { return false; }
        if (lvl.d === 4 && a.sharing_group_id !== null && lvl.sg !== null && Number(lvl.sg) !== Number(a.sharing_group_id)) {
            return false;
        }
        return true;
    }
    function wider(c, lvl) { return !allowed(c, lvl.d === 5 ? targetLevel(c) : lvl); }
    function levelOff(c, v) {
        if (v === 4) { return c.choice.allowed.distributions.map(Number).indexOf(4) < 0; }
        return wider(c, { d: v, sg: null });
    }
    function anyOff(c) { return LEVELS.some(function (v) { return levelOff(c, v); }); }

    function carried(c, name) {
        var x = current(c);
        return !!x && x.tags.some(function (tg) { return same(tg, name); });
    }
    function ticked(c, entry) {
        if (carried(c, entry.name)) { return false; }
        return Object.prototype.hasOwnProperty.call(c.userTicks, entry.name) ? c.userTicks[entry.name] : !!entry.default;
    }
    function tagsToSend(c) {
        if (!c.choice.tags) { return []; }
        return c.choice.tags.entries.filter(function (e) { return ticked(c, e); }).map(function (e) { return e.name; });
    }

    function syncInputs(c) {
        var set = function (name, value) {
            var input = c.body.querySelector('[name="data[' + c.model + '][' + name + ']"]');
            if (input) { input.value = value; }
        };
        set('extension', c.target === 'new' ? 'new' : String(c.target));
        if (c.target === 'new') {
            var f = c.fields;
            var d = Number(f.distribution);
            set('extension_event', JSON.stringify({
                info: f.info,
                date: f.date,
                threat_level_id: Number(f.threat_level_id),
                analysis: Number(f.analysis),
                distribution: d,
                sharing_group_id: d === 4 ? Number(f.sharing_group_id) : null,
            }));
        } else {
            set('extension_event', '');
        }
        set('extension_tags', JSON.stringify(tagsToSend(c)));
    }

    // ---------- mount ----------
    function mount(container) {
        var submit = container.querySelector('#omResolveSubmit, #ftSubmit');
        // Mounted already: this screen keeps its state.
        if (submit && submit.closest('.eei-split')) { return; }
        closePop(false);
        ctx = null;
        var choice = readJson(container, 'script[data-extension-import]');
        var strings = readJson(container, 'script[data-extension-import-strings]');
        if (!choice || !strings || !submit) { return; }
        STRINGS = strings;
        var legacy = submit.id === 'ftSubmit';
        var n0 = choice.new;
        var c = {
            body: container,
            choice: choice,
            kind: legacy ? 'legacy' : 'standard',
            model: legacy ? 'Attribute' : 'Event',
            scope: container.querySelector('#omResolveRoot') || submit.parentElement.parentElement.parentElement,
            submit: submit,
            bar: submit.parentElement.parentElement,
            target: choice.selected !== 'new' && candOf({ choice: choice }, choice.selected) ? Number(choice.selected) : 'new',
            fields: {
                info: n0.info, date: n0.date, threat_level_id: n0.threat_level_id, analysis: n0.analysis,
                distribution: n0.distribution, sharing_group_id: n0.sharing_group_id,
            },
            userTicks: {},
            phase: 'edit',
            errors: null,
            failure: null,
            answer: null,
            sentRows: null,
            sgs: readSharingGroups(container),
            newForm: buildNewForm(container),
        };
        if (c.fields.distribution === 4 && c.fields.sharing_group_id === null && c.sgs.length) {
            c.fields.sharing_group_id = c.sgs[0].id;
        }
        ctx = c;
        c.capline = el('div', 'eei-capline');
        c.capline.hidden = true;
        c.bar.parentNode.insertBefore(c.capline, c.bar);
        c.bar.classList.add('eei-bar');
        c.dock = el('div', 'eei-dock');
        c.bar.insertBefore(c.dock, c.bar.firstChild);
        c.scope.classList.add('eei-dists');
        buildSplit(c);
        bind(c);
        renderAll(c);
    }

    // The event form's own controls, from the template the screen renders.
    function buildNewForm(container) {
        var tpl = container.querySelector('template[data-extension-import-fields]');
        if (!tpl || !tpl.content) { return null; }
        var node = document.importNode(tpl.content, true).querySelector('.eei-nf');
        if (!node) { return null; }
        // Nothing here is posted: the module serialises the fields itself.
        node.querySelectorAll('[name]').forEach(function (x) { x.removeAttribute('name'); });
        return node;
    }

    function initNewForm(c) {
        var nf = c.newForm;
        if (!nf || nf.dataset.eeiBound) { return; }
        nf.dataset.eeiBound = '1';
        if (typeof window.initChoiceSliders === 'function') { window.initChoiceSliders(nf); }
        if (typeof window.initDateFields === 'function') { window.initDateFields(nf); }
        if (typeof window.initTomSelect === 'function') { window.initTomSelect(nf); }
        dressSelect(c, nf.querySelector('select[data-f="distribution"]'));
        // What the controls show is what is sent.
        nf.querySelectorAll('[data-f]').forEach(function (x) { c.fields[x.getAttribute('data-f')] = x.value; });
        syncInputs(c);
    }

    function readSharingGroups(container) {
        var sel = container.querySelector('select.om-attr-sg, select.om-oa-sg, select.om-object-sg, select.om-report-sg');
        if (!sel) {
            var tpl = container.querySelector('#ftEditTemplate');
            sel = tpl && tpl.content ? tpl.content.querySelector('.ft-f-sg') : null;
        }
        return sel ? [].map.call(sel.options, function (o) { return { id: Number(o.value), name: o.textContent.trim() }; }) : [];
    }

    function buildSplit(c) {
        var sub = c.submit;
        var group = el('div', 'btn-group eei-split');
        group.setAttribute('role', 'group');
        sub.parentNode.insertBefore(group, sub);
        group.appendChild(sub);
        c.split = group;
        c.toggle = null;
        if (c.choice.candidates.length) {
            var tog = el('button', sub.className + ' dropdown-toggle dropdown-toggle-split eei-split-toggle');
            tog.type = 'button';
            tog.title = STRINGS.chooseTarget;
            tog.removeAttribute('id');
            tog.removeAttribute('data-tour');
            tog.setAttribute('aria-haspopup', 'menu');
            tog.setAttribute('aria-expanded', 'false');
            tog.innerHTML = '<span class="visually-hidden">' + esc(STRINGS.chooseTarget) + '</span>';
            group.appendChild(tog);
            c.toggle = tog;
        }
    }

    function bind(c) {
        if (c.toggle) {
            c.toggle.addEventListener('click', function (e) {
                if (pop && pop.kind === 'target') { closePop(e.detail === 0); return; }
                openTargetMenu(c, e.detail === 0);
            });
        }
        c.bar.addEventListener('click', function (e) {
            if (e.target.closest('#omResolveSubmit, #ftSubmit')) { onSubmit(c, e); }
        }, true);
        c.dock.addEventListener('input', function (e) { onField(c, e.target, false); });
        c.dock.addEventListener('change', function (e) { onField(c, e.target, true); });
        c.dock.addEventListener('click', function (e) {
            var add = e.target.closest('.eei-tg-add');
            if (add) {
                if (pop && pop.kind === 'tags') { closePop(e.detail === 0); return; }
                openTagPanel(c, add, e.detail === 0);
                return;
            }
            var x = e.target.closest('.eei-tg-x');
            if (x) {
                c.userTicks[x.getAttribute('data-tag')] = false;
                renderTagLine(c);
                syncInputs(c);
            }
        });
        var later = function () { setTimeout(function () { refreshCaps(c); }, 0); };
        if (c.kind === 'legacy') {
            var cards = c.body.querySelector('#ftCards');
            if (cards) {
                cards.addEventListener('click', later);
                cards.addEventListener('change', later);
                cards.addEventListener('input', later);
                new MutationObserver(later).observe(cards, { childList: true });
            }
        } else {
            // A row's badge opens the picker; its invisible select never opens.
            c.scope.addEventListener('click', function (e) {
                var picker = e.target.closest('.om-dist-picker');
                if (!picker || c.phase !== 'edit') { return; }
                e.preventDefault();
                e.stopPropagation();
                toggleDistPicker(c, picker, picker.querySelector('select'), e.detail === 0);
            }, true);
            c.scope.addEventListener('keydown', function (e) {
                var sel = e.target.closest && e.target.closest('select.om-dist-native');
                if (!sel || c.phase !== 'edit' || ['Enter', ' ', 'ArrowDown', 'ArrowUp', 'F4'].indexOf(e.key) < 0) { return; }
                e.preventDefault();
                e.stopPropagation();
                toggleDistPicker(c, sel.closest('.om-dist-picker'), sel, true);
            }, true);
            c.scope.addEventListener('click', later);
            c.scope.addEventListener('change', later);
        }
        // The modal body outlives a screen: only the screen mounted last answers.
        c.body.addEventListener('click', function (e) {
            var face = e.target.closest('.eei-dface');
            if (c !== ctx || !face || !face.eeiSelect || c.phase !== 'edit') { return; }
            toggleDistPicker(c, face, face.eeiSelect, e.detail === 0);
        });
        c.body.addEventListener('keydown', function (e) {
            var face = e.target.closest && e.target.closest('.eei-dface');
            if (c !== ctx || !face || c.phase !== 'edit' || (e.key !== 'ArrowDown' && e.key !== 'ArrowUp')) { return; }
            e.preventDefault();
            if (!(pop && pop.anchor === face)) { openDistPicker(c, face, face.eeiSelect, true); }
        });
        c.body.addEventListener('change', function (e) {
            if (c === ctx && e.target.eeiFace) { paintFace(c, e.target.eeiFace); }
        });
    }

    function renderAll(c) {
        renderSplit(c);
        renderDock(c);
        refreshCaps(c);
        syncInputs(c);
    }

    // ---------- the split button ----------
    function renderSplit(c) {
        var label;
        if (c.phase === 'pending') {
            label = '<span class="spinner-border eei-spin" aria-hidden="true"></span>'
                + esc(c.target === 'new' ? STRINGS.importingNew : t('importing', { id: c.target }));
        } else {
            label = '<i class="fas fa-circle-plus me-1"></i>'
                + esc(c.target === 'new' ? STRINGS.importNew : t('importInto', { id: c.target }));
        }
        c.submit.innerHTML = label;
        c.submit.setAttribute('aria-busy', c.phase === 'pending' ? 'true' : 'false');
        if (c.toggle) { c.toggle.disabled = c.phase !== 'edit'; }
        c.split.hidden = c.phase === 'done';
        c.scope.classList.toggle('eei-busy', c.phase === 'pending');
    }

    // ---------- the strip ----------
    function renderDock(c) {
        var d = c.dock;
        if (c.phase === 'done') { renderDone(c); return; }
        d.className = 'eei-dock' + (c.phase === 'pending' ? ' is-busy' : '');
        d.removeAttribute('role');
        d.setAttribute('aria-busy', c.phase === 'pending' ? 'true' : 'false');
        var html = '';
        var general = generalErrors(c);
        if (c.failure) {
            var msg = c.failure.status === 0
                ? STRINGS.network
                : t(c.target === 'new' ? 'failedNew' : 'failed', { status: c.failure.status, id: c.target });
            html += '<div class="eei-alert" role="alert"><i class="fas fa-circle-exclamation"></i><span>' + esc(msg) + '</span></div>';
        }
        if (general.length) {
            html += '<div class="eei-alert" role="alert"><i class="fas fa-circle-exclamation"></i><span>'
                + general.map(esc).join('<br>') + '</span></div>';
        }
        html += '<div class="eei-row"><div class="eei-label">' + esc(STRINGS.into) + '</div><div class="eei-into">'
            + (c.target === 'new' ? newHtml(c) : targetHtml(c)) + '</div></div>';
        if (c.choice.tags) {
            html += '<div class="eei-row"><div class="eei-label">' + esc(STRINGS.tags) + '</div><div class="eei-tagline"></div></div>';
        }
        d.innerHTML = html;
        var slot = d.querySelector('.eei-nf-slot');
        if (slot && c.newForm) {
            slot.replaceWith(c.newForm);
            initNewForm(c);
            paintFieldErrors(c);
            fitInfo(c);
        }
        renderTagLine(c);
        var busy = c.phase !== 'edit';
        d.querySelectorAll('input, select, textarea, button').forEach(function (x) { x.disabled = busy; });
        d.querySelectorAll('select').forEach(function (s) {
            if (s.tomselect) { s.tomselect[busy ? 'disable' : 'enable'](); }
        });
    }

    function generalErrors(c) {
        if (!c.errors) { return []; }
        var at = c.target === 'new' ? FIELDS : [];
        return Object.keys(c.errors).filter(function (k) {
            return at.indexOf(k) < 0 && !(k === 'extension' && c.target !== 'new');
        }).map(function (k) { return c.errors[k]; });
    }

    function targetHtml(c) {
        var x = current(c);
        var meta = [t('updated', { age: age(x.timestamp) }), n(x.attribute_count, 'attrOne', 'attrMany')];
        if (!x.published) { meta.push(STRINGS.unpublished); }
        var html = '<div class="eei-target">'
            + '<span class="eei-target-ico"><i class="fas fa-code-branch"></i></span>'
            + '<span class="eei-target-id">' + esc(t('extId', { id: x.id })) + '</span>'
            + '<span class="eei-target-info" title="' + esc(x.info) + '">' + esc(x.info) + '</span>'
            + '<span class="eei-target-meta">' + esc(meta.join(STRINGS.sep)) + '</span>'
            + (x.merged ? '<span class="eei-badge eei-badge-merged"><i class="fas fa-code-branch"></i>' + esc(STRINGS.merged) + '</span>' : '')
            + (x.published ? '<span class="eei-badge eei-badge-pub">' + esc(STRINGS.published) + '</span>' : '')
            + '</div>';
        if (x.published) {
            html += '<div class="eei-notice"><i class="fas fa-triangle-exclamation"></i><span>'
                + esc(t('publishedNotice', { id: x.id })) + '</span></div>';
        }
        if (c.errors && c.errors.extension) {
            html += '<div class="eei-ferr">' + esc(c.errors.extension) + '</div>';
        }
        return html;
    }

    function newHtml(c) {
        var org = c.choice.base.orgc.name;
        var html = '<div class="eei-target">'
            + '<span class="eei-target-ico"><i class="fas fa-circle-plus"></i></span>'
            + '<span class="eei-target-name">' + esc(STRINGS.newName) + '</span>'
            + '<span class="eei-target-meta">' + esc(t('newMeta', { org: org })) + '</span>'
            + '</div>';
        if (c.choice.new.distribution_fallback === 'sharing_group_unusable') {
            html += '<div class="eei-fallback"><i class="fas fa-circle-info"></i><span>' + esc(t('fallback', { org: org })) + '</span></div>';
        }
        return html + '<div class="eei-nf-slot"></div>';
    }

    // The info line grows with its text (CSS field-sizing where the browser has it).
    function fitInfo(c) {
        var info = c && c.newForm && c.newForm.querySelector('textarea[data-f="info"]');
        if (!info || !info.isConnected || (window.CSS && CSS.supports('field-sizing', 'content'))) { return; }
        info.style.height = 'auto';
        info.style.height = info.scrollHeight ? info.scrollHeight + 'px' : '';
    }

    // A rejected field looks as it does on the event form: red, one line under its group.
    function paintFieldErrors(c) {
        var nf = c.newForm;
        if (!nf) { return; }
        nf.querySelectorAll('.eei-nf-err').forEach(function (x) { x.remove(); });
        nf.querySelectorAll('.is-invalid-field, .ov-date-box.is-invalid').forEach(function (x) {
            x.classList.remove('is-invalid-field', 'is-invalid');
        });
        if (!c.errors) { return; }
        FIELDS.forEach(function (name) {
            if (!c.errors[name]) { return; }
            var group = nf.querySelector('[data-nf="' + (name === 'sharing_group_id' ? 'distribution' : name) + '"]');
            if (!group) { return; }
            var mark = name === 'date' ? group.querySelector('.ov-date-box')
                : name === 'info' ? group.querySelector('.ov-title-field')
                    : name === 'distribution' ? group.querySelector('.eei-dface') : null;
            if (mark) { mark.classList.add(name === 'date' ? 'is-invalid' : 'is-invalid-field'); }
            var msg = el('div', 'ov-field-error eei-nf-err', '<i class="fas fa-circle-exclamation"></i><span></span>');
            msg.querySelector('span').textContent = c.errors[name];
            group.appendChild(msg);
        });
    }

    function onField(c, x) {
        var name = x.getAttribute && x.getAttribute('data-f');
        if (!name || c.phase !== 'edit') { return; }
        c.fields[name] = x.value;
        if (name === 'info') { fitInfo(c); }
        if (c.errors && c.errors[name]) {
            delete c.errors[name];
            paintFieldErrors(c);
        }
        if (name === 'distribution') {
            var four = Number(x.value) === 4;
            var sgWrap = c.newForm && c.newForm.querySelector('.eei-nf-sg');
            if (sgWrap) { sgWrap.classList.toggle('d-none', !four); }
            var sg = c.newForm && c.newForm.querySelector('select[data-f="sharing_group_id"]');
            if (four && sg) { c.fields.sharing_group_id = sg.value; }
        }
        if (name === 'distribution' || name === 'sharing_group_id') { refreshCaps(c); }
        syncInputs(c);
    }

    function renderTagLine(c) {
        var line = c.dock.querySelector('.eei-tagline');
        if (!line || !c.choice.tags) { return; }
        var entries = c.choice.tags.entries;
        var adding = entries.filter(function (e) { return ticked(c, e); });
        var set = entries.filter(function (e) { return carried(c, e.name); });
        var html = '';
        if (adding.length) {
            html += '<span class="eei-tg-group eei-tg-adding"><span class="eei-tg-cap">' + esc(STRINGS.tagsAdding) + '</span>'
                + tagCollection(adding) + '</span>';
        }
        if (set.length) {
            html += '<span class="eei-tg-group eei-tg-set"><span class="eei-tg-cap">' + esc(STRINGS.tagsSet) + '</span>'
                + tagCollection(set) + '</span>';
        }
        if (!adding.length && !set.length) {
            html += '<span class="eei-tg-cap">' + esc(STRINGS.tagsNone) + '</span>';
        }
        html += '<button type="button" class="btn btn-link btn-sm eei-tg-add" aria-haspopup="dialog" aria-expanded="'
            + (pop && pop.kind === 'tags' ? 'true' : 'false') + '"><i class="fas fa-plus"></i>' + esc(STRINGS.addTags) + '</button>';
        line.innerHTML = html;
        // Each added tag can be dropped, as the tag picker's selection allows
        var addingRoot = line.querySelector('.eei-tg-adding');
        if (addingRoot) {
            unitsOf(addingRoot).forEach(function (unit) {
                var entry = entryOf(c, unit.getAttribute('data-tag-name'));
                var x = el('button', 'hg-act eei-tg-x', '&times;');
                x.type = 'button';
                x.setAttribute('data-tag', entry.name);
                x.setAttribute('aria-label', t('untick', { tag: entry.expanded || entry.name }));
                x.title = t('untick', { tag: entry.expanded || entry.name });
                unit.appendChild(x);
            });
        }
        if (c.phase !== 'edit') { line.querySelectorAll('button').forEach(function (b) { b.disabled = true; }); }
        if (pop && pop.kind === 'tags') { pop.anchor = line.querySelector('.eei-tg-add'); placePop(); }
    }

    // ---------- caps ----------
    function levelOfStd(row, scope) {
        var d = row.querySelector('select.' + scope + '-dist');
        var s = row.querySelector('select.' + scope + '-sg');
        var v = d ? Number(d.value) : 0;
        return { d: v, sg: v === 4 && s ? Number(s.value) : null };
    }

    function stdItems(c) {
        var list = [];
        c.scope.querySelectorAll('.om-object').forEach(function (o) {
            if (o.dataset.removed === '1') { return; }
            var attrs = [];
            o.querySelectorAll('.om-object-attr').forEach(function (r) {
                if (r.dataset.removed === '1') { return; }
                attrs.push({ el: r, capped: wider(c, levelOfStd(r, 'om-oa')) });
            });
            var own = wider(c, levelOfStd(o, 'om-object'));
            var capped = own || attrs.some(function (a) { return a.capped; });
            list.push({ el: o, kind: 'object', capped: capped, own: own, attrs: attrs });
        });
        c.scope.querySelectorAll('.om-attr').forEach(function (r) {
            if (r.dataset.removed === '1') { return; }
            list.push({ el: r, kind: 'attribute', capped: wider(c, levelOfStd(r, 'om-attr')) });
        });
        c.scope.querySelectorAll('.om-report').forEach(function (r) {
            if (r.dataset.removed === '1') { return; }
            list.push({ el: r, kind: 'report', capped: wider(c, levelOfStd(r, 'om-report')) });
        });
        return list;
    }

    function legacyItems(c) {
        return [].filter.call(c.body.querySelectorAll('#ftCards .ft-row'), function (r) {
            return r.dataset.removed !== '1';
        }).map(function (r) {
            var d = Number(r.dataset.dist);
            return { el: r, kind: 'row', capped: wider(c, { d: d, sg: d === 4 && r.dataset.sg ? Number(r.dataset.sg) : null }) };
        });
    }

    function whyHtml(c, cls) {
        return '<div class="eei-why ' + (cls || '') + '"><i class="fas fa-lock"></i><span><strong>'
            + esc(t('cappedAt', { label: c.choice.cap.label })) + '</strong> ' + esc(c.choice.cap.message) + '</span></div>';
    }

    function setFaceLock(scope, on) {
        var picker = scope.querySelector('.om-dist-picker');
        if (!picker) { return; }
        var lock = picker.querySelector('.eei-face-lock');
        if (on && !lock) {
            lock = el('i', 'fas fa-lock eei-face-lock');
            lock.setAttribute('aria-hidden', 'true');
            picker.insertBefore(lock, picker.querySelector('select'));
        } else if (!on && lock) {
            lock.remove();
        }
    }

    // ---------- distribution faces ----------
    /*
     * A select shown in words (an object's, the legacy editor's, the new
     * extension's) gets a face of its own that opens the module's picker; the
     * select, or TomSelect around it, stays as the value the screen reads.
     */
    function dressSelect(c, sel) {
        if (!sel || sel.eeiFace) { return sel ? sel.eeiFace : null; }
        var face = el('button', 'form-select form-select-sm eei-dface');
        face.type = 'button';
        face.setAttribute('aria-haspopup', 'menu');
        face.setAttribute('aria-expanded', 'false');
        var host = sel.tomselect ? sel.tomselect.wrapper : sel;
        host.classList.add('d-none');
        host.after(face);
        sel.eeiFace = face;
        face.eeiSelect = sel;
        paintFace(c, face);
        return face;
    }

    function dressDists(c) {
        var sels = c.kind === 'legacy'
            ? c.body.querySelectorAll('#ftCards select.ft-f-dist')
            : c.scope.querySelectorAll('select.om-object-dist');
        sels.forEach(function (s) { dressSelect(c, s); });
    }

    function paintFace(c, face, locked) {
        var sel = face.eeiSelect;
        var v = Number(sel.value);
        var opt = sel.options[sel.selectedIndex];
        var label = STRINGS.levels[v] || (opt ? opt.textContent.trim() : '');
        if (locked === undefined) { locked = face.classList.contains('is-capped'); }
        var sig = v + '|' + label + '|' + locked;
        if (face.dataset.sig === sig) { return; }
        face.dataset.sig = sig;
        face.classList.toggle('is-capped', locked);
        face.innerHTML = (typeof window.renderDistSelected === 'function'
            ? window.renderDistSelected({ value: v, text: label }, esc)
            : badge(v) + ' <span>' + esc(label) + '</span>')
            + (locked ? '<i class="fas fa-lock eei-dface-lock" aria-hidden="true"></i>' : '');
        face.setAttribute('aria-label', t('faceLabel', { label: label }));
    }

    function setDist(sel, value) {
        if (String(sel.value) === String(value)) { return; }
        if (sel.tomselect) {
            sel.tomselect.setValue(String(value));
        } else {
            sel.value = String(value);
            sel.dispatchEvent(new Event('change', { bubbles: true }));
        }
    }

    function paintStd(c, it) {
        it.el.classList.toggle('eei-capped', it.capped);
        if (it.kind === 'object') {
            var own = it.el.querySelector('select.om-object-dist');
            if (own && own.eeiFace) { paintFace(c, own.eeiFace, it.own); }
            var aside = it.el.querySelector('.ov-obj-aside');
            var pill = it.el.querySelector('.eei-lockpill');
            if (it.capped && !pill && aside) {
                pill = el('span', 'eei-lockpill', '<i class="fas fa-lock"></i>' + esc(t('capPill', { label: c.choice.cap.label })));
                aside.insertBefore(pill, aside.firstChild);
            } else if (!it.capped && pill) {
                pill.remove();
            }
            var why = it.el.querySelector(':scope > .eei-why-obj');
            if (it.capped && !why) {
                it.el.querySelector('.accordion-header').insertAdjacentHTML('afterend', whyHtml(c, 'eei-why-obj'));
            } else if (!it.capped && why) {
                why.remove();
            }
            it.attrs.forEach(function (a) {
                a.el.classList.toggle('eei-capped', a.capped);
                setFaceLock(a.el, a.capped);
            });
            return;
        }
        setFaceLock(it.el, it.capped);
        if (it.kind === 'attribute') {
            var next = it.el.nextElementSibling;
            var has = next && next.classList.contains('eei-why-row');
            if (it.capped && !has) {
                var tr = el('tr', 'eei-why-row');
                tr.innerHTML = '<td></td><td colspan="' + (it.el.children.length - 1) + '">' + whyHtml(c) + '</td>';
                it.el.after(tr);
            } else if (!it.capped && has) {
                next.remove();
            }
        } else {
            var w = it.el.querySelector('.eei-why');
            if (it.capped && !w) {
                it.el.querySelector('.card-body').insertAdjacentHTML('beforeend', whyHtml(c, 'mt-1'));
            } else if (!it.capped && w) {
                w.remove();
            }
        }
    }

    function paintLegacy(c, it) {
        var row = it.el;
        row.classList.toggle('eei-capped', it.capped);
        var cell = row.querySelector('.ft-dist-badge');
        var lock = cell && cell.querySelector('.eei-face-lock');
        if (it.capped && cell && !lock) {
            cell.insertAdjacentHTML('beforeend', '<i class="fas fa-lock eei-face-lock" aria-hidden="true"></i>');
        } else if (!it.capped && lock) {
            lock.remove();
        }
        var first = row.querySelector('td');
        var why = first.querySelector('.eei-why');
        if (it.capped && !why) {
            first.insertAdjacentHTML('beforeend', whyHtml(c, 'eei-why-ft'));
        } else if (!it.capped && why) {
            why.remove();
        }
        var editor = row.nextElementSibling;
        var own = editor && editor.classList.contains('ft-editor') ? editor.querySelector('select.ft-f-dist') : null;
        if (own && own.eeiFace) { paintFace(c, own.eeiFace, it.capped); }
    }

    function greySelects(c) {
        var a = c.choice.allowed;
        var sel = c.kind === 'legacy'
            ? c.body.querySelectorAll('#ftCards select.ft-f-dist')
            : c.scope.querySelectorAll('select.om-dist-native, select.om-object-dist');
        sel.forEach(function (s) {
            [].forEach.call(s.options, function (o) {
                var off = levelOff(c, Number(o.value));
                if (s.tomselect) {
                    var cur = s.tomselect.options[o.value];
                    if (cur && !!cur.disabled !== off) {
                        s.tomselect.updateOption(o.value, { value: o.value, text: cur.text, disabled: off });
                    }
                } else {
                    o.disabled = off;
                }
            });
        });
        if (a.sharing_group_id !== null) {
            c.body.querySelectorAll('select.om-attr-sg, select.om-oa-sg, select.om-object-sg, select.om-report-sg, select.ft-f-sg')
                .forEach(function (s) {
                    [].forEach.call(s.options, function (o) { o.disabled = Number(o.value) !== Number(a.sharing_group_id); });
                });
        }
    }

    function refreshCaps(c) {
        if (c !== ctx || c.phase === 'done') { return; }
        dressDists(c);
        var items = c.kind === 'legacy' ? legacyItems(c) : stdItems(c);
        var capped = 0;
        items.forEach(function (it) {
            if (it.capped) { capped++; }
            if (c.kind === 'legacy') { paintLegacy(c, it); } else { paintStd(c, it); }
        });
        greySelects(c);
        var label = esc(c.choice.cap.label);
        var line = c.capline;
        if (capped) {
            line.innerHTML = '<i class="fas fa-lock"></i><span>'
                + n(capped, 'capLineOne', 'capLineMany', { total: items.length, label: '<strong>' + label + '</strong>' }) + '</span>';
        } else if (anyOff(c)) {
            line.innerHTML = '<i class="fas fa-lock"></i><span><strong>' + t('capLineNone', { label: label }) + '</strong> '
                + esc(c.choice.cap.message) + '</span>';
        }
        line.hidden = !capped && !anyOff(c);
        c.bar.classList.toggle('eei-bar-tight', !line.hidden);
        if (pop && pop.kind === 'dist') { pop.render(); }
    }

    // ---------- overlays ----------
    function openPop(kind, anchor, cls, render, opts) {
        closePop(false);
        var c = ctx;
        var box = el('div', 'eei-pop ' + cls);
        box.setAttribute('role', opts.role || 'menu');
        if (opts.label) { box.setAttribute('aria-label', opts.label); }
        c.body.appendChild(box);
        pop = { kind: kind, anchor: anchor, el: box, prefer: opts.prefer || 'up', align: opts.align || 'end',
            cols: opts.cols || 1, maxCols: opts.maxCols || 1, after: opts.after,
            render: function () { box.innerHTML = render(); if (opts.after) { opts.after(box); } placePop(); } };
        box.innerHTML = render();
        if (opts.after) { opts.after(box); }
        box.tabIndex = -1;
        anchor.setAttribute('aria-expanded', 'true');
        placePop();
        // From the keyboard the first choice takes focus; from a pointer the panel does.
        var first = box.querySelector('[aria-checked="true"]:not([aria-disabled="true"])')
            || box.querySelector('.eei-item:not([aria-disabled="true"]), .eei-tog:not([aria-disabled="true"])');
        (opts.keyboard && first ? first : box).focus({ preventScroll: true });
        return box;
    }

    function closePop(refocus) {
        if (!pop) { return; }
        var p = pop;
        pop = null;
        p.el.remove();
        if (p.anchor && p.anchor.isConnected) {
            p.anchor.setAttribute('aria-expanded', 'false');
            if (refocus && p.anchor.focus) { p.anchor.focus({ preventScroll: true }); }
        }
    }

    /*
     * Fit without scrolling: widen into columns until the panel fits on its
     * preferred side, then try the other side — inside the dialog first, then
     * inside the viewport — then lay it over the anchor within the viewport's
     * height; only then cut items with a "+N" line.
     */
    function placePop() {
        if (!pop || !pop.anchor || !pop.anchor.isConnected) { return; }
        var box = pop.el;
        var M = 8, G = 6;
        var vw = document.documentElement.clientWidth;
        var vh = window.innerHeight;
        var a = pop.anchor.getBoundingClientRect();
        var dlg = box.closest('.modal-content');
        var d = dlg ? dlg.getBoundingClientRect() : { left: 0, right: vw, top: 0, bottom: vh };
        var list = box.querySelector('.eei-menu-list');
        var all = list ? [].slice.call(list.children) : [];
        all.forEach(function (x) { x.hidden = false; });
        var note = box.querySelector('.eei-trunc-note');
        if (note) { note.remove(); }
        var measure = function (cols) {
            box.style.setProperty('--eei-cols', cols);
            if (list) { list.style.gridTemplateRows = 'repeat(' + Math.max(1, Math.ceil(all.length / cols)) + ', auto)'; }
            box.style.left = '0px';
            box.style.top = '0px';
            box.style.maxWidth = (vw - 2 * M) + 'px';
            return box.getBoundingClientRect();
        };
        var fits = function (r, side, b) {
            return r.height <= (side === 'up'
                ? a.top - G - Math.max(M, b.top + M)
                : Math.min(vh - M, b.bottom - M) - a.bottom - G);
        };
        var other = pop.prefer === 'up' ? 'down' : 'up';
        var first = Math.max(1, list ? pop.cols : 1);
        var last = list ? pop.maxCols : 1;
        while (first > 1 && measure(first).width > vw - 2 * M) { first--; }
        var widest = first;
        while (widest < last && measure(widest + 1).width <= vw - 2 * M) { widest++; }
        var side = null;
        var cols = first;
        [d, { top: 0, bottom: vh }].some(function (b) {
            return [pop.prefer, other].some(function (s) {
                for (var k = first; k <= widest; k++) {
                    if (fits(measure(k), s, b)) { side = s; cols = k; return true; }
                }
                return false;
            });
        });
        var r = measure(side ? cols : widest);
        if (!side && r.height > vh - 2 * M && all.length > 1) {
            var keep = all.slice();
            var cut = 0;
            var tail = el('div', 'eei-note eei-trunc-note');
            list.after(tail);
            while (r.height > vh - 2 * M && keep.length > 1) {
                var at = keep.length - 1;
                if (keep[at].getAttribute('aria-checked') === 'true') { at--; }
                keep.splice(at, 1)[0].hidden = true;
                cut++;
                tail.textContent = t('truncated', { n: cut });
                list.style.gridTemplateRows = 'repeat(' + Math.max(1, Math.ceil(keep.length / widest)) + ', auto)';
                r = box.getBoundingClientRect();
            }
        }
        var top;
        if (side === 'up') {
            top = a.top - G - r.height;
        } else if (side === 'down') {
            top = a.bottom + G;
        } else {
            top = Math.min(vh - M - r.height, pop.prefer === 'up' ? a.bottom - r.height : a.top);
            top = Math.max(M, top);
        }
        // Stay within the dialog's width when the panel fits there, else the viewport's.
        var lo = Math.max(M, d.left + M);
        var hi = Math.min(vw - M, d.right - M);
        if (hi - lo < r.width) { lo = M; hi = vw - M; }
        var left = pop.align === 'end' ? a.right - r.width : a.left;
        left = Math.max(lo, Math.min(left, hi - r.width));
        box.style.left = Math.round(left) + 'px';
        box.style.top = Math.round(top) + 'px';
    }

    function popItems() {
        return pop ? [].slice.call(pop.el.querySelectorAll('.eei-item:not([hidden]), .eei-tog')).filter(function (x) {
            return x.getAttribute('aria-disabled') !== 'true';
        }) : [];
    }

    document.addEventListener('keydown', function (e) {
        if (!pop) { return; }
        if (e.key === 'Escape') {
            e.preventDefault();
            e.stopPropagation();
            closePop(true);
            return;
        }
        if (!pop.el.contains(document.activeElement)) { return; }
        var active = document.activeElement;
        if ((e.key === 'Enter' || e.key === ' ') && active.classList.contains('eei-tog')) {
            e.preventDefault();
            active.click();
            return;
        }
        var list = popItems();
        var i = list.indexOf(active);
        var go = null;
        if (e.key === 'ArrowDown' || (e.key === 'ArrowRight' && pop.kind === 'tags')) { go = list[(i + 1) % list.length]; }
        if (e.key === 'ArrowUp' || (e.key === 'ArrowLeft' && pop.kind === 'tags')) {
            go = list[i < 0 ? list.length - 1 : (i - 1 + list.length) % list.length];
        }
        if (e.key === 'Home') { go = list[0]; }
        if (e.key === 'End') { go = list[list.length - 1]; }
        if (e.key === 'Tab') { closePop(false); return; }
        if (go) { e.preventDefault(); go.focus(); }
    }, true);
    document.addEventListener('pointerdown', function (e) {
        if (pop && !pop.el.contains(e.target) && !pop.anchor.contains(e.target)) { closePop(false); }
    }, true);
    window.addEventListener('resize', function () { placePop(); fitInfo(ctx); });
    document.addEventListener('shown.bs.modal', function () { fitInfo(ctx); });
    document.addEventListener('scroll', function () { placePop(); }, true);

    // the target menu
    function openTargetMenu(c, keyboard) {
        if (c.phase !== 'edit') { return; }
        c.toggle.scrollIntoView({ block: 'nearest' });
        var count = c.choice.candidates.length;
        var box = openPop('target', c.toggle, 'eei-menu', function () { return menuHtml(c); },
            { prefer: 'up', align: 'end', cols: count > 6 ? 2 : 1, maxCols: 3, label: STRINGS.chooseTarget, keyboard: keyboard });
        box.addEventListener('click', function (e) {
            var item = e.target.closest('[data-target]');
            if (!item) { return; }
            var id = item.getAttribute('data-target');
            closePop(e.detail === 0);
            setTarget(c, id === 'new' ? 'new' : Number(id));
        });
    }

    function menuHtml(c) {
        var ch = c.choice;
        var items = ch.candidates.map(function (x) {
            var meta = esc(t('updated', { age: age(x.timestamp) })) + esc(STRINGS.sep) + esc(n(x.attribute_count, 'attrOne', 'attrMany'));
            var badges = (x.merged ? '<span class="eei-badge eei-badge-merged">' + esc(STRINGS.merged) + '</span>' : '')
                + (x.published ? '<span class="eei-badge eei-badge-pub">' + esc(STRINGS.published) + '</span>' : '');
            return '<button type="button" class="eei-item" role="menuitemradio" aria-checked="' + (c.target === x.id)
                + '" data-target="' + x.id + '">'
                + '<span class="eei-item-ico"><i class="fas fa-code-branch"></i></span>'
                + '<span class="eei-item-body"><span class="eei-item-title"><span class="eei-item-id">' + esc(t('extId', { id: x.id })) + '</span>'
                + '<span class="eei-item-info" title="' + esc(x.info) + '">' + esc(x.info) + '</span></span>'
                + '<span class="eei-item-meta">' + meta + badges + '</span></span>'
                + '<span class="eei-item-check"><i class="fas fa-check"></i></span></button>';
        }).join('');
        var html = '<div class="eei-pop-head">' + esc(t('menuHead', { org: ch.base.orgc.name })) + '</div>'
            + '<div class="eei-menu-list">' + items + '</div>'
            + '<div class="eei-divider"></div>'
            + '<button type="button" class="eei-item eei-item-new" role="menuitemradio" aria-checked="' + (c.target === 'new') + '" data-target="new">'
            + '<span class="eei-item-ico"><i class="fas fa-circle-plus"></i></span>'
            + '<span class="eei-item-body"><span class="eei-item-name">' + esc(STRINGS.newItem) + '</span>'
            + '<span class="eei-item-meta">' + esc(STRINGS.newItemMeta) + '</span></span>'
            + '<span class="eei-item-check"><i class="fas fa-check"></i></span></button>';
        if (ch.more_candidates) {
            html += '<div class="eei-note"><i class="fas fa-ellipsis"></i><span>'
                + esc(n(ch.more_candidates, 'moreOne', 'moreMany')) + '</span></div>';
        }
        return html;
    }

    function setTarget(c, target) {
        if (c.target === target) { return; }
        c.target = target;
        c.errors = null;
        c.failure = null;
        renderSplit(c);
        renderDock(c);
        refreshCaps(c);
        syncInputs(c);
    }

    // the tag panel: the taxonomy's tags as one collection, each unit a checkbox
    function openTagPanel(c, anchor, keyboard) {
        if (c.phase !== 'edit' || !c.choice.tags) { return; }
        var head = c.target === 'new' ? STRINGS.tagHeadNew : t('tagHeadExisting', { id: c.target });
        var box = openPop('tags', anchor, 'eei-tagpop', function () {
            return '<div class="eei-pop-head">' + esc(head) + '</div>'
                + '<div class="eei-tg-panel">' + tagCollection(c.choice.tags.entries, { wideAt: 2 }) + '</div>'
                + '<div class="eei-pop-note">' + esc(STRINGS.tagFoot) + '</div>';
        }, { prefer: 'up', align: 'start', role: 'dialog', label: head, keyboard: keyboard, after: function (root) { dressToggles(c, root); } });
        box.addEventListener('click', function (e) {
            var tog = e.target.closest('.eei-tog');
            if (!tog || tog.getAttribute('aria-disabled') === 'true') { return; }
            var entry = entryOf(c, tog.getAttribute('data-tag-name'));
            var on = !ticked(c, entry);
            c.userTicks[entry.name] = on;
            tog.setAttribute('aria-checked', on ? 'true' : 'false');
            renderTagLine(c);
            syncInputs(c);
        });
    }

    function dressToggles(c, root) {
        unitsOf(root).forEach(function (unit) {
            var entry = entryOf(c, unit.getAttribute('data-tag-name'));
            var set = carried(c, entry.name);
            unit.classList.add('eei-tog');
            unit.classList.toggle('is-set', set);
            unit.setAttribute('role', 'menuitemcheckbox');
            unit.setAttribute('tabindex', '0');
            unit.setAttribute('aria-checked', set || ticked(c, entry) ? 'true' : 'false');
            if (set) { unit.setAttribute('aria-disabled', 'true'); }
            // A note on the chip's title, as TagChips writes one
            var chip = unit.querySelector('.hg-chip');
            var note = set ? STRINGS.tagSet : entry.description;
            if (chip && note) { chip.title = chip.title + '\n\n' + note; }
            unit.insertAdjacentHTML('afterbegin', '<span class="eei-tog-box" aria-hidden="true"><i class="fas fa-'
                + (set ? 'lock' : 'check') + '"></i></span>');
        });
    }

    /*
     * The one distribution picker: a result's levels wider than the origin's
     * reach are locked; for the new extension itself, which the server does
     * not cap, they say what they do to the results that inherit it.
     */
    function toggleDistPicker(c, anchor, sel, keyboard) {
        if (pop && pop.kind === 'dist' && pop.anchor === anchor) { closePop(keyboard); return; }
        openDistPicker(c, anchor, sel, keyboard);
    }

    function openDistPicker(c, anchor, sel, keyboard) {
        if (!sel || c.phase !== 'edit') { return; }
        var own = sel.getAttribute('data-f') === 'distribution';
        var box = openPop('dist', anchor, 'eei-distpop', function () { return distHtml(c, sel, own); },
            { prefer: own ? 'up' : 'down', align: 'start', label: own ? STRINGS.pickerHeadNew : STRINGS.pickerHead, keyboard: keyboard });
        box.addEventListener('click', function (e) {
            var item = e.target.closest('[data-level]');
            if (!item || item.getAttribute('aria-disabled') === 'true') { return; }
            closePop(e.detail === 0);
            setDist(sel, item.getAttribute('data-level'));
        });
    }

    function distHtml(c, sel, own) {
        var cur = Number(sel.value);
        var tl = targetLevel(c);
        var anyWide = false;
        var items = [].map.call(sel.options, function (o) {
            var v = Number(o.value);
            var wide = levelOff(c, v);
            var off = wide && !own;
            anyWide = anyWide || wide;
            var extra = '';
            if (v === 5) {
                extra = c.target === 'new' ? t('inheritAsNew', { label: levelName(c, tl) }) : t('inheritAs', { id: c.target, label: levelName(c, tl) });
            } else if (own && wide) {
                extra = STRINGS.inheritCapped;
            }
            return '<button type="button" class="eei-item eei-lvl' + (off ? ' is-off' : '') + '" role="menuitemradio" aria-checked="'
                + (v === cur) + '"' + (off ? ' aria-disabled="true"' : '') + ' data-level="' + v + '">'
                + badge(v)
                + '<span class="eei-item-body"><span>' + esc(STRINGS.levels[v] || o.textContent) + '</span>'
                + (extra ? '<span class="eei-item-meta">' + esc(extra) + '</span>' : '') + '</span>'
                + (off ? '<i class="fas fa-lock eei-lvl-lock" aria-hidden="true"></i>' : '<span class="eei-item-check"><i class="fas fa-check"></i></span>')
                + '</button>';
        }).join('');
        var lead = own ? '<strong>' + esc(t('capLineNone', { label: c.choice.cap.label })) + '</strong> ' : '';
        return '<div class="eei-pop-head">' + esc(own ? STRINGS.pickerHeadNew : STRINGS.pickerHead) + '</div>' + items
            + (anyWide ? '<div class="eei-pop-why"><i class="fas fa-lock"></i><span>' + lead + esc(c.choice.cap.message) + '</span></div>' : '');
    }

    // ---------- the import ----------
    function onSubmit(c, e) {
        if (c.phase !== 'edit') {
            e.preventDefault();
            e.stopImmediatePropagation();
            return;
        }
        if (c.kind === 'legacy') {
            var rows = [].filter.call(c.body.querySelectorAll('#ftCards .ft-row'), function (r) { return r.dataset.removed !== '1'; });
            if (!rows.length) { return; }
            c.sentRows = rows;
        }
        closePop(false);
        c.errors = null;
        c.failure = null;
        syncInputs(c);
        c.phase = 'pending';
        renderSplit(c);
        renderDock(c);
    }

    function onAnswer(c, status, body) {
        if (!c || c !== ctx || c.phase !== 'pending') { return; }
        if (status === 200 && body && body.outcome) {
            c.answer = body;
            c.phase = 'done';
            renderDoneAll(c);
            return;
        }
        c.phase = 'edit';
        c.submit.disabled = false;
        if (body && typeof body === 'object' && body.errors) {
            c.errors = Object.assign({}, body.errors);
        } else {
            c.failure = { status: status };
        }
        renderAll(c);
        var bad = c.dock.querySelector('.is-invalid');
        if (bad) { bad.focus(); }
    }

    function renderDoneAll(c) {
        renderSplit(c);
        clearCaps(c);
        c.scope.classList.add('eei-ro');
        renderDone(c);
        paintOutcome(c);
        renderDoneButtons(c);
    }

    function clearCaps(c) {
        c.body.querySelectorAll('.eei-why, .eei-why-row, .eei-face-lock, .eei-lockpill').forEach(function (x) { x.remove(); });
        c.body.querySelectorAll('.eei-capped').forEach(function (x) { x.classList.remove('eei-capped'); });
        c.body.querySelectorAll('.eei-dface').forEach(function (face) {
            paintFace(c, face, false);
            face.disabled = true;
        });
        c.capline.hidden = true;
        c.bar.classList.remove('eei-bar-tight');
    }

    function resultList(c) {
        var res = c.answer.outcome.results;
        if (c.kind === 'legacy') {
            var arr = Array.isArray(res) ? res : Object.keys(res).sort(function (a, b) { return a - b; }).map(function (k) { return res[k]; });
            return arr.map(function (r, i) {
                var row = c.sentRows && c.sentRows[i];
                return { r: r, el: row, value: row ? row.dataset.value : '' };
            });
        }
        return Object.keys(res).map(function (uuid) {
            var node = c.scope.querySelector('.om-object[data-uuid="' + uuid + '"], .om-attr[data-uuid="' + uuid + '"], .om-report[data-uuid="' + uuid + '"]');
            var value = node ? (node.getAttribute('data-value') || node.getAttribute('data-name') || '') : '';
            return { r: res[uuid], el: node, value: value };
        });
    }

    function renderDone(c) {
        var a = c.answer;
        var o = a.outcome;
        var k = o.counts;
        var ext = a.extension;
        var org = c.choice.base.orgc.name;
        var tone, icon, head;
        if (!ext) {
            tone = 'is-none'; icon = 'fa-circle-minus'; head = '<strong>' + esc(STRINGS.doneNone) + '</strong>';
        } else {
            var info = '<span class="eei-done-info" title="' + esc(ext.info) + '">' + esc(ext.info) + '</span>';
            if (k.saved > 0) {
                tone = ''; icon = 'fa-circle-check';
                head = '<strong>' + esc(t(ext.created ? 'doneCreated' : 'doneInto', { id: ext.id })) + '</strong>' + info;
            } else if (k.existing > 0) {
                tone = 'is-same'; icon = 'fa-circle-check';
                head = '<strong>' + esc(t('doneSame', { id: ext.id })) + '</strong>' + info;
            } else {
                tone = 'is-none'; icon = 'fa-circle-minus';
                head = '<strong>' + esc(t('doneNothingInto', { id: ext.id })) + '</strong>' + info;
            }
        }
        var parts = [];
        if (k.saved) { parts.push(n(k.saved, 'cSaved', 'cSaved')); }
        if (k.capped) { parts.push(fill(STRINGS.cCapped, { n: k.capped, label: c.choice.cap.label })); }
        if (k.existing) { parts.push(n(k.existing, 'cExisting', 'cExisting')); }
        if (k.attributes_failed) { parts.push(n(k.attributes_failed, 'cAttrFailed', 'cAttrFailed')); }
        if (k.failed) { parts.push(n(k.failed, 'cFailed', 'cFailed')); }
        var list = resultList(c);
        var base = list.filter(function (x) { return x.r.state === 'skipped' && x.r.reason === 'base'; });
        var other = list.filter(function (x) { return x.r.state === 'skipped' && x.r.reason !== 'base'; });
        if (k.skipped) {
            var why = [];
            if (base.length === 1) { why.push(t('whyBaseOne', { value: base[0].value, org: org })); }
            if (base.length > 1) { why.push(n(base.length, 'whyBaseOne', 'whyBaseMany', { org: org })); }
            other.forEach(function (x) {
                why.push(x.value ? t('whyItem', { value: x.value, why: x.r.message || STRINGS.whyTemplate }) : (x.r.message || STRINGS.whyTemplate));
            });
            parts.push(why.length
                ? t('skippedWhy', { count: n(k.skipped, 'cSkipped', 'cSkipped'), why: why.join(STRINGS.whyJoin) })
                : n(k.skipped, 'cSkipped', 'cSkipped'));
        }
        var html = '<i class="fas ' + icon + ' eei-done-ico" aria-hidden="true"></i>'
            + '<div class="eei-done-head">' + head + '</div>'
            + '<div class="eei-done-line">' + parts.map(esc).join('<span class="eei-done-sep">·</span>') + '</div>';
        var tg = a.tags || { added: [], present: [], refused: [] };
        var tagSet = function (cap, names) {
            return '<span class="eei-tg-group"><span class="eei-tg-cap">' + esc(cap) + '</span>'
                + tagCollection(names.map(function (name) { return entryOf(c, name); })) + '</span>';
        };
        if (ext && (tg.added.length || tg.present.length || tg.refused.length)) {
            var bits = '';
            if (tg.added.length) { bits += tagSet(tg.added.length === 1 ? STRINGS.tagAddedOne : STRINGS.tagAddedMany, tg.added); }
            if (tg.present.length) { bits += tagSet(STRINGS.tagPresent, tg.present); }
            if (tg.refused.length) { bits += tagSet(STRINGS.tagRefused, tg.refused); }
            html += '<div class="eei-done-line">' + bits + '</div>';
        }
        c.dock.className = 'eei-dock eei-dock-done ' + tone;
        c.dock.setAttribute('aria-busy', 'false');
        c.dock.setAttribute('role', 'status');
        c.dock.innerHTML = html;
    }

    function paintOutcome(c) {
        var org = c.choice.base.orgc.name;
        resultList(c).forEach(function (x) {
            if (!x.el) { return; }
            var r = x.r;
            var cls, icon, label;
            if (r.state === 'saved') {
                cls = 'saved'; icon = 'fa-check'; label = STRINGS.rowSaved;
                if (r.capped) { label += STRINGS.sep + t('rowCapped', { label: c.choice.cap.label }); }
            } else if (r.state === 'existing') {
                cls = 'existing'; icon = 'fa-equals'; label = STRINGS.rowExisting;
            } else if (r.state === 'skipped') {
                cls = 'skipped'; icon = 'fa-ban'; label = STRINGS.rowSkipped;
            } else {
                cls = 'failed'; icon = 'fa-xmark'; label = STRINGS.rowFailed;
            }
            var lock = r.capped ? '<i class="fas fa-lock"></i>' : '';
            var pill = '<span class="eei-state eei-state-' + cls + '"><i class="fas ' + icon + '"></i>' + esc(label) + lock + '</span>';
            var note = '';
            if (r.state === 'skipped') {
                note = r.reason === 'base' ? t('rowSkippedBase', { org: org }) : (r.message || STRINGS.whyTemplate);
            }
            if (r.state === 'failed' && r.message) { note = r.message; }
            if (r.attributes_failed) { note = n(r.attributes_failed, 'rowAttrFailed', 'rowAttrFailed'); }
            var noteHtml = note ? '<span class="eei-state-note">' + esc(note) + '</span>' : '';
            var node = x.el;
            if (node.classList.contains('om-object')) {
                var aside = node.querySelector('.ov-obj-aside');
                if (aside) { aside.insertAdjacentHTML('afterbegin', pill); }
                if (noteHtml) {
                    node.querySelector('.accordion-header').insertAdjacentHTML('afterend', '<div class="eei-why-obj">' + noteHtml + '</div>');
                }
            } else if (node.classList.contains('om-report')) {
                node.querySelector('.card-body .flex-grow-1').insertAdjacentHTML('beforeend', '<div class="eei-state-wrap">' + pill + noteHtml + '</div>');
            } else if (node.classList.contains('om-attr')) {
                node.children[2].insertAdjacentHTML('beforeend', '<div class="eei-state-wrap">' + pill + noteHtml + '</div>');
            } else {
                // A legacy row: its last cell is free once the row is read-only, so rows keep their height.
                node.lastElementChild.insertAdjacentHTML('beforeend', '<span class="eei-state-inline">' + noteHtml + pill + '</span>');
            }
        });
    }

    function renderDoneButtons(c) {
        var group = c.split.parentElement;
        [].forEach.call(group.children, function (b) {
            if (b.getAttribute('data-bs-dismiss') === 'modal') { b.hidden = true; }
        });
        var close = el('button', 'btn btn-sm btn-outline-secondary', '<i class="fas fa-times me-1"></i>' + esc(STRINGS.close));
        close.type = 'button';
        close.setAttribute('data-bs-dismiss', 'modal');
        group.appendChild(close);
        if (c.answer.extension) {
            var open = el('a', c.submit.className.replace(/\beei-\S+/g, ''), '<i class="fas fa-code-branch me-1"></i>' + esc(STRINGS.openExtended));
            open.href = (typeof baseurl !== 'undefined' ? baseurl : '') + '/events/view/' + c.answer.base_event_id + '/extended:1';
            group.appendChild(open);
        }
        c.dock.tabIndex = -1;
        c.dock.focus({ preventScroll: true });
    }

    function ctxOf(container) {
        return ctx && ctx.body === container ? ctx : null;
    }

    window.EnrichmentExtensionImport = {
        mount: mount,
        // The response of the template's Import request, on the extension path.
        answered: function (container, response) {
            var c = ctxOf(container);
            return response.text().then(function (text) {
                var body = null;
                try { body = JSON.parse(text); } catch (e) { /* an error page */ }
                onAnswer(c, response.status, body);
            });
        },
        failed: function (container) {
            onAnswer(ctxOf(container), 0, null);
        },
    };
})();

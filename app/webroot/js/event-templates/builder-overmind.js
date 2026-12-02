/*
 * MISP Event Templates — Overmind-theme template editor.
 *
 * One Alpine component (`etBuilder`) behind the add/edit modal: four steps
 * (Identity, Form, Event defaults, Review) over the same state. The save and
 * validate request bodies keep the shape the controller, EventTemplateValidator
 * and EventTemplateInstantiator read.
 *
 * definition.structure stays a flat array, as the user form reads it: a
 * section opens a step and owns every element up to the next section. The
 * editor draws those groups, moves elements between them by position, and
 * writes `parent` back from the position when it saves.
 */
(function () {
    'use strict';

    // shell.ctp sets window.ET_BUILDER_CONFIG after this file loads.
    function getCfg() {
        return window.ET_BUILDER_CONFIG || {};
    }

    const ELEMENT_TYPES = {
        section: (id) => ({type: 'section', id, label: 'New section', help: ''}),
        text_block: (id) => ({type: 'text_block', id, content: ''}),
        attribute_field: (id) => ({
            type: 'attribute_field', id, label: 'New question', help: '',
            mandatory: false, repeatable: false,
            misp: {category: '', type: '', to_ids_default: false, comment_template: '', default_value: ''}
        }),
        object_field: (id) => ({
            type: 'object_field', id, label: 'New object', help: '',
            mandatory: false, repeatable: false,
            object_template: {uuid: '', name: '', minimum_version: 0},
            relations: []
        }),
        tag_field: (id) => ({
            type: 'tag_field', id, label: 'New tag question', help: '',
            mandatory: false, multiple: true, restrict_taxonomies: []
        }),
        galaxy_field: (id) => ({
            type: 'galaxy_field', id, label: 'New galaxy question', help: '',
            mandatory: false, multiple: false, restrict_galaxy_types: []
        }),
        file_field: (id) => ({
            type: 'file_field', id, label: 'New file', help: '',
            mandatory: false, repeatable: false, as: 'attachment'
        }),
        event_report: (id) => ({
            type: 'event_report', id, label: 'New report', help: '',
            mandatory: false, default_content: ''
        }),
        object_reference: (id) => ({
            type: 'object_reference', id, from: '', to: '', relationship_type: 'related-to', comment: ''
        })
    };

    const ID_PREFIX = {
        section: 'section', text_block: 'note', attribute_field: 'attr', object_field: 'obj',
        tag_field: 'tags', galaxy_field: 'gal', file_field: 'file', event_report: 'report',
        object_reference: 'ref'
    };

    // The element types the schema lets carry `parent`.
    const PARENT_TYPES = ['attribute_field', 'object_field', 'tag_field', 'galaxy_field', 'file_field', 'event_report'];
    const FIELD_TYPES = PARENT_TYPES;
    const STEPS = ['identity', 'form', 'event', 'review'];

    function uuidv4() {
        if (window.crypto && window.crypto.randomUUID) {
            return window.crypto.randomUUID();
        }
        return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
            const r = (Math.random() * 16) | 0;
            const v = c === 'x' ? r : (r & 0x3) | 0x8;
            return v.toString(16);
        });
    }

    function getDeep(obj, path) {
        return path.split('.').reduce((cur, part) => (cur == null ? undefined : cur[part]), obj);
    }

    function setDeep(obj, path, value) {
        const parts = path.split('.');
        let cur = obj;
        for (let i = 0; i < parts.length - 1; i += 1) {
            if (cur[parts[i]] == null || typeof cur[parts[i]] !== 'object') {
                cur[parts[i]] = {};
            }
            cur = cur[parts[i]];
        }
        cur[parts[parts.length - 1]] = value;
    }

    function clone(o) { return JSON.parse(JSON.stringify(o)); }

    function alpineInit() {
        window.Alpine.data('etBuilder', () => {
            const cfg = getCfg();
            const t = cfg.texts || {};
            const labelCfg = cfg.labels || {};
            // What the chips need beyond the definition: tag colours, and each
            // cluster's tag name and galaxy, filled as the browser picks.
            const labelInfo = {
                tags: Object.assign({}, (labelCfg.details && labelCfg.details.tags) || {}),
                clusters: Object.assign({}, (labelCfg.details && labelCfg.details.clusters) || {})
            };
            // Kept out of Alpine's reach: the browser is not reactive data.
            let labelBrowser = null;
            let labelReveal = null;
            return {
                envelope: {name: '', description: '', distribution: 0, misp_default: 0, exposed: 0},
                definition: {schema_version: 1, uuid: '', name: '', event_defaults: {distribution: 0}, structure: []},
                step: 'identity',
                openId: null,
                expanded: {},
                errors: [],
                saving: false,
                validated: null,
                validating: false,
                attrCategories: cfg.attrCategories || {},
                objectTemplates: cfg.objectTemplates || [],
                multipickerSources: cfg.multipickerSources || {},
                txt: t,
                relationCache: {},
                relationFilter: '',
                labelKind: 'tag',
                confirmId: null,

                init() {
                    Object.assign(this.envelope, clone(cfg.envelope || {}));
                    this.definition = clone(cfg.definition || this.definition);
                    if (!this.definition.uuid) {
                        this.definition.uuid = uuidv4();
                    }
                    if (!this.definition.event_defaults || typeof this.definition.event_defaults !== 'object') {
                        this.definition.event_defaults = {};
                    }
                    if (!Array.isArray(this.definition.structure)) {
                        this.definition.structure = [];
                    }
                    const first = this.definition.structure.find((el) => el.type === 'section');
                    if (first) {
                        this.expanded[first.id] = true;
                    }
                    this.$watch('step', (step) => {
                        this.confirmId = null;
                        if (step === 'event') { this.$nextTick(() => this.mountLabels()); } else { this.unmountLabels(); }
                    });
                    const modal = this.$root.closest('.modal');
                    if (modal) { modal.addEventListener('hidden.bs.modal', () => this.unmountLabels(), {once: true}); }
                },

                // ---------- steps ----------

                get stepIndex() { return STEPS.indexOf(this.step); },
                go(step) {
                    this.step = step;
                    if (step === 'review') {
                        this.validate();
                    }
                    const body = this.$root.querySelector('.etb-body');
                    if (body) { body.scrollTop = 0; }
                },
                next() { if (this.stepIndex < STEPS.length - 1) { this.go(STEPS[this.stepIndex + 1]); } },
                back() { if (this.stepIndex > 0) { this.go(STEPS[this.stepIndex - 1]); } },
                stepState(step) {
                    const i = STEPS.indexOf(step);
                    if (i === this.stepIndex) { return 'now'; }
                    if (step === 'identity' && !this.envelope.name.trim()) { return 'warn'; }
                    return i < this.stepIndex ? 'done' : 'next';
                },
                stepMark(step) {
                    const state = this.stepState(step);
                    if (state === 'done') { return '✓'; }
                    if (state === 'warn') { return '!'; }
                    return String(STEPS.indexOf(step) + 1);
                },

                // ---------- the form, read by position ----------

                isField(el) { return el && FIELD_TYPES.indexOf(el.type) !== -1; },
                get groups() {
                    const groups = [];
                    let current = {key: '', section: null, items: []};
                    this.definition.structure.forEach((el) => {
                        if (el.type === 'section') {
                            groups.push(current);
                            current = {key: el.id, section: el, items: []};
                        } else if (el.type !== 'object_reference') {
                            current.items.push(el);
                        }
                    });
                    groups.push(current);
                    return groups;
                },
                get leading() { return this.groups[0]; },
                get leadingNotes() { return this.leading.items.filter((el) => el.type === 'text_block'); },
                get leadingFields() { return this.leading.items.filter((el) => el.type !== 'text_block'); },
                get sections() { return this.groups.slice(1); },
                get fieldCount() { return this.definition.structure.filter((el) => this.isField(el)).length; },
                get mandatoryCount() {
                    return this.definition.structure.filter((el) => this.isField(el) && el.mandatory).length;
                },
                countText(items) {
                    const fields = items.filter((el) => this.isField(el));
                    const n = fields.length;
                    const m = fields.filter((el) => el.mandatory).length;
                    if (n === 0) { return t.noField || 'No field'; }
                    const head = n === 1 ? (t.oneField || '1 field') : (t.fields || '%s fields').replace('%s', n);
                    if (m === 0) { return head + ' · ' + (t.optional || 'optional'); }
                    if (m === n) { return head + ' · ' + (t.mandatory || 'mandatory'); }
                    return head + ' · ' + (t.nMandatory || '%s mandatory').replace('%s', m);
                },
                sectionNumber(key) {
                    return this.sections.findIndex((g) => g.key === key) + 1;
                },
                fieldsSummary(items) {
                    return items.filter((el) => el.type !== 'text_block').map((el) => {
                        const m = this.makes(el);
                        return (el.label || el.id) + (el.mandatory ? ' *' : '') + ' — ' + (m.lead ? m.lead + ' ' : '') + m.code + (m.extra ? ', ' + m.extra : '');
                    }).join(' · ') || (t.noField || 'No field');
                },
                isExpanded(key) { return !!this.expanded[key]; },
                toggleSection(key) { this.expanded[key] = !this.expanded[key]; },
                showSection(key) {
                    this.step = 'form';
                    this.expanded[key] = true;
                    this.$nextTick(() => {
                        const card = this.$root.querySelector('[data-etb-section="' + key + '"]');
                        if (card) { card.scrollIntoView({behavior: 'smooth', block: 'start'}); }
                    });
                },

                // ---------- what a field creates ----------

                makes(el) {
                    const multiple = !!el.multiple;
                    switch (el.type) {
                        case 'attribute_field': {
                            const misp = el.misp || {};
                            return {lead: misp.category ? misp.category + ' ›' : '', code: misp.type || (t.noType || 'no type yet')};
                        }
                        case 'object_field': {
                            const ot = el.object_template || {};
                            return {
                                lead: t.object || 'Object',
                                code: ot.name ? ot.name + (ot.minimum_version ? ' v' + ot.minimum_version : '') : (t.noTemplate || 'no template yet'),
                                extra: this.relationsText(el)
                            };
                        }
                        case 'tag_field': {
                            const tx = el.restrict_taxonomies || [];
                            return {lead: multiple ? (t.tagsFrom || 'Tags from') : (t.oneTagFrom || 'One tag from'), code: tx.length ? tx.join(', ') : (t.anyTaxonomy || 'any taxonomy')};
                        }
                        case 'galaxy_field': {
                            const gt = el.restrict_galaxy_types || [];
                            return {lead: multiple ? (t.clustersFrom || 'Clusters from') : (t.oneClusterFrom || 'One cluster from'), code: gt.length ? gt.join(', ') : (t.anyGalaxy || 'any galaxy')};
                        }
                        case 'file_field':
                            return {lead: t.savedAs || 'Saved as', code: el.as || 'attachment'};
                        case 'event_report':
                            return {lead: t.report || 'Report', code: 'markdown'};
                    }
                    return {lead: '', code: el.type};
                },
                relationsText(el) {
                    const ot = el.object_template || {};
                    const rels = this.relationCache[ot.uuid];
                    const offered = (el.relations || []).length;
                    if (!ot.uuid) { return ''; }
                    if (!rels) { return offered ? (t.nInForm || '%s in the form').replace('%s', offered) : (t.allInForm || 'every attribute in the form'); }
                    if (!offered) { return (t.allInForm || 'every attribute in the form'); }
                    return (t.nOfM || '%1$s of %2$s attributes in the form').replace('%1$s', offered).replace('%2$s', rels.length);
                },
                kindName(el) { return (cfg.kindNames || {})[el.type] || el.type; },
                kindTone(el) { return (cfg.kindTones || {})[el.type] || 'other'; },
                kindIcon(el) { return (cfg.kindIcons || {})[el.type] || 'fas fa-circle'; },
                inTitle(id) {
                    return (this.definition.event_defaults.info_template || '').indexOf('{{field:' + id + '}}') !== -1;
                },
                usedBy(id) {
                    const uses = [];
                    if (this.inTitle(id)) { uses.push(t.theTitle || 'the event title'); }
                    const refs = this.definition.structure.filter((el) => el.type === 'object_reference' && (el.from === id || el.to === id)).length;
                    if (refs) { uses.push(refs === 1 ? (t.oneLink || '1 link') : (t.nLinks || '%s links').replace('%s', refs)); }
                    return uses.join(', ');
                },

                // ---------- edits ----------

                find(id) { return this.definition.structure.find((el) => el.id === id) || null; },
                get(id, path) {
                    const el = this.find(id);
                    const v = el ? getDeep(el, path) : undefined;
                    return v == null ? '' : v;
                },
                set(id, path, value) {
                    const el = this.find(id);
                    if (!el) { return; }
                    setDeep(el, path, value);
                    if (path === 'misp.category') {
                        const types = this.attrCategories[value] || [];
                        if (el.misp.type && types.indexOf(el.misp.type) === -1) {
                            el.misp.type = '';
                        }
                    }
                },
                typesFor(id) {
                    return this.attrCategories[this.get(id, 'misp.category')] || [];
                },
                newId(type) {
                    const prefix = ID_PREFIX[type] || 'el';
                    const taken = {};
                    this.definition.structure.forEach((el) => { taken[el.id] = true; });
                    let n = 1;
                    while (taken[prefix + '_' + n]) { n += 1; }
                    return prefix + '_' + n;
                },
                // Where a group ends in the flat array: the next section, or the end.
                groupEnd(key) {
                    const s = this.definition.structure;
                    let i = key === '' ? 0 : s.findIndex((el) => el.id === key) + 1;
                    while (i < s.length && s[i].type !== 'section') { i += 1; }
                    return i;
                },
                add(type, key) {
                    const el = ELEMENT_TYPES[type](this.newId(type));
                    if (type === 'section') {
                        this.definition.structure.push(el);
                        this.expanded[el.id] = true;
                        this.$nextTick(() => {
                            const input = this.$root.querySelector('[data-etb-section="' + el.id + '"] .etb-section-title');
                            if (input) { input.focus(); input.select(); }
                        });
                        return;
                    }
                    this.definition.structure.splice(this.groupEnd(key), 0, el);
                    if (key) { this.expanded[key] = true; }
                    this.open(el.id);
                },
                open(id) {
                    this.confirmId = null;
                    this.openId = this.openId === id ? null : id;
                    this.relationFilter = '';
                    const el = this.find(id);
                    if (el && el.type === 'object_field' && el.object_template && el.object_template.uuid) {
                        this.loadRelations(el.object_template.uuid);
                    }
                },
                remove(id) {
                    const el = this.find(id);
                    if (!el) { return; }
                    this.confirmId = null;
                    // Links to a removed object go with it.
                    this.definition.structure = this.definition.structure.filter((e) =>
                        e.id !== id && !(e.type === 'object_reference' && (e.from === id || e.to === id))
                    );
                    if (this.openId === id) { this.openId = null; }
                },
                removeSection(key) {
                    const s = this.definition.structure;
                    const start = s.findIndex((el) => el.id === key);
                    if (start === -1) { return; }
                    const end = this.groupEnd(key);
                    this.confirmId = null;
                    const gone = s.slice(start, end).map((el) => el.id);
                    this.definition.structure = s.filter((el, i) =>
                        (i < start || i >= end) && !(el.type === 'object_reference' && (gone.indexOf(el.from) !== -1 || gone.indexOf(el.to) !== -1))
                    );
                },
                // The inline confirmation that replaces a dialog box: the strip
                // shows where the Remove button was, focused on its own Remove.
                askRemove(id) {
                    this.confirmId = id;
                    this.focusLater('[data-confirm-remove="' + id + '"]');
                },
                cancelRemove(id) {
                    this.confirmId = null;
                    this.focusLater('[data-ask-remove="' + id + '"]');
                },
                // x-show reveals later than $nextTick: wait for the button to show.
                focusLater(selector) {
                    let tries = 20;
                    const attempt = () => {
                        const btn = this.$root.querySelector(selector);
                        if (btn && btn.offsetParent !== null) { btn.focus(); return; }
                        if (--tries > 0) { requestAnimationFrame(attempt); }
                    };
                    this.$nextTick(attempt);
                },
                removeQuestion(id) {
                    const el = this.find(id);
                    if (!el) { return ''; }
                    if (el.type === 'section') {
                        const n = this.definition.structure.slice(this.definition.structure.indexOf(el) + 1, this.groupEnd(id)).length;
                        const name = el.label || t.untitled || '';
                        return n ? (t.askRemoveSectionN || 'Remove the section %1$s and its %2$s elements?').replace('%1$s', '«' + name + '»').replace('%2$s', n)
                            : (t.askRemoveSection || 'Remove the section %s?').replace('%s', '«' + name + '»');
                    }
                    if (el.type === 'text_block') { return t.askRemoveNote || 'Remove this note?'; }
                    return (t.askRemoveField || 'Remove the field %s?').replace('%s', '«' + (el.label || el.id) + '»');
                },
                removeConsequence(id) {
                    const el = this.find(id);
                    if (!el) { return ''; }
                    let ids = [id];
                    if (el.type === 'section') {
                        const s = this.definition.structure;
                        ids = s.slice(s.indexOf(el), this.groupEnd(id)).map((x) => x.id);
                    }
                    const inTitle = ids.some((x) => this.inTitle(x));
                    const links = this.definition.structure.filter((x) => x.type === 'object_reference' && (ids.indexOf(x.from) !== -1 || ids.indexOf(x.to) !== -1)).length;
                    const out = [];
                    if (inTitle) { out.push(t.leavesTitle || 'The event title still names it: edit the title in Event defaults.'); }
                    if (links) { out.push((links === 1 ? (t.linkGoes || 'Its link to another object goes with it.') : (t.linksGo || 'Its %s links to other objects go with it.')).replace('%s', links)); }
                    return out.join(' ');
                },
                moveSection(key, delta) {
                    const blocks = this.sectionBlocks();
                    const i = blocks.findIndex((b, n) => n > 0 && b[0].id === key);
                    const j = i + delta;
                    if (i < 1 || j < 1 || j >= blocks.length) { return; }
                    const moved = blocks.splice(i, 1)[0];
                    blocks.splice(j, 0, moved);
                    this.definition.structure = [].concat.apply([], blocks);
                },
                // The structure cut into [leading elements] then one block per section.
                sectionBlocks() {
                    const blocks = [[]];
                    this.definition.structure.forEach((el) => {
                        if (el.type === 'section') { blocks.push([el]); } else { blocks[blocks.length - 1].push(el); }
                    });
                    return blocks;
                },

                // ---------- drag and drop ----------
                // Sortable moves the DOM; the move is undone and replayed on the
                // data, so Alpine stays the one drawing the list.

                // Sortable may still be loading: try again shortly.
                whenSortable(fn, tries) {
                    if (typeof window.Sortable !== 'undefined') { fn(); return; }
                    if ((tries || 0) < 20) { setTimeout(() => this.whenSortable(fn, (tries || 0) + 1), 150); }
                },
                bindItems($el) {
                    if (typeof window.Sortable === 'undefined') { this.whenSortable(() => this.bindItems($el)); return; }
                    window.Sortable.create($el, {
                        group: 'etb-items',
                        handle: '.etb-handle',
                        draggable: '.etb-item',
                        animation: 150,
                        ghostClass: 'etb-ghost',
                        onStart: (evt) => { this._drag = {from: evt.from, next: evt.item.nextSibling}; },
                        onEnd: (evt) => {
                            const id = evt.item.getAttribute('data-id');
                            const key = evt.to.getAttribute('data-group') || '';
                            const index = evt.newDraggableIndex;
                            this._drag.from.insertBefore(evt.item, this._drag.next);
                            this.moveItem(id, key, index);
                        }
                    });
                },
                moveItem(id, key, index) {
                    const s = this.definition.structure.slice();
                    const from = s.findIndex((el) => el.id === id);
                    if (from === -1) { return; }
                    const el = s.splice(from, 1)[0];
                    let start = key === '' ? 0 : s.findIndex((e) => e.id === key) + 1;
                    let end = start;
                    while (end < s.length && s[end].type !== 'section') { end += 1; }
                    const visible = [];
                    for (let i = start; i < end; i += 1) {
                        if (s[i].type !== 'object_reference') { visible.push(i); }
                    }
                    s.splice(index < visible.length ? visible[index] : end, 0, el);
                    this.definition.structure = s;
                    if (key) { this.expanded[key] = true; }
                },
                bindSections($el) {
                    if (typeof window.Sortable === 'undefined') { this.whenSortable(() => this.bindSections($el)); return; }
                    window.Sortable.create($el, {
                        handle: '.etb-section-handle',
                        draggable: '.etb-section',
                        animation: 150,
                        ghostClass: 'etb-ghost',
                        onStart: (evt) => { this._drag = {from: evt.from, next: evt.item.nextSibling}; },
                        onEnd: (evt) => {
                            const key = evt.item.getAttribute('data-etb-section');
                            const index = evt.newDraggableIndex;
                            this._drag.from.insertBefore(evt.item, this._drag.next);
                            const blocks = this.sectionBlocks();
                            const i = blocks.findIndex((b, n) => n > 0 && b[0].id === key);
                            if (i === -1) { return; }
                            const moved = blocks.splice(i, 1)[0];
                            blocks.splice(index + 1, 0, moved);
                            this.definition.structure = [].concat.apply([], blocks);
                        }
                    });
                },

                // ---------- object fields ----------

                loadRelations(uuid) {
                    if (!uuid || this.relationCache[uuid]) { return Promise.resolve(this.relationCache[uuid] || []); }
                    return fetch(cfg.baseurl + '/object_templates/view/' + encodeURIComponent(uuid), {
                        credentials: 'same-origin',
                        headers: {'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
                    }).then((r) => {
                        if (!r.ok) { throw new Error('HTTP ' + r.status); }
                        return r.json();
                    }).then((data) => {
                        const rels = ((data && data.ObjectTemplateElement) || []).map((r) => ({
                            object_relation: String(r.object_relation || ''),
                            type: String(r.type || ''),
                            description: String(r.description || ''),
                            multiple: !!r.multiple,
                            ui_priority: parseInt(r['ui-priority'] || 0, 10)
                        })).filter((r) => r.object_relation !== '');
                        rels.sort((a, b) => (b.ui_priority - a.ui_priority) || a.object_relation.localeCompare(b.object_relation));
                        this.relationCache = Object.assign({}, this.relationCache, {[uuid]: rels});
                        return rels;
                    }).catch(() => []);
                },
                relationsOf(id) {
                    const uuid = this.get(id, 'object_template.uuid');
                    const all = this.relationCache[uuid] || [];
                    const q = this.relationFilter.trim().toLowerCase();
                    return q ? all.filter((r) => r.object_relation.indexOf(q) !== -1 || r.type.indexOf(q) !== -1) : all;
                },
                relationTotal(id) {
                    return (this.relationCache[this.get(id, 'object_template.uuid')] || []).length;
                },
                isOffered(id, rel) {
                    const el = this.find(id);
                    return !!(el && (el.relations || []).some((r) => r && r.object_relation === rel));
                },
                toggleRelation(id, rel) {
                    const el = this.find(id);
                    if (!el) { return; }
                    if (!Array.isArray(el.relations)) { el.relations = []; }
                    const i = el.relations.findIndex((r) => r && r.object_relation === rel);
                    if (i === -1) { el.relations.push({object_relation: rel}); } else { el.relations.splice(i, 1); }
                },
                setAllRelations(id, on) {
                    const el = this.find(id);
                    if (!el) { return; }
                    el.relations = on ? (this.relationCache[el.object_template.uuid] || []).map((r) => {
                        const kept = (el.relations || []).find((x) => x && x.object_relation === r.object_relation);
                        return kept || {object_relation: r.object_relation};
                    }) : [];
                },
                pickObjectTemplate(id, uuid) {
                    const el = this.find(id);
                    const ot = this.objectTemplates.find((o) => o.uuid === uuid);
                    if (!el || !ot || (el.object_template && el.object_template.uuid === uuid)) { return; }
                    el.object_template = {uuid: ot.uuid, name: ot.name, minimum_version: parseInt(ot.version, 10) || 0};
                    this.loadRelations(uuid).then((rels) => {
                        const cur = this.find(id);
                        if (cur && cur.object_template.uuid === uuid) {
                            cur.relations = rels.map((r) => ({object_relation: r.object_relation}));
                        }
                    });
                },
                initObjectTemplateSelect($el, id) {
                    if (typeof window.TomSelect === 'undefined') { return; }
                    const ts = new window.TomSelect($el, {
                        valueField: 'value',
                        labelField: 'text',
                        searchField: ['text', 'name', 'meta_category', 'description'],
                        options: this.objectTemplates.map((ot) => ({
                            value: ot.uuid,
                            text: ot.name + ' (v' + ot.version + ', ' + ot.meta_category + ')',
                            name: ot.name, meta_category: ot.meta_category, description: ot.description || ''
                        })),
                        placeholder: t.chooseTemplate || 'Choose an object template…',
                        create: false,
                        maxOptions: 500,
                        onChange: (uuid) => { if (uuid) { this.pickObjectTemplate(id, uuid); } }
                    });
                    ts.setValue(this.get(id, 'object_template.uuid'), true);
                },
                initMultipicker($el, id, source, field) {
                    if (typeof window.TomSelect === 'undefined') { return; }
                    const ts = new window.TomSelect($el, {
                        valueField: 'value',
                        labelField: 'text',
                        searchField: ['text', 'description'],
                        options: (this.multipickerSources[source] || []).map((it) => ({
                            value: it.value, text: it.label, description: it.description || ''
                        })),
                        placeholder: source === 'taxonomies' ? (t.anyTaxonomy || 'any taxonomy') : (t.anyGalaxy || 'any galaxy'),
                        create: false,
                        plugins: ['remove_button'],
                        hidePlaceholder: true,
                        maxOptions: 1000,
                        onChange: (vals) => {
                            this.set(id, field, Array.isArray(vals) ? vals : (vals ? [vals] : []));
                        }
                    });
                    const cur = this.get(id, field);
                    ts.setValue(Array.isArray(cur) ? cur : [], true);
                },
                get objectFields() {
                    return this.definition.structure.filter((el) => el.type === 'object_field');
                },
                linksFrom(id) {
                    return this.definition.structure.filter((el) => el.type === 'object_reference' && el.from === id);
                },
                linksTo(id) {
                    return this.definition.structure.filter((el) => el.type === 'object_reference' && el.to === id);
                },
                labelOf(id) {
                    const el = this.find(id);
                    return el ? (el.label || el.id) : id;
                },
                addLink(id) {
                    const target = this.objectFields.find((el) => el.id !== id);
                    const ref = ELEMENT_TYPES.object_reference(this.newId('object_reference'));
                    ref.from = id;
                    ref.to = target ? target.id : '';
                    this.definition.structure.push(ref);
                },

                // ---------- event defaults ----------

                get defaults() { return this.definition.event_defaults; },
                setDefault(key, value) {
                    if (value === '' || value === null || value === undefined) {
                        delete this.definition.event_defaults[key];
                        if (key === 'distribution') { delete this.definition.event_defaults.sharing_group_id; }
                    } else {
                        this.definition.event_defaults[key] = value;
                        if (key === 'distribution' && value !== 4) { delete this.definition.event_defaults.sharing_group_id; }
                    }
                },
                hasDefault(key) { return Object.prototype.hasOwnProperty.call(this.definition.event_defaults, key); },
                // The title pattern cut into text and {{…}} tokens, each named.
                get titleParts() {
                    const pattern = this.defaults.info_template || '';
                    const parts = [];
                    const re = /\{\{([^}]*)\}\}/g;
                    let last = 0;
                    let m;
                    while ((m = re.exec(pattern)) !== null) {
                        if (m.index > last) { parts.push({text: pattern.slice(last, m.index)}); }
                        const key = m[1].trim();
                        let name = key;
                        let known = true;
                        if (key.indexOf('field:') === 0) {
                            const el = this.find(key.slice(6));
                            known = !!el;
                            name = el ? (el.label || el.id) : key.slice(6);
                        } else if (cfg.titleVariables && cfg.titleVariables[key]) {
                            name = cfg.titleVariables[key];
                        }
                        parts.push({token: key, name, known});
                        last = re.lastIndex;
                    }
                    if (last < pattern.length) { parts.push({text: pattern.slice(last)}); }
                    return parts;
                },
                get titleFields() {
                    return this.definition.structure.filter((el) => el.type === 'attribute_field');
                },
                insertToken(token) {
                    const input = this.$root.querySelector('#etb-title-pattern');
                    const cur = this.defaults.info_template || '';
                    const tag = '{{' + token + '}}';
                    let pos = cur.length;
                    if (input && typeof input.selectionStart === 'number' && document.activeElement === input) {
                        pos = input.selectionStart;
                    }
                    this.setDefault('info_template', cur.slice(0, pos) + tag + cur.slice(pos));
                    this.$nextTick(() => {
                        if (input) { input.focus(); input.setSelectionRange(pos + tag.length, pos + tag.length); }
                    });
                },
                get defaultTags() { return this.defaults.tags || []; },
                get defaultClusters() { return this.defaults.galaxy_clusters || []; },
                removeTag(i) {
                    const tags = this.defaultTags.slice();
                    tags.splice(i, 1);
                    this.setDefault('tags', tags.length ? tags : null);
                    this.syncLabelBrowser();
                },
                toggleTagLock(i) {
                    const tags = clone(this.defaultTags);
                    if (tags[i].locked) { delete tags[i].locked; } else { tags[i].locked = true; }
                    this.setDefault('tags', tags);
                },
                removeCluster(i) {
                    const list = this.defaultClusters.slice();
                    list.splice(i, 1);
                    this.setDefault('galaxy_clusters', list.length ? list : null);
                    this.syncLabelBrowser();
                },
                toggleClusterLock(i) {
                    const list = clone(this.defaultClusters);
                    if (list[i].locked) { delete list[i].locked; } else { list[i].locked = true; }
                    this.setDefault('galaxy_clusters', list);
                },

                // ---------- labels: the filter bars' column browser ----------

                clusterInfo(c) { return labelInfo.clusters[c.galaxy_type + '\u0000' + c.value] || null; },
                clusterTagName(c) {
                    const info = this.clusterInfo(c);
                    return info && info.tag_name ? info.tag_name : 'misp-galaxy:' + c.galaxy_type + '="' + c.value + '"';
                },
                labelSelection(kind) {
                    return kind === 'tag'
                        ? this.defaultTags.map((tag) => ({value: tag.name}))
                        : this.defaultClusters.map((c) => ({value: this.clusterTagName(c)}));
                },
                showLabels(kind, reveal) {
                    labelReveal = reveal || null;
                    if (this.labelKind === kind && labelBrowser) {
                        if (labelReveal) { labelBrowser.reveal(labelReveal); labelReveal = null; }
                        return;
                    }
                    this.labelKind = kind;
                    this.mountLabels();
                },
                mountLabels() {
                    const host = this.$refs.labelHost;
                    const kind = this.labelKind;
                    const conf = labelCfg[kind];
                    if (!host || !conf || typeof window.loadIndexFilterBrowser !== 'function') { return; }
                    this.unmountLabels();
                    window.loadIndexFilterBrowser(cfg.browserAssets).then(() => {
                        if (!host.isConnected || this.step !== 'event' || this.labelKind !== kind) { return; }
                        host.innerHTML = '';
                        labelBrowser = window.IndexFilterBrowser.mount(host, Object.assign({}, conf, {
                            strings: labelCfg.strings || {},
                            selection: this.labelSelection(kind),
                            onToggle: (row, on) => this.toggleLabel(kind, row, on),
                            reserve: 490
                        }));
                        if (labelReveal) { labelBrowser.reveal(labelReveal); labelReveal = null; }
                    }, () => {
                        host.textContent = t.browserFailed || 'The browser could not be loaded.';
                    });
                },
                unmountLabels() {
                    if (labelBrowser) { labelBrowser.destroy(); labelBrowser = null; }
                },
                syncLabelBrowser() {
                    if (labelBrowser) { labelBrowser.select(this.labelSelection(this.labelKind)); }
                },
                // A browser row ticked or unticked; a tag collection row brings its tags.
                toggleLabel(kind, row, on) {
                    if (kind === 'tag') {
                        const picked = row.collection
                            ? row.collection.tags.map((x) => ({name: x.name, colour: x.colour}))
                            : [{name: row.value, colour: row.style && row.style.colour}];
                        const tags = clone(this.defaultTags);
                        picked.forEach((p) => {
                            if (p.colour) { labelInfo.tags[p.name] = p.colour; }
                            const i = tags.findIndex((x) => x.name === p.name);
                            if (on && i === -1) { tags.push({name: p.name}); }
                            if (!on && i !== -1) { tags.splice(i, 1); }
                        });
                        this.setDefault('tags', tags.length ? tags : null);
                    } else {
                        const m = /^misp-galaxy:([^=]+)=/.exec(String(row.value || ''));
                        const type = m ? m[1] : '';
                        const value = String(row.label || '');
                        if (!type || !value) { return; }
                        labelInfo.clusters[type + '\u0000' + value] = {
                            id: row.id, tag_name: row.value, galaxy: (row.style && row.style.galaxy) || type
                        };
                        const list = clone(this.defaultClusters);
                        const i = list.findIndex((c) => this.clusterTagName(c) === row.value);
                        if (on && i === -1) { list.push({galaxy_type: type, value}); }
                        if (!on && i !== -1) { list.splice(i, 1); }
                        this.setDefault('galaxy_clusters', list.length ? list : null);
                    }
                    this.syncLabelBrowser();
                },
                // The picked labels as the event draws them, each with a lock and a remove.
                labelActions(unit, locked, onLock, onRemove, onReveal) {
                    const button = (html, title, fn) => {
                        const b = document.createElement('button');
                        b.type = 'button';
                        b.className = 'hg-act';
                        b.title = title;
                        b.setAttribute('aria-label', title);
                        b.innerHTML = html;
                        b.addEventListener('click', (e) => { e.preventDefault(); e.stopPropagation(); fn(); });
                        return b;
                    };
                    unit.title = t.showWhere || '';
                    unit.style.cursor = 'pointer';
                    unit.classList.toggle('etb-is-locked', !!locked);
                    unit.addEventListener('click', (e) => { e.preventDefault(); onReveal(); });
                    unit.appendChild(button('<i class="fas ' + (locked ? 'fa-lock' : 'fa-lock-open') + '"></i>', locked ? t.locked : t.unlocked, onLock));
                    unit.appendChild(button('&times;', t.remove || 'Remove', onRemove));
                },
                drawTagChips(el) {
                    const tags = this.defaultTags;
                    if (!window.TagChips) { el.textContent = tags.map((x) => x.name).join(', '); return; }
                    el.innerHTML = window.TagChips.collection(tags.map((x) => ({
                        name: x.name, colour: labelInfo.tags[x.name] || '#0088cc'
                    })), {searchUrl: ''});
                    el.querySelectorAll('.hg-unit[data-tag-name]').forEach((unit) => {
                        const name = unit.getAttribute('data-tag-name');
                        const i = tags.findIndex((x) => x.name.toLowerCase() === name);
                        if (i === -1) { return; }
                        this.labelActions(unit, tags[i].locked, () => this.toggleTagLock(i), () => this.removeTag(i),
                            () => this.showLabels('tag', tags[i].name));
                    });
                },
                drawClusterChips(el) {
                    const list = this.defaultClusters;
                    if (!window.TagChips) { el.textContent = list.map((c) => c.galaxy_type + ' › ' + c.value).join(', '); return; }
                    const galaxyOf = (c) => { const info = this.clusterInfo(c); return info && info.galaxy ? info.galaxy : c.galaxy_type; };
                    el.innerHTML = window.TagChips.clusters(list.map((c) => ({
                        value: c.value, galaxy: galaxyOf(c)
                    })), {href: () => null});
                    el.querySelectorAll('.hg-unit[data-cluster-name]').forEach((unit) => {
                        const value = unit.getAttribute('data-cluster-name');
                        const galaxy = unit.getAttribute('data-galaxy-name');
                        const i = list.findIndex((c) => c.value.toLowerCase() === value && galaxyOf(c).toLowerCase() === galaxy);
                        if (i === -1) { return; }
                        this.labelActions(unit, list[i].locked, () => this.toggleClusterLock(i), () => this.removeCluster(i),
                            () => this.showLabels('galaxy', this.clusterTagName(list[i])));
                    });
                },

                // ---------- checks and errors ----------

                get checks() {
                    const out = [];
                    const s = this.definition.structure;
                    const ok = (good, text) => out.push({ok: good, text});
                    ok(!!this.envelope.name.trim(), this.envelope.name.trim() ? (t.checkName || 'The template has a name') : (t.checkNoName || 'The template needs a name'));
                    ok(this.fieldCount > 0, this.fieldCount > 0 ? (t.checkFields || 'The form asks for something') : (t.checkNoFields || 'The form has no field yet'));
                    const titleRefs = this.titleParts.filter((p) => p.token && p.token.indexOf('field:') === 0);
                    const missing = titleRefs.filter((p) => !p.known).length;
                    if (titleRefs.length) {
                        ok(!missing, missing ? (t.checkTitleMissing || 'The event title names a field that does not exist') : (t.checkTitle || 'Every field in the event title exists'));
                    }
                    const bareAttr = s.filter((el) => el.type === 'attribute_field' && !(el.misp && el.misp.category && el.misp.type)).length;
                    ok(!bareAttr, bareAttr ? (t.checkAttrMissing || '%s attribute field(s) without a category and a type').replace('%s', bareAttr) : (t.checkAttr || 'Every attribute field has a category and a type'));
                    const bareObj = s.filter((el) => el.type === 'object_field' && !(el.object_template && el.object_template.uuid)).length;
                    ok(!bareObj, bareObj ? (t.checkObjMissing || '%s object field(s) without an object template').replace('%s', bareObj) : (t.checkObj || 'Every object field has an object template'));
                    const badLinks = s.filter((el) => el.type === 'object_reference' && (!this.find(el.from) || !this.find(el.to) || !el.relationship_type)).length;
                    if (s.some((el) => el.type === 'object_reference')) {
                        ok(!badLinks, badLinks ? (t.checkLinksBad || '%s link(s) between objects are incomplete').replace('%s', badLinks) : (t.checkLinks || 'Every link joins two object fields'));
                    }
                    return out;
                },
                get errorsByElement() {
                    const map = {};
                    const ids = this.definition.structure.map((el) => el.id);
                    (this.errors || []).forEach((err) => {
                        this.errorIds(err, ids).forEach((id) => {
                            (map[id] = map[id] || []).push(err);
                        });
                    });
                    return map;
                },
                errorsFor(id) { return this.errorsByElement[id] || []; },
                errorIds(err, ids) {
                    const found = new Set();
                    const schema = err.match(/\[schema\][^\/]*\/structure\/(\d+)/);
                    if (schema && ids[parseInt(schema[1], 10)]) { found.add(ids[parseInt(schema[1], 10)]); }
                    const typed = err.match(/^([a-z_]+) "([^"]+)":/);
                    if (typed) { found.add(typed[2]); }
                    const dup = err.match(/duplicate element id: (\S+)/);
                    if (dup) { found.add(dup[1]); }
                    const info = err.match(/info_template references unknown field id: (\S+)/);
                    if (info) { found.add(info[1]); }
                    const ref = err.match(/object_reference (?:from|to) "([^"]+)" does not point to/);
                    if (ref) { found.add(ref[1]); }
                    return Array.from(found);
                },
                showElement(id) {
                    const el = this.find(id);
                    if (!el) { return; }
                    let key = '';
                    this.groups.forEach((g) => { if (g.items.some((x) => x.id === id)) { key = g.key; } });
                    if (el.type === 'object_reference') { key = ''; }
                    this.step = 'form';
                    if (key) { this.expanded[key] = true; }
                    this.openId = null;
                    this.open(id);
                    this.$nextTick(() => {
                        const row = this.$root.querySelector('[data-id="' + id + '"]');
                        if (row) { row.scrollIntoView({behavior: 'smooth', block: 'center'}); }
                    });
                },

                // ---------- save / validate ----------

                // The section an element sits under is its parent; the schema
                // has no parent on a text block or a reference.
                syncParents() {
                    let current = null;
                    this.definition.structure.forEach((el) => {
                        if (el.type === 'section') {
                            current = el.id;
                        } else if (PARENT_TYPES.indexOf(el.type) !== -1 && current) {
                            el.parent = current;
                        } else {
                            delete el.parent;
                        }
                    });
                },
                prepare() {
                    this.syncParents();
                    this.definition.name = this.envelope.name;
                    if (this.envelope.description) {
                        this.definition.description = this.envelope.description;
                    } else {
                        delete this.definition.description;
                    }
                },
                extractErrors(data) {
                    if (!data) { return ['Unknown error.']; }
                    if (Array.isArray(data.errors)) { return data.errors; }
                    if (data.errors && typeof data.errors === 'object') {
                        const out = [];
                        Object.keys(data.errors).forEach((field) => {
                            const list = data.errors[field];
                            (Array.isArray(list) ? list : [list]).forEach((msg) => out.push(field + ': ' + msg));
                        });
                        return out;
                    }
                    return [data.message || 'Unknown error.'];
                },
                post(url, body) {
                    return fetch(url, {
                        method: 'POST',
                        credentials: 'same-origin',
                        headers: {
                            'Accept': 'application/json',
                            'Content-Type': 'application/json',
                            'X-Requested-With': 'XMLHttpRequest',
                            'X-CSRF-Token': (window.csrfToken || '')
                        },
                        body: JSON.stringify(body)
                    }).then((r) => r.json().then((data) => ({status: r.status, data})));
                },
                validate() {
                    this.prepare();
                    this.validating = true;
                    this.post(cfg.baseurl + '/event_templates/validate_definition', clone(this.definition)).then((res) => {
                        this.validating = false;
                        const errs = (res.data && Array.isArray(res.data.errors)) ? res.data.errors : [];
                        this.validated = !!(res.data && res.data.valid);
                        this.errors = this.validated ? [] : (errs.length ? errs : ['Definition is invalid.']);
                    }).catch((err) => {
                        this.validating = false;
                        this.validated = false;
                        this.errors = ['Validation request failed: ' + (err && err.message ? err.message : err)];
                    });
                },
                save() {
                    if (this.saving) { return; }
                    if (!this.envelope.name.trim()) {
                        this.go('identity');
                        return;
                    }
                    this.saving = true;
                    this.errors = [];
                    this.prepare();
                    this.post(cfg.submitUrl, {
                        EventTemplate: {
                            name: this.envelope.name,
                            description: this.envelope.description,
                            distribution: Number(this.envelope.distribution) || 0,
                            misp_default: this.envelope.misp_default ? 1 : 0,
                            exposed: this.envelope.exposed ? 1 : 0,
                            definition: this.definition
                        }
                    }).then((res) => {
                        this.saving = false;
                        if (res.status >= 200 && res.status < 300 && res.data.EventTemplate) {
                            window.location.href = cfg.baseurl + '/event_templates/view/' + res.data.EventTemplate.id;
                            return;
                        }
                        this.errors = this.extractErrors(res.data);
                        this.validated = false;
                        this.step = 'review';
                    }).catch((err) => {
                        this.saving = false;
                        this.errors = ['Network error while saving: ' + (err && err.message ? err.message : err)];
                        this.step = 'review';
                    });
                },
            };
        });
    }

    // The modal re-inserts its scripts, which then load in any order: this
    // one brings Alpine in itself once the component is registered, and
    // starts an editor Alpine already walked past without it.
    const alpineSrc = document.currentScript && document.currentScript.src
        ? document.currentScript.src.replace(/event-templates\/builder-overmind\.js/, 'vendor/alpinejs/alpine.min.js')
        : null;
    if (window.Alpine) {
        alpineInit();
        document.querySelectorAll('.etb[x-data]').forEach((el) => {
            const data = el._x_dataStack ? window.Alpine.$data(el) : null;
            if (!data || !data.definition) {
                window.Alpine.destroyTree(el);
                window.Alpine.initTree(el);
            }
        });
    } else {
        document.addEventListener('alpine:init', alpineInit);
        if (alpineSrc && !document.querySelector('script[data-etb-alpine]')) {
            const script = document.createElement('script');
            script.src = alpineSrc;
            script.setAttribute('data-etb-alpine', '');
            document.head.appendChild(script);
        }
    }
})();

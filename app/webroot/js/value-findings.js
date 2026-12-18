/*
 * The Enrichment tab's header control and Findings view. The control picks
 * the modules to ask and runs them, grouped by state; Findings lists what
 * came back, one row per object across modules, and is where findings are
 * picked. value-intelligence.js calls in through window.VP.findings.
 */
(function () {
    'use strict';

    var FIRST_ROWS = 25;
    var STEP_ROWS = 100;
    var MENU_ROWS = 12;
    var SPLIT_AT = 36;
    var KEEP_TAIL = 14;

    // A key typed as free text that reads as an indicator: a host name, an
    // address, a hash, an email or a URL. Its own tab settles the type.
    var FREE_TEXT = {text: true, other: true, comment: true};
    var LOOKS_TYPED = new RegExp('^(?:'
        + '(?:[a-z0-9_-]{1,63}\\.)+[a-z][a-z0-9-]{1,62}\\.?'
        + '|\\d{1,3}(?:\\.\\d{1,3}){3}'
        + '|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}'
        + '|[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128}'
        + '|[^@\\s]+@[^@\\s]+\\.[a-z]{2,}'
        + '|https?://\\S+'
        + ')$', 'i');

    var GROUPS = ['run', 'ok', 'fail', 'never', 'other'];
    var GROUP_OF = {
        running: 'run',
        ok: 'ok',
        silent: 'ok',
        error: 'fail',
        timeout: 'fail',
        refused: 'fail',
        unreachable: 'fail',
        never: 'never'
    };
    var GROUP_DOT = {
        run: 'vp-e-dot-run',
        ok: 'vp-e-dot-ok',
        fail: 'vp-e-dot-err',
        never: 'vp-e-dot-none',
        other: 'vp-e-dot-none'
    };

    function fmt(str) {
        var args = Array.prototype.slice.call(arguments, 1);
        var i = 0;
        return String(str).replace(/%(?:(\d)\$)?s/g, function (m, pos) {
            return String(pos ? args[pos - 1] : args[i++]);
        });
    }

    function num(n) {
        return Number(n).toLocaleString('en-US');
    }

    function el(tag, cls, text) {
        var node = document.createElement(tag);
        if (cls) {
            node.className = cls;
        }
        if (text !== undefined && text !== null) {
            node.textContent = text;
        }
        return node;
    }

    function icon(cls) {
        var i = el('i', cls);
        i.setAttribute('aria-hidden', 'true');
        return i;
    }

    function button(cls, text) {
        var b = el('button', cls, text);
        b.type = 'button';
        return b;
    }

    function day(at) {
        return at ? new Date(at * 1000).toISOString().slice(0, 10) : '';
    }

    function esc(value) {
        return window.CSS && CSS.escape ? CSS.escape(value) : String(value).replace(/["\\]/g, '\\$&');
    }

    // Where sticky things stop: under the page's tab strip, or its nav.
    function stickTop() {
        var tabs = document.querySelector('.ov-view-tabs');
        if (tabs) {
            var cs = getComputedStyle(tabs);
            if (cs.position === 'sticky' || cs.position === 'fixed') {
                return (parseFloat(cs.top) || 0) + tabs.offsetHeight;
            }
        }
        var nav = document.querySelector('.rc-nav');
        return nav ? nav.offsetHeight : 0;
    }

    // Where the tab strip ends now: lower than stickTop() until a scroll sticks it.
    function stripBottom() {
        var tabs = document.querySelector('.ov-view-tabs');
        return Math.max(stickTop(), tabs ? tabs.getBoundingClientRect().bottom : 0);
    }

    function pickedBarHeight() {
        var bar = document.querySelector('[data-vp-ne-bar]');
        return bar && document.body.classList.contains('vp-ne-bar-shown') ? bar.offsetHeight : 0;
    }

    function strings(panel) {
        if (!panel.vpEStrings) {
            var node = panel.querySelector('[data-vp-e-strings]');
            try {
                panel.vpEStrings = JSON.parse(node ? node.textContent : '{}');
            } catch (e) {
                panel.vpEStrings = {};
            }
            panel.vpEStrings.control = panel.vpEStrings.control || {};
            panel.vpEStrings.findings = panel.vpEStrings.findings || {};
            panel.vpEStrings.known = panel.vpEStrings.known || {};
        }
        return panel.vpEStrings;
    }

    // Menus and the popover close on a press outside them and on Escape.
    var openMenus = [];

    function closeMenus(except) {
        openMenus.slice().forEach(function (m) {
            if (m !== except) {
                m.close(false);
            }
        });
    }

    document.addEventListener('pointerdown', function (e) {
        openMenus.slice().forEach(function (m) {
            if (!m.wrap.isConnected || !m.wrap.contains(e.target)) {
                m.close(false);
            }
        });
    }, true);

    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && openMenus.length) {
            e.preventDefault();
            e.stopPropagation();
            openMenus[openMenus.length - 1].close(true);
        }
    }, true);

    function newEvent() {
        return window.VP && window.VP.newEvent ? window.VP.newEvent : null;
    }

    /* ==================================================================
     * The module control
     * ------------------------------------------------------------------
     * The module list under Sources stays the record of every module's
     * state and selection: ticks go to its (hidden) checkboxes, Run
     * presses its (hidden) Run, and the popover is repainted from its
     * rows whenever they change.
     * ================================================================== */

    function control(panel) {
        var slot = panel.querySelector('[data-vp-e-control]');
        var rail = panel.querySelector('.vp-e-rail');
        var hiddenRun = panel.querySelector('[data-vp-e-run-selected]');
        if (!slot || !rail || panel.vpEc) {
            return;
        }
        var S = strings(panel).control;
        var C = panel.vpEc = {
            canRun: panel.dataset.vpECanrun === '1',
            open: false,
            opening: false,
            lastRun: null,
            subject: '',
            state: null
        };

        var wrap = el('div', 'vp-ec');
        var btn = button('vp-ec-btn');
        btn.setAttribute('aria-haspopup', 'dialog');
        btn.setAttribute('aria-expanded', 'false');
        btn.title = S.modulesTitle || '';
        var sum = el('span', 'vp-ec-sum');
        btn.append(icon('fas fa-sliders vp-ec-btn-ico'), el('span', 'vp-ec-btn-l', S.modules), sum,
            icon('fas fa-chevron-down vp-ec-btn-chev'));
        var run = runButton(false);
        var pop = el('div', 'vp-ec-pop');
        pop.hidden = true;
        pop.tabIndex = -1;
        pop.setAttribute('role', 'dialog');
        pop.setAttribute('aria-label', S.modules || '');
        wrap.append(btn, run, pop);
        slot.appendChild(wrap);

        var menu = {
            wrap: wrap,
            close: function (focusBack) {
                C.open = false;
                btn.setAttribute('aria-expanded', 'false');
                pop.hidden = true;
                openMenus = openMenus.filter(function (m) { return m !== menu; });
                if (focusBack) {
                    btn.focus({preventScroll: true});
                }
            }
        };

        function openPop() {
            closeMenus(menu);
            C.open = true;
            btn.setAttribute('aria-expanded', 'true');
            pop.hidden = false;
            openMenus.push(menu);
            C.opening = true;
            refresh();
            C.opening = false;
            pop.focus({preventScroll: true});
        }
        panel.vpEcOpen = function () {
            var r = wrap.getBoundingClientRect();
            if (r.top < stickTop()) {
                window.scrollBy(0, r.top - stickTop() - 12);
            }
            if (!C.open) {
                openPop();
            }
        };

        function runButton(inPop) {
            var b = button('btn btn-primary vp-ec-run' + (inPop ? ' vp-ec-run-pop' : ''));
            b.dataset.vpEcRun = '';
            b.append(icon('fas fa-play vp-ec-run-ico'), el('span', 'vp-ec-run-l', S.run), el('span', 'vp-ec-run-n'));
            return b;
        }

        function modules() {
            return Array.prototype.map.call(panel.querySelectorAll('[data-vp-e-row]'), function (row) {
                var st = row.querySelector('[data-vp-e-state]');
                var key = row.dataset.vpESt || 'never';
                return {
                    name: row.dataset.vpERow,
                    box: row.querySelector('[data-vp-e-select]'),
                    text: st ? st.textContent.replace(/\s+/g, ' ').trim() : '',
                    tone: st && st.classList.contains('is-warn') ? 'warn' : st && st.classList.contains('is-ok') ? 'ok' : '',
                    mine: !!row.querySelector('.vp-e-railrow-mine'),
                    topics: JSON.parse(row.dataset.vpETopics || '[]'),
                    group: GROUP_OF[key] || 'other'
                };
            });
        }

        function busy() {
            return !!(hiddenRun && hiddenRun.querySelector('.fa-spin'));
        }

        function runLabel() {
            var label = hiddenRun && hiddenRun.querySelector('[data-vp-e-label]');
            return label ? label.textContent.replace(/\s+/g, ' ').trim() : S.run;
        }

        function paintRun(b, selected, running) {
            b.disabled = running || selected === 0 || !C.canRun;
            b.classList.toggle('is-running', running);
            b.querySelector('.vp-ec-run-ico').className = 'vp-ec-run-ico fas '
                + (running ? 'fa-circle-notch fa-spin' : 'fa-play');
            b.querySelector('.vp-ec-run-l').textContent = running ? runLabel() : S.run;
            var n = b.querySelector('.vp-ec-run-n');
            n.textContent = running || !selected ? '' : num(selected);
            n.hidden = running || !selected;
            b.title = !C.canRun ? (S.noRun || '') : running ? '' : selected === 0 ? S.runNone
                : selected === 1 ? S.runOneTitle : fmt(S.runTitle, num(selected));
        }

        function refresh() {
            var mods = modules();
            var counts = {};
            mods.forEach(function (m) { counts[m.group] = (counts[m.group] || 0) + 1; });
            var selected = mods.filter(function (m) { return m.box && m.box.checked; }).length;
            var running = busy() || counts.run > 0;
            sum.textContent = '';
            var said = [];
            GROUPS.forEach(function (g) {
                if (!counts[g]) {
                    return;
                }
                var s = el('span', 'vp-ec-sumdot');
                s.title = S.groups[g];
                s.append(el('span', 'vp-e-dot ' + GROUP_DOT[g] + (g === 'run' ? ' vp-ec-pulse' : '')),
                    el('span', null, num(counts[g])));
                sum.appendChild(s);
                said.push(num(counts[g]) + ' ' + S.groups[g].toLowerCase());
            });
            btn.setAttribute('aria-label', S.modules + ': ' + said.join(', '));
            paintRun(run, selected, running);
            C.state = {mods: mods, counts: counts, selected: selected, running: running};
            if (C.open) {
                drawPop();
                placePop();
            }
        }

        // The modules the popover lists: all, or those on the subject picked.
        function listed() {
            return C.state.mods.filter(function (m) {
                return C.subject === '' || m.topics.indexOf(C.subject) !== -1;
            });
        }

        function picked(mods) {
            return mods.filter(function (m) { return m.box && m.box.checked; }).length;
        }

        function subjectPicker() {
            var pick = el('select', 'form-select form-select-sm vp-ec-subject');
            pick.dataset.vpEcAct = 'subject';
            pick.setAttribute('aria-label', S.subject);
            pick.appendChild(new Option(S.anySubject, ''));
            S.subjects.forEach(function (subject) {
                pick.appendChild(new Option(subject, subject));
            });
            pick.value = C.subject;
            return pick;
        }

        function drawPop() {
            var st = C.state;
            var mods = listed();
            var chosen = picked(mods);
            var active = document.activeElement;
            var focused = active && pop.contains(active)
                ? (active.dataset.vpEcMod || active.dataset.vpEcAct || '') : '';
            pop.textContent = '';

            var head = el('div', 'vp-ec-head');
            var title = el('div', 'vp-ec-title');
            title.append(el('span', 'vp-ec-name', S.modules),
                el('span', 'vp-ec-sel', fmt(S.popSelected, num(st.selected), num(st.mods.length))));
            head.appendChild(title);
            var acts = el('div', 'vp-ec-acts');
            var every = el('label', 'vp-ec-act');
            var all = el('input', 'form-check-input');
            all.type = 'checkbox';
            all.dataset.vpEcAct = 'every';
            all.checked = chosen > 0 && chosen === mods.length;
            all.indeterminate = chosen > 0 && chosen < mods.length;
            all.disabled = st.running || !C.canRun || !mods.some(function (m) { return m.box && !m.box.disabled; });
            every.append(all, el('span', null, C.subject === '' ? S.selectEvery : S.selectListed));
            acts.appendChild(every);
            var mine = st.mods.filter(function (m) { return m.mine; });
            if (mine.length) {
                var prof = button('vp-ec-act');
                prof.dataset.vpEcAct = 'profile';
                prof.disabled = st.running || !C.canRun;
                prof.title = fmt(S.profileChoiceTitle, num(mine.length));
                prof.append(icon('fas fa-user-gear'), el('span', null, S.profileChoice),
                    el('span', 'vp-ec-act-n', num(mine.length)));
                acts.appendChild(prof);
            }
            head.appendChild(acts);
            pop.appendChild(head);
            if (S.subjects && S.subjects.length) {
                var by = el('div', 'vp-ec-by');
                by.appendChild(subjectPicker());
                if (st.selected > chosen) {
                    by.appendChild(el('span', 'vp-ec-sel', fmt(S.selectedElsewhere, num(st.selected - chosen))));
                }
                pop.appendChild(by);
            }

            var body = el('div', 'vp-ec-body');
            GROUPS.forEach(function (g) {
                var inGroup = mods.filter(function (m) { return m.group === g; });
                if (!inGroup.length) {
                    return;
                }
                var sec = el('div', 'vp-ec-grp');
                sec.dataset.vpEcGroup = g;
                var gh = el('div', 'vp-ec-grp-head');
                gh.append(el('span', 'vp-e-dot ' + GROUP_DOT[g] + (g === 'run' ? ' vp-ec-pulse' : '')),
                    el('span', null, S.groups[g]), el('span', 'vp-ec-grp-n', num(inGroup.length)));
                sec.appendChild(gh);
                inGroup.forEach(function (m) {
                    var row = el('label', 'vp-ec-mod');
                    var box = el('input', 'form-check-input');
                    box.type = 'checkbox';
                    box.dataset.vpEcMod = m.name;
                    box.checked = !!(m.box && m.box.checked);
                    box.disabled = !m.box || m.box.disabled || st.running;
                    var line = el('span', 'vp-ec-mod-l1');
                    var name = el('span', 'vp-ec-mod-name', m.name);
                    name.title = m.name;
                    line.appendChild(name);
                    if (C.lastRun && C.lastRun[m.name]) {
                        var ran = el('span', 'vp-ec-mod-ran', st.running ? S.runTagNow : S.runTagDone);
                        ran.title = S.runTagTitle;
                        line.appendChild(ran);
                    }
                    if (m.mine) {
                        var tag = el('span', 'vp-ec-mod-tag', S.profileTag);
                        tag.title = S.profileTagTitle;
                        line.appendChild(tag);
                    }
                    row.append(box, line, el('span', 'vp-ec-mod-state' + (m.tone ? ' is-' + m.tone : ''), m.text));
                    sec.appendChild(row);
                });
                body.appendChild(sec);
            });
            C.body = body;
            pop.appendChild(body);

            var foot = el('div', 'vp-ec-foot');
            var note = el('div', 'vp-ec-off');
            var off = panel.querySelector('.vp-e-railoff > span');
            if (off) {
                note.append(icon('fas fa-toggle-off'), off.cloneNode(true));
            }
            var again = runButton(true);
            paintRun(again, st.selected, st.running);
            foot.append(note, again);
            pop.appendChild(foot);

            if (focused) {
                var back = pop.querySelector('[data-vp-ec-mod="' + esc(focused) + '"], [data-vp-ec-act="' + esc(focused) + '"]');
                if (back) {
                    back.focus({preventScroll: true});
                }
            }
        }

        // Wider before taller: columns first, then over the anchor, and only last a cut.
        function placePop() {
            var body = C.body;
            if (!body) {
                return;
            }
            var rem = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
            var colW = 15.5 * rem;
            var gap = 0.5 * rem;
            var padX = 0.7 * rem;
            var margin = 10;
            var floor = window.innerHeight - pickedBarHeight() - margin;
            var ceiling = stripBottom() + margin;
            var anchor = wrap.getBoundingClientRect();
            var room = anchor.right - Math.max(panel.getBoundingClientRect().left, 0) - margin;
            var maxCols = Math.max(1, Math.floor((room - padX + gap) / (colW + gap)));
            var groups = body.children.length;

            pop.style.top = '';
            body.querySelectorAll('.vp-ec-cut').forEach(function (n) { n.remove(); });
            body.querySelectorAll('.vp-ec-mod[hidden]').forEach(function (n) { n.hidden = false; });

            function layout(cols, split) {
                body.style.columnCount = String(cols);
                body.style.width = cols === 1 ? '' : (cols * colW + (cols - 1) * gap + padX) + 'px';
                body.classList.toggle('is-split', split);
                return pop.getBoundingClientRect().height;
            }
            var below = floor - (anchor.bottom + 6);
            var h;
            // One state to a column while that fits: the states read side by side.
            if (groups <= maxCols) {
                h = layout(Math.max(1, groups), true);
                if (h <= below) {
                    return;
                }
            }
            for (var c = Math.min(Math.max(2, groups), maxCols); c <= maxCols; c++) {
                h = layout(c, false);
                if (h <= below) {
                    return;
                }
            }
            h = layout(maxCols, false);
            // A list opening too tall scrolls the page as far as the strip gives room.
            if (C.opening && h > floor - ceiling) {
                window.scrollBy({
                    top: Math.min(Math.ceil(h - (floor - ceiling)), stripBottom() - stickTop()),
                    behavior: 'instant'
                });
                ceiling = stripBottom() + margin;
                anchor = wrap.getBoundingClientRect();
            }
            function place() {
                pop.style.top = (Math.max(ceiling, floor - h) - anchor.top) + 'px';
            }
            if (h <= floor - ceiling) {
                place();
                return;
            }
            var rows = Array.prototype.slice.call(body.querySelectorAll('.vp-ec-mod')).reverse();
            var cut = 0;
            var line = el('div', 'vp-ec-cut');
            body.appendChild(line);
            while (h > floor - ceiling && cut < rows.length) {
                rows[cut].hidden = true;
                cut++;
                line.textContent = fmt(S.notShown, num(cut));
                h = pop.getBoundingClientRect().height;
            }
            place();
        }

        function setBox(box, on) {
            if (!box || box.disabled || box.checked === on) {
                return;
            }
            box.checked = on;
            box.dispatchEvent(new Event('change', {bubbles: true}));
        }

        function press() {
            if (!hiddenRun || busy()) {
                return;
            }
            C.lastRun = {};
            C.state.mods.forEach(function (m) {
                if (m.box && m.box.checked) {
                    C.lastRun[m.name] = true;
                }
            });
            hiddenRun.click();
            refresh();
        }

        btn.addEventListener('click', function () {
            if (C.open) {
                menu.close(false);
            } else {
                openPop();
            }
        });
        run.addEventListener('click', press);
        pop.addEventListener('click', function (e) {
            if (e.target.closest('[data-vp-ec-act="profile"]')) {
                C.state.mods.forEach(function (m) { setBox(m.box, m.mine); });
                refresh();
            } else if (e.target.closest('[data-vp-ec-run]')) {
                press();
            }
        });
        pop.addEventListener('change', function (e) {
            var t = e.target;
            if (t.dataset.vpEcMod) {
                var m = C.state.mods.filter(function (x) { return x.name === t.dataset.vpEcMod; })[0];
                if (m) {
                    setBox(m.box, t.checked);
                }
                refresh();
            } else if (t.dataset.vpEcAct === 'every') {
                var mods = listed();
                var on = picked(mods) !== mods.length;
                mods.forEach(function (m) { setBox(m.box, on); });
                refresh();
            } else if (t.dataset.vpEcAct === 'subject') {
                C.subject = t.value;
                refresh();
            }
        });

        var pending = false;
        function schedule() {
            if (pending) {
                return;
            }
            pending = true;
            requestAnimationFrame(function () {
                pending = false;
                refresh();
            });
        }
        var watch = {subtree: true, childList: true, characterData: true, attributes: true};
        new MutationObserver(schedule).observe(rail, watch);
        if (hiddenRun) {
            new MutationObserver(schedule).observe(hiddenRun, watch);
        }
        panel.addEventListener('change', function (e) {
            if (e.target.matches && e.target.matches('[data-vp-e-select]')) {
                schedule();
            }
        });
        window.addEventListener('resize', function () {
            if (C.open) {
                placePop();
            }
        });
        refresh();
    }

    /* ==================================================================
     * Findings
     * ------------------------------------------------------------------
     * One table across topics. A topic is a band that sticks while its
     * rows scroll, shows its first rows and more on request, and, when
     * it is big, counts its rows per kind so the rare kinds are one press
     * away. A row's detail is the endpoint's HTML, opened under the row.
     * ================================================================== */

    function readData(host) {
        try {
            return JSON.parse(host.querySelector('[data-vp-ef-data]').textContent);
        } catch (e) {
            return null;
        }
    }

    function kindOf(row) {
        return (row.template || row.kind || '') + (row.record ? ' \u00b7 ' + row.record : '');
    }

    function mount(panel) {
        var host = panel.querySelector('[data-vp-ef]');
        var root = host ? host.querySelector('[data-vp-ef-root]') : null;
        if (!root) {
            return;
        }
        if (host.vpEf) {
            host.vpEf.shown();
            return;
        }
        var data = readData(host);
        if (!data) {
            return;
        }
        host.vpEf = ledger(panel, host, root, data);
    }

    function ledger(panel, host, root, data) {
        var S = strings(panel).findings;
        var canPick = host.hasAttribute('data-vp-ef-pick');
        var bar = document.querySelector('[data-vp-ne-bar]');
        var pickLabel = bar && bar.dataset.pick ? bar.dataset.pick : S.pick;

        // `window` is set by the timeline: {from, to} in unix seconds.
        var filter = {text: '', topic: '', module: '', window: null, known: false, shared: null};
        // 'auto': known rows first once MISP has answered, never under the reader.
        var ordering = 'auto';
        var knownFirst = !!(panel.vpKnown && panel.vpKnown.state === 'ready');
        var orderPending = false;
        var openRows = {};
        var details = {};
        var collapsed = {};
        var shownOf = {};
        var kindsOf = {};
        var chipsDirty = true;
        var asked = {};
        var topics = [];
        var byId = {};

        var wrap = el('div', 'vp-ef');
        root.textContent = '';
        root.appendChild(wrap);

        var top = el('div', 'vp-ef-top');
        var tb = el('div', 'vp-ef-tb');
        var search = el('label', 'vp-ef-search');
        var input = el('input', 'vp-ef-search-in');
        input.type = 'search';
        input.placeholder = S.filterPlaceholder;
        input.setAttribute('aria-label', S.filterLabel);
        input.autocomplete = 'off';
        input.spellcheck = false;
        var clearText = button('vp-ef-search-x');
        clearText.title = S.clearText;
        clearText.setAttribute('aria-label', S.clearText);
        clearText.hidden = true;
        clearText.appendChild(icon('fas fa-xmark'));
        search.append(icon('fas fa-magnifying-glass vp-ef-search-ico'), input, clearText);
        var moduleDd = dropdown();
        var clearAll = button('vp-ef-clear', S.clearFilters);
        clearAll.hidden = true;
        var winChip = button('vp-ef-win');
        winChip.title = S.windowTitle;
        winChip.lab = el('span');
        winChip.append(icon('far fa-calendar'), winChip.lab, icon('fas fa-xmark vp-ef-win-x'));
        winChip.hidden = true;
        var countOut = el('span', 'vp-ef-count');
        countOut.setAttribute('aria-live', 'polite');
        var capNote = el('span', 'vp-ef-capnote');
        capNote.hidden = true;
        var pickAll = button('vp-ef-pickall btn-outline-primary');
        pickAll.ico = icon('fas fa-plus');
        pickAll.lab = el('span');
        pickAll.append(pickAll.ico, pickAll.lab);
        pickAll.hidden = !canPick;
        var pickSug = button('vp-ef-pickall vp-ef-picksug btn-outline-primary');
        pickSug.ico = icon('fas fa-wand-magic-sparkles');
        pickSug.lab = el('span');
        pickSug.append(pickSug.ico, pickSug.lab);
        pickSug.hidden = true;
        tb.append(search, moduleDd.wrap, winChip, clearAll, el('span', 'vp-ef-sp'), countOut, capNote,
            pickSug, pickAll);
        // The types some module takes: a returned value of one can be enriched next.
        var offered = {};
        try {
            JSON.parse(host.dataset.vpEfOffered || '[]').forEach(function (t) { offered[t] = true; });
        } catch (e) { /* nothing offered */ }

        // One press narrows to a topic; the same press again lets it go.
        var topicBar = el('div', 'vp-ef-topics');
        topicBar.setAttribute('role', 'group');
        topicBar.setAttribute('aria-label', S.topics);

        var cols = el('div', 'vp-ef-cols');
        cols.setAttribute('role', 'row');
        [['', 'vp-ef-h-pick'], [S.colKey], [S.colKind], [S.colSources], [S.colDates], [S.colOthers]]
            .forEach(function (h) {
                var cell = el('span', 'vp-ef-h' + (h[1] ? ' ' + h[1] : ''), h[0]);
                cell.setAttribute('role', 'columnheader');
                cols.appendChild(cell);
            });
        top.append(tb, topicBar, cols);

        var body = el('div', 'vp-ef-body');
        body.setAttribute('role', 'table');
        body.setAttribute('aria-label', S.colKey);
        wrap.append(top, body);

        function load(next) {
            data = next;
            asked = {};
            data.modules.forEach(function (m) {
                asked[m.module] = m.type;
            });
            byId = {};
            topics = data.topics.map(function (t) {
                var topic = {t: t, rows: [], matched: [], kinds: kindsOf[t.id] || (kindsOf[t.id] = {})};
                byId[t.id] = topic;
                return topic;
            });
            data.rows.forEach(function (row) {
                row.keyText = row.key ? (row.key.label || row.key.value) : (row.template || '');
                row.hay = (row.keyText + '\n' + (row.key ? row.key.value : '') + '\n'
                    + (row.others || []).map(function (o) { return o.value; }).join('\n')).toLowerCase();
                row.kindText = kindOf(row);
                if (byId[row.topic]) {
                    byId[row.topic].rows.push(row);
                }
            });
            if (filter.topic && !byId[filter.topic]) {
                filter.topic = '';
            }
            if (filter.module && !asked.hasOwnProperty(filter.module)) {
                filter.module = '';
            }
            moduleDd.items(data.modules.filter(function (m) { return m.rows > 0; }).map(function (m) {
                return {value: m.module, label: m.module};
            }));
            wrap.classList.toggle('is-none', !data.rows.length);
            top.hidden = !data.rows.length;
            refilter(true);
        }

        function dropdown() {
            var dd = el('div', 'vp-ef-dd');
            var b = button('vp-ef-ddbtn');
            b.setAttribute('aria-haspopup', 'listbox');
            b.setAttribute('aria-expanded', 'false');
            var value = el('span', 'vp-ef-ddbtn-v', S.all);
            b.append(el('span', 'vp-ef-ddbtn-k', S.module), value, icon('fas fa-chevron-down vp-ef-caret-d'));
            var list = el('div', 'vp-ef-menu');
            list.hidden = true;
            list.setAttribute('role', 'listbox');
            dd.append(b, list);
            var known = [];
            var api = {
                wrap: dd,
                close: function (focusBack) {
                    list.hidden = true;
                    b.setAttribute('aria-expanded', 'false');
                    openMenus = openMenus.filter(function (m) { return m !== api; });
                    if (focusBack) {
                        b.focus({preventScroll: true});
                    }
                },
                items: function (items) {
                    known = items;
                    list.textContent = '';
                    [{value: '', label: S.allModules}].concat(items).forEach(function (item) {
                        var o = button('vp-ef-mi vp-ef-opt');
                        o.setAttribute('role', 'option');
                        o.dataset.vpEfValue = item.value;
                        o.append(icon('fas fa-check vp-ef-opt-on'), el('span', null, item.label));
                        list.appendChild(o);
                    });
                    list.classList.toggle('is-cols', items.length + 1 > MENU_ROWS);
                    list.style.setProperty('--vp-ef-dd-rows', String(Math.ceil((items.length + 1)
                        / Math.ceil((items.length + 1) / MENU_ROWS))));
                    dd.hidden = items.length < 2;
                },
                paint: function () {
                    var found = known.filter(function (i) { return i.value === filter.module; })[0];
                    value.textContent = found ? found.label : S.all;
                    b.classList.toggle('is-set', !!found);
                    list.querySelectorAll('.vp-ef-opt').forEach(function (o) {
                        var on = o.dataset.vpEfValue === filter.module;
                        o.classList.toggle('is-on', on);
                        o.setAttribute('aria-selected', on ? 'true' : 'false');
                    });
                }
            };
            b.addEventListener('click', function () {
                if (list.hidden) {
                    closeMenus(api);
                    list.hidden = false;
                    b.setAttribute('aria-expanded', 'true');
                    openMenus.push(api);
                } else {
                    api.close(false);
                }
            });
            list.addEventListener('click', function (e) {
                var o = e.target.closest('.vp-ef-opt');
                if (o) {
                    filter.module = o.dataset.vpEfValue;
                    api.close(false);
                    refilter();
                }
            });
            return api;
        }

        function others(row, skipKnown) {
            if (filter.module && row.sources.indexOf(filter.module) === -1) {
                return false;
            }
            if (!skipKnown && filter.known && knownRank(row) > 2) {
                return false;
            }
            if (!skipKnown && filter.shared && !covers(row, filter.shared)) {
                return false;
            }
            if (filter.window && !touches(row, filter.window)) {
                return false;
            }
            return !filter.text || row.hay.indexOf(filter.text) !== -1;
        }

        function matches(row) {
            return (!filter.topic || row.topic === filter.topic) && others(row);
        }

        function filtered() {
            return !!(filter.text || filter.topic || filter.module || filter.window || filter.known
                || filter.shared);
        }

        // A row a shared label or event covers: its key or another value is one of them.
        function covers(row, src) {
            if (row.key && src.set[row.key.value]) {
                return true;
            }
            return (row.others || []).some(function (o) { return src.set[o.value]; });
        }

        function sharedById(id) {
            var found = null;
            sharedSources(panel).some(function (src) {
                found = src.id === id ? src : null;
                return found !== null;
            });
            if (found) {
                found.set = {};
                found.values.forEach(function (v) { found.set[v] = true; });
            }
            return found;
        }

        // 0 key in MISP, 1 key too common to count, 2 another value in MISP, 3 none.
        function knownRank(row) {
            var key = knownOf(panel, row.key ? row.key.value : null);
            if (key && key.events) {
                return 0;
            }
            if (key && key.common) {
                return 1;
            }
            return (row.others || []).some(function (o) {
                var f = knownOf(panel, o.value);
                return f && (f.events || f.common);
            }) ? 2 : 3;
        }

        // Known rows first, the rarest key first among them; the rest keep their order.
        function sortKnown(rows) {
            return rows.map(function (row, i) {
                var key = knownOf(panel, row.key ? row.key.value : null);
                return {row: row, i: i, rank: knownRank(row), n: key && key.events ? key.events : 0};
            }).sort(function (a, b) {
                return a.rank - b.rank || a.n - b.n || a.i - b.i;
            }).map(function (x) { return x.row; });
        }

        // The Timeline tab's overlap rule: a span touching the window, or
        // a single date inside it. An undated row touches no window.
        function touches(row, w) {
            if (row.first && row.last && row.last >= w.from && row.first <= w.to) {
                return true;
            }
            var single = [];
            if (!(row.first && row.last)) {
                single.push(row.first || row.last);
            }
            (row.dates || []).forEach(function (d) { single.push(d.at); });
            return single.some(function (at) { return at && at >= w.from && at <= w.to; });
        }

        function paintWindow() {
            winChip.hidden = !filter.window;
            if (filter.window) {
                winChip.lab.textContent = fmt(S.window, day(filter.window.from), day(filter.window.to));
            }
        }

        function setWindow(w, quiet) {
            filter.window = w && w.from <= w.to ? {from: w.from, to: w.to} : null;
            paintWindow();
            refilter();
            if (!quiet) {
                panel.dispatchEvent(new CustomEvent('vp-ef-window', {detail: filter.window}));
            }
        }

        // A topic's matching rows, before and after its kinds narrow them.
        function refilter(keep, quiet) {
            if (orderPending && !quiet) {
                orderPending = false;
                knownFirst = true;
            }
            topics.forEach(function (topic) {
                topic.base = topic.rows.filter(matches);
                if (ordering === 'known' || (ordering === 'auto' && knownFirst)) {
                    topic.base = sortKnown(topic.base);
                }
                var kinds = Object.keys(topic.kinds);
                topic.matched = kinds.length
                    ? topic.base.filter(function (r) { return topic.kinds[r.kindText]; })
                    : topic.base;
                if (!keep) {
                    shownOf[topic.t.id] = FIRST_ROWS;
                }
            });
            // Every row is on screen already: the filters step aside, unless
            // one was set from outside the list and has to be undone here.
            tb.classList.toggle('is-compact', data.rows.length <= FIRST_ROWS && !filtered());
            moduleDd.paint();
            paintTopics();
            clearAll.hidden = !filtered() && !topics.some(function (t) { return Object.keys(t.kinds).length; });
            clearText.hidden = !input.value;
            draw();
        }

        // Known to MISP, then what the known values share, each a filter.
        function paintKnownBar() {
            var st = panel.vpKnown;
            var K = knownStrings(panel);
            var out = [];
            if (!st || (st.state === 'ready' && (!st.known || !st.known.asked))) {
                return out;
            }
            var kc = button('vp-ek-kc');
            kc.dataset.vpEkKc = '';
            if (st.state === 'loading' && !st.known) {
                kc.classList.add('is-wait');
                kc.disabled = true;
                kc.title = K.checking;
                kc.append(hex(), el('span', null, K.knownChip), el('span', 'vp-ek-kc-dots'));
            } else if (st.state === 'failed') {
                kc.classList.add('is-failed');
                kc.dataset.vpEkKc = 'retry';
                kc.title = K.checkAgainTitle;
                kc.append(hex(), el('span', null, K.knownChipFailed), icon('fas fa-rotate-right vp-ek-kc-r'));
            } else {
                var n = 0;
                data.rows.forEach(function (r) {
                    if (knownRank(r) <= 2 && others(r, true)) {
                        n++;
                    }
                });
                kc.classList.toggle('is-on', filter.known);
                kc.classList.toggle('is-empty', n === 0 && !filter.known);
                kc.classList.toggle('is-wait', st.state === 'loading');
                kc.disabled = n === 0 && !filter.known;
                kc.setAttribute('aria-pressed', filter.known ? 'true' : 'false');
                kc.title = n === 0 ? K.knownChipEmpty : filter.known ? K.knownChipOn : K.knownChipOff;
                kc.append(hex(), el('span', null, K.knownChip), el('span', 'vp-ek-kc-n', num(n)));
            }
            out.push(kc);
            var sources = st.state === 'failed' ? [] : sharedSources(panel);
            if (sources.length) {
                var group = el('span', 'vp-ek-shbar');
                group.appendChild(el('span', 'vp-ek-shbar-l', K.inCommon));
                sources.forEach(function (src) {
                    var on = !!(filter.shared && filter.shared.id === src.id);
                    var set = {};
                    src.values.forEach(function (v) { set[v] = true; });
                    var n = data.rows.filter(function (r) {
                        return covers(r, {set: set}) && others(r, true);
                    }).length;
                    group.appendChild(sharedChip(panel, src, n, on));
                });
                out.push(group);
            }
            return out;
        }

        function paintTopics() {
            topicBar.textContent = '';
            var known = paintKnownBar();
            topicBar.classList.toggle('has-known', known.length > 0);
            topicBar.hidden = topics.length < 2 && !known.length;
            if (topicBar.hidden) {
                return;
            }
            known.forEach(function (n) { topicBar.appendChild(n); });
            if (known.length && topics.length >= 2) {
                topicBar.appendChild(el('span', 'vp-ek-sep'));
            }
            if (topics.length < 2) {
                return;
            }
            var narrowed = !!(filter.text || filter.module || filter.window || filter.known || filter.shared);
            topics.forEach(function (topic) {
                var t = topic.t;
                var n = narrowed ? topic.rows.filter(function (r) { return others(r); }).length : t.total;
                var on = filter.topic === t.id;
                var chip = button('vp-ef-tchip' + (on ? ' is-on' : '') + (n === 0 && !on ? ' is-empty' : ''));
                chip.dataset.vpEfTchip = t.id;
                chip.setAttribute('aria-pressed', on ? 'true' : 'false');
                chip.title = on ? S.topicOff : S.topicOn;
                chip.append(el('span', 'vp-ef-tchip-l' + (t.kind === 'type' ? ' is-mono' : ''), t.label),
                    el('span', 'vp-ef-tchip-n', num(n)));
                topicBar.appendChild(chip);
            });
        }

        function allMatched() {
            var out = [];
            topics.forEach(function (topic) {
                out = out.concat(topic.matched);
            });
            return out;
        }

        function pickedSet() {
            var ne = newEvent();
            return ne ? ne.picked() : Object.create(null);
        }

        function paintCount() {
            var matched = allMatched();
            var listed = data.rows.length;
            var kindNarrowed = topics.some(function (t) { return Object.keys(t.kinds).length; });
            if (!filtered() && !kindNarrowed) {
                countOut.textContent = data.total === 1 ? S.rowsOne : fmt(S.rows, num(data.total));
            } else {
                countOut.textContent = fmt(listed < data.total ? S.matchListed : S.match,
                    num(matched.length), num(listed));
            }
            countOut.classList.toggle('is-filtered', filtered() || kindNarrowed);
            paintPickAll();
        }

        // Pick all covers what the filters leave, within what one event takes.
        function paintPickAll() {
            var ne = newEvent();
            if (!canPick || !ne) {
                pickAll.hidden = true;
                pickSug.hidden = true;
                capNote.hidden = true;
                return;
            }
            var matched = allMatched().filter(function (r) { return r.pick; });
            var set = ne.picked();
            var picked = matched.filter(function (r) { return set[r.pick.fp]; }).length;
            var every = matched.length > 0 && picked === matched.length;
            var room = Math.max(0, ne.max - ne.count());
            var over = !every && matched.length - picked > room;
            var n = num(matched.length);
            var w = filter.window;
            var from = w ? day(w.from) : '';
            var to = w ? day(w.to) : '';
            // Set from the timeline, the window is the one filter the button names.
            var alsoFiltered = !!(filter.text || filter.module || filter.topic || filter.known || filter.shared)
                || topics.some(function (t) { return Object.keys(t.kinds).length; });
            pickAll.hidden = matched.length === 0;
            pickAll.disabled = over;
            pickAll.classList.toggle('btn-primary', every);
            pickAll.classList.toggle('btn-outline-primary', !every);
            pickAll.setAttribute('aria-pressed', every ? 'true' : 'false');
            pickAll.ico.className = 'fas ' + (every ? 'fa-check' : 'fa-plus');
            pickAll.lab.textContent = w ? fmt(every ? S.allPickedWindow : S.pickAllWindow, n, from, to)
                : fmt(every ? S.allPicked : S.pickAll, n);
            var what = w ? fmt(alsoFiltered ? S.pickWindowAlso : S.pickWindowTitle, n, from, to)
                : fmt(S.pickAllTitle, n);
            pickAll.title = every ? fmt(S.unpickAllTitle, n)
                : over ? fmt(S.pickCapTitle, num(ne.max))
                    : picked ? fmt(S.pickSome, what, num(picked)) : what;
            capNote.hidden = !over || matched.length === 0;
            capNote.textContent = over ? fmt(S.pickCap, num(room)) : '';
            capNote.title = over ? fmt(S.pickCapTitle, num(ne.max)) : '';
            paintSuggest(ne, set, room);
        }

        // What the findings state outright, whatever the filters show: the
        // one-fact topics and live lookups the server marks, then what MISP holds.
        function suggested() {
            var ready = !!(panel.vpKnown && panel.vpKnown.state === 'ready' && panel.vpKnown.known);
            var out = {rows: [], facts: [], now: [], known: 0};
            data.rows.forEach(function (row) {
                if (!row.pick) {
                    return;
                }
                if (row.suggest === 'fact' || row.suggest === 'now') {
                    out.rows.push(row);
                    out[row.suggest === 'fact' ? 'facts' : 'now'].push(row.keyText);
                } else if (ready && knownRank(row) <= 2) {
                    out.rows.push(row);
                    out.known++;
                }
            });
            return out;
        }

        function paintSuggest(ne, set, room) {
            var sug = suggested();
            var total = sug.rows.length;
            var picked = sug.rows.filter(function (r) { return set[r.pick.fp]; }).length;
            var every = total > 0 && picked === total;
            var over = !every && total - picked > room;
            var n = num(total);
            var groups = [];
            if (sug.facts.length) {
                groups.push(sug.facts.join(', '));
            }
            if (sug.now.length) {
                groups.push(sug.now.join(', '));
            }
            if (sug.known) {
                groups.push(sug.known === 1 ? S.suggestKnownOne : fmt(S.suggestKnown, num(sug.known)));
            }
            pickSug.hidden = total === 0;
            pickSug.disabled = over;
            pickSug.classList.toggle('btn-primary', every);
            pickSug.classList.toggle('btn-outline-primary', !every);
            pickSug.setAttribute('aria-pressed', every ? 'true' : 'false');
            pickSug.ico.className = 'fas ' + (every ? 'fa-check' : 'fa-wand-magic-sparkles');
            pickSug.lab.textContent = fmt(every ? S.suggestedPicked : S.pickSuggested, n);
            var what = fmt(S.pickSuggestedTitle, groups.join('; '));
            pickSug.title = every ? fmt(S.unpickSuggestedTitle, n)
                : over ? fmt(S.pickSuggestedCap, num(ne.max), n)
                    : picked ? fmt(S.pickSome, what, num(picked)) : what;
        }

        function doPickSuggested() {
            var ne = newEvent();
            if (!ne || pickSug.disabled) {
                return;
            }
            var rows = suggested().rows;
            var set = ne.picked();
            if (rows.length && rows.every(function (r) { return set[r.pick.fp]; })) {
                ne.remove(rows.map(function (r) { return r.pick.fp; }));
                return;
            }
            ne.add(rows.filter(function (r) { return !set[r.pick.fp]; }).map(function (r) {
                return {fp: r.pick.fp, module: r.pick.module, type: asked[r.pick.module] || ''};
            }));
        }

        function doPickAll() {
            var ne = newEvent();
            if (!ne || pickAll.disabled) {
                return;
            }
            var matched = allMatched().filter(function (r) { return r.pick; });
            var set = ne.picked();
            if (matched.length && matched.every(function (r) { return set[r.pick.fp]; })) {
                ne.remove(matched.map(function (r) { return r.pick.fp; }));
                return;
            }
            ne.add(matched.filter(function (r) { return !set[r.pick.fp]; }).map(function (r) {
                return {fp: r.pick.fp, module: r.pick.module, type: asked[r.pick.module] || ''};
            }));
        }

        function drawRow(row) {
            var item = el('div', 'vp-ef-item');
            item.dataset.vpEfId = row.id;
            var line = el('div', 'vp-ef-row');
            line.setAttribute('role', 'row');
            line.tabIndex = 0;
            line.setAttribute('aria-expanded', 'false');
            line.title = S.openRow;
            if (row.pick) {
                line.setAttribute('data-vp-ne-fp', row.pick.fp);
                line.setAttribute('data-vp-ne-module', row.pick.module);
                line.setAttribute('data-vp-ne-type', asked[row.pick.module] || '');
            }

            var cPick = el('span', 'vp-ef-c vp-ef-c-pick');
            cPick.setAttribute('role', 'cell');
            if (canPick && row.pick) {
                var pick = button('vp-ef-pick btn-outline-primary');
                pick.setAttribute('data-vp-ne-pick', '');
                pick.setAttribute('aria-pressed', 'false');
                pick.title = pickLabel;
                var lab = el('span', 'visually-hidden', pickLabel);
                lab.setAttribute('data-vp-ne-pick-label', '');
                pick.append(icon('fas fa-plus'), lab);
                cPick.appendChild(pick);
            }

            var cKey = el('span', 'vp-ef-c vp-ef-c-key');
            cKey.setAttribute('role', 'cell');
            var key = el('span', 'vp-ef-key' + (row.key && row.key.weak ? ' is-weak' : ''));
            var text = row.keyText;
            if (text.length > SPLIT_AT) {
                // Long keys (URLs, sighting ids) differ at their end: keep it.
                var cutAt = text.length - KEEP_TAIL;
                var head = el('span', 'vp-ef-key-h');
                var tail = el('span', 'vp-ef-key-t');
                markRange(head, text, 0, cutAt);
                markRange(tail, text, cutAt, text.length);
                key.append(head, tail);
                key.classList.add('is-split');
            } else {
                markRange(key, text, 0, text.length);
            }
            key.title = row.key ? row.key.value + (row.key.type ? '  \u00b7  ' + row.key.type : '')
                + (row.key.relation ? ' / ' + row.key.relation : '') : row.keyText;
            cKey.append(icon('fas fa-chevron-right vp-ef-caret'), key);
            if (row.key && row.key.weak) {
                var weak = el('span', 'vp-ef-tag is-weak', S.weak);
                weak.title = S.weakTitle;
                cKey.appendChild(weak);
            }
            if (row.key && row.key.cut) {
                var cut = el('span', 'vp-ef-tag', S.cut);
                cut.title = S.cutTitle;
                cKey.appendChild(cut);
            }
            if (row.objects > 1) {
                var objs = el('span', 'vp-ef-tag', fmt(S.objects, num(row.objects)));
                objs.title = fmt(S.objectsTitle, num(row.objects));
                cKey.appendChild(objs);
            }
            if (row.key && panel.vpKnown && panel.vpKnown.known) {
                keyMarks(panel, row.key.value, row.keyText).forEach(function (mark) {
                    cKey.appendChild(mark);
                });
                // The shared labels this key carries, each the same filter as in the bar.
                sharedSources(panel).forEach(function (src) {
                    if (src.label && src.values.indexOf(row.key.value) !== -1) {
                        var on = !!(filter.shared && filter.shared.id === src.id);
                        var chip = sharedChip(panel, src, null, on);
                        chip.classList.add('is-row');
                        cKey.appendChild(chip);
                    }
                });
            }

            var cKind = el('span', 'vp-ef-c vp-ef-c-kind');
            cKind.setAttribute('role', 'cell');
            cKind.appendChild(document.createTextNode(row.template || row.kind || ''));
            if (row.record) {
                cKind.appendChild(el('span', 'vp-ef-rec', ' \u00b7 ' + row.record));
            }
            cKind.title = row.kindText;

            var cSrc = el('span', 'vp-ef-c vp-ef-c-src', row.sources.join(', '));
            cSrc.setAttribute('role', 'cell');
            cSrc.title = row.sources.join(', ');

            var cWhen = el('span', 'vp-ef-c vp-ef-c-when');
            cWhen.setAttribute('role', 'cell');
            if (row.first || row.last) {
                var same = day(row.first) === day(row.last);
                cWhen.append(el('span', 'vp-ef-d1', day(row.first)), el('span', 'vp-ef-arrow', '\u2192'),
                    el('span', 'vp-ef-d2' + (same ? ' is-same' : ''), day(row.last)));
            }

            var cOth = el('span', 'vp-ef-c vp-ef-c-oth');
            cOth.setAttribute('role', 'cell');
            var list = (row.others || []).slice();
            if (list.length || row.more) {
                var chips = el('span', 'vp-ef-chips');
                chips.dataset.more = String(row.more || 0);
                if (filter.text) {
                    // A hit among the other values moves first, so the reason a row matched shows.
                    list.sort(function (a, b) {
                        return (b.value.toLowerCase().indexOf(filter.text) !== -1)
                            - (a.value.toLowerCase().indexOf(filter.text) !== -1);
                    });
                }
                var marked = [];
                var plain = [];
                list.forEach(function (o) {
                    var chip = knownChip(panel, o);
                    if (chip) {
                        marked.push(chip);
                    } else {
                        chip = el('span', 'vp-ef-chip', o.value);
                        chip.title = o.value + '  \u00b7  ' + o.type + (o.relation ? ' / ' + o.relation : '');
                        plain.push(chip);
                    }
                    if (filter.text && o.value.toLowerCase().indexOf(filter.text) !== -1) {
                        chip.classList.add('is-hit');
                    }
                });
                // What MISP holds first, so a narrow column folds the rest.
                marked.concat(plain).forEach(function (chip) {
                    chips.appendChild(chip);
                });
                var more = button('vp-ef-chip vp-ef-chip-more');
                chips.appendChild(more);
                paintMore(chips, 0);
                cOth.appendChild(chips);
            }

            line.append(cPick, cKey, cKind, cSrc, cWhen, cOth);
            var acts = rowActions(row);
            if (acts) {
                line.appendChild(acts);
            }
            item.appendChild(line);
            if (openRows[row.id]) {
                showDetail(item, row.id);
            }
            return item;
        }

        // The key value's own page, and its Enrichment tab set to the row's
        // type: one hop ahead, read in a new tab, nothing kept or asked.
        function rowActions(row) {
            var key = row.key;
            if (!key || key.cut || !key.value || !window.MispValueAddress) {
                return null;
            }
            var page = base() + '/values/view/' + MispValueAddress.address(key.value);
            var acts = el('span', 'vp-ef-acts');
            acts.appendChild(actLink(page, 'fas fa-arrow-up-right-from-square', S.openValue,
                fmt(S.openValueTitle, row.keyText)));
            var enrich = null;
            if (key.type && offered[key.type]) {
                enrich = actLink(page + '?as=' + encodeURIComponent(key.type) + '#tab-enrichment',
                    'fas fa-wand-magic-sparkles', S.enrichIt, fmt(S.enrichItTitle, row.keyText, key.type));
            } else if (FREE_TEXT[key.type] && LOOKS_TYPED.test(key.value)) {
                // Passive DNS names its hosts as text: their own tab reads what they are.
                enrich = actLink(page + '#tab-enrichment', 'fas fa-wand-magic-sparkles', S.enrichIt,
                    fmt(S.enrichItReadTitle, row.keyText));
            }
            if (enrich) {
                enrich.classList.add('is-enrich');
                acts.appendChild(enrich);
            }
            return acts;
        }

        // Icons on a hovered row; an opened row spells them out.
        function actLink(href, cls, label, title) {
            var a = el('a', 'vp-ef-act');
            a.href = href;
            a.target = '_blank';
            a.rel = 'noopener';
            a.title = title;
            a.append(icon(cls), el('span', 'vp-ef-act-l', label));
            return a;
        }

        // text[from, to) into node, the filter's first hit marked.
        function markRange(node, text, from, to) {
            var m = filter.text ? text.toLowerCase().indexOf(filter.text) : -1;
            var a = m === -1 ? to : Math.min(Math.max(m, from), to);
            var b = m === -1 ? to : Math.min(Math.max(m + filter.text.length, from), to);
            if (a > from) {
                node.appendChild(document.createTextNode(text.slice(from, a)));
            }
            if (b > a) {
                node.appendChild(el('mark', 'vp-ef-hit', text.slice(a, b)));
            }
            if (to > b) {
                node.appendChild(document.createTextNode(text.slice(b, to)));
            }
        }

        function paintMore(chips, hidden) {
            var more = chips.querySelector('.vp-ef-chip-more');
            var n = Number(chips.dataset.more || 0) + hidden;
            more.hidden = n === 0;
            more.textContent = fmt(S.moreValues, num(n));
            more.title = fmt(S.moreValuesTitle, num(n));
        }

        // One line per row: chips that do not fit fold into the +N count.
        function fitChips(chips) {
            var list = Array.prototype.slice.call(chips.querySelectorAll('.vp-ef-chip:not(.vp-ef-chip-more)'));
            list.forEach(function (c) {
                c.hidden = false;
                c.classList.remove('is-squeezed');
            });
            var hidden = 0;
            paintMore(chips, 0);
            while (chips.scrollWidth > chips.clientWidth + 1 && hidden < list.length - 1) {
                list[list.length - 1 - hidden].hidden = true;
                hidden++;
                paintMore(chips, hidden);
            }
            if (list.length && chips.scrollWidth > chips.clientWidth + 1) {
                list[0].classList.add('is-squeezed');
            }
        }

        function fitAll() {
            if (!wrap.offsetParent) {
                chipsDirty = true;
                return;
            }
            chipsDirty = false;
            body.querySelectorAll('.vp-ef-chips').forEach(fitChips);
        }

        // A big topic counts its rows per kind; one press narrows it to a kind.
        function drawKinds(topic) {
            var counts = {};
            var order = [];
            topic.base.forEach(function (r) {
                if (!counts.hasOwnProperty(r.kindText)) {
                    counts[r.kindText] = 0;
                    order.push(r.kindText);
                }
                counts[r.kindText]++;
            });
            Object.keys(topic.kinds).forEach(function (k) {
                if (!counts.hasOwnProperty(k)) {
                    counts[k] = 0;
                    order.push(k);
                }
            });
            if (order.length < 2 && !Object.keys(topic.kinds).length) {
                return null;
            }
            // Grouped by template, biggest first; a chip names its record type alone.
            var groups = {};
            var templates = [];
            order.forEach(function (k) {
                var parts = k.split(' \u00b7 ');
                var template = parts[0];
                if (!groups[template]) {
                    groups[template] = {kinds: [], total: 0};
                    templates.push(template);
                }
                groups[template].kinds.push({key: k, label: parts.length > 1 ? parts[1] : template});
                groups[template].total += counts[k];
            });
            var strip = el('div', 'vp-ef-kinds');
            strip.setAttribute('role', 'group');
            strip.setAttribute('aria-label', S.kinds);
            strip.appendChild(el('span', 'vp-ef-kinds-l', S.kinds));
            templates.sort(function (a, b) { return groups[b].total - groups[a].total; }).forEach(function (template) {
                var group = el('span', 'vp-ef-kinds-g');
                if (templates.length > 1 || groups[template].kinds.some(function (k) { return k.label !== template; })) {
                    group.appendChild(el('span', 'vp-ef-kinds-t', template));
                }
                groups[template].kinds.sort(function (a, b) { return counts[b.key] - counts[a.key]; }).forEach(function (k) {
                    var on = !!topic.kinds[k.key];
                    var chip = button('vp-ef-kchip' + (on ? ' is-on' : ''));
                    chip.dataset.vpEfKind = k.key;
                    chip.setAttribute('aria-pressed', on ? 'true' : 'false');
                    chip.title = k.key;
                    chip.append(el('span', null, k.label), el('span', 'vp-ef-kchip-n', num(counts[k.key])));
                    group.appendChild(chip);
                });
                strip.appendChild(group);
            });
            return strip;
        }

        function drawTopic(topic) {
            var t = topic.t;
            var shown = shownOf[t.id] || FIRST_ROWS;
            var sec = el('section', 'vp-ef-topic' + (collapsed[t.id] ? ' is-collapsed' : ''));
            sec.setAttribute('role', 'rowgroup');
            sec.dataset.vpEfTopic = t.id;

            var band = el('div', 'vp-ef-band');
            band.setAttribute('role', 'row');
            band.tabIndex = 0;
            band.setAttribute('aria-expanded', collapsed[t.id] ? 'false' : 'true');
            band.title = collapsed[t.id] ? S.showTopic : S.hideTopic;
            var caret = el('span', 'vp-ef-band-caret');
            caret.appendChild(icon('fas fa-chevron-down'));
            var label = el('span', 'vp-ef-band-l' + (t.kind === 'type' ? ' is-mono' : ''), t.label);
            label.setAttribute('role', 'rowheader');
            band.append(caret, label, el('span', 'vp-ef-band-n', num(t.total)));
            if (t.kind === 'template' || t.kind === 'type') {
                var k = el('span', 'vp-ef-band-kind', t.kind === 'type' ? S.kindType : S.kindTemplate);
                k.title = t.kind === 'type' ? S.kindTypeTitle : S.kindTemplateTitle;
                band.appendChild(k);
            }
            band.appendChild(el('span', 'vp-ef-band-mods', t.modules.join(' \u00b7 ')));
            if (t.listed < t.total) {
                var listed = el('span', 'vp-ef-band-listed', fmt(S.listed, num(t.listed), num(t.total)));
                listed.title = fmt(S.listedTitle, num(t.listed), num(t.total));
                band.appendChild(listed);
            }
            var shownN = Math.min(shown, topic.matched.length);
            var right = el('span', 'vp-ef-band-r');
            var narrowed = filtered() || Object.keys(topic.kinds).length;
            if (narrowed) {
                right.textContent = shownN < topic.matched.length
                    ? fmt(S.shownMatch, num(shownN), num(topic.matched.length))
                    : fmt(S.matchN, num(topic.matched.length));
            } else if (shownN < topic.matched.length) {
                right.textContent = fmt(S.shown, num(shownN), num(topic.matched.length));
            }
            band.appendChild(right);
            sec.appendChild(band);

            if (topic.base.length > FIRST_ROWS || Object.keys(topic.kinds).length) {
                var kinds = drawKinds(topic);
                if (kinds) {
                    sec.appendChild(kinds);
                }
            }

            var rows = el('div', 'vp-ef-rows');
            topic.matched.slice(0, shown).forEach(function (row) {
                rows.appendChild(drawRow(row));
            });
            if (!topic.matched.length) {
                rows.appendChild(el('div', 'vp-ef-nomatch', S.noMatch));
            }
            sec.appendChild(rows);

            if (topic.matched.length > FIRST_ROWS) {
                var more = el('div', 'vp-ef-more');
                var left = topic.matched.length - shownN;
                more.appendChild(el('span', null, left > 0
                    ? fmt(S.showing, num(shownN), num(topic.matched.length))
                    : fmt(S.showingAll, num(topic.matched.length))));
                if (left > STEP_ROWS) {
                    more.appendChild(stepButton(fmt(S.showMore, num(STEP_ROWS)), 'step'));
                }
                if (left > 0) {
                    more.appendChild(stepButton(fmt(S.showAll, num(topic.matched.length)), 'all'));
                }
                if (shownN > FIRST_ROWS) {
                    more.appendChild(stepButton(S.showFewer, 'fewer'));
                }
                sec.appendChild(more);
            }
            topic.el = sec;
            return sec;
        }

        function stepButton(text, what) {
            var b = button('vp-ef-step', text);
            b.dataset.vpEfStep = what;
            return b;
        }

        function draw() {
            body.textContent = '';
            if (!data.rows.length) {
                body.appendChild(drawNone());
                return;
            }
            var any = false;
            topics.forEach(function (topic) {
                if (topic.base.length) {
                    any = true;
                    body.appendChild(drawTopic(topic));
                }
            });
            if (!any) {
                var none = el('div', 'vp-ef-nomatch');
                var b = button('vp-ef-step', S.clearFilters);
                b.dataset.vpEfClear = '';
                none.append(el('span', null, S.noMatch), b);
                body.appendChild(none);
            }
            paintCount();
            fitAll();
            syncSticky();
            panel.dispatchEvent(new CustomEvent('vp-ef-drawn'));
        }

        function redrawTopic(topic) {
            var old = topic.el;
            var sec = drawTopic(topic);
            if (old && old.parentNode) {
                old.parentNode.replaceChild(sec, old);
            }
            if (wrap.offsetParent) {
                sec.querySelectorAll('.vp-ef-chips').forEach(fitChips);
            }
            paintCount();
            panel.dispatchEvent(new CustomEvent('vp-ef-drawn', {detail: {topic: topic.t.id}}));
            return sec;
        }

        function drawNone() {
            var none = el('div', 'vp-ef-none');
            var ico = el('div', 'vp-ef-none-ico');
            ico.appendChild(icon('fas fa-table-list'));
            var text = el('div');
            text.append(el('div', 'vp-ef-none-t', S.noneTitle), el('div', 'vp-ef-none-b', S.noneBody));
            none.append(ico, text);
            if (panel.vpEcOpen) {
                var b = button('vp-ef-none-btn');
                b.append(icon('fas fa-sliders'), el('span', null, S.noneAction));
                b.addEventListener('click', function () {
                    panel.vpEcOpen();
                });
                text.appendChild(b);
            }
            return none;
        }

        function showDetail(item, id) {
            item.classList.add('is-open');
            item.querySelector('.vp-ef-row').setAttribute('aria-expanded', 'true');
            var detail = item.querySelector('.vp-ef-open');
            if (!detail) {
                detail = el('div', 'vp-ef-open');
                detail.setAttribute('role', 'row');
                detail.inner = el('div', 'vp-ef-open-in');
                detail.inner.setAttribute('role', 'cell');
                detail.appendChild(detail.inner);
                item.appendChild(detail);
            }
            detail.hidden = false;
            if (details[id] !== undefined) {
                detail.inner.innerHTML = details[id];
                return;
            }
            detail.inner.textContent = '';
            detail.inner.appendChild(el('span', 'vp-ef-wait', S.loading));
            fetch(host.dataset.vpEfUrl + '?row=' + encodeURIComponent(id), {
                credentials: 'same-origin',
                headers: {'X-Requested-With': 'XMLHttpRequest'}
            }).then(function (response) {
                if (!response.ok) {
                    throw new Error(String(response.status));
                }
                return response.text();
            }).then(function (markup) {
                details[id] = markup;
                if (openRows[id] && detail.isConnected) {
                    detail.inner.innerHTML = markup;
                }
            }).catch(function () {
                detail.inner.textContent = S.failed;
            });
        }

        function toggleRow(item) {
            var id = item.dataset.vpEfId;
            if (openRows[id]) {
                delete openRows[id];
                item.classList.remove('is-open');
                item.querySelector('.vp-ef-row').setAttribute('aria-expanded', 'false');
                var detail = item.querySelector('.vp-ef-open');
                if (detail) {
                    detail.hidden = true;
                }
                return;
            }
            openRows[id] = true;
            showDetail(item, id);
        }

        function toggleTopic(sec) {
            var id = sec.dataset.vpEfTopic;
            collapsed[id] = !collapsed[id];
            var band = sec.querySelector('.vp-ef-band');
            var stuck = sec.getBoundingClientRect().top < band.getBoundingClientRect().top - 1;
            sec.classList.toggle('is-collapsed', collapsed[id]);
            band.setAttribute('aria-expanded', collapsed[id] ? 'false' : 'true');
            band.title = collapsed[id] ? S.showTopic : S.hideTopic;
            if (stuck) {
                var bandTop = parseFloat(wrap.style.getPropertyValue('--vp-ef-band-top')) || 0;
                window.scrollBy(0, sec.getBoundingClientRect().top - bandTop);
            }
        }

        function resetFilters() {
            filter.text = filter.topic = filter.module = '';
            filter.known = false;
            filter.shared = null;
            input.value = '';
            topics.forEach(function (t) {
                Object.keys(t.kinds).forEach(function (k) { delete t.kinds[k]; });
            });
            if (filter.window) {
                setWindow(null);
                return;
            }
            refilter();
        }

        winChip.addEventListener('click', function () {
            setWindow(null);
        });

        wrap.addEventListener('click', function (e) {
            if (e.target.closest('[data-vp-ne-pick]')) {
                return;
            }
            if (e.target.closest('a[href]')) {
                return;
            }
            var evb = e.target.closest('[data-vp-ek-events]');
            if (evb) {
                openEvents(panel, evb);
                return;
            }
            var kc = e.target.closest('[data-vp-ek-kc]');
            if (kc) {
                if (kc.dataset.vpEkKc === 'retry') {
                    loadKnown(panel);
                } else {
                    filter.known = !filter.known;
                    refilter();
                }
                return;
            }
            var sh = e.target.closest('[data-vp-ek-shared]');
            if (sh) {
                var id = sh.dataset.vpEkShared;
                filter.shared = filter.shared && filter.shared.id === id ? null : sharedById(id);
                refilter();
                return;
            }
            var chip = e.target.closest('[data-vp-ef-tchip]');
            if (chip) {
                filter.topic = filter.topic === chip.dataset.vpEfTchip ? '' : chip.dataset.vpEfTchip;
                refilter();
                return;
            }
            var kind = e.target.closest('[data-vp-ef-kind]');
            if (kind) {
                var topic = byId[kind.closest('.vp-ef-topic').dataset.vpEfTopic];
                var k = kind.dataset.vpEfKind;
                if (topic.kinds[k]) {
                    delete topic.kinds[k];
                } else {
                    topic.kinds[k] = true;
                }
                topic.matched = Object.keys(topic.kinds).length
                    ? topic.base.filter(function (r) { return topic.kinds[r.kindText]; })
                    : topic.base;
                shownOf[topic.t.id] = FIRST_ROWS;
                clearAll.hidden = !filtered() && !topics.some(function (t) { return Object.keys(t.kinds).length; });
                var again = redrawTopic(topic).querySelector('[data-vp-ef-kind="' + esc(k) + '"]');
                if (again) {
                    again.focus({preventScroll: true});
                }
                return;
            }
            var step = e.target.closest('[data-vp-ef-step]');
            if (step) {
                var t = byId[step.closest('.vp-ef-topic').dataset.vpEfTopic];
                var what = step.dataset.vpEfStep;
                var shown = shownOf[t.t.id] || FIRST_ROWS;
                shownOf[t.t.id] = what === 'all' ? t.matched.length
                    : what === 'fewer' ? FIRST_ROWS : shown + STEP_ROWS;
                var sec = redrawTopic(t);
                if (what === 'fewer') {
                    var r = sec.getBoundingClientRect();
                    if (r.bottom < 0 || r.top > window.innerHeight) {
                        sec.scrollIntoView({block: 'start'});
                    }
                }
                return;
            }
            if (e.target.closest('[data-vp-ef-clear]')) {
                resetFilters();
                return;
            }
            var band = e.target.closest('.vp-ef-band');
            if (band) {
                toggleTopic(band.closest('.vp-ef-topic'));
                return;
            }
            var row = e.target.closest('.vp-ef-row');
            if (row && !(window.getSelection && String(window.getSelection()).length)) {
                toggleRow(row.closest('.vp-ef-item'));
            }
        });

        wrap.addEventListener('keydown', function (e) {
            if (e.key !== 'Enter' && e.key !== ' ') {
                return;
            }
            if (e.target.classList.contains('vp-ef-row')) {
                e.preventDefault();
                toggleRow(e.target.closest('.vp-ef-item'));
            } else if (e.target.classList.contains('vp-ef-band')) {
                e.preventDefault();
                toggleTopic(e.target.closest('.vp-ef-topic'));
            }
        });

        var typing = null;
        input.addEventListener('input', function () {
            clearTimeout(typing);
            clearText.hidden = !input.value;
            typing = setTimeout(function () {
                var text = input.value.trim().toLowerCase();
                if (text !== filter.text) {
                    filter.text = text;
                    refilter();
                }
            }, 140);
        });
        input.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && input.value) {
                e.stopPropagation();
                input.value = '';
                filter.text = '';
                refilter();
            }
        });
        clearText.addEventListener('click', function () {
            input.value = '';
            filter.text = '';
            refilter();
            input.focus();
        });
        clearAll.addEventListener('click', resetFilters);
        pickAll.addEventListener('click', doPickAll);
        pickSug.addEventListener('click', doPickSuggested);
        document.addEventListener('vp-ne-change', function () {
            if (wrap.isConnected) {
                paintPickAll();
            }
        });
        panel.addEventListener('vp-known', function (e) {
            if (!wrap.isConnected) {
                return;
            }
            var state = e.detail ? e.detail.state : null;
            if (state === 'loading') {
                paintTopics();
                return;
            }
            if (filter.shared) {
                filter.shared = state === 'ready' ? sharedById(filter.shared.id) : null;
            }
            if (state === 'ready' && !knownFirst) {
                if (wrap.offsetParent) {
                    orderPending = true;
                } else {
                    knownFirst = true;
                }
            }
            if (state !== 'ready') {
                knownFirst = false;
                orderPending = false;
            }
            refilter(true, true);
        });

        function syncSticky() {
            var topH = top.offsetHeight;
            if (!topH) {
                return;
            }
            var t = stickTop();
            var band = body.querySelector('.vp-ef-band');
            wrap.style.setProperty('--vp-ef-top', t + 'px');
            wrap.style.setProperty('--vp-ef-band-top', (t + topH) + 'px');
            wrap.style.setProperty('--vp-ef-row-top', (t + topH + (band ? band.offsetHeight : 0)) + 'px');
        }

        var lastWidth = 0;
        if (window.ResizeObserver) {
            new ResizeObserver(function () {
                syncSticky();
                var w = wrap.offsetWidth;
                if (w && (w !== lastWidth || chipsDirty)) {
                    lastWidth = w;
                    fitAll();
                }
            }).observe(wrap);
        }

        load(data);

        return {
            // Narrow to one module, as Summary's "View findings" asks.
            // Only rows whose key or another value MISP holds, or every row.
            knownOnly: function (on) {
                filter.known = !!on;
                refilter();
            },
            // Only the rows a shared label or event covers (its id), or every row.
            shared: function (id) {
                filter.shared = id ? sharedById(id) : null;
                refilter();
            },
            // 'known': rows whose values MISP holds first; null: newest first; 'auto'.
            order: function (mode) {
                ordering = mode === 'known' || mode === null ? mode : 'auto';
                refilter(true);
            },
            state: function () {
                return {knownOnly: filter.known, order: ordering,
                    shared: filter.shared ? filter.shared.id : null};
            },
            only: function (module) {
                filter.text = filter.topic = '';
                filter.module = module;
                input.value = '';
                refilter();
                var r = wrap.getBoundingClientRect();
                if (r.top < stickTop() || r.top > window.innerHeight) {
                    window.scrollBy(0, r.top - stickTop() - 8);
                }
            },
            // Narrow to one topic, or to none on an empty id; the window stays.
            topic: function (id) {
                filter.text = filter.module = '';
                filter.topic = byId[id] ? id : '';
                input.value = '';
                topics.forEach(function (t) {
                    Object.keys(t.kinds).forEach(function (k) { delete t.kinds[k]; });
                });
                refilter();
                var r = wrap.getBoundingClientRect();
                if (r.top < stickTop() || r.top > window.innerHeight) {
                    window.scrollBy(0, r.top - stickTop() - 8);
                }
            },
            // The rows touching a window, or every row again on null.
            window: function (w) {
                setWindow(w, true);
            },
            // One row listed, opened and in view, as a timeline mark asks.
            reveal: function (id) {
                var row = null;
                data.rows.some(function (r) {
                    row = r.id === id ? r : null;
                    return row !== null;
                });
                var topic = row ? byId[row.topic] : null;
                if (!topic) {
                    return false;
                }
                filter.text = filter.module = '';
                filter.topic = row.topic;
                input.value = '';
                Object.keys(topic.kinds).forEach(function (k) { delete topic.kinds[k]; });
                delete collapsed[row.topic];
                var dropped = !!filter.window && !touches(row, filter.window);
                if (dropped) {
                    filter.window = null;
                    paintWindow();
                }
                openRows[id] = true;
                refilter();
                var at = topic.matched.indexOf(row);
                if (at >= FIRST_ROWS) {
                    shownOf[topic.t.id] = at + 1;
                    redrawTopic(topic);
                }
                if (dropped) {
                    panel.dispatchEvent(new CustomEvent('vp-ef-window', {detail: null}));
                }
                var item = body.querySelector('.vp-ef-item[data-vp-ef-id="' + esc(id) + '"]');
                var line = item ? item.querySelector('.vp-ef-row') : null;
                if (!line || !wrap.offsetParent) {
                    return !!line;
                }
                line.focus({preventScroll: true});
                var under = (parseFloat(wrap.style.getPropertyValue('--vp-ef-row-top')) || stickTop()) + 8;
                var r = line.getBoundingClientRect();
                if (r.top < under || r.bottom + 120 > window.innerHeight - pickedBarHeight()) {
                    window.scrollBy(0, r.top - under);
                }
                return true;
            },
            shown: function () {
                syncSticky();
                if (chipsDirty) {
                    fitAll();
                }
            },
            // The stored answers changed: keep the reader's filters and open rows.
            load: function (next) {
                details = {};
                load(next);
            }
        };
    }

    /**
     * Read the stored answers again after a run: the status line, the
     * Findings rows and their count.
     *
     * @param {Element} panel
     * @return {Promise}
     */
    function refresh(panel) {
        var host = panel.querySelector('[data-vp-ef]');
        if (!host || !host.dataset.vpEfRefresh) {
            return Promise.resolve();
        }
        return fetch(host.dataset.vpEfRefresh, {
            credentials: 'same-origin',
            headers: {'X-Requested-With': 'XMLHttpRequest'}
        }).then(function (response) {
            if (!response.ok) {
                throw new Error(String(response.status));
            }
            return response.text();
        }).then(function (markup) {
            var doc = new DOMParser().parseFromString(markup, 'text/html');
            var fresh = doc.querySelector('[data-vp-ef-fresh]');
            var script = fresh ? fresh.querySelector('[data-vp-ef-data]') : null;
            if (!script) {
                return;
            }
            var status = fresh.querySelector('[data-vp-e-status]');
            var mine = panel.querySelector('[data-vp-e-status]');
            if (status && mine) {
                mine.innerHTML = status.innerHTML;
            }
            host.querySelector('[data-vp-ef-data]').textContent = script.textContent;
            var data = readData(host);
            if (!data) {
                return;
            }
            var count = panel.querySelector('[data-vp-ef-count]');
            if (count) {
                count.textContent = num(data.total);
            }
            if (host.vpEf) {
                host.vpEf.load(data);
            }
            var summary = fresh.querySelector('[data-vp-e-summary]');
            if (summary && window.VP.summary) {
                window.VP.summary.swap(panel, summary);
            }
            loadKnown(panel);
        }).catch(function () { /* the list keeps what it had */ });
    }

    /**
     * Ask which of the listed values MISP already holds: once the tab is
     * drawn, and again after a run's refresh. `vp-known` fires on the
     * panel as the state changes; its detail is `{state, known}`, state
     * `loading`, `ready` or `failed`.
     *
     * @param {Element} panel
     * @return {Promise}
     */
    function loadKnown(panel) {
        var host = panel.querySelector('[data-vp-ef]');
        if (!host || !host.dataset.vpEfKnown) {
            return Promise.resolve();
        }
        var ticket = (panel.vpKnownTicket || 0) + 1;
        panel.vpKnownTicket = ticket;
        var data = readData(host);
        if (data && !data.total) {
            // Nothing returned, nothing to ask MISP about.
            panel.vpKnown = null;
            setKnown(panel, 'ready', null);
            return Promise.resolve();
        }
        setKnown(panel, 'loading', null);
        return fetch(host.dataset.vpEfKnown, {
            credentials: 'same-origin',
            cache: 'no-store',
            headers: {'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json'}
        }).then(function (response) {
            if (!response.ok) {
                throw new Error(String(response.status));
            }
            return response.json();
        }).then(function (body) {
            if (panel.vpKnownTicket === ticket) {
                setKnown(panel, 'ready', body && body.known ? body.known : null);
            }
        }).catch(function () {
            if (panel.vpKnownTicket === ticket) {
                setKnown(panel, 'failed', null);
            }
        });
    }

    // A new check keeps the last answer's marks until it lands.
    function setKnown(panel, state, known) {
        if (state === 'loading' && !known && panel.vpKnown) {
            known = panel.vpKnown.known;
        }
        panel.vpKnown = {state: state, known: known};
        paintKnownRows(panel);
        panel.dispatchEvent(new CustomEvent('vp-known', {detail: panel.vpKnown}));
    }

    /**
     * What MISP holds of one returned value, from the last answer.
     *
     * @param {Element} panel
     * @param {?string} value
     * @return {?Object} `events`, `common`, `lists`, `address`
     */
    function knownOf(panel, value) {
        var k = panel.vpKnown && panel.vpKnown.known;
        if (!k || value === null || value === undefined) {
            return null;
        }
        return Object.prototype.hasOwnProperty.call(k.values, value) ? k.values[value] : null;
    }

    function held(f) {
        return !!(f && (f.events || f.common));
    }

    function listed(f) {
        return !!(f && f.lists && f.lists.length);
    }

    function knownStrings(panel) {
        return strings(panel).known;
    }

    function countText(K, f) {
        return f.events ? (f.events === 1 ? K.event : fmt(K.events, num(f.events))) : K.common;
    }

    // MISP's own hexagon: the one mark for a value MISP holds.
    function hex() {
        return icon('misp-icon misp-icon-misp misp-hexagone vp-ek-hex');
    }

    function base() {
        return typeof baseurl === 'string' ? baseurl : '';
    }

    // A value's own page, with its hover card where the instance has it on.
    function valueLink(panel, f, cls) {
        var a = el('a', cls);
        a.href = base() + '/values/view/' + f.address;
        if (knownStrings(panel).hoverCard) {
            a.classList.add('vp-hc-trigger');
            a.dataset.vpHcValue = f.address;
        }
        return a;
    }

    /**
     * The marks after a Findings key: in MISP (with its count, or too
     * common to count), on a warninglist (its list named).
     *
     * @param {Element} panel
     * @param {string} value
     * @param {string} name How the row names the value
     * @return {Element[]}
     */
    function keyMarks(panel, value, name) {
        var f = knownOf(panel, value);
        var K = knownStrings(panel);
        var k = panel.vpKnown.known;
        var out = [];
        if (held(f)) {
            var mk = el('span', 'vp-ek-mk' + (f.events ? '' : ' is-common'));
            var v = valueLink(panel, f, 'vp-ek-mk-v');
            v.title = fmt(K.valueTitle, name);
            v.setAttribute('aria-label', fmt(K.valueTitle, name));
            v.appendChild(hex());
            mk.appendChild(v);
            if (f.events) {
                mk.appendChild(eventsButton(panel, f, name, 'vp-ek-mk-ev'));
            } else {
                v.appendChild(el('span', 'vp-ek-mk-t', K.common));
            }
            out.push(mk);
        }
        if (listed(f)) {
            var wl = valueLink(panel, f, 'vp-ek-wl');
            wl.title = f.lists.map(function (id) {
                return fmt(K.listTitle, name, (k.lists[id] || {}).name || id);
            }).join('\n');
            wl.append(icon('fas fa-list-check vp-ek-wl-i'),
                el('span', 'vp-ek-wl-t', (k.lists[f.lists[0]] || {}).name || ''));
            if (f.lists.length > 1) {
                wl.appendChild(el('span', 'vp-ek-wl-more', fmt(K.listedMore, num(f.lists.length - 1))));
            }
            out.push(wl);
        }
        return out;
    }

    // A known value's count: a press lists the events that hold it.
    function eventsButton(panel, f, name, cls) {
        var K = knownStrings(panel);
        var b = button(cls + ' vp-ek-evb');
        b.dataset.vpEkEvents = f.address;
        b.dataset.vpEkName = name;
        b.dataset.vpEkCount = String(f.events);
        b.title = fmt(K.eventsTitle, name);
        b.setAttribute('aria-haspopup', 'dialog');
        b.setAttribute('aria-expanded', 'false');
        b.append(el('span', null, countText(K, f)), icon('fas fa-chevron-down vp-ek-evb-c'));
        return b;
    }

    /**
     * The events holding one known value, as the reader sees them, newest
     * first: each with its id and peek, its title opening it. Fetched on the
     * first press, kept for the page.
     *
     * @param {Element} panel
     * @param {Element} b The count pressed
     */
    function openEvents(panel, b) {
        var open = b.getAttribute('aria-expanded') === 'true';
        closeMenus();
        if (open) {
            return;
        }
        var K = knownStrings(panel);
        var address = b.dataset.vpEkEvents;
        var count = Number(b.dataset.vpEkCount) || 0;
        var pop = el('div', 'vp-ek-evpop');
        pop.setAttribute('role', 'dialog');
        pop.setAttribute('aria-label', fmt(K.eventsHead, b.dataset.vpEkName));
        var head = el('div', 'vp-ek-evpop-h');
        head.append(hex(), el('span', 'vp-ek-evpop-t', fmt(K.eventsHead, '')),
            el('span', 'vp-ek-evpop-v', b.dataset.vpEkName));
        var list = el('div', 'vp-ek-evpop-l');
        list.appendChild(el('div', 'vp-ek-evpop-m', K.eventsLoading));
        pop.append(head, list);
        document.body.appendChild(pop);
        var menu = {
            wrap: pop,
            close: function (focusBack) {
                pop.remove();
                b.setAttribute('aria-expanded', 'false');
                openMenus = openMenus.filter(function (m) { return m !== menu; });
                if (focusBack) {
                    b.focus();
                }
            }
        };
        // The count itself toggles: a press on it is not a press outside.
        menu.wrap = {
            isConnected: true,
            contains: function (n) { return pop.contains(n) || b.contains(n); }
        };
        openMenus.push(menu);
        b.setAttribute('aria-expanded', 'true');
        place();

        function place() {
            var r = b.getBoundingClientRect();
            var w = pop.offsetWidth;
            var left = Math.max(8, Math.min(r.left, document.documentElement.clientWidth - w - 8));
            var below = window.innerHeight - r.bottom;
            var top = below >= pop.offsetHeight + 12 || r.top < pop.offsetHeight + 12
                ? r.bottom + 4 : r.top - pop.offsetHeight - 4;
            pop.style.left = (left + window.scrollX) + 'px';
            pop.style.top = (top + window.scrollY) + 'px';
        }

        var cache = panel.vpEkEvents || (panel.vpEkEvents = {});
        if (!cache[address]) {
            cache[address] = fetch(base() + '/values/viewEnrichmentKnownEvents/' + address, {
                credentials: 'same-origin',
                headers: {'X-Requested-With': 'XMLHttpRequest', 'Accept': 'application/json'}
            }).then(function (response) {
                if (!response.ok) {
                    throw new Error(String(response.status));
                }
                return response.json();
            }).catch(function (e) {
                delete cache[address];
                throw e;
            });
        }
        cache[address].then(function (body) {
            if (!pop.isConnected) {
                return;
            }
            list.textContent = '';
            var events = body && body.events ? body.events : [];
            if (!events.length) {
                list.appendChild(el('div', 'vp-ek-evpop-m', K.eventsNone));
            }
            events.forEach(function (e) {
                var row = el('div', 'vp-ek-evpop-r');
                var ref = el('a', 'ev-ref');
                ref.href = base() + '/events/view/' + e.id;
                ref.dataset.evPeek = String(e.id);
                ref.dataset.evPeekUrl = base() + '/events/peek/' + e.id;
                ref.setAttribute('aria-label', fmt(K.eventLabel, e.id, e.info));
                var id = el('span', 'ev-ref-id');
                id.append(el('small', null, '#'), document.createTextNode(String(e.id)));
                var peek = el('span', 'ev-peek');
                peek.appendChild(icon('misp-icon misp-icon-event misp-simple'));
                ref.append(id, peek);
                var info = el('a', 'vp-ek-evpop-i', e.info);
                info.href = ref.href;
                var meta = el('span', 'vp-ek-evpop-d', [e.date, e.org].filter(Boolean).join(' \u00b7 '));
                row.append(ref, info, meta);
                list.appendChild(row);
            });
            if (count > events.length) {
                var all = el('a', 'vp-ek-evpop-all');
                all.href = base() + '/values/view/' + address + '#tab-occurrences';
                all.append(el('span', null, fmt(K.eventsAll, num(count))), icon('fas fa-arrow-right'));
                pop.appendChild(all);
            }
            place();
        }, function () {
            if (pop.isConnected) {
                list.textContent = '';
                list.appendChild(el('div', 'vp-ek-evpop-m', K.eventsFailed));
                place();
            }
        });
    }

    /**
     * A Findings chip for another value MISP holds or lists: the mark
     * inside it, its count after it, a link to its value page.
     *
     * @param {Element} panel
     * @param {Object} o `value`, `type`, `relation`
     * @return {?Element} Null when MISP says nothing of it
     */
    function knownChip(panel, o) {
        var f = knownOf(panel, o.value);
        if (!held(f) && !listed(f)) {
            return null;
        }
        var K = knownStrings(panel);
        var k = panel.vpKnown.known;
        var chip = el('span', 'vp-ef-chip vp-ek-chip' + (held(f) && !f.events ? ' is-common' : '')
            + (listed(f) ? ' is-listed' : ''));
        var a = valueLink(panel, f, 'vp-ek-chip-a');
        if (held(f)) {
            a.appendChild(hex());
        }
        if (listed(f)) {
            a.appendChild(icon('fas fa-list-check vp-ek-chip-wl'));
        }
        a.appendChild(el('span', 'vp-ek-chip-v', o.value));
        chip.appendChild(a);
        if (held(f) && f.events) {
            chip.appendChild(eventsButton(panel, f, o.value, 'vp-ek-chip-n'));
        } else if (held(f)) {
            chip.appendChild(el('span', 'vp-ek-chip-n', K.commonShort));
        }
        chip.title = [o.value + '  ·  ' + o.type + (o.relation ? ' / ' + o.relation : '')]
            .concat(held(f) ? [fmt(K.markTitle, o.value, countText(K, f))] : [])
            .concat(listed(f) ? f.lists.map(function (id) {
                return fmt(K.listTitle, o.value, (k.lists[id] || {}).name || id);
            }) : []).join('\n');
        return chip;
    }

    /**
     * What the known values share, each a way to narrow Findings: a label
     * (cluster or tag, drawn as MISP draws them) or an event.
     *
     * @param {Element} panel
     * @return {Array} `id`, `values`, and `label` or `event`
     */
    function sharedSources(panel) {
        var k = panel.vpKnown && panel.vpKnown.known;
        var out = [];
        if (!k || !k.shared) {
            return out;
        }
        (k.shared.labels || []).forEach(function (l) {
            out.push({id: 'l:' + l.name, values: l.values, label: l});
        });
        (k.shared.events || []).forEach(function (e) {
            out.push({id: 'e:' + e.id, values: e.values, event: e});
        });
        return out;
    }

    // A label as MISP draws it, without a link: the button around it filters.
    function labelHtml(l) {
        var noLink = function () { return null; };
        if (!window.TagChips) {
            return null;
        }
        if (l.cluster) {
            return window.TagChips.cluster(l.cluster, {display: 'full', inline: true, href: noLink});
        }
        return window.TagChips.chip({name: l.name, colour: l.colour, id: l.tag_id},
            {display: 'full', inline: true, href: noLink});
    }

    /**
     * One shared label or event, as a button that narrows Findings to the
     * rows it covers. An event leads with its id and peek, as everywhere.
     *
     * @param {Element} panel
     * @param {Object} src From sharedSources()
     * @param {?number} n What it covers
     * @param {boolean} on Narrowing Findings now
     * @return {Element}
     */
    function sharedChip(panel, src, n, on) {
        var K = knownStrings(panel);
        var wrap = el('span', 'vp-ek-sh' + (src.event ? ' is-event' : ' is-label') + (on ? ' is-on' : ''));
        var b = button('vp-ek-sh-b');
        b.dataset.vpEkShared = src.id;
        b.setAttribute('aria-pressed', on ? 'true' : 'false');
        if (src.event) {
            var e = src.event;
            var ref = el('a', 'ev-ref vp-ek-ev');
            ref.href = base() + '/events/view/' + e.id;
            ref.dataset.evPeek = String(e.id);
            ref.dataset.evPeekUrl = base() + '/events/peek/' + e.id;
            ref.setAttribute('aria-label', fmt(K.eventLabel, e.id, e.info));
            var id = el('span', 'ev-ref-id');
            id.append(el('small', null, '#'), document.createTextNode(String(e.id)));
            var peek = el('span', 'ev-peek');
            peek.appendChild(icon('misp-icon misp-icon-event misp-simple'));
            ref.append(id, peek);
            wrap.appendChild(ref);
            b.append(el('span', 'vp-ek-sh-d', e.date), el('span', 'vp-ek-sh-t', e.info));
            b.title = fmt(K.eventTitle, e.info, e.date, e.org) + '\n' + src.values.join(', ');
        } else {
            var html = labelHtml(src.label);
            var lab = el('span', 'vp-ek-sh-lab');
            if (html) {
                lab.innerHTML = html;
            } else {
                lab.textContent = src.label.label;
            }
            b.appendChild(lab);
            b.title = (src.label.galaxy ? fmt(K.clusterTitle, src.label.galaxy, src.label.label) : src.label.label)
                + '\n' + src.values.join(', ');
        }
        if (n !== null && n !== undefined) {
            b.appendChild(el('span', 'vp-ek-sh-n', num(n)));
        }
        b.title += '\n' + (on ? K.sharedOff : K.sharedOn);
        wrap.appendChild(b);
        return wrap;
    }

    /**
     * Two rows of the readout block: what MISP holds of the returned values,
     * and what the known ones share. Drawn while MISP is asked, again when
     * it answers, and after every run.
     *
     * @param {Element} panel
     */
    function paintKnownRows(panel) {
        var summary = panel.querySelector('[data-vp-e-summary]');
        if (!summary) {
            return;
        }
        summary.querySelectorAll('.vp-ek-li, .vp-ek-lone').forEach(function (n) { n.remove(); });
        var st = panel.vpKnown;
        if (!st || (st.state === 'ready' && (!st.known || st.known.line === null))) {
            return;
        }
        var K = knownStrings(panel);
        var erd = summary.querySelector('[data-vp-erd]');
        if (!erd) {
            var root = summary.querySelector('[data-vp-ek-root]');
            if (!root) {
                return;
            }
            erd = el('section', 'vp-erd vp-ek-lone');
            root.appendChild(erd);
        }
        var list = erd.querySelector(':scope > .vp-erd-reads');
        if (!list) {
            list = el('ol', 'vp-erd-reads vp-ek-reads');
            erd.insertBefore(list, erd.querySelector(':scope > .vp-erd-checks'));
        }

        function row(cls, label) {
            var li = el('li', 'vp-ek-li ' + cls);
            var line = el('div', 'vp-erd-read vp-ek-read');
            var topic = el('span', 'vp-erd-read-topic vp-ek-topic');
            topic.append(hex(), el('span', null, label));
            li.body = el('span', 'vp-erd-read-body vp-ek-body');
            li.go = el('span', 'vp-ek-go-slot');
            line.append(topic, li.body, li.go);
            li.appendChild(line);
            return li;
        }

        var rows = [];
        var misp = row('is-misp', K.inMisp);
        rows.push(misp);
        if (st.state === 'loading') {
            misp.classList.add('is-wait');
            misp.body.appendChild(el('span', 'vp-ek-muted', K.checking));
        } else if (st.state === 'failed') {
            misp.classList.add('is-failed');
            misp.body.appendChild(el('span', 'vp-ek-muted', K.notChecked));
            var again = button('vp-ek-again', K.checkAgain);
            again.dataset.vpEkAct = 'retry';
            again.title = K.checkAgainTitle;
            misp.body.appendChild(again);
        } else {
            var k = st.known;
            misp.body.appendChild(el('span', 'vp-erd-read-text', k.line));
            var ids = Object.keys(k.lists || {});
            if (ids.length) {
                var ls = el('span', 'vp-ek-lists');
                ids.forEach(function (id) {
                    var tag = el('span', 'vp-ek-list');
                    tag.title = k.lists[id].name + (k.lists[id].category ? ' · ' + k.lists[id].category : '');
                    tag.append(icon('fas fa-list-check'), el('span', null, k.lists[id].name));
                    ls.appendChild(tag);
                });
                misp.body.appendChild(ls);
            }
            if (k.counted || k.common) {
                var go = button('vp-ek-go');
                go.dataset.vpEkAct = 'known-only';
                go.title = K.viewKnownTitle;
                go.append(el('span', null, K.viewInFindings), icon('fas fa-arrow-right'));
                misp.go.appendChild(go);
            } else {
                misp.classList.add('is-none');
            }
            if (k.shared && k.shared.line) {
                var sh = row('is-shared', K.inCommon);
                sh.body.appendChild(el('span', 'vp-erd-read-text', k.shared.line));
                var chips = el('span', 'vp-ek-shs');
                sharedSources(panel).forEach(function (src) {
                    chips.appendChild(sharedChip(panel, src, src.values.length, false));
                });
                sh.body.appendChild(chips);
                rows.push(sh);
            }
        }
        rows[0].classList.add('vp-ek-first');
        rows.forEach(function (r) { list.appendChild(r); });
        if (!panel.vpEkWired) {
            panel.vpEkWired = true;
            panel.addEventListener('click', function (e) {
                if (!e.target.closest('[data-vp-e-summary]')) {
                    return;
                }
                var act = e.target.closest('[data-vp-ek-act]');
                if (act) {
                    if (act.dataset.vpEkAct === 'retry') {
                        loadKnown(panel);
                    } else {
                        showView(panel, 'findings');
                        knownOnly(panel, true);
                    }
                    return;
                }
                var chip = e.target.closest('[data-vp-ek-shared]');
                if (chip) {
                    showView(panel, 'findings');
                    shared(panel, chip.dataset.vpEkShared);
                }
            });
        }
    }

    // Switch the tab's view the way its own switch does.
    function showView(panel, name) {
        var b = panel.querySelector('[data-vp-e-view="' + name + '"]');
        if (b && !b.classList.contains('active')) {
            b.click();
        }
    }

    /**
     * Open Findings narrowed to one topic.
     *
     * @param {Element} panel
     * @param {string} id A topic id, `shape:geolocation`
     */
    function topic(panel, id) {
        var host = panel.querySelector('[data-vp-ef]');
        mount(panel);
        if (host && host.vpEf) {
            host.vpEf.topic(id);
        }
    }

    /**
     * Show one row: its topic only, the text, module and kinds filters let
     * go, the window kept only if the row touches it (`vp-ef-window` fires
     * with null otherwise), the row drawn, opened and scrolled into view.
     *
     * @param {Element} panel
     * @param {string} id A row id from the Findings payload
     * @return {boolean} False when no such row is listed
     */
    function reveal(panel, id) {
        var host = panel.querySelector('[data-vp-ef]');
        mount(panel);
        return !!(host && host.vpEf && host.vpEf.reveal(id));
    }

    /**
     * Narrow Findings to the rows that touch a window, or let it go.
     * Findings fires `vp-ef-window` on the panel when the reader clears
     * it from the list, so whatever set it can let go too.
     *
     * @param {Element} panel
     * @param {?{from: number, to: number}} w Unix seconds, both inclusive
     */
    function setWindow(panel, w) {
        var host = panel.querySelector('[data-vp-ef]');
        if (!host || !readData(host)) {
            return;
        }
        mount(panel);
        if (host.vpEf) {
            host.vpEf.window(w);
        }
    }

    /**
     * Open Findings narrowed to one module's rows, when it has any.
     *
     * @param {Element} panel
     * @param {string} module
     * @return {boolean} False when the module lists no row
     */
    function only(panel, module) {
        var host = panel.querySelector('[data-vp-ef]');
        var data = host ? readData(host) : null;
        if (!data || !data.modules.some(function (m) { return m.module === module && m.rows > 0; })) {
            return false;
        }
        mount(panel);
        if (host.vpEf) {
            host.vpEf.only(module);
        }
        return true;
    }

    window.VP = window.VP || {};
    window.VP.findings = {
        control: control,
        mount: mount,
        refresh: refresh,
        only: only,
        topic: topic,
        reveal: reveal,
        window: setWindow
    };
    /**
     * Narrow Findings to the rows MISP already holds a value of, or let go.
     *
     * @param {Element} panel
     * @param {boolean} on
     */
    function knownOnly(panel, on) {
        var host = panel.querySelector('[data-vp-ef]');
        mount(panel);
        if (host && host.vpEf) {
            host.vpEf.knownOnly(on);
        }
    }

    /**
     * List the rows MISP already holds first ('known'), or newest first (null).
     *
     * @param {Element} panel
     * @param {?string} mode
     */
    function order(panel, mode) {
        var host = panel.querySelector('[data-vp-ef]');
        mount(panel);
        if (host && host.vpEf) {
            host.vpEf.order(mode);
        }
    }

    /**
     * Narrow Findings to the rows a shared label or event covers, or let go.
     *
     * @param {Element} panel
     * @param {?string} id `l:<tag name>` or `e:<event id>`
     */
    function shared(panel, id) {
        var host = panel.querySelector('[data-vp-ef]');
        mount(panel);
        if (host && host.vpEf) {
            host.vpEf.shared(id);
        }
    }

    window.VP.findings.knownOnly = knownOnly;
    window.VP.findings.shared = shared;
    window.VP.findings.order = order;
    window.VP.findings.state = function (panel) {
        var host = panel.querySelector('[data-vp-ef]');
        return host && host.vpEf ? host.vpEf.state() : null;
    };

    window.VP.known = {
        load: loadKnown,
        get: function (panel) {
            return panel.vpKnown || null;
        },
        of: knownOf
    };
})();

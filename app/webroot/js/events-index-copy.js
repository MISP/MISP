/*
 * The events index's "Copy as…" menu, in the Filters panel's foot
 * (Elements/Events/index_copy.ctp): the page URL, the API body, and for site
 * admins the filters handed to a server's pull rules builder through
 * sessionStorage. The server renders what each copies into a node the filter
 * bar swaps, so it is read at click time.
 */
(function () {
    'use strict';

    if (window.EventsIndexCopy) { return; }

    var IMPORT_KEY = 'misp.pullRulesImport';
    // Server rows per column before the list grows another column.
    var ROWS = 8;

    function esc(text) {
        return String(text == null ? '' : text).replace(/[&<>"']/g, function (c) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
        });
    }

    function dataOf(menu) {
        var node = menu.querySelector('[data-ifp-copy-data]');
        return node ? JSON.parse(node.getAttribute('data-ifp-copy-data')) : {};
    }

    function stringsOf(menu) {
        if (!menu.__strings) { menu.__strings = JSON.parse(menu.getAttribute('data-ifp-copy-strings') || '{}'); }
        return menu.__strings;
    }

    function absolute(url) { return new URL(url, window.location.href).href; }

    function toggleOf(menu) { return menu.querySelector('[data-bs-toggle="dropdown"]'); }

    function hide(menu) {
        var toggle = toggleOf(menu);
        if (toggle && window.bootstrap) { bootstrap.Dropdown.getOrCreateInstance(toggle).hide(); }
    }

    function copy(text, message) {
        if (typeof copyValueToClipboard === 'function') {
            copyValueToClipboard(text, message);
        } else if (navigator.clipboard) {
            navigator.clipboard.writeText(text);
        }
    }

    function showView(menu, name) {
        menu.querySelectorAll('[data-ifp-copy-view]').forEach(function (view) {
            view.hidden = view.getAttribute('data-ifp-copy-view') !== name;
        });
        // Placed again for its new height: it flips above when it no longer fits below.
        var toggle = toggleOf(menu);
        var dropdown = toggle && window.bootstrap ? bootstrap.Dropdown.getInstance(toggle) : null;
        if (dropdown) { dropdown.update(); }
        var focus = name === 'servers'
            ? menu.querySelector('[data-ifp-copy-view="servers"] .dropdown-item') || menu.querySelector('[data-ifp-copy-back]')
            : menu.querySelector('[data-ifp-copy-servers]');
        if (focus) { focus.focus(); }
    }

    // What the pull rules leave behind, under the server list.
    function renderDropped(menu, pull) {
        var box = menu.querySelector('[data-ifp-copy-dropped]');
        if (!box) { return; }
        var dropped = (pull && pull.dropped) || [];
        box.hidden = !dropped.length;
        box.innerHTML = dropped.length ? '<div class="ifp-copy-sub">' + esc(stringsOf(menu).notCarried) + '</div><ul>'
            + dropped.map(function (entry) {
                return '<li><b>' + esc(entry.label || entry.key) + '</b> <span class="ifp-copy-val">' + esc(entry.value)
                    + '</span><small>' + esc(entry.reason) + '</small></li>';
            }).join('') + '</ul>' : '';
    }

    // Grows the server list into columns rather than scrolling it.
    function layoutServers(menu) {
        var list = menu.querySelector('.ifp-copy-servers');
        if (!list) { return; }
        var count = list.children.length;
        var columns = Math.max(1, Math.ceil(count / ROWS));
        list.style.setProperty('--ifp-copy-rows', String(Math.ceil(count / columns)));
    }

    function prepare(menu) {
        var data = dataOf(menu);
        var s = stringsOf(menu);
        showView(menu, 'main');
        var drill = menu.querySelector('[data-ifp-copy-servers]');
        if (drill && data.pull) {
            drill.disabled = !data.pull.usable;
            var note = drill.querySelector('[data-ifp-copy-pull-note]');
            if (note) {
                note.textContent = data.pull.usable ? s.pullNote
                    : ((data.pull.dropped || []).length ? s.nothingCarries : s.noFilter);
            }
        }
        layoutServers(menu);
    }

    function usePull(menu, serverId) {
        var data = dataOf(menu);
        if (!data.pull || !data.pull.usable) { return; }
        var id = parseInt(serverId, 10);
        sessionStorage.setItem(IMPORT_KEY, JSON.stringify({
            server_id: id,
            at: Date.now(),
            from: absolute(data.url),
            rules: data.pull.rules,
            dropped: data.pull.dropped || [],
        }));
        window.location.href = (window.baseurl || '') + '/servers/index?pull_rules_import=' + id;
    }

    document.addEventListener('show.bs.dropdown', function (event) {
        var menu = event.target.closest && event.target.closest('[data-ifp-copy-menu]');
        if (menu) { prepare(menu); }
    });

    document.addEventListener('hidden.bs.dropdown', function (event) {
        var menu = event.target.closest && event.target.closest('[data-ifp-copy-menu]');
        if (menu) {
            menu.querySelectorAll('[data-ifp-copy-view]').forEach(function (view) {
                view.hidden = view.getAttribute('data-ifp-copy-view') !== 'main';
            });
        }
    });

    document.addEventListener('click', function (event) {
        var menu = event.target.closest('[data-ifp-copy-menu]');
        if (!menu) { return; }
        var s = stringsOf(menu);
        var item = event.target.closest('[data-ifp-copy]');
        if (item) {
            var data = dataOf(menu);
            if (item.getAttribute('data-ifp-copy') === 'url') {
                copy(absolute(data.url), s.copiedUrl);
            } else {
                copy(JSON.stringify(data.api || {}, null, 2), s.copiedApi);
            }
            hide(menu);
            toggleOf(menu).focus();
            return;
        }
        if (event.target.closest('[data-ifp-copy-servers]')) {
            renderDropped(menu, dataOf(menu).pull);
            showView(menu, 'servers');
            return;
        }
        if (event.target.closest('[data-ifp-copy-back]')) {
            showView(menu, 'main');
            return;
        }
        var server = event.target.closest('[data-ifp-copy-server]');
        if (server) { usePull(menu, server.getAttribute('data-ifp-copy-server')); }
    });

    // Escape closes the menu before the Filters panel around it: the panel
    // and Bootstrap both listen on document, so this runs first, on window.
    window.addEventListener('keydown', function (event) {
        if (event.key !== 'Escape') { return; }
        var shown = document.querySelector('[data-ifp-copy-menu] .ifp-copy-menu.show');
        if (!shown) { return; }
        var menu = shown.closest('[data-ifp-copy-menu]');
        event.preventDefault();
        event.stopPropagation();
        hide(menu);
        toggleOf(menu).focus();
    }, true);

    // → opens the server list, ← goes back to the main view.
    document.addEventListener('keydown', function (event) {
        var menu = event.target.closest && event.target.closest('[data-ifp-copy-menu]');
        if (!menu || !menu.querySelector('.ifp-copy-menu.show')) { return; }
        if (event.key === 'ArrowRight' && event.target.matches('[data-ifp-copy-servers]:not(:disabled)')) {
            event.preventDefault();
            renderDropped(menu, dataOf(menu).pull);
            showView(menu, 'servers');
        } else if (event.key === 'ArrowLeft' && event.target.closest('[data-ifp-copy-view="servers"]')) {
            event.preventDefault();
            showView(menu, 'main');
        }
    });

    window.EventsIndexCopy = { importKey: IMPORT_KEY };
}());

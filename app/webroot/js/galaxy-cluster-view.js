/*
 * Galaxy cluster view (Overmind): the Elements card's filter and folds, the
 * Relations card's direction filter and fold, and the JSON tab's panel.
 * Delegated on the document: the Relations card arrives by ajax.
 */
(function () {
    'use strict';

    /* ── Elements card ─────────────────────────────────────────── */

    function filterElements(card, query) {
        var q = query.trim().toLowerCase();
        card.classList.toggle('is-filtering', q !== '');
        var shown = 0;
        card.querySelectorAll('[data-gce-group]').forEach(function (group) {
            var keyMatch = q === '' || (group.dataset.gceKey || '').indexOf(q) !== -1;
            var any = keyMatch;
            group.querySelectorAll('[data-gce-v]').forEach(function (value) {
                if (value.parentElement.closest('[data-gce-v]')) {
                    return;
                }
                var text = (value.textContent + ' ' + (value.getAttribute('title') || '')).toLowerCase();
                var match = keyMatch || text.indexOf(q) !== -1;
                value.classList.toggle('is-nomatch', !match);
                any = any || match;
            });
            group.classList.toggle('is-nomatch', !any);
            if (any) {
                shown++;
            }
        });
        var none = card.querySelector('[data-gce-nomatch]');
        if (none) {
            none.hidden = shown > 0;
        }
    }

    document.addEventListener('input', function (event) {
        var input = event.target.closest('[data-gce-filter]');
        if (input) {
            filterElements(input.closest('[data-cluster-elements]'), input.value);
        }
    });

    document.addEventListener('keydown', function (event) {
        var input = event.target.closest && event.target.closest('[data-gce-filter]');
        if (input && event.key === 'Escape' && input.value !== '') {
            input.value = '';
            filterElements(input.closest('[data-cluster-elements]'), '');
        }
    });

    /* ── Relations card ────────────────────────────────────────── */

    function refoldRelations(card) {
        var limit = parseInt(card.dataset.gcrFold, 10) || 10;
        var dir = card.dataset.gcrShow || '';
        var open = card.classList.contains('is-open');
        var shown = 0;
        var folded = 0;
        card.querySelectorAll('tr.gcr-row').forEach(function (row) {
            var match = dir === '' || row.classList.contains('gcr-' + dir);
            var fold = match && !open && shown >= limit;
            row.classList.toggle('is-off', !match);
            row.classList.toggle('is-folded', fold);
            if (match && !fold) {
                shown++;
            }
            if (fold) {
                folded++;
            }
        });
        var more = card.querySelector('[data-gcr-more]');
        if (!more) {
            return;
        }
        var matching = shown + folded;
        more.parentElement.hidden = matching <= limit;
        more.setAttribute('aria-expanded', open ? 'true' : 'false');
        var label = more.querySelector('[data-gcr-more-label]');
        label.textContent = open
            ? more.dataset.less
            : more.dataset.more.replace('%s', folded.toLocaleString());
    }

    /* ── JSON tab ──────────────────────────────────────────────── */

    function fitJson(panel) {
        if (!panel || !panel.offsetParent) {
            return;
        }
        var top = panel.getBoundingClientRect().top + window.scrollY;
        panel.style.setProperty('--gcj-top', Math.round(top) + 'px');
    }

    function fitAllJson() {
        document.querySelectorAll('[data-gcj]').forEach(fitJson);
    }

    function rawJson(panel) {
        var raw = panel.querySelector('[data-gcj-raw]');
        return raw ? JSON.parse(raw.textContent) : '';
    }

    function foldAll(panel, fold) {
        panel.querySelectorAll('.gcj-node').forEach(function (node) {
            // The document itself stays open: folding shows its keys
            var isRoot = !node.parentElement.closest('.gcj-node');
            var folded = fold && !isRoot;
            node.classList.toggle('is-folded', folded);
            var tog = node.querySelector(':scope > .gcj-open > .gcj-tog');
            if (tog) {
                tog.setAttribute('aria-expanded', folded ? 'false' : 'true');
            }
        });
    }

    document.addEventListener('shown.bs.tab', function (event) {
        if ((event.target.getAttribute('href') || '') === '#tab-json') {
            fitAllJson();
        }
    });
    window.addEventListener('resize', fitAllJson);
    document.addEventListener('DOMContentLoaded', fitAllJson);

    /* ── Clicks ────────────────────────────────────────────────── */

    document.addEventListener('click', function (event) {
        var target = event.target;

        var more = target.closest('[data-gce-more]');
        if (more) {
            var section = more.closest('.gce-sec');
            var open = !section.classList.contains('is-open');
            section.classList.toggle('is-open', open);
            more.setAttribute('aria-expanded', open ? 'true' : 'false');
            return;
        }

        var dirButton = target.closest('button[data-gcr-dir]');
        if (dirButton) {
            var relations = dirButton.closest('[data-cluster-relations]');
            relations.dataset.gcrShow = dirButton.dataset.gcrDir;
            relations.querySelectorAll('button[data-gcr-dir]').forEach(function (button) {
                var on = button === dirButton;
                button.classList.toggle('is-on', on);
                button.setAttribute('aria-pressed', on ? 'true' : 'false');
            });
            refoldRelations(relations);
            return;
        }

        var relationsMore = target.closest('[data-gcr-more]');
        if (relationsMore) {
            var card = relationsMore.closest('[data-cluster-relations]');
            card.classList.toggle('is-open');
            refoldRelations(card);
            return;
        }

        var tog = target.closest('[data-gcj-tog]');
        if (tog) {
            var node = tog.closest('.gcj-node');
            var folded = node.classList.toggle('is-folded');
            var head = node.querySelector(':scope > .gcj-open > .gcj-tog');
            if (head) {
                head.setAttribute('aria-expanded', folded ? 'false' : 'true');
            }
            return;
        }

        var panel = target.closest('[data-gcj]');
        if (!panel) {
            return;
        }
        var foldButton = target.closest('[data-gcj-fold]');
        if (foldButton) {
            foldAll(panel, foldButton.dataset.gcjFold === '1');
            return;
        }
        var wrap = target.closest('[data-gcj-wrap]');
        if (wrap) {
            var code = panel.querySelector('[data-gcj-code]');
            var wrapped = code.classList.toggle('is-wrapped');
            wrap.classList.toggle('active', wrapped);
            wrap.setAttribute('aria-pressed', wrapped ? 'true' : 'false');
            return;
        }
        var copy = target.closest('[data-gcj-copy]');
        if (copy) {
            copyValueToClipboard(rawJson(panel), copy.dataset.done);
            return;
        }
        var download = target.closest('[data-gcj-download]');
        if (download) {
            var blob = new Blob([rawJson(panel) + '\n'], { type: 'application/json' });
            var link = document.createElement('a');
            link.href = URL.createObjectURL(blob);
            link.download = download.dataset.gcjDownload;
            document.body.appendChild(link);
            link.click();
            link.remove();
            setTimeout(function () { URL.revokeObjectURL(link.href); }, 1000);
        }
    });
})();

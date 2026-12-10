/*
 * Descriptions drawn by genericElementsBS5/Cards/description: the fold
 * shows "Read more" only when the text overflows, a citation number and its
 * reference in the margin light up together, Copy and Edit act from the
 * margin.
 */
(function () {
    'use strict';

    var sizes = window.ResizeObserver
        ? new ResizeObserver(function (entries) {
            entries.forEach(function (entry) { measure(entry.target); });
        })
        : null;

    function measure(clamp) {
        var root = clamp.closest('.dt');
        var button = root ? root.querySelector('.dt-more') : null;
        if (!button || clamp.classList.contains('is-open') || !clamp.clientHeight) {
            return;
        }
        var over = clamp.scrollHeight > clamp.clientHeight + 4;
        clamp.classList.toggle('is-over', over);
        button.hidden = !over;
    }

    function scan(scope) {
        (scope || document).querySelectorAll('.dt-clamp:not([data-dt-seen])').forEach(function (clamp) {
            clamp.setAttribute('data-dt-seen', '');
            if (sizes) {
                sizes.observe(clamp);
            } else {
                measure(clamp);
            }
        });
    }

    function refsOf(root, link) {
        var first = parseInt(link.dataset.ref, 10);
        var last = parseInt(link.dataset.refLast || link.dataset.ref, 10);
        var found = [];
        for (var n = first; n <= last; n++) {
            root.querySelectorAll('.dt-ref[data-ref="' + n + '"], .dt-cite a[data-ref="' + n + '"]')
                .forEach(function (el) { found.push(el); });
        }
        return found;
    }

    function light(root, link, on) {
        root.querySelectorAll('.is-hot').forEach(function (el) { el.classList.remove('is-hot'); });
        if (on) {
            refsOf(root, link).forEach(function (el) { el.classList.add('is-hot'); });
        }
    }

    document.addEventListener('click', function (e) {
        if (!e.target.closest) {
            return;
        }
        var more = e.target.closest('.dt-more');
        if (more) {
            var clamp = more.closest('.dt').querySelector('.dt-clamp');
            var open = !clamp.classList.contains('is-open');
            clamp.classList.toggle('is-open', open);
            more.setAttribute('aria-expanded', open ? 'true' : 'false');
            more.querySelector('.dt-more-label').textContent = open ? more.dataset.less : more.dataset.more;
            return;
        }
        var cite = e.target.closest('.dt-cite a[data-ref]');
        if (cite) {
            e.preventDefault();
            var root = cite.closest('.dt');
            var ref = root.querySelector('.dt-ref[data-ref="' + cite.dataset.ref + '"]');
            light(root, cite, true);
            if (ref) {
                ref.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
            }
            return;
        }
        var copy = e.target.closest('.dt-copy');
        if (copy && typeof copyValueToClipboard === 'function') {
            copyValueToClipboard(copy.dataset.copyValue, copy.dataset.copyMsg);
            return;
        }
        var edit = e.target.closest('[data-dt-edit]');
        if (edit && typeof openModal === 'function') {
            openModal(edit.dataset.dtEdit);
        }
    });

    document.addEventListener('mouseover', function (e) {
        var link = e.target.closest ? e.target.closest('.dt-cite a[data-ref], .dt-ref[data-ref]') : null;
        if (link) {
            light(link.closest('.dt'), link, true);
        }
    });
    document.addEventListener('mouseout', function (e) {
        var link = e.target.closest ? e.target.closest('.dt-cite a[data-ref], .dt-ref[data-ref]') : null;
        if (link && !(e.relatedTarget && link.contains(e.relatedTarget))) {
            light(link.closest('.dt'), link, false);
        }
    });

    document.addEventListener('misp:container-loaded', function (e) { scan(e.target); });
    document.addEventListener('shown.bs.modal', function (e) { scan(e.target); });
    scan(document);
})();

/*
 * The verdict's "Enrichment" button (value_enrichment_breakdown_button.ctp):
 * a popover fetched the first time it opens, drawn from
 * value_enrichment_breakdown.ctp. Delegated, because the verdict it sits in
 * is a panel loaded after this script.
 */
(function () {
    'use strict';

    var open = null;

    function place(button, pop) {
        var rect = button.getBoundingClientRect();
        var width = Math.min(560, window.innerWidth - 24);
        pop.style.width = width + 'px';
        var left = Math.min(rect.left, window.innerWidth - width - 12);
        pop.style.left = Math.max(12, left) + window.scrollX + 'px';
        pop.style.top = rect.bottom + window.scrollY + 6 + 'px';
    }

    function close() {
        if (!open) {
            return null;
        }
        var button = open.button;
        open.pop.remove();
        button.setAttribute('aria-expanded', 'false');
        open = null;
        return button;
    }

    function fill(root, pop, html) {
        pop.innerHTML = html;
        if (open && open.pop === pop) {
            place(open.button, pop);
        }
    }

    function show(root, button) {
        var pop = document.createElement('div');
        pop.className = 'vp-ebd-pop';
        pop.setAttribute('role', 'dialog');
        pop.setAttribute('aria-label', button.textContent.replace(/\s+/g, ' ').trim());
        var loader = root.querySelector('template[data-vp-ebd-loader]');
        pop.innerHTML = loader ? loader.innerHTML : '';
        document.body.appendChild(pop);
        open = { root: root, button: button, pop: pop };
        button.setAttribute('aria-expanded', 'true');
        place(button, pop);
        if (root.vpEbdHtml) {
            fill(root, pop, root.vpEbdHtml);
            return;
        }
        fetch(root.getAttribute('data-vp-ebd-url'), {
            credentials: 'same-origin',
            headers: { 'X-Requested-With': 'XMLHttpRequest' },
        }).then(function (response) {
            if (!response.ok) {
                throw new Error('HTTP ' + response.status);
            }
            return response.text();
        }).then(function (html) {
            root.vpEbdHtml = html;
            fill(root, pop, html);
        }).catch(function () {
            var note = document.createElement('p');
            note.className = 'vp-ebd-empty';
            note.textContent = root.getAttribute('data-vp-ebd-failed') || '';
            pop.innerHTML = '';
            pop.appendChild(note);
        });
    }

    document.addEventListener('click', function (event) {
        var button = event.target.closest('[data-vp-ebd-open]');
        if (button) {
            var again = open && open.button === button;
            close();
            if (!again) {
                show(button.closest('[data-vp-ebd]'), button);
            }
            return;
        }
        if (open && !open.pop.contains(event.target)) {
            close();
        }
    });

    // Capture phase: Bootstrap stops Escape before it bubbles here.
    document.addEventListener('keydown', function (event) {
        if (event.key === 'Escape' && open) {
            var button = close();
            if (button) {
                button.focus();
            }
        }
    }, true);

    window.addEventListener('resize', function () {
        if (open) {
            place(open.button, open.pop);
        }
    });
})();

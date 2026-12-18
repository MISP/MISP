/*
 * An organisation's card, opened by hovering (or focusing) its badge
 * (Badges/organisation_peek): it stays open while the pointer is on it, so the
 * id and UUID can be copied. Bound once on the document, so rows added later
 * need nothing.
 */
(function () {
    if (window.orgPeekBound) {
        return;
    }
    window.orgPeekBound = true;
    var REF = '[data-org-peek]';
    var POP = '.org-peek-popover';
    var current = null;
    var openTimer = null;
    var closeTimer = null;

    function show(ref) {
        clearTimeout(closeTimer);
        if (current === ref) return;
        hide();
        var tpl = ref.querySelector('template');
        var popover = bootstrap.Popover.getOrCreateInstance(ref, {
            trigger: 'manual',
            html: true,
            animation: false,
            // Below the name, so it never hides the row's own figures.
            placement: 'bottom',
            fallbackPlacements: ['top'],
            container: 'body',
            customClass: 'ev-peek-popover org-peek-popover',
            popperConfig: function (config) {
                config.modifiers.push({ name: 'preventOverflow', options: { padding: 8 } });
                return config;
            },
            // An element is placed as is, past the sanitizer: it is the server's markup.
            content: function () { return tpl.content.firstElementChild.cloneNode(true); },
        });
        current = ref;
        ref.classList.add('is-open');
        popover.show();
    }

    function hide() {
        if (!current) return;
        var ref = current;
        current = null;
        ref.classList.remove('is-open');
        var popover = bootstrap.Popover.getInstance(ref);
        if (popover) popover.hide();
    }

    function closeSoon() {
        clearTimeout(openTimer);
        clearTimeout(closeTimer);
        closeTimer = setTimeout(hide, 200);
    }

    document.addEventListener('mouseover', function (event) {
        var target = event.target && event.target.closest ? event.target : null;
        if (!target) return;
        var ref = target.closest(REF);
        if (ref) {
            clearTimeout(closeTimer);
            clearTimeout(openTimer);
            openTimer = setTimeout(function () { show(ref); }, current ? 0 : 150);
            return;
        }
        if (current && target.closest(POP)) clearTimeout(closeTimer);
    });
    document.addEventListener('mouseout', function (event) {
        var from = event.target && event.target.closest ? event.target.closest(REF + ', ' + POP) : null;
        if (!from) return;
        if (event.relatedTarget && from.contains(event.relatedTarget)) return;
        closeSoon();
    });
    document.addEventListener('focusin', function (event) {
        var ref = event.target && event.target.closest ? event.target.closest(REF) : null;
        if (ref) {
            show(ref);
        } else if (current && !(event.target.closest && event.target.closest(POP))) {
            hide();
        }
    });
    document.addEventListener('keydown', function (event) {
        if (event.key === 'Escape') hide();
    });
})();

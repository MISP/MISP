(function () {
    'use strict';

    const dataElement = document.getElementById('feed-overlap-matrix-data');
    const data = JSON.parse(dataElement.textContent);
    const table = document.getElementById('feed-overlap-table');
    const scrollRegion = table.parentElement;
    const noResults = document.getElementById('feed-overlap-no-results');
    const scrollHint = document.getElementById('feed-overlap-scroll-hint');
    const pageSize = 12;
    const locale = document.documentElement.lang || undefined;
    const numberFormat = new Intl.NumberFormat(locale);
    const percentFormat = new Intl.NumberFormat(locale, {
        style: 'percent',
        maximumFractionDigits: 1
    });
    const rowHeading = table.tHead.rows[0].cells[0];
    const searchNames = data.sources.map(source =>
        (source.name + ' ' + source.key).toLocaleLowerCase()
    );
    const axes = ['row', 'column'].map(axis => ({
        filter: document.getElementById('feed-overlap-' + axis + '-filter'),
        range: document.getElementById('feed-overlap-' + axis + '-range'),
        total: document.getElementById('feed-overlap-' + axis + '-total'),
        matches: []
    }));

    function textElement(tag, className, text) {
        const element = document.createElement(tag);
        element.className = className;
        element.textContent = text;
        return element;
    }

    function resetRanges(axis) {
        const query = axis.filter.value.trim().toLocaleLowerCase();
        axis.matches = [];
        searchNames.forEach((name, index) => {
            if (name.includes(query)) {
                axis.matches.push(index);
            }
        });

        const total = axis.matches.length;
        axis.total.textContent = data.total.replace('{total}', numberFormat.format(total));
        axis.range.replaceChildren();
        for (let start = 0; start < total; start += pageSize) {
            const end = Math.min(start + pageSize, total);
            const label = data.range
                .replace('{start}', numberFormat.format(start + 1))
                .replace('{end}', numberFormat.format(end));
            axis.range.add(new Option(label, start));
        }
        axis.range.disabled = total === 0;
    }

    function visibleSources(axis) {
        const start = Number(axis.range.value);
        return axis.matches.slice(start, start + pageSize);
    }

    function columnHeading(index) {
        const source = data.sources[index];
        const heading = document.createElement('th');
        heading.scope = 'col';
        heading.className = 'text-center';
        heading.title = source.name;
        heading.append(
            textElement('span', 'feed-overlap-column-name', source.name),
            textElement('span', 'text-body-secondary small', source.key)
        );
        return heading;
    }

    function sourceHeading(source) {
        const heading = document.createElement('th');
        heading.scope = 'row';
        const label = textElement('span', 'feed-overlap-row-name', source.name);
        label.title = source.name;
        if (source.url) {
            const link = textElement('a', 'link-primary text-decoration-underline', source.name);
            link.href = source.url;
            label.replaceChildren(link);
        }
        heading.append(label, textElement('span', 'text-body-secondary small', '(' + source.key + ')'));
        return heading;
    }

    function heatmapShade(ratio) {
        const namespace = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(namespace, 'svg');
        svg.setAttribute('viewBox', '0 0 100 40');
        svg.setAttribute('preserveAspectRatio', 'none');
        svg.setAttribute('aria-hidden', 'true');
        svg.setAttribute('focusable', 'false');
        const rect = document.createElementNS(namespace, 'rect');
        rect.setAttribute('width', '100');
        rect.setAttribute('height', '40');
        rect.setAttribute('rx', '4');
        rect.setAttribute('fill', 'currentColor');
        rect.setAttribute('opacity', 0.08 + 0.24 * ratio);
        svg.append(rect);
        return svg;
    }

    function overlapCell(row, column) {
        const cell = document.createElement('td');
        cell.className = 'text-center';
        const first = Math.min(row, column);
        const second = Math.max(row, column);
        const shared = row === column ? null : data.counts[first][second - first - 1];
        if (shared === null) {
            const dash = textElement('span', '', '—');
            dash.setAttribute('aria-hidden', 'true');
            cell.append(dash, textElement('span', 'visually-hidden', data.noComparison));
            return cell;
        }

        const ratio = shared / data.sources[row].size;
        let percentage = percentFormat.format(ratio);
        if (ratio > 0 && ratio < 0.001) {
            percentage = data.tinyOverlap;
        } else if (ratio > 0.999 && ratio < 1) {
            percentage = data.nearTotalOverlap;
        }
        const value = document.createElement('div');
        value.className = 'feed-overlap-cell';
        if (shared > 0) {
            value.append(heatmapShade(ratio));
        }
        value.append(
            textElement('span', 'd-block fw-semibold', percentage),
            textElement('span', 'd-block small', numberFormat.format(shared))
        );
        cell.append(value);
        return cell;
    }

    function renderMatrix() {
        const rows = visibleSources(axes[0]);
        const columns = visibleSources(axes[1]);
        const empty = !rows.length || !columns.length;
        noResults.textContent = !rows.length ? data.noRows : !columns.length ? data.noColumns : '';
        scrollRegion.hidden = empty;
        scrollHint.hidden = empty;
        if (empty) {
            return;
        }

        table.tHead.rows[0].replaceChildren(rowHeading, ...columns.map(columnHeading));
        table.tBodies[0].replaceChildren(...rows.map(row => {
            const tr = document.createElement('tr');
            tr.append(sourceHeading(data.sources[row]), ...columns.map(column => overlapCell(row, column)));
            return tr;
        }));
    }

    axes.forEach((axis, index) => {
        function updateMatrix() {
            renderMatrix();
            if (index === 0) {
                scrollRegion.scrollTop = 0;
            } else {
                scrollRegion.scrollLeft = 0;
            }
        }
        resetRanges(axis);
        axis.filter.addEventListener('input', () => {
            resetRanges(axis);
            updateMatrix();
        });
        axis.range.addEventListener('change', updateMatrix);
    });

    renderMatrix();
    document.getElementById('feed-overlap-controls').hidden = false;
})();

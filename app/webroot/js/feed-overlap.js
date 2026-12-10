(function () {
    'use strict';

    const dataElement = document.getElementById('feed-overlap-matrix-data');
    const data = JSON.parse(dataElement.textContent);
    const table = document.getElementById('feed-overlap-table');
    const scrollRegion = table.parentElement;
    const stage = scrollRegion.parentElement;
    const tip = document.getElementById('feed-overlap-tip');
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
    let current = null;

    function textElement(tag, className, text) {
        const element = document.createElement(tag);
        if (className) {
            element.className = className;
        }
        element.textContent = text;
        return element;
    }

    // The org tile the server drew for a source.
    function tile(source) {
        const template = document.createElement('template');
        template.innerHTML = source.tile;
        return template.content.cloneNode(true);
    }

    function fill(text, values) {
        return Object.keys(values).reduce(
            (result, key) => result.split('{' + key + '}').join(values[key]),
            text
        );
    }

    function percentage(part, whole) {
        const ratio = part / whole;
        if (ratio > 0 && ratio < 0.001) {
            return data.tinyOverlap;
        }
        if (ratio > 0.999 && ratio < 1) {
            return data.nearTotalOverlap;
        }
        return percentFormat.format(ratio);
    }

    function sharedCount(row, column) {
        const first = Math.min(row, column);
        const second = Math.max(row, column);
        const shared = data.counts[first][second - first - 1];
        return shared === undefined ? null : shared;
    }

    function heatStep(ratio) {
        const index = [0.99, 0.8, 0.6, 0.4, 0.2].findIndex(step => ratio >= step);
        return index === -1 ? 1 : 6 - index;
    }

    function sizeLine(source) {
        return fill(data.sizeLine, {key: source.key, size: numberFormat.format(source.size)});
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

    function sourceLabel(source, nameElement) {
        const line = document.createElement('div');
        line.className = 'feed-overlap-who';
        line.append(tile(source), nameElement);
        return [line, textElement('div', 'feed-overlap-size-line', sizeLine(source))];
    }

    function columnHeading(index, position, columns) {
        const source = data.sources[index];
        const heading = document.createElement('th');
        heading.scope = 'col';
        heading.className = 'feed-overlap-heading';
        // The columns share the width the row headings leave.
        heading.style.width = (100 / columns.length) + '%';
        heading.append(...sourceLabel(source, textElement('span', 'feed-overlap-heading-name', source.name)));
        return heading;
    }

    function sourceHeading(index) {
        const source = data.sources[index];
        const heading = document.createElement('th');
        heading.scope = 'row';
        heading.className = 'feed-overlap-heading';
        let name = textElement('strong', 'feed-overlap-heading-name', source.name);
        if (source.url) {
            name = textElement('a', 'feed-overlap-heading-name', source.name);
            name.href = source.url;
        }
        heading.append(...sourceLabel(source, name));
        return heading;
    }

    function tipValues(row, column) {
        const rowSource = data.sources[row];
        const columnSource = data.sources[column];
        const shared = sharedCount(row, column);
        return {
            row: rowSource.name,
            column: columnSource.name,
            size: numberFormat.format(rowSource.size),
            share: percentage(shared, rowSource.size),
            shared: numberFormat.format(shared),
            missing: numberFormat.format(rowSource.size - shared)
        };
    }

    function overlapCell(row, column) {
        const cell = document.createElement('td');
        const value = document.createElement('div');
        value.className = 'feed-overlap-heat';
        value.tabIndex = -1;
        value.dataset.row = row;
        value.dataset.column = column;
        cell.append(value);

        const source = data.sources[row];
        if (row === column) {
            value.classList.add('is-self');
            value.append(
                textElement('strong', '', numberFormat.format(source.size)),
                textElement('span', '', data.selfUnit)
            );
            return cell;
        }
        const shared = sharedCount(row, column);
        if (shared === null) {
            value.classList.add('is-none');
            value.append(textElement('span', '', data.noComparison));
            return cell;
        }
        const values = tipValues(row, column);
        value.classList.add('is-step-' + heatStep(shared / (source.size || 1)));
        value.dataset.tip = 'true';
        value.setAttribute('aria-label', fill(data.tipText + ' ' + data.tipDetail, values));
        value.append(
            textElement('strong', '', values.share),
            textElement('span', '', fill(data.sharedUnit, values))
        );
        return cell;
    }

    function headingsOf(cell) {
        const columnIndex = cell.parentElement.cellIndex;
        return [
            cell.parentElement.parentElement.cells[0],
            table.tHead.rows[0].cells[columnIndex]
        ];
    }

    function hideTip() {
        if (current) {
            headingsOf(current).forEach(heading => heading.classList.remove('is-crossed'));
            current.classList.remove('is-current');
            current = null;
        }
        tip.hidden = true;
    }

    // Lights the cell's row and column and spells the cell out beneath it.
    function showTip(value) {
        if (value === current) {
            return;
        }
        hideTip();
        current = value;
        value.classList.add('is-current');
        headingsOf(value).forEach(heading => heading.classList.add('is-crossed'));
        if (!value.dataset.tip) {
            return;
        }

        const values = tipValues(Number(value.dataset.row), Number(value.dataset.column));
        tip.replaceChildren(
            textElement('div', 'feed-overlap-tip-title', fill(data.tipTitle, values)),
            textElement('div', '', fill(data.tipText, values)),
            textElement('div', 'feed-overlap-tip-detail', fill(data.tipDetail, values))
        );
        tip.hidden = false;
        const stageBox = stage.getBoundingClientRect();
        const box = value.getBoundingClientRect();
        // Beneath the cell, unless the window ends first.
        let top = box.bottom - stageBox.top + 12;
        if (box.bottom + 12 + tip.offsetHeight > window.innerHeight && box.top > tip.offsetHeight + 12) {
            top = box.top - stageBox.top - tip.offsetHeight - 12;
        }
        const left = Math.min(box.left - stageBox.left + 12, stage.clientWidth - tip.offsetWidth);
        tip.style.top = top + 'px';
        tip.style.left = Math.max(0, left) + 'px';
    }

    function valueAt(row, column) {
        return table.querySelector('.feed-overlap-heat[data-row="' + row + '"][data-column="' + column + '"]');
    }

    function move(value, rowStep, columnStep) {
        const rows = visibleSources(axes[0]);
        const columns = visibleSources(axes[1]);
        const rowIndex = rows.indexOf(Number(value.dataset.row)) + rowStep;
        const columnIndex = columns.indexOf(Number(value.dataset.column)) + columnStep;
        if (rowIndex < 0 || rowIndex >= rows.length || columnIndex < 0 || columnIndex >= columns.length) {
            return;
        }
        const target = valueAt(rows[rowIndex], columns[columnIndex]);
        value.tabIndex = -1;
        target.tabIndex = 0;
        target.focus();
    }

    function renderMatrix() {
        const rows = visibleSources(axes[0]);
        const columns = visibleSources(axes[1]);
        const empty = !rows.length || !columns.length;
        hideTip();
        noResults.textContent = !rows.length ? data.noRows : !columns.length ? data.noColumns : '';
        noResults.hidden = !empty;
        scrollRegion.hidden = empty;
        scrollHint.hidden = true;
        if (empty) {
            return;
        }

        table.tHead.rows[0].replaceChildren(rowHeading, ...columns.map(columnHeading));
        table.tBodies[0].replaceChildren(...rows.map(row => {
            const tr = document.createElement('tr');
            tr.append(sourceHeading(row), ...columns.map(column => overlapCell(row, column)));
            return tr;
        }));
        const first = table.querySelector('.feed-overlap-heat');
        if (first) {
            first.tabIndex = 0;
        }
        scrollHint.hidden = scrollRegion.scrollHeight <= scrollRegion.clientHeight
            && scrollRegion.scrollWidth <= scrollRegion.clientWidth;
    }

    table.addEventListener('mouseover', event => {
        const value = event.target.closest('.feed-overlap-heat');
        if (value) {
            showTip(value);
        } else if (current && document.activeElement !== current) {
            hideTip();
        }
    });
    table.addEventListener('mouseleave', () => {
        if (!current || document.activeElement !== current) {
            hideTip();
        }
    });
    table.addEventListener('focusin', event => {
        const value = event.target.closest('.feed-overlap-heat');
        if (value) {
            showTip(value);
        }
    });
    table.addEventListener('focusout', hideTip);
    table.addEventListener('keydown', event => {
        const value = event.target.closest('.feed-overlap-heat');
        const steps = {
            ArrowUp: [-1, 0],
            ArrowDown: [1, 0],
            ArrowLeft: [0, -1],
            ArrowRight: [0, 1]
        };
        if (!value || !steps[event.key]) {
            return;
        }
        event.preventDefault();
        move(value, ...steps[event.key]);
    });
    scrollRegion.addEventListener('scroll', hideTip);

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
    // Filters and ranges only help once the sources outgrow a single page.
    document.getElementById('feed-overlap-controls').hidden = data.sources.length <= pageSize;
})();

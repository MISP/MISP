(function () {
    'use strict';

    const filter = document.getElementById('feed-overlap-filter');
    const table = document.getElementById('feed-overlap-table');
    const noResults = document.getElementById('feed-overlap-no-results');
    const rows = Array.from(table.tBodies[0].rows);
    const names = rows.map(row => row.cells[0].textContent.toLocaleLowerCase());

    function filterRows() {
        const query = filter.value.trim().toLocaleLowerCase();
        let anyVisible = false;

        rows.forEach(function (row, index) {
            row.hidden = !names[index].includes(query);
            anyVisible = anyVisible || !row.hidden;
        });
        noResults.hidden = anyVisible;
    }

    document.getElementById('feed-overlap-filter-controls').hidden = false;
    filter.addEventListener('input', filterRows);
    filterRows();
})();

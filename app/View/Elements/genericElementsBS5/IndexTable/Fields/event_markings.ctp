<?php
// Overmind events index: the markings the reader's analyst profile pins,
// links narrowing the index when the field carries its filters.
if (empty($row['EventCard'])) {
    return;
}
echo '<span class="te-marks">'
    . $this->EventIndex->markings($row['EventCard']['markings'], $field['marking_filter'] ?? null)
    . '</span>';

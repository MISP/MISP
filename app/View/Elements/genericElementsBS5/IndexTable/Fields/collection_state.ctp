<?php
// Overmind collections index: the publish state as one glyph, as the events index draws it.
echo $this->CollectionProfile->stateGlyph($row['Collection'] ?? []);

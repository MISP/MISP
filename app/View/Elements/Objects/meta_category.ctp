<?php
/**
 * An object's meta-category: an icon of its own and a readable label. Drawn
 * before the name by Objects/object_header and by the add form's review.
 *
 * Parameters:
 *   meta  string  the object's or the template's meta-category
 */
echo $this->ObjectTemplateProfile->family((string)($meta ?? ''));

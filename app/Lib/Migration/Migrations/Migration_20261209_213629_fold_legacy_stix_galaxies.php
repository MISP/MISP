<?php

App::uses('AbstractMigration', 'Migration');
App::uses('LegacyStixGalaxies', 'Tools');

/**
 * Fold the Legacy STIX galaxies into the STIX galaxies
 */
class Migration_20261209_213629_fold_legacy_stix_galaxies extends AbstractMigration
{
    public $description = 'Fold the Legacy STIX galaxies into the STIX galaxies';

    /**
     * True if this touches a table the session data is built from, and every
     * user therefore has to log in again.
     *
     * @var bool
     */
    public $requiresLogout = false;

    /**
     * Folds the Legacy STIX galaxies whose STIX galaxy is already loaded. The
     * others, and any the fold failed on, are folded by a later galaxy update,
     * so this is applied whatever the outcome.
     *
     * @return bool
     */
    public function afterUp()
    {
        (new LegacyStixGalaxies())->fold();
        return true;
    }
}

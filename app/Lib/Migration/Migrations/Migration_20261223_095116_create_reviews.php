<?php

App::uses('AbstractMigration', 'Migration');
App::uses('Collation', 'Migration');

/**
 * Which records an organisation has reviewed
 */
class Migration_20261223_095116_create_reviews extends AbstractMigration
{
    public $description = 'Which records an organisation has reviewed';

    public $requiresLogout = false;

    /**
     * `created` is a unix timestamp, as on the records it is compared with.
     *
     * @param SchemaBuilder $schema
     * @return void
     */
    public function up(SchemaBuilder $schema)
    {
        $schema->createTable('reviews', array(
            'id' => array('type' => 'primary_key'),
            'uuid' => array('type' => 'string', 'length' => 40, 'null' => false, 'collate' => Collation::ASCII),
            'org_id' => array('type' => 'biginteger', 'null' => false),
            'user_id' => array('type' => 'biginteger', 'null' => false),
            'created' => array('type' => 'biginteger', 'null' => false),
        ), array(
            'indexes' => array(
                'unique_review' => array('column' => array('uuid', 'org_id'), 'unique' => true),
            ),
            'engine' => 'InnoDB',
            'charset' => 'utf8mb4',
        ));
    }
}

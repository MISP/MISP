<?php

App::uses('AbstractMigration', 'Migration');

class Migration_20261129_041500_audit_logs_created_index extends AbstractMigration
{
    public $description = 'Index audit log creation timestamps';

    public function up(SchemaBuilder $schema)
    {
        if (!$this->inspector()->hasIndex('audit_logs', 'created', false)) {
            $schema->table('audit_logs')->addIndex('created');
        }
    }
}

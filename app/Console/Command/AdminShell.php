<?php
App::uses('AppShell', 'Console/Command');
App::uses('AuditLog', 'Model');
require_once __DIR__ . '/../../Lib/Tools/AuditLogRetentionPolicy.php';
App::uses('RedisTool', 'Tools');
App::uses('ProcessTool', 'Tools');
App::uses('FileAccessTool', 'Tools');
App::uses('JsonTool', 'Tools');
App::uses('ValueDictionaryStatsTool', 'Tools/ValueIntelligence');
App::uses('AbstractMigration', 'Migration');
App::uses('MigrationManager', 'Migration');
App::uses('AbstractGrammar', 'Migration/Grammar');

/**
 * @property Server $Server
 * @property Feed $Feed
 * @property Warninglist $warninglist
 * @property AdminSetting $AdminSetting
 * @property Taxonomy $Taxonomy
 * @property Warninglist $Warninglist
 * @property MispAttribute $Attribute
 * @property Job $Job
 * @property Correlation $Correlation
 * @property OverCorrelatingValue $OverCorrelatingValue
 */
class AdminShell extends AppShell
{
    public $uses = [
        'Event',
        'MispAttribute',
        'Job',
        'User',
        'Server',
        'Organisation',
        'AdminSetting',
        'Galaxy',
        'Taxonomy',
        'Warninglist',
        'Noticelist',
        'ObjectTemplate',
        'Bruteforce',
        'Role',
        'Feed',
        'SharingGroupBlueprint',
        'Correlation',
        'OverCorrelatingValue'
    ];

    /** The 3.0 migration that waits for the attribute value conversion. */
    const UPGRADE_VALUE_DROP = '20261010_103316_drop_attribute_value_text';

    /** The conversion, as `Console/cake AttributeValue <step>`, in order. */
    const UPGRADE_VALUE_STEPS = array('backfill', 'rebuildFacets', 'remapCorrelations');

    /** The admin setting runUpgrade holds from going offline until it is live again. */
    const UPGRADE_MARKER = 'upgrade_in_progress';

    public function getOptionParser()
    {
        $parser = parent::getOptionParser();
        $parser->addSubcommand('updateJSON', array(
            'help' => __('Update the JSON definitions of MISP.'),
        ));
        $parser->addSubcommand('updateJSONLite', array(
            'help' => __('***TESTING ONLY*** Update the JSON definitions of MISP - but with a minimal set, only meant for testing.'),
        ));
        $parser->addSubcommand('enforceLogRetention', [
            'help' => __('Apply configured audit log retention. Schedulable as an Admin task.'),
            'parser' => ['arguments' => ['jobId' => ['help' => __('Background job ID')]]],
        ]);
        $parser->addSubcommand('checkUserValidity', array(
            'help' => __('Report users that the external identity provider no longer backs. Schedulable as an Admin task.'),
        ));
        $parser->addSubcommand('blockInvalidUsers', array(
            'help' => __('Disable users that the external identity provider no longer backs, and apply role and organisation changes. Schedulable as an Admin task.'),
        ));
        $parser->addSubcommand('updateWarningLists', array(
            'help' => __('Update the JSON definition of warninglists.'),
            'parser' => [
                'options' => [
                    'verbose' => [
                        'help' => 'Show verbose output.',
                        'default' => false,
                        'boolean' => true
                    ]
                ]
            ]
        ));
        $parser->addSubcommand('updateTaxonomies', array(
            'help' => __('Update the JSON definition of taxonomies.'),
        ));
        $parser->addSubcommand('setSetting', [
            'help' => __('Set setting in MISP config'),
            'parser' => [
                'arguments' => [
                    'name' => ['help' => __('Setting name'), 'required' => true],
                    'value' => ['help' => __('Setting value')],
                ],
                'options' => [
                    'force' => [
                        'short' => 'f',
                        'help' => 'Force the command.',
                        'default' => false,
                        'boolean' => true
                    ],
                    'null' => [
                        'short' => 'n',
                        'help' => 'Set the value to null.',
                        'default' => false,
                        'boolean' => true
                    ],
                ]
            ],
        ]);
        $parser->addSubcommand('live', [
            'help' => __('Set if MISP instance is live and accessible for users.'),
            'parser' => [
                'arguments' => [
                    'state' => ['help' => __('Set Live state (boolean). If not provided, current state will be printed.')],
                ],
            ],
        ]);
        $parser->addSubcommand('reencrypt', [
            'help' => __('Reencrypt encrypted values in database (authkeys and sensitive system settings).'),
            'parser' => [
                'options' => [
                    'old' => ['help' => __('Old key. If not provided, current key will be used.')],
                    'new' => ['help' => __('New key. If not provided, new key will be generated.')],
                ],
            ],
        ]);
        $parser->addSubcommand('isEncryptionKeyValid', [
            'help' => __('Check if current encryption key is valid.'),
            'parser' => [
                'options' => [
                    'encryptionKey' => ['help' => __('Encryption key to test. If not provided, current key will be used.')],
                ],
            ],
        ]);
        $parser->addSubcommand('dumpCurrentDatabaseSchema', [
            'help' => __('Dump current database schema to JSON file.'),
        ]);
        $parser->addSubcommand('updateAsnCountryMap', [
            'help' => __('Regenerate app/files/geo-open/asn-country.json from the GeoOpen-Country-ASN mmdb (requires the python maxminddb package). Run after the mmdb is updated; also part of preRelease.'),
        ]);
        $parser->addSubcommand('removeOrphanedCorrelations', [
            'help' => __('Remove orphaned correlations.'),
        ]);
        $parser->addSubcommand('valueDictionaryStats', [
            'help' => __('Count the attribute value dictionary for the values index. Counts only what was added since the last run, and everything once a week. The values index queues it once a day when background workers run; without them, run it daily from cron.'),
            'parser' => [
                'arguments' => [
                    'jobId' => ['help' => __('Job ID'), 'required' => false],
                ],
                'options' => [
                    'full' => [
                        'help' => __('Recount every value instead of only the new ones.'),
                        'default' => false,
                        'boolean' => true,
                    ],
                ],
            ],
        ]);
        $parser->addSubcommand('optimiseTables', [
            'help' => __('Optimise database tables.'),
        ]);
        $parser->addSubcommand('redisMemoryUsage', [
            'help' => __('Get detailed information about Redis memory usage.'),
        ]);
        $parser->addSubcommand('redisReady', [
            'help' => __('Check if it is possible connect to Redis.'),
        ]);
        $parser->addSubcommand('redisRepairSerialization', [
            'help' => __('Rewrite the values in Redis that were stored PHP-serialized back to their raw form.'),
            'parser' => [
                'arguments' => [
                    'jobId' => ['help' => __('Job to report progress to.'), 'required' => false],
                ],
                'options' => [
                    'dry-run' => [
                        'short' => 'd',
                        'help' => __('Count what would be repaired, without changing anything.'),
                        'default' => false,
                        'boolean' => true,
                    ],
                ],
            ],
        ]);
        $parser->addSubcommand('securityAudit', [
            'help' => __('Run security audit.'),
        ]);
        $parser->addSubcommand('securityAuditTls', [
            'help' => __('Run security audit to test enabled/disabled ciphers and protocols in TLS connections.'),
        ]);
        $parser->addSubcommand('configLint', [
            'help' => __('Check if settings has correct value.'),
        ]);
        $parser->addSubcommand('createZmqConfig', [
            'help' => __('Create config file for ZeroMQ server.'),
        ]);
        $parser->addSubcommand('scanAttachment', [
            'help' => __('Scan attachments with AV.'),
            'parser' => [
                'arguments' => [
                    'type' => ['help' => __('all, Attribute or ShadowAttribute'), 'required' => true],
                    'attributeId' => ['help' => __('ID to scan.')],
                    'jobId' => ['help' => __('Job ID')],

                ],
            ],
        ]);
        $parser->addSubcommand('runDBScript', [
            'help' => __('Run a specific db script.'),
            'parser' => [
                'arguments' => [
                    'script' => ['help' => __('The name of the script to execute'), 'required' => false]
                ],
            ],
        ]);
        $parser->addSubcommand('preRelease', [
            'help' => __('Run the pre-release tasks (for developers).'),
        ]);
        $parser->addSubcommand('schemaDiagnostics', [
            'help' => __('Show the database update state: applied, pending, failed and deferred migrations')
        ]);
        $parser->addSubcommand('migrationStatus', [
            'help' => __('Report the database migrations: which have been applied, which are still pending, and which failed.'),
            'parser' => [
                'options' => [
                    'json' => [
                        'help' => __('Print the same report as JSON. What a regenerated install baseline needs, to seed the ledger with the migrations already baked into it.'),
                        'default' => false,
                        'boolean' => true,
                    ],
                ],
            ],
        ]);
        $parser->addSubcommand('migrationApply', [
            'help' => __('Apply every pending database migration in order, stopping at the first failure.'),
            'parser' => [
                'options' => [
                    'id' => [
                        'help' => __('Apply only the migration carrying this id. Default: every pending one, in order.'),
                    ],
                    'dry-run' => [
                        'short' => 'd',
                        'help' => __('Print the SQL the migrations would emit, for every engine MISP supports, without executing anything.'),
                        'default' => false,
                        'boolean' => true,
                    ],
                ],
            ],
        ]);
        $parser->addSubcommand('runUpgrade', [
            'help' => __('Upgrade the database to this version in one offline run: take the instance offline and stop the background workers, apply every pending update (the numeric ones first, then the migrations, with the attribute value conversion where it is due), then restart the workers and bring the instance back. A run that stops leaves the instance offline; running it again carries on.'),
        ]);
        $parser->addSubcommand('migrationCreate', [
            'help' => __('Scaffold a new migration class from the stub.'),
            'parser' => [
                'arguments' => [
                    'slug' => [
                        'help' => __('Short name for the migration - letters, digits and underscores only. The id is the current timestamp followed by this slug.'),
                        'required' => true,
                    ],
                ],
                'options' => [
                    'description' => [
                        'help' => __('One line on what the migration is for, written into the scaffolded class.'),
                    ],
                ],
            ],
        ]);
        $parser->addSubcommand('dumpInstallBaseline', [
            'help' => __('Render an install baseline (the INSTALL/<ENGINE>.sql a fresh instance loads) from a reference MySQL database at the frozen db_version. For developers.'),
            'parser' => [
                'options' => [
                    'engine' => [
                        'help' => __('Which engine to render for: mariadb (MariaDB 10.11 or later), mysql (MySQL 8.4 or later) or pgsql.'),
                        'choices' => ['mariadb', 'mysql', 'pgsql'],
                        'required' => true,
                    ],
                    'database' => [
                        'help' => __('The reference database on the connected MySQL server - a clean install brought to the frozen db_version. Default: the connected database.'),
                    ],
                    'output' => [
                        'help' => __('Write the baseline here instead of printing it. The notes on what could not be rendered as-is always go to stderr.'),
                    ],
                ],
            ],
        ]);
        $parser->addSubcommand('dumpSchemaTargets', [
            'help' => __('Derive the 3.0 schema target of every table from a reference database: a fresh install with every migration applied. Writes targets.php and targets.notes. For developers.'),
            'parser' => [
                'options' => [
                    'database' => [
                        'help' => __('The reference database on the connected MySQL server. Default: the connected database.'),
                    ],
                    'output' => [
                        'help' => __('The directory to write targets.php and targets.notes into.'),
                        'required' => true,
                    ],
                ],
            ],
        ]);
        $parser->addSubcommand('verifyInstallBaseline', [
            'help' => __('Read a database an install baseline was loaded into back through its own driver, and diff it against the reference the baseline was generated from. For developers.'),
            'parser' => [
                'options' => [
                    'connection' => [
                        'help' => __('The app/Config/database.php connection the baseline was loaded into.'),
                        'required' => true,
                    ],
                    'database' => [
                        'help' => __('The reference database on the connected MySQL server. Default: the connected database.'),
                    ],
                ],
            ],
        ]);
        return $parser;
    }

    public function jobForgot()
    {
        if (empty($this->args[0])) {
            $this->error('Usage: MISP/app/Console/cake Admin jobForgot [email] [ip] [job_id]');
        }

        $email = $this->args[0];
        $ip = empty($this->args[1]) ? null : $this->args[1];
        $jobId = empty($this->args[2]) ? null : $this->args[2];
        // User::forgot() takes two arguments; the job id is this shell's to
        // resolve, exactly as every other job* method in this file does.
        $this->User->forgot($email, $ip);
        // Uniform whatever forgot() returned. Recording the hit or miss here
        // would put an account-enumeration answer in the jobs table, which is
        // the same reason forgotRouter() queues before it looks anybody up.
        $this->Job->saveStatus($jobId, true, __('Password reset request processed.'));
    }

    public function jobGenerateCorrelation()
    {
        $jobId = $this->args[0] ?? null;
        $eventId = $this->args[1] ?? null;
        if (empty($jobId)) {
            $jobId = $this->Job->createJob(
                'SYSTEM',
                Job::WORKER_DEFAULT,
                'generate correlation',
                $eventId ? __('All attributes of event %d', $eventId) : __('All attributes'),
                'Job created.'
            );
        }

        $this->Correlation->generateCorrelation($jobId, $eventId);
    }

    /**
     * Copy the log tables' old rows back after the upgrade swapped them.
     */
    public function jobLogTablesUpgrade()
    {
        App::uses('LogTableUpgrade', 'Migration');
        App::uses('SchemaInspector', 'Migration');
        $jobId = $this->args[0] ?? null;
        $upgrade = new LogTableUpgrade(new SchemaInspector());
        if (!$upgrade->lock()) {
            $this->Job->saveStatus($jobId, true, __('A Console/cake LogTables run is working on the log tables; it copies what this job would have.'));
            return;
        }
        try {
            $lines = $upgrade->backfill(function ($message, $percent) use ($jobId) {
                $this->Job->saveProgress($jobId, $message, $percent);
            });
        } catch (Exception $e) {
            $this->Job->saveStatus($jobId, false, __('Stopped: %s Console/cake LogTables upgrade carries on from here.', $e->getMessage()));
            throw $e;
        } finally {
            $upgrade->unlock();
        }
        $this->Job->saveStatus($jobId, true, implode(' ', $lines));
    }

    public function jobGenerateOccurrences()
    {
        if (empty($this->args[0])) {
            $this->error('Usage: ' . $this->Server->command_line_functions['console_admin_tasks']['data']['Generate over-correlation occurrences']);
        }

        $jobId = $this->args[0];
        $this->OverCorrelatingValue->generateOccurrences($jobId);
    }

    public function jobPurgeCorrelation()
    {
        if (empty($this->args[0])) {
            $this->error('Usage: ' . $this->Server->command_line_functions['console_admin_tasks']['data']['Purge correlation']);
        }

        $jobId = $this->args[0];
        $this->Correlation->purgeCorrelations();
        $this->Job->saveStatus($jobId);
    }

    public function updateMISP()
    {
        $branch = $this->Server->getCurrentBranch();
        if (empty($branch)) {
            $this->error('Update failed, you are not on a branch.');
        }
        echo $this->Server->update(['branch' => $branch]) . PHP_EOL;
    }

    public function updateAfterPull()
    {
        if (empty($this->args[0]) || empty($this->args[1]) || empty($this->args[2])) {
            $this->error('Usage: ' . $this->Server->command_line_functions['console_admin_tasks']['data']['Update after pull']);
        }

        $this->loadModel('Job');
        $this->loadModel('Server');
        $submodule_name = $this->args[0];
        $jobId = $this->args[1];
        $userId = $this->args[2];
        $this->Job->id = $jobId;
        $result = $this->Server->updateAfterPull($submodule_name, $userId);
        $this->Job->saveField('progress', 100);
        $this->Job->saveField('date_modified', date("Y-m-d H:i:s"));
        if ($result) {
            $this->Job->saveField('message', __('Database updated: ' . $submodule_name));
        } else {
            $this->Job->saveField('message', __('Could not update the database: ' . $submodule_name));
        }
    }

    public function restartWorkers()
    {
        try {
            $this->getBackgroundJobsTool()->restartWorkers(true);
        } catch (Throwable $e) {
            $this->error(__('Could not restart the workers'), $e->getMessage());
        }
        echo PHP_EOL . 'Workers restarted.' . PHP_EOL;
    }

    public function restartWorker()
    {
        if (empty($this->args[0])) {
            $this->error('Usage: ' . $this->Server->command_line_functions['worker_management_tasks']['data']['Restart a worker']);
        }

        $worker = $this->args[0];
        try {
            $tool = $this->getBackgroundJobsTool();
            $tool->stopWorker($worker, true);
            if (is_numeric($worker)) {
                $tool->restartDeadWorkers(true);
            } else {
                $tool->startWorker($worker, true);
            }
            $response = __('Worker restarted.');
        } catch (Throwable $e) {
            $response = __('Could not restart the worker. Reason: %s', $e->getMessage());
        }
        echo sprintf(
            '%s%s%s',
            PHP_EOL,
            $response,
            PHP_EOL
        );
    }

    public function killWorker()
    {
        if (empty($this->args[0])) {
            $this->error('Usage: ' . $this->Server->command_line_functions['worker_management_tasks']['data']['Kill a worker']);
        }

        $worker = $this->args[0];
        try {
            $this->getBackgroundJobsTool()->stopWorker($worker, true);
        } catch (Throwable $e) {
            $this->error(__('Could not kill the worker'), $e->getMessage());
        }
        echo sprintf(
            '%s%s%s',
            PHP_EOL,
            __('Worker killed.'),
            PHP_EOL
        );
    }

    public function startWorker()
    {
        if (empty($this->args[0])) {
            $this->error('Usage: ' . $this->Server->command_line_functions['worker_management_tasks']['data']['Start a worker']);
        }

        $queue = $this->args[0];
        try {
            if (!$this->getBackgroundJobsTool()->startWorkerByQueue($queue)) {
                $this->error(__('Could not start a worker for queue %s', $queue), __('No stopped worker found for that queue.'));
            }
        } catch (Throwable $e) {
            $this->error(__('Could not start the worker'), $e->getMessage());
        }
        echo sprintf(
            '%s%s%s',
            PHP_EOL,
            __('Worker started.'),
            PHP_EOL
        );
    }

    public function updateJSONLite()
    {
        $this->out('Updating some JSON structures. I\'m travelling at the speed of light');
        $overallSuccess = true;
        foreach ($this->Server->updateJSON(true) as $type => $result) {
            $type = Inflector::pluralize(Inflector::humanize($type));
            if ($result['success']) {
                $this->out(__('%s updated in %.2f seconds.', $type, $result['duration']));
            } else {
                $this->out(__('Could not update %s.', $type));
                $this->out($result['result']);
                $overallSuccess = false;
            }
        }
        if ($overallSuccess) {
            $this->out('Some JSON structures updated. I wanna make a supersonic man out of you.');
        } else {
            $this->error('Some structure could no be updated');
        }
    }

    public function updateJSON()
    {
        $this->out('Updating all JSON structures.');

        $userId = empty($this->args[0])  ? null : $this->args[0];
        $jobId = empty($this->args[1])  ? null : $this->args[1];

        $overallSuccess = true;
        foreach ($this->Server->updateJSON() as $type => $result) {
            $type = Inflector::pluralize(Inflector::humanize($type));
            if ($result['success']) {
                $this->out(__('%s updated in %.2f seconds.', $type, $result['duration']));
            } else {
                $this->out(__('Could not update %s.', $type));
                $this->out($result['result']);
                $overallSuccess = false;
            }
        }
        if ($overallSuccess) {
            $this->out('All JSON structures updated. Thank you and have a very safe and productive day.');
            if (!is_null($jobId)) {
                $this->Job->saveProgress($jobId, 'All JSON structures updated', 100);
                $job['Job']['status'] = Job::STATUS_COMPLETED;
            }
        } else {
            $this->error('Some structure could no be updated');
            if (!is_null($jobId)) {
                $this->Job->saveStatus($jobId, false, 'Some JSON structures could not be updated');
            }
        }
    }

    public function updateGalaxies()
    {
        // The following is 7.x upwards only
        //$value = $this->args[0] ?? $this->args[0] ?? 0;
        $value = empty($this->args[0])  ? null : $this->args[0];
        $jobId = empty($this->args[1])  ? null : $this->args[1];
        if ($value === 'false') $value = 0;
        if ($value === 'true') $value = 1;
        if ($value === 'force') $value = 1;
        $force = $value;
        $result = $this->Galaxy->update($force);
        if ($result) {
            echo 'Galaxies updated' . PHP_EOL;
        } else {
            echo 'Could not update Galaxies' . PHP_EOL;
        }
        if (!is_null($jobId)) {
            $this->Job->saveStatus($jobId, true, 'Galaxies updated');
        }
    }

    public function updateTaxonomies()
    {
        $jobId = empty($this->args[0])  ? null : $this->args[0];
        $result = $this->Taxonomy->update();
        $successes = empty($result['success']) ? 0 : count($result['success']);
        $fails = empty($result['fails']) ? 0 : count($result['fails']);

        if ($successes === 0 && $fails === 0) {
            $message =  __('All taxonomies are up to date already.');
        } elseif ($successes === 0 && $fails > 0) {
            $message = __('Could not update any of the taxonomies.');
        } else {
            $message = __('Successfully updated %s taxonomies.', $successes);
            if ($fails !== 0) {
                $message .= __(' However, could not update %s taxonomies.', $fails);
            }
        }
        $this->out($message);
        if ($fails) {
            $this->out(__('Fails:'));
            foreach ($result['fails'] as $fail) {
                $this->out("{$fail['namespace']}: {$fail['fail']}");
            }
        }
        if (!is_null($jobId)) {
            $this->Job->saveStatus($jobId, true, $message);
        }
    }

    public function enableTaxonomyTags()
    {
        if (empty($this->args[0]) || !is_numeric($this->args[0])) {
            echo 'Usage: ' . APP . '/cake ' . 'Admin enableTaxonomyTags [taxonomy_id]' . PHP_EOL;
        } else {
            $result = $this->Taxonomy->addTags(intval($this->args[0]));
            if ($result) {
                echo 'Taxonomy tags enabled' . PHP_EOL;
            } else {
                echo 'Could not enable taxonomy tags' . PHP_EOL;
            }
        }
    }

    /**
     * Report which users the identity provider no longer backs. Changes nothing.
     */
    public function checkUserValidity()
    {
        $this->__runUserValidityCheck(false);
    }

    /**
     * Disable users the identity provider no longer backs, and apply role and
     * organisation changes it dictates.
     */
    public function blockInvalidUsers()
    {
        $this->__runUserValidityCheck(true);
    }

    /**
     * Both of the above, so a scheduled run and `cake User check_validity`
     * cannot diverge: this dispatches that command rather than repeating it.
     *
     * @param bool $enforce Disable invalid users and write back role/org.
     */
    private function __runUserValidityCheck($enforce)
    {
        $jobId = empty($this->args[0]) ? null : $this->args[0];

        $command = 'User check_validity';
        if ($enforce) {
            $command .= ' --block_invalid --update';
        }

        try {
            // The dispatched command prints a line per user, which the worker
            // captures as the job's output.
            $this->dispatchShell($command);
        } catch (Exception $e) {
            $message = __('User validity check failed: %s', $e->getMessage());
            $this->out($message);
            if ($jobId !== null) {
                $this->Job->saveStatus($jobId, false, $message);
            }
            $this->_stop(1);
            return;
        }

        $message = $enforce
            ? __('User validity check complete, invalid users disabled.')
            : __('User validity check complete, no changes made.');
        $this->out($message);
        if ($jobId !== null) {
            $this->Job->saveStatus($jobId, true, $message);
        }
    }

    public function updateWarningLists()
    {
        $jobId = empty($this->args[0]) ? null : $this->args[0];
        $result = $this->Warninglist->update();

        if ($this->params['verbose']) {
            $this->out($this->json($result));
        } else {
            $success = count($result['success']);
            $fails = count($result['fails']);
            $message = "$success warninglists updated, $fails fails";
            $this->out($message);
            if (!is_null($jobId)) {
                $this->Job->saveStatus($jobId, true, $message);
            }
            if ($fails) {
                $this->out(__('Fails:'));
                foreach ($result['fails'] as $fail) {
                    $this->out("{$fail['name']}: {$fail['fail']}");
                }
                $this->_stop(1);
            }
        }
    }

    public function updateNoticeLists()
    {
        $jobId = empty($this->args[0]) ? null : $this->args[0];
        $result = $this->Noticelist->update();
        if ($result) {
            echo 'Notice lists updated' . PHP_EOL;
            if (!is_null($jobId)) {
                $this->Job->saveStatus($jobId, true, 'Notice lists updated');
            }
        } else {
            echo 'Could not update notice lists' . PHP_EOL;
            if (!is_null($jobId)) {
                $this->Job->saveStatus($jobId, false, 'Could not update notice lists');
            }
        }
    }

    # FIXME: Fails to pass userId/orgId properly, global update works.
    public function updateObjectTemplates()
    {
        if (empty($this->args[0])) {
            $this->error('Usage: ' . $this->Server->command_line_functions['console_admin_tasks']['data']['Update object templates']);
        } else {
            $userId = $this->args[0];
            $user = $this->User->getAuthUser($userId);
            # If the user_id passed does not exist, do a global update.
            if (empty($user)) {
                echo 'User with ID: ' . $userId . ' not found' . PHP_EOL;
                $result = $this->ObjectTemplate->update();
            } else {
                $result = $this->ObjectTemplate->update($user, false, false);
            }
            $jobId = empty($this->args[1]) ? null : $this->args[1];

            $successes = count(!empty($result['success']) ? $result['success'] : []);
            $fails = count(!empty($result['fails']) ? $result['fails'] : []);
            $message = '';
            if ($successes == 0 && $fails == 0) {
                $message = __('All object templates are up to date already.');
            } elseif ($successes == 0 && $fails > 0) {
                $message = __('Could not update any of the object templates.');
            } elseif ($successes > 0) {
                $message = __('Successfully updated %s object templates.', $successes);
                if ($fails != 0) {
                    $message .= __(' However, could not update %s object templates.', $fails);
                }
            }
            echo $message . PHP_EOL;

            if (!is_null($jobId)) {
                $this->Job->saveStatus($jobId, true, $message);
            }
        }
    }

    public function getWorkers()
    {
        $result = $this->Server->workerDiagnostics($workerIssueCount);
        $query = 'all';
        if (!empty($this->args[0])) {
            $query = $this->args[0];
        }
        if ($query === 'dead') {
            $dead_workers = array();
            foreach ($result as $queue => $data) {
                if (!empty($data['workers'])) {
                    foreach ($data['workers'] as $k => $worker) {
                        if ($worker['alive']) {
                            unset($result[$queue]['workers'][$k]);
                        }
                    }
                }
                if (empty($result[$queue]['workers'])) {
                    unset($result[$queue]);
                }
            }
        }
        echo json_encode($result, JSON_PRETTY_PRINT) . PHP_EOL;
    }

    public function getSetting()
    {
        $param = empty($this->args[0]) ? 'all' : $this->args[0];
        $settings = $this->Server->serverSettingsRead();
        $result = $settings;
        if ($param !== 'all') {
            $result = 'No valid setting found for ' . $param;
            foreach ($settings as $setting) {
                if ($setting['setting'] === $param) {
                    $result = $setting;
                    break;
                }
            }
        }
        $this->out($this->json($result));
    }

    private const RETENTION_MAINTENANCE_THRESHOLD = 100000;
    private const RETENTION_ADVISORY_INTERVAL = 604800;

    public function enforceLogRetention()
    {
        $jobId = isset($this->args[0]) ? filter_var($this->args[0], FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]) : null;
        if ($jobId === false) {
            $this->error(__('Invalid retention job ID.'));
        }
        $deleted = 0;
        $cutoff = null;
        $days = 0;
        $recorded = false;
        try {
            $settings = Configure::read('MISP') ?: [];
            $days = AuditLogRetentionPolicy::parseDays(array_key_exists('audit_log_retention_days', $settings) ? $settings['audit_log_retention_days'] : 0);
            if ($days === 0) {
                $message = __('Audit log retention disabled.');
            } else {
                $this->Job->saveProgress($jobId, __('Applying audit log retention.'), 0);
                $auditLog = ClassRegistry::init('AuditLog');
                $deleted = $auditLog->enforceRetention($days, $deleted, $cutoff);
                $this->recordAuditRetentionOutcome($days, $cutoff, $deleted, $jobId, true);
                $recorded = true;
                $message = __('Audit log retention completed: %s records deleted (retention: %s days).', $deleted, $days);
            }
            CakeLog::write('info', $message);
            $this->out($message);
            $this->Job->saveStatus($jobId, true, $message);
        } catch (Throwable $e) {
            $message = __('Audit log retention failed: %s. Previously committed batches are retained.', $e->getMessage());
            CakeLog::write('error', $message);
            $this->err($message);
            if (!$recorded && $deleted > 0) {
                $this->recordAuditRetentionOutcome($days, $cutoff, $deleted, $jobId, false);
            }
            // A Job reporting failure must not prevent administrator notification.
            try {
                if ($this->Job->saveStatus($jobId, false, $message) === false) {
                    throw new RuntimeException('Job status update returned false.');
                }
            } catch (Throwable $jobError) {
                CakeLog::write('error', __('Could not record audit log retention job failure: %s', $jobError->getMessage()));
            }
            $advisory = $this->auditRetentionMaintenanceAdvisory($deleted);
            $this->notifyAuditRetentionAdmins($jobId, __('Audit log retention failed'), __('Inspect MISP error logs and the background job for details.') . ($advisory === null ? '' : "\n\n" . $advisory));
            $this->_stop(1);
            return;
        }

        $advisory = $this->auditRetentionMaintenanceAdvisory($deleted);
        if ($advisory !== null && $this->claimRetentionAdvisory()) {
            $this->notifyAuditRetentionAdmins($jobId, __('Audit log database maintenance recommended'), $advisory);
        }
    }

    private function recordAuditRetentionOutcome(int $days, string $cutoff, int $deleted, ?int $jobId, bool $success): void
    {
        // Audit reporting is independent of the already committed deletions.
        try {
            $title = $success
                ? __('Audit log retention completed: %s records deleted (retention: %s days, cutoff: %s, job: %s).', $deleted, $days, $cutoff, $jobId ?? __('manual'))
                : __('Audit log retention failed after %s committed deletions (retention: %s days, cutoff: %s, job: %s).', $deleted, $days, $cutoff, $jobId ?? __('manual'));
            if (Configure::read('MISP.log_new_audit')) {
                ClassRegistry::init('AuditLog')->insert([
                    'action' => AuditLog::ACTION_DELETE,
                    'model' => 'AuditLog',
                    'model_id' => 0,
                    'model_title' => $title,
                    'user_id' => 0,
                    'org_id' => 0,
                    'authkey_id' => 0,
                    'request_type' => AuditLog::REQUEST_TYPE_CLI,
                    'change' => [
                        'retention_days' => $days,
                        'cutoff' => $cutoff,
                        'deleted' => $deleted,
                        'job_id' => $jobId,
                        'outcome' => $success ? 'completed' : 'failed',
                    ],
                ]);
            } else {
                ClassRegistry::init('Log')->createLogEntry('SYSTEM', 'delete', 'AuditLog', 0, $title);
            }
        } catch (Throwable $auditError) {
            CakeLog::write('error', __('Could not record audit log retention outcome in the audit trail: %s', $auditError->getMessage()));
        }
    }

    private function claimRetentionAdvisory(): bool
    {
        if (Configure::read('MISP.disable_emailing')) {
            return false;
        }
        try {
            return RedisTool::init()->set('misp:audit_retention:maintenance_advisory', '1', ['nx', 'ex' => self::RETENTION_ADVISORY_INTERVAL]);
        } catch (Throwable $e) {
            CakeLog::write('warning', __('Audit log maintenance email suppressed: could not establish notification cooldown.'));
            return false;
        }
    }

    private function auditRetentionMaintenanceAdvisory(int $deleted): ?string
    {
        if ($deleted < self::RETENTION_MAINTENANCE_THRESHOLD) {
            return null;
        }
        $message = __('Audit log retention deleted %s records. Review database disk usage and, if necessary, reclaim unused space during a maintenance window: OPTIMIZE TABLE audit_logs; (MariaDB/MySQL) or VACUUM FULL audit_logs; (PostgreSQL). These operations may require additional disk space and disrupt database access.', $deleted);
        CakeLog::write('warning', $message);
        return $message;
    }

    private function notifyAuditRetentionAdmins($jobId, string $title, string $message): void
    {
        try {
            // User::sendEmail() returns true when emailing is disabled.
            if (Configure::read('MISP.disable_emailing')) {
                CakeLog::write('warning', __('Audit log retention notification suppressed: emailing is disabled.'));
                return;
            }
            $admins = $this->User->getSiteAdmins();
            if (!$admins) {
                CakeLog::write('warning', __('Audit log retention notification suppressed: no enabled site administrators.'));
                return;
            }
            $instance = Configure::read('MISP.baseurl') ?: (gethostname() ?: __('Unknown instance'));
            $body = __('%s on %s.', $title, $instance) . "\n\n" . $message;
            if ($jobId !== null) {
                $body .= "\n" . __('Background Job ID: %s', $jobId);
            }
            $subject = __('[%s MISP] %s', Configure::read('MISP.org'), $title);
            foreach ($admins as $id => $email) {
                try {
                    $admin = $this->User->find('first', ['conditions' => ['User.id' => $id], 'recursive' => -1]);
                    if (!$admin || !$this->User->sendEmail($admin, $body, $body, $subject)) {
                        throw new RuntimeException('Notification failed.');
                    }
                } catch (Throwable $notificationError) {
                    CakeLog::write('error', __('Audit log retention notification to administrator %s failed: %s', $id, $notificationError->getMessage()));
                }
            }
        } catch (Throwable $notificationError) {
            CakeLog::write('error', __('Audit log retention notification failed: %s', $notificationError->getMessage()));
        }
    }

    public function setSetting()
    {
        list($settingName) = $this->args;

        if ($this->params['null'] && isset($this->args[1])) {
            $this->error(__('Trying to set setting to null value, but value was provided.'));
        } else if ($this->params['null']) {
            $value = null;
        } elseif (isset($this->args[1])) {
            $value = $this->args[1];
        } else {
            $this->error(__('No setting value provided.'));
        }

        $setting = $this->Server->getSettingData($settingName);
        if (empty($setting)) {
            $message = 'Invalid setting "' . $settingName . '". Please make sure that the setting that you are attempting to change exists and if a module parameter, the modules are running.' . PHP_EOL;
            $this->error(__('Setting change rejected.'), $message);
        }

        // Preserve the original retention token: integer coercion can turn invalid
        // input into a valid deletion period before the shared validator sees it.
        if ($value !== null && $settingName !== AuditLogRetentionPolicy::SETTING) {
            if ($setting['type'] === 'boolean') {
                $value = $this->toBoolean($value);
            } else if ($setting['type'] === 'numeric') {
                if (is_numeric($value)) {
                    $value = (int)$value;
                } elseif ($value === 'true' || $value === 'false') {
                    $value = $value === 'true' ? 1 : 0; // special case for `debug` setting
                } else {
                    $this->error(__('Setting "%s" change rejected.', $settingName), __('Provided value %s is not a number.', $value));
                }
            } else if ($setting['type'] === 'float') {
                if (!is_numeric($value)) {
                    $this->error(__('Setting "%s" change rejected.', $settingName), __('Provided value %s is not a number.', $value));
                }
                $value = (float)$value;
            }
        }

        $result = $this->Server->serverSettingsEditValue('SYSTEM', $setting, $value, $this->params['force'], true);
        if ($result === true) {
            $this->out(__('Setting "%s" changed to %s', $settingName, is_string($value) ? '"' . $value . '"' : json_encode($value)));
        } else {
            // Retention validation is mandatory; do not suggest the generic --force bypass.
            if ($settingName === AuditLogRetentionPolicy::SETTING) {
                $this->error(__('Setting change rejected.'), $result);
            }
            $message = __("The setting change was rejected. MISP considers the requested setting value as invalid and would lead to the following error:\n\n\"%s\"\n\nIf you still want to force this change, please supply the --force argument.\n", $result);
            $this->error(__('Setting change rejected.'), $message);
        }
    }

    public function setDatabaseVersion()
    {
        if (empty($this->args[0])) {
            $this->error('Usage: ' . $this->Server->command_line_functions['console_admin_tasks']['data']['Set database version']);
        } else {
            $db_version = $this->AdminSetting->find('first', array(
                'conditions' => array('setting' => 'db_version')
            ));
            if (!empty($db_version)) {
                $db_version['AdminSetting']['value'] = trim($this->args[0]);
                $this->AdminSetting->save($db_version);
                echo 'Database version set. MISP will replay all of the upgrade scripts since the selected version on the next user login.' . PHP_EOL;
            } else {
                echo 'Something went wrong. Could not find the existing db version.' . PHP_EOL;
            }
        }
    }

    public function runUpdates()
    {
        $this->AdminSetting->resetUpdateFailNumber();
        $this->__assertOsUserMayWrite();
        $this->out('Executing all updates to bring the database up to date with the current version.');
        $this->__clearUpdateLock();
        $processId = empty($this->args[0]) ? false : $this->args[0];
        $pendingBefore = $this->__pendingUpdateCount();
        try {
            // Run by hand, not by a worker: try deferred migrations again now.
            $this->Server->runUpdates(true, false, $processId, true, $processId === false);
            $this->Server->cleanCacheFiles();
            $this->out('All updates completed.');
        } finally {
            if ($this->__pendingUpdateCount() < $pendingBefore) {
                $this->__adviseWebRestart();
            }
        }
    }

    /**
     * The whole upgrade in one offline run. A run that stops leaves the
     * instance offline, its schema possibly half converted; a re-run carries on,
     * down to bringing the instance back after the last update.
     *
     * @return void
     */
    public function runUpgrade()
    {
        $this->__assertOsUserMayWrite();
        // A killed run can leave a table list cached from before its DDL, and
        // this process has read it already.
        $this->Server->cleanCacheFiles();
        $this->Server->getMigrationManager()->inspector()->disableSchemaCache();
        $this->__clearUpdateLock();
        $pending = array_keys($this->Server->pendingUpdates());
        if (empty($pending)) {
            $this->out(__('Nothing to upgrade: every update has been applied.'));
            $unfinished = $this->AdminSetting->getSetting(self::UPGRADE_MARKER) !== false;
            if ($unfinished && !Configure::read('MISP.live')) {
                $this->out(__('An earlier runUpgrade stopped after its last update; finishing it.'));
                $this->__finishUpgrade();
            } elseif ($unfinished) {
                // Brought back by hand: restarting the workers now could kill a job they run.
                $this->__clearUpgradeMarker();
            } elseif (!Configure::read('MISP.live')) {
                $this->out(__('The instance is offline; Console/cake Admin live 1 brings it back.'));
            }
            return;
        }
        $manager = $this->Server->getMigrationManager();
        $migrations = array_values(array_filter($pending, function ($update) use ($manager) {
            return is_string($update) && $manager->has($update);
        }));
        $this->AdminSetting->resetUpdateFailNumber();
        $manager->setReporter(array($this, 'reportMigration'));
        if ($this->__onBareTerminal()) {
            $this->out('<warning>' . __('This terminal is not inside screen or tmux. On a large instance the upgrade runs for hours, and a closed session stops it halfway while the database server carries on with the statement it was on. Consider running it in screen or tmux.') . '</warning>');
        }

        $this->__assertPgTrgm($manager, $migrations);

        $this->AdminSetting->changeSetting(self::UPGRADE_MARKER, time());
        $this->out(__('Taking the instance offline.'));
        if (!$this->__setLive(false)) {
            $this->error(__('Could not take the instance offline: MISP.live could not be saved in Redis or in the PHP config file.'));
        }
        // A job left running can hold the locks a rebuild waits for.
        if (Configure::read('MISP.background_jobs')) {
            $this->out(__('Stopping the background workers.'));
            try {
                $this->getBackgroundJobsTool()->stopWorkers(true);
            } catch (Throwable $e) {
                $this->out('<warning>' . __('Could not stop the workers (%s); a job still running can hold up a rebuild.', $e->getMessage()) . '</warning>');
            }
        }
        if (count($migrations) < count($pending)) {
            $this->out(__('Numeric updates:'));
            $this->__upgradeUntil(empty($migrations) ? null : $migrations[0], true);
        }
        if (in_array(self::UPGRADE_VALUE_DROP, $migrations, true)) {
            $this->__upgradeUntil(self::UPGRADE_VALUE_DROP, false);
            foreach (self::UPGRADE_VALUE_STEPS as $step) {
                $this->out(__('Converting the attribute values: Console/cake AttributeValue %s', $step));
                $this->dispatchShell('AttributeValue', $step);
            }
        }
        $this->__upgradeUntil(null, false);
        $this->__upgradeUntil(null, true);
        $this->__finishUpgrade();
    }

    /**
     * PostgreSQL needs the pg_trgm extension for the value table. Refused here,
     * with the instructions, instead of after the instance went offline.
     *
     * @param MigrationManager $manager
     * @param array $pending Ids of the pending migrations.
     * @return void
     */
    private function __assertPgTrgm(MigrationManager $manager, array $pending)
    {
        $id = '20261003_092429_create_attribute_values';
        if (!in_array($id, $pending, true)) {
            return;
        }
        try {
            $migration = $manager->migration($id);
            $migration->setSchemaInspector($manager->inspector());
            $migration->beforeUp();
        } catch (RuntimeException $e) {
            $this->error(__('The upgrade has not started; nothing was changed.'), $e->getMessage());
        }
    }

    /**
     * The end of a run, after its last update: the marker goes once the
     * instance is live.
     *
     * @return void
     */
    private function __finishUpgrade()
    {
        $this->Server->cleanCacheFiles();
        $this->Server->getMigrationManager()->inspector()->flushSchemaCacheFiles();

        // A worker started before the run still knows the tables as they were.
        if (Configure::read('MISP.background_jobs')) {
            $this->out(__('Restarting the background workers.'));
            try {
                $this->getBackgroundJobsTool()->restartWorkers(true);
            } catch (Throwable $e) {
                $this->out('<warning>' . __('Could not restart the workers (%s): Console/cake Admin restartWorkers', $e->getMessage()) . '</warning>');
            }
        }
        $this->out(__('Bringing the instance back.'));
        if (!$this->__setLive(true)) {
            $this->error(__('The upgrade is complete, but MISP.live could not be saved: Console/cake Admin live 1'));
        }
        $this->__clearUpgradeMarker();
        $this->out(__('Upgrade complete.'));
        $this->__adviseWebRestart();
    }

    /**
     * Whether this runs on a terminal that a closed session takes down with
     * it. sudo drops TMUX and STY, so the process's ancestors count too.
     *
     * @return bool
     */
    private function __onBareTerminal()
    {
        if (!stream_isatty(STDIN) && !stream_isatty(STDOUT)) {
            return false;
        }
        if (getenv('TMUX') || getenv('STY')) {
            return false;
        }
        $pid = getmypid();
        for ($depth = 0; $depth < 64 && $pid > 1; $depth++) {
            $stat = @file_get_contents('/proc/' . $pid . '/stat');
            if ($stat === false) {
                return true;
            }
            $open = strpos($stat, '(');
            $close = strrpos($stat, ')');
            if (preg_match('/^(tmux|screen)/i', substr($stat, $open + 1, $close - $open - 1))) {
                return false;
            }
            $pid = (int)explode(' ', substr($stat, $close + 2))[1];
        }
        return true;
    }

    /**
     * @return void
     */
    private function __clearUpgradeMarker()
    {
        $this->AdminSetting->deleteAll(array('AdminSetting.setting' => self::UPGRADE_MARKER), false);
    }

    /**
     * One runUpdates() pass, and a halt unless it applied everything in front
     * of $stopBefore (everything, without one).
     *
     * @param string|null $stopBefore
     * @param bool $verbose
     * @return void
     */
    private function __upgradeUntil($stopBefore, $verbose)
    {
        try {
            $this->Server->runUpdates($verbose, false, false, true, true, $stopBefore);
        } catch (Exception $e) {
            $this->__upgradeHalted(null, array(), $e->getMessage());
        }
        $left = array_keys($this->Server->pendingUpdates());
        $next = empty($left) ? null : $left[0];
        if ($next !== $stopBefore) {
            $this->__upgradeHalted($next, $left);
        }
    }

    /**
     * @param string|int|null $next The update the run stopped at.
     * @param array $left Every update still pending.
     * @param string|null $reason Why no update could be attempted.
     * @return void
     */
    private function __upgradeHalted($next, array $left, $reason = null)
    {
        $manager = $this->Server->getMigrationManager();
        $manager->inspector()->flushSchemaCacheFiles();
        $lines = $reason === null ? array() : array($reason);
        if ($next !== null && is_string($next) && $manager->has($next)) {
            $ledger = $manager->ledger();
            $status = isset($ledger[$next]['status']) ? $ledger[$next]['status'] : __('not attempted');
            $lines[] = __('Stopped at %s (%s).', $next, $status);
            if (!empty($ledger[$next]['error'])) {
                foreach (explode(PHP_EOL, $ledger[$next]['error']) as $line) {
                    $lines[] = '  ' . $line;
                }
            }
        } elseif ($next !== null) {
            $lines[] = __('Stopped at the numeric update %s; the logs say why.', $next);
        }
        if (!empty($left)) {
            $lines[] = __n('%s update is still pending.', '%s updates are still pending.', count($left), count($left));
        }
        $lines[] = Configure::read('MISP.background_jobs')
            ? __('The instance stays offline and its background workers stopped. Fix the cause and run Console/cake Admin runUpgrade again: it carries on from there.')
            : __('The instance stays offline. Fix the cause and run Console/cake Admin runUpgrade again: it carries on from there.');
        $this->error(__('The upgrade stopped.'), implode(PHP_EOL, $lines));
    }

    /**
     * Run from the command line by an administrator, so a lock left behind by
     * an earlier run that died is not one to wait for.
     *
     * @return void
     */
    private function __clearUpdateLock()
    {
        $lock = $this->AdminSetting->find('first', array('conditions' => array('setting' => 'update_locked')));
        if (!empty($lock)) {
            $this->AdminSetting->delete($lock['AdminSetting']['id']);
        }
    }

    /**
     * @return int
     */
    private function __pendingUpdateCount()
    {
        $version = $this->AdminSetting->getSetting('db_version');
        return $this->Server->countPendingUpdates($version === false ? '0' : $version);
    }

    /**
     * Cake's schema caches live in the web server's APCu where core.php picks
     * it, out of reach of this process's flush.
     *
     * @return void
     */
    private function __adviseWebRestart()
    {
        $this->out('<warning>' . __('Restart PHP-FPM or Apache now (systemctl restart php8.x-fpm, or apache2 with mod_php). The web server keeps its own copy of the table list in memory (APCu), which a command line run cannot clear; until the restart, pages can fail with a missing table error.') . '</warning>');
    }

    /**
     * Stop unless this process runs as the user the web server does.
     *
     * A command that writes to the database also writes cache files and, through
     * a data migration, whatever else a model touches. Doing that as root or as
     * a developer leaves files the web server cannot read behind, and the
     * instance breaks some time later for reasons that no longer point here.
     *
     * @return void
     */
    private function __assertOsUserMayWrite()
    {
        $whoami = ProcessTool::whoami();
        $allowed = ['httpd', 'www-data', 'apache', 'wwwrun', 'travis', 'www'];
        if (in_array($whoami, $allowed, true) || $whoami === Configure::read('MISP.osuser')) {
            return;
        }
        $this->error(
            'This OS user is not allowed to run this command.',
            'Run it under `www-data` or `httpd` or `apache` or `wwwrun` or set MISP.osuser in the configuration.' . PHP_EOL . 'You tried to run this command as: ' . $whoami
        );
    }

    /**
     * Report the migrations against the ledger: applied, failed, pending, and
     * anything the ledger remembers that is no longer on disk.
     *
     * @return void
     */
    public function migrationStatus()
    {
        $manager = $this->__migrationManager();
        $onDisk = $manager->migrations();
        $ledger = $manager->ledger();
        ksort($ledger);

        $applied = [];
        $failed = [];
        $deferred = [];
        $orphaned = [];
        foreach ($ledger as $id => $row) {
            $status = isset($row['status']) ? $row['status'] : null;
            if (!isset($onDisk[$id])) {
                $orphaned[$id] = $row;
            } elseif ($status === MigrationManager::STATUS_FAILED) {
                $failed[$id] = $row;
            } elseif ($status === MigrationManager::STATUS_DEFERRED) {
                $deferred[$id] = $row;
            } else {
                $applied[$id] = $row;
            }
        }
        // pending() is everything on disk the ledger does not call applied, so
        // it holds the failed and deferred ones too - a retry, not a decision.
        $untried = array_diff_key($manager->pending(), $failed, $deferred);

        if (!empty($this->params['json'])) {
            $this->__outMigrationStatusJson($manager, $onDisk, $applied, $failed, $deferred, $untried, $orphaned);
            return;
        }

        if (empty($onDisk) && empty($ledger)) {
            $this->out(__('No migrations in %s, and nothing recorded in the ledger.', $manager->directory()));
            return;
        }

        $width = 0;
        foreach (array_merge(array_keys($ledger), array_keys($onDisk)) as $id) {
            $width = max($width, strlen($id));
        }

        $this->out('# ' . __('Database migrations'));
        $this->__outMigrationGroup(__('Applied (%s)', count($applied)), array_keys($applied), $ledger, $onDisk, $width);
        $this->__outMigrationGroup(
            __('Failed (%s) - retried before anything else on the next run', count($failed)),
            array_keys($failed),
            $ledger,
            $onDisk,
            $width
        );
        $this->__outMigrationGroup(
            __('Deferred (%s) - waiting for what the reason names; `Admin runUpdates` tries again', count($deferred)),
            array_keys($deferred),
            $ledger,
            $onDisk,
            $width
        );
        $this->__outMigrationGroup(__('Pending (%s)', count($untried)), array_keys($untried), $ledger, $onDisk, $width);
        $this->__outMigrationGroup(
            __('Recorded but no longer on disk (%s)', count($orphaned)),
            array_keys($orphaned),
            $ledger,
            $onDisk,
            $width
        );

        if (empty($untried) && empty($failed) && empty($deferred)) {
            $this->out();
            $this->out('<info>' . __('Everything on disk has been applied.') . '</info>');
        }
    }

    /**
     * One titled block of migrationStatus's report. Silent when the group is
     * empty, so a healthy instance prints three lines rather than four headings.
     *
     * @param string $title
     * @param array $ids
     * @param array $ledger id => ledger row
     * @param array $onDisk id => AbstractMigration
     * @param int $width Widest id, so the columns line up across every group.
     * @return void
     */
    private function __outMigrationGroup($title, array $ids, array $ledger, array $onDisk, $width)
    {
        if (empty($ids)) {
            return;
        }
        $this->out();
        $this->out($title . ':');
        foreach ($ids as $id) {
            $row = isset($ledger[$id]) ? $ledger[$id] : [];
            $line = '  ' . str_pad($id, $width);
            if (!empty($row['applied_at'])) {
                $line .= '  ' . $row['applied_at'];
            }
            if (isset($row['duration_ms'])) {
                $line .= '  ' . str_pad((int)$row['duration_ms'] . ' ms', 9, ' ', STR_PAD_LEFT);
            }
            if (!isset($onDisk[$id]) && !empty($row['status'])) {
                $line .= '  ' . $row['status'];
            }
            $this->out(rtrim($line));
            $description = isset($onDisk[$id]) ? trim((string)$onDisk[$id]->description) : '';
            if ($description !== '') {
                $this->out('    ' . $description);
            }
            if (!empty($row['error'])) {
                $style = isset($row['status']) && $row['status'] === MigrationManager::STATUS_DEFERRED ? 'warning' : 'error';
                $this->out(sprintf('    <%s>%s</%s>', $style, $row['error'], $style));
            }
        }
    }

    /**
     * migrationStatus's report as JSON.
     *
     * Exists for one job in particular: a regenerated install baseline already
     * contains the effects of every migration applied when it was dumped, so it
     * has to ship a matching schema_migrations row for each of them. Without
     * that a fresh install re-applies them all - wasteful for schema work, which
     * guards itself, and a double-seed bug for anything done in afterUp().
     * `.applied[].id` is the list to embed.
     *
     * @param MigrationManager $manager
     * @param array $onDisk id => AbstractMigration
     * @param array $applied id => ledger row
     * @param array $failed id => ledger row
     * @param array $deferred id => ledger row
     * @param array $untried id => requiresLogout
     * @param array $orphaned id => ledger row, for migrations no longer on disk
     * @return void
     */
    private function __outMigrationStatusJson(
        MigrationManager $manager,
        array $onDisk,
        array $applied,
        array $failed,
        array $deferred,
        array $untried,
        array $orphaned
    ) {
        $describe = function (array $rows) use ($onDisk) {
            $out = [];
            foreach ($rows as $id => $row) {
                $entry = ['id' => $id];
                foreach (['applied_at', 'status', 'error'] as $field) {
                    if (isset($row[$field])) {
                        $entry[$field] = $row[$field];
                    }
                }
                if (isset($row['duration_ms'])) {
                    $entry['duration_ms'] = (int)$row['duration_ms'];
                }
                if (isset($onDisk[$id])) {
                    $entry['description'] = (string)$onDisk[$id]->description;
                }
                $out[] = $entry;
            }
            return $out;
        };

        $pending = [];
        foreach ($untried as $id => $requiresLogout) {
            $pending[] = [
                'id' => $id,
                'description' => isset($onDisk[$id]) ? (string)$onDisk[$id]->description : '',
                'requires_logout' => (bool)$requiresLogout,
            ];
        }

        $this->out(JsonTool::encode([
            'directory' => $manager->directory(),
            'applied' => $describe($applied),
            'failed' => $describe($failed),
            'deferred' => $describe($deferred),
            'pending' => $pending,
            'orphaned' => $describe($orphaned),
        ], true));
    }

    /**
     * Apply pending migrations, or render what they would do.
     *
     * @return void
     */
    public function migrationApply()
    {
        $manager = $this->__migrationManager();
        $id = isset($this->params['id']) ? trim((string)$this->params['id']) : '';
        if ($id !== '') {
            if (!AbstractMigration::isMigrationId($id)) {
                $this->error(
                    __('"%s" is not a migration id.', $id),
                    __('An id is YYYYMMDD_HHMMSS followed by a slug, which is the migration\'s file name without the Migration_ prefix.')
                );
            }
            if (!$manager->has($id)) {
                $this->error(
                    __('No migration carries the id "%s".', $id),
                    __('Expected %s.php in %s. `Admin migrationStatus` lists what is there.', AbstractMigration::classNameFromId($id), $manager->directory())
                );
            }
        }

        if (!empty($this->params['dry-run'])) {
            $this->__migrationDryRun($manager, $id);
            return;
        }
        $this->__assertOsUserMayWrite();
        $refusal = $manager->refusal($id === '' ? null : array($id));
        if ($refusal !== null) {
            $this->error($refusal);
        }
        $manager->setReporter(array($this, 'reportMigration'));

        if ($id !== '') {
            if (in_array($id, $manager->applied(), true)) {
                $this->out(__('%s has already been applied - nothing to do.', $id));
                return;
            }
            $this->out(__('Applying %s.', $id));
            $results = [$id => $manager->apply($id)];
        } else {
            $pending = $manager->pending();
            if (empty($pending)) {
                $this->out(__('No pending migrations.'));
                return;
            }
            $this->out(__n(
                'Applying %s pending migration:',
                'Applying %s pending migrations, in order:',
                count($pending),
                count($pending)
            ));
            foreach (array_keys($pending) as $each) {
                $this->out('  ' . $each);
            }
            $this->out();
            $results = $manager->applyPending();
        }

        // apply() records the timing and the error text in the ledger, so read
        // the outcome back rather than keeping a second account of it here.
        $ledger = $manager->ledger();
        $failures = 0;
        foreach ($results as $migrationId => $success) {
            $row = isset($ledger[$migrationId]) ? $ledger[$migrationId] : [];
            if ($success) {
                foreach ($manager->notes($migrationId) as $note) {
                    $this->out('  ' . $note);
                }
                continue;
            }
            if (!isset($row['status']) || $row['status'] !== MigrationManager::STATUS_DEFERRED) {
                $failures++;
            }
        }

        // applyPending() stops at the first failure and leaves the rest untried,
        // which is the contract - say so rather than letting them look skipped.
        if ($id === '') {
            $untried = array_diff_key($manager->pending(), $results);
            if (!empty($untried)) {
                $this->out(__('Not attempted: %s', implode(', ', array_keys($untried))));
            }
        }

        // Whatever runs next must not describe a table from before this ran.
        $manager->inspector()->flushSchemaCacheFiles();
        // A failed migration may have landed part of its DDL too.
        $this->Server->queueCleanDB();
        if (in_array(true, $results, true)) {
            $this->__adviseWebRestart();
        }
        if ($failures > 0) {
            $this->error(
                __('The run stopped at a failed migration.'),
                __('Fix it and run this again - a failed migration is retried before the ones behind it.')
            );
        }
    }

    /**
     * The manager's reporter: a line at the start and at the end of each
     * migration, and what a long one expects to do, as the run goes.
     *
     * @param string $event
     * @param string $id
     * @param array $lines
     * @return void
     */
    public function reportMigration($event, $id, array $lines)
    {
        $indent = function (array $lines) {
            foreach ($lines as $line) {
                foreach (explode(PHP_EOL, $line) as $each) {
                    $this->out('  ' . $each);
                }
            }
        };
        if ($event === 'start') {
            $this->out(__('Applying %s', $id) . (empty($lines[0]) ? '' : ': ' . $lines[0]));
            return;
        }
        if ($event === 'forecast') {
            $indent($lines);
            return;
        }
        $duration = sprintf(' (%.1f s)', array_shift($lines) / 1000);
        $style = array('applied' => 'info', 'deferred' => 'warning', 'failed' => 'error');
        $label = $event === 'failed' ? __('FAILED') : __($event);
        $this->out('<' . $style[$event] . '>' . $label . '</' . $style[$event] . '> ' . $id . $duration);
        $indent($lines);
    }

    /**
     * Print what a migration would emit, on every engine, without touching the
     * database.
     *
     * Both flavours are always rendered, including the one this host cannot
     * connect to - that is the whole point, since a MySQL box is exactly where
     * an unexamined PostgreSQL rendering goes wrong.
     *
     * @param MigrationManager $manager
     * @param string $id Empty for every pending migration.
     * @return void
     */
    private function __migrationDryRun(MigrationManager $manager, $id)
    {
        $ids = $id === '' ? array_keys($manager->pending()) : [$id];
        if (empty($ids)) {
            $this->out(__('No pending migrations - nothing to render.'));
            return;
        }
        $live = AbstractGrammar::forDataSource($this->Server->getDataSource());
        $failures = 0;
        foreach ($ids as $each) {
            $migration = $manager->migration($each);
            $this->out('# ' . $each);
            $description = trim((string)$migration->description);
            if ($description !== '') {
                $this->out('  ' . $description);
            }
            foreach (AbstractGrammar::flavours() as $flavour) {
                $grammar = $flavour === $live->flavour() ? $live : AbstractGrammar::offline($flavour);
                $this->out();
                $this->out('## ' . $flavour . ($grammar === $live ? ' ' . __('(this instance)') : ''));
                try {
                    $statements = $manager->toSql($each, $grammar);
                } catch (Exception $e) {
                    $failures++;
                    $this->out('  <error>' . __('Cannot be rendered for %s: %s', $flavour, $e->getMessage()) . '</error>');
                    continue;
                }
                if (empty($statements)) {
                    $this->out('  ' . __('No schema changes.'));
                }
                foreach ($statements as $statement) {
                    $this->out('  ' . str_replace(PHP_EOL, PHP_EOL . '  ', $statement));
                }
                // Rendered as SQL comments so the whole block stays paste-able,
                // and because a hint sat next to the statements at the same
                // indent reads like one of them.
                foreach ($grammar->takeDroppedHints() as $hint) {
                    $this->out('  <warning>-- ' . $hint . '</warning>');
                }
            }
            // Read against this instance's schema, so the same for every engine.
            $skipped = $manager->lastSkipped();
            if (!empty($skipped)) {
                $this->out();
                $this->out('  <comment>' . __('Left out, because this database already has it:') . '</comment>');
                foreach ($skipped as $note) {
                    $this->out('  <comment>- ' . $note . '</comment>');
                }
            }
            $notes = $manager->notes($each);
            if (!empty($notes)) {
                $this->out();
                $this->out('  <comment>' . __('Notes on this database:') . '</comment>');
                foreach ($notes as $note) {
                    $this->out('  <comment>- ' . $note . '</comment>');
                }
            }
            if ($this->__hasDataStep($migration, 'beforeUp')) {
                $this->out();
                $this->out('  <comment>' . __('This migration also has a beforeUp() data step, run before any of the SQL above and described by none of it.') . '</comment>');
            } elseif ($migration instanceof TableMigration) {
                $this->out();
                $this->out('  <comment>' . __('Applied, this migration first checks the server, the disk and the rows, and defers on what the rebuild could not get past. A dry run reads no rows, so a latin1 column holding UTF-8 shows here as a plain conversion.') . '</comment>');
            }
            if ($this->__hasDataStep($migration, 'afterUp')) {
                $this->out();
                $this->out('  <comment>' . __('This migration also has an afterUp() data step, which no SQL above describes.') . '</comment>');
            }
            $this->out();
        }
        if ($failures > 0) {
            $this->error(__('%s rendering(s) failed.', $failures));
        }
    }

    /**
     * Does this migration do PHP data work on top of its DDL?
     *
     * Worth saying out loud in a dry run: the statements printed above are the
     * whole of a schema-only migration, and only half of a data one.
     *
     * @param AbstractMigration $migration
     * @param string $method 'beforeUp' or 'afterUp'
     * @return bool
     */
    private function __hasDataStep(AbstractMigration $migration, $method)
    {
        $declaring = (new ReflectionMethod($migration, $method))->getDeclaringClass();
        // TableMigration's own beforeUp() checks; it changes no data.
        return !in_array($declaring->getName(), array('AbstractMigration', 'TableMigration'), true);
    }

    /**
     * Scaffold a migration class from the stub.
     *
     * @return void
     */
    public function migrationCreate()
    {
        $slug = isset($this->args[0]) ? trim((string)$this->args[0]) : '';
        if ($slug === '') {
            $this->error(
                __('A slug is required.'),
                __('Usage: Console/cake Admin migrationCreate <slug>, for example `migrationCreate event_templates_exposed`.')
            );
        }
        if (!preg_match('/^[A-Za-z0-9_]+$/', $slug)) {
            $this->error(
                __('"%s" cannot be used as a slug.', $slug),
                __('Letters, digits and underscores only - the slug ends up inside a PHP class name.')
            );
        }

        $manager = $this->Server->getMigrationManager();
        $id = date('Ymd_His') . '_' . $slug;
        if (!AbstractMigration::isMigrationId($id)) {
            $this->error(__('The generated id "%s" is not a valid migration id.', $id));
        }
        $className = AbstractMigration::classNameFromId($id);
        $path = $manager->directory() . DS . $className . '.php';
        if (file_exists($path)) {
            $this->error(__('%s already exists.', $path));
        }

        // The description is written into a docblock and into a single-quoted
        // string literal, so it may not carry a line break or close either one.
        $description = isset($this->params['description']) ? trim((string)$this->params['description']) : '';
        $description = trim(str_replace(["\r", "\n", '*/'], ' ', $description));
        if ($description === '') {
            $description = __('TODO: one line on what this migration is for.');
        }

        $stub = FileAccessTool::readFromFile(APP . 'Lib' . DS . 'Migration' . DS . 'Migration.stub');
        FileAccessTool::writeToFile($path, str_replace(
            ['{{class}}', '{{id}}', '{{descriptionLiteral}}', '{{description}}'],
            [$className, $id, addcslashes($description, "\\'"), $description],
            $stub
        ));

        $this->out(__('Created %s', $path));
        $this->out(__('Render it, on every engine, without running it: Console/cake Admin migrationApply --dry-run --id %s', $id));
    }

    /**
     * The migration manager, with a discovery failure turned into a message
     * rather than a stack trace - a malformed file name is an authoring
     * mistake, and the exception already says exactly which file and why.
     *
     * @return MigrationManager
     */
    private function __migrationManager()
    {
        $manager = $this->Server->getMigrationManager();
        try {
            // Discovery is cached, so every later call is free.
            $manager->migrations();
        } catch (Exception $e) {
            $this->error(__('The migrations on disk could not be read.'), $e->getMessage());
        }
        return $manager;
    }

    public function runDBScript()
    {
        if (empty($this->args[0])) {
            $script = 'help';
        } else {
            $script = $this->args[0];
        }

        $aliasList = [];

        if (strtolower($script) === 'highperformance') {
            $this->out(__('The highPerformance indexes are now part of the schema: %s applies them.', 'Console/cake Admin runUpgrade'));
            return;
        }
        if (strtolower($script) === 'indexlogs') {
            $this->out(__('The log indexes are now part of the log tables\' 3.0 layout: %s applies it.', 'Console/cake LogTables upgrade'));
            return;
        }

        if (strtolower($script) === 'help') {
            $this->out('<info>' . __('Available scripts') . '</info>' . PHP_EOL);
            foreach ($aliasList as $alias => $data) {
                $this->out('<info>' . $alias . ':</info> <comment>' . $data['help'] . '</comment>' . PHP_EOL);
            }
            $this->out('Usage: ' . $this->Server->command_line_functions['console_admin_tasks']['data']['Run DB Script']);
            return;
        }

        if (isset($aliasList[$script])) {
            $scripts = $aliasList[$script]['scripts'];
            $count = count($scripts);
            foreach ($scripts as $i => $script) {
                $this->out('<info>' . sprintf('Executing script %s of %s: %s', $i + 1, $count, $script) . '</info>' . PHP_EOL);
                try {
                    $executed = $this->Server->updateDatabase($script);
                } catch (Exception $e) {
                    $this->out('<error>' . sprintf('Script %s of %s failed to execute. Skipping for now, check the audit logs for more.', $i + 1, $count) . '</error>' . PHP_EOL);
                    continue;
                }
                if ($executed) {
                    $this->out('<info>' . sprintf('Script %s of %s completed.', $i + 1, $count) . '</info>' . PHP_EOL);
                } else {
                    $this->out('<error>' . sprintf('Script %s of %s failed.', $i + 1, $count) . '</error>' . PHP_EOL);
                    $this->error(__('Invalid script'));
                }
            }
        } else {
            $this->error(__('Invalid script'));
        }
        $this->Server->updateDatabase($script);
    }

    public function redisReady()
    {
        try {
            $redis = RedisTool::init();
            for ($i = 0; $i < 10; $i++) {
                $pong = $redis->ping();
                if ($pong !== true) {
                    $this->out('Redis is still loading... ' . $pong);
                    sleep(1);
                } else {
                    break;
                }
            }
            if ($i === 9) {
                $this->out('Redis is still loading, but we will continue.');
            } else {
                $this->out('Successfully connected to Redis.');
            }
        } catch (Exception $e) {
            $this->error('Redis connection is not available', $e->getMessage());
        }
    }

    public function redisRepairSerialization()
    {
        App::uses('RedisSerializerRepairTool', 'Tools');
        $jobId = $this->args[0] ?? null;
        $dryRun = !empty($this->params['dry-run']);
        try {
            $repairTool = new RedisSerializerRepairTool(RedisTool::connect(), $dryRun);
            $lastPercent = -1;
            $stats = $repairTool->run(function ($checked, $total) use ($jobId, &$lastPercent) {
                $percent = $total ? min(99, intdiv(100 * $checked, $total)) : 0;
                if ($percent !== $lastPercent) {
                    $lastPercent = $percent;
                    $this->Job->saveProgress($jobId, __('%s of about %s keys checked.', $checked, $total), $percent);
                }
            });
        } catch (Exception $e) {
            $this->Job->saveStatus($jobId, false, __('Redis repair failed: %s', $e->getMessage()));
            $this->error(__('Redis repair failed.'), $e->getMessage());
        }
        if ($dryRun) {
            $message = __('%s keys checked, %s values in %s keys would be repaired.', $stats['checked'], $stats['values'], $stats['keys']);
        } else {
            $message = __('%s keys checked, %s values repaired in %s keys.', $stats['checked'], $stats['values'], $stats['keys']);
        }
        $this->Job->saveStatus($jobId, true, $message);
        $this->out($message);
    }

    public function clearBruteforce()
    {
        $conditions = array('Bruteforce.username !=' => '');
        if (!empty($this->args[0])) {
            $username = $this->Bruteforce->usernameKey($this->args[0]);
            $conditions = array('Bruteforce.username' => $username);
        }
        $result = $this->Bruteforce->deleteAll($conditions, false, false);
        $target = empty($this->args[0]) ? 'all users' : $this->args[0];
        if ($result) {
            echo 'Bruteforce entries for ' . $target . ' deleted.' . PHP_EOL;
        } else {
            echo 'Something went wrong, could not delete bruteforce entries for ' . $target . '.' . PHP_EOL;
        }
    }

    public function setDefaultRole()
    {
        if (empty($this->args[0]) || !is_numeric($this->args[0])) {
            $roles = $this->Role->find('list', array(
                'fields' => array('id', 'name')
            ));
            foreach ($roles as $k => $role) {
                $roles[$k] = $k . '. ' . $role;
            }
            $roles = implode(PHP_EOL, $roles);
            echo "Roles:\n" . $roles . $this->separator();
            $this->error('Usage: ' . $this->Server->command_line_functions['console_admin_tasks']['data']['Set default role']);
        } else {
            $role = $this->Role->find('first', array(
                'recursive' => -1,
                'conditions' => array('Role.id' => $this->args[0])
            ));
            if (!empty($role)) {
                $result = $this->AdminSetting->changeSetting('default_role', $role['Role']['id']);
                echo 'Default Role updated to ' . escapeshellcmd($role['Role']['name']) . PHP_EOL;
            } else {
                echo 'Something went wrong, invalid Role.' . PHP_EOL;
            }
        }
    }

    private function separator()
    {
        return PHP_EOL . '---------------------------------------------------------------' . PHP_EOL;
    }

    public function recoverSinceLastSuccessfulUpdate()
    {
        $this->loadModel('Log');
        $logs = $this->Log->find('all', array(
            'conditions' => array(
                'action' => 'update_database',
                'title LIKE ' => array(
                    'Successfully executed the SQL query for %',
                    'Issues executing the SQL query for %'
                )
            ),
            'order' => 'id DESC'
        ));
        $last_db_num = -1;
        foreach ($logs as $i => $log) {
            preg_match_all('/.* the SQL query for (\d+)/', $log['Log']['title'], $matches);
            if (!empty($matches[1])) {
                $last_db_num = $matches[1][0];
                break;
            }
        }
        if ($last_db_num > 0) {
            echo __('Last DB num which was successfully executed: ') . h($last_db_num) . PHP_EOL;
            // replay all update from that point.
            $this->loadModel('AdminSetting');
            $db_version = $this->AdminSetting->find('first', array('conditions' => array('setting' => 'db_version')));
            if (!empty($db_version)) {
                $db_version['AdminSetting']['value'] = $last_db_num;
                $this->AdminSetting->save($db_version);
                $this->Server->runUpdates(true);
            } else {
                echo __('Something went wrong. Could not find the existing db version') . PHP_EOL;
            }
        } else {
            echo __('DB was never successfully updated or we are on a fresh install') . PHP_EOL;
        }
    }

    public function cleanCaches()
    {
        echo 'Cleaning caches...' . PHP_EOL;
        $this->Server->cleanCacheFiles();
        echo '...caches lost in time, like tears in rain.' . PHP_EOL;
    }

    public function resetSyncAuthkeys()
    {
        if (empty($this->args[0])) {
            $this->error(
                'MISP mass sync authkey reset command line tool',
                sprintf(__('Usage: %sConsole/cake Admin resetSyncAuthkeys [user_id]'), APP)
            );
        } else {
            $userId = $this->args[0];
            $user = $this->User->getAuthUser($userId);
            if (empty($user)) {
                echo __('Invalid user.') . "\n\n";
            }
            if (!$user['Role']['perm_site_admin']) {
                echo __('User has to be a site admin.') . "\n\n";
            }
            if (!empty($this->args[1])) {
                $jobId = $this->args[1];
            } else {
                $jobId = false;
            }
            $this->User->resetAllSyncAuthKeys($user, $jobId);
        }
    }

    public function purgeFeedEvents()
    {
        if (
            (empty($this->args[0]) || !is_numeric($this->args[0])) ||
            (empty($this->args[1]) || !is_numeric($this->args[1]))
        ) {
            $this->error('Usage: ' . $this->Server->command_line_functions['console_admin_tasks']['data']['Purge feed events']);
        } else {
            $user_id = $this->args[0];
            $feed_id = $this->args[1];
            $result = $this->Feed->cleanupFeedEvents($user_id, $feed_id);
            if (is_string($result)) {
                echo __("\nError: %s\n", $result);
            } else {
                echo __("%s events purged.\n", $result);
            }
        }
    }

    /**
     * Empty the Value Intelligence's enrichment run store, or age it out.
     *
     * `value_enrichment_runs` keeps what a module last said about a
     * value so the tab can show it rather than ask again
     * (prd/analyst-profile/13-auto-run.md §4.4). It sweeps itself on
     * one write in two hundred, which is enough to bound it and is
     * not a way to get rid of it now — this is.
     *
     *   cake Admin purgeValueEnrichment        # everything
     *   cake Admin purgeValueEnrichment 30     # older than 30 days
     *
     * With no argument this discards answers that are still inside
     * their reuse window, so the next visit re-asks the modules. That
     * is the point of the command and worth knowing before running it
     * on an instance that pays per query.
     *
     * @return void
     */
    public function purgeValueEnrichment()
    {
        $store = ClassRegistry::init('ValueEnrichmentRun');
        if (empty($this->args[0])) {
            echo __("%s stored enrichment runs purged.\n",
                $store->purgeAll());
            return;
        }
        if (!is_numeric($this->args[0]) || (int)$this->args[0] < 1) {
            die('Usage: cake Admin purgeValueEnrichment [days]'
                . PHP_EOL);
        }
        echo __("%s stored enrichment runs purged.\n",
            $store->purgeOlderThan((int)$this->args[0]));
    }

    /**
     * Render an install baseline from a reference database.
     *
     * The reference is a MySQL database a fresh install plus the frozen legacy
     * corpus produced - what CI builds from INSTALL/MYSQL.sql and runUpdates -
     * and it may sit beside the working database on the same server. The
     * connected datasource is only the reader; the engine rendered for is
     * whatever --engine asks, always through an offline grammar.
     *
     * @return void
     */
    public function dumpInstallBaseline()
    {
        App::uses('BaselineGenerator', 'Migration');

        $engine = isset($this->params['engine']) ? (string)$this->params['engine'] : '';
        if (!in_array($engine, BaselineGenerator::engines(), true)) {
            $this->error(
                __('"%s" is not an engine this can render for.', $engine),
                __('Use --engine %s.', implode(' or --engine ', BaselineGenerator::engines()))
            );
        }

        $db = $this->Server->getDataSource();
        try {
            $generator = new BaselineGenerator(
                $db,
                empty($this->params['database']) ? null : (string)$this->params['database']
            );
        } catch (InvalidArgumentException $e) {
            $this->error(__('The reference cannot be read through this connection.'), $e->getMessage());
        }

        $version = $generator->databaseVersion();
        if ($version === null) {
            $this->error(
                __('The reference database "%s" has no db_version.', $generator->database()),
                __('Point --database at a clean MISP install, or check that the connected user can read it.')
            );
        }
        if ($version !== AppModel::DB_CHANGES_FREEZE) {
            $this->error(
                __('The reference database "%s" is at db_version %s, not %s.', $generator->database(), $version, AppModel::DB_CHANGES_FREEZE),
                __('A baseline is generated at the frozen version and nowhere else: below it the legacy corpus still has work to do, and above it cannot exist.')
            );
        }

        try {
            $grammar = BaselineGenerator::grammar($engine);
            $schema = $generator->readSchema();
            $seeds = $generator->readSeedRows($schema);
            $rendered = $generator->render($grammar, $schema, $seeds, $version);
        } catch (Exception $e) {
            $this->error(__('The baseline could not be rendered.'), $e->getMessage());
        }

        foreach ($rendered['notes'] as $note) {
            $this->err('-- ' . $note);
        }
        $this->err(__n(
            '-- %s table rendered for %s from %s; %s note.',
            '-- %s tables rendered for %s from %s; %s notes.',
            count($schema),
            count($schema),
            $engine,
            $generator->database(),
            count($rendered['notes'])
        ));

        if (!empty($this->params['output'])) {
            FileAccessTool::writeToFile((string)$this->params['output'], $rendered['sql']);
            $this->err(__('-- Written to %s', $this->params['output']));
            return;
        }
        $this->out($rendered['sql'], 0);
    }

    public function dumpSchemaTargets()
    {
        App::uses('BaselineGenerator', 'Migration');
        App::uses('MigrationManager', 'Migration');
        App::uses('SchemaTargetGenerator', 'Migration');

        $directory = rtrim((string)$this->params['output'], DS);
        if (!is_dir($directory) || !is_writable($directory)) {
            $this->error(__('%s is not a writable directory.', $directory));
        }
        try {
            $reader = new BaselineGenerator(
                $this->Server->getDataSource(),
                empty($this->params['database']) ? null : (string)$this->params['database']
            );
        } catch (InvalidArgumentException $e) {
            $this->error(__('The reference cannot be read through this connection.'), $e->getMessage());
        }

        $version = $reader->databaseVersion();
        if ($version !== AppModel::DB_CHANGES_FREEZE) {
            $this->error(__(
                'The reference database "%s" is at db_version %s, not %s.',
                $reader->database(),
                $version === null ? 'none' : $version,
                AppModel::DB_CHANGES_FREEZE
            ));
        }
        $manager = new MigrationManager($this->AdminSetting);
        $missing = array_diff($manager->ids(), $reader->appliedMigrations());
        if (!empty($missing)) {
            $this->error(
                __('The reference database "%s" has not applied every migration.', $reader->database()),
                __('Missing: %s', implode(', ', $missing))
            );
        }

        $generator = new SchemaTargetGenerator();
        try {
            $targets = $generator->generate($reader->readSchema());
        } catch (Exception $e) {
            $this->error(__('No targets were written.'), $e->getMessage());
        }

        FileAccessTool::writeToFile($directory . DS . 'targets.php', SchemaTargetGenerator::exportAll($targets));
        FileAccessTool::writeToFile(
            $directory . DS . 'targets.notes',
            $generator->report($targets, $reader->database() . ' (' . $this->Server->getDataSource()->getVersion() . ')')
        );
        foreach ($generator->warnings() as $warning) {
            $this->err('-- ' . $warning);
        }
        $this->out(__(
            '%s targets from %s, %s warnings, written to %s.',
            count($targets),
            $reader->database(),
            count($generator->warnings()),
            $directory
        ));
    }

    /**
     * The round trip that makes a generated baseline trustworthy: load it
     * somewhere, read that back through the driver, diff against the
     * reference. Exits non-zero on any finding.
     *
     * @return void
     */
    public function verifyInstallBaseline()
    {
        App::uses('BaselineGenerator', 'Migration');
        App::uses('SchemaInspector', 'Migration');

        $connection = isset($this->params['connection']) ? (string)$this->params['connection'] : '';
        try {
            $loaded = ConnectionManager::getDataSource($connection);
        } catch (Exception $e) {
            $this->error(__('No usable connection "%s" in app/Config/database.php.', $connection), $e->getMessage());
        }
        try {
            $generator = new BaselineGenerator(
                $this->Server->getDataSource(),
                empty($this->params['database']) ? null : (string)$this->params['database']
            );
            $schema = $generator->readSchema();
            $findings = $generator->compare(new SchemaInspector($loaded), $schema, $generator->readDatabaseDefaults());
        } catch (Exception $e) {
            $this->error(__('The comparison could not be run.'), $e->getMessage());
        }

        foreach ($findings as $finding) {
            $this->out('  ' . $finding);
        }
        $this->out(__n(
            '%s table compared between "%s" and the reference "%s": %s finding.',
            '%s tables compared between "%s" and the reference "%s": %s findings.',
            count($schema),
            count($schema),
            $connection,
            $generator->database(),
            count($findings)
        ));
        if (!empty($findings)) {
            $this->error(__('The loaded baseline does not match the reference.'));
        }
    }

    public function dumpCurrentDatabaseSchema()
    {
        $dbActualSchema = $this->Server->getActualDBSchema();
        $dbVersion = $this->AdminSetting->getSetting('db_version');
        if (!empty($dbVersion) && !empty($dbActualSchema['schema'])) {
            $data = [
                'schema' => $dbActualSchema['schema'],
                'indexes' => $dbActualSchema['indexes'],
                'db_version' => $dbVersion,
            ];
            FileAccessTool::writeToFile(ROOT . DS . 'db_schema.json', JsonTool::encode($data, true));
            $this->out(__("> Database schema dumped on disk"));
        } else {
            $this->error(__('Something went wrong.'), __('Could not find the existing db version or fetch the current database schema.'));
        }
    }

    public function dumpDescribeTypes()
    {
        $data = $this->MispAttribute->describeTypes();
        $data = ['result' => $data];
        FileAccessTool::writeToFile(ROOT . DS . 'describeTypes.json', JsonTool::encode($data, true));
        $this->out(__("> describeTypes.json dumped to disk"));
    }

    public function updateAsnCountryMap()
    {
        $script = APP . 'files' . DS . 'scripts' . DS . 'generate_asn_country_map.py';
        try {
            $output = ProcessTool::execute([ProcessTool::pythonBin(), $script]);
            $this->out(__('> %s', trim($output)));
        } catch (Exception $e) {
            $this->err(__('> Could not regenerate asn-country.json: %s', $e->getMessage()));
            $this->err(__('> The shipped asn-country.json may be stale. Ensure the python maxminddb package is installed and GeoOpen-Country-ASN.mmdb is present.'));
        }
    }

    public function preRelease()
    {
        $this->out(__("Dumping database schema to disk"));
        $this->dumpCurrentDatabaseSchema();
        $this->out(__("Dumping describeTypes.json to disk"));
        $this->dumpDescribeTypes();
        $this->out(__("Regenerating asn-country.json from the GeoOpen-Country-ASN mmdb"));
        $this->updateAsnCountryMap();
    }

    /**
     * @deprecated Use UserShell instead
     */
    public function UserIP()
    {
        $this->deprecated('cake user user_ips [user_id]');

        if (empty($this->args[0])) {
            $this->error('Usage: ' . $this->Server->command_line_functions['console_admin_tasks']['data']['Get IPs for user ID']);
        }

        $user_id = trim($this->args[0]);
        $results = $this->User->userIP($user_id);
        $ips = implode(PHP_EOL, $results['ips']);
        echo sprintf(
            '%s==============================%sUser #%s: %s%s==============================%s%s%s==============================%s',
            PHP_EOL,
            PHP_EOL,
            $results['User']['id'],
            $results['User']['email'],
            PHP_EOL,
            PHP_EOL,
            $ips,
            PHP_EOL,
            PHP_EOL
        );
    }

    /**
     * @deprecated Use UserShell instead
     */
    public function IPUser()
    {
        $this->deprecated('cake user ip_user [ip]');

        if (empty($this->args[0])) {
            $this->error('Usage: ' . $this->Server->command_line_functions['console_admin_tasks']['data']['Get user ID for user IP']);
        }

        $ip = trim($this->args[0]);
        $results = $this->User->IPuser($ip);
        echo sprintf(
            '%s==============================%sIP: %s%s==============================%sUser #%s: %s%s==============================%s',
            PHP_EOL,
            PHP_EOL,
            $results['ip'],
            PHP_EOL,
            PHP_EOL,
            $results['User']['id'],
            $results['User']['email'],
            PHP_EOL,
            PHP_EOL
        );
    }

    public function scanAttachment()
    {
        $input = $this->args[0];
        $attributeId = $this->args[1] ?? null;
        $jobId = $this->args[2] ?? null;

        $this->loadModel('AttachmentScan');
        $result = $this->AttachmentScan->scan($input, $attributeId, $jobId);
        if ($result === false) {
            echo 'Job failed' . PHP_EOL;
        } else {
            echo $result . PHP_EOL;
        }
    }

    public function cleanExcludedCorrelations()
    {
        $jobId = $this->args[0];
        $this->CorrelationExclusion = ClassRegistry::init('CorrelationExclusion');
        $this->CorrelationExclusion->clean($jobId);
        $this->Job->id = $jobId;
        $this->Job->saveField('progress', 100);
        $this->Job->saveField('message', 'Job done.');
        $this->Job->saveField('status', 4);
    }

    public function removeOrphanedCorrelations()
    {
        $count = $this->Server->removeOrphanedCorrelations();
        $this->out(__('%s orphaned correlation removed', $count));
    }

    public function valueDictionaryStats()
    {
        $jobId = $this->args[0] ?? null;
        $tool = new ValueDictionaryStatsTool($this->MispAttribute);
        try {
            $state = $tool->snapshot(!empty($this->params['full']));
        } catch (Exception $e) {
            if ($jobId) {
                $this->Job->saveStatus($jobId, false, $e->getMessage());
            }
            throw $e;
        }
        $message = __('%s distinct values counted.', number_format($state['total']));
        if ($jobId) {
            $this->Job->saveStatus($jobId, true, $message);
        }
        $this->out($message);
    }

    public function optimiseTables()
    {
        $dataSource = $this->Server->getDataSource();
        $tables = $dataSource->listSources();

        /** @var ProgressShellHelper $progress */
        $progress = $this->helper('progress');
        $progress->init([
            'total' => count($tables),
            'width' => 50,
        ]);

        $dialect = $this->Server->getSqlDialect();
        foreach ($tables as $table) {
            $dataSource->query($dialect->optimizeTable($table));
            $progress->increment();
            $progress->draw();
        }

        $this->out('Optimised.');
    }

    public function updatesDone()
    {
        $blocking = !empty($this->args[0]);
        $done = $this->AdminSetting->updatesDone($blocking);
        $this->out($done ? 'True' : 'False');
    }

    public function wipeDefaultClusters()
    {
        $this->loadModel('GalaxyCluster');
        $this->out('Dropping default galaxy clusters. This process might take some time...');
        $this->GalaxyCluster->wipe_default();
    }

    public function schemaDiagnostics()
    {
        $dbSchemaDiagnostics = $this->Server->dbSchemaDiagnostic();

        $line = ' db_version: ' . $dbSchemaDiagnostics['actual_db_version'];
        if ((int)$dbSchemaDiagnostics['actual_db_version'] < (int)$dbSchemaDiagnostics['expected_db_version']) {
            $line .= ' <warning>' . __('(legacy updates pending, up to %s)', $dbSchemaDiagnostics['expected_db_version']) . '</warning>';
        }
        $this->out('# Database');
        $this->out($line);
        $this->out();

        // db_version is frozen, so it no longer says whether schema work is
        // outstanding - the ledger does.
        $this->out('# Migrations');
        $this->out(' Applied: ' . $dbSchemaDiagnostics['migrations_applied']);
        $this->out(' Failed:  ' . $dbSchemaDiagnostics['migrations_failed']);
        $this->out(' Deferred: ' . $dbSchemaDiagnostics['migrations_deferred']);
        $this->out(' Pending: ' . $dbSchemaDiagnostics['migrations_pending']);
        foreach ($dbSchemaDiagnostics['migrations_pending_ids'] as $id) {
            $line = ' - ' . $id;
            if (in_array($id, $dbSchemaDiagnostics['migrations_failed_ids'], true)) {
                $line .= ' <error>' . __('(failed - retried before anything else on the next run)') . '</error>';
            } elseif (isset($dbSchemaDiagnostics['migrations_deferred_reasons'][$id])) {
                $line .= ' <warning>' . __('(deferred: %s)', $dbSchemaDiagnostics['migrations_deferred_reasons'][$id]) . '</warning>';
            }
            $this->out($line);
        }
        $this->out();

        if (!empty($dbSchemaDiagnostics['warnings'])) {
            $this->out('# Warnings');
            foreach ($dbSchemaDiagnostics['warnings'] as $warning) {
                $this->out(' - ' . $warning);
            }
            $this->out();
        }
    }

    public function live()
    {
        if (isset($this->args[0])) {
            if (!$this->__setLive($this->toBoolean($this->args[0]))) {
                $this->error('Could not save live status in Redis or PHP config file.');
            }
        } else {
            $this->out('Current status:');
            $this->out('PHP Config file: ' . (Configure::read('MISP.live') ? 'True' : 'False'));
            $newStatus = RedisTool::init()->get('misp:live');
            $this->out('Redis: ' . ($newStatus !== '0' ? 'True' : 'False'));
        }
    }

    /**
     * @param bool $newStatus
     * @return bool Whether Redis or the PHP config file took it.
     */
    private function __setLive($newStatus)
    {
        $overallSuccess = false;
        try {
            $redis = RedisTool::init();
            if ($newStatus) {
                $redis->del('misp:live');
                $this->out('Set live status to True in Redis.');
            } else {
                $redis->set('misp:live', '0');
                $this->out('Set live status to False in Redis.');
            }
            $overallSuccess = true;
        } catch (Exception $e) {
            $this->out('<warning>Redis is not reachable.</warning>');
        }

        $success = $this->Server->serverSettingsSaveValue('MISP.live', $newStatus);
        if ($success) {
            $this->out('Set live status in PHP config file.');
            $overallSuccess = true;
        } else {
            $this->out('<warning>Could not set MISP.live in PHP config file.</warning>');
        }

        if ($overallSuccess) {
            // Saving writes the file only; this process reads the setting too.
            Configure::write('MISP.live', (bool)$newStatus);
            $this->out($newStatus ? 'MISP is now live. Users can now log in.' : 'MISP is now disabled. Only site admins can log in.');
        }
        return $overallSuccess;
    }

    public function reencrypt()
    {
        $old = $this->params['old'] ?? null;
        $new = $this->params['new'] ?? null;

        if ($new !== null && strlen($new) < 32) {
            $this->error('New key must be at least 32 chars long.');
        }

        if ($old === null) {
            $old = Configure::read('Security.encryption_key');
        }

        if ($new === null) {
            // Generate random new key
            $new = rtrim(base64_encode(random_bytes(32)), "=");
        }

        $this->Server->getDataSource()->begin();

        try {
            /** @var SystemSetting $systemSetting */
            $systemSetting = ClassRegistry::init('SystemSetting');
            $systemSetting->reencrypt($old, $new);

            $this->Server->reencryptAuthKeys($old, $new);

            /** @var Cerebrate $cerebrate */
            $cerebrate = ClassRegistry::init('Cerebrate');
            $cerebrate->reencryptAuthKeys($old, $new);

            /** @var UserSetting $userSetting */
            $userSetting = ClassRegistry::init('UserSetting');
            $userSetting->reencryptOidcRefreshTokens($old, $new);
            $userSetting->reencryptModuleApiKeys($old, $new);

            $result = $this->Server->serverSettingsSaveValue('Security.encryption_key', $new, true);

            $this->Server->getDataSource()->commit();

            if (!$result) {
                $this->error('Encrypt key was changed, but it is not possible to save key to config file', __('Please insert new key "%s" to config file manually.', $new));
            }
        } catch (Exception $e) {
            $this->Server->getDataSource()->rollback();
            throw $e;
        }

        $this->out(__('New encryption key "%s" saved into config file.', $new));
    }

    public function isEncryptionKeyValid()
    {
        $encryptionKey = $this->params['encryptionKey'] ?? null;
        if ($encryptionKey === null) {
            $encryptionKey = Configure::read('Security.encryption_key');
        }
        if (!$encryptionKey) {
            $this->error('No encryption key provided');
        }

        /** @var SystemSetting $systemSetting */
        $systemSetting = ClassRegistry::init('SystemSetting');

        try {
            $systemSetting->isEncryptionKeyValid($encryptionKey);
            $this->Server->isEncryptionKeyValid($encryptionKey);
        } catch (Exception $e) {
            $this->error($e->getMessage(), __('Probably provided encryption key is invalid'));
        }
    }

    public function redisMemoryUsage()
    {
        $redis = RedisTool::init();

        $output = [];

        list($count, $size) = RedisTool::sizeByPrefix($redis, 'misp:feed_cache:*');
        $output['feed_cache_count'] = $count;
        $output['feed_cache_size'] = $size;

        // Size of different feeds
        $feedIds = $this->Feed->find('column', [
            'fields' => ['id'],
        ]);

        $redis->pipeline();
        foreach ($feedIds as $feedId) {
            $redis->rawCommand("memory", "usage", 'misp:feed_cache:' . $feedId);
        }
        $feedSizes = $redis->exec();

        foreach ($feedIds as $k => $feedId) {
            if ($feedSizes[$k]) {
                $output['feed_cache_size_' . $feedId] = $feedSizes[$k];
            }
        }

        list($count, $size) = RedisTool::sizeByPrefix($redis, 'misp:server_cache:*');
        $output['server_cache_count'] = $count;
        $output['server_cache_size'] = $size;

        // Size of different server
        $serverIds = $this->Server->find('column', [
            'fields' => ['id'],
        ]);

        $redis->pipeline();
        foreach ($serverIds as $serverId) {
            $redis->rawCommand("memory", "usage", 'misp:server_cache:' . $serverId);
        }
        $serverSizes = $redis->exec();

        foreach ($serverIds as $k => $serverId) {
            if ($serverSizes[$k]) {
                $output['server_cache_size_' . $serverId] = $serverSizes[$k];
            }
        }

        list($count, $size) = RedisTool::sizeByPrefix($redis, 'misp:wlc:*');
        $output['warninglist_cache_count'] = $count;
        $output['warninglist_cache_size'] = $size;

        list($count, $size) = RedisTool::sizeByPrefix($redis, 'misp:warninglist_entries_cache:*');
        $output['warninglist_entries_count'] = $count;
        $output['warninglist_entries_size'] = $size;

        list($count, $size) = RedisTool::sizeByPrefix($redis, 'misp:top_correlation');
        $output['top_correlation_count'] = $count;
        $output['top_correlation_size'] = $size;

        list($count, $size) = RedisTool::sizeByPrefix($redis, 'misp:correlation_exclusions');
        $output['correlation_exclusions_count'] = $count;
        $output['correlation_exclusions_size'] = $size;

        list($count, $size) = RedisTool::sizeByPrefix($redis, 'misp:event_lock:*');
        $output['event_lock_count'] = $count;
        $output['event_lock_size'] = $size;

        list($count, $size) = RedisTool::sizeByPrefix($redis, 'misp:user_ip:*');
        $output['user_ip_count'] = $count;
        $output['user_ip_size'] = $size;

        list($count, $size) = RedisTool::sizeByPrefix($redis, 'misp:ip_user:*');
        $output['user_ip_count'] += $count;
        $output['user_ip_size'] += $size;

        list($count, $size) = RedisTool::sizeByPrefix($redis, 'misp:authkey_usage:*');
        $output['authkey_usage_count'] = $count;
        $output['authkey_usage_size'] = $size;

        $this->out($this->json($output));
    }

    public function securityAudit()
    {
        // Start session to initialize ini setting for session cookies
        CakeSession::start();
        CakeSession::destroy();

        $formatFindings = function (array $findings) {
            $value = '';
            foreach ($findings as $finding) {
                if ($finding[0] === 'error') {
                    $value .= '<error>Error:</error>';
                } else if ($finding[0] === 'warning') {
                    $value .= '<warning>Warning:</warning>';
                } else if ($finding[0] === 'hint') {
                    continue; // Ignore hints
                }

                $value .= ' ' . $finding[1] . PHP_EOL;
            }
            return $value;
        };

        App::uses('SecurityAudit', 'Tools');
        $securityAudit = (new SecurityAudit())->run($this->Server, true);
        foreach ($securityAudit as $field => $findings) {
            $value = $formatFindings($findings);
            if (!empty($value)) {
                $this->out($field);
                $this->out('==============================');
                $this->out($value);
            }
        }
    }

    public function securityAuditTls()
    {
        App::uses('SecurityAudit', 'Tools');
        $securityAudit = (new SecurityAudit())->tlsConnections();
        foreach ($securityAudit as $type => $details) {
            $result = $details['success'] ? 'True' : 'False';
            if (isset($details['expected']) && $details['expected'] !== $details['success']) {
                $result = "<error>$result</error>";
            }
            $this->out("$type: $result");
        }
    }

    public function configLint()
    {
        $serverSettings = $this->Server->serverSettingsRead();
        foreach ($serverSettings as $setting) {
            if (!isset($setting['error'])) {
                continue;
            }
            if ($setting['errorMessage'] === 'Value not set.') {
                continue; // Skip not set values.
            }
            $this->out($setting['setting'] . ': ' . $setting['errorMessage']);
        }
    }

    public function executeSGBlueprint()
    {
        $id = false;
        $target = 'all';
        if (!empty($this->args[0])) {
            $target = trim($this->args[0]);
        }
        if (!is_numeric($target) && !in_array($target, ['all', 'attached', 'detached'])) {
            $this->error(__('Invalid target. Either pass a blueprint ID or one of the following filters: all, attached, detached.'));
        }
        $conditions = [];
        if (is_numeric($target)) {
            $conditions['SharingGroupBlueprint']['id'] = $target;
        } else if ($target === 'attached') {
            $conditions['SharingGroupBlueprint']['sharing_group_id >'] = 0;
        } else if ($target === 'detached') {
            $conditions['SharingGroupBlueprint']['sharing_group_id'] = 0;
        }
        $sharingGroupBlueprints = $this->SharingGroupBlueprint->find('all', ['conditions' => $conditions, 'recursive' => 0]);
        if (empty($sharingGroupBlueprints)) {
            $this->error(__('No valid blueprints found.'));
        }
        $stats = $this->SharingGroupBlueprint->execute($sharingGroupBlueprints);
        $message = __(
            'Done, %s sharing group blueprint(s) matched. Sharing group changes: Created: %s. Updated: %s. Failed to create: %s.',
            count($sharingGroupBlueprints),
            $stats['created'],
            $stats['changed'],
            $stats['failed']
        );
        $this->out($message);
    }

    public function truncateTable()
    {
        if (!isset($this->args[0])) {
            $this->error('Usage: ' . $this->Server->command_line_functions['console_admin_tasks']['data']['Truncate correlation table']);
        }
        $userId = $this->args[0];
        if ($userId) {
            $user = $this->User->getAuthUser($userId);
        } else {
            $user = [
                'id' => 0,
                'email' => 'SYSTEM',
                'Organisation' => [
                    'name' => 'SYSTEM'
                ]
            ];
        }
        if (empty($this->args[1])) {
            $this->error('Usage: ' . $this->Server->command_line_functions['console_admin_tasks']['data']['Truncate correlation table']);
        }
        if (!empty($this->args[2])) {
            $jobId = $this->args[2];
        }
        $table = trim($this->args[1]);
        $this->Correlation->truncate($user, $table);
        if ($jobId) {
            $this->Job->id = $jobId;
            $this->Job->saveField('progress', 100);
            $this->Job->saveField('date_modified', date("Y-m-d H:i:s"));
            $this->Job->saveField('message', __('Database truncated: ' . $table));
        }
    }

    public function createZmqConfig()
    {
        $this->Server->getPubSubTool()->createConfigFile();
        $this->err("Config file created in " . PubSubTool::SCRIPTS_TMP);
    }
}

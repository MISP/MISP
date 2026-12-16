<?php
App::uses('SqlPortabilityException', 'Model/Datasource/Database');

/**
 * In debug mode, refuses an ORM statement that runs on MySQL and fails on
 * PostgreSQL. Used by MysqlExtended and PostgresObserverExtended; with debug
 * off it costs one Configure::read() per statement.
 *
 * Class 1, unquoted alias: PostgreSQL folds an unquoted name to lower case,
 * so `Event.published` no longer matches the "Event" Cake declares. Only SQL
 * Cake passes on as written is scanned; string conditions, GROUP BY and
 * ORDER BY keys are quoted by Cake on both engines.
 * - The select list is checked in fields(), as written: MySQL's fields()
 *   quotes it differently from Postgres::fields(), in both directions.
 * - Fields handed straight to buildStatement() are not checked: such a
 *   subquery is usually embedded in a condition string, which Cake re-quotes.
 *   Used as a derived table it is not re-quoted, and the outer statement
 *   scans it.
 */
trait SqlPortabilityCheckTrait
{
    /**
     * @return bool
     */
    protected function portabilityCheckEnabled()
    {
        return Configure::read('debug') > 0;
    }

    /**
     * Called first in fields().
     *
     * @param Model $Model
     * @param array|string $fields The field list as written
     * @return void
     * @throws SqlPortabilityException
     */
    protected function checkFieldsPortability(Model $Model, $fields)
    {
        if (empty($fields) || !$this->portabilityCheckEnabled()) {
            return;
        }
        $unquoted = self::fieldsPostgresLeavesUnquoted($Model, $fields);
        foreach ($unquoted as list($written, $received)) {
            self::checkUnquotedAliases($received, $written, $Model);
        }
    }

    /**
     * Called first in buildStatement().
     *
     * @param array $query
     * @param Model $Model
     * @return void
     * @throws SqlPortabilityException
     */
    protected function checkStatementPortability(array $query, Model $Model)
    {
        if (!$this->portabilityCheckEnabled()) {
            return;
        }
        foreach (self::rawFragments($query) as $sql) {
            self::checkUnquotedAliases($sql, $sql, $Model);
        }
    }

    /**
     * The fields Postgres::fields() does not quote whole, each as
     * [as written, as PostgreSQL receives it]. It quotes a plain name, and
     * in anything else only a parenthesised name list: FUNC(Alias.col),
     * FUNC(DISTINCT Alias.col). When the list opens with COUNT(*) it quotes
     * nothing at all.
     *
     * @param Model $Model
     * @param array|string $fields
     * @return array
     */
    private static function fieldsPostgresLeavesUnquoted(Model $Model, $fields)
    {
        if (!is_array($fields)) {
            $fields = CakeText::tokenize($fields);
        }
        $list = [];
        foreach (array_filter($fields) as $field) {
            if (self::isExpression($field)) {
                $field = $field->value;
            }
            if (is_string($field) && !$Model->isVirtualField($field)) {
                $list[] = $field;
            }
        }
        if (empty($list)) {
            return [];
        }
        $quotesNothing = (bool)preg_match('/^\s*COUNT\(\*/', $list[0]);
        $quoteNameList = function ($match) {
            // Postgres::_quoteFunctionField()'s constant test, as Cake has it.
            $constant = preg_match('/^\d+|NULL|FALSE|TRUE$/i', $match[1]);
            return $constant ? $match[0] : '(q)';
        };
        $unquoted = [];
        foreach ($list as $field) {
            if ($quotesNothing) {
                $unquoted[] = [$field, $field];
            } elseif (
                preg_match('/^.+\(.*\)/', $field)
                || preg_match('/\s+AS\s+/', $field)
            ) {
                $unquoted[] = [$field, preg_replace_callback(
                    '/\(([\s.\w]+)\)/',
                    $quoteNameList,
                    $field
                )];
            }
        }
        return $unquoted;
    }

    /**
     * SQL that reaches the engine as written: expression objects, and raw
     * subqueries given as the main or a join table, or as a whole join.
     *
     * @param array $query
     * @return array
     */
    private static function rawFragments(array $query)
    {
        $fragments = [];
        if (self::isRawTable($query['table'] ?? null)) {
            $fragments[] = $query['table'];
        }
        foreach ((array)($query['joins'] ?? []) as $join) {
            if (is_string($join)) {
                $fragments[] = $join;
            } elseif (is_array($join)) {
                if (self::isRawTable($join['table'] ?? null)) {
                    $fragments[] = $join['table'];
                }
                $conditions = $join['conditions'] ?? null;
                self::collectExpressions($conditions, $fragments);
            }
        }
        foreach (['conditions', 'having', 'order'] as $key) {
            self::collectExpressions($query[$key] ?? null, $fragments);
        }
        return $fragments;
    }

    /**
     * DboSource::buildJoinStatement()'s test: a table string opening with a
     * parenthesis is used as written.
     *
     * @param mixed $table
     * @return bool
     */
    private static function isRawTable($table)
    {
        return is_string($table) && strpos($table, '(') === 0;
    }

    /**
     * A $db->expression(), whose SQL Cake passes on as written.
     *
     * @param mixed $value
     * @return bool
     */
    private static function isExpression($value)
    {
        return is_object($value)
            && isset($value->type)
            && $value->type === 'expression';
    }

    /**
     * @param mixed $value
     * @param array $fragments
     * @return void
     */
    private static function collectExpressions($value, array &$fragments)
    {
        if (self::isExpression($value)) {
            $fragments[] = (string)$value->value;
        } elseif (is_array($value)) {
            foreach ($value as $item) {
                self::collectExpressions($item, $fragments);
            }
        }
    }

    /**
     * Class 1. Only a name with an upper-case letter changes when folded,
     * and one the fragment declares bare itself (`FROM tags AS Tag`) folds
     * alike at both ends.
     *
     * @param string $sql As PostgreSQL receives it
     * @param string $fragment As written, for the message
     * @param Model $Model
     * @return void
     * @throws SqlPortabilityException
     */
    private static function checkUnquotedAliases($sql, $fragment, Model $Model)
    {
        $sql = self::maskQuoted($sql);
        $qualifier = '/(?<![\w.$@:])([A-Za-z_]\w*)\.(?=[A-Za-z_])/';
        if (!preg_match_all($qualifier, $sql, $refs)) {
            return;
        }
        $name = '([A-Za-z_]\w*)';
        preg_match_all('/\bAS\s+' . $name . '/i', $sql, $as);
        $table = '/\b(?:FROM|JOIN)\s+[\w.]+\s+';
        preg_match_all($table . $name . '/i', $sql, $bare);
        $declared = array_merge($as[1], $bare[1]);
        $declared = array_flip(array_map('strtolower', $declared));
        foreach ($refs[1] as $alias) {
            $folded = strtolower($alias);
            if ($alias !== $folded && !isset($declared[$folded])) {
                throw SqlPortabilityException::unquotedAlias(
                    $alias,
                    $fragment,
                    $Model->alias
                );
            }
        }
    }

    /**
     * String literals and comments blanked, quoted identifiers replaced by a
     * bare lower-case one; backticks count as quotes, as $db->name() writes
     * them on MySQL.
     *
     * @param string $sql
     * @return string
     */
    private static function maskQuoted($sql)
    {
        $quoted = '/\'(?:[^\'\\\\]|\\\\.|\'\')*\''
            . '|"(?:[^"]|"")*"|`(?:[^`]|``)*`|\/\*.*?\*\//s';
        return preg_replace_callback($quoted, function ($match) {
            return in_array($match[0][0], ["'", '/'], true) ? ' ? ' : 'q';
        }, $sql);
    }
}

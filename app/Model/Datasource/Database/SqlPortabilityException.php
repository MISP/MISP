<?php

/**
 * An ORM statement that runs on one database engine and fails on the other,
 * found by SqlPortabilityCheckTrait in debug mode.
 */
class SqlPortabilityException extends RuntimeException
{
    const UNQUOTED_ALIAS = 1;

    /** @var int One of the class constants */
    public $portabilityClass;

    /** @var string The SQL as the developer wrote it */
    public $fragment;

    /** @var string The model the statement was built for */
    public $modelAlias;

    /**
     * @param int $portabilityClass
     * @param string $fragment
     * @param string $modelAlias
     * @param string $explanation What fails, where, and how to fix it.
     */
    public function __construct(
        $portabilityClass,
        $fragment,
        $modelAlias,
        $explanation
    ) {
        $this->portabilityClass = $portabilityClass;
        $this->fragment = $fragment;
        $this->modelAlias = $modelAlias;
        parent::__construct(sprintf(
            'SQL portability check, class %d, in a %s query: %s Fragment: %s',
            $portabilityClass,
            $modelAlias,
            $explanation,
            $fragment
        ));
    }

    /**
     * @param string $alias
     * @param string $fragment
     * @param string $modelAlias
     * @return self
     */
    public static function unquotedAlias($alias, $fragment, $modelAlias)
    {
        return new self(self::UNQUOTED_ALIAS, $fragment, $modelAlias, sprintf(
            'PostgreSQL receives the alias %s unquoted and folds it to %s,'
            . ' which does not match the quoted alias Cake declares.'
            . ' Quote the reference with $db->name(\'%s.column\'), or write'
            . ' it as a bare FUNCTION(%s.column), which Cake quotes.',
            $alias,
            strtolower($alias),
            $alias,
            $alias
        ));
    }
}

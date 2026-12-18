<?php

/** Hold external notifications while a caller's database transaction is open. */
final class AfterCommitTool
{
    /** @var Closure[]|null */
    private static $callbacks;

    /**
     * @param DboSource $db
     * @return mixed The operation's result, once committed
     */
    public static function transaction($db, callable $operation)
    {
        // A savepoint can succeed while the outer transaction is still open.
        if (self::isDeferring() || $db->getConnection()->inTransaction() || !$db->begin()) {
            throw new RuntimeException('Could not start a transaction for deferred notifications.');
        }

        self::$callbacks = [];
        try {
            $result = $operation();
            if (!$db->commit()) {
                throw new RuntimeException('Could not commit the transaction for deferred notifications.');
            }
            $callbacks = self::$callbacks;
        } catch (Throwable $e) {
            $db->rollback();
            throw $e;
        } finally {
            self::$callbacks = null;
        }

        foreach ($callbacks as $callback) {
            try {
                $callback();
            } catch (Throwable $e) {
                // The data is already committed. Log the notification failure and continue dispatching.
                CakeLog::error('Post-commit notification failed: ' . $e->getMessage());
            }
        }
        return $result;
    }

    public static function isDeferring(): bool
    {
        return self::$callbacks !== null;
    }

    /** Return true when the callback was queued. */
    public static function defer(Closure $callback): bool
    {
        if (!self::isDeferring()) {
            return false;
        }
        self::$callbacks[] = $callback;
        return true;
    }
}

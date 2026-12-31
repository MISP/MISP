<?php

/**
 * The retention setting contract is independent of the database model.
 */
final class AuditLogRetentionPolicy
{
    const SETTING = 'MISP.audit_log_retention_days';
    const MAX_DAYS = 1825;

    /**
     * Validate the original value without coercion: truncating a decimal or
     * converting a boolean could silently enable a destructive retention policy.
     * Zero disables retention; positive values are calendar days (maximum 1825).
     */
    public static function parseDays($value): int
    {
        if (is_string($value) && preg_match('/\A(?:0|[1-9][0-9]*)\z/', $value)) {
            $value = (int)$value;
        }
        if (!is_int($value) || $value < 0 || $value > self::MAX_DAYS) {
            throw new InvalidArgumentException(sprintf('Retention must be an integer between 0 and %s days.', self::MAX_DAYS));
        }
        return $value;
    }
}

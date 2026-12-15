-- Reset ThreatWeave runtime data (manual testing helper).
--
-- Removes every row from all public tables EXCEPT "users", so the accounts and
-- the administrator seeded from .env stay intact between test runs.
--
-- Run from the repository root:
--   docker compose exec -T postgres psql -U threatweave -d threatweave \
--     < backend/tests/manual/reset_runtime_data.sql
--
-- Or inside an interactive psql / GUI client:
--   \i backend/tests/manual/reset_runtime_data.sql
--
-- Redis (dedup keys, ARQ queue, SSE channel) is intentionally NOT touched. For
-- a fully clean transient state during testing, also run:
--   docker compose exec -T redis redis-cli FLUSHDB
--
-- Safe to run repeatedly. TRUNCATE ... RESTART IDENTITY CASCADE clears the
-- tables in foreign-key order (reports -> investigations -> alerts) and does
-- not affect "users", which has no FK relationship with them.

DO $$
DECLARE
    target text;
BEGIN
    SELECT string_agg(format('%I', tablename), ', ')
      INTO target
      FROM pg_tables
     WHERE schemaname = 'public'
       AND tablename <> 'users';

    IF target IS NULL THEN
        RAISE NOTICE 'No runtime tables found to truncate.';
        RETURN;
    END IF;

    EXECUTE 'TRUNCATE ' || target || ' RESTART IDENTITY CASCADE';
    RAISE NOTICE 'Truncated runtime tables: %', target;
END $$;

-- Supports bounded session-fence captures by family without scanning the
-- complete session table. The existing (session_id, family_id) key remains
-- the access path for exact session reads and token joins.
ALTER TABLE unified_auth_session
    ADD KEY ix_unified_session_family_lookup (family_id, session_id);

# Database boundaries
`oa`, `ai`, `workflow` and `verification` follow DEL-10/12. No actual DDL/migrations yet. The 149 proposed tables are not silently generated. Separate DB identities, PostgreSQL RLS, migrations and transactions remain gated by real technical tests; no production connection.

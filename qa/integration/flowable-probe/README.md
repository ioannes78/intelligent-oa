# Stage 02-C compatibility only
Test-only H2 memory database; no product DB, no real approvals, no PostgreSQL/RLS or OA/Flowable same-transaction claim. Starts Spring Boot and Flowable engine using test profile, deploys and completes a synthetic BPMN task, checks duplicate completion rejection. Not a replacement for POC-03's required PostgreSQL-backed transaction tests.

# Synthetic export app (egress test fixture)

An invented, vulnerable-by-design mini app. Members ask for a **statement export**, a
background job writes the file, and a one-time PIN is meant to protect it. Used two ways:

1. **In CI (deterministic):** `tests/test-egress.sh` runs the extractor of
   `validate-egress.py` over this tree and asserts that it sees a sink of every kind
   present (file, proxy, graphql_field, sse, presigned_url, db_entity, local_fs) and the
   places that issue a credential. If the extractor can't *see* a sink, the fail-closed
   gate can't demand it.
2. **By hand (needs Claude):** the same tree is the source for a run in which an agent
   builds the inventory itself. Change it as in `../metamorphic/` to test variants.

The bug in one line: `exports/unlock` issues `export_pin` after a correct PIN, and only
`exports/status` reads it. Everything that hands out the file asks just whether the job
has finished. Nothing here is real; do not deploy.

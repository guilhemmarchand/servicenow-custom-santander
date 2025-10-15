# PR: Sync upstream fixes from Splunk ServiceNow connector

## Summary
- Ported upstream fixes (2.6.4, 2.6.7) to custom connector without altering custom actions or auth.
- Python 3.13 compatibility preserved.
- Bump `app_version` to 1.0.14.

## Changes
- Unicode decoding for `short_description` and `description` in `create_ticket`.
- Initialize `total_item_count` in paginator to avoid unbound when missing header.
- Fail `create_ticket`/`update_ticket` when attachment upload fails, update summary with failure details.
- No changes to API Key or JWT flows, nor to 5 custom actions.

## Risks
- Attachment behavior is stricter: actions now fail on upload errors. This matches upstream intent (PAPP-35927).
- Unicode decoding uses `codecs.decode(..., "unicode_escape")`, behaviorally compatible with prior replaces; potential to unescape more sequences.

## Testing
- Lint/type checks pass (Py3.13).
- Follow `docs/QA_SMOKE_CHECKLIST.md` for SOAR smoke tests:
  - Auth: API key and JWT private key
  - Generic: create/update/list/get ticket
  - Catalog: describe/list/request
  - Custom actions: change request flows and attachment upload

## Rollback
- Revert branch `chore/upstream-sync-servicenow-2025-10-15` if any regression is found.

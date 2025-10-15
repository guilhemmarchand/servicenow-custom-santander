# ServiceNow Connector - Upstream Sync Smoke Checklist

## Asset setups
- Create two assets pointing to the same SN instance:
  - Asset A: OAuth (username/password or client creds)
  - Asset B: API key
  - Asset C: OAuth + JWT private key (JWS grant)

## Generic actions
- Test Connectivity (all assets)
- List Tickets (with/without filter) – validate pagination and counts
- Get Ticket – by number and by sys_id
- Create Ticket – short/description with unicode escapes; then verify fields on SN
  - Attachments: provide 1 valid and 1 invalid Vault ID; expect action failure and summary vault_failure_details
- Update Ticket – PATCH and PUT (toggle overwrite) paths
  - Attachments same as above; expect action failure on upload error

## Service Catalog
- Describe Service Catalog – validate categories and items present
- Describe Catalog Item – validate variables array
- List Services – with catalog_sys_id/category/search_text
- Request Catalog Item – minimal and with variables

## Users
- Query Users – by sys_id, by user_name, and by query string

## On Poll
- Configure on_poll_table and filter; run poll-now and scheduled poll; validate last_time handling

## Custom actions (do not modify logic)
- now_attachment_upload – success and failure cases
- create_change_request – with and without template
- update_change_request – field updates
- get_change_request – by number and sys_id
- add_ci_to_change_request – happy path

## Regression points
- Fields param parsing: pass SOAR stringified dict with single quotes -> create/update should succeed
- Unicode decoding of short_description/description
- Paginator: large result sets; X-Total-Count present and absent
- Attachment failure behavior: create/update should fail, not partially succeed
- Auth precedence unchanged: JWT > API Key > OAuth > Basic

## Rollback
- Switch back to previous app version if any smoke fails


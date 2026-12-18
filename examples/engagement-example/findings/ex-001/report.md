# Viewer role can read project webhook secrets via /settings despite a 403 on /secrets

Fictional example report for the example engagement. It exists so that the evidence tools have a report
text to compare against.

## Summary
A user with the viewer role gets 403 on `GET /api/v1/projects/42/secrets` but receives the webhook secret
from `GET /api/v1/projects/42/settings`. Demonstrated impact: the viewer reads a credential the role must not see.

## Steps
1. As the viewer, request `/secrets` (evidence row 1): 403.
2. As the same viewer, request `/settings` (evidence row 2): 200, body contains the marker and the secret field.
3. Without authentication, request `/settings` (evidence row 3): 401.

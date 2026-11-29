# Anonymous Firebase access checks

The Service IDs inventory tab exposes an opt-in panel using extracted database URLs, bucket names and project identifiers. The operator supplies exact missing resources/paths and confirms authorization. No resource name is inferred from public Identity Toolkit configuration. No API keys, auth headers, user sessions or download tokens are sent.

Supported operations: Realtime Database GET at a selected path with shallow=true; Firebase Storage list with maxResults=1 and optional prefix; known object metadata GET without content download; Firestore GET of an exact known document in the default database. No collection enumeration, writes or recursive downloads occur. RTDB shallow responses can still contain primitive values or child names. The response is bounded to 16 KiB, timeout 15 seconds, redirects disabled. Original local evidence can contain sensitive metadata.

200 with an expected JSON shape demonstrates anonymous access to the selected operation, including empty locations. It does not establish sensitive data exposure or unintended access. 401/403 shows this operation was denied, not that all paths are protected. 404, parser/transport errors and truncated bodies cannot establish global safety. Storage metadata/list permissions do not prove file-content download permission. Write rules, other paths, other Firestore databases, App Check configuration and authenticated-user isolation remain untested.

Evidence includes endpoint/path, operation, UTC time, anonymous authentication mode, HTTP status and bounded raw response. Download JSON for retention. No real project requests are run by automated tests.

References: https://firebase.google.com/docs/reference/rest/database/ ; https://firebase.google.com/docs/storage/security ; https://firebase.google.com/docs/firestore/reference/rest/v1/projects.databases.documents/get

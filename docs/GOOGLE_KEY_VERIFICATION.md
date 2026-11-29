# Google key verification

The local inventory offers explicit selection of five read-only probes: Geocoding, Time Zone, public YouTube categories, Gemini model catalog, and public Firebase configuration. Each selected operation sends one request to its fixed Google endpoint with a 15-second timeout, no redirects, no app identity spoofing, and a 64 KiB response limit. Calls may consume quota or billing. No automatic scanning or retries occur.

Results preserve UTC time, key fingerprint, endpoint, non-secret parameters, HTTP status, provider status/error details, bounded response body and interpretation. The UI offers JSON download. Evidence remains in session state until downloaded; reruns of the page do not send requests.

A successful catalog/configuration operation does not prove private-data access or model-generation permission. Denial due to billing, disabled service, app/IP restrictions or permissions is not a global safety verdict. Network failures, malformed bodies and unsupported results are inconclusive. This catalog does not cover all Google APIs; authoritative application/API restrictions require owner access to Google Cloud key configuration.

References: https://developers.google.com/youtube/data/v3/docs/videoCategories/list ; https://ai.google.dev/api/models ; https://cloud.google.com/identity-platform/docs/reference/rest/v1/TopLevel/getProjects ; https://developers.google.com/maps/documentation/timezone/requests-timezone

## Other token providers

An additional local inventory panel supports GitHub tokens via GET /user, GitLab.com personal tokens via GET /personal_access_tokens/self, and Slack bot/user tokens via POST auth.test (identity-only). Each uses a fixed official HTTPS endpoint, authorization header, no redirects, one request, a 15-second timeout and 64 KiB response bound. No arbitrary target hosts or self-managed GitLab inference are supported. Generic passwords, JWTs, private keys, webhooks and unknown formats explicitly remain untested. A token prefix selects a compatible adapter, not proof of validity.

Authentication accepted, authentication rejected, operation denied and inconclusive are distinct results. Permission errors, rate limits, outages and malformed responses never imply safety. Evidence includes UTC time, credential fingerprint, method/endpoint, status, provider reason, raw bounded body, reported scopes and request ID where returned. Account metadata stays in the local session/download. No external provider probes run automatically in tests or scans.

Official references: https://docs.github.com/en/rest/users/users#get-the-authenticated-user ; https://docs.gitlab.com/api/personal_access_tokens/ ; https://docs.slack.dev/reference/methods/auth.test/

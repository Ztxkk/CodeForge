# REST API

The dashboard uses this API, and there is no other one. All addresses start with `/api/v1`. The complete
description is [`api/openapi.yaml`](../api/openapi.yaml). A running server delivers it as
`/api/v1/openapi.yaml`. A test makes sure that it lists exactly the routes that exist.

## Access

| Who | How |
|---|---|
| Browser | `POST /session` with name and password sets a cookie. It is only sent with https, unless the server runs with `--insecure-http`. |
| Build | `Authorization: Bearer cf_…` with a token of the project. It allows uploading reports for this project and nothing else. |
| Everybody | Results of public projects, rules and languages, and `POST /account` if registration is open |

Requests that change something are refused if they come from another site.

## Examples

```sh
server=https://codeforge.example.com/api/v1

curl $server/health
curl "$server/projects/shop/analyses/latest"
curl "$server/projects/shop/analyses/latest/findings?severity=critical,high&limit=50"
curl -OJ "$server/projects/shop/analyses/latest/report?format=sarif"
```

`latest` can be replaced by the number of an analysis.

## Errors

```json
{ "error": { "code": "not_found", "message": "This project does not exist" } }
```

A project that exists but is not visible to the caller is reported as not found.

| Status | Meaning |
|---:|---|
| 400, 422 | The request is wrong. The message says why. |
| 401 | Sign in first |
| 403 | Not allowed |
| 404 | Does not exist or is not visible |
| 409 | Exists already, or an analysis is running |
| 413 | A report or folder may have 64 MB, other requests 1 MB. Less for projects of members. |
| 429 | Too many requests (600 per minute), failed sign-ins (10 in 15 minutes per address), registrations (3 per day), uploads or analyses |

The code `blocked` with status 403 means that the account or IP address is blocked.

## Stability

The version in the path changes when a change would break existing clients. New fields may be added at any time.
Until version 1.0 of CodeForge, details can still change. The changelog mentions it.

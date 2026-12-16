# Bento Authorization Service

![Test Status](https://github.com/bento-platform/bento_lib/workflows/Test/badge.svg)
![Lint Status](https://github.com/bento-platform/bento_lib/workflows/Lint/badge.svg)
[![codecov](https://codecov.io/gh/bento-platform/bento_authorization_service/graph/badge.svg?token=WFv7hu6RXO)](https://codecov.io/gh/bento-platform/bento_authorization_service)

This is the repository for the permissions and authorization service for the Bento platform 
(`bento_authorization_service` or `bento_authz` for short). All Bento services that perform tasks requiring 
authorization **MUST** defer to this service for decisionmaking.




## Development

The authorization service is usually worked on inside a Bento context. For documentation on developing services within
Bento, see our main [document on development](https://github.com/bento-platform/bento/blob/main/docs/development.md).

To see interactive documentation while in development mode in a Bento context, go to, e.g.,
https://bentov2.local/api/authorization/docs.




## Testing

To run the tests locally with Docker (highly recommended), execute the provided test Bash script:

```bash
./test-docker.bash
```

This will spin up a containerized instance of Postgres, build a service image, and run the tests.
It will also determine coverage and generate an HTML coverage report, and run formatting/linting
checks using `ruff`.




## Deployment

The service can be deployed as a container. See 
[the container listing](https://github.com/bento-platform/bento_authorization_service/pkgs/container/bento_authorization_service)
for how this container can be pulled.

See the following example Docker Compose file:

```yaml
services:
  authorization:
    image: ghcr.io/bento-platform/bento_authorization_service:latest
    depends_on:
      - authorization-db
    environment:
      - DATABASE_URI=postgres://auth_user:auth_password@authorization-db:5432/auth_db
      - OPENID_CONFIG_URL=https://bentov2auth.local/realms/bentov2/.well-known/openid-configuration
    ports:
      - "80:5000"
  authorization-db:
    image: postgres:18
    environment:
      - POSTGRES_USER=auth_user
      - POSTGRES_PASSWORD=auth_password
      - POSTGRES_DB=auth_db
    expose:
      - 5432
    volumes:
      - $PWD/data:/var/lib/postgresql
```

For more environment variable configuration options see the `Config` object in
[config.py](./bento_authorization_service/config.py).


### Token validation

| Variable                 | Default          | Description                                                                                                          |
| ------------------------ | ---------------- | -------------------------------------------------------------------------------------------------------------------- |
| `OPENID_CONFIG_URL`      | (local Keycloak) | IdP OpenID configuration URL; its JWKS verifies token signatures.                                                    |
| `TOKEN_AUDIENCE`         | `account`        | Accepted audiences. A token is accepted if any of its `aud` values is listed.                                        |
| `TOKEN_CLIENT_ID_CLAIMS` | `azp;client_id`  | Claims to read the client ID from for `{"iss", "client"}` subjects, by priority. Allowed: `azp`, `client_id`, `aud`. |

Lists are separated by `;`, since some client IDs contain commas; quote them in shell scripts. Tokens without `exp`
are rejected.

#### IdPs which only put the client ID in `aud` (e.g., CILogon)

Example with one client for sign-ins and one for a script:

```
TOKEN_AUDIENCE=cilogon:/client_id/<sign-in client>;cilogon:/client_id/<script client>
TOKEN_CLIENT_ID_CLAIMS=azp;client_id;aud
```

`aud` is only used as the client ID if the token has a single audience and no `azp` or `client_id`. Group membership
expressions cannot match `aud`; use member lists for these clients.

> [!IMPORTANT]
> Use a separate client for each service identity, and only give `{"iss", "client"}` grants to those clients: a client
> grant applies to every token of that client, e.g., to every user who signs in through it.


### Policy engine and PCGL authorization

| Variable                      | Default         | Description                                                                                                                             |
| ----------------------------- | --------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `POLICY_ENGINE`               | `bento`         | `bento` (Bento grants only) or `pcgl` (Bento grants + PCGL authorization service, see below).                                           |
| `JWT_ACCESS_TOKENS`           | `true`          | Whether bearer tokens are JWTs to decode. If `false`, Bento grants treat requests as anonymous for now (OIDC userinfo endpoint is WIP). |
| `PCGL_AUTHZ_SERVICE_URL`      |                 | Base URL of the PCGL authorization service. Required if `POLICY_ENGINE=pcgl`.                                                           |
| `PCGL_SERVICE_ID`             |                 | Bento's service ID in the PCGL authorization service. Required if `POLICY_ENGINE=pcgl`.                                                 |
| `PCGL_SERVICE_SECRET`         |                 | Bento's service secret (UUID) in the PCGL authorization service. Required if `POLICY_ENGINE=pcgl`.                                      |
| `PCGL_SERVICE_TOKEN_LIFESPAN` | `1500`          | Seconds to cache the PCGL service token for.                                                                                            |
| `PCGL_AUTHZ_ACTION_ENDPOINT`  | `/export/study` | Action endpoint sent to PCGL `/allowed`; must match Bento's registration in the PCGL authorization service.                             |
| `PCGL_AUTHZ_ACTION_METHOD`    | `GET`           | Action method sent to PCGL `/allowed`.                                                                                                  |
| `PCGL_REQUEST_TIMEOUT`        | `10`            | Timeout, in seconds, for each request to the PCGL authorization service.                                                                |
| `BENTO_VALIDATE_SSL`          | `true`          | Whether to verify the PCGL authorization service's TLS certificate. Only disable for local development.                                 |

The service fails to start if `POLICY_ENGINE=pcgl` and a required PCGL setting is missing.

With `POLICY_ENGINE=pcgl`, the PCGL authorization service can only **add** the `download:metadata` permission, and
only on resources of the form `{"project": ..., "dataset": <PCGL study ID>, "data_type": "experiment"}` (the Bento
dataset ID is the PCGL study ID). Every other decision comes from Bento grants, and PCGL never removes a permission
granted by Bento. If the PCGL authorization service is unreachable or returns an error, it counts as "not allowed".
Users with a Bento `query:data` grant on the dataset already have `download:metadata` (`query:data` gives it), so
the PCGL authorization service is only consulted for users without it.


### Static Authorization Data Format

A file can be provided via the configuration environment variable `STATIC_AUTHZ_DATA_PATH` with the following format, 
for example:

```json
{
  "grants": [
    {
      "subject": {"everyone": true},
      "resource": {"everything": true},
      "expiry": null,
      "permissions": ["query:dataset_level_counts"]
    }
  ],
  "groups": [
    {
      "name": "My Group",
      "membership": {
        "members": [{"iss": "asdf", "sub": "hjkl"}]
      }
    }
  ]
}
```




## Usage and API

### All permissions endpoint

#### GET `/all_permissions/` - See all Bento permissions

```js
[
  {
    "id": "view:private_portal",
    "verb": "view",
    "noun": "private_portal",
    "min_level_required": "instance",
    "gives": []
  },
  {
    "id": "query:project_level_boolean",
    "verb": "query",
    "noun": "project_level_boolean",
    "min_level_required": "project",
    "gives": []
  },
  {
    "id": "query:dataset_level_boolean",
    "verb": "query",
    "noun": "dataset_level_boolean",
    "min_level_required": "dataset",
    "gives": []
  },
  {
    "id": "query:project_level_counts",
    "verb": "query",
    "noun": "project_level_counts",
    "min_level_required": "project",
    "gives": [
      "query:project_level_boolean"
    ]
  },
  // ...
]
```


### Policy evaluation endpoints

Bearer token `Authorization` headers should be forwarded alongside a request to the endpoints here.
The service will then use the token as the subject for the particular request. If no token is included,
the user will be treated as `{"anonymous": true}`.

#### `POST /policy/evaluate` - The main evaluation endpoint

Implementers MUST use either this or the scalar version of this endpoint when making *binary* authorization decisions, 
e.g., does User A have the `query:data` permission for Resource B.

Implementers SHOULD use this when making graceful-fallback policy decisions, via the matrix-based approach and 
additional logic in the implementers' own code, e.g.:

* "does User A have the `query:data` permission for Resource B"? 
* If not, "do they have the `query:dataset_level_counts` permission for Resource B?"
* *et cetera.*

##### Request example

###### Headers

```
Authorization: Bearer ...
```

###### Body (JSON)

```json
{
  "resources": [{"project": "project-1"}, {"project": "project-2"}, {"project": "project-3"}],
  "permissions": ["query:data", "query:dataset_level_counts"]
}
```

##### Response (JSON)

```json
{
  "result": [
    [false, true],
    [false, false],
    [true, true]
  ]
}
```

Here, `result` is a matrix of evaluation results, with rows being resources and columns being permissions.

In this case, the response can be interpreted as:

* For the provided bearer token:
  * They have the `query:dataset_level_counts` permission for `project-1`, but NOT `query:data`
  * They have none of the queried permissions for `project-2`
  * They have both of the queried permissions for `project-3`


#### `POST /policy/evaluate_one` - The evaluation endpoint for one resource and one 

Equivalent to the above endpoint, but with a request body that looks like:

```json
{
  "resource": {"project": "project-1"},
  "permission": "query:data"
}
```

... and a response that looks like:

```json
{
  "result": false
}
```

We added this endpoint to prevent slip-ups when checking just one permission, since if the implementer accidentally
checks the falsiness of a list, they'll accidentally grant access incorrectly, since the following holds:

```python
if [[False]]:
    print("this will print")
```

    
#### `POST /policy/permissions` - a secondary evaluation endpoint

This endpoint lists permissions that apply to a particular token/resource pair.

Implementers MAY use this for graceful-fallback policy decisions (although a multiple-requests approach to the above
`evaluate` endpoint is preferable, since it will log decisions made).

Implementers SHOULD use this endpoint when rendering a user interface in order to selectively disable/hide components
which the user does not have the permissions to use.

##### Request body example (JSON)

```json
{
  "resources": [{"everything": true}]
}
```

##### Response (JSON)

```json
{
  "result": [["query:data"]]
}
```

The `result` value is returned as a **list of lists of permissions**; one list of permissions for each resource queried.


### Group endpoints

* `GET /groups/`
* `POST /groups/`
* `GET /groups/<id>`
* `PUT /groups/<id>`
* `DELETE /groups/<id>`


### Grant endpoints

* `GET /grants/`
* `POST /grants/`
* `GET /grants/<id>`
* `DELETE /grants/<id>`

### "All permissions" endpoint

#### `GET /all_permissions/`: A simple list of all possible permissions inside the Bento authorization system:

```js
[
  {
    "id": "view:private_portal",
    "verb": "view",
    "noun": "private_portal",
    "min_level_required": "instance",
    "supports_data_type_narrowing": false,
    "gives": []
  },
  {
    "id": "query:project_level_boolean",
    "verb": "query",
    "noun": "project_level_boolean",
    "min_level_required": "project",
    "supports_data_type_narrowing": true,
    "gives": []
  },
  {
    "id": "query:dataset_level_boolean",
    "verb": "query",
    "noun": "dataset_level_boolean",
    "min_level_required": "dataset",
    "supports_data_type_narrowing": true,
    "gives": []
  },
  // ...
]
```

### Schema endpoints

These endpoints provide public URLs for JSON schemas associated with the service instance.

* `GET /schemas/token_data.json`: returns the JSON Schema representation of a minimal set of properties inside a bearer
  JWT.


### Resource permissions cascade

<img src="./docs/permissions_cascade.png" alt="Resource permissions cascade diagram" width="500" height="288" />



## Copyright &amp; License

&copy; McGill University 2023-2026.

The Bento authorization service is licensed under 
[the terms of the Lesser GNU General Public License, v3.0](./LICENSE).

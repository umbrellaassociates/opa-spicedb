Open Policy Agent with support for Authzed SpiceDB
---

This plugin adds support for querying and manipulating relations from [Authzed](https://authzed.com/) [SpiceDB](https://github.com/authzed/spicedb) via gRPC as custom builtin commands for [Open Policy Agent](https://www.openpolicyagent.org/).


<br />
<img src="doc/opa-spicedb-demo.gif" alt="topaz model visualization">


## Why use OPA?

[OPA (Open Policy Agent)](https://www.openpolicyagent.org/) decouples policy from code in a highly-performant and elegant way, which makes it perfect for use as an external PDP (Policy Decision Point) for applictions in your stack, implementing a Policy-Based Access Control scheme (PBAC).

## Why use Authzed SpiceDB?

[Authzed SpiceDB](https://authzed.com/spicedb) is an open source authorization system for Relationship-Based Access Control (ReBAC), originally inspired by [Google's Zanzibar paper](https://www.usenix.org/conference/atc19/presentation/pang) and one of the most advanced implementation of it.


## Policy 📃 + Relations 🧠 = 💪 fine-grained access control

PBAC and ReBAC are both strong models for fine-grained access control, while OPA and SpiceDB are award winning solutions and the best-of-breed products for their respective categories.

Combining PBAC and ReBAC results in a flexible and powerful authorizer that can effectively used to protect millions of objects.
<br />


## Supported methods and features

 - SpiceDB gRPC interface available in Rego
 - automatic schema-prefix removal

Currently implemented methods:
 - check_permission
 - lookup_resources
 - lookup_subjects
 - read_relationships
 - write_relationships
 - delete_relationships
 - read_schema


### Builtin rego functions for SpiceDB

#### Check permission:

```

spicedb.check_permission("resourceType", "resourceId", "permission", "subjectType", "subjectId")

## result:
{
  "lookedUpAt": "<token>",
  "result": true
}

```

#### Resource lookup

```
spicedb.lookup_resources("resourceType", "permission", "subjectType", "subjectId") 

## result:
{
  "lookedUpAt": "<token>",
  "permission": "<permission>",
  "resourceIds": [
    "<resourceId 1>",
    "<resourceId n>"
  ],
  "resourceType": "<resourceType>",
  "result": true,
  "subjectId": "<subjectId>",
  "subjectType": "<subjectType>"
}

```

#### Subject lookup

```
spicedb.lookup_subjects("<resourceType>", "<resourceId>", "<permission>", "<subjectType>")
## result:
{
  "lookedUpAt": "<token>",
  "permission": "<permission>",
  "resourceId": "<resourceId>",
  "resourceType": "<resourceType>",
  "result": true,
  "subjectIds": [
    "<subjectId 1>",
    "<subjectId n>"
  ],
  "subjectType": "<subjectType>"
}

```

#### Write, touch and delete relationships in a single request

```
write_relations := [
  {"resourceType": "<resourceType>", "resourceId": "<resourceId>", "relationship": "<relationship>", "subjectType": "<subjectType>", "subjectId": "<subjectId>"},
]

touch_relations := []
delete_relations := []

spicedb.write_relationships(write_relations, touch_relations, delete_relations)

## result:
{
  "result": true,
  "writtenAt": "<token>"
}

```

#### Perform read relationships request

```

spicedb.read_relationships("<resourceType>", "<optional-resourceId>", "<optional-permission>", "<optional-subjectType>", "<optional-subjectId>")

## result:
{
  "lookedUpAt": "<token>",
  "result": true,
  "relationships": [
    {
      "relationship": "<relation>",
      "resourceId": "<resourceId>",
      "resourceType": "<resourceType>",
      "subjectId": "<subjectId>",
      "subjectType": "<subjectType>"
    }
  ]
}


```

#### Perform delete relationships request

```
spicedb.delete_relationships("<resourceType>", "<optional-resourceId>", "<optional-permission>", "<optional-subjectType>", "<optional-subjectId>")

## result:
{
  "deletedAt": "<token>",
  "result": true
}

```

#### Perform read schema request

```
spicedb.read_schema()

## result:
{
  "read_at": {
    "token": "GgoKCENLcW9BZz09"
  },
  "schema_text": "definition user {}\n\ndefinition resource {....}"
}


```

# Build 🚀

Make sure you have Go 1.26 or newer installed (required by OPA 1.22).
With an older local Go (>= 1.21), `GOTOOLCHAIN=auto` downloads the toolchain pinned in `go.mod` automatically.

```
make build
```

Or building directly:

```
go build -o opa-spicedb .
```


# Demo ✨

> Start authzed demo environment

```
docker compose -f demo/docker-compose.yaml up -d
```

> Run Open Policy Agent with spicedb plugin enabled


```
./opa-spicedb run \
  --set plugins.spicedb.endpoint=localhost:50051 \
  --set plugins.spicedb.token=foobar \
  --set plugins.spicedb.insecure=true
```

> or use a configuration file

```
./opa-spicedb run -c demo/opa-config-demo.yaml

```


> Query relations against authzed
> See the [example ReBAC schema](./demo/schema-and-data.yaml) for reference.

```
> spicedb.check_permission("document","firstdoc", "view", "user","alice")
{
  "lookedUpAt": "GhUKEzE3MjYwOTIxNjAwMDAwMDAwMDA=",
  "result": true
}

> spicedb.check_permission("document","firstdoc", "edit", "user","bob")
{
  "lookedUpAt": "GhUKEzE3MjY2MTcxMzAwMDAwMDAwMDA=",
  "result": false
}
> exit

```

> Stop demo environment

```
docker compose -f demo/docker-compose.yaml down
```

### Run in docker

Find the docker images on [docker hub](https://hub.docker.com/r/umbrellaassociates/opa-spicedb/).

Pull the docker image:

``` 
docker pull umbrellaassociates/opa-spicedb:latest 
```

Images are built for `linux/amd64` and `linux/arm64` and carry SBOM and SLSA provenance attestations.

| Tag | Source |
|-----|--------|
| `latest`, `X.Y.Z`, `X.Y` | release tag `vX.Y.Z` |
| `edge` | latest commit on `main` |
| `sha-<commit>` | specific commit |

Images are signed keylessly with [Sigstore cosign](https://docs.sigstore.dev/). Verify a signature with:

```
cosign verify docker.io/umbrellaassociates/opa-spicedb:latest \
  --certificate-identity-regexp '^https://github.com/umbrellaassociates/opa-spicedb/.github/workflows/docker-publish.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

OPA configuration to connect to SpiceDB:

* plugins.spicedb.endpoint (endpoint address, eg. spicedb:50052)
* plugins.spicedb.token (authentication token, eg. secretToken)
* plugins.spicedb.insecure (disable gRPC security, eg. true)
* plugins.spicedb.schemaprefix (set a schema prefix, eg. prefix)


Run the extended OPA server and expose the server on the host.

SpiceDB endpoint is expected to be reachable under spicedb-host:50051

```
docker run -it --rm -p 8181:8181 umbrellaassociates/opa-spicedb:latest run --server --set 'decision_logs.console=true' --log-level=debug --set plugins.spicedb.endpoint=spicedb-host:50051 --set plugins.spicedb.token=foobar --set plugins.spicedb.insecure=true --addr :8181
```


## 🤝 Contributing

This project is a work in progress.
If something is broken or there's a feature that you want, feel free to check [issues page]() and if so inclined submit a PR!

Contributions, issues and feature requests are welcome.<br />

Here are some general guidelines:<br>

* File an issue first prior to submitting a PR!
* Ensure all exported items are properly commented
* If applicable, submit a test suite against your PR



## Show your support

Please ⭐️ this repository if this project helped you!


## Authors

👤 **Roland Baum**

- Github: [@tr33](https://github.com/tr33)

👤 **umbrella.associates**

- web: [www.umbrella.associates](https://www.umbrella.associates/)


## Credits

- [@thomasdarimont](https://github.com/thomasdarimont/)


## 📝 License

Copyright © 2025 [umbrella.associates](https://github.com/umbrellaassociates).<br />
This project is under [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) licensed.

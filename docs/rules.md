# Rule catalog (v0.1)

Default failure threshold is error. Rule IDs are stable within JSON schema v1; severities describe a heuristic, not an external compliance certification. CS001 indicates explicitly incomplete coverage (exit 2). CS000 is a sanitized input/analysis failure (exit 2).

| ID | Rule | Default severity |
|---|---|---|
| CS000 | Input could not be analyzed | error |
| CS001 | Incomplete explicit-file coverage | warning |
| CS101 | Privileged service | error |
| CS102 | Host namespace | warning |
| CS103 | Docker engine socket mount (RO does not restrict API access) | error |
| CS104 | Sensitive container target published beyond loopback | error |
| CS105 | Broad/sensitive host mount | warning; writable direct bind error |
| CS106 | Elevated capability/relaxed confinement | warning |
| CS107 | Image missing tag or using latest | warning |
| CS108 | Other non-loopback published port | info |
| CS201 | Host networking combined with ports | error |
| CS202 | Potential host port collision | warning |
| CS203 | Missing/disabled explicit healthcheck | info |
| CS204 | Suspicious healthcheck form | warning |
| CS205 | service_healthy target explicitly disables healthcheck | error |
| CS206 | service_healthy target may rely on image-defined check | info |
| CS207 | Startup ordering without readiness wait | info |
| CS208 | Required dependency absent from explicit file | error |
| CS209 | Declared dependency cycle | error |
| CS210 | No image/build in service without external declaration | error |
| CS211 | Optional dependency absent | info |

### Sources

- [Docker Compose trust model](https://docs.docker.com/compose/trust-model/)
- [Services attributes](https://docs.docker.com/reference/compose-file/services/)
- [Volume declarations](https://docs.docker.com/reference/compose-file/volumes/)
- [Dependency startup order](https://docs.docker.com/compose/how-tos/startup-order/)
- [Interpolation](https://docs.docker.com/reference/compose-file/interpolation/)
- [Profiles](https://docs.docker.com/compose/how-tos/profiles/)
- [Compose specification](https://github.com/compose-spec/compose-spec/blob/main/spec.md)

The scanner intentionally does not inspect inherited runtime configuration, credentials, firewall rules, image contents or any referenced file. It does not assert that a sensitive port is actually reachable. It records potential conflicts within or across services only when literal host ports overlap on the same protocol; wildcard addresses broaden potential overlap.

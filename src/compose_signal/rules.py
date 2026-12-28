"""Public rule catalog with authoritative documentation references."""
from dataclasses import dataclass

SERVICES = "https://docs.docker.com/reference/compose-file/services/"
TRUST = "https://docs.docker.com/compose/trust-model/"
STARTUP = "https://docs.docker.com/compose/how-tos/startup-order/"
PROFILES = "https://docs.docker.com/compose/how-tos/profiles/"
INTERPOLATION = "https://docs.docker.com/reference/compose-file/interpolation/"
VOLUMES = "https://docs.docker.com/reference/compose-file/volumes/"


@dataclass(frozen=True)
class Rule:
    severity: str
    title: str
    detail: str
    suggestion: str
    reference: str


RULES = {
    "CS001": Rule("warning", "Incomplete static coverage", "A field cannot be evaluated from this explicit file alone.", "Review the indicated field manually. Do not interpret this report as a complete deployment audit.", TRUST),
    "CS101": Rule("error", "Privileged service", "The service explicitly requests privileged mode, which grants extensive host access.", "Remove privileged mode unless required; grant only the capabilities and devices the service actually needs.", TRUST),
    "CS102": Rule("warning", "Shared host namespace", "The service explicitly shares a host namespace, weakening isolation.", "Prefer isolated namespaces and expose only the required connectivity or capabilities.", SERVICES),
    "CS103": Rule("error", "Docker engine socket mount", "A mount references a Docker engine socket. A read-only bind is not a read-only Docker API.", "Remove the socket mount; use a narrowly scoped, authenticated integration if control is essential.", TRUST),
    "CS104": Rule("error", "Sensitive port is not loopback-bound", "A published port targets a commonly sensitive service without an explicit loopback binding. Effective reachability depends on host and network settings.", "Bind to loopback or a deliberately protected interface, or remove the published port if only internal services need it.", SERVICES + "#ports"),
    "CS105": Rule("warning", "Sensitive host bind mount", "A mount includes a broad or sensitive host path.", "Mount only the narrow data directory needed, read-only where possible; review host access.", TRUST),
    "CS106": Rule("warning", "Elevated capability or relaxed confinement", "The service explicitly adds a high-impact capability, requests host access, or relaxes a confinement control.", "Remove unnecessary device access, capabilities or overrides; document the minimum privilege required.", SERVICES),
    "CS107": Rule("warning", "Mutable image reference", "The image has no explicit version tag or uses the latest tag. It can change without editing the Compose file.", "Use a maintained version tag, or an immutable reviewed digest where reproducibility matters.", SERVICES + "#image"),
    "CS108": Rule("info", "Non-loopback published port", "The port has no explicit loopback binding. It may be intentional; daemon and network settings determine the actual reachability.", "Confirm the expected network audience and host firewall; use loopback for private-only services.", SERVICES + "#ports"),
    "CS201": Rule("error", "Host networking and published ports", "Host networking is combined with a ports declaration. Compose documents that these are incompatible.", "Remove the ports mapping or use an isolated network instead of host networking.", SERVICES + "#ports"),
    "CS202": Rule("warning", "Potential host-port collision", "Two declared port mappings may request overlapping host ports on the same protocol and compatible addresses. Profiles and runtime allocation may change the outcome.", "Choose distinct host ports, addresses, or mutually exclusive deployment configurations.", SERVICES + "#ports"),
    "CS203": Rule("info", "No explicit Compose readiness check", "No Compose healthcheck test is declared; the image may provide one.", "Verify the image healthcheck or define a meaningful readiness check when startup or monitoring needs it.", SERVICES + "#healthcheck"),
    "CS204": Rule("warning", "Suspicious healthcheck form", "The healthcheck has an empty or suspicious command form; this is a heuristic, not an execution test.", "Use a nonempty CMD argument list or CMD-SHELL where shell syntax is required; test the check in an authorized sandbox.", SERVICES + "#healthcheck"),
    "CS205": Rule("error", "Healthy dependency explicitly disables healthcheck", "The dependency requires service_healthy, but the target explicitly disables its healthcheck.", "Enable a usable healthcheck on the target, or choose an appropriate dependency condition.", STARTUP),
    "CS206": Rule("info", "Healthy dependency relies on image behavior", "The dependency requests service_healthy but the target has no usable explicit Compose healthcheck established by this check. The image may supply one.", "Verify the target image healthcheck or explicitly declare one.", STARTUP),
    "CS207": Rule("info", "Startup dependency does not wait for readiness", "The declared dependency requests startup ordering rather than a healthy service.", "If the dependent service needs readiness, use a target healthcheck and service_healthy.", STARTUP),
    "CS208": Rule("error", "Required dependency not declared", "A required depends_on target is absent from the explicit document.", "Check the service name and any additional Compose files or profiles used at deployment.", SERVICES + "#depends_on"),
    "CS209": Rule("error", "Cyclic startup dependency", "The declared depends_on graph contains a cycle.", "Remove or redesign the cycle; use readiness checks and resilient startup logic rather than mutually dependent startup gates.", STARTUP),
    "CS210": Rule("error", "Service has no image or build", "This service declares neither an image nor a build configuration in the selected file.", "Declare the intended image or build configuration, or review the external definition providing it.", SERVICES),
    "CS211": Rule("info", "Optional dependency not declared", "An optional depends_on target is absent in the selected document.", "Confirm the application can operate without the optional service.", SERVICES + "#depends_on"),
}

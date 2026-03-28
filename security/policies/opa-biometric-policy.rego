package biometric.security

import future.keywords.in

# ============================================================
# OPA Rego Policy — Opus Shropshire Biometric Platform
# Enforces container security standards in biometric-platform namespace
# ============================================================

# Default deny
default allow = false

# ============================================================
# DENY: Containers running as root in biometric-platform namespace
# ============================================================
deny[msg] {
    input.request.kind.kind == "Pod"
    input.request.namespace == "biometric-platform"
    container := input.request.object.spec.containers[_]
    not container_runs_as_non_root(container, input.request.object.spec)
    msg := sprintf(
        "Container '%v' in namespace 'biometric-platform' must not run as root. Set securityContext.runAsNonRoot: true",
        [container.name]
    )
}

deny[msg] {
    input.request.kind.kind == "Pod"
    input.request.namespace == "biometric-platform"
    container := input.request.object.spec.containers[_]
    sc := object.get(container, "securityContext", {})
    run_as_user := object.get(sc, "runAsUser", 0)
    run_as_user == 0
    msg := sprintf(
        "Container '%v' in namespace 'biometric-platform' is running as UID 0 (root). Use a non-root UID.",
        [container.name]
    )
}

# Also check init containers
deny[msg] {
    input.request.kind.kind == "Pod"
    input.request.namespace == "biometric-platform"
    container := input.request.object.spec.initContainers[_]
    not container_runs_as_non_root(container, input.request.object.spec)
    msg := sprintf(
        "Init container '%v' in namespace 'biometric-platform' must not run as root.",
        [container.name]
    )
}

# ============================================================
# DENY: Privileged containers
# ============================================================
deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    sc := object.get(container, "securityContext", {})
    sc.privileged == true
    msg := sprintf(
        "Container '%v' must not run in privileged mode. Remove 'privileged: true' from securityContext.",
        [container.name]
    )
}

deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.initContainers[_]
    sc := object.get(container, "securityContext", {})
    sc.privileged == true
    msg := sprintf(
        "Init container '%v' must not run in privileged mode.",
        [container.name]
    )
}

# ============================================================
# DENY: Containers with dangerous capabilities
# ============================================================
dangerous_capabilities := {
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "ALL"
}

deny[msg] {
    input.request.kind.kind == "Pod"
    container := input.request.object.spec.containers[_]
    sc := object.get(container, "securityContext", {})
    capabilities := object.get(sc, "capabilities", {})
    added := object.get(capabilities, "add", [])
    cap := added[_]
    cap in dangerous_capabilities
    msg := sprintf(
        "Container '%v' adds dangerous capability '%v'. Remove from capabilities.add.",
        [container.name, cap]
    )
}

# ============================================================
# DENY: Images without a pinned digest in biometric-platform
# ============================================================
deny[msg] {
    input.request.kind.kind == "Pod"
    input.request.namespace == "biometric-platform"
    container := input.request.object.spec.containers[_]
    image := container.image
    not image_has_digest(image)
    not is_exempt_image(image)
    msg := sprintf(
        "Container '%v' uses image '%v' without a pinned digest (@sha256:...). Pin the image digest for reproducible deployments.",
        [container.name, image]
    )
}

# ============================================================
# DENY: Missing readOnlyRootFilesystem in biometric-platform
# ============================================================
deny[msg] {
    input.request.kind.kind == "Pod"
    input.request.namespace == "biometric-platform"
    container := input.request.object.spec.containers[_]
    sc := object.get(container, "securityContext", {})
    not sc.readOnlyRootFilesystem == true
    msg := sprintf(
        "Container '%v' in namespace 'biometric-platform' must use readOnlyRootFilesystem: true.",
        [container.name]
    )
}

# ============================================================
# DENY: allowPrivilegeEscalation not explicitly disabled
# ============================================================
deny[msg] {
    input.request.kind.kind == "Pod"
    input.request.namespace == "biometric-platform"
    container := input.request.object.spec.containers[_]
    sc := object.get(container, "securityContext", {})
    not sc.allowPrivilegeEscalation == false
    msg := sprintf(
        "Container '%v' must explicitly set allowPrivilegeEscalation: false.",
        [container.name]
    )
}

# ============================================================
# DENY: Missing resource limits in biometric-platform
# ============================================================
deny[msg] {
    input.request.kind.kind == "Pod"
    input.request.namespace == "biometric-platform"
    container := input.request.object.spec.containers[_]
    resources := object.get(container, "resources", {})
    limits := object.get(resources, "limits", {})
    not limits.memory
    msg := sprintf(
        "Container '%v' in namespace 'biometric-platform' must have a memory limit set.",
        [container.name]
    )
}

# ============================================================
# DENY: HostPath volumes in biometric-platform
# ============================================================
deny[msg] {
    input.request.kind.kind == "Pod"
    input.request.namespace == "biometric-platform"
    volume := input.request.object.spec.volumes[_]
    volume.hostPath
    msg := sprintf(
        "Pod in namespace 'biometric-platform' uses a hostPath volume '%v'. HostPath volumes are forbidden in this namespace.",
        [volume.name]
    )
}

# ============================================================
# DENY: HostNetwork/HostPID/HostIPC
# ============================================================
deny[msg] {
    input.request.kind.kind == "Pod"
    input.request.object.spec.hostNetwork == true
    msg := "Pod must not use hostNetwork: true"
}

deny[msg] {
    input.request.kind.kind == "Pod"
    input.request.object.spec.hostPID == true
    msg := "Pod must not use hostPID: true"
}

deny[msg] {
    input.request.kind.kind == "Pod"
    input.request.object.spec.hostIPC == true
    msg := "Pod must not use hostIPC: true"
}

# ============================================================
# Helper functions
# ============================================================

container_runs_as_non_root(container, pod_spec) {
    container.securityContext.runAsNonRoot == true
}

container_runs_as_non_root(container, pod_spec) {
    pod_spec.securityContext.runAsNonRoot == true
    not container.securityContext.runAsNonRoot == false
}

container_runs_as_non_root(container, pod_spec) {
    sc := object.get(container, "securityContext", {})
    run_as_user := object.get(sc, "runAsUser", -1)
    run_as_user > 0
}

image_has_digest(image) {
    contains(image, "@sha256:")
}

is_exempt_image(image) {
    # Exempt images from trusted internal registry with explicit tag
    startswith(image, "biometricregistry.azurecr.io/")
    contains(image, ":")
    not contains(image, ":latest")
}

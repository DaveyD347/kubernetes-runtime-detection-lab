const WRITE_VERBS = new Set(["create", "update", "patch"]);
const SECRET_READ_VERBS = new Set(["get", "list", "watch"]);

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function resourceName(event) {
  return event.objectRef?.resource?.toLowerCase() ?? "";
}

function isWrite(event) {
  return WRITE_VERBS.has(event.verb?.toLowerCase());
}

function containerSpecs(event) {
  const object = event.requestObject;
  if (!isObject(object)) return [];

  const podSpec = object.kind?.toLowerCase() === "pod"
    ? object.spec
    : object.spec?.template?.spec;
  if (!isObject(podSpec)) return [];

  return [
    ...(Array.isArray(podSpec.containers) ? podSpec.containers : []),
    ...(Array.isArray(podSpec.initContainers) ? podSpec.initContainers : [])
  ];
}

function isPrivilegedWorkload(event) {
  const spec = event.requestObject?.kind?.toLowerCase() === "pod"
    ? event.requestObject.spec
    : event.requestObject?.spec?.template?.spec;
  if (!isObject(spec)) return false;

  if (spec.hostPID === true || spec.hostNetwork === true || spec.hostIPC === true) {
    return true;
  }

  if ((spec.volumes ?? []).some((volume) => isObject(volume.hostPath))) {
    return true;
  }

  return containerSpecs(event).some((container) => {
    if (!isObject(container)) return false;
    if (container.securityContext?.privileged === true) return true;

    return (container.volumeMounts ?? []).some((mount) =>
      mount.mountPath === "/" && (spec.volumes ?? []).some((volume) =>
        isObject(volume.hostPath) && volume.name === mount.name
      )
    );
  });
}

function rulesFor(event) {
  const resource = resourceName(event);
  const subresource = event.objectRef?.subresource?.toLowerCase() ?? "";
  const name = event.objectRef?.name ?? event.requestObject?.metadata?.name ?? null;
  const rules = [];

  if (resource === "pods" && subresource === "exec" && event.verb === "create") {
    rules.push({
      id: "KRD001",
      title: "Interactive command requested in a pod",
      severity: "high",
      technique: { id: "T1609", name: "Container Administration Command" },
      reason: "A pods/exec API request can run commands inside a container."
    });
  }

  if (resource === "secrets" && SECRET_READ_VERBS.has(event.verb?.toLowerCase())) {
    rules.push({
      id: "KRD002",
      title: "Kubernetes Secret read or enumeration",
      severity: event.verb?.toLowerCase() === "get" ? "medium" : "high",
      technique: { id: "T1552.007", name: "Container API" },
      reason: "Secret API reads or enumeration can expose credentials."
    });
  }

  if (isWrite(event) && ["rolebindings", "clusterrolebindings"].includes(resource)) {
    rules.push({
      id: "KRD003",
      title: "Kubernetes RBAC binding changed",
      severity: "high",
      technique: { id: "T1098", name: "Account Manipulation" },
      reason: "A role binding change can grant a principal additional Kubernetes permissions."
    });
  }

  if (isWrite(event) && ["pods", "deployments", "daemonsets", "statefulsets", "jobs", "cronjobs"].includes(resource) &&
      isPrivilegedWorkload(event)) {
    rules.push({
      id: "KRD004",
      title: "Privileged or host-integrated workload submitted",
      severity: "high",
      technique: { id: "T1610", name: "Deploy Container" },
      reason: "The submitted workload requests privileged execution or host-level integration."
    });
  }

  return rules.map((rule) => ({
    schemaVersion: "1.0",
    ruleId: rule.id,
    title: rule.title,
    severity: rule.severity,
    reason: rule.reason,
    attack: {
      tactic: rule.id === "KRD002" ? "Credential Access" : "Execution / Privilege Escalation",
      techniqueId: rule.technique.id,
      technique: rule.technique.name,
      url: `https://attack.mitre.org/techniques/${rule.technique.id.replace(".", "/")}/`
    },
    evidence: {
      auditID: event.auditID ?? null,
      timestamp: event.requestReceivedTimestamp ?? event.stageTimestamp ?? null,
      stage: event.stage ?? null,
      verb: event.verb ?? null,
      user: event.user?.username ?? null,
      groups: event.user?.groups ?? [],
      sourceIPs: event.sourceIPs ?? [],
      userAgent: event.userAgent ?? null,
      responseCode: event.responseStatus?.code ?? null,
      namespace: event.objectRef?.namespace ?? null,
      resource,
      subresource: event.objectRef?.subresource ?? null,
      name,
      requestURI: event.requestURI ?? null
    }
  }));
}

export function detect(event) {
  if (!isObject(event)) {
    throw new TypeError("Each audit event must be a JSON object.");
  }
  return rulesFor(event);
}

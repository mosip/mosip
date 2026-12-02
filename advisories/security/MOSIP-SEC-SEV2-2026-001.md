# MOSIP-SEC-SEV2-2026-001: Vulnerable OpenJDK Base64 decoder enables pre-authentication RCE (Java4Shell)

| Field | Value |
|---|---|
| **MOSIP Advisory ID** | MOSIP-SEC-SEV2-2026-001 |
| **GHSA ID** | GHSA-j88r-fc75-vf4f |
| **Link to advisory** | https://github.com/mosip/mosip/security/advisories/GHSA-j88r-fc75-vf4f |
| **Type** | Security |
| **Severity** | SEV2 – High |
| **CVE ID** | CVE-2026-114938 |
| **Weaknesses** | CWE-787 (Out-of-bounds Write), CWE-122 (Heap-based Buffer Overflow) |
| **CVSS score** | 8.1 (CVSS 3.1, per Oracle's rating of the upstream Java advisory). Other published scores: 9.2 (CVSS 4.0, Calif); 9.8 (preliminary, Red Hat) |
| **Status** | Published – workaround available, patched images not yet available |
| **Published** | 2026-11-25 |
| **Last updated** | 2026-11-25 |

## Summary

CVE-2026-114938 ("Java4Shell") is a heap out-of-bounds write in the HotSpot x86-64 AVX-512 Base64 decode intrinsic of OpenJDK. A malformed, padded Base64 tail can make the routine write past the end of its output buffer. MOSIP service releases 1.3.0 and later that bundle OpenJDK 21 are affected when running on certain CPUs and when attacker-controlled Base64 reaches the standard decoder before authentication.

## Affected Components

| Module / Repository | Affected versions | Fixed versions |
|---|---|---|
| All MOSIP components (service images bundling OpenJDK 21) | >= 1.3.0 (1.3.x and later) | None yet |

Services whose images bundle Java 11 (MOSIP 1.2.x and earlier) are **not affected**.

## Description

The vulnerability is a heap out-of-bounds write in HotSpot's x86-64 AVX-512 Base64 decode intrinsic. A malformed, padded Base64 tail can cause the routine to write past the end of its output buffer.

Exposure requires **all three** conditions on the same JVM:

1. **Affected JDK build** – Java 21.
2. **Qualifying CPU** – x86-64 reporting `avx512f`, `avx512bw`, `avx512vbmi` and `bmi2`. This includes Intel Ice Lake, Sapphire Rapids, Emerald Rapids and Granite Rapids, and AMD Zen 4 and newer. ARM64, AWS Graviton, Skylake and Cascade Lake are **not** affected.
3. **Attacker-controlled Base64 reaching the standard decoder before authentication** – for example HTTP Basic `Authorization` headers, SAML artifacts or CSRF tokens.

## Impact

When all three conditions hold, an attacker who can send a crafted Base64 string to a pre-authentication decode path can corrupt heap memory in the service process, which may lead to remote code execution. The most exposed components are authentication and token-handling services, and Spring Boot services behind the API gateway.

Deployments on ARM64/Graviton, or on older x86 CPUs without the AVX-512 flags above, are not currently exploitable. For example, AWS t3a, m5a and m6a instances (AMD Zen 1–3, no AVX-512) are not currently exploitable, whereas operators running on Ice Lake, Sapphire Rapids or Zen 4 hardware may be exposed.

## Resolution

No patched MOSIP service images are available yet. Until they are released, apply the workaround below. The patched JDK should be shipped in MOSIP images and called out in release notes for downstream operators.

## Workarounds / Mitigations

Disable the vulnerable code path with the JVM flag:

```
-XX:-UseBASE64Intrinsics
```

This disables only the vulnerable intrinsic. Add it to `JAVA_TOOL_OPTIONS` (the variable MOSIP images use). If `JAVA_TOOL_OPTIONS` or `JDK_JAVA_OPTIONS` is already set, **append** the flag to the existing value rather than replacing it.

### Step 1: Confirm the kube context

```bash
export KUBECONFIG=/path/to/kubeconfig
kubectl config use-context <context>
kubectl config current-context
```

Check that the printed context matches the intended environment.

### Step 2: Identify the namespace, deployment and container

```bash
kubectl get deploy -A | grep <ServiceName>
NS=<namespace>
DEP=<deployment>
C=$(kubectl -n $NS get deploy $DEP -o jsonpath='{.spec.template.spec.containers[0].name}')
echo "Working on: $NS / $DEP / $C"
```

### Step 3: Back up the current deployment

```bash
kubectl -n $NS get deploy $DEP -o yaml > $DEP-backup.yaml
```

Keep the backup until the change is verified and stable.

### Step 4: Add the flag to the JVM options

Setting the variable triggers a rollout (restart) automatically. `JAVA_TOOL_OPTIONS` and `JDK_JAVA_OPTIONS` are both honoured and their flags combine.

If no JVM-options variable is set yet:

```bash
kubectl -n "$NS" set env deploy/"$DEP" --containers="$C" JAVA_TOOL_OPTIONS="-XX:-UseBASE64Intrinsics"
```

If one is **already set**, read the current value first (checks both variables):

```bash
kubectl -n "$NS" set env deploy/"$DEP" --containers="$C" --list | grep -E 'JAVA_TOOL_OPTIONS|JDK_JAVA_OPTIONS'
```

Then re-set the same variable with its existing value plus the new flag appended (example for `JDK_JAVA_OPTIONS`):

```bash
kubectl -n "$NS" set env deploy/"$DEP" --containers="$C" JDK_JAVA_OPTIONS="<existing args> -XX:-UseBASE64Intrinsics"
```

`--containers="$C"` limits the change to the container selected in Step 2, so sidecars that set their own JVM options are not overwritten.

### Step 5: Wait for the rollout, then verify

```bash
kubectl -n $NS rollout status deploy/$DEP
```

Then confirm the flag is in effect on the running JVM (see [Verification](#verification)). A service is not remediated until its JVM shows `-XX:-UseBASE64Intrinsics`.

### Step 6: Check pod health

```bash
kubectl -n $NS get pods
```

Confirm pods are running and ready and that the service behaves normally. Single-replica deployments may see brief downtime during the rollout.

**Rollback** (only if Step 5 or 6 shows a problem) restores the deployment to its prior state:

```bash
kubectl -n $NS apply -f $DEP-backup.yaml
kubectl -n $NS rollout status deploy/$DEP
```

**Notes:**

- A Helm upgrade overwrites the Deployment and removes `kubectl set env` changes. Repeat the step after each upgrade, or set the value through chart values.
- A service is not remediated until its JVM shows the flag in effect.
- The patched JDK keeps `UseBASE64Intrinsics` as `true`, so the flag check is evidence only for the interim workaround.

## Verification

Set up the variables for the service you are checking:

```bash
NS=<namespace>        # e.g. kernel
DEP=<deployment>      # e.g. otpmanager
C=$(kubectl -n $NS get deploy $DEP -o jsonpath='{.spec.template.spec.containers[0].name}')
```

**Condition 1 – host CPU flags.** All four flags (`avx512f`, `avx512bw`, `avx512vbmi`, `bmi2`) must appear for the service to be exploitable:

```bash
kubectl -n $NS exec deploy/$DEP -c $C -- sh -c \
  "grep -m1 '^flags' /proc/cpuinfo | tr ' ' '\n' | grep -xE 'avx512f|avx512bw|avx512vbmi|bmi2' | sort | tr '\n' ' '"
```

**Condition 2 – JDK version.** A JDK reporting `21.X.X` is vulnerable:

```bash
kubectl -n $NS exec deploy/$DEP -c $C -- sh -c 'java -version 2>&1 | head -2'
```

**Intrinsic status.** Run on an affected JDK and CPU (inside the container):

```bash
java -XX:+PrintFlagsFinal -version | grep UseBASE64Intrinsics                  # true  = intrinsic active
java -XX:-UseBASE64Intrinsics -XX:+PrintFlagsFinal -version | grep UseBASE64Intrinsics   # false = workaround applied
```

**Re-check after remediation.** Repeat the check on every affected service after applying the workaround. A service is not remediated until its JVM shows `-XX:-UseBASE64Intrinsics`.

## References

- OpenJDK vulnerability advisory, 17 November 2026 (affected/fixed version matrix)
- CISA alert, "Critical Java Vulnerability Requires Immediate Patching", 17 November 2026
- cloak project advisory GHSA-6g7j-4xh3-xq2q, 18 November 2026 – https://github.com/advisories/GHSA-6g7j-4xh3-xq2q
- Eclipse Temurin / Adoptium release notes, November 2026
- CVE record – https://www.cve.org/CVERecord?id=CVE-2026-114938
- CWE-122 – https://cwe.mitre.org/data/definitions/122.html
- CWE-787 – https://cwe.mitre.org/data/definitions/787.html
- MOSIP GitHub Security Advisory – https://github.com/mosip/mosip/security/advisories/GHSA-j88r-fc75-vf4f

## Credits

Published by the MOSIP team (GitHub user `mahammedtaheer`).

## Contact

For questions, contact the [MOSIP Community](https://community.mosip.io). To report a vulnerability privately, follow the process in [`advisories/security/README.md`](README.md).

## Revision History

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-11-25 | Initial publication |

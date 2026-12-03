# MOSIP-SEC-SEV2-2026-004: Vulnerable OpenJDK Base64 decoder enables pre-authentication RCE (Java4Shell)

| Field | Value |
|---|---|
| **MOSIP Advisory ID** | MOSIP-SEC-SEV2-2026-004 |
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

Services whose images bundle **Java 11 are not affected** (see Background).

Any MOSIP service on the affected JDK that decodes externally supplied Base64 — most directly the authentication and token-handling services  and any Spring Boot service behind the API gateway.

## Description

### Background

CVE-2026-114938, named *Java4Shell* , is a heap out-of-bounds write in HotSpot's x86-64 AVX-512 Base64 decode intrinsic — the hand-written, vectorised routine the C2 JIT compiler substitutes for `java.util.Base64.Decoder` once a decode path becomes hot. A malformed, padded Base64 tail makes this routine write past the end of its output .

MOSIP services up to 1.2.x ran on Java 11 and are therefore not affected; from **1.3.0** the services run on Java 21, which is affected.

### Problem Statement

Exposure requires **three** conditions to hold on the same JVM at once; the affected JDK alone is not enough:

1. **An affected JDK build** — Java 21 
2. **A CPU that runs the intrinsic** — x86-64 reporting all four of `avx512f`, `avx512bw`, `avx512vbmi` and `bmi2` (Intel Ice Lake, Sapphire Rapids, Emerald Rapids, Granite Rapids; AMD Zen 4 and newer). ARM64, Graviton, and older x86 such as Skylake and Cascade Lake do not run it.
3. **Attacker-controlled Base64 reaching the standard decoder** — servers routinely Base64-decode data such as HTTP Basic `Authorization` headers, SAML artifacts and CSRF tokens before checking whether the caller is authenticated, which is what makes a pre-authentication path possible.

## Impact

On a JVM where **all three conditions** hold, an attacker who can send a crafted Base64 string to a pre-auth decode path can corrupt heap memory in the service process. 

**CVSS note.** 8.1 (CVSS 3.1), matching Oracle's rating of the upstream Java advisory ([CVE-2026-114938](https://www.cve.org/CVERecord?id=CVE-2026-114938)). Calif scores it 9.2 (CVSS 4.0) and Red Hat 9.8 (preliminary).  Exposure is gated by the host CPU and by whether an unauthenticated Base64 path exists

## Resolution

No patched MOSIP service images are available yet. Until they are released, apply the workaround below.

## Workarounds / Mitigations

> **Note**: **Country-specific advisory**: If a country-specific advisory has been issued, follow that advisory in addition to the procedures explained here. It may contain deployment-specific requirements, sequencing, and approval steps.

Until a new and fixed image is republished from MOSIP, disable the vulnerable code path on the running service with the JVM flag `-XX:-UseBASE64Intrinsics`, applied through the service's environment so it reaches the JVM. Apply the steps below to each affected service individually.

**Before you start, make sure you have:**

- `kubectl`, pointed at the right cluster, with permission to view pods, exec into them, and edit (patch) Deployments in each affected namespace.
- Confirmed exposure for the service using the Detect steps above (both the affected JDK version **and** all four CPU flags).

### Step 1: Point `kubectl` at the correct cluster and double-check it

Each environment  can be a different cluster, so confirm you are on the one you mean to change before touching anything:

```
export KUBECONFIG=/path/to/kubeconfig

kubectl config use-context <context>

kubectl config current-context          # read this line back and confirm it is the intended environment
```

### Step 2: Find the service and note its namespace, deployment and container

Replace `ServiceName` with the actual service you are remediating. The container name is needed because some pods run more than one container:

```
kubectl get deploy -A | grep <ServiceName>
NS=<namespace>
DEP=<deployment>

C=$(kubectl -n $NS get deploy $DEP -o jsonpath='{.spec.template.spec.containers[0].name}')

echo "Working on: $NS / $DEP / $C"       # confirm all three are filled in
```

### Step 3: Save a copy of the current deployment

keep it until the change is verified and stable:

```
kubectl -n $NS get deploy $DEP -o yaml > $DEP-backup.yaml
```

### Step 4: Add the flag to the service's JVM options

The JVM reads its extra options from an environment variable.  MOSIP images use `JAVA_TOOL_OPTIONS`.
If the service **already** has one of these set with other arguments, append the new flag to that existing value in the same variable rather than blanking it or adding a new one. If none is set, add `JAVA_TOOL_OPTIONS`. Applying the change triggers a rollout automatically:

```
# When no JVM-options variable is set yet:
kubectl -n $NS set env deploy/$DEP JAVA_TOOL_OPTIONS="-XX:-UseBASE64Intrinsics"

# When one is ALREADY set (example shows JDK_JAVA_OPTIONS with existing args):
#   read the current value first...
kubectl -n $NS set env deploy/$DEP --list | grep -E 'JAVA_TOOL_OPTIONS'

#   ...then re-set the SAME variable with its old value plus the new flag appended:
kubectl -n $NS set env deploy/$DEP JDK_JAVA_OPTIONS="<existing args> -XX:-UseBASE64Intrinsics"
```

> **Note**: `JAVA_TOOL_OPTIONS` and `JDK_JAVA_OPTIONS` are both honoured and their flags are combined, so a value you add in one does not affect the other. 

> **Note**: Use `-XX:-UseBASE64Intrinsics`, which disables only the vulnerable Base64 path. 

> **Note**: `kubectl set env --list` shows only the variables defined in the Deployment itself. If the image or an `envFrom` source already defines `JAVA_TOOL_OPTIONS` or `JDK_JAVA_OPTIONS`, check the effective value inside the running container first, so that existing options are preserved when you append the flag:
>
> ```
> kubectl -n $NS exec deploy/$DEP -c $C -- printenv JAVA_TOOL_OPTIONS JDK_JAVA_OPTIONS
> ```

### Step 5: Wait for the new pods to come up, then confirm the flag is actually in effect

The rollout replaces the old pods with new ones carrying the flag:

```
kubectl -n $NS rollout status deploy/$DEP
```

Then verify. 

### Step 6: Confirm the service is healthy

Check the pods are running and ready, and that the service still behaves normally:

```
kubectl -n $NS get pods
```

**<u>*Rollback*</u> (only if the service misbehaves after the change).** — use it only if Step 5 or 6 shows a problem (the pod won't start, or the service breaks). Re-apply the backup you saved in Step 3, which restores the deployment to exactly how it was:

```
kubectl -n $NS apply -f $DEP-backup.yaml

kubectl -n $NS rollout status deploy/$DEP
```

> **Note**: If `JAVA_TOOL_OPTIONS` (or `JDK_JAVA_OPTIONS`) was **not** set before Step 4, re-applying the backup does not remove the variable that `kubectl set env` added. In that case roll back with:
>
> ```
> kubectl -n $NS rollout undo deploy/$DEP
> kubectl -n $NS rollout status deploy/$DEP
> ```

### Restart

Step 5's rollout is what makes restart automatic.

> **Note**: **The patched JDK does not change the `UseBASE64Intrinsics` flag** — it keeps reporting `true`, because the fix corrects the bounds check inside the intrinsic rather than disabling it. On a rebuilt image the evidence of remediation is the JDK version and the vendor changelog, not the flag. The flag toggle is evidence only for the interim workaround.

> **Warning**: A Helm upgrade overwrites the Deployment with the chart's own template and will remove an environment variable set with `kubectl set env`. Repeat Step 4 after every Helm upgrade until the image is rebuilt onto a patched JDK, or set the value through the chart's own values so it survives. Single-replica deployments may have brief downtime during the rollout.

### Note to operators: current instance types and downstream deployments

This flaw is only reachable on x86-64 hosts with AVX-512 VBMI. A deployment whose nodes are entirely ARM64/Graviton, or x86 families without those flags (e.g. AWS `t3a`, `m5a`, `m6a`, which are AMD Zen 1–3 and have no AVX-512), is **not currently exploitable**, and the JVM leaves the intrinsic disabled on those CPUs by default. Such a deployment should still take the patched JDK on its normal release cycle and treat it as a precondition for any move to AVX-512 VBMI instance types (e.g. AWS `c6i`, `m6i`, `c7i`, `c7a`, `m7a`) — run the CPU flag check rather than trusting an instance-type table.

Implementing countries and organisations run MOSIP on their own hardware, which may well be Intel Ice Lake / Sapphire Rapids or AMD Zen 4, where the flaw is live. The patched JDK should ship in MOSIP service images and be called out in release notes so downstream operators are covered, independently of whether any single operator's current fleet is exposed.

## Verification

### Steps to Reproduce (PoC) / Detect

Confirm exposure on a given service's running image before remediating. Check the CPU first — if it is not met, the service is not exploitable regardless of the JDK.

Set the namespace and deployment you are checking.

```
NS=<namespace> #e.g kernel

DEP=<deployment> #e.g otpmanager

C=$(kubectl -n $NS get deploy $DEP -o jsonpath='{.spec.template.spec.containers[0].name}')
```

Condition 1 — the host CPU. All four flags must appear, or the service is not exploitable:

```
kubectl -n $NS exec deploy/$DEP -c $C -- sh -c \
  "grep -m1 '^flags' /proc/cpuinfo | tr ' ' '\n' | grep -E '^(avx512f|avx512bw|avx512vbmi|bmi2)\$' | sort | tr '\n' ' '; echo"
```

Condition 2 — the bundled JDK version:

```
kubectl -n $NS exec deploy/$DEP -c $C -- sh -c 'java -version 2>&1 | head -2'
```

A JDK reporting `21.X.X` is vulnerable;
Where the CPU shows fewer than four flags, the service is not currently exploitable; patch on the normal cycle.

To demonstrate the intrinsic path itself without any exploit, on an affected JDK and CPU:

```
java -XX:+PrintFlagsFinal -version | grep UseBASE64Intrinsics            # true  = intrinsic active

java -XX:-UseBASE64Intrinsics -XX:+PrintFlagsFinal -version | grep UseBASE64Intrinsics   # false = workaround applied
```

### Re-check

Repeat the Step 5 verification on every affected service after its rollout completes. A service is not remediated until its JVM shows `-XX:-UseBASE64Intrinsics`. 

## References

- OpenJDK vulnerability advisory, 17 November 2026 — the authoritative affected/fixed version matrix.
- CISA alert "Critical Java Vulnerability Requires Immediate Patching", 17 November 2026.
- cloak project advisory for CVE-2026-114938, 18 November 2026 — confirms the 26.8.2 images bundle an affected JDK and recommends the `-XX:-UseBASE64Intrinsics` interim mitigation.
- Eclipse Temurin / Adoptium release notes, November 2026 — fixed build numbers.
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

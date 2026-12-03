# MOSIP-SEC-SEV2-2026-003: Compromised eMudhra CA certificates remain trusted by unpatched JVM versions in MOSIP service images – 8 additional intermediates (56 combined)

| Field | Value |
|---|---|
| **MOSIP Advisory ID** | MOSIP-SEC-SEV2-2026-003 |
| **GHSA ID** | GHSA-wwwv-hgqp-j9xw |
| **Link to advisory** | https://github.com/mosip/mosip/security/advisories/GHSA-wwwv-hgqp-j9xw |
| **Type** | Security |
| **Severity** | SEV2 – High |
| **CVE ID** | CVE-2026-91403 |
| **Weaknesses** | CWE-295 (Improper Certificate Validation), CWE-668 (Exposure of Resource to Wrong Sphere) |
| **CVSS score** | 9.1 (per Oracle's rating of the upstream Java advisory for the eMudhra CA compromise, CVE-2026-91403) |
| **Status** | Published – workaround available, patched images not yet available |
| **Published** | 2026-11-20 |
| **Last updated** | 2026-11-20 |

## Summary

eMudhra has revoked a second, independent batch of eight intermediate CA certificates, on 7 November 2026, whose RSA private keys were handled outside the HSM during an April 2025 HSM-to-HSM key migration. Unpatched OpenJDK runtimes (Java 11 and Java 21) bundled in MOSIP service images still accept certificates issued under them. The eight fingerprints must be added to the JVM's `blocked.certs` file in addition to the 48 covered by [MOSIP-SEC-SEV2-2026-002](MOSIP-SEC-SEV2-2026-002.md), giving 56 in total.

## Affected Components

| Module / Repository | Affected versions | Fixed versions |
|---|---|---|
| Any MOSIP component reaching third-party services (OpenJDK 11 and 21 runtime bundled in service container images that make outbound TLS connections) | >= 1.1.5.x (1.2.x.x, 1.3.x) | None yet |

Any MOSIP service whose JVM makes outbound HTTPS connections — for example, keymanager.

## Description

### Background

The earlier advisory in this series covered eight eMudhra intermediate CA keys generated with weak randomness, blocked via 48 SHA-256 fingerprints . eMudhra has since revoked a second, independent batch of eight intermediateCA certificates, on 7 November 2026. This second batch has a different root cause: these RSA private keys were handled outside the HSM during an April 2025 HSM-to-HSM key migration.
As with the first batch, a certificate issued under one of these eight intermediates is still accepted as valid by any unpatched JVM running in a MOSIP service.

### Problem Statement

The JDK ships a file, `blocked.certs`, that certificate-path validation (`sun.security.provider.certpath.UntrustedChecker`) consults on every chain it validates: a certificate listed there by SHA-256 fingerprint is rejected even if the root above it is otherwise trusted. This is the same mechanism the first advisory addressed; this advisory extends it with eight additional fingerprints, on top of the 48 already in place.

This second batch chains through a different root hierarchy than the first: the six TLS intermediates (EM DV/OV/EV TLS CA - G2B and G2C) chain to `emSign Root TLS CA - G1`, and the two code-signing intermediates (EM OV CS CA - G2B and G2C) chain to `emSign Root CS CA - G2` — neither is the `emSign ECC Root CA - G3` the first batch chained through. A deployment that has only applied the first advisory's 48 fingerprints has not covered this batch, and the two should be treated as additive, not as alternatives.

Stock images of the affected JVM versions do not yet include these entries in `blocked.certs`.

**Root cause.** CWE-668 (Exposure of Resource to Wrong Sphere) – root cause at the CA for this batch specifically: private RSA keys handled outside the HSM they were meant to remain in, rather than the weak-PRNG root cause of the first batch's CWE-338.

## Impact

Any outbound TLS connection made by an affected service's JVM will accept a certificate issued under one of these eight intermediates as valid, provided it chains to a root the JVM already trusts. An attacker in a position to intercept that connection (on-path, via DNS or routing tampering) and holding such a certificate can impersonate the destination server undetected.

This exposure exists independently of anything stored in MOSIP's own certificate tables, and independently of whether the first batch's 48 fingerprints have already been blocked — this is a distinct set of certificates that requires its own entries, added to, not instead of, the existing ones.

**CVSS note.** 9.1, matching Oracle's rating of the upstream Java advisory for the eMudhra CA compromise (CVE-2026-91403), carried over from the first advisory since this is the same underlying JVM trust-path mechanism. Maintainers should re-score for individual MOSIP deployments with the CVSS calculator; the attack requires an on-path position, which usually argues for a lower score than the upstream rating.

## Resolution

No patched MOSIP service images are available yet. Until they are released, apply the workaround below.

## Workarounds / Mitigations

Add the eight fingerprints to the running image's `blocked.certs` through a ConfigMap, merged with the image's own file — never a replacement of it, and never a replacement of the first batch's 48 entries. `kubectl` only; no scripts, nothing tied to one environment.

### Prerequisites

- `kubectl`, with a kubeconfig that can reach the cluster.
- Permission to exec into pods, and to create ConfigMaps and patch Deployments in each affected namespace.
- `emudhra-8-batch2.txt` — the eight SHA-256 hashes (appendix below), one per line, uppercase hex. If a service has not yet had the first advisory's ConfigMap applied at all, use a combined 56-entry file instead so both batches are closed in one pass.
- Apply the steps below to each affected service individually, alongside the database clean-up for certificates stored in MOSIP's own trust stores.

### Step 1: Set the kubeconfig

```bash
export KUBECONFIG=/path/to/kubeconfig
kubectl config use-context <context>
kubectl config current-context
```

### Step 2: Identify the service and its JDK path

Don't assume a path; different services may run on different base images.

```bash
kubectl get deploy -A | grep keymanager   # replace with your service's name
NS=<namespace>; DEP=<deployment>
kubectl -n $NS get deploy $DEP -o jsonpath='{.spec.template.spec.containers[*].name}'   # list the containers
C=<application-container>   # the container that runs the service's JVM, not a sidecar (e.g. a service-mesh proxy)
JH=$(kubectl -n $NS exec deploy/$DEP -c $C -- sh -c 'readlink -f $(which java) | xargs dirname | xargs dirname')
echo "JAVA_HOME=$JH"   # must not be empty
```

### Step 3: Copy the existing `blocked.certs` out of the container

```bash
kubectl -n $NS exec deploy/$DEP -c $C -- cat $JH/lib/security/blocked.certs > blocked.certs
```

If the first advisory was already applied, this file already contains the 48 earlier entries — confirm with `wc -l blocked.certs` before continuing.

### Step 4: Add the eight new eMudhra hashes to the same file

```bash
{ echo; grep -vxFf blocked.certs emudhra-8-batch2.txt; } >> blocked.certs
wc -l blocked.certs   # original count (48, if already remediated) + up to 8 more
```

### Step 5: Update the ConfigMap

Update the ConfigMap this service already mounts from the first advisory (`jdk-blocked-certs`, or the service-specific name used there) in place — do not create a second, competing one. A service must never end up with two `blocked.certs` ConfigMaps mounted at the same path.

```bash
CM=jdk-blocked-certs   # or the service-specific name used in MOSIP-SEC-SEV2-2026-002
# Save the current content first, so that Rollback can restore it (skip if the ConfigMap does not exist yet):
kubectl -n $NS get configmap $CM -o jsonpath='{.data.blocked\.certs}' > $CM-blocked.certs.bak
kubectl -n $NS create configmap $CM --from-file=blocked.certs --dry-run=client -o yaml | kubectl -n $NS apply -f -
```

If multiple services in the namespace share this ConfigMap, confirm that the resulting `blocked.certs` is identical across all of them before reusing it. Compare the files themselves (for example with `cmp` or `sha256sum`), not only the `wc -l` counts, since two images can have the same number of entries but different ones. If a service is on a different base image/JDK build and its file differs, give it its own service-specific ConfigMap instead.

### Step 6: Back up the deployment

```bash
kubectl -n $NS get deploy $DEP -o yaml > $DEP-backup.yaml
```

### Step 7: Mount the ConfigMap over `blocked.certs`

If this service already has the first advisory's mount in place, the volume/volumeMount itself does not need to change — only the ConfigMap's content changed in Step 5, so a fresh rollout is still required (see Restart below). The patch below would change nothing and start no rollout, so skip it and restart the Deployment explicitly:

```bash
kubectl -n $NS rollout restart deploy/$DEP
kubectl -n $NS rollout status deploy/$DEP
```

If this service has not yet been remediated at all, mount it as in the first advisory (the patch itself starts the rollout):

```bash
kubectl -n $NS patch deploy $DEP --type strategic -p "
spec:
  template:
    spec:
      containers:
        - name: $C
          volumeMounts:
            - name: jdk-blocked-certs
              mountPath: $JH/lib/security/blocked.certs
              subPath: blocked.certs
              readOnly: true
      volumes:
        - name: jdk-blocked-certs
          configMap:
            name: $CM
"
kubectl -n $NS rollout status deploy/$DEP
```

`--type strategic` merges this volume/volumeMount into the Deployment's existing ones by name/mountPath rather than replacing the full list — confirm this after running it by checking the pod still has every volume it had before.

### Step 8: Verify

```bash
kubectl -n $NS exec deploy/$DEP -c $C -- cat $JH/lib/security/blocked.certs > mounted-blocked.certs
grep -cxFf emudhra-48.txt mounted-blocked.certs        # must print 48 (first batch; emudhra-48.txt from MOSIP-SEC-SEV2-2026-002)
grep -cxFf emudhra-8-batch2.txt mounted-blocked.certs  # must print 8 (this batch)
```

Both counts must be complete, including any entries that were already present in the image's own file. Then confirm the pod is `Running`/`Ready`:

```bash
kubectl -n $NS get pods
```

**Rollback**

If this service already had the first advisory's mount (only the ConfigMap content changed in Step 5), restore the content saved in Step 5 and restart the Deployment, and every other Deployment that uses the same ConfigMap:

```bash
kubectl -n $NS create configmap $CM --from-file=blocked.certs=$CM-blocked.certs.bak --dry-run=client -o yaml | kubectl -n $NS apply -f -
kubectl -n $NS rollout restart deploy/$DEP
kubectl -n $NS rollout status deploy/$DEP
```

If this service was newly mounted in Step 7, undo that rollout, and delete the ConfigMap only after it has completed and only if no other Deployment uses it:

```bash
kubectl -n $NS rollout undo deploy/$DEP
kubectl -n $NS rollout status deploy/$DEP
kubectl -n $NS delete configmap $CM   # only once every Deployment sharing it has rolled back
```

Re-applying `$DEP-backup.yaml` on its own does not restore the ConfigMap content and does not remove a volume or mount added with `kubectl patch`. Keep it as the reference copy of the original Deployment.

### Restart

As with the first batch, the JVM reads `blocked.certs` into memory once, the first time it validates a certificate path, and keeps that in-memory copy for the life of the process. Updating the ConfigMap's content in Step 5 is a no-op on already-running pods until a new rollout happens — the same `subPath` hot-reload limitation as before (tracked upstream as [kubernetes/kubernetes#50345](https://github.com/kubernetes/kubernetes/issues/50345)) applies again here, even for a service that was already remediated for the first batch.

> **Any future change to this list — adding, correcting, or removing an entry, for this batch or any later one — requires editing the ConfigMap *and* triggering a new rollout; editing the ConfigMap alone is a no-op on running pods.**

A Helm upgrade will remove this mount, since it overwrites the Deployment with the chart's own template. Repeat Step 7 after every Helm upgrade. Single-replica deployments have brief downtime during the rollout.

## Verification

### Steps to Reproduce (PoC) / Detect

Confirm exposure on a given service's running image before remediating. This assumes the first advisory's 48 entries are already present; `emudhra-8-batch2.txt` here is the eight new fingerprints only — the running total after this step should be 56.

```bash
kubectl -n $NS exec deploy/$DEP -c $C -- sh -c \
  'readlink -f $(which java) | xargs dirname | xargs dirname'
# then, with that path as $JH:
kubectl -n $NS exec deploy/$DEP -c $C -- cat $JH/lib/security/blocked.certs | grep -cxFf emudhra-8-batch2.txt
```

(`emudhra-8-batch2.txt` is on your machine, so the file is read from the container and compared locally.)

A result of `0` confirms the image's `blocked.certs` does not yet block any of this second batch's eight fingerprints, and the service is exposed as described above, even if the first batch was already remediated.

### Re-check

Repeat the Step 8 verification on every affected service after its rollout completes. All must print the expected count; a `0` or a partial count means the mount landed on the wrong path, the ConfigMap wasn't actually applied to that Deployment, or the rollout hasn't completed yet — don't consider a service remediated until its own verify command passes, and until the combined total (48 + 8 = 56) is confirmed present.

Once a service runs on a JVM that ships its own corrected `blocked.certs`, remove this mount from that service so a stale manually-maintained file doesn't override the vendor's own list.

## Appendix: the 8 additional SHA-256 fingerprints (`emudhra-8-batch2.txt`)

These are additive to the 48 fingerprints in Part 1's `emudhra-48.txt` appendix, not a replacement — the combined, deduplicated list totals 56. Cross-verified against two independent sources — eMudhra's own incident report on Mozilla Bugzilla 2083449 (comment 82) and the hashes shipped in electron/electron PR #55738 — with identical hex values in both.

```
Algorithm=SHA-256
# EM DV TLS CA - G2B  (issuer: emSign Root TLS CA - G1)
829EC444B8BE3DFD2D030A0D9E7A1D0DD2A3C2C325D39589C27AC9A065BAE793
# EM DV TLS CA - G2C  (issuer: emSign Root TLS CA - G1)
0427EA3CB4A7B4CB205E77A7B166D332BEDB8E8EF469BC5E883169C8D0AC876D
# EM OV TLS CA - G2B  (issuer: emSign Root TLS CA - G1)
6A7A93861982B664001710A0EFD04C8A72F6A23E252B280911797E0BF1BD9012
# EM OV TLS CA - G2C  (issuer: emSign Root TLS CA - G1)
DE767792E870BD32F331029FC89DC24C53F9DF970DC70F1EA30CF29DB3F94BA9
# EM EV TLS CA - G2B  (issuer: emSign Root TLS CA - G1)
E072B30D7F5B8BCF0080E51D6CC7765767072DB2319E9BB1CD3D02A086898750
# EM EV TLS CA - G2C  (issuer: emSign Root TLS CA - G1)
C3BC2B480FB1A1AB4D0BA1ED6C7B53E096447045733620991A32D6798D77AA20
# EM OV CS CA - G2B   (issuer: emSign Root CS CA - G2)
913F1A04B02814B604AC5275ACB201B1C802B2C0F1B4986FB1A1EB595958E072
# EM OV CS CA - G2C   (issuer: emSign Root CS CA - G2)
EBAC91B8EC9853323779EDB393C595FADB29DD4DDB20C47E336F2A021684F27B
```

## References

- **Part 1 (MOSIP-SEC-SEV2-2026-002):** [Compromised eMudhra CA certificates remain trusted by unpatched JVM versions in MOSIP service images](https://github.com/mosip/mosip/security/advisories/GHSA-6mf2-5m56-7m96) — the original advisory covering the first eight compromised intermediates and the 48-fingerprint `blocked.certs` workaround this one extends. Apply both; this advisory does not supersede it.
- Mozilla Bugzilla 2083449, comment 82 — eMudhra's own incident report naming these eight intermediates, their issuing roots, and their fingerprints.
- [RHSB-2026-012](https://access.redhat.com/security/vulnerabilities/RHSB-2026-012) — Red Hat's consolidated bulletin for the eMudhra compromise across Java, Go, Perl, and RHEL's `ca-certificates` package.
- Kubernetes issue #50345 — ConfigMap/Secret `subPath` volume mounts do not update on content change.
- CVE-2026-91403 – Oracle Security Alert for CVE-2026-91403, the same CVE ID as the first advisory. Red Hat's security bulletin for this incident ([RHSB-2026-012](https://access.redhat.com/security/vulnerabilities/RHSB-2026-012)) confirms this ID is used as a single umbrella tracking ID for the Java-ecosystem response across both revocation batches, not reissued per batch.
- CVE record – https://www.cve.org/CVERecord?id=CVE-2026-91403
- CWE-295 – https://cwe.mitre.org/data/definitions/295.html
- CWE-668 – https://cwe.mitre.org/data/definitions/668.html
- MOSIP GitHub Security Advisory – https://github.com/mosip/mosip/security/advisories/GHSA-wwwv-hgqp-j9xw
- Related MOSIP advisories in the eMudhra CA compromise series: [MOSIP-SEC-SEV2-2026-001](MOSIP-SEC-SEV2-2026-001.md) (CA certificate stores), [MOSIP-SEC-SEV2-2026-002](MOSIP-SEC-SEV2-2026-002.md) (JVM `blocked.certs`, 48 fingerprints), [MOSIP-SEC-SEV2-2026-003](MOSIP-SEC-SEV2-2026-003.md) (JVM `blocked.certs`, 8 additional fingerprints)

## Credits

Published by the MOSIP team (GitHub user `mahammedtaheer`).

## Contact

For questions, contact the [MOSIP Community](https://community.mosip.io). To report a vulnerability privately, follow the process in [`advisories/security/README.md`](README.md).

## Revision History

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-11-20 | Initial publication |

# MOSIP-SEC-SEV2-2026-002: Compromised eMudhra CA certificates remain trusted by unpatched JVM versions in MOSIP service images

| Field | Value |
|---|---|
| **MOSIP Advisory ID** | MOSIP-SEC-SEV2-2026-002 |
| **GHSA ID** | GHSA-6mf2-5m56-7m96 |
| **Link to advisory** | https://github.com/mosip/mosip/security/advisories/GHSA-6mf2-5m56-7m96 |
| **Type** | Security |
| **Severity** | SEV2 – High |
| **CVE ID** | CVE-2026-91403 |
| **Weaknesses** | CWE-295 (Improper Certificate Validation), CWE-338 (Use of Cryptographically Weak Pseudo-Random Number Generator; root cause at the CA) |
| **CVSS score** | 9.1 (per Oracle's rating of the upstream Java advisory for the same CA compromise, CVE-2026-91403) |
| **Status** | Published – workaround available, patched images not yet available |
| **Published** | 2026-10-29 |
| **Last updated** | 2026-10-29 |

## Summary

Eight intermediate CA keys operated by eMudhra were generated with weak randomness and are considered compromised (CVE-2026-91403). Unpatched OpenJDK runtimes (Java 11 and Java 21) bundled in MOSIP service images still accept certificates issued under these keys, because the trust decision happens inside the JVM's certificate validator before application code is involved. Until patched images are available, the 48 affected SHA-256 fingerprints must be added to the JVM's `blocked.certs` file.

## Affected Components

| Module / Repository | Affected versions | Fixed versions |
|---|---|---|
| Any MOSIP component reaching third-party services (OpenJDK 11 and 21 runtime bundled in service container images that make outbound TLS/SSL connections) | >= 1.1.5.x | None yet |

Any MOSIP service whose JVM makes outbound HTTPS connections.

## Description

### Background

Eight intermediate CA keys operated by eMudhra were generated with weak randomness and are considered compromised. This advisory covers the JVM's own certificate-path validation: a certificate issued under one of these compromised keys is still accepted as valid by any unpatched JVM running in a MOSIP service, because the trust decision happens inside the JVM's certificate validator before application code is ever involved.

### Problem Statement

The JVM includes a file, `blocked.certs`, that certificate-path validation uses on every chain it validates: a certificate listed there by SHA-256 fingerprint is rejected even if the root above it is otherwise trusted. This is the mechanism meant to let the JDK distrust a specific compromised CA without removing the root that issues legitimate certificates alongside it.

Each of the eight compromised eMudhra CAs exists as two certificates — one signed by emSign, one by Sectigo's AAA Certificate Services — and each of those can be re-encoded without any private key (altering the ECDSA signature's encoding, or dropping a redundant ASN.1 parameter) while remaining valid and chaining the same way. Each re-encoding produces a different SHA-256 fingerprint.

Stock images of the affected JVM versions do not yet include these entries in `blocked.certs`.

## Impact

Any outbound TLS/SSL connection made by an affected service's JVM will accept a certificate issued under a compromised eMudhra key as valid, provided it chains to a root the JVM already trusts. An attacker in a position to intercept that connection (on-path, via DNS or routing tampering) and holding such a certificate can impersonate the destination server undetected.

This exposure exists independently of anything stored in MOSIP's own certificate tables — even a deployment whose stored certificates have been fully cleaned remains exposed here, because this validation happens before and separately from anything MOSIP's own code or data controls.

**CVSS note.** 9.1, matching Oracle's rating of the upstream Java advisory for this CA compromise (CVE-2026-91403). Maintainers should re-score for individual MOSIP deployments with the CVSS calculator; the attack requires an on-path position, which usually argues for a lower score than the upstream rating.

## Resolution

No patched MOSIP service images are available yet. Until they are released, apply the workaround below.

## Workarounds / Mitigations

> **Note**: **Country-specific advisory**: If a country-specific advisory has been issued, follow that advisory in addition to the procedures explained here. It may contain deployment-specific requirements, sequencing, and approval steps.

Add the 48 fingerprints to the running image's `blocked.certs` through a ConfigMap, merged with the image's own file — never a replacement of it.

### Prerequisites
- `kubectl`, with a kubeconfig that can reach the cluster.
- Permission to exec into pods, and to create ConfigMaps and patch Deployments in each affected namespace.
- `emudhra-48.txt` — the 48 SHA-256 hashes (appendix below), one per line, uppercase hex.
- Apply the steps below to each affected service individually, alongside the database clean-up for certificates stored in MOSIP's own trust stores.

### Step 1: Set the kubeconfig
```bash
export KUBECONFIG=/path/to/kubeconfig
kubectl config use-context <context>
kubectl config current-context
```

### Step 2: Identify the service and its JVM path

Don't assume a path; different services may run on different base images.
```bash
kubectl get deploy -A | grep kernel-notification-service   # replace with your service's name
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

### Step 4: Add the 48 eMudhra hashes to the same file
```bash
{ echo; grep -vxFf blocked.certs emudhra-48.txt; } >> blocked.certs
wc -l blocked.certs   # original count + up to 48 (fewer if some were already present)
```

### Step 5: Create the ConfigMap

If multiple affected services share a namespace, create **one** ConfigMap per namespace and mount it into every Deployment in that namespace — `kubectl create configmap` will fail with "already exists" on the second service if you try to recreate it. This is only correct if Step 3/4's resulting `blocked.certs` is identical across those services. Compare the files themselves (for example with `cmp` or `sha256sum`), not only their line counts, since two images can have the same number of entries but different ones. If a service is on a different base image/JDK build and its file differs from another service's, build and mount a **service-specific** ConfigMap (e.g. `$DEP-jdk-blocked-certs`) for that one instead of sharing. Set `CM` to the ConfigMap name to use, and use the same name in Step 7 and in the rollback:
```bash
CM=jdk-blocked-certs   # or $DEP-jdk-blocked-certs for a service-specific ConfigMap
kubectl -n $NS create configmap $CM --from-file=blocked.certs --dry-run=client -o yaml | kubectl -n $NS apply -f -
```

### Step 6: Back up the deployment
```bash
kubectl -n $NS get deploy $DEP -o yaml > $DEP-backup.yaml
```

### Step 7: Mount the ConfigMap over `blocked.certs`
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
kubectl -n $NS exec deploy/$DEP -c $C -- cat $JH/lib/security/blocked.certs | grep -cxFf emudhra-48.txt
```
Must print 48: the mounted file must contain all 48 fingerprints, including any that were already present in the image's own file. Then confirm the pod is `Running`/`Ready`:
```bash
kubectl -n $NS get pods
```

**Rollback**
```bash
kubectl -n $NS rollout undo deploy/$DEP   # reverts Step 7, removing the added mount and volume
kubectl -n $NS rollout status deploy/$DEP
kubectl -n $NS delete configmap $CM   # only once every Deployment sharing it has rolled back
```
Re-applying `$DEP-backup.yaml` on its own does not remove a volume or mount that was added with `kubectl patch`, so undo the rollout first and delete the ConfigMap only after that rollout has completed. Keep the backup as the reference copy of the original Deployment.

### Restart

The JVM reads `blocked.certs` into memory once, the first time it validates a certificate path, and keeps that in-memory copy for the life of the process. Step 7's rollout is what makes the new list take effect — simply recreating the ConfigMap's content later, without a new rollout, does **not** reach already-running pods. This is a separate, well-documented Kubernetes behaviour: a `subPath` volume mount does not hot-reload when its ConfigMap changes (tracked upstream as [kubernetes/kubernetes#50345](https://github.com/kubernetes/kubernetes/issues/50345)).

> **Note**: **Any future change to this list — adding, correcting, or removing an entry — requires editing the ConfigMap *and* triggering a new rollout; editing the ConfigMap alone is a no-op on running pods**.

> **Warning**: A Helm upgrade will remove this mount, since it overwrites the Deployment with the chart's own template. Repeat Step 7 after every Helm upgrade. Single-replica deployments have brief downtime during the rollout.

### Note to operators: eMudhra-issued certificates outside MOSIP's own infrastructure

The remediation above addresses MOSIP's own JVM trust-path validation. It does not address eMudhra-issued certificates used elsewhere in an implementing country's infrastructure, outside MOSIP's direct control — for example, TLS server certificates on government-operated endpoints, code-signing certificates, or other PKI issued by eMudhra for purposes unrelated to MOSIP.

Any implementing country or organisation that has procured certificates from eMudhra for use anywhere in its infrastructure should treat this independently of the MOSIP-specific remediation above: identify where eMudhra-issued certificates are deployed, revoke them, and transition to certificates issued by an unaffected certificate authority. This applies regardless of whether the specific certificate in use chains through one of the eight compromised intermediate keys identified in this advisory — given the scope of the compromise, continued reliance on eMudhra-issued certificates for security-sensitive infrastructure should be reviewed as a matter of policy, not only remediated where a direct technical exposure has been confirmed.

## Verification

### Steps to Reproduce (PoC) / Detect

Confirm exposure on a given service's running image before remediating:

```bash
kubectl -n $NS exec deploy/$DEP -c $C -- sh -c \
  'readlink -f $(which java) | xargs dirname | xargs dirname'
# then, with that path as $JH:
kubectl -n $NS exec deploy/$DEP -c $C -- cat $JH/lib/security/blocked.certs | grep -cxFf emudhra-48.txt
```
(`emudhra-48.txt` is on your machine, so the file is read from the container and compared locally.)
A result of `0` confirms the image's `blocked.certs` does not yet block any of the 48 affected fingerprints, and the service is exposed as described above.

### Re-check

Repeat the Step 8 verification on every affected service after its rollout completes. All must print the expected count; a `0` or a partial count means the mount landed on the wrong path, the ConfigMap wasn't actually applied to that Deployment, or the rollout hasn't completed yet — don't consider a service remediated until its own verify command passes.

## Appendix: the 48 SHA-256 fingerprints (`emudhra-48.txt`)

```
Algorithm=SHA-256
0164D7CEAE5BB909C272AF151FF44B1177AE9B47D9424B94F1D9558C30934D19
10E7E5BFDB55CFB78D0C21366654046182087A1960C079682513795665AA0C6B
169A0523C5E071AA4E298286DBD4EE0E40C8C06ABB6B0C077D132F001FA19240
21182E577E5106B669322ABE6086FFF6B101E8C83FD2D01DC32D854961AAC832
33C1BCDC6DA52DF950B3B14121127DA1955F7F31F828497A7608986EB2DDCC09
37E866582D43C35D7C17D47794B974F291B3047B868DC123382477F7A08AEFA8
3B88E4B77FC53C45CA216700E39FC0EA7621A0A40FCB268215082E35D2BD5829
3C5456D4219BA2372273867FAC9A07104600391E96C7FDCDE3B4420C0F1F69BF
42C4ACCD12C4F59597925E1A08A7A90102608543809308D50EC427E118BA1493
432EC25F0D28DE9006D97BF752F17BBB2CD41F669933FCB072D9A1148D0261F3
45A883F349AEDFD5F3A649B5498FFB121712BA8B448F3F2A91DBC5A766FCDDBE
4B2460A466F95FD40113BCDCCA2CEB29B3B093921DE45474DA7DF48874C630B1
4DED6F955374E40B8558A611A9719B2AB69AA6852AC50966EDC4B07DE4D4277C
50E71B08B9AC407B93D50EE90100CB6B6B41C956DC7AA86C5BAA38AE713CFD6A
558EC6CA13DA9B800FEDC9ACC3C18CA98BB19768F1309B60B5BB89793B3481CB
579480AEA166290BD3C643589E795FC0D0E54E86505D180F1DFF99EFD3199512
59CC5FD35A737B84682EDA26AD23F5ADE8AA847D5BEB3B38AB6CD62347925A66
5D8FC3ECDDB4DDB243AEE5C306BCFDE670ADF2D66B193DD3AA2D6B2FB91869BE
5F1DED4DD590AF74631290CF073B122A2AAC6A1FA479778A0BD43579BD832699
62B7F9868263F72F6911FC78CEAF72C1979158B7368BF648683BB2AA39B02E72
7485B51C0ED192878FA1D2F948FB529AE1842CC5086C4B67F7BE5B2039DE9489
75D8853BE99C87678E6C7BF9F684B31454D81DEB1C7F37B9FBC026A268337536
7BA62FEC54E9D040556FCA70A6A88F03761C178FA1F7CB8390A73076849F55A2
84112972B8E59D14560AE7E7119654474AAD119990CF3722BFC1E3B91615E1FD
8F580C6E34CEE7EE57B93BA9C0AC5FAEDD7BF3085F5EE9C6C0175A2555B111D0
8FED925362F62FFF90DD835BE6ADC32B02DEC8DF5E82D83E512F1C977D066E82
912A48745BFF2F14D1798B27858613DE1C0EB03C2BDE630AFD0DDD5251E1EBE1
98B896625C0C230ADEEC3EB2CF6AAD5001ECF9156A68644E82374CE5833BC25B
9E39DE2881273ACC225A149C72BA3E0F51424963669AB633EE1DC7DF5DB067B4
9E7617035CFF537C837E078A7CDC7FD9EB77BCE7DDF3DC6DBD5C50AAFC1F1FA7
A0ED2032C5249EE1A653F1F88005D9E779E385DF533B5C521137CEE5176CD7FC
A104B1314DF8E02F7DE27DDC287D0961D6E6824AD4DAFC3D11064F24C1B653D5
A4328E058C867AF9CA8D468C388B72C250CE84BDB6BAF7F8C47C9A0B1CB35EEC
A496E23AC0CAB8155FC9B117B97EAE368EFCBB9041AEC8804D5A308D2D01C2D8
A4B72DBD37256324B557B9176F8CBA4310DDFFBCC4609977E2463F3504A716C8
A61FE79B019062DD3C6420BC20EAF64702CC1063C546A084DD0A0BCB915A14A9
AB7292F82267333031F512379FDBADA949DFA49D3C046CC8FA7F34117C342986
B7121039CAF13E03E52507F42DB56FA802FF119DA7591ABA8A2E842133DB7C9C
B75104427B6A5BE55033AF50DC0FE3102181BE130E761D487A4E8178C93317DD
C5F1531C6331659C75A6411A088A65DAD7518FD91F57B64537A651B6DCD76AE0
C65CBC98295549BA940494A6214B9706E7115E64F3FE269412C5B48AEACB2222
C93F7B1EEF27CFD0F227DFE3F057D63833533890B7230B1821A424BD40848E33
CB6E15165AC802E9B3F993F16C25D41F4E81C21EBDE71AE1B012AC00BF9C7C3F
CD740652E552D93EE64D7C9D1CC25228E466895889CEE25A11C962AB09906978
D8A50FA0068E9558E6C3BEE18CDB03B7EECBC3C56C1B2336B98AEE11644994B8
E7568FE6E12331F4FD7DE61DA4C7559D0F8EB192A218D4741A3BA75184333838
EF34030C01B13BF42B534072DCC3C75B13C009DC9241119ADA39E2C15E2AFD2E
FD9D5C2DBBD4995AB69B8D50C439D9527B00529199C2FD01B2174EB58F07021F
```

## References

- Mozilla Bugzilla 2083449 — eMudhra intermediate CA revocation; verified source for 16 of the 48 fingerprints below (the 8 eMudhra-signed + 8 Sectigo AAA-cross-signed intermediates).
- Sonatype write-up on the re-encoding bypass of 16-entry blocklists — confirms the re-encoding mechanism; does not itself enumerate the 48 fingerprints.
- Kubernetes issue #50345 — ConfigMap/Secret `subPath` volume mounts do not update on content change.
- [Azul eMudhra Workaround Documentation](https://docs.azul.com/core/emudhra-workaround)
- CVE-2026-91403 – Oracle Security Alert for CVE-2026-91403; tracked downstream as Red Hat Bugzilla 2558794/2558795, "Distrust eMudhra intermediate CA certificates due to security concerns"
- CVE record – https://www.cve.org/CVERecord?id=CVE-2026-91403
- CWE-295 – https://cwe.mitre.org/data/definitions/295.html
- CWE-338 – https://cwe.mitre.org/data/definitions/338.html
- MOSIP GitHub Security Advisory – https://github.com/mosip/mosip/security/advisories/GHSA-6mf2-5m56-7m96
- Related MOSIP advisories in the eMudhra CA compromise series: [MOSIP-SEC-SEV2-2026-001](MOSIP-SEC-SEV2-2026-001.md) (CA certificate stores), [MOSIP-SEC-SEV2-2026-002](MOSIP-SEC-SEV2-2026-002.md) (JVM `blocked.certs`, 48 fingerprints), [MOSIP-SEC-SEV2-2026-003](MOSIP-SEC-SEV2-2026-003.md) (JVM `blocked.certs`, 8 additional fingerprints)

## Credits

Published by the MOSIP team (GitHub user `mahammedtaheer`).

## Contact

For questions, contact the [MOSIP Community](https://community.mosip.io). To report a vulnerability privately, follow the process in [`advisories/security/README.md`](README.md).

## Revision History

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-10-29 | Initial publication |

# MOSIP-SEC-SEV2-2026-001: Compromised eMudhra CA certificates may remain trusted in MOSIP CA certificate stores

| Field | Value |
|---|---|
| **MOSIP Advisory ID** | MOSIP-SEC-SEV2-2026-001 |
| **GHSA ID** | GHSA-4x92-qxww-jf6c |
| **Link to advisory** | https://github.com/mosip/mosip/security/advisories/GHSA-4x92-qxww-jf6c |
| **Type** | Security |
| **Severity** | SEV2 – High |
| **CVE ID** | CVE-2026-91403 |
| **Weaknesses** | Not specified in the GitHub advisory |
| **CVSS score** | 9.1 (per Oracle's rating of the upstream Java advisory for the same CA compromise, CVE-2026-91403) |
| **Status** | Published – clean-up procedure available |
| **Published** | 2026-10-27 |
| **Last updated** | 2026-10-27 |

## Summary

Eight intermediate CA keys operated by eMudhra were generated with weak randomness and are considered compromised; anyone holding them can issue certificates that chain to a widely trusted root. Certificates chaining to these keys may remain trusted in the `ca_cert_store` tables of Keymanager, ID Authentication (IDA) and Masterdata, and must be removed together with everything issued beneath them.

## Affected Components

| Module / Repository | Affected versions | Fixed versions |
|---|---|---|
| keymanager, IDA, masterdata | >= 1.1.5.x, 1.2.x.x, 1.3.x | None – data clean-up required |

All MOSIP releases that include these `ca_cert_store` tables and the partner certificate re-signing flow. Exposure depends on the data stored, not on a code version: a database that never stored an affected certificate, directly or through a resigned partner certificate, is not exposed. Affected releases: 1.1.5.x and above.

**Where `ca_cert_store` exists.** The same underlying problem, and the same three-layer structure, exists in each of the following databases. Run them **in this order** — Keymanager first, because IDA's and Master's cleanup needs a file exported from Keymanager's results:

| #   | Database       | Table(s)                                            | Role                                                                                                                                                                                                      |
| --- | -------------- | --------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | `mosip_keymgr` | `keymgr.ca_cert_store`, `keymgr.partner_cert_store` | Primary store; validates, signs and records partner certificates                                                                                                                                          |
| 2   | `mosip_ida`    | `ida.ca_cert_store`                                 | Independent copy, synced from Keymanager's CA-certificate events                                                                                                                                          |
| 3   | `mosip_master` | `master.ca_cert_store`                              | Independent copy, synced the same way — but by default only for `FTM`/`DEVICE`-domain partners (`mosip.syncdata.partner.allowed.domains`); check that setting if you need `AUTH`-domain coverage here too |

eSignet is out of scope for this advisory.

## Description

### Background

Eight intermediate CA keys operated by eMudhra were generated with weak randomness and are considered compromised; anyone holding them can issue certificates that chain to a widely trusted root. `ca_cert_store` is the centre of trust for MOSIP: wherever it appears, it is the list of CA and sub-CA certificates a component treats as trusted. Any MOSIP database that ever stored an affected certificate — directly, or indirectly through a certificate MOSIP itself issued — must remove it and everything issued beneath it.

### Problem Statement

**The compromise.** The affected keys belong to eMudhra's EM DV/OV/EV TLS CA and EM OV CS CA, generations G3B and G3C. Each exists as two certificates (one signed by emSign, one by Sectigo) and each can be re-encoded without any key. This gives **48 distinct certificates**, identified below by their SHA-1 thumbprint, the value stored in `cert_thumbprint`.

**How a certificate's trust is recorded.** Each row in `ca_cert_store` has an `issuer_id` column — the `cert_id` of whichever other row signed it. That turns the table into a tree: starting from any certificate, you can walk `issuer_id` upward to its issuer, and its issuer's issuer, and so on. The queries below walk that tree in both directions: upward from the 48 affected certificates to find anything issued beneath them, and separately, for the one case that tree-walking can't reach (Keymanager's Query 4 below), by matching certificate identity directly.

**Three ways an affected certificate shows up, not two.** When a partner's certificate is accepted during onboarding, Keymanager does not just validate it and store it — it also re-signs the partner's key with MOSIP's own signing certificate and issues a new, MOSIP-signed certificate. That resigned certificate is:

1. recorded in `keymgr.partner_cert_store` and
2. **also inserted into `keymgr.ca_cert_store` itself**, through the exact same code path used to upload a CA or sub-CA certificate — because Keymanager bundles it together with its own signing certificate and root and feeds that bundle into the CA-upload function.

The `ca_cert_store` copy's `issuer_id` points to MOSIP's own signing certificate, not to the eMudhra chain that justified issuing it — so it cannot be found by walking `issuer_id` the way the original 48 and their sub-CAs can be. Keymanager's Query 4 below explains how it's found instead.

**This resigned certificate is then distributed further.** Keymanager publishes it over a sync event that ID Authentication (IDA) and Masterdata both subscribe to, and each stores its own independent copy — with its own locally-generated row ID — in its own `ca_cert_store`. The certificate bytes are identical, so its `cert_thumbprint` is identical everywhere it lands, even though nothing else about the row matches across databases.

## Impact

Compromised keys can issue certificates that chain to a trusted root, and a certificate chaining to `ca_cert_store` is accepted.

## Resolution

Exposure depends on the data stored, not on a code version, so remediation is a data clean-up of the affected tables as described under Workarounds / Mitigations below.

Additional advisories covering the remaining remediation activities may follow after the relevant procedures are validated and approved.

## Workarounds / Mitigations

Each database below has its own queries and clean-up steps, explained one at a time. Run Keymanager's section fully first — IDA's and Master's Step 0 needs the file it produces.

> **Note**: **Backup requirement**: Before running any `DELETE` statement, take a table-level backup of every table that this procedure modifies: `keymgr.ca_cert_store`, `keymgr.partner_cert_store`, `ida.ca_cert_store`, and `master.ca_cert_store`. Back up these affected tables only; a full database backup is not required. The database-specific steps below then create targeted backups of the rows identified for deletion.

> **Note**: **Country-specific advisory**: If a country-specific advisory has been issued, follow that advisory in addition to the procedures explained here. It may contain deployment-specific requirements, sequencing, and approval steps.

### Keymanager (`mosip_keymgr`)

There are four things to find here, each explained separately below: the affected CA certificates themselves, any sub-CA MOSIP stored beneath them, MOSIP-signed partner certificates issued through that chain, and — the one that's easy to miss — the copy of each of those MOSIP-signed certificates that Keymanager *also* stores back into `ca_cert_store` itself.

#### Query 1 — Which of the 48 affected certificates are stored here

This is a direct lookup: does `ca_cert_store` hold a row whose `cert_thumbprint` matches one of the 48 published eMudhra values? No logic beyond a match — `emudhra_thumbprints` here is just that fixed list of 48, written as literal values.

```sql
-- Keymanager: Q1. Affected eMudhra CA certificates (the 48 listed thumbprints)
WITH emudhra_thumbprints(t) AS (
  VALUES
    ('0d785403c33761c9f4ee73dc923e0f4fddf5a9df'),
    ('1396be1372bc93dfa2a433ca964dba91548a6e57'),
    ('19069bd6533bff93fb67c71fb3376b4ea7402c3b'),
    ('1d2bb1a880601360a7d6abf162b74808c8cc29f7'),
    ('1f4a5d178f8b6a8ef0f6784155bd5fea91158b12'),
    ('2341e62870b198e28db7ec129b01b9c6f04c3c32'),
    ('2bb7071990ded610042bfdd10f37f0b056343b6a'),
    ('305fc1e253dcab71b95d4995dae3cb09d562f22a'),
    ('3c55606eadb04b1e44129f394c628f7d5c6ac0d8'),
    ('3def6bea3e6fe9e16b974fe3c056efa6f4e589c7'),
    ('423db31091b2c554f3808f4ac354879a5af082bc'),
    ('45581e4b1a1a994b1721c332ed3542e37b91f63a'),
    ('4641bc54436cdad5b73428dfbec3d6b010764433'),
    ('4b0944c14f8c2ccba4e4f32104ad920fa15ee331'),
    ('510d4565cf386c59adffb978cd2c3c11dbccf7f8'),
    ('538f136f4020a392fcfedc08de86cfca230b24e0'),
    ('559f598140bed0fbfc6f61cc7f93c5b4059292d5'),
    ('59cfb1046c541848be4cec3e93d9d0342724c0f7'),
    ('5a46f253c4d488439e5f19464a46461c7f9297d1'),
    ('5aeaa53c375ce6931efc6fc02dd4ea4e3a8724fa'),
    ('5dfa19197d1c1cf629af7c0cd865543c5050227c'),
    ('5f014e0db3bb8f950e0598ab280846d383fc57be'),
    ('6bf520bc0fe2ef3e6602f02ad138830eae14b477'),
    ('768980acb66da46b4318e8e84c1d6298f97bb684'),
    ('7fcc31aab874ce6c8ee8584f54cfd08646b54117'),
    ('7fde64753a957b98f172fd2ab0d922551909c7ba'),
    ('80f418f9e6298975095634befeb84e44bc32d714'),
    ('8588708e875a1f8aa83524f3559080f7e17068c7'),
    ('8919a0135c164e8d62a407b0a91a2c6b215f964b'),
    ('8ad23bc78845d6faae1d534bac89f0e36ba55a11'),
    ('9923001d34116187ae1360355c24ee148d325ae7'),
    ('a7c399b001ce07e180b2f2fc3d2c2ffe4e8b28f4'),
    ('a83435a84a39b53b83860a23b24a30a4fb51d695'),
    ('a99b289464f3b44343270a7a1e910f02370483fe'),
    ('af0a26e3b114f4d3a05b16db311a7004fc97a65b'),
    ('b024e47c17056f8adc7b9293abbc385108376e38'),
    ('b577894ebdc1355df7e5e2ce79704a62689bb58b'),
    ('b8d907ccf903e1e13415a512d5c703836a8b7da7'),
    ('c988f3d0cc1629ffc43165d6464c9b6ef73d6e48'),
    ('d21e1a0ef411cf174442f57176c6a6c43de0c21c'),
    ('d33195a244046a3263fb5e0e83c6803a5b2e7bc3'),
    ('dfb9b1d2e1fe344704b4fca63355aa71d1d5cacf'),
    ('e3c5e88965ff1d14a7002f22ca1bbcd29d58c3dc'),
    ('ea2b7fecbe81e2d80d7364d0ebf92737ce775191'),
    ('ee26d7ae3cc71718f6e07d7d0095076f0c158f63'),
    ('f33acd1f5d31aa81ac18c72c928446226d3d5914'),
    ('f3da3bbdc9ae4c4cd5db832c36fec410aa9963bf'),
    ('f7d330333527e7af7c15fce5f2382a56757c473f')
)
SELECT cert_id, cert_subject, cert_issuer, cert_thumbprint, partner_domain, is_deleted
FROM keymgr.ca_cert_store
WHERE lower(cert_thumbprint) IN (SELECT t FROM emudhra_thumbprints);
```

#### Query 2 — Certificates signed by an affected certificate, at any depth

A certificate's `issuer_id` points to the `cert_id` of whoever signed it — the table is a tree, not a flat list. This query starts from Query 1's result and repeatedly asks "who did I just find sign?", adding each answer and repeating against the new, larger set, until nothing new turns up. That catches a sub-CA signed by one of the 48, a sub-sub-CA signed by that sub-CA, and so on — not just one level down. The result excludes the original 48 themselves, so it shows only what sits beneath them.

```sql
-- Keymanager: Q2. Intermediate CAs stored beneath an affected CA (any depth)
WITH RECURSIVE emudhra_thumbprints(t) AS (
  VALUES
    ('0d785403c33761c9f4ee73dc923e0f4fddf5a9df'),
    ('1396be1372bc93dfa2a433ca964dba91548a6e57'),
    ('19069bd6533bff93fb67c71fb3376b4ea7402c3b'),
    ('1d2bb1a880601360a7d6abf162b74808c8cc29f7'),
    ('1f4a5d178f8b6a8ef0f6784155bd5fea91158b12'),
    ('2341e62870b198e28db7ec129b01b9c6f04c3c32'),
    ('2bb7071990ded610042bfdd10f37f0b056343b6a'),
    ('305fc1e253dcab71b95d4995dae3cb09d562f22a'),
    ('3c55606eadb04b1e44129f394c628f7d5c6ac0d8'),
    ('3def6bea3e6fe9e16b974fe3c056efa6f4e589c7'),
    ('423db31091b2c554f3808f4ac354879a5af082bc'),
    ('45581e4b1a1a994b1721c332ed3542e37b91f63a'),
    ('4641bc54436cdad5b73428dfbec3d6b010764433'),
    ('4b0944c14f8c2ccba4e4f32104ad920fa15ee331'),
    ('510d4565cf386c59adffb978cd2c3c11dbccf7f8'),
    ('538f136f4020a392fcfedc08de86cfca230b24e0'),
    ('559f598140bed0fbfc6f61cc7f93c5b4059292d5'),
    ('59cfb1046c541848be4cec3e93d9d0342724c0f7'),
    ('5a46f253c4d488439e5f19464a46461c7f9297d1'),
    ('5aeaa53c375ce6931efc6fc02dd4ea4e3a8724fa'),
    ('5dfa19197d1c1cf629af7c0cd865543c5050227c'),
    ('5f014e0db3bb8f950e0598ab280846d383fc57be'),
    ('6bf520bc0fe2ef3e6602f02ad138830eae14b477'),
    ('768980acb66da46b4318e8e84c1d6298f97bb684'),
    ('7fcc31aab874ce6c8ee8584f54cfd08646b54117'),
    ('7fde64753a957b98f172fd2ab0d922551909c7ba'),
    ('80f418f9e6298975095634befeb84e44bc32d714'),
    ('8588708e875a1f8aa83524f3559080f7e17068c7'),
    ('8919a0135c164e8d62a407b0a91a2c6b215f964b'),
    ('8ad23bc78845d6faae1d534bac89f0e36ba55a11'),
    ('9923001d34116187ae1360355c24ee148d325ae7'),
    ('a7c399b001ce07e180b2f2fc3d2c2ffe4e8b28f4'),
    ('a83435a84a39b53b83860a23b24a30a4fb51d695'),
    ('a99b289464f3b44343270a7a1e910f02370483fe'),
    ('af0a26e3b114f4d3a05b16db311a7004fc97a65b'),
    ('b024e47c17056f8adc7b9293abbc385108376e38'),
    ('b577894ebdc1355df7e5e2ce79704a62689bb58b'),
    ('b8d907ccf903e1e13415a512d5c703836a8b7da7'),
    ('c988f3d0cc1629ffc43165d6464c9b6ef73d6e48'),
    ('d21e1a0ef411cf174442f57176c6a6c43de0c21c'),
    ('d33195a244046a3263fb5e0e83c6803a5b2e7bc3'),
    ('dfb9b1d2e1fe344704b4fca63355aa71d1d5cacf'),
    ('e3c5e88965ff1d14a7002f22ca1bbcd29d58c3dc'),
    ('ea2b7fecbe81e2d80d7364d0ebf92737ce775191'),
    ('ee26d7ae3cc71718f6e07d7d0095076f0c158f63'),
    ('f33acd1f5d31aa81ac18c72c928446226d3d5914'),
    ('f3da3bbdc9ae4c4cd5db832c36fec410aa9963bf'),
    ('f7d330333527e7af7c15fce5f2382a56757c473f')
),
affected AS (
  SELECT cert_id FROM keymgr.ca_cert_store WHERE lower(cert_thumbprint) IN (SELECT t FROM emudhra_thumbprints)
  UNION
  SELECT c.cert_id FROM keymgr.ca_cert_store c JOIN affected a ON c.issuer_id = a.cert_id
)
SELECT cert_id, cert_subject, cert_issuer, cert_thumbprint, partner_domain, is_deleted
FROM keymgr.ca_cert_store
WHERE cert_id IN (SELECT cert_id FROM affected)
  AND lower(cert_thumbprint) NOT IN (SELECT t FROM emudhra_thumbprints);
```

>**Note**: If Keymanager `Query 1` & `Query 2` return no rows, no affected eMudhra certificate is stored in `mosip_keymgr`. **Do not proceed with the remaining cleanup actions for this advisory.**
>
> **Exception — resuming an interrupted clean-up**: if the Keymanager clean-up below was already completed, empty results are expected, because the rows have been deleted. In that case the backup tables `keymgr.bak_emudhra_ca_cert_store` and `keymgr.bak_emudhra_partner_cert_store` still exist. Do not repeat the Keymanager steps; export `emudhra_ca_rows.csv` from `keymgr.bak_emudhra_ca_cert_store` (see the export at the end of the Keymanager clean-up) if you do not already have it, and continue with IDA and Master.

#### Query 3 — Partner certificates MOSIP itself signed under an affected certificate

When a partner's certificate is accepted, Keymanager re-signs the partner's key with MOSIP's own signing certificate and records the result in `partner_cert_store`. That row's `issuer_id` still points back to whichever certificate in `ca_cert_store` issued the partner's *original* certificate — so this query reuses the same affected set from Query 1 and Query 2 (the 48, plus anything signed beneath them) and checks `partner_cert_store.issuer_id` against it.

```sql
-- Keymanager: Q3. MOSIP-signed partner certificates issued under an affected CA
WITH RECURSIVE emudhra_thumbprints(t) AS (
  VALUES
    ('0d785403c33761c9f4ee73dc923e0f4fddf5a9df'),
    ('1396be1372bc93dfa2a433ca964dba91548a6e57'),
    ('19069bd6533bff93fb67c71fb3376b4ea7402c3b'),
    ('1d2bb1a880601360a7d6abf162b74808c8cc29f7'),
    ('1f4a5d178f8b6a8ef0f6784155bd5fea91158b12'),
    ('2341e62870b198e28db7ec129b01b9c6f04c3c32'),
    ('2bb7071990ded610042bfdd10f37f0b056343b6a'),
    ('305fc1e253dcab71b95d4995dae3cb09d562f22a'),
    ('3c55606eadb04b1e44129f394c628f7d5c6ac0d8'),
    ('3def6bea3e6fe9e16b974fe3c056efa6f4e589c7'),
    ('423db31091b2c554f3808f4ac354879a5af082bc'),
    ('45581e4b1a1a994b1721c332ed3542e37b91f63a'),
    ('4641bc54436cdad5b73428dfbec3d6b010764433'),
    ('4b0944c14f8c2ccba4e4f32104ad920fa15ee331'),
    ('510d4565cf386c59adffb978cd2c3c11dbccf7f8'),
    ('538f136f4020a392fcfedc08de86cfca230b24e0'),
    ('559f598140bed0fbfc6f61cc7f93c5b4059292d5'),
    ('59cfb1046c541848be4cec3e93d9d0342724c0f7'),
    ('5a46f253c4d488439e5f19464a46461c7f9297d1'),
    ('5aeaa53c375ce6931efc6fc02dd4ea4e3a8724fa'),
    ('5dfa19197d1c1cf629af7c0cd865543c5050227c'),
    ('5f014e0db3bb8f950e0598ab280846d383fc57be'),
    ('6bf520bc0fe2ef3e6602f02ad138830eae14b477'),
    ('768980acb66da46b4318e8e84c1d6298f97bb684'),
    ('7fcc31aab874ce6c8ee8584f54cfd08646b54117'),
    ('7fde64753a957b98f172fd2ab0d922551909c7ba'),
    ('80f418f9e6298975095634befeb84e44bc32d714'),
    ('8588708e875a1f8aa83524f3559080f7e17068c7'),
    ('8919a0135c164e8d62a407b0a91a2c6b215f964b'),
    ('8ad23bc78845d6faae1d534bac89f0e36ba55a11'),
    ('9923001d34116187ae1360355c24ee148d325ae7'),
    ('a7c399b001ce07e180b2f2fc3d2c2ffe4e8b28f4'),
    ('a83435a84a39b53b83860a23b24a30a4fb51d695'),
    ('a99b289464f3b44343270a7a1e910f02370483fe'),
    ('af0a26e3b114f4d3a05b16db311a7004fc97a65b'),
    ('b024e47c17056f8adc7b9293abbc385108376e38'),
    ('b577894ebdc1355df7e5e2ce79704a62689bb58b'),
    ('b8d907ccf903e1e13415a512d5c703836a8b7da7'),
    ('c988f3d0cc1629ffc43165d6464c9b6ef73d6e48'),
    ('d21e1a0ef411cf174442f57176c6a6c43de0c21c'),
    ('d33195a244046a3263fb5e0e83c6803a5b2e7bc3'),
    ('dfb9b1d2e1fe344704b4fca63355aa71d1d5cacf'),
    ('e3c5e88965ff1d14a7002f22ca1bbcd29d58c3dc'),
    ('ea2b7fecbe81e2d80d7364d0ebf92737ce775191'),
    ('ee26d7ae3cc71718f6e07d7d0095076f0c158f63'),
    ('f33acd1f5d31aa81ac18c72c928446226d3d5914'),
    ('f3da3bbdc9ae4c4cd5db832c36fec410aa9963bf'),
    ('f7d330333527e7af7c15fce5f2382a56757c473f')
),
affected AS (
  SELECT cert_id FROM keymgr.ca_cert_store WHERE lower(cert_thumbprint) IN (SELECT t FROM emudhra_thumbprints)
  UNION
  SELECT c.cert_id FROM keymgr.ca_cert_store c JOIN affected a ON c.issuer_id = a.cert_id
)
SELECT cert_id, partner_domain, cert_subject, cert_issuer, cert_not_after, cert_thumbprint, is_deleted
FROM keymgr.partner_cert_store
WHERE issuer_id IN (SELECT cert_id FROM affected);
```

#### Query 4 — The MOSIP-signed certificate's own copy in this table

This is the one worth reading carefully. When Keymanager re-signs a partner's certificate (Query 3), it does not only record it in `partner_cert_store` — it also inserts that same resigned certificate into `ca_cert_store` itself, as its own row, through the same code path used to upload a CA or sub-CA certificate. That new row's `issuer_id` points to MOSIP's own signing certificate, not to the eMudhra chain that justified issuing it in the first place — so it is invisible to Query 2, which can only follow `issuer_id` pointers that actually lead back to the 48. The only way to find it is by matching the partner's identity: the resigned certificate keeps the exact same `cert_subject` as the original, so this query joins `ca_cert_store` back to the Query 3 results on `cert_subject` and `partner_domain`, and excludes anything already found by Query 1/Query 2 so the two don't overlap.

```sql
-- Keymanager: Q4. Orphan ca_cert_store entries for those same MOSIP-signed certificates
-- Why this is needed: when a partner certificate is accepted, Keymanager re-signs it with
-- MOSIP's own key and separately inserts that resigned certificate into ca_cert_store itself
-- (ca_cert_type = INTERMEDIATE), through the same code path used for CA uploads. Its issuer_id
-- points to MOSIP's own signing certificate, not to the eMudhra chain, so Q1/Q2 cannot find it
-- by walking issuer_id. It is found instead by matching the partner's identity (cert_subject +
-- partner_domain, which the resigned certificate keeps unchanged) against the rows Q3 found.
WITH RECURSIVE emudhra_thumbprints(t) AS (
  VALUES
    ('0d785403c33761c9f4ee73dc923e0f4fddf5a9df'),
    ('1396be1372bc93dfa2a433ca964dba91548a6e57'),
    ('19069bd6533bff93fb67c71fb3376b4ea7402c3b'),
    ('1d2bb1a880601360a7d6abf162b74808c8cc29f7'),
    ('1f4a5d178f8b6a8ef0f6784155bd5fea91158b12'),
    ('2341e62870b198e28db7ec129b01b9c6f04c3c32'),
    ('2bb7071990ded610042bfdd10f37f0b056343b6a'),
    ('305fc1e253dcab71b95d4995dae3cb09d562f22a'),
    ('3c55606eadb04b1e44129f394c628f7d5c6ac0d8'),
    ('3def6bea3e6fe9e16b974fe3c056efa6f4e589c7'),
    ('423db31091b2c554f3808f4ac354879a5af082bc'),
    ('45581e4b1a1a994b1721c332ed3542e37b91f63a'),
    ('4641bc54436cdad5b73428dfbec3d6b010764433'),
    ('4b0944c14f8c2ccba4e4f32104ad920fa15ee331'),
    ('510d4565cf386c59adffb978cd2c3c11dbccf7f8'),
    ('538f136f4020a392fcfedc08de86cfca230b24e0'),
    ('559f598140bed0fbfc6f61cc7f93c5b4059292d5'),
    ('59cfb1046c541848be4cec3e93d9d0342724c0f7'),
    ('5a46f253c4d488439e5f19464a46461c7f9297d1'),
    ('5aeaa53c375ce6931efc6fc02dd4ea4e3a8724fa'),
    ('5dfa19197d1c1cf629af7c0cd865543c5050227c'),
    ('5f014e0db3bb8f950e0598ab280846d383fc57be'),
    ('6bf520bc0fe2ef3e6602f02ad138830eae14b477'),
    ('768980acb66da46b4318e8e84c1d6298f97bb684'),
    ('7fcc31aab874ce6c8ee8584f54cfd08646b54117'),
    ('7fde64753a957b98f172fd2ab0d922551909c7ba'),
    ('80f418f9e6298975095634befeb84e44bc32d714'),
    ('8588708e875a1f8aa83524f3559080f7e17068c7'),
    ('8919a0135c164e8d62a407b0a91a2c6b215f964b'),
    ('8ad23bc78845d6faae1d534bac89f0e36ba55a11'),
    ('9923001d34116187ae1360355c24ee148d325ae7'),
    ('a7c399b001ce07e180b2f2fc3d2c2ffe4e8b28f4'),
    ('a83435a84a39b53b83860a23b24a30a4fb51d695'),
    ('a99b289464f3b44343270a7a1e910f02370483fe'),
    ('af0a26e3b114f4d3a05b16db311a7004fc97a65b'),
    ('b024e47c17056f8adc7b9293abbc385108376e38'),
    ('b577894ebdc1355df7e5e2ce79704a62689bb58b'),
    ('b8d907ccf903e1e13415a512d5c703836a8b7da7'),
    ('c988f3d0cc1629ffc43165d6464c9b6ef73d6e48'),
    ('d21e1a0ef411cf174442f57176c6a6c43de0c21c'),
    ('d33195a244046a3263fb5e0e83c6803a5b2e7bc3'),
    ('dfb9b1d2e1fe344704b4fca63355aa71d1d5cacf'),
    ('e3c5e88965ff1d14a7002f22ca1bbcd29d58c3dc'),
    ('ea2b7fecbe81e2d80d7364d0ebf92737ce775191'),
    ('ee26d7ae3cc71718f6e07d7d0095076f0c158f63'),
    ('f33acd1f5d31aa81ac18c72c928446226d3d5914'),
    ('f3da3bbdc9ae4c4cd5db832c36fec410aa9963bf'),
    ('f7d330333527e7af7c15fce5f2382a56757c473f')
),
affected AS (
  SELECT cert_id FROM keymgr.ca_cert_store WHERE lower(cert_thumbprint) IN (SELECT t FROM emudhra_thumbprints)
  UNION
  SELECT c.cert_id FROM keymgr.ca_cert_store c JOIN affected a ON c.issuer_id = a.cert_id
)
SELECT c.cert_id, c.cert_subject, c.cert_issuer, c.cert_thumbprint, c.partner_domain, c.ca_cert_type, c.is_deleted
FROM keymgr.ca_cert_store c
JOIN keymgr.partner_cert_store p
  ON c.cert_subject = p.cert_subject
 AND c.partner_domain = p.partner_domain
WHERE p.issuer_id IN (SELECT cert_id FROM affected)
  AND c.cert_id NOT IN (SELECT cert_id FROM affected);
```

**Clean up** — four steps, in order. Nothing is deleted until step 4. **Do this section before IDA or Master below** — they need a file this produces.

> **Note**: Pause partner onboarding (partner certificate uploads) from before Step 1 until the services have been restarted after the clean-up, and run Step 1 and Step 2 back to back. Keymanager writes a re-signed copy of every accepted partner certificate into `ca_cert_store`; a partner accepted between the two backups would be captured in one backup but not the other, and its trusted copy would survive the clean-up.

**Step 1** — back up the affected `ca_cert_store` rows (covers Query 1, Query 2 and Query 4 together — no data changed):

```sql
CREATE TABLE keymgr.bak_emudhra_ca_cert_store AS
WITH RECURSIVE emudhra_thumbprints(t) AS (
  VALUES
    ('0d785403c33761c9f4ee73dc923e0f4fddf5a9df'),
    ('1396be1372bc93dfa2a433ca964dba91548a6e57'),
    ('19069bd6533bff93fb67c71fb3376b4ea7402c3b'),
    ('1d2bb1a880601360a7d6abf162b74808c8cc29f7'),
    ('1f4a5d178f8b6a8ef0f6784155bd5fea91158b12'),
    ('2341e62870b198e28db7ec129b01b9c6f04c3c32'),
    ('2bb7071990ded610042bfdd10f37f0b056343b6a'),
    ('305fc1e253dcab71b95d4995dae3cb09d562f22a'),
    ('3c55606eadb04b1e44129f394c628f7d5c6ac0d8'),
    ('3def6bea3e6fe9e16b974fe3c056efa6f4e589c7'),
    ('423db31091b2c554f3808f4ac354879a5af082bc'),
    ('45581e4b1a1a994b1721c332ed3542e37b91f63a'),
    ('4641bc54436cdad5b73428dfbec3d6b010764433'),
    ('4b0944c14f8c2ccba4e4f32104ad920fa15ee331'),
    ('510d4565cf386c59adffb978cd2c3c11dbccf7f8'),
    ('538f136f4020a392fcfedc08de86cfca230b24e0'),
    ('559f598140bed0fbfc6f61cc7f93c5b4059292d5'),
    ('59cfb1046c541848be4cec3e93d9d0342724c0f7'),
    ('5a46f253c4d488439e5f19464a46461c7f9297d1'),
    ('5aeaa53c375ce6931efc6fc02dd4ea4e3a8724fa'),
    ('5dfa19197d1c1cf629af7c0cd865543c5050227c'),
    ('5f014e0db3bb8f950e0598ab280846d383fc57be'),
    ('6bf520bc0fe2ef3e6602f02ad138830eae14b477'),
    ('768980acb66da46b4318e8e84c1d6298f97bb684'),
    ('7fcc31aab874ce6c8ee8584f54cfd08646b54117'),
    ('7fde64753a957b98f172fd2ab0d922551909c7ba'),
    ('80f418f9e6298975095634befeb84e44bc32d714'),
    ('8588708e875a1f8aa83524f3559080f7e17068c7'),
    ('8919a0135c164e8d62a407b0a91a2c6b215f964b'),
    ('8ad23bc78845d6faae1d534bac89f0e36ba55a11'),
    ('9923001d34116187ae1360355c24ee148d325ae7'),
    ('a7c399b001ce07e180b2f2fc3d2c2ffe4e8b28f4'),
    ('a83435a84a39b53b83860a23b24a30a4fb51d695'),
    ('a99b289464f3b44343270a7a1e910f02370483fe'),
    ('af0a26e3b114f4d3a05b16db311a7004fc97a65b'),
    ('b024e47c17056f8adc7b9293abbc385108376e38'),
    ('b577894ebdc1355df7e5e2ce79704a62689bb58b'),
    ('b8d907ccf903e1e13415a512d5c703836a8b7da7'),
    ('c988f3d0cc1629ffc43165d6464c9b6ef73d6e48'),
    ('d21e1a0ef411cf174442f57176c6a6c43de0c21c'),
    ('d33195a244046a3263fb5e0e83c6803a5b2e7bc3'),
    ('dfb9b1d2e1fe344704b4fca63355aa71d1d5cacf'),
    ('e3c5e88965ff1d14a7002f22ca1bbcd29d58c3dc'),
    ('ea2b7fecbe81e2d80d7364d0ebf92737ce775191'),
    ('ee26d7ae3cc71718f6e07d7d0095076f0c158f63'),
    ('f33acd1f5d31aa81ac18c72c928446226d3d5914'),
    ('f3da3bbdc9ae4c4cd5db832c36fec410aa9963bf'),
    ('f7d330333527e7af7c15fce5f2382a56757c473f')
),
affected AS (
  SELECT cert_id FROM keymgr.ca_cert_store WHERE lower(cert_thumbprint) IN (SELECT t FROM emudhra_thumbprints)
  UNION
  SELECT c.cert_id FROM keymgr.ca_cert_store c JOIN affected a ON c.issuer_id = a.cert_id
)
SELECT c.* FROM keymgr.ca_cert_store c
WHERE c.cert_id IN (SELECT cert_id FROM affected)
   OR c.cert_id IN (
        SELECT c2.cert_id FROM keymgr.ca_cert_store c2
        JOIN keymgr.partner_cert_store p ON c2.cert_subject = p.cert_subject AND c2.partner_domain = p.partner_domain
        WHERE p.issuer_id IN (SELECT cert_id FROM affected)
      );
```

**Step 2** — back up the affected `partner_cert_store` rows (covers Query 3):

```sql
CREATE TABLE keymgr.bak_emudhra_partner_cert_store AS
WITH RECURSIVE emudhra_thumbprints(t) AS (
  VALUES
    ('0d785403c33761c9f4ee73dc923e0f4fddf5a9df'),
    ('1396be1372bc93dfa2a433ca964dba91548a6e57'),
    ('19069bd6533bff93fb67c71fb3376b4ea7402c3b'),
    ('1d2bb1a880601360a7d6abf162b74808c8cc29f7'),
    ('1f4a5d178f8b6a8ef0f6784155bd5fea91158b12'),
    ('2341e62870b198e28db7ec129b01b9c6f04c3c32'),
    ('2bb7071990ded610042bfdd10f37f0b056343b6a'),
    ('305fc1e253dcab71b95d4995dae3cb09d562f22a'),
    ('3c55606eadb04b1e44129f394c628f7d5c6ac0d8'),
    ('3def6bea3e6fe9e16b974fe3c056efa6f4e589c7'),
    ('423db31091b2c554f3808f4ac354879a5af082bc'),
    ('45581e4b1a1a994b1721c332ed3542e37b91f63a'),
    ('4641bc54436cdad5b73428dfbec3d6b010764433'),
    ('4b0944c14f8c2ccba4e4f32104ad920fa15ee331'),
    ('510d4565cf386c59adffb978cd2c3c11dbccf7f8'),
    ('538f136f4020a392fcfedc08de86cfca230b24e0'),
    ('559f598140bed0fbfc6f61cc7f93c5b4059292d5'),
    ('59cfb1046c541848be4cec3e93d9d0342724c0f7'),
    ('5a46f253c4d488439e5f19464a46461c7f9297d1'),
    ('5aeaa53c375ce6931efc6fc02dd4ea4e3a8724fa'),
    ('5dfa19197d1c1cf629af7c0cd865543c5050227c'),
    ('5f014e0db3bb8f950e0598ab280846d383fc57be'),
    ('6bf520bc0fe2ef3e6602f02ad138830eae14b477'),
    ('768980acb66da46b4318e8e84c1d6298f97bb684'),
    ('7fcc31aab874ce6c8ee8584f54cfd08646b54117'),
    ('7fde64753a957b98f172fd2ab0d922551909c7ba'),
    ('80f418f9e6298975095634befeb84e44bc32d714'),
    ('8588708e875a1f8aa83524f3559080f7e17068c7'),
    ('8919a0135c164e8d62a407b0a91a2c6b215f964b'),
    ('8ad23bc78845d6faae1d534bac89f0e36ba55a11'),
    ('9923001d34116187ae1360355c24ee148d325ae7'),
    ('a7c399b001ce07e180b2f2fc3d2c2ffe4e8b28f4'),
    ('a83435a84a39b53b83860a23b24a30a4fb51d695'),
    ('a99b289464f3b44343270a7a1e910f02370483fe'),
    ('af0a26e3b114f4d3a05b16db311a7004fc97a65b'),
    ('b024e47c17056f8adc7b9293abbc385108376e38'),
    ('b577894ebdc1355df7e5e2ce79704a62689bb58b'),
    ('b8d907ccf903e1e13415a512d5c703836a8b7da7'),
    ('c988f3d0cc1629ffc43165d6464c9b6ef73d6e48'),
    ('d21e1a0ef411cf174442f57176c6a6c43de0c21c'),
    ('d33195a244046a3263fb5e0e83c6803a5b2e7bc3'),
    ('dfb9b1d2e1fe344704b4fca63355aa71d1d5cacf'),
    ('e3c5e88965ff1d14a7002f22ca1bbcd29d58c3dc'),
    ('ea2b7fecbe81e2d80d7364d0ebf92737ce775191'),
    ('ee26d7ae3cc71718f6e07d7d0095076f0c158f63'),
    ('f33acd1f5d31aa81ac18c72c928446226d3d5914'),
    ('f3da3bbdc9ae4c4cd5db832c36fec410aa9963bf'),
    ('f7d330333527e7af7c15fce5f2382a56757c473f')
),
affected AS (
  SELECT cert_id FROM keymgr.ca_cert_store WHERE lower(cert_thumbprint) IN (SELECT t FROM emudhra_thumbprints)
  UNION
  SELECT c.cert_id FROM keymgr.ca_cert_store c JOIN affected a ON c.issuer_id = a.cert_id
)
SELECT p.* FROM keymgr.partner_cert_store p
WHERE p.issuer_id IN (SELECT cert_id FROM affected);
```

**Step 3** — review both backups before deleting anything:

```sql
SELECT * FROM keymgr.bak_emudhra_ca_cert_store;
```

```sql
SELECT * FROM keymgr.bak_emudhra_partner_cert_store;
```

**Step 4** — delete, once both backups look right. `partner_cert_store` first, so nothing is left pointing at an already-deleted `ca_cert_store` row in the meantime:

```sql
DELETE FROM keymgr.partner_cert_store WHERE cert_id IN (SELECT cert_id FROM keymgr.bak_emudhra_partner_cert_store);
```

```sql
DELETE FROM keymgr.ca_cert_store WHERE cert_id IN (SELECT cert_id FROM keymgr.bak_emudhra_ca_cert_store);
```

```sql
SELECT 'ca_cert_store deleted' AS what, count(*) FROM keymgr.bak_emudhra_ca_cert_store;
```

```sql
SELECT 'partner_cert_store deleted' AS what, count(*) FROM keymgr.bak_emudhra_partner_cert_store;
```

**Export this result for IDA and Master, before deleting or right after — the backup table still has the rows either way:**

```sql
-- Run in psql, connected to mosip_keymgr. DBeaver: right-click the table -> Export Data -> CSV.
\copy (SELECT cert_id, cert_subject, cert_issuer, cert_thumbprint, partner_domain, ca_cert_type, is_deleted FROM keymgr.bak_emudhra_ca_cert_store) TO 'emudhra_ca_rows.csv' CSV HEADER
```

This writes `emudhra_ca_rows.csv` to your current directory . Copy that file to wherever you'll run the IDA and Master sections below.

### ID Authentication (IDA) (`mosip_ida`)

**Step 0 — load Keymanager's results in.** `ID Authentication (IDA)` has no `partner_cert_store` of its own, so it has no local way to find the certificates Query 4 in the Keymanager section found. The only way to carry that answer across is a file: `mosip_keymgr`, `mosip_ida` and the others are separate databases, and plain SQL cannot query across them. With `emudhra_ca_rows.csv` (produced at the end of the Keymanager section) in your current directory, connected to `mosip_ida`, create a small table to hold it:

```sql
DROP TABLE IF EXISTS ida.stg_emudhra_keymgr_rows;
CREATE TABLE ida.stg_emudhra_keymgr_rows (
  keymgr_cert_id  varchar(36),
  cert_subject    varchar(500),
  cert_issuer     varchar(500),
  cert_thumbprint varchar(100),
  partner_domain  varchar(36),
  ca_cert_type    varchar(25),
  is_deleted      boolean
);
```

and load the file into it:

```sql
-- Run in psql, connected to mosip_ida, with emudhra_ca_rows.csv in the current directory.
-- DBeaver: right-click stg_emudhra_keymgr_rows -> Import Data -> CSV -> point it at the file.
\copy ida.stg_emudhra_keymgr_rows FROM 'emudhra_ca_rows.csv' CSV HEADER
```

#### Query 1 — Which of the 48 affected certificates are stored here

Same as Keymanager's Query 1: a direct lookup against the same fixed list of 48 thumbprints, run locally against `ida.ca_cert_store`.

```sql
-- ID Authentication (IDA): Q1. Affected eMudhra CA certificates (the 48 listed thumbprints)
WITH emudhra_thumbprints(t) AS (
  VALUES
    ('0d785403c33761c9f4ee73dc923e0f4fddf5a9df'),
    ('1396be1372bc93dfa2a433ca964dba91548a6e57'),
    ('19069bd6533bff93fb67c71fb3376b4ea7402c3b'),
    ('1d2bb1a880601360a7d6abf162b74808c8cc29f7'),
    ('1f4a5d178f8b6a8ef0f6784155bd5fea91158b12'),
    ('2341e62870b198e28db7ec129b01b9c6f04c3c32'),
    ('2bb7071990ded610042bfdd10f37f0b056343b6a'),
    ('305fc1e253dcab71b95d4995dae3cb09d562f22a'),
    ('3c55606eadb04b1e44129f394c628f7d5c6ac0d8'),
    ('3def6bea3e6fe9e16b974fe3c056efa6f4e589c7'),
    ('423db31091b2c554f3808f4ac354879a5af082bc'),
    ('45581e4b1a1a994b1721c332ed3542e37b91f63a'),
    ('4641bc54436cdad5b73428dfbec3d6b010764433'),
    ('4b0944c14f8c2ccba4e4f32104ad920fa15ee331'),
    ('510d4565cf386c59adffb978cd2c3c11dbccf7f8'),
    ('538f136f4020a392fcfedc08de86cfca230b24e0'),
    ('559f598140bed0fbfc6f61cc7f93c5b4059292d5'),
    ('59cfb1046c541848be4cec3e93d9d0342724c0f7'),
    ('5a46f253c4d488439e5f19464a46461c7f9297d1'),
    ('5aeaa53c375ce6931efc6fc02dd4ea4e3a8724fa'),
    ('5dfa19197d1c1cf629af7c0cd865543c5050227c'),
    ('5f014e0db3bb8f950e0598ab280846d383fc57be'),
    ('6bf520bc0fe2ef3e6602f02ad138830eae14b477'),
    ('768980acb66da46b4318e8e84c1d6298f97bb684'),
    ('7fcc31aab874ce6c8ee8584f54cfd08646b54117'),
    ('7fde64753a957b98f172fd2ab0d922551909c7ba'),
    ('80f418f9e6298975095634befeb84e44bc32d714'),
    ('8588708e875a1f8aa83524f3559080f7e17068c7'),
    ('8919a0135c164e8d62a407b0a91a2c6b215f964b'),
    ('8ad23bc78845d6faae1d534bac89f0e36ba55a11'),
    ('9923001d34116187ae1360355c24ee148d325ae7'),
    ('a7c399b001ce07e180b2f2fc3d2c2ffe4e8b28f4'),
    ('a83435a84a39b53b83860a23b24a30a4fb51d695'),
    ('a99b289464f3b44343270a7a1e910f02370483fe'),
    ('af0a26e3b114f4d3a05b16db311a7004fc97a65b'),
    ('b024e47c17056f8adc7b9293abbc385108376e38'),
    ('b577894ebdc1355df7e5e2ce79704a62689bb58b'),
    ('b8d907ccf903e1e13415a512d5c703836a8b7da7'),
    ('c988f3d0cc1629ffc43165d6464c9b6ef73d6e48'),
    ('d21e1a0ef411cf174442f57176c6a6c43de0c21c'),
    ('d33195a244046a3263fb5e0e83c6803a5b2e7bc3'),
    ('dfb9b1d2e1fe344704b4fca63355aa71d1d5cacf'),
    ('e3c5e88965ff1d14a7002f22ca1bbcd29d58c3dc'),
    ('ea2b7fecbe81e2d80d7364d0ebf92737ce775191'),
    ('ee26d7ae3cc71718f6e07d7d0095076f0c158f63'),
    ('f33acd1f5d31aa81ac18c72c928446226d3d5914'),
    ('f3da3bbdc9ae4c4cd5db832c36fec410aa9963bf'),
    ('f7d330333527e7af7c15fce5f2382a56757c473f')
)
SELECT cert_id, cert_subject, cert_issuer, cert_thumbprint, partner_domain, is_deleted
FROM ida.ca_cert_store
WHERE lower(cert_thumbprint) IN (SELECT t FROM emudhra_thumbprints);
```

#### Query 2 — Certificates signed by an affected certificate, at any depth

Same logic as Keymanager's Query 2, run locally: follow `issuer_id` from Query 1's result, repeatedly, to find anything signed beneath an affected certificate in this database's own tree.

```sql
-- ID Authentication (IDA): Q2. Intermediate CAs stored beneath an affected CA (any depth)
WITH RECURSIVE emudhra_thumbprints(t) AS (
  VALUES
    ('0d785403c33761c9f4ee73dc923e0f4fddf5a9df'),
    ('1396be1372bc93dfa2a433ca964dba91548a6e57'),
    ('19069bd6533bff93fb67c71fb3376b4ea7402c3b'),
    ('1d2bb1a880601360a7d6abf162b74808c8cc29f7'),
    ('1f4a5d178f8b6a8ef0f6784155bd5fea91158b12'),
    ('2341e62870b198e28db7ec129b01b9c6f04c3c32'),
    ('2bb7071990ded610042bfdd10f37f0b056343b6a'),
    ('305fc1e253dcab71b95d4995dae3cb09d562f22a'),
    ('3c55606eadb04b1e44129f394c628f7d5c6ac0d8'),
    ('3def6bea3e6fe9e16b974fe3c056efa6f4e589c7'),
    ('423db31091b2c554f3808f4ac354879a5af082bc'),
    ('45581e4b1a1a994b1721c332ed3542e37b91f63a'),
    ('4641bc54436cdad5b73428dfbec3d6b010764433'),
    ('4b0944c14f8c2ccba4e4f32104ad920fa15ee331'),
    ('510d4565cf386c59adffb978cd2c3c11dbccf7f8'),
    ('538f136f4020a392fcfedc08de86cfca230b24e0'),
    ('559f598140bed0fbfc6f61cc7f93c5b4059292d5'),
    ('59cfb1046c541848be4cec3e93d9d0342724c0f7'),
    ('5a46f253c4d488439e5f19464a46461c7f9297d1'),
    ('5aeaa53c375ce6931efc6fc02dd4ea4e3a8724fa'),
    ('5dfa19197d1c1cf629af7c0cd865543c5050227c'),
    ('5f014e0db3bb8f950e0598ab280846d383fc57be'),
    ('6bf520bc0fe2ef3e6602f02ad138830eae14b477'),
    ('768980acb66da46b4318e8e84c1d6298f97bb684'),
    ('7fcc31aab874ce6c8ee8584f54cfd08646b54117'),
    ('7fde64753a957b98f172fd2ab0d922551909c7ba'),
    ('80f418f9e6298975095634befeb84e44bc32d714'),
    ('8588708e875a1f8aa83524f3559080f7e17068c7'),
    ('8919a0135c164e8d62a407b0a91a2c6b215f964b'),
    ('8ad23bc78845d6faae1d534bac89f0e36ba55a11'),
    ('9923001d34116187ae1360355c24ee148d325ae7'),
    ('a7c399b001ce07e180b2f2fc3d2c2ffe4e8b28f4'),
    ('a83435a84a39b53b83860a23b24a30a4fb51d695'),
    ('a99b289464f3b44343270a7a1e910f02370483fe'),
    ('af0a26e3b114f4d3a05b16db311a7004fc97a65b'),
    ('b024e47c17056f8adc7b9293abbc385108376e38'),
    ('b577894ebdc1355df7e5e2ce79704a62689bb58b'),
    ('b8d907ccf903e1e13415a512d5c703836a8b7da7'),
    ('c988f3d0cc1629ffc43165d6464c9b6ef73d6e48'),
    ('d21e1a0ef411cf174442f57176c6a6c43de0c21c'),
    ('d33195a244046a3263fb5e0e83c6803a5b2e7bc3'),
    ('dfb9b1d2e1fe344704b4fca63355aa71d1d5cacf'),
    ('e3c5e88965ff1d14a7002f22ca1bbcd29d58c3dc'),
    ('ea2b7fecbe81e2d80d7364d0ebf92737ce775191'),
    ('ee26d7ae3cc71718f6e07d7d0095076f0c158f63'),
    ('f33acd1f5d31aa81ac18c72c928446226d3d5914'),
    ('f3da3bbdc9ae4c4cd5db832c36fec410aa9963bf'),
    ('f7d330333527e7af7c15fce5f2382a56757c473f')
),
affected AS (
  SELECT cert_id FROM ida.ca_cert_store WHERE lower(cert_thumbprint) IN (SELECT t FROM emudhra_thumbprints)
  UNION
  SELECT c.cert_id FROM ida.ca_cert_store c JOIN affected a ON c.issuer_id = a.cert_id
)
SELECT cert_id, cert_subject, cert_issuer, cert_thumbprint, partner_domain, is_deleted
FROM ida.ca_cert_store
WHERE cert_id IN (SELECT cert_id FROM affected)
  AND lower(cert_thumbprint) NOT IN (SELECT t FROM emudhra_thumbprints);
```

#### Query 3 — Matching the certificates Keymanager already found

Keymanager's Query 1, Query 2 and Query 4 are distributed here over a certificate-sync event and stored as independent rows — each with its own locally-generated `cert_id` — but the underlying certificate bytes are identical, so `cert_thumbprint` is identical too, even though nothing else about the row matches. This query joins `ida.ca_cert_store` against the staging table loaded in Step 0, on `cert_thumbprint`, to find ID Authentication (IDA)'s own copies of everything Keymanager flagged — including the one row (the resigned partner certificate) that has no `issuer_id` link to the eMudhra chain at all and so could not be found by Query 1 or Query 2 alone.

```sql
-- ID Authentication (IDA): Q3. Entries matching the rows Keymanager already found (Q1 + Q2 + Q4 together)
-- Why: the certificates Keymanager's Q1/Q2/Q4 found are distributed to every subscriber of its
-- CA-certificate sync event (IDA, Master), and each stores its own independent copy -- a
-- different cert_id (generated locally), but the SAME certificate bytes, so the SAME
-- cert_thumbprint. ID Authentication (IDA) has no partner_cert_store of its own to re-derive this list from, so
-- it is matched here against the staging table imported from Keymanager's backup, by thumbprint.
SELECT c.cert_id, c.cert_subject, c.cert_issuer, c.cert_thumbprint, c.partner_domain, c.ca_cert_type, c.is_deleted
FROM ida.ca_cert_store c
JOIN ida.stg_emudhra_keymgr_rows s ON lower(c.cert_thumbprint) = lower(s.cert_thumbprint);
```

**Clean up** — three steps. Nothing is deleted until step 3.

**Step 1** — back up the affected rows (Query 1 + Query 2 + the imported Query 3 matches together; no data changed):

```sql
CREATE TABLE ida.bak_emudhra_ca_cert_store AS
WITH RECURSIVE emudhra_thumbprints(t) AS (
  VALUES
    ('0d785403c33761c9f4ee73dc923e0f4fddf5a9df'),
    ('1396be1372bc93dfa2a433ca964dba91548a6e57'),
    ('19069bd6533bff93fb67c71fb3376b4ea7402c3b'),
    ('1d2bb1a880601360a7d6abf162b74808c8cc29f7'),
    ('1f4a5d178f8b6a8ef0f6784155bd5fea91158b12'),
    ('2341e62870b198e28db7ec129b01b9c6f04c3c32'),
    ('2bb7071990ded610042bfdd10f37f0b056343b6a'),
    ('305fc1e253dcab71b95d4995dae3cb09d562f22a'),
    ('3c55606eadb04b1e44129f394c628f7d5c6ac0d8'),
    ('3def6bea3e6fe9e16b974fe3c056efa6f4e589c7'),
    ('423db31091b2c554f3808f4ac354879a5af082bc'),
    ('45581e4b1a1a994b1721c332ed3542e37b91f63a'),
    ('4641bc54436cdad5b73428dfbec3d6b010764433'),
    ('4b0944c14f8c2ccba4e4f32104ad920fa15ee331'),
    ('510d4565cf386c59adffb978cd2c3c11dbccf7f8'),
    ('538f136f4020a392fcfedc08de86cfca230b24e0'),
    ('559f598140bed0fbfc6f61cc7f93c5b4059292d5'),
    ('59cfb1046c541848be4cec3e93d9d0342724c0f7'),
    ('5a46f253c4d488439e5f19464a46461c7f9297d1'),
    ('5aeaa53c375ce6931efc6fc02dd4ea4e3a8724fa'),
    ('5dfa19197d1c1cf629af7c0cd865543c5050227c'),
    ('5f014e0db3bb8f950e0598ab280846d383fc57be'),
    ('6bf520bc0fe2ef3e6602f02ad138830eae14b477'),
    ('768980acb66da46b4318e8e84c1d6298f97bb684'),
    ('7fcc31aab874ce6c8ee8584f54cfd08646b54117'),
    ('7fde64753a957b98f172fd2ab0d922551909c7ba'),
    ('80f418f9e6298975095634befeb84e44bc32d714'),
    ('8588708e875a1f8aa83524f3559080f7e17068c7'),
    ('8919a0135c164e8d62a407b0a91a2c6b215f964b'),
    ('8ad23bc78845d6faae1d534bac89f0e36ba55a11'),
    ('9923001d34116187ae1360355c24ee148d325ae7'),
    ('a7c399b001ce07e180b2f2fc3d2c2ffe4e8b28f4'),
    ('a83435a84a39b53b83860a23b24a30a4fb51d695'),
    ('a99b289464f3b44343270a7a1e910f02370483fe'),
    ('af0a26e3b114f4d3a05b16db311a7004fc97a65b'),
    ('b024e47c17056f8adc7b9293abbc385108376e38'),
    ('b577894ebdc1355df7e5e2ce79704a62689bb58b'),
    ('b8d907ccf903e1e13415a512d5c703836a8b7da7'),
    ('c988f3d0cc1629ffc43165d6464c9b6ef73d6e48'),
    ('d21e1a0ef411cf174442f57176c6a6c43de0c21c'),
    ('d33195a244046a3263fb5e0e83c6803a5b2e7bc3'),
    ('dfb9b1d2e1fe344704b4fca63355aa71d1d5cacf'),
    ('e3c5e88965ff1d14a7002f22ca1bbcd29d58c3dc'),
    ('ea2b7fecbe81e2d80d7364d0ebf92737ce775191'),
    ('ee26d7ae3cc71718f6e07d7d0095076f0c158f63'),
    ('f33acd1f5d31aa81ac18c72c928446226d3d5914'),
    ('f3da3bbdc9ae4c4cd5db832c36fec410aa9963bf'),
    ('f7d330333527e7af7c15fce5f2382a56757c473f')
),
affected AS (
  SELECT cert_id FROM ida.ca_cert_store WHERE lower(cert_thumbprint) IN (SELECT t FROM emudhra_thumbprints)
  UNION
  SELECT c.cert_id FROM ida.ca_cert_store c JOIN affected a ON c.issuer_id = a.cert_id
)
SELECT * FROM ida.ca_cert_store WHERE cert_id IN (SELECT cert_id FROM affected)
UNION
SELECT c.* FROM ida.ca_cert_store c
JOIN ida.stg_emudhra_keymgr_rows s ON lower(c.cert_thumbprint) = lower(s.cert_thumbprint);
```

**Step 2** — review the backup:

```sql
SELECT * FROM ida.bak_emudhra_ca_cert_store;
```

**Step 3** — delete, once the backup looks right:

```sql
DELETE FROM ida.ca_cert_store WHERE cert_id IN (SELECT cert_id FROM ida.bak_emudhra_ca_cert_store);
```

```sql
SELECT 'ca_cert_store deleted' AS what, count(*) FROM ida.bak_emudhra_ca_cert_store;
```

### Masterdata (`mosip_master`)

**Domain filter:** by default only `FTM`/`DEVICE`-domain partner events are synced here (`mosip.syncdata.partner.allowed.domains`). If your deployment changed that default to include `AUTH`, this section applies the same way; otherwise an `AUTH`-domain partner's resigned certificate will not have reached this database and Query 3 here will correctly find nothing for it.

**Step 0 — load Keymanager's results in.** `Masterdata` has no `partner_cert_store` of its own, so it has no local way to find the certificates Query 4 in the Keymanager section found. The only way to carry that answer across is a file: `mosip_keymgr`, `mosip_master` and the others are separate databases, and plain SQL cannot query across them. With `emudhra_ca_rows.csv` (produced at the end of the Keymanager section) in your current directory, connected to `mosip_master`, create a small table to hold it:

```sql
DROP TABLE IF EXISTS master.stg_emudhra_keymgr_rows;
CREATE TABLE master.stg_emudhra_keymgr_rows (
  keymgr_cert_id  varchar(36),
  cert_subject    varchar(500),
  cert_issuer     varchar(500),
  cert_thumbprint varchar(100),
  partner_domain  varchar(36),
  ca_cert_type    varchar(25),
  is_deleted      boolean
);
```

and load the file into it:

```sql
-- Run in psql, connected to mosip_master, with emudhra_ca_rows.csv in the current directory.
-- DBeaver: right-click stg_emudhra_keymgr_rows -> Import Data -> CSV -> point it at the file.
\copy master.stg_emudhra_keymgr_rows FROM 'emudhra_ca_rows.csv' CSV HEADER
```

#### Query 1 — Which of the 48 affected certificates are stored here

Same as Keymanager's Query 1: a direct lookup against the same fixed list of 48 thumbprints, run locally against `master.ca_cert_store`.

```sql
-- Masterdata: Q1. Affected eMudhra CA certificates (the 48 listed thumbprints)
WITH emudhra_thumbprints(t) AS (
  VALUES
    ('0d785403c33761c9f4ee73dc923e0f4fddf5a9df'),
    ('1396be1372bc93dfa2a433ca964dba91548a6e57'),
    ('19069bd6533bff93fb67c71fb3376b4ea7402c3b'),
    ('1d2bb1a880601360a7d6abf162b74808c8cc29f7'),
    ('1f4a5d178f8b6a8ef0f6784155bd5fea91158b12'),
    ('2341e62870b198e28db7ec129b01b9c6f04c3c32'),
    ('2bb7071990ded610042bfdd10f37f0b056343b6a'),
    ('305fc1e253dcab71b95d4995dae3cb09d562f22a'),
    ('3c55606eadb04b1e44129f394c628f7d5c6ac0d8'),
    ('3def6bea3e6fe9e16b974fe3c056efa6f4e589c7'),
    ('423db31091b2c554f3808f4ac354879a5af082bc'),
    ('45581e4b1a1a994b1721c332ed3542e37b91f63a'),
    ('4641bc54436cdad5b73428dfbec3d6b010764433'),
    ('4b0944c14f8c2ccba4e4f32104ad920fa15ee331'),
    ('510d4565cf386c59adffb978cd2c3c11dbccf7f8'),
    ('538f136f4020a392fcfedc08de86cfca230b24e0'),
    ('559f598140bed0fbfc6f61cc7f93c5b4059292d5'),
    ('59cfb1046c541848be4cec3e93d9d0342724c0f7'),
    ('5a46f253c4d488439e5f19464a46461c7f9297d1'),
    ('5aeaa53c375ce6931efc6fc02dd4ea4e3a8724fa'),
    ('5dfa19197d1c1cf629af7c0cd865543c5050227c'),
    ('5f014e0db3bb8f950e0598ab280846d383fc57be'),
    ('6bf520bc0fe2ef3e6602f02ad138830eae14b477'),
    ('768980acb66da46b4318e8e84c1d6298f97bb684'),
    ('7fcc31aab874ce6c8ee8584f54cfd08646b54117'),
    ('7fde64753a957b98f172fd2ab0d922551909c7ba'),
    ('80f418f9e6298975095634befeb84e44bc32d714'),
    ('8588708e875a1f8aa83524f3559080f7e17068c7'),
    ('8919a0135c164e8d62a407b0a91a2c6b215f964b'),
    ('8ad23bc78845d6faae1d534bac89f0e36ba55a11'),
    ('9923001d34116187ae1360355c24ee148d325ae7'),
    ('a7c399b001ce07e180b2f2fc3d2c2ffe4e8b28f4'),
    ('a83435a84a39b53b83860a23b24a30a4fb51d695'),
    ('a99b289464f3b44343270a7a1e910f02370483fe'),
    ('af0a26e3b114f4d3a05b16db311a7004fc97a65b'),
    ('b024e47c17056f8adc7b9293abbc385108376e38'),
    ('b577894ebdc1355df7e5e2ce79704a62689bb58b'),
    ('b8d907ccf903e1e13415a512d5c703836a8b7da7'),
    ('c988f3d0cc1629ffc43165d6464c9b6ef73d6e48'),
    ('d21e1a0ef411cf174442f57176c6a6c43de0c21c'),
    ('d33195a244046a3263fb5e0e83c6803a5b2e7bc3'),
    ('dfb9b1d2e1fe344704b4fca63355aa71d1d5cacf'),
    ('e3c5e88965ff1d14a7002f22ca1bbcd29d58c3dc'),
    ('ea2b7fecbe81e2d80d7364d0ebf92737ce775191'),
    ('ee26d7ae3cc71718f6e07d7d0095076f0c158f63'),
    ('f33acd1f5d31aa81ac18c72c928446226d3d5914'),
    ('f3da3bbdc9ae4c4cd5db832c36fec410aa9963bf'),
    ('f7d330333527e7af7c15fce5f2382a56757c473f')
)
SELECT cert_id, cert_subject, cert_issuer, cert_thumbprint, partner_domain, is_deleted
FROM master.ca_cert_store
WHERE lower(cert_thumbprint) IN (SELECT t FROM emudhra_thumbprints);
```

#### Query 2 — Certificates signed by an affected certificate, at any depth

Same logic as Keymanager's Query 2, run locally: follow `issuer_id` from Query 1's result, repeatedly, to find anything signed beneath an affected certificate in this database's own tree.

```sql
-- Masterdata: Q2. Intermediate CAs stored beneath an affected CA (any depth)
WITH RECURSIVE emudhra_thumbprints(t) AS (
  VALUES
    ('0d785403c33761c9f4ee73dc923e0f4fddf5a9df'),
    ('1396be1372bc93dfa2a433ca964dba91548a6e57'),
    ('19069bd6533bff93fb67c71fb3376b4ea7402c3b'),
    ('1d2bb1a880601360a7d6abf162b74808c8cc29f7'),
    ('1f4a5d178f8b6a8ef0f6784155bd5fea91158b12'),
    ('2341e62870b198e28db7ec129b01b9c6f04c3c32'),
    ('2bb7071990ded610042bfdd10f37f0b056343b6a'),
    ('305fc1e253dcab71b95d4995dae3cb09d562f22a'),
    ('3c55606eadb04b1e44129f394c628f7d5c6ac0d8'),
    ('3def6bea3e6fe9e16b974fe3c056efa6f4e589c7'),
    ('423db31091b2c554f3808f4ac354879a5af082bc'),
    ('45581e4b1a1a994b1721c332ed3542e37b91f63a'),
    ('4641bc54436cdad5b73428dfbec3d6b010764433'),
    ('4b0944c14f8c2ccba4e4f32104ad920fa15ee331'),
    ('510d4565cf386c59adffb978cd2c3c11dbccf7f8'),
    ('538f136f4020a392fcfedc08de86cfca230b24e0'),
    ('559f598140bed0fbfc6f61cc7f93c5b4059292d5'),
    ('59cfb1046c541848be4cec3e93d9d0342724c0f7'),
    ('5a46f253c4d488439e5f19464a46461c7f9297d1'),
    ('5aeaa53c375ce6931efc6fc02dd4ea4e3a8724fa'),
    ('5dfa19197d1c1cf629af7c0cd865543c5050227c'),
    ('5f014e0db3bb8f950e0598ab280846d383fc57be'),
    ('6bf520bc0fe2ef3e6602f02ad138830eae14b477'),
    ('768980acb66da46b4318e8e84c1d6298f97bb684'),
    ('7fcc31aab874ce6c8ee8584f54cfd08646b54117'),
    ('7fde64753a957b98f172fd2ab0d922551909c7ba'),
    ('80f418f9e6298975095634befeb84e44bc32d714'),
    ('8588708e875a1f8aa83524f3559080f7e17068c7'),
    ('8919a0135c164e8d62a407b0a91a2c6b215f964b'),
    ('8ad23bc78845d6faae1d534bac89f0e36ba55a11'),
    ('9923001d34116187ae1360355c24ee148d325ae7'),
    ('a7c399b001ce07e180b2f2fc3d2c2ffe4e8b28f4'),
    ('a83435a84a39b53b83860a23b24a30a4fb51d695'),
    ('a99b289464f3b44343270a7a1e910f02370483fe'),
    ('af0a26e3b114f4d3a05b16db311a7004fc97a65b'),
    ('b024e47c17056f8adc7b9293abbc385108376e38'),
    ('b577894ebdc1355df7e5e2ce79704a62689bb58b'),
    ('b8d907ccf903e1e13415a512d5c703836a8b7da7'),
    ('c988f3d0cc1629ffc43165d6464c9b6ef73d6e48'),
    ('d21e1a0ef411cf174442f57176c6a6c43de0c21c'),
    ('d33195a244046a3263fb5e0e83c6803a5b2e7bc3'),
    ('dfb9b1d2e1fe344704b4fca63355aa71d1d5cacf'),
    ('e3c5e88965ff1d14a7002f22ca1bbcd29d58c3dc'),
    ('ea2b7fecbe81e2d80d7364d0ebf92737ce775191'),
    ('ee26d7ae3cc71718f6e07d7d0095076f0c158f63'),
    ('f33acd1f5d31aa81ac18c72c928446226d3d5914'),
    ('f3da3bbdc9ae4c4cd5db832c36fec410aa9963bf'),
    ('f7d330333527e7af7c15fce5f2382a56757c473f')
),
affected AS (
  SELECT cert_id FROM master.ca_cert_store WHERE lower(cert_thumbprint) IN (SELECT t FROM emudhra_thumbprints)
  UNION
  SELECT c.cert_id FROM master.ca_cert_store c JOIN affected a ON c.issuer_id = a.cert_id
)
SELECT cert_id, cert_subject, cert_issuer, cert_thumbprint, partner_domain, is_deleted
FROM master.ca_cert_store
WHERE cert_id IN (SELECT cert_id FROM affected)
  AND lower(cert_thumbprint) NOT IN (SELECT t FROM emudhra_thumbprints);
```

#### Query 3 — Matching the certificates Keymanager already found

Keymanager's Query 1, Query 2 and Query 4 are distributed here over a certificate-sync event and stored as independent rows — each with its own locally-generated `cert_id` — but the underlying certificate bytes are identical, so `cert_thumbprint` is identical too, even though nothing else about the row matches. This query joins `master.ca_cert_store` against the staging table loaded in Step 0, on `cert_thumbprint`, to find Masterdata's own copies of everything Keymanager flagged — including the one row (the resigned partner certificate) that has no `issuer_id` link to the eMudhra chain at all and so could not be found by Query 1 or Query 2 alone.

```sql
-- Masterdata: Q3. Entries matching the rows Keymanager already found (Q1 + Q2 + Q4 together)
-- Why: the certificates Keymanager's Q1/Q2/Q4 found are distributed to every subscriber of its
-- CA-certificate sync event (IDA, Master), and each stores its own independent copy -- a
-- different cert_id (generated locally), but the SAME certificate bytes, so the SAME
-- cert_thumbprint. Masterdata has no partner_cert_store of its own to re-derive this list from, so
-- it is matched here against the staging table imported from Keymanager's backup, by thumbprint.
SELECT c.cert_id, c.cert_subject, c.cert_issuer, c.cert_thumbprint, c.partner_domain, c.ca_cert_type, c.is_deleted
FROM master.ca_cert_store c
JOIN master.stg_emudhra_keymgr_rows s ON lower(c.cert_thumbprint) = lower(s.cert_thumbprint);
```

**Clean up** — three steps. Nothing is deleted until step 3.

**Step 1** — back up the affected rows (Query 1 + Query 2 + the imported Query 3 matches together; no data changed):

```sql
CREATE TABLE master.bak_emudhra_ca_cert_store AS
WITH RECURSIVE emudhra_thumbprints(t) AS (
  VALUES
    ('0d785403c33761c9f4ee73dc923e0f4fddf5a9df'),
    ('1396be1372bc93dfa2a433ca964dba91548a6e57'),
    ('19069bd6533bff93fb67c71fb3376b4ea7402c3b'),
    ('1d2bb1a880601360a7d6abf162b74808c8cc29f7'),
    ('1f4a5d178f8b6a8ef0f6784155bd5fea91158b12'),
    ('2341e62870b198e28db7ec129b01b9c6f04c3c32'),
    ('2bb7071990ded610042bfdd10f37f0b056343b6a'),
    ('305fc1e253dcab71b95d4995dae3cb09d562f22a'),
    ('3c55606eadb04b1e44129f394c628f7d5c6ac0d8'),
    ('3def6bea3e6fe9e16b974fe3c056efa6f4e589c7'),
    ('423db31091b2c554f3808f4ac354879a5af082bc'),
    ('45581e4b1a1a994b1721c332ed3542e37b91f63a'),
    ('4641bc54436cdad5b73428dfbec3d6b010764433'),
    ('4b0944c14f8c2ccba4e4f32104ad920fa15ee331'),
    ('510d4565cf386c59adffb978cd2c3c11dbccf7f8'),
    ('538f136f4020a392fcfedc08de86cfca230b24e0'),
    ('559f598140bed0fbfc6f61cc7f93c5b4059292d5'),
    ('59cfb1046c541848be4cec3e93d9d0342724c0f7'),
    ('5a46f253c4d488439e5f19464a46461c7f9297d1'),
    ('5aeaa53c375ce6931efc6fc02dd4ea4e3a8724fa'),
    ('5dfa19197d1c1cf629af7c0cd865543c5050227c'),
    ('5f014e0db3bb8f950e0598ab280846d383fc57be'),
    ('6bf520bc0fe2ef3e6602f02ad138830eae14b477'),
    ('768980acb66da46b4318e8e84c1d6298f97bb684'),
    ('7fcc31aab874ce6c8ee8584f54cfd08646b54117'),
    ('7fde64753a957b98f172fd2ab0d922551909c7ba'),
    ('80f418f9e6298975095634befeb84e44bc32d714'),
    ('8588708e875a1f8aa83524f3559080f7e17068c7'),
    ('8919a0135c164e8d62a407b0a91a2c6b215f964b'),
    ('8ad23bc78845d6faae1d534bac89f0e36ba55a11'),
    ('9923001d34116187ae1360355c24ee148d325ae7'),
    ('a7c399b001ce07e180b2f2fc3d2c2ffe4e8b28f4'),
    ('a83435a84a39b53b83860a23b24a30a4fb51d695'),
    ('a99b289464f3b44343270a7a1e910f02370483fe'),
    ('af0a26e3b114f4d3a05b16db311a7004fc97a65b'),
    ('b024e47c17056f8adc7b9293abbc385108376e38'),
    ('b577894ebdc1355df7e5e2ce79704a62689bb58b'),
    ('b8d907ccf903e1e13415a512d5c703836a8b7da7'),
    ('c988f3d0cc1629ffc43165d6464c9b6ef73d6e48'),
    ('d21e1a0ef411cf174442f57176c6a6c43de0c21c'),
    ('d33195a244046a3263fb5e0e83c6803a5b2e7bc3'),
    ('dfb9b1d2e1fe344704b4fca63355aa71d1d5cacf'),
    ('e3c5e88965ff1d14a7002f22ca1bbcd29d58c3dc'),
    ('ea2b7fecbe81e2d80d7364d0ebf92737ce775191'),
    ('ee26d7ae3cc71718f6e07d7d0095076f0c158f63'),
    ('f33acd1f5d31aa81ac18c72c928446226d3d5914'),
    ('f3da3bbdc9ae4c4cd5db832c36fec410aa9963bf'),
    ('f7d330333527e7af7c15fce5f2382a56757c473f')
),
affected AS (
  SELECT cert_id FROM master.ca_cert_store WHERE lower(cert_thumbprint) IN (SELECT t FROM emudhra_thumbprints)
  UNION
  SELECT c.cert_id FROM master.ca_cert_store c JOIN affected a ON c.issuer_id = a.cert_id
)
SELECT * FROM master.ca_cert_store WHERE cert_id IN (SELECT cert_id FROM affected)
UNION
SELECT c.* FROM master.ca_cert_store c
JOIN master.stg_emudhra_keymgr_rows s ON lower(c.cert_thumbprint) = lower(s.cert_thumbprint);
```

**Step 2** — review the backup:

```sql
SELECT * FROM master.bak_emudhra_ca_cert_store;
```

**Step 3** — delete, once the backup looks right:

```sql
DELETE FROM master.ca_cert_store WHERE cert_id IN (SELECT cert_id FROM master.bak_emudhra_ca_cert_store);
```

```sql
SELECT 'ca_cert_store deleted' AS what, count(*) FROM master.bak_emudhra_ca_cert_store;
```

### Restart

Restart the services that read the modified table after cleanup, Keymanager first, then IDA and Master. They cache trust data in memory (the Keymanager trust cache expires after about 120 minutes, the certificate-chain cache after about 1,440 minutes), so a deleted certificate stays trusted until the cache clears or the service restarts. With two or more replicas a rolling restart avoids downtime; a single-replica service is unavailable until its pod is ready, usually seconds to a few minutes. Schedule the restart in a low-traffic window.

### Registration Client Recovery and Initial Synchronization

#### Scope

This is the Registration Client part of the certificate-remediation activity. Remove the eMudhra root certificate, affected intermediate certificates, and any partner certificates chaining to them from the applicable central stores: Key Manager, IDA, and Master Data. This procedure clears the affected Registration Client's local certificate and database state; it does not replace the central-store deletion activities.

#### 1. Protect pending registration packets

1. Complete all pending activities in the Registration Client.
2. Have a supervisor approve every pending registration packet.
3. Synchronize data and upload all approved packets from **Application Upload**.
4. In **Application Upload**, check the server status for every listed packet. Continue only after every packet is `PUSHED` or `ACCEPTED`.

**Warning:** Resetting the Registration Client before locally created packets have synchronized with the server invalidates those packets. Do not begin the reset while a packet is pending approval, unsynchronized, awaiting upload, or awaiting server confirmation.

#### 2. Reset the client and perform initial synchronization

1. Stop the Registration Client.
2. Navigate to the Registration Client installation directory (`reg-client`).
3. Delete the `db` folder under `reg-client`.
4. In the `.mosipkeys` folder under `reg-client`, locate and delete only the `db.conf` file.
5. Start the Registration Client. It will start with a full initial sync.

### Affected Partners

Deleting these rows is database housekeeping — it stops Keymanager, IDA and Master from continuing to trust the affected chain, and stops Keymanager from handing out fresh copies of a flagged certificate. It does **not** revoke a certificate already in a partner's hands or already presented to a relying party: that validation happens by checking the certificate's own signature against a trust anchor, not by looking up this database row, and revocation checking is disabled throughout. So for every partner flagged by Keymanager's Query 3/Query 4: treat their credential as needing replacement, not just their database row as needing deletion. Ask them to onboard again with a certificate from an unaffected CA, and deactivate them in the partner management system in the meantime — operationally, not just a soft-delete flag — since this propagation was not traced further and should be confirmed after cleanup.

## Verification

**Re-check after remediation.** Re-run every query after the restart. All must return no rows.

Once the partner rows are deleted, Keymanager Query 4 can no longer find a resigned copy that remains, because its join needs the deleted partner row. So also confirm that none of the backed-up rows is still present, running each statement in its own database. All must return no rows:

```sql
-- in mosip_keymgr
SELECT 'ca_cert_store' AS what, cert_id FROM keymgr.ca_cert_store WHERE cert_id IN (SELECT cert_id FROM keymgr.bak_emudhra_ca_cert_store)
UNION ALL
SELECT 'partner_cert_store', cert_id FROM keymgr.partner_cert_store WHERE cert_id IN (SELECT cert_id FROM keymgr.bak_emudhra_partner_cert_store);
```

```sql
-- in mosip_ida
SELECT cert_id FROM ida.ca_cert_store WHERE cert_id IN (SELECT cert_id FROM ida.bak_emudhra_ca_cert_store);
```

```sql
-- in mosip_master
SELECT cert_id FROM master.ca_cert_store WHERE cert_id IN (SELECT cert_id FROM master.bak_emudhra_ca_cert_store);
```

## References

- Mozilla bug 2083449
- Oracle Security Alert CVE-2026-91403
- [admin-services master-ca_cert_store.sql](https://github.com/mosip/admin-services/blob/master/db_release_scripts/mosip_master/ddl/master-ca_cert_store.sql).
- CVE record – https://www.cve.org/CVERecord?id=CVE-2026-91403
- MOSIP GitHub Security Advisory – https://github.com/mosip/mosip/security/advisories/GHSA-4x92-qxww-jf6c
- Related MOSIP advisories in the eMudhra CA compromise series: [MOSIP-SEC-SEV2-2026-001](MOSIP-SEC-SEV2-2026-001.md) (CA certificate stores), [MOSIP-SEC-SEV2-2026-002](MOSIP-SEC-SEV2-2026-002.md) (JVM `blocked.certs`, 48 fingerprints), [MOSIP-SEC-SEV2-2026-003](MOSIP-SEC-SEV2-2026-003.md) (JVM `blocked.certs`, 8 additional fingerprints)

## Credits

Published by the MOSIP team (GitHub user `mahammedtaheer`).

## Contact

For questions, contact the [MOSIP Community](https://community.mosip.io). To report a vulnerability privately, follow the process in [`advisories/security/README.md`](README.md).

## Revision History

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-10-27 | Initial publication |

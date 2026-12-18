# Detection Content

This guide covers the CRDs that manage **Wazuh Manager content** declaratively:
custom detection rules, log decoders, CDB lists, active response scripts,
integrations, and agent group files. They all follow the same model: how the
content reaches the manager pods, and how it is wired into `ossec.conf`. Learn
it once and you can reason about all of them.

`WazuhRule`, `WazuhDecoder`, `WazuhCDBList`, `WazuhActiveResponse` and
`WazuhIntegration` work with `WazuhCluster` (Wazuh 4.x) only. For Wazuh 5, see
[WazuhClusterV5](../CRD-REFERENCE.md#wazuhclusterv5).

For the exhaustive per-field API, see the [CRD Reference](../CRD-REFERENCE.md).
Ready-to-apply manifests live in [examples/wazuh-content/](../examples/wazuh-content/).

[![Detection rules live in Git now](../../assets/videos/02-detection-as-code.webp)](../../assets/videos/02-detection-as-code.mp4)

*`WazuhRule`, `WazuhCDBList` and `WazuhActiveResponse` in action (21s). Click for the full-resolution MP4 with sound.*

## Content CRDs at a glance

| CRD | Purpose | Mounted at | `ossec.conf` injection |
| --- | ------- | ---------- | ---------------------- |
| [WazuhRule](../CRD-REFERENCE.md#wazuhrule) | Custom detection rules (XML) | `/var/ossec/etc/rules/<name>.xml` | auto-scanned (`<rule_dir>`) |
| [WazuhDecoder](../CRD-REFERENCE.md#wazuhdecoder) | Custom log decoders (XML) | `/var/ossec/etc/decoders/<name>.xml` | auto-scanned (`<decoder_dir>`) |
| [WazuhCDBList](../CRD-REFERENCE.md#wazuhcdblist) | Key/value lookup lists | `/var/ossec/etc/lists/<listName>` | `<list>etc/lists/<listName></list>` (auto-injected) |
| [WazuhActiveResponse](../CRD-REFERENCE.md#wazuhactiveresponse) | Response scripts + triggers | `/var/ossec/active-response/bin/<script>` (0750 `root:wazuh`) | `<command>` + `<active-response>` (auto-injected) |
| [WazuhIntegration](../CRD-REFERENCE.md#wazuhintegration) | External integration scripts | `/var/ossec/integrations/custom-<name>` (0750 `root:wazuh`) | `<integration>` (auto-injected) |
| [WazuhAgentGroup](../CRD-REFERENCE.md#wazuhagentgroup) | Agent group shared files / `agent.conf` | `/var/ossec/etc/shared/<group>/<file>` | n/a (shared config) |

## The shared model

All content CRDs follow the same reconciliation pattern:

1. **Target selection.** Each CR references one or more clusters in
   `spec.clusterRefs: [{name, namespace}]`. The CR can live in any namespace.
   `spec.targetNodes` (`master` / `workers` / `all`, default `all`) narrows
   which manager nodes receive the content.

2. **Content ConfigMap.** The operator renders the content and writes it to a
   ConfigMap in **each target cluster's namespace** (named
   `<cr-namespace>-<cr-name>-<kind>`). Kubernetes forbids cross-namespace owner
   references, so a **finalizer** handles cleanup: deleting the CR removes the
   ConfigMaps it created.

3. **Mount.** The cluster reconciler mounts each ConfigMap into the manager
   StatefulSets (master and/or worker) at the path in the table above, using a
   read-only `subPath` mount. Executable content (active response, integrations)
   is mounted with `DefaultMode` 0750. With the pod `fsGroup` (`wazuh`), the
   files end up `root:wazuh 0750`, as Wazuh requires.

4. **`ossec.conf` injection.** Wazuh scans `etc/rules/` and `etc/decoders/`,
   so it picks up rules and decoders by itself. CDB lists, active responses and
   integrations must be **declared** in `ossec.conf`. The operator injects the
   matching block for every applied CR that targets the node, and skips any
   entry you already set in `spec.manager.config`.

5. **Reload on change.** `subPath` ConfigMap mounts do **not** update inside a
   running pod, and Wazuh loads most content at start. The operator stamps a
   hash annotation on the pod template (`wazuh.com/rule-hash`,
   `wazuh.com/cdblist-hash`, `wazuh.com/activeresponse-hash`, …), and the
   manager StatefulSet rolls when it changes:
   - **Rules, decoders and CDB lists**: the hash covers which files are
     installed. Adding or removing one rolls the managers. A content change does
     not: the operator uploads the new file to the master through the Wazuh API,
     waits up to 5 minutes for the Wazuh cluster to sync it to the workers, then
     reloads the ruleset with `PUT /cluster/analysisd/reload` (Wazuh 4.13+, no
     outage) or restarts the daemons in place with `PUT /cluster/restart`.
   - **Active responses, integrations and agent group files**: any change rolls
     the managers.

   Adding or removing a declared block (`<list>`, `<command>`, `<integration>`)
   also changes `ossec.conf`, which rolls the managers through the config-hash
   path.

### Change propagation order

```
apply/edit content CR
        │
        ▼
content CR reconciles → ConfigMap written, status → Applied
        │  (watch fires)
        ▼
WazuhCluster reconciles → mounts ConfigMap + injects ossec.conf + bumps hash
        │
        ▼
manager StatefulSet rolls, or the API reloads the ruleset → managers load the content
```

A new CR reaches `Applied` only once its target `WazuhCluster` exists. The
operator mounts content only from `Applied` CRs and skips half-reconciled ones.
A short `Pending` right after the first apply is normal.

## Per-CRD notes

### Rules and decoders

`WazuhRule` / `WazuhDecoder` carry XML content in `spec.rules` / `spec.decoders`.
Wazuh loads them from `etc/rules/` and `etc/decoders/`, so `ossec.conf` needs no
edit. Use custom rule IDs in the `100000`–`999999` range. The operator validates
the XML and flags duplicate IDs across CRs on overlapping clusters.

The operator rejects content that `wazuh-analysisd` would refuse to load before
it reaches the managers. The CR goes `Failed` with a `ValidationFailed` event,
and the managers keep the last valid content instead of crash-looping. It checks:

- rule structure: unknown rule options, elements other than `<rule>` in a `<group>`;
- OS_Regex patterns (`<regex>` and `<prematch>` in decoders, `<regex>`, `<field>` and
  `<if_matched_regex>` in rules, unless `type` selects another engine): only the
  escapes `\w \W \d \D \s \S \p \t \. \$ \( \) \| \< \\` exist, parentheses
  cannot nest and `|` cannot appear inside them. A pattern written for a full regex
  engine, e.g. `\"level\":\"(\w+)\"`, fails here; set `type="pcre2"` on the element
  for PCRE2 syntax.

See: [wazuhrule-basic.yaml](../examples/wazuh-content/wazuhrule-basic.yaml),
[wazuhdecoder-basic.yaml](../examples/wazuh-content/wazuhdecoder-basic.yaml).

### CDB lists

`WazuhCDBList` manages [CDB lists](https://documentation.wazuh.com/current/user-manual/ruleset/cdb-list.html),
the `key:value` files that rules use for allow/block lookups. The content comes
from one of three mutually exclusive sources:

- `entries` - static inline key/value pairs;
- `content` - raw inline text;
- `source` - a URL the operator fetches, since Wazuh managers cannot fetch URLs
  themselves. Optional fields: `refreshInterval`, `headersSecretRef` for auth,
  `urlSecretRef` for a credential the feed expects in the URL (as `${KEY}`
  placeholders), and `insecureSkipVerify`. TLS certificates are verified unless
  you set `insecureSkipVerify`. This also applies to lists over the ConfigMap
  size limit, which an init container downloads with `curl` at pod startup.

The operator strips the first `skipLines` lines of raw `content`/`source`, then
converts it according to `format`:

| `format` | Converts | For |
| -------- | -------- | --- |
| `cdb` (default) | passthrough / normalize | hand-written `key:value` lists |
| `iplist` | IP/CIDR list → key-only, keeping the prefix for `/8 /16 /24 /32` and expanding any other mask to the covering prefixes | firewall / threat-intel IP lists |
| `keylist` | one key per line → `key:` | hash lists (VirusShare MD5 dumps), domain lists, user lists |

The operator injects `<list>etc/lists/<listName></list>` for you. Reference the
list from a rule with `<list field="...">etc/lists/<listName></list>`.

See: [wazuhcdblist-static.yaml](../examples/wazuh-content/wazuhcdblist-static.yaml),
[wazuhcdblist-url-iplist.yaml](../examples/wazuh-content/wazuhcdblist-url-iplist.yaml),
[wazuhcdblist-url-keylist.yaml](../examples/wazuh-content/wazuhcdblist-url-keylist.yaml).

### Active response

`WazuhActiveResponse` ships an executable script and its trigger. One CR holds
one script, one `<command>` and one `<active-response>` block. The
`<command><name>` is `spec.name`, and the `<executable>` is the script filename
(`name[.scriptExtension]`). For stateful (add/delete) responses, set
`timeoutAllowed: true` and a `timeout`. Set `location` (`local` / `server` /
`defined-agent` / `all`) and at least one trigger (`level`, `rulesID` or
`rulesGroup`).

See: [wazuhactiveresponse-firewall-drop.yaml](../examples/wazuh-content/wazuhactiveresponse-firewall-drop.yaml).

### Integrations

`WazuhIntegration` ships a `custom-<name>` script to `/var/ossec/integrations/`
and injects the `<integration>` block, so `wazuh-integratord` forwards the
matching alerts. The operator reads Secret-backed `hookURL`/`apiKey` values from
the target cluster namespace. See [wazuhintegration-basic.yaml](../examples/wazuh-content/wazuhintegration-basic.yaml).

### Agent groups

`WazuhAgentGroup` manages an agent group's `agent.conf` and shared files under
`/var/ossec/etc/shared/<group>/`. See
[wazuhagentgroup-basic.yaml](../examples/wazuh-content/wazuhagentgroup-basic.yaml).

## Troubleshooting

**A CDB list rule logs `List '...' could not be loaded`.** `wazuh-analysisd`
found a `<list>` declaration whose source file is missing or empty, so it never
compiled to a `.cdb`. Check that the source is present and non-empty in the pod:

```bash
kubectl exec <manager-pod> -n <ns> -c wazuh-manager -- ls -l /var/ossec/etc/lists/
# a loaded list shows both the source file AND a compiled <name>.cdb owned by wazuh:wazuh
```

For a `WazuhCDBList`, an empty result means the CR is not `Applied` (check
`kubectl get wazuhcdblist`), or the entries or URL resolved empty. The operator
does **not** manage lists in sub-directories (e.g. `etc/lists/<dir>/<name>`)
shipped outside these CRDs.

**Active response / integration script does not run.** Wazuh refuses scripts
that are not `root:wazuh 0750`. Check the ownership and mode:

```bash
kubectl exec <manager-pod> -n <ns> -c wazuh-manager -- ls -l /var/ossec/active-response/bin/<script>
# expect: -rwxr-x--- root wazuh
```

**Content edited but the manager did not pick it up.** For a file added or
removed, or for active responses, integrations and agent group files, the
managers reload through a rolling restart. Check that the pod-template hash
changed:

```bash
kubectl get sts <cluster>-manager-master -n <ns> \
  -o jsonpath='{.spec.template.metadata.annotations}' | tr ',' '\n' | grep wazuh.com
```

For a content change to an existing rule, decoder or CDB list, the master
StatefulSet itself carries `wazuh.com/ruleset-content-hash`, and
`wazuh.com/ruleset-reload-pending-since` while the reload waits for the workers.
A `RulesetReloaded` event on the WazuhCluster confirms the reload.

If no hash changed, the CR probably did not reach `Applied`. Inspect its
`status.clusterStatuses`.

## Related documentation

- [CRD Reference](../CRD-REFERENCE.md) - full field tables for every content CRD
- [Wazuh Content examples](../examples/wazuh-content/)
- [Common Issues](../troubleshooting/common-issues.md)

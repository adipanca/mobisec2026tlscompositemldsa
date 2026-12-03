# sysrepo configuration for the NETCONF/TLS session (revisions4.md Task B)

The netopeer2 server (managed-element role) is configured through sysrepo with
three input files, generated in step B3a from `oran/certs/`:

| File | Module | Content |
|---|---|---|
| `oran/results/b3/in_keystore.xml` | `ietf-keystore` | `serverkey`: server ECDSA P-256 key (SPKI + `ec-private-key-format`) and certificate `servercert` (`oran/certs/server.crt`). Contains a cleartext private key; listed in `.gitignore`. |
| `oran/results/b3/in_truststore.xml` | `ietf-truststore` | certificate bags `eecerts` and `cacerts`, each holding `smo-client` (`oran/certs/client.crt`) |
| `oran/results/b3/in_listen.xml` | `ietf-netconf-server` | TLS endpoint `o1-tls` on 127.0.0.1:6513 using `serverkey`/`servercert`, client authentication via `cacerts` and `eecerts`, cert-to-name id 1 (`02:` + SHA-1 of the client certificate, `x509c2n:specified`) mapped to `smo-client` |

## Import order on a freshly built stack

On a stack freshly installed by `oran/scripts/build_stack.sh`, netopeer2's
setup step leaves a default SSH endpoint (`default-ssh`) in
`ietf-netconf-server` whose host key references the keystore entry `genkey`.
sysrepo validates leafrefs on every import, so replacing `ietf-keystore` first
(which would drop `genkey`) is rejected:

```
sysrepocfg --import=oran/results/b3/in_keystore.xml -d running -m ietf-keystore -f xml
sysrepocfg error: Invalid leafref value "genkey" - no target instance
  "/ks:keystore/ks:asymmetric-keys/ks:asymmetric-key/ks:name" with the same value.
  (path "/ietf-netconf-server:netconf-server/listen/endpoints/endpoint[name='default-ssh']/...")
  (Validation failed)
```

Imports are atomic, so nothing changes. The order below uses the same three
files and respects the references at every step (step B4b, `sysrepocfg` from
`~/oran-stack/stack/bin`):

```
# 1. merge: add serverkey next to genkey (default-ssh still valid)
sysrepocfg --edit=oran/results/b3/in_keystore.xml     -d running -m ietf-keystore       -f xml
# 2. replace the truststore (nothing references the default one)
sysrepocfg --import=oran/results/b3/in_truststore.xml -d running -m ietf-truststore     -f xml
# 3. replace the listen config: removes default-ssh, adds o1-tls
#    (its references serverkey/servercert/cacerts/eecerts now all exist)
sysrepocfg --import=oran/results/b3/in_listen.xml     -d running -m ietf-netconf-server -f xml
# 4. replace the keystore: genkey is now unreferenced and is dropped
sysrepocfg --import=oran/results/b3/in_keystore.xml   -d running -m ietf-keystore       -f xml
```

Then export for the record:

```
sysrepocfg -X -d running -m ietf-keystore       -f xml
sysrepocfg -X -d running -m ietf-truststore     -f xml
sysrepocfg -X -d running -m ietf-netconf-server -f xml
```

The export after these four steps (`oran/results/b4/sysrepo_config.xml`) is
identical, apart from its comment lines, to the B3a export on the Task A
scratchpad stack (`oran/results/b3/sysrepo_config.xml`), where the SSH endpoint
had already been replaced and the plain three-import order worked. The stored
certificates hash to SHA-256 `4B23DEB0…` (server) and `8434E00B…` (client),
the same as `oran/certs/server.crt` and `oran/certs/client.crt`.

Note: importing `ietf-netconf-server` replaces the whole module, so the
resulting server listens only on NETCONF/TLS; there is no SSH endpoint.

#!/usr/bin/env bash
# Writes an ietf-keystore input (same shape as oran/results/b3/in_keystore.xml:
# asymmetric key "serverkey" with certificate "servercert") from a PEM ECDSA
# key and certificate. The output holds a cleartext private key: write it
# outside the repository.
# Usage: make_keystore_xml.sh <key.pem> <cert.pem> > in_keystore.xml
set -euo pipefail
KEY=${1:?key.pem}; CRT=${2:?cert.pem}
b64() { base64 -w0; }
pub=$(openssl pkey -in "$KEY" -pubout -outform DER | b64)
priv=$(openssl ec -in "$KEY" -outform DER 2>/dev/null | b64)
crt=$(openssl x509 -in "$CRT" -outform DER | b64)
cat <<XML
<keystore xmlns="urn:ietf:params:xml:ns:yang:ietf-keystore">
  <asymmetric-keys>
    <asymmetric-key>
      <name>serverkey</name>
      <public-key-format xmlns:ct="urn:ietf:params:xml:ns:yang:ietf-crypto-types">ct:subject-public-key-info-format</public-key-format>
      <public-key>$pub</public-key>
      <private-key-format xmlns:ct="urn:ietf:params:xml:ns:yang:ietf-crypto-types">ct:ec-private-key-format</private-key-format>
      <cleartext-private-key>$priv</cleartext-private-key>
      <certificates>
        <certificate>
          <name>servercert</name>
          <cert-data>$crt</cert-data>
        </certificate>
      </certificates>
    </asymmetric-key>
  </asymmetric-keys>
</keystore>
XML

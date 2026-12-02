#!/usr/bin/env bash
#
# pki.sh - lab-only certificates, generated once on the lab host (idempotent).
# Nothing here is a production key; everything lives under the root-only
# /var/lib/sipharness/pki and the lab /etc/dsiprouter tree that run.sh
# bind-mounts into Kamailio's private mount namespace.
#
#   lab CA            signs the TLS listener cert, the http_async_client client
#                     cert and, on the fly, the HTTPS stub's per-SNI certs
#   lab STI root CA   trust anchor installed as vs_ca_dir (sti-ca/)
#   lab STI cert/key  signs the PASSporTs the stub carriers send; served by the
#                     HTTPS stub for any x5u URL
#   stirshaken keys   for configs that sign outbound calls
set -euo pipefail
P=/var/lib/sipharness/pki
E=/var/lib/sipharness/etc-dsiprouter
umask 077
install -d -m 700 $P
install -d -m 755 $E $E/certs $E/certs/ca $E/certs/sti-ca $E/certs/stirshaken $E/kamailio

if [[ ! -f $P/ca.pem ]]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7300 \
        -subj "/CN=SIP harness lab CA" -keyout $P/ca.key -out $P/ca.pem \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
fi
if [[ ! -f $P/tls.pem ]]; then
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=harness-kamailio" \
        -keyout $P/tls.key -out $P/tls.csr 2>/dev/null
    printf 'subjectAltName=DNS:harness-kamailio,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n' > $P/tls.ext
    openssl x509 -req -in $P/tls.csr -CA $P/ca.pem -CAkey $P/ca.key -CAcreateserial -days 7300 \
        -extfile $P/tls.ext -out $P/tls.pem 2>/dev/null
fi
if [[ ! -f $P/sti-ca.pem ]]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7300 \
        -subj "/CN=SIP harness STI root" -keyout $P/sti-ca.key -out $P/sti-ca.pem \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
fi
if [[ ! -f $P/sti.pem ]]; then
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=SHAKEN 224C/O=harness" \
        -keyout $P/sti.key -out $P/sti.csr 2>/dev/null
    cat > $P/sti.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
1.3.6.1.5.5.7.1.26=ASN1:SEQUENCE:tnauthlist
[tnauthlist]
spc=EXP:0,IA5:224C
EOF
    openssl x509 -req -in $P/sti.csr -CA $P/sti-ca.pem -CAkey $P/sti-ca.key -CAcreateserial -days 7300 \
        -extfile $P/sti.ext -out $P/sti.pem 2>/dev/null
fi
if [[ ! -f $P/stir-out.key ]]; then
    openssl ecparam -name prime256v1 -genkey -noout -out $P/stir-out.key
fi
# system bundle + lab CA, bind-mounted over /etc/ssl/certs/ca-certificates.crt for Kamailio
cat /etc/ssl/certs/ca-certificates.crt $P/ca.pem > $P/ca-bundle.crt

# lab /etc/dsiprouter tree
cp $P/tls.pem $E/certs/dsiprouter-cert.pem
cp $P/tls.key $E/certs/dsiprouter-key.pem
cp $P/ca.pem $E/certs/ca-list.pem
cp $P/ca.pem $E/certs/ca/lab-ca.pem
cp $P/ca.pem $E/certs/lab-ca.pem
cp $P/sti-ca.pem $E/certs/sti-ca/lab-sti-ca.pem
cp $P/stir-out.key $E/certs/stirshaken/stir_private_key.pem
cp $P/stir-out.key $E/certs/stirshaken/stirshaken-key.pem
openssl rehash $E/certs/ca $E/certs/sti-ca $E/certs >/dev/null 2>&1 || c_rehash $E/certs >/dev/null 2>&1 || true
chmod -R go-w $E
echo "[pki] ok"

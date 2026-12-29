#!/bin/bash

# Example Certificate and Key Update Script
#
# This script is used to update all example certificates and keys by copying
# them over from a specified wolfSSL library directory.
#
# Script should be run from the <wolfcryptjni>/examples/certs directory.
# One argument should be provided, the path to a wolfSSL directory's "cert"
# directory.
#
# Script behavior:
#
#   1. Copy certs from wolfSSL certs directory to this certs directory.
#   2. Convert certs from PEM to DER where needed.
#   3. Remove text info from intermediate certs (for Android use)
#

printf "Removing and updating example certificates and keys\n"
if [ -z "$1" ]; then
    printf "\tNo directory to certs provided\n"
    printf "\tExample use ./update-certs.sh ~/wolfssl/certs\n"
    exit 1;
fi
CERT_LOCATION="$1"
if [ ! -d "$CERT_LOCATION" ]; then
    printf "Error: %s is not a directory\n" "$CERT_LOCATION"
    exit 1
fi

# Copy cert files from wolfssl/certs to local examples/certs
certList=(
    "ca-cert.pem"
    "ca-cert.der"
    "ca-ecc-cert.pem"
    "ca-ecc-cert.der"
    "ca-ecc384-cert.pem"
    "ca-ecc-key.pem"
    "ca-key.pem"
    "ca-key.der"
    "client-cert.der"
    "client-cert.pem"
    "client-ecc-cert.pem"
    "client-ecc-cert.der"
    "client-key.pem"
    "client-key.der"
    "client-keyPub.der"
    "dh2048.pem"
    "ecc-client-key.der"
    "ecc-client-key.pem"
    "ecc-key.pem"
    "ecc-keyPkcs8.der"
    "server-cert.pem"
    "server-cert.der"
    "server-ecc.pem"
    "server-ecc.der"
    "server-key.pem"
    "server-key.der"
    "server-keyPkcs8.der"
    "crl/ca-int.pem"
    "crl/ca-int2.pem"
    "crl/extra-crls/ca-int-cert-revoked.pem"
    "crl/caEccCrl.pem"
    "crl/caEcc384Crl.pem"
    "crl/cliCrl.pem"
    "crl/crl.pem"
    "crl/crl.der"
    "crl/crl.revoked"
    "crl/eccCliCRL.pem"
    "crl/eccSrvCRL.pem"
    "intermediate/ca-int2-cert.pem"
    "intermediate/ca-int2-cert.der"
    "intermediate/ca-int2-ecc-cert.pem"
    "intermediate/ca-int2-ecc-cert.der"
    "intermediate/ca-int-cert.pem"
    "intermediate/ca-int-cert.der"
    "intermediate/ca-int-ecc-cert.pem"
    "intermediate/ca-int-ecc-cert.der"
    "intermediate/server-int-cert.pem"
    "intermediate/server-int-cert.der"
    "intermediate/server-int-ecc-cert.pem"
    "intermediate/server-int-ecc-cert.der"
    "rsapss/server-rsapss.der"
    "rsapss/server-rsapss-priv.der"
)

# ML-DSA certs/keys are newer than the latest wolfSSL release, copy them only
# when present so this script keeps working against released wolfSSL cert
# directories (warn-and-skip instead of abort).
mldsaCertList=(
    "mldsa/mldsa44-cert.pem"
    "mldsa/mldsa44-cert.der"
    "mldsa/mldsa44-key.pem"
    "mldsa/mldsa44_pub-spki.der"
    "mldsa/mldsa65-cert.pem"
    "mldsa/mldsa65-cert.der"
    "mldsa/mldsa65-key.pem"
    "mldsa/mldsa65_pub-spki.der"
    "mldsa/mldsa87-cert.pem"
    "mldsa/mldsa87-cert.der"
    "mldsa/mldsa87-key.pem"
    "mldsa/mldsa87_pub-spki.der"
)

# XMSS/XMSS^MT (RFC 8391) verify-only test cert.
# See examples/certs/xmss/README for how it was generated.
xmssCertList=(
    "xmss/xmss_root_cert.der"
)

lmsCertList=(
    "lms/bc_lms_native_bc_root.der"
)

# Ed25519 / Ed448 certs + PKCS#8 keys (RFC 8410), used by the wolfJCE WKS
# KeyStore tests and BuildEdDSAKeystores.java. Copied from native wolfSSL
# certs/ed25519/ and certs/ed448/ when present.
ed25519CertList=(
    "ed25519/ca-ed25519.der"
    "ed25519/ca-ed25519.pem"
    "ed25519/ca-ed25519-key.der"
    "ed25519/ca-ed25519-key.pem"
    "ed25519/ca-ed25519-priv.der"
    "ed25519/ca-ed25519-priv.pem"
    "ed25519/client-ed25519.der"
    "ed25519/client-ed25519.pem"
    "ed25519/client-ed25519-key.der"
    "ed25519/client-ed25519-key.pem"
    "ed25519/client-ed25519-priv.der"
    "ed25519/client-ed25519-priv.pem"
    "ed25519/root-ed25519.der"
    "ed25519/root-ed25519.pem"
    "ed25519/root-ed25519-key.der"
    "ed25519/root-ed25519-key.pem"
    "ed25519/root-ed25519-priv.der"
    "ed25519/root-ed25519-priv.pem"
    "ed25519/server-ed25519.der"
    "ed25519/server-ed25519.pem"
    "ed25519/server-ed25519-key.der"
    "ed25519/server-ed25519-key.pem"
    "ed25519/server-ed25519-priv.der"
    "ed25519/server-ed25519-priv.pem"
)
ed448CertList=(
    "ed448/ca-ed448.der"
    "ed448/ca-ed448.pem"
    "ed448/ca-ed448-key.der"
    "ed448/ca-ed448-key.pem"
    "ed448/ca-ed448-priv.der"
    "ed448/ca-ed448-priv.pem"
    "ed448/client-ed448.der"
    "ed448/client-ed448.pem"
    "ed448/client-ed448-key.der"
    "ed448/client-ed448-key.pem"
    "ed448/client-ed448-priv.der"
    "ed448/client-ed448-priv.pem"
    "ed448/root-ed448.der"
    "ed448/root-ed448.pem"
    "ed448/root-ed448-key.der"
    "ed448/root-ed448-key.pem"
    "ed448/root-ed448-priv.der"
    "ed448/root-ed448-priv.pem"
    "ed448/server-ed448.der"
    "ed448/server-ed448.pem"
    "ed448/server-ed448-key.der"
    "ed448/server-ed448-key.pem"
    "ed448/server-ed448-priv.der"
    "ed448/server-ed448-priv.pem"
)

# SLH-DSA (FIPS 205) self-signed root certs + private keys, used by the
# wolfJCE WKS KeyStore tests. Copied from native wolfSSL certs/slhdsa/ when
# present.
slhdsaCertList=(
    "slhdsa/root-slhdsa-sha2-128s.pem"
    "slhdsa/root-slhdsa-sha2-128s-priv.pem"
    "slhdsa/root-slhdsa-shake-128s.pem"
    "slhdsa/root-slhdsa-shake-128s-priv.pem"
)

for i in ${!certList[@]};
do
    printf "Updating: ${certList[$i]}\n"
    cp -- "$CERT_LOCATION/${certList[$i]}" "./${certList[$i]}"
    if [ $? -ne 0 ]; then
        printf "Failed to copy cert: ${certList[$i]}\n"
        exit 1
    fi
done

if [ -d "$CERT_LOCATION/mldsa" ]; then
    for i in ${!mldsaCertList[@]};
    do
        printf "Updating: ${mldsaCertList[$i]}\n"
        cp -- "$CERT_LOCATION/${mldsaCertList[$i]}" "./${mldsaCertList[$i]}"
        if [ $? -ne 0 ]; then
            printf "Warning: skipped missing ML-DSA cert: "
            printf "${mldsaCertList[$i]}\n"
        fi
    done
else
    printf "Notice: $CERT_LOCATION/mldsa not found, skipping ML-DSA\n"
    printf "certs (provided wolfSSL predates them), keeping existing\n"
    printf "local copies\n"
fi

if [ -d "$CERT_LOCATION/xmss" ]; then
    for i in ${!xmssCertList[@]};
    do
        printf "Updating: ${xmssCertList[$i]}\n"
        cp -- "$CERT_LOCATION/${xmssCertList[$i]}" "./${xmssCertList[$i]}"
        if [ $? -ne 0 ]; then
            printf "Warning: skipped missing XMSS cert: "
            printf "${xmssCertList[$i]}\n"
        fi
    done
else
    printf "Notice: $CERT_LOCATION/xmss not found, skipping XMSS\n"
    printf "certs (provided wolfSSL predates them), keeping existing\n"
    printf "local copies\n"
fi

if [ -d "$CERT_LOCATION/lms" ]; then
    for i in ${!lmsCertList[@]};
    do
        printf "Updating: ${lmsCertList[$i]}\n"
        cp -- "$CERT_LOCATION/${lmsCertList[$i]}" "./${lmsCertList[$i]}"
        if [ $? -ne 0 ]; then
            printf "Warning: skipped missing LMS cert: "
            printf "${lmsCertList[$i]}\n"
        fi
    done
else
    printf "Notice: $CERT_LOCATION/lms not found, skipping LMS\n"
    printf "certs (provided wolfSSL predates them), keeping existing\n"
    printf "local copies\n"
fi

if [ -d "$CERT_LOCATION/slhdsa" ]; then
    for i in ${!slhdsaCertList[@]};
    do
        printf "Updating: ${slhdsaCertList[$i]}\n"
        cp -- "$CERT_LOCATION/${slhdsaCertList[$i]}" "./${slhdsaCertList[$i]}"
        if [ $? -ne 0 ]; then
            printf "Warning: skipped missing SLH-DSA cert: "
            printf "${slhdsaCertList[$i]}\n"
        fi
    done
else
    printf "Notice: $CERT_LOCATION/slhdsa not found, skipping SLH-DSA\n"
    printf "certs (provided wolfSSL predates them), keeping existing\n"
    printf "local copies\n"
fi

for curve in ed25519 ed448; do
    if [ "$curve" = "ed25519" ]; then
        edList=("${ed25519CertList[@]}")
    else
        edList=("${ed448CertList[@]}")
    fi
    if [ -d "$CERT_LOCATION/$curve" ]; then
        mkdir -p "./$curve"
        for i in ${!edList[@]};
        do
            cp "$CERT_LOCATION/${edList[$i]}" "./${edList[$i]}"
            if [ $? -ne 0 ]; then
                printf 'Warning: skipped missing %s cert: %s\n' "$curve" \
                    "${edList[$i]}"
            else
                printf 'Updating: %s\n' "${edList[$i]}"
            fi
        done
    else
        printf 'Notice: %s/%s not found, skipping %s\n' "$CERT_LOCATION" \
            "$curve" "$curve"
        printf "certs (provided wolfSSL predates them), keeping existing\n"
        printf "local copies\n"
    fi
done

# Generate ca-keyPkcs8.der, used by examples/X509CertificateGeneration.java
openssl pkcs8 -topk8 -inform DER -outform DER -in ca-key.der -out ca-keyPkcs8.der -nocrypt
if [ $? -ne 0 ]; then
    printf "Failed to generate ca-keyPkcs8.der"
    exit 1
fi
printf "Generated ca-keyPkcs8.der\n"

# Remove text info from intermediate certs, causes issues on Android (WRONG TAG)
printf "Removing text info from intermediate certs\n"
sed -i.bak -n '/-----BEGIN CERTIFICATE-----/,$p' intermediate/ca-int2-cert.pem
sed -i.bak -n '/-----BEGIN CERTIFICATE-----/,$p' intermediate/ca-int2-ecc-cert.pem
sed -i.bak -n '/-----BEGIN CERTIFICATE-----/,$p' intermediate/ca-int-cert.pem
sed -i.bak -n '/-----BEGIN CERTIFICATE-----/,$p' intermediate/ca-int-ecc-cert.pem
sed -i.bak -n '/-----BEGIN CERTIFICATE-----/,$p' intermediate/server-int-cert.pem
sed -i.bak -n '/-----BEGIN CERTIFICATE-----/,$p' intermediate/server-int-ecc-cert.pem

# Remove sed .bak files
rm intermediate/ca-int2-cert.pem.bak
rm intermediate/ca-int2-ecc-cert.pem.bak
rm intermediate/ca-int-cert.pem.bak
rm intermediate/ca-int-ecc-cert.pem.bak
rm intermediate/server-int-cert.pem.bak
rm intermediate/server-int-ecc-cert.pem.bak

printf "Finished successfully\n"


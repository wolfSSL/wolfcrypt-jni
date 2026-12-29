
## wolfCrypt JCE Provider

The wolfCrypt JCE Provider is currently set up to be compiled together into
the same JAR file as the normal wolfcrypt-jni classes.

The wolfCrypt JCE Provider is located in the following package:

    com.wolfssl.wolfcrypt.jce.provider

Compiling the JCE provider is done using the same instructions as
wolfcrypt-jni. Follow direction in the README.md for compiling the package,
but make sure to use one of the following "ant" build targets:

    build-jce-debug
    build-jce-release

This JCE provider has been tested on OSX (Oracle JVM), Linux (OpenJDK),
and Android platforms.

Pre-compiled and signed wolfCrypt JNI/JCE JAR's are included with the stable
releases of the JCE provider. See below for more details.

### Provider Services Are Read-Only

After the wolfJCE provider is constructed, its services cannot be changed at
runtime. `put()`, `remove()`, `putService()`, `load()` and the other
`Provider` / `Properties` methods that would add, change or remove a service
throw `SecurityException`. This stops application code from potentially
registering a non-wolfCrypt implementation under the wolfJCE name, for example
with `put("MessageDigest.MD5", ...)`. To apply a changed `wolfjce.mapJKStoWKS`
or `wolfjce.mapPKCS12toWKS` Security property, call `refreshServices()` (see
below). The collection views returned by `keySet()`, `values()` and
`entrySet()` are read-only and throw `UnsupportedOperationException` if
modified.

### System and Security Property Support
---------

wolfJCE supports the following System and Security properties for behavior
customization and debugging.

#### Security Property Support

The following Java Security properties can be set in the `java.security`
file for JCE provider customization:

| Security Property | Default | To Enable | Description |
| --- | --- | --- | --- |
| wolfjce.wks.iterationCount | 210,000 | Numeric | PBKDF2 iteration count (10,000 minimum, 10,000,000 maximum) |
| wolfjce.wks.maxIterations | 10,000,000 | Integer | Max PBKDF2 iteration count accepted when loading WKS |
| wolfjce.wks.maxCertChainLength | 100 | Integer | Max cert chain length |
| wolfjce.wks.maxEntrySize | 10485760 | Integer | Max encoded entry size in bytes when loading WKS (10 MB default) |
| wolfjce.keystore.kekCacheEnabled | false | true | Enable KEK caching in WKS KeyStore for performance |
| wolfjce.keystore.kekCacheTtlSec | 300 | Integer | KEK cache TTL in seconds (1 second minimum) |
| wolfjce.mapJKStoWKS | UNSET | true | Register fake JKS KeyStore service mapped to WKS |
| wolfjce.mapPKCS12toWKS | UNSET | true | Register fake PKCS12 KeyStore service mapped to WKS |

**wolfjce.mapJKStoWKS** - this Security property should be used with caution.
When enabled, this will register a "JKS" KeyStore type in wolfJCE, which means
calling applications using `KeyStore.getInstance("JKS")` will get a KeyStore
implementation from wolfJCE. BUT, this KeyStore type will actually be a
WolfSSLKeyStore (WKS) type internally. Loading actual JKS files will fail.
This can be helpful when FIPS compliance is required, but existing code gets
a JKS KeyStore instance - and this assumes the caller has the flexibility to
actually load a real WKS KeyStore file into this KeyStore object. If this
property is being set at runtime programatically, the wolfJCE provider services
will need to be refreshed / reloaded, by doing:

```
WolfCryptProvider prov = (WolfCryptProvider)Security.getProvider("wolfJCE");
prov.refreshServices();
```

**wolfjce.mapPKCS12toWKS** - this Security property should be used with caution.
When enabled, this will register a "PKCS12" KeyStore type in wolfJCE, which
means calling applications using `KeyStore.getInstance("PKCS12")` will get a
KeyStore implementation from wolfJCE. BUT, this KeyStore type will actually be a
WolfSSLKeyStore (WKS) type internally. Loading actual PKCS12 files will fail.
This can be helpful when FIPS compliance is required, but existing code gets
a PKCS12 KeyStore instance - and this assumes the caller has the flexibility to
actually load a real WKS KeyStore file into this KeyStore object. If this
property is being set at runtime programatically, the wolfJCE provider services
will need to be refreshed / reloaded, by doing:

```
WolfCryptProvider prov = (WolfCryptProvider)Security.getProvider("wolfJCE");
prov.refreshServices();
```

**wolfjce.keystore.kekCacheEnabled** - this Security property enables KEK (Key
Encryption Key) caching in the WKS KeyStore to improve performance when making
repeated `getKey()` calls. When disabled (default), each `getKey()` call
performs full PBKDF2 key derivation. When enabled, derived keys are cached in
memory with configurable TTL. The cache is automatically cleared on entry
deletion, overwrite, KeyStore reload, and TTL expiration. For manual cleanup,
call `clearCache()` on the KeyStore instance:

```
/* Enable KEK caching with 10 minute TTL */
Security.setProperty("wolfjce.keystore.kekCacheEnabled", "true");
Security.setProperty("wolfjce.keystore.kekCacheTtlSec", "600");

KeyStore store = KeyStore.getInstance("WKS", "wolfJCE");
/* ... use KeyStore ... */

/* Explicitly clear cached keys when done (optional) */
if (store instanceof com.wolfssl.provider.jce.WolfSSLKeyStore) {
    ((com.wolfssl.provider.jce.WolfSSLKeyStore) store).clearCache();
}
```

Security Considerations: Cached derived keys remain in memory for the TTL
duration. Only enable in trusted environments where performance benefits
outweigh increased memory exposure.

#### System Property Support

The following Java System properties can be set on the command line or
programatically for JCE provider customization:

| System Property | Default | To Enable | Description |
| --- | --- | --- | --- |
| wolfjce.debug | "false" | "true" | Enable wolfJCE debug logging |
| wolfjce.ioTimeout | UNSET | Integer (seconds) | I/O timeout for OCSP and CRL HTTP operations (0-3600) |

**wolfjce.ioTimeout** - sets the I/O timeout (in seconds) used by native wolfSSL
for HTTP-based OCSP lookups and CRL fetching. Wraps native `wolfIO_SetTimeout()`.
Requires native wolfSSL to be compiled with `HAVE_IO_TIMEOUT`. Valid values are
0 to 3600 inclusive (1 hour). A value of 0 disables the timeout (default
behavior). If the property is not set, no timeout is applied. This
property is read during `PKIXRevocationChecker.init()`, which occurs at
certificate path validation time. This means the property can be set or changed
after provider registration and will be picked up on the next validation.
Invalid values (non-numeric, negative, exceeding 3600) will cause revocation
checker initialization to fail with `CertPathValidatorException`. This property
replaces the Sun-specific `com.sun.security.ocsp.timeout` and
`com.sun.security.crl.timeout` properties (which use milliseconds) with a single
wolfJCE-specific property in seconds that applies to both OCSP and CRL operations.

### Algorithm Support:
---------

The JCE provider currently supports the following algorithms:

    MessageDigest Class
        MD5
        SHA-1
        SHA-224
            OID: 2.16.840.1.101.3.4.2.4
        SHA-256
            OID: 2.16.840.1.101.3.4.2.1
        SHA-384
            OID: 2.16.840.1.101.3.4.2.2
        SHA-512
            OID: 2.16.840.1.101.3.4.2.3
        SHA3-224
        SHA3-256
        SHA3-384
        SHA3-512
        SHAKE128-256 (aliased also as: SHAKE128)
            id-shake128 OID: 2.16.840.1.101.3.4.2.11
        SHAKE256-512 (aliased also as: SHAKE256)
            id-shake256 OID: 2.16.840.1.101.3.4.2.12

    SecureRandom Class
        DEFAULT (maps to HashDRBG)
        HashDRBG (aliased also as: Hash_DRBG, DRBG)

    Cipher Class
        AES/CBC/NoPadding
            Aliases: AES_128/CBC/NoPadding, AES_192/CBC/NoPadding, AES_256/CBC/NoPadding
            OIDs: 2.16.840.1.101.3.4.1.2, 2.16.840.1.101.3.4.1.22, 2.16.840.1.101.3.4.1.42
        AES/CBC/PKCS5Padding
        AES/CTS/NoPadding
        AES/XTS/NoPadding
            Aliases: AES_128/XTS/NoPadding, AES_256/XTS/NoPadding
        AES/CCM/NoPadding
        AES/CTR/NoPadding
        AES/ECB/NoPadding
            Aliases: AES_128/ECB/NoPadding, AES_192/ECB/NoPadding, AES_256/ECB/NoPadding
            OIDs: 2.16.840.1.101.3.4.1.1, 2.16.840.1.101.3.4.1.21, 2.16.840.1.101.3.4.1.41
        AES/ECB/PKCS5Padding (aliased also as: AES)
        AES/GCM/NoPadding
        AES/OFB/NoPadding
            Aliases: AES_128/OFB/NoPadding, AES_192/OFB/NoPadding, AES_256/OFB/NoPadding
            OIDs: 2.16.840.1.101.3.4.1.3, 2.16.840.1.101.3.4.1.23, 2.16.840.1.101.3.4.1.43
        AES/CFB/NoPadding
            Aliases: AES/CFB128/NoPadding, AES_128/CFB/NoPadding, AES_192/CFB/NoPadding, AES_256/CFB/NoPadding
            OIDs: 2.16.840.1.101.3.4.1.4, 2.16.840.1.101.3.4.1.24, 2.16.840.1.101.3.4.1.44
        AES/CFB8/NoPadding
        AES/CFB1/NoPadding
        AESWrap
            Aliases: AES/KW/NoPadding, AESKW
        AESWrap_128
            Alias: AES_128/KW/NoPadding
            OID: 2.16.840.1.101.3.4.1.5
        AESWrap_192
            Alias: AES_192/KW/NoPadding
            OID: 2.16.840.1.101.3.4.1.25
        AESWrap_256
            Alias: AES_256/KW/NoPadding
            OID: 2.16.840.1.101.3.4.1.45
        AES/KW/PKCS5Padding
        AES_128/KW/PKCS5Padding
        AES_192/KW/PKCS5Padding
        AES_256/KW/PKCS5Padding
        DESede/CBC/NoPadding
        RSA
        RSA/ECB/PKCS1Padding
        RSA/ECB/NoPadding
        RSA/ECB/OAEPWithSHA-256AndMGF1Padding
            Alias: RSA/ECB/OAEPWithSHA256AndMGF1Padding
        RSA/ECB/OAEPWithSHA-1AndMGF1Padding
            Alias: RSA/ECB/OAEPWithSHA1AndMGF1Padding

    Mac Class
        AESCMAC (aliased also as: AES-CMAC)
        AESGMAC (aliased also as: AES-GMAC)
        HmacMD5
        HmacSHA1
            OID: 1.2.840.113549.2.7
        HmacSHA224
            OID: 1.2.840.113549.2.8
        HmacSHA256
            OID: 1.2.840.113549.2.9
        HmacSHA384
            OID: 1.2.840.113549.2.10
        HmacSHA512
            OID: 1.2.840.113549.2.11
        HmacSHA3-224
        HmacSHA3-256
        HmacSHA3-384
        HmacSHA3-512

    Signature Class
        MD5withRSA
        SHA1withRSA
        SHA224withRSA
        SHA256withRSA
        SHA384withRSA
        SHA512withRSA
        SHA3-224withRSA
        SHA3-256withRSA
        SHA3-384withRSA
        SHA3-512withRSA
        RSASSA-PSS
        SHA224withRSA/PSS
        SHA256withRSA/PSS
        SHA384withRSA/PSS
        SHA512withRSA/PSS
        SHA1withECDSA
        SHA224withECDSA
        SHA256withECDSA
        SHA384withECDSA
        SHA512withECDSA
        SHA3-224withECDSA
        SHA3-256withECDSA
        SHA3-384withECDSA
        SHA3-512withECDSA
        SHA256withECDSAinP1363Format
        SHA384withECDSAinP1363Format
        SHA512withECDSAinP1363Format
        SHA3-256withECDSAinP1363Format
        SHA3-384withECDSAinP1363Format
        SHA3-512withECDSAinP1363Format
        EdDSA (any Ed25519/Ed448 key, curve taken from the key)
        Ed25519
            OID: 1.3.101.112
        Ed448
            OID: 1.3.101.113
        ML-DSA (any ML-DSA-44/65/87 key)
        ML-DSA-44
            OID: 2.16.840.1.101.3.4.3.17
        ML-DSA-65
            OID: 2.16.840.1.101.3.4.3.18
        ML-DSA-87
            OID: 2.16.840.1.101.3.4.3.19
        XMSS (verify-only)
            OID: 1.3.6.1.5.5.7.6.34
        XMSSMT (verify-only)
            OID: 1.3.6.1.5.5.7.6.35
        LMS (also registered as HSS/LMS)
            OID: 1.2.840.113549.1.9.16.3.17
        SLH-DSA (any SLH-DSA parameter set key)
        SLH-DSA-SHA2-128s
            OID: 2.16.840.1.101.3.4.3.20
        SLH-DSA-SHA2-128f
            OID: 2.16.840.1.101.3.4.3.21
        SLH-DSA-SHA2-192s
            OID: 2.16.840.1.101.3.4.3.22
        SLH-DSA-SHA2-192f
            OID: 2.16.840.1.101.3.4.3.23
        SLH-DSA-SHA2-256s
            OID: 2.16.840.1.101.3.4.3.24
        SLH-DSA-SHA2-256f
            OID: 2.16.840.1.101.3.4.3.25
        SLH-DSA-SHAKE-128s
            OID: 2.16.840.1.101.3.4.3.26
        SLH-DSA-SHAKE-128f
            OID: 2.16.840.1.101.3.4.3.27
        SLH-DSA-SHAKE-192s
            OID: 2.16.840.1.101.3.4.3.28
        SLH-DSA-SHAKE-192f
            OID: 2.16.840.1.101.3.4.3.29
        SLH-DSA-SHAKE-256s
            OID: 2.16.840.1.101.3.4.3.30
        SLH-DSA-SHAKE-256f
            OID: 2.16.840.1.101.3.4.3.31
        HASH-SLH-DSA (pre-hash, any SLH-DSA parameter set key)
        SLH-DSA-SHA2-128s-WITH-SHA256
            OID: 2.16.840.1.101.3.4.3.35
        SLH-DSA-SHA2-128f-WITH-SHA256
            OID: 2.16.840.1.101.3.4.3.36
        SLH-DSA-SHA2-192s-WITH-SHA512
            OID: 2.16.840.1.101.3.4.3.37
        SLH-DSA-SHA2-192f-WITH-SHA512
            OID: 2.16.840.1.101.3.4.3.38
        SLH-DSA-SHA2-256s-WITH-SHA512
            OID: 2.16.840.1.101.3.4.3.39
        SLH-DSA-SHA2-256f-WITH-SHA512
            OID: 2.16.840.1.101.3.4.3.40
        SLH-DSA-SHAKE-128s-WITH-SHAKE128
            OID: 2.16.840.1.101.3.4.3.41
        SLH-DSA-SHAKE-128f-WITH-SHAKE128
            OID: 2.16.840.1.101.3.4.3.42
        SLH-DSA-SHAKE-192s-WITH-SHAKE256
            OID: 2.16.840.1.101.3.4.3.43
        SLH-DSA-SHAKE-192f-WITH-SHAKE256
            OID: 2.16.840.1.101.3.4.3.44
        SLH-DSA-SHAKE-256s-WITH-SHAKE256
            OID: 2.16.840.1.101.3.4.3.45
        SLH-DSA-SHAKE-256f-WITH-SHAKE256
            OID: 2.16.840.1.101.3.4.3.46

    KeyAgreement Class
        DiffieHellman
        DH
        ECDH

    KeyGenerator
        AES
        HmacSHA1
        HmacSHA224
        HmacSHA256
        HmacSHA384
        HmacSHA512
        HmacSHA3-224
        HmacSHA3-256
        HmacSHA3-384
        HmacSHA3-512

    KeyPairGenerator Class
        RSA
        RSASSA-PSS
        EC
        DH
        EdDSA (defaults to Ed25519, curve overridable via init())
        Ed25519 (alias OID: 1.3.101.112)
        Ed448 (alias OID: 1.3.101.113)
        ML-DSA (defaults to ML-DSA-65, level overridable via init())
        ML-DSA-44 (alias OID: 2.16.840.1.101.3.4.3.17)
        ML-DSA-65 (alias OID: 2.16.840.1.101.3.4.3.18)
        ML-DSA-87 (alias OID: 2.16.840.1.101.3.4.3.19)
        SLH-DSA (defaults to SLH-DSA-SHA2-128f, set overridable via init())
        SLH-DSA-SHA2-128s (alias OID: 2.16.840.1.101.3.4.3.20)
        SLH-DSA-SHA2-128f (alias OID: 2.16.840.1.101.3.4.3.21)
        SLH-DSA-SHA2-192s (alias OID: 2.16.840.1.101.3.4.3.22)
        SLH-DSA-SHA2-192f (alias OID: 2.16.840.1.101.3.4.3.23)
        SLH-DSA-SHA2-256s (alias OID: 2.16.840.1.101.3.4.3.24)
        SLH-DSA-SHA2-256f (alias OID: 2.16.840.1.101.3.4.3.25)
        SLH-DSA-SHAKE-128s (alias OID: 2.16.840.1.101.3.4.3.26)
        SLH-DSA-SHAKE-128f (alias OID: 2.16.840.1.101.3.4.3.27)
        SLH-DSA-SHAKE-192s (alias OID: 2.16.840.1.101.3.4.3.28)
        SLH-DSA-SHAKE-192f (alias OID: 2.16.840.1.101.3.4.3.29)
        SLH-DSA-SHAKE-256s (alias OID: 2.16.840.1.101.3.4.3.30)
        SLH-DSA-SHAKE-256f (alias OID: 2.16.840.1.101.3.4.3.31)
        ML-KEM (defaults to ML-KEM-768, level overridable via init())
        ML-KEM-512 (alias OID: 2.16.840.1.101.3.4.4.1)
        ML-KEM-768 (alias OID: 2.16.840.1.101.3.4.4.2)
        ML-KEM-1024 (alias OID: 2.16.840.1.101.3.4.4.3)

    KeyFactory
        RSA
        EC (alias: 1.2.840.10045.2.1)
        DH (aliases: DiffieHellman, 1.2.840.113549.1.3.1)
        EdDSA (any Ed25519/Ed448 key)
        Ed25519 (alias OID: 1.3.101.112)
        Ed448 (alias OID: 1.3.101.113)
        ML-DSA
        ML-DSA-44 (alias OID: 2.16.840.1.101.3.4.3.17)
        ML-DSA-65 (alias OID: 2.16.840.1.101.3.4.3.18)
        ML-DSA-87 (alias OID: 2.16.840.1.101.3.4.3.19)
        SLH-DSA
        SLH-DSA-SHA2-128s (alias OID: 2.16.840.1.101.3.4.3.20)
        SLH-DSA-SHA2-128f (alias OID: 2.16.840.1.101.3.4.3.21)
        SLH-DSA-SHA2-192s (alias OID: 2.16.840.1.101.3.4.3.22)
        SLH-DSA-SHA2-192f (alias OID: 2.16.840.1.101.3.4.3.23)
        SLH-DSA-SHA2-256s (alias OID: 2.16.840.1.101.3.4.3.24)
        SLH-DSA-SHA2-256f (alias OID: 2.16.840.1.101.3.4.3.25)
        SLH-DSA-SHAKE-128s (alias OID: 2.16.840.1.101.3.4.3.26)
        SLH-DSA-SHAKE-128f (alias OID: 2.16.840.1.101.3.4.3.27)
        SLH-DSA-SHAKE-192s (alias OID: 2.16.840.1.101.3.4.3.28)
        SLH-DSA-SHAKE-192f (alias OID: 2.16.840.1.101.3.4.3.29)
        SLH-DSA-SHAKE-256s (alias OID: 2.16.840.1.101.3.4.3.30)
        SLH-DSA-SHAKE-256f (alias OID: 2.16.840.1.101.3.4.3.31)
        ML-KEM
        ML-KEM-512 (alias OID: 2.16.840.1.101.3.4.4.1)
        ML-KEM-768 (alias OID: 2.16.840.1.101.3.4.4.2)
        ML-KEM-1024 (alias OID: 2.16.840.1.101.3.4.4.3)
        XMSS (verify-only, alias OID: 1.3.6.1.5.5.7.6.34)
        XMSSMT (verify-only, alias OID: 1.3.6.1.5.5.7.6.35)
        LMS (also HSS/LMS, OID 1.2.840.113549.1.9.16.3.17)

    KEM Class (javax.crypto.KEM, requires JDK 21 or later)
        ML-KEM
        ML-KEM-512 (alias OID: 2.16.840.1.101.3.4.4.1)
        ML-KEM-768 (alias OID: 2.16.840.1.101.3.4.4.2)
        ML-KEM-1024 (alias OID: 2.16.840.1.101.3.4.4.3)

    CertPathValidator Class
        PKIX (with PKIXRevocationChecker via getRevocationChecker())

    CertPathBuilder Class
        PKIX

    SecretKeyFactory
        PBKDF2WithHmacSHA1
        PBKDF2WithHmacSHA224
        PBKDF2WithHmacSHA256
        PBKDF2WithHmacSHA384
        PBKDF2WithHmacSHA512
        PBKDF2WithHmacSHA3-224
        PBKDF2WithHmacSHA3-256
        PBKDF2WithHmacSHA3-384
        PBKDF2WithHmacSHA3-512

    KeyStore
        WKS

    AlgorithmParameters
        AES
        DH
        GCM
        RSASSA-PSS

    AlgorithmParameterGenerator
        DH

### AES-GCM Notes

`Cipher.init()` for `AES/GCM/NoPadding` encryption without an
`AlgorithmParameterSpec` generates a 96-bit IV inside native wolfCrypt using
the wolfCrypt DRBG. A `SecureRandom` passed to `init()` is not used for this
IV. `Cipher.getIV()` and `Cipher.getParameters()` return the generated IV,
which the decrypting side must be given as a `GCMParameterSpec`. Decrypt
`init()` without parameters throws `InvalidKeyException`. Decrypt `init()` with
`null` `AlgorithmParameterSpec` or `AlgorithmParameters` uses a random IV, so
`doFinal()` fails with `AEADBadTagException`. This matches SunJCE, which we
match on purpose to align with SunJCE behavior even though the
`CipherSpi.engineInit()` Javadoc says decryption with `null` parameters should
throw `InvalidAlgorithmParameterException`.

With wolfCrypt FIPS, this internal IV generation is the approved AES-GCM
encryption path (FIPS 140-3 IG C.H). An IV supplied through `GCMParameterSpec`
is an external IV, which the wolfCrypt FIPS security policy only allows in the
protocol cases IG C.H describes (such as TLS 1.2). Applications that need FIPS
approved AES-GCM encryption should let the Cipher generate the IV.
`getParameters()` returns `null` before `init()`, so
`init(ENCRYPT_MODE, key, cipher.getParameters())` also uses the internal IV.

### ML-KEM (FIPS 203) Notes

wolfJCE supports ML-KEM (the Module-Lattice-Based Key Encapsulation Mechanism
from FIPS 203, formerly Kyber). The native wolfSSL library must be built with
ML-KEM support enabled (`./configure --enable-mlkem`).

Services and JDK requirements:

- `KeyPairGenerator`, `KeyFactory`, and key classes work on Java 8 and later.
- The `KEM` service (`javax.crypto.KEM`) requires JDK 21 or later. On earlier
  JDKs the KEM service is not registered. Key generation and key encoding are
  still available.

To select a parameter set:

- Use the parameter-set-specific names directly (ie:
  `KeyPairGenerator.getInstance("ML-KEM-768", "wolfJCE")`.
- Or use the family name `"ML-KEM"` (defaults to ML-KEM-768) and initialize
  with a parameter spec. On JDK 11+ use
  `java.security.spec.NamedParameterSpec.ML_KEM_768`. On Java 8 use
  `com.wolfssl.provider.jce.WolfPQCParameterSpec.ML_KEM_768`. As with the JDK
  reference implementation, ML-KEM does not accept an integer key size via
  `initialize(int)`.

Generated keys report `getAlgorithm()` of `"ML-KEM"` (matching the JDK
reference implementation) regardless of parameter set.

Interoperability with the JDK reference implementation:

- Public keys use X.509 SubjectPublicKeyInfo (`getFormat()` of `"X.509"`),
  per RFC 9935 with the algorithm parameters absent and the raw encapsulation
  key in the BIT STRING.
- Private keys use PKCS#8 (`getFormat()` of `"PKCS#8"`). On input wolfJCE
  accepts all three RFC 9935 CHOICE forms (`seed`, `expandedKey`, and `both`).
  A `seed`-only key is expanded via ML-KEM key generation. On output, the form
  is controlled by the same property the JDK reference implementation uses,
  **`jdk.mlkem.pkcs8.encoding`** (`seed`, `expandedKey`, or `both`. A system
  property overrides the `java.security` Security property of the same name).
  wolfJCE defaults to **`expandedKey`** when the property is unset, since that
  form is importable by the widest range of providers (including JDK 24, which
  understands only `expandedKey`). Set the property to `seed` for the compact
  form that newer JDKs output by default. Note: producing the `seed` or `both`
  form requires a key generated by wolfJCE (which retains the seed). A key
  imported in `expandedKey` form has no seed and is always created as
  `expandedKey`.
- ML-KEM OIDs (arc 2.16.840.1.101.3.4.4): ML-KEM-512 `.1`, ML-KEM-768 `.2`,
  ML-KEM-1024 `.3`, registered as aliases for the `KeyPairGenerator`,
  `KeyFactory`, and `KEM` services.

See `examples/provider/MlKemExample.java` for a complete encapsulate /
decapsulate and key encoding example.

### AES-XTS Notes

`AES/XTS/NoPadding` (IEEE 1619, NIST SP 800-38E) differs from the other AES
modes in a few ways:

- The `SecretKey` is two concatenated AES keys of equal size, the data key
  followed by the tweak key: 32 bytes for AES-128-XTS or 64 bytes for
  AES-256-XTS. The two halves must differ. The `AES_128/XTS/NoPadding` and
  `AES_256/XTS/NoPadding` aliases follow that naming but do not enforce the
  key size.
- The 16 byte tweak is passed as the `IvParameterSpec`. Encryption generates
  a random tweak when none is given, decryption requires one.
- Each `doFinal()` completes one data unit of 16 to 16,777,216 bytes (2^20
  AES blocks). Output length equals input length, a partial last block uses
  ciphertext stealing and no padding. Input past the limit is rejected before
  any of it is consumed, with `IllegalArgumentException` from `update()` or
  `IllegalBlockSizeException` from `doFinal()`, and the Cipher must be
  re-initialized.
- `doFinal()` resets the Cipher to its initialized state, so a second data
  unit without a new `init()` is encrypted under the same tweak. Give every
  data unit its own tweak. For sector based use, the JNI level
  `AesXts.updateSector()` takes the sector number directly.

See `examples/provider/AesXtsExample.java` for a sector style example.

### AES Key Wrap (RFC 3394) Notes

wolfJCE provides AES Key Wrap (RFC 3394 / NIST SP 800-38F "KW") as a `Cipher`
service when native wolfSSL is built with `--enable-aeskeywrap` (also pulled
in by `--enable-all` and `--enable-pkcs7`, and on by default for FIPS v6/v7
builds). `--enable-jni` alone does not enable it. When it is not compiled in,
the services below are not registered.

- `AESWrap`, registered aliases `AES/KW/NoPadding` and `AESKW`. The JDK 8
  transformation forms `AESWrap/ECB/NoPadding` and `AESWrap/ECB/PKCS5Padding`
  also resolve, through the JCE mode/padding fallback rather than as aliases.
- `AESWrap_128`, `AESWrap_192`, `AESWrap_256` (aliases
  `AES_128/KW/NoPadding`, ...) lock the KEK size and carry the NIST OIDs
  `2.16.840.1.101.3.4.1.5`, `.25`, `.45`. A KEK of any other size is rejected
  with `InvalidKeyException`.
- `AES/KW/PKCS5Padding` (and `AES_128/192/256/KW/PKCS5Padding`), which
  PKCS#5 pads the input to the 8-byte block size before wrapping. Use this to
  wrap keys whose encodings are not a multiple of 8 bytes, such as X.509 public
  keys and PKCS#8 private keys via `Cipher.PUBLIC_KEY` / `Cipher.PRIVATE_KEY`.
  This matches SunJCE on JDK 21 and later. JDK 17 SunJCE pads
  `AES/KW/PKCS5Padding` to 16-byte blocks instead, so PKCS#5-padded wrapped
  keys do not interoperate with JDK 17.

Usage details:

- All four opmodes are supported: `WRAP_MODE`/`UNWRAP_MODE` for `wrap()`/
  `unwrap()`, and `ENCRYPT_MODE`/`DECRYPT_MODE` for `doFinal()` over raw data
  (`update()` buffers and returns `null`, all output comes from `doFinal()`).
- Input to wrap must be at least 16 bytes and a multiple of 8 bytes, and
  wrapped input to unwrap at least 24 bytes and a multiple of 8
  (`IllegalBlockSizeException` otherwise). Wrapped output is 8 bytes longer
  than the input. `getBlockSize()` returns 8 (the key wrap block size).
- The 8-byte "IV" is the RFC 3394 integrity check value, not a nonce. With
  no parameters the default `A6A6A6A6A6A6A6A6` is used and wolfJCE never
  generates a random IV. An alternative value may be given as an 8-byte
  `IvParameterSpec` (or an `AlgorithmParameters("AES")` holding one) and
  must then be supplied to the unwrapping side as well. Like SunJCE, on
  Java 17+ `getIV()` returns the default IV after `init()`, and
  `getParameters()` returns it even before `init()`. On older Java versions,
  where SunJCE accepts no AES Key Wrap parameters, both return `null` unless
  an IV was set. `getParameters()` is an `AlgorithmParameters("AES")`
  holding the 8-byte IV. That object can be passed to another
  provider's `Cipher.init()` (which uses `getParameterSpec()`). Its DER
  encoding, `04 08 <iv>`, is the same one SunJCE produces, but SunJCE's own
  DER decoder only accepts 16-byte AES IVs, where wolfJCE decodes both.
- `unwrap()` failures (bad length, wrong KEK, wrong IV, corrupted data, bad
  padding) throw `InvalidKeyException`. In `DECRYPT_MODE`, an integrity check
  failure throws `BadPaddingException` and a bad length throws
  `IllegalBlockSizeException`.
- Only RFC 3394 KW is available. AES Key Wrap with Padding (RFC 5649 KWP,
  `AESWrapPad` / `AES/KWP/NoPadding`) is not implemented in native wolfSSL.

See `examples/provider/AesKeyWrapExample.java` for a complete wrap / unwrap
example.

### EdDSA (Ed25519 / Ed448, RFC 8032) Notes

wolfJCE supports Ed25519 and Ed448 signatures. Native wolfSSL must be built
with `--enable-ed25519` and/or `--enable-ed448` (both are included in
`--enable-all`). `--enable-ed448` pulls in SHAKE256 (SHA-3) automatically.
Curves not compiled in are not registered in wolfJCE. The Android example
project default configuration (`WOLFSSL_PKG_TYPE` "normal") enables neither
curve. To use EdDSA there, add `HAVE_ED25519` and `HAVE_ED448` to its CMake
defines and remove the `WOLFSSL_NO_SHAKE256` define, since Ed448 needs
SHAKE256 (`WOLFSSL_SHA3` is already on).

Service names `Ed25519` and `Ed448` are curve specific, `EdDSA` accepts a key
of either curve (the `EdDSA` `KeyPairGenerator` defaults to Ed25519, or to
Ed448 when Ed25519 is not compiled in). The OIDs `1.3.101.112` (Ed25519)
and `1.3.101.113` (Ed448) are registered as aliases in both bare and `OID.`
prefixed forms. `EDDSA` and `ED25519` also resolve since JCA lookups are case
insensitive.

Keys:

- `getAlgorithm()` returns `"EdDSA"`. The curve is available from `getParams()`
  as a `java.security.spec.NamedParameterSpec` on JDK 11+ (`null` on JDK 8-10)
  and from `getCurveName()` on every JDK.
- Public keys use X.509 SubjectPublicKeyInfo (`getFormat()` of `"X.509"`),
  RFC 8410 with algorithm parameters absent and the raw RFC 8032 key in the
  BIT STRING.
- Private keys use PKCS#8 (`getFormat()` of `"PKCS#8"`). wolfJCE outputs the
  v1 form (private key only, `OCTET STRING { OCTET STRING }`). For input,
  wolfJCE supports both the v1 form and the RFC 5958 v2 form with an embedded
  public key.
- `KeyFactory` accepts `X509EncodedKeySpec` / `PKCS8EncodedKeySpec` on every
  JDK and the JDK 15 `EdECPublicKeySpec` / `EdECPrivateKeySpec` on JDK 15+.
  `translateKey()` re-creates keys from other providers from their encoding.
- `KeyPairGenerator.initialize(int)` accepts 255 (Ed25519, as SunEC), 256
  (Ed25519, as Bouncy Castle) and 448 (Ed448). `initialize(spec)` accepts a
  `NamedParameterSpec` (JDK 11+) or an `ECGenParameterSpec` naming
  `"Ed25519"` / `"Ed448"` (Java 8).
- `KeyPairGenerator` services are registered only when native key generation
  is compiled in. `NO_ED25519_MAKE_KEY` also removes Ed25519 signing and
  private key import (both derive the public key natively), leaving public
  key import and verify.
- Public keys are validated on import by native wolfSSL. wolfSSL 5.9.2 and
  later reject off-curve and small-order points.

Signature variants (pure, context, pre-hash) follow the semantics of the JDK
`java.security.spec.EdDSAParameterSpec` and are selected with
`Signature.setParameter()`:

- No parameters: pure Ed25519 / Ed448 (empty context).
- `com.wolfssl.provider.jce.WolfCryptEdDSAParameterSpec(prehash, context)`
  works on every JDK. A present context (even an empty one) selects Ed25519ctx
  for Ed25519 and is passed to Ed448, `prehash = true` selects Ed25519ph /
  Ed448ph. `WolfCryptContextParameterSpec` sets a context only and always
  supplies one (empty when built with null), leaving `prehash` as previously
  set, so with `prehash` off it selects Ed25519ctx rather than pure Ed25519.
- On JDK 15+ the JDK `EdDSAParameterSpec` is accepted as well, and for every
  combination the signatures are byte-identical to SunEC's (EdDSA signing is
  deterministic).
- `Signature.getParameters()` returns `null`.

JDK 15+ multi-release overlay: SunEC (and Bouncy Castle on JDK 15+) only accept
key objects that implement `java.security.interfaces.EdECPublicKey` /
`EdECPrivateKey`. wolfJCE compiles for Java 8, so those interfaces are
provided by an overlay in the `META-INF/versions/15` layer of the JAR (the JAR
is marked `Multi-Release: true`). On JDK 15 and later every EdDSA key produced
by the wolfJCE `KeyPairGenerator` and `KeyFactory` implements them and can be
handed directly to `Signature.getInstance("Ed25519", "SunEC")`, while JDK 8-14
and Android use the plain base classes. The overlay is built automatically by
`ant` and `mvn` when the build JDK is 15 or later. On JDK 8-14, or for a key
created through the public `WolfCryptEdDSAPublicKey` /
`WolfCryptEdDSAPrivateKey` constructors, convert with
`KeyFactory.getInstance("Ed25519", "SunEC").translateKey(key)` before handing
it to a pinned SunEC signature. An unpinned `Signature.getInstance("Ed25519")`
needs no conversion because the JCA skips a provider that rejects the key.
Multi-release resolution is a feature of the JAR loader, so the overlay is
applied only when wolfJCE is loaded from `wolfcrypt-jni.jar`. A class
directory such as Maven's `target/classes` (used by `mvn test`) yields the
base classes. Maven does not remove an overlay built earlier under
`target/classes` once its profile is inactive, so run `mvn clean` when
switching between JDK majors below and above 15. Java serialization always
writes the base classes (`writeReplace`), so a stream produced on JDK 15+ reads
back on JDK 8-14 and Android, and `readResolve` restores the overlay class on
JDK 15+. Java serialization writes the raw private key unprotected, so prefer
`getEncoded()` inside an encrypted container for key exchange. Code that
reaches the `EdEC` methods by reflection must resolve them on the
`java.security.interfaces` types, since the concrete overlay classes are not
public.

The WKS KeyStore stores Ed25519 and Ed448 private keys and certificates.
See `examples/provider/EdDSAExample.java` for a complete example and
`examples/provider/CryptoBenchmark.java` (`eddsa`) for benchmarks.

### SecureRandom.getInstanceStrong()

When registered as the highest priority security provider, wolfJCE will provide
`SecureRandom` with the underlying `HashDRBG` algorithm.

Java applications can alternatively call the `SecureRandom.getInstanceStrong()`
API to get a "known strong SecureRandom implementation". To provide this
with wolfJCE, the `java.security` file needs to be modified by setting the
`securerandom.strongAlgorithms` property to:

```
securerandom.strongAlgorithms=HashDRBG:wolfJCE
```

Note that the `securerandom.source` property in `java.security` has no affect
on the wolfJCE provider.

### WolfSSLKeyStore (WKS) Implementation Details and Usage

wolfJCE implements one custom KeyStore class named WolfSSLKeyStore, represented
as "WKS". If wolfJCE has been installed as a Security provider, this KeyStore
can be used with:

```
KeyStore store = KeyStore.getInstance("WKS");
```

#### Algorithm Use and FIPS 140-2 / 140-3 Compatibility

The WKS KeyStore has been designed to be compatible with wolfCrypt
FIPS 140-2 and 140-3.

PrivateKey and SecretKey objects stored are protected inside the KeyStore
using AES-CBC-256 with HMAC-SHA512 in an Encrypt-then-MAC manner. PKCS#5
PBKDF2-HMAC-SHA512 is used to generate 96 bytes of key material which is split
between a 32-byte AES-CBC-256 key and 64-byte HMAC-SHA512 key.

PBKDF2 salt is 16 bytes, randomly generated for each key storage operation
PBKDF2 iteration count defaults to 210,000 (current OWASP recommendation), but
is user overridable with wolfjce.wks.iterationCount Security property in
java.security file. User password is converted from char[] to byte[] using
UTF-8, consistent with how SunJCE uses UTF-8 for PBKDF2 SecretKeyFactory.
AES-CBC IV is randomly generated for each key storage operation

Iteration counts above 10,000,000 are capped when writing, and a WKS file
written by an earlier release with a higher count only loads after raising the
wolfjce.wks.maxIterations Security property.

This KeyStore uses a different format that is not directly compatible with
existing formats (ex: JKS, PKCS12, etc). Other KeyStore types will need to be
converted over to WKS KeyStore objects for FIPS compliant use with wolfCrypt
FIPS 140-2/3.

#### Stored Object Compatibility

The WKS KeyStore supports storage of PrivateKey, Certificate, and SecretKey
objects. PrivateKey storage includes RSA, ECC, ML-DSA (FIPS 204), and SLH-DSA
(FIPS 205) keys. ML-DSA and SLH-DSA key support requires native wolfSSL to be
built with the respective algorithm enabled (see the ML-DSA and SLH-DSA notes
in [README.md](./README.md)).

#### Converting Other KeyStore Formats to WKS

The Java `keytool` application can be used to convert between KeyStore formats.
This can be easily used to convert a JKS KeyStore into a WKS format KeyStore.

The following example command would convert a KeyStore in JKS format named
`server.jks` to a KeyStore in WKS format named `server.wks`:

```
keytool -importkeystore -srckeystore server.jks -destkeystore server.wks \
    -srcstoretype JKS -deststoretype WKS \
    -srcstorepass "pass" -deststorepass "pass" \
    -provider com.wolfssl.provider.jce.WolfCryptProvider \
    --providerpath /path/to/wolfcrypt-jni.jar
```

Additionally, wolfJCE provides a utility method `WolfCryptUtil.convertKeyStoreToWKS()` 
that can be used programmatically to convert KeyStore formats. This method
supports converting from JKS, PKCS12, and WKS formats to WKS format. When
converting from WKS to WKS, the method efficiently returns the same input
stream without performing any conversion.

The method automatically detects the input KeyStore format and handles the
conversion appropriately. It supports the following features:

- Automatic format detection (WKS, JKS, PKCS12)
- Preservation of all certificates and keys from the source KeyStore
- Support for both key entries (with certificate chains) and certificate-only entries
- Efficient handling of WKS input (returns same stream)
- Proper stream handling with mark/reset support for large KeyStores

The conversion fails with an `IOException` if a key entry is loaded from a
PKCS12 KeyStore that has no MAC. A PKCS12 KeyStore that holds only certificates,
such as the `cacerts` file of recent JDKs, may lack a MAC, and the conversion
then has no source MAC to check. The WKS KeyStore always gets its own HMAC.

**FIPS NOTE:** This utility method will call Sun provider code for JKS
and PKCS12. This means that if using wolfCrypt FIPS, these calls will make
calls into non-FIPS compliant cryptography for the conversion. Please take
this into consideration when being used in a FIPS compliant environment.

Example usage:

```java
import com.wolfssl.provider.jce.WolfCryptUtil;
import java.io.InputStream;
import java.security.KeyStore;

/* Load your source KeyStore (JKS, PKCS12, or WKS) */
InputStream sourceStream = ...;
char[] password = "your_password".toCharArray();

/* Convert to WKS format, fail on insert errors */
InputStream wksStream = WolfCryptUtil.convertKeyStoreToWKS(sourceStream, password, true);

/* Load the converted WKS KeyStore */
KeyStore wksStore = KeyStore.getInstance("WKS", "wolfJCE");
wksStore.load(wksStream, password);
```

The method respects the Security properties `wolfjce.mapJKStoWKS` and 
`wolfjce.mapPKCS12toWKS` when performing conversions. If these properties are
set to "true", the method will use reflection to find the Sun provider
implementations for JKS and PKCS12 to use for conversion.

To list entries inside a WKS keystore using the `keytool`, a command
similar to the following can be used (with the `-list` option):

```
keytool -list -provider com.wolfssl.provider.jce.WolfCryptProvider \
    --providerpath /path/to/wolfcrypt-jni.jar \
    -storetype WKS -storepass "pass" -keystore server.wks
```

If running the above commands gives an error about the native wolfcryptjni
shared library not being found, you may need to add the library location
to `LD_LIBRARY_PATH` (Linux) or `DYLD_LIBRARY_PATH` (Mac OSX), ie:

```
export LD_LIBRARY_PATH=/path/to/libwolfcryptjni.so:$LD_LIBRARY_PATH
```

#### Converting System cacerts to WKS Format KeyStore

For FIPS compatibility, users who do not want to use non-wolfSSL KeyStore
implementations (ex: JKS) may need to convert the system cacerts or
jssecacerts KeyStore to WKS format. This can be done using the keytool
command as described above (default password for cacerts is 'changeit'), or
the helper script located in this package at:

```
examples/certs/systemcerts/system-cacerts-to-wks.sh
```

This is a shell script that takes no arguments. It tries to detect the
location of the active Java installation and converts `cacerts` and/or
`jssecacerts` to WKS format if they are found. Converted KeyStores are placed
under the same directory as the script, specifically:

```
examples/certs/systemcerts/cacerts.wks
examples/certs/systemcerts/jssecacerts.wks
```

#### Design Notes

More complete design documentation can be found in
[docs/WolfSSLKeyStore.md](./docs/design/WolfSSLKeyStore.md).

### Example / Test Code
---------

JUnit test code can act as a good usage reference, and is located under the
`./src/test/java/com/wolfssl/provider/jce/test/` directory for each wolfJCE
engine class.

There are some JCE examples located under the `examples/provider` directory,
including:

**ProviderTest**

This is an example that prints out all Security providers that are registered
in the system. It then programatically registers wolfJCE as the highest-level
provider and prints out the list again.

This example will be built when using the following ant targets:

```
$ ant build-jce-debug
$ ant build-jce-release
```

The example can then be run using:

```
$ ./examples/provider/ProviderTest.sh
```

**CryptoBenchmark**

This example benchmarks the performance of cryptographic operations using the
wolfJCE provider. It tests AES-CBC with 256-bit key encryption/decryption
operations.

Build and run:

```
# From wolfcrypt-jni root directory
make                      # Build native library
ant build-jce-release     # Build JCE JAR

# Run benchmark
./examples/provider/CryptoBenchmark.sh
```

This script requires for `JAVA_HOME` to be set.

For Bouncy Castle comparison testing:

CryptoBenchmark.sh will prompt with the following:

```
Would you like to download Bouncy Castle JARs? (y/n)
```

If you respond with 'y', the script will download the Bouncy Castle JARs and
run the benchmark with Bouncy Castle. At the end of the benchmark, the script
will prompt whether or not to remove the Bouncy Castle JAR files.

If you prefer to download the JARs manually, follow the instructions below:

Visit [bouncy-castle-java](https://www.bouncycastle.org/download/bouncy-castle-java/)

Download:

```
bcprov-jdk18on-1.79.jar # Bouncy Castle Provider
bctls-jdk18on-1.79.jar  # Bouncy Castle DTLS/TLS API/JSSE Provider
```

Copy jar files to wolfcrypt-jni/lib/:

```
cp bcprov-jdk18on-1.79.jar wolfcrypt-jni/lib
cp bctls-jdk18on-1.79.jar wolfcrypt-jni/lib
```

### JAR Code Signing
---------

The Oracle JDK/JVM requires that JCE providers who implement several of the
classes above be signed by a code signing certificate issued by Oracle.

Full details on obtaining a JCE Code Signing Certifciate can be found here:

http://www.oracle.com/technetwork/java/javase/tech/getcodesigningcertificate-361306.html

For instructions on signing the "wolfcrypt-jni.jar" file generated by the
ant build system, please see the main README.md included in this package.

### Using a Pre-Signed JAR File

wolfSSL (company) has it's own set of code signing certificates from Oracle
that allow wolfJCE to be authenticated in the Oracle JDK.  With each release
of wolfJCE, wolfSSL ships a couple pre-signed versions of the
'wolfcrypt-jni.jar", located at:

wolfcrypt-jni-X.X.X/lib/signed/debug/wolfcrypt-jni.jar
wolfcrypt-jni-X.X.X/lib/signed/release/wolfcrypt-jni.jar

This pre-signed JAR can be used with the JUnit tests, without having to
re-compile the Java source files.  To run the JUnit tests against this
JAR file:

$ cd wolfcrypt-jni-X.X.X
$ cp ./lib/signed/release/wolfcrypt-jni.jar ./lib
$ ant test

### CertPathValidator (PKIX) Implementation Notes
---------

wolfJCE provides a PKIX CertPathValidator implementation that supports
certificate path validation with revocation checking via OCSP and CRL.

#### Date Override with PKIXParameters.setDate()

The `PKIXParameters.setDate()` method allows applications to validate
certificate paths as if the current date were the specified date. This is
useful for testing or validating certificates at a specific point in time.

wolfJCE supports `PKIXParameters.setDate()` for **certificate validity
checking**. When a date override is set, certificates will be validated
against that date rather than the current system time.

**Note:** The date override only applies to certificate validity checking,
not to OCSP response validation. OCSP responses are always validated against
the current system time by wolfSSL. This means that preloaded OCSP responses
(via `PKIXRevocationChecker.setOcspResponses()`) must have current/valid
thisUpdate and nextUpdate dates. Historical OCSP responses with expired dates
cannot be used, even with a date override.

wolfJCE judges CRL expiry against the current system time. It skips a CRL whose
nextUpdate has passed, even when the override date falls within its validity
period, so validation with revocation checking needs a current CRL from each
issuer.

When a certificate is outside its validity period at the current time, wolfJCE
needs a CRL from its issuer in the `CertStore` list. A CRL that native wolfSSL
fetched from the certificate's CRL distribution point does not count. The same
rule applies to a `CertStore` CA that signs CRLs.

#### TrustAnchor Name Constraints

Name constraints specified directly on a TrustAnchor (via the
`TrustAnchor(X509Certificate, byte[])` constructor) are not supported.
wolfJCE throws `InvalidAlgorithmParameterException` if any TrustAnchor in
PKIXParameters has name constraints set. This matches SunJCE behavior.

Applications should use TrustAnchors without explicit name constraints; if
name constraint enforcement is needed, the constraints should be embedded in
the trust anchor certificate itself.

### CertPathBuilder (PKIX) Implementation Notes
---------

wolfJCE provides a PKIX CertPathBuilder implementation that builds and
validates certificate chains using native wolfSSL's
`wolfSSL_X509_verify_cert()` function.

#### Native Chain Building with Backtracking

The CertPathBuilder uses native wolfSSL `X509_STORE` APIs for certificate chain
building. This provides automatic backtracking when a candidate issuer fails
verification. wolfSSL will try alternative issuers until a valid path is found
or all possibilities are exhausted.

#### Usage Example

```java
/* Load certificates */
X509Certificate targetCert = ...;
X509Certificate intermediateCert = ...;
X509Certificate rootCACert = ...;

/* Set up trust anchors */
Set<TrustAnchor> anchors = new HashSet<>();
anchors.add(new TrustAnchor(rootCACert, null));

/* Set up CertStore with available certificates */
Collection<Certificate> certs = new ArrayList<>();
certs.add(targetCert);
certs.add(intermediateCert);
CertStore certStore = CertStore.getInstance("Collection",
    new CollectionCertStoreParameters(certs));

/* Configure parameters */
X509CertSelector selector = new X509CertSelector();
selector.setCertificate(targetCert);
PKIXBuilderParameters params = new PKIXBuilderParameters(anchors, selector);
params.setRevocationEnabled(false);
params.addCertStore(certStore);

/* Build certificate path */
CertPathBuilder cpb = CertPathBuilder.getInstance("PKIX", "wolfJCE");
PKIXCertPathBuilderResult result = (PKIXCertPathBuilderResult) cpb.build(params);

CertPath certPath = result.getCertPath();
TrustAnchor trustAnchor = result.getTrustAnchor();
```

#### Supported Features

- RSA and ECC certificate chains
- Multiple intermediate certificates
- Multiple trust anchors (correct one selected automatically)
- Multiple CertStores
- `maxPathLength` constraint enforcement
- Target certificate selection by certificate or subject name
- Target certificate as trust anchor (returns empty path)

#### Date Override with PKIXBuilderParameters.setDate()

The `PKIXBuilderParameters.setDate()` method allows applications to validate
certificate paths as if the current date were the specified date. This is
useful for testing with expired certificates or validating certificates at a
specific point in time.

wolfJCE supports `PKIXBuilderParameters.setDate()` for certificate validity
checking during chain verification. When a date override is set:

1. Date validation is skipped when adding certificates to the internal store
2. The custom date is used during chain verification via wolfSSL's
   `wolfSSL_X509_verify_cert()` function

This allows testing with expired certificates by specifying a date when the
certificates were valid.

**Note:** See "CertPathBuilder Certificate Date Validation Timing" in the
"Behavior Discrepancies with SunJCE" section for details on how this differs
from SunJCE behavior.

#### Limitations

- **TrustAnchor Name Constraints**: Name constraints on TrustAnchors are not
  supported. An `InvalidAlgorithmParameterException` is thrown if any
  TrustAnchor has name constraints set.
- **Policy Processing**: Certificate policy processing is not supported.
  `PKIXCertPathBuilderResult.getPolicyTree()` returns null.
- **Revocation Checking**: Revocation checking during path building is not
  currently integrated. Use `CertPathValidator` with `PKIXRevocationChecker`
  for revocation checking after path building.

### Behavior Discrepancies with SunJCE
---------

#### Cipher PKCS5Padding `doFinal()` Output Buffer Size Requirement

When using the Cipher class with PKCS5Padding mode, the output buffer size
required for some calls to `doFinal()` may be larger than SunJCE.

SunJCE has the ability to save the internal AES/3DES algorithm state, do the
decrypt operation to see how much padding was applied, then restore the state
to where it was before the decrypt happened in order to throw a
ShortBufferException back to the user for a precise output buffer size
restriction requirement.

Native wolfSSL does not have the ability to save and restore the internal
AES/3DES state, so wolfJCE has to be more conservative in the output buffer
size it requires for `doFinal()` calls. wolfJCE will require the output buffer
size to be equal to the incoming ciphertext size (plus any buffered data held
internally), which essentially includes the plaintext that will be decrypted
plus the padding bytes.

This descrepancy should not be an issue, since `doFinal()` returns the
actual number of bytes written to the output buffer, so applications can use
that to know the true output size in the output buffer returned.

#### RSA/ECB/NoPadding Input Range

`RSA/ECB/NoPadding` is registered only when native wolfSSL defines
`WC_RSA_NO_PADDING` or `WC_RSA_DIRECT`, which `--enable-jni` and `--enable-all`
both do. It matches SunJCE for the raw RSA primitive: input is zero padded on
the left to the modulus size, output is always the modulus size, a private key
may encrypt and a public key may decrypt, input longer than the modulus fails
with `IllegalBlockSizeException`, and input numerically at or above the modulus
fails with `BadPaddingException`. One difference is that wolfJCE also rejects
the values 0, 1 and n - 1 in both directions with `BadPaddingException("Message
is out of range")`, where SunJCE returns the value itself. `wrap()` and
`unwrap()` use the same primitive, so an unwrapped key is the whole modulus
size block with its leading zeros, as with SunJCE.

#### AES Key Wrap `DECRYPT_MODE` Integrity Failure Exception

When an `AESWrap` / `AES/KW/NoPadding` Cipher in `DECRYPT_MODE` detects an
integrity check failure, wolfJCE throws `BadPaddingException("Integrity check
failed")`, consistent with its other authenticated modes and with Bouncy
Castle. SunJCE (JDK 17+) throws `IllegalBlockSizeException` with the same
message in this case. `UNWRAP_MODE` is unaffected: both providers throw
`InvalidKeyException` for every `unwrap()` failure.

#### Cipher `unwrap()` With a Null or Empty Algorithm Name

`Cipher.unwrap()` on any wolfJCE Cipher throws `NoSuchAlgorithmException`
when the wrapped key algorithm name is null or empty, before any unwrap is
attempted. SunJCE lets the name reach `SecretKeySpec` or `KeyFactory` and
throws `IllegalArgumentException` or `NullPointerException` instead.

#### Cipher `getParameters()` Before `init()`

Like SunJCE, `getParameters()` before `init()` returns a random IV for AES
CBC, CTR, OFB, CTS, and CFB modes, and for DESede CBC when another provider
registers DESede `AlgorithmParameters` (wolfJCE does not). The IV is not
stored by the Cipher. For AES-GCM, wolfJCE returns `null` where SunJCE returns
a random IV, so `init(ENCRYPT_MODE, key, cipher.getParameters())` keeps the
internal (FIPS approved) IV path. See AES-GCM Notes. AES Key Wrap is described
in AES Key Wrap (RFC 3394) Notes.

#### PKIXRevocationChecker `PREFER_CRLS` Check Order

When using `PKIXRevocationChecker` with the `PREFER_CRLS` option and fallback
enabled (i.e., `NO_FALLBACK` is not set), the SUN provider checks CRLs first,
then falls back to OCSP if CRL checking fails.

wolfJCE checks CRLs first too, during native certificate verification
(`wolfSSL_CertManagerVerifyBuffer()`), which runs on each certificate before
`PKIXRevocationChecker.check()`. wolfJCE has no OCSP fallback, though. With
`PREFER_CRLS` set, the checker leaves OCSP disabled in the native CertManager,
so the OCSP checks in `check()` never report a cert as revoked, even from a
preloaded response. As a result, when `PREFER_CRLS` is set with fallback
enabled:
- A cert that a CRL shows as revoked fails validation, as with the SUN
  provider.
- Any other CRL error fails validation, where the SUN provider would try OCSP.
- When the `CertStore` list holds no CRL, wolfJCE skips CRL checking and runs
  no revocation check at all. Set `NO_FALLBACK`, without `SOFT_FAIL`, to fail
  validation instead.

On a native wolfSSL build without OCSP support, `check()` fails every
certificate when `PREFER_CRLS` is set without `NO_FALLBACK` or `SOFT_FAIL`,
even with valid CRLs loaded. Set `NO_FALLBACK` on such builds.

With `PREFER_CRLS` set, a preloaded response that is empty, does not parse, or
has a non-successful status still fails validation, regardless of `SOFT_FAIL`.

A `PKIXRevocationChecker` added with `addCertPathChecker()` applies
irregardless of if `setRevocationEnabled()` is set, so `PREFER_CRLS` with CRLs
in the `CertStore` list performs CRL checking even when revocation is disabled.

#### CRL Signers

wolfJCE loads a CRL from the `CertStore` list only when its signer is a trust
anchor, a verified `CertPath` intermediate, or a `CertStore` CA that verifies
from a trust anchor. wolfJCE uses `CertStore` CAs only to verify CRLs, never as
issuers in the `CertPath`. As with the SUN provider, such a CA may chain to any
trust anchor, although RFC 5280 requires the trust anchor of the `CertPath`.

wolfJCE skips expired CRLs and CRLs whose signature algorithm fails
`jdk.certpath.disabledAlgorithms`. Validation fails if any verified CRL from a
certificate's issuer revokes the certificate, even a CRL that a newer one
replaced. A certificate released from `certificateHold` thus fails until the
older CRL expires or leaves the `CertStore` list. The SUN provider instead uses
the first matching CRL it accepts, so its result depends on CRL order.

An unusable CRL that carries the issuer name of a `CertPath` certificate leaves
that certificate's revocation status undetermined. Validation then fails with
`UNDETERMINED_REVOCATION_STATUS`, even with `SOFT_FAIL` set. wolfJCE ignores any
other unusable CRL, as the SUN provider does. Since wolfJCE matches issuers by
name, remove a replaced CA's CRLs from the `CertStore` list.

A CRL is unusable when:

- Its signer never verifies, or is a `CertStore` CA that verifies only through a
  `CertPath` intermediate.
- Its `CertStore` signer is revoked, or the signer's issuer has an unusable CRL.
- Its signer is not a CA, or has a key usage extension that lacks `keyCertSign`
  or `cRLSign`.
- Its `CertStore` signer or trust anchor fails
  `jdk.certpath.disabledAlgorithms`.
- Native wolfSSL cannot parse it. wolfSSL 5.9.2 and later reject a CRL with any
  critical extension they do not support, such as the `issuingDistributionPoint`
  extension of a partitioned CRL.

#### Indirect CRL Not Supported

Native wolfSSL does not support indirect CRLs. An indirect CRL is a CRL signed
by a different entity than the certificate issuer, identified by the Issuing
Distribution Point (IDP) extension with the `indirectCRL` flag set to TRUE.

wolfSSL matches CRLs to certificates by comparing the CRL issuer hash with the
certificate's issuer hash. For indirect CRLs, these hashes are different (the
certificate was issued by one CA, but the CRL is signed by a separate CRL
issuer entity), so wolfSSL will not find a matching CRL for the certificate.

As a result, certificates that should be detected as revoked via an indirect
CRL will pass validation in wolfJCE. The certificate chain verification
succeeds because no matching CRL is found (from wolfSSL's perspective, there
is simply no CRL available for that certificate).

If this behavior is needed, please submit a feature request to
support@wolfssl.com.

#### Name Constraints with RegisteredID Not Supported

Native wolfSSL validates Name Constraints for email (rfc822Name), DNS, and
directory name types, but does not enforce name constraints for registeredID
(RID) types. If a CA certificate contains a Name Constraint that excludes or
permits specific registeredID values, certificates with subjectAltName entries
of type registeredID will not be validated against these constraints.

As a result, certificates that should be rejected due to a registeredID name
constraint violation will pass validation in wolfJCE.

If this behavior is needed, please submit a feature request to
support@wolfssl.com.

#### CertPathBuilder Certificate Date Validation Timing

When building certificate paths, SunJCE and wolfJCE differ in **when**
certificate date validation occurs:

**SunJCE behavior:**
- Trust anchors are loaded without date validation
- Date validation occurs only during path verification
- The date from `PKIXBuilderParameters.getDate()` (or current time if not set)
  is used for all date checks

**wolfJCE behavior:**
- Native wolfSSL validates certificate dates when certificates are added to
  the internal `X509_STORE` via `wolfSSL_X509_STORE_add_cert()`
- This validation uses the current system time, not a custom date
- If no custom date is specified via `PKIXBuilderParameters.setDate()`,
  certificates are validated against the current system time at both add time
  and verification time
- If a custom date is specified, wolfJCE skips date validation at add time
  and performs date validation during chain verification using the custom date

**Practical impact:**
- Without a date override: Expired certificates will be rejected when added
  to the store (stricter than SunJCE)
- With a date override: Behavior matches SunJCE - expired certificates can be
  added and will be validated against the custom date during verification

This difference exists because wolfSSL's `wolfSSL_X509_STORE_add_cert()`
function validates certificate dates at addition time and does not support
passing a custom validation date. The wolfJCE implementation works around
this by skipping add-time validation when a custom date is specified.

### Support
---------

Please email support@wolfssl.com with any questions or feedback.

The wolfJCE User Manual (PDF), available from the wolfSSL website contains
additional details on using the wolfCrypt JCE provider.


/* wolfCryptPKIXCertPathValidatorTest.java
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

package com.wolfssl.provider.jce.test;

import static org.junit.Assert.*;
import org.junit.Assume;
import org.junit.Rule;
import org.junit.rules.TestRule;
import org.junit.rules.TestWatcher;
import org.junit.runner.Description;
import org.junit.runners.model.Statement;
import org.junit.Test;
import org.junit.BeforeClass;

import java.util.List;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.Collection;
import java.util.HashSet;
import java.util.Set;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.atomic.AtomicInteger;
import java.io.FileInputStream;
import java.util.Arrays;
import java.util.Collections;
import java.util.Locale;
import java.nio.file.Paths;
import java.nio.file.Files;
import java.nio.charset.StandardCharsets;
import java.io.FileNotFoundException;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Security;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.Provider;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.KeyStoreException;
import java.security.NoSuchProviderException;
import java.security.NoSuchAlgorithmException;
import java.security.InvalidAlgorithmParameterException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorResult;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.PKIXCertPathChecker;
import java.security.cert.PKIXCertPathValidatorResult;
import java.security.cert.CertificateException;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertPathValidatorException.BasicReason;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.CRL;
import java.security.cert.X509CRL;
import java.security.cert.CertStore;
import java.security.cert.CollectionCertStoreParameters;
import java.lang.IllegalArgumentException;
import java.util.Date;
import java.util.Calendar;
import java.util.TimeZone;
import java.text.SimpleDateFormat;
import javax.security.auth.x500.X500Principal;

import com.wolfssl.wolfcrypt.WolfCrypt;
import com.wolfssl.wolfcrypt.WolfCryptError;
import com.wolfssl.wolfcrypt.WolfCryptException;
import com.wolfssl.wolfcrypt.WolfSSLCertManager;
import com.wolfssl.provider.jce.WolfCryptProvider;
import com.wolfssl.wolfcrypt.test.TimedTestWatcher;

public class WolfCryptPKIXCertPathValidatorTest {

    protected String provider = "wolfJCE";

    /* Example KeyStore file paths */
    protected static String jksCaServerRSA2048 = null;
    protected static String jksCaServerECC256 = null;

    /* Example KeyStore type */
    protected static String keyStoreType = "JKS";

    /* Example KeyStore password */
    protected static String keyStorePass = "wolfsslpassword";

    /* Example Certificate file paths */
    protected static String serverCertDer    = null; /* server-cert.der */
    protected static String serverEccDer     = null; /* server-ecc.der */
    protected static String clientCertDer    = null; /* client-cert.der */
    protected static String clientEccCertDer = null; /* client-ecc-cert.der */
    protected static String caCertDer        = null; /* ca-cert.der */
    protected static String caEccCertDer     = null; /* ca-ecc-cert.der */
    protected static String crlDer           = null; /* crl.der */
    protected static String caEccCrl         = null; /* crl/caEccCrl.pem */
    /* Self-signed CA with the name of ca-ecc-cert, and the CRL it signs */
    protected static String caEcc384Cert     = null; /* ca-ecc384-cert.pem */
    protected static String caEcc384Crl      = null; /* crl/caEcc384Crl.pem */
    protected static String crlRevoked       = null; /* crl.revoked */

    /* RSA-based cert chain with intermediates:
     * server/peer: server-int-cert.pem/der
     * intermediate CA 2: ca-int2-cert.pem/der
     * intermediate CA 1: ca-int-cert.pem/der
     * root CA: ca-cert.pem */
    protected static String intRsaServerCertDer = null;
    protected static String intRsaInt2CertDer   = null;
    protected static String intRsaInt1CertDer   = null;
    protected static String intRsaInt2Crl       = null; /* crl/ca-int2.pem */
    protected static String intRsaInt1Crl       = null; /* crl/ca-int.pem */
    /* Root CRL revoking intermediate CA 1,
     * crl/extra-crls/ca-int-cert-revoked.pem */
    protected static String intRsaInt1RevokedCrl = null;

    /* ECC-based cert chain with intermediates:
     * server/peer: server-int-ecc-cert.pem/der
     * intermediate CA 2: ca-in2-ecc-cert.pem/der
     * intermediate CA 1: ca-int-ecc-cert.pem/der
     * root CA: ca-ecc-cert.pem */
    protected static String intEccServerCertDer = null;
    protected static String intEccInt2CertDer   = null;
    protected static String intEccInt1CertDer   = null;

    /**
     * Test if this environment is Android.
     * @return true if Android, otherwise false
     */
    private static boolean isAndroid() {
        if (System.getProperty("java.runtime.name").contains("Android")) {
            return true;
        }
        return false;
    }

    @Rule(order = Integer.MIN_VALUE)
    public TestRule testWatcher = TimedTestWatcher.create();

    /* Rule to check if cert files are available, skips tests if not. */
    @Rule(order = Integer.MIN_VALUE + 1)
    public TestRule certFilesAvailable = new TestRule() {
        @Override
        public Statement apply(final Statement base,
                               Description description) {
            return new Statement() {
                @Override
                public void evaluate() throws Throwable {
                    File f = new File(jksCaServerRSA2048);
                    Assume.assumeTrue("Test cert files not available: " +
                        jksCaServerRSA2048, f.exists());
                    base.evaluate();
                }
            };
        }
    };

    @BeforeClass
    public static void testSetupAndProviderInstallation()
        throws Exception, NoSuchProviderException {

        String certPre = "";
        String jksExt = ".jks";

        System.out.println("JCE WolfCryptPKIXCertPathValidator Class");

        /* Install wolfJCE provider at runtime */
        Security.insertProviderAt(new WolfCryptProvider(), 1);

        Provider p = Security.getProvider("wolfJCE");
        assertNotNull(p);

        if (isAndroid()) {
            /* On Android, example certs/keys/KeyStores are on SD card */
            certPre = "/data/local/tmp/";

            /* On Android, KeyStore files are .bks and type is BKS */
            jksExt = ".bks";
            keyStoreType = "BKS";
        }

        /* Set paths to example certs/keys/KeyStores */
        jksCaServerRSA2048 =
            certPre.concat("examples/certs/ca-server-rsa-2048").concat(jksExt);
        jksCaServerECC256  =
            certPre.concat("examples/certs/ca-server-ecc-256").concat(jksExt);

        serverCertDer =
            certPre.concat("examples/certs/server-cert.der");
        serverEccDer =
            certPre.concat("examples/certs/server-ecc.der");
        caCertDer =
            certPre.concat("examples/certs/ca-cert.der");

        clientCertDer =
            certPre.concat("examples/certs/client-cert.der");
        clientEccCertDer =
            certPre.concat("examples/certs/client-ecc-cert.der");
        caEccCertDer =
            certPre.concat("examples/certs/ca-ecc-cert.der");

        intRsaServerCertDer =
            certPre.concat("examples/certs/intermediate/server-int-cert.pem");
        intRsaInt1CertDer =
            certPre.concat("examples/certs/intermediate/ca-int-cert.pem");
        intRsaInt2CertDer =
            certPre.concat("examples/certs/intermediate/ca-int2-cert.pem");
        intRsaInt2Crl =
            certPre.concat("examples/certs/crl/ca-int2.pem");
        intRsaInt1Crl =
            certPre.concat("examples/certs/crl/ca-int.pem");
        intRsaInt1RevokedCrl = certPre.concat(
            "examples/certs/crl/extra-crls/ca-int-cert-revoked.pem");

        intEccServerCertDer =
            certPre.concat("examples/certs/intermediate/server-int-ecc-cert.der");
        intEccInt1CertDer =
            certPre.concat("examples/certs/intermediate/ca-int-ecc-cert.der");
        intEccInt2CertDer =
            certPre.concat("examples/certs/intermediate/ca-int2-ecc-cert.der");

        crlDer =
            certPre.concat("examples/certs/crl/crl.der");
        caEccCrl =
            certPre.concat("examples/certs/crl/caEccCrl.pem");
        caEcc384Cert =
            certPre.concat("examples/certs/ca-ecc384-cert.pem");
        caEcc384Crl =
            certPre.concat("examples/certs/crl/caEcc384Crl.pem");
        crlRevoked =
            certPre.concat("examples/certs/crl/crl.revoked");
    }

    /**
     * Create KeyStore object from KeyStore file (.jks/.bks).
     * @param KeyStore file to load into new object
     */
    private KeyStore createKeyStoreFromFile(String file, String jksPass)
        throws IllegalArgumentException, FileNotFoundException,
               KeyStoreException, IOException, NoSuchAlgorithmException,
               CertificateException {

        KeyStore store = null;
        InputStream stream = null;

        if (file == null) {
            throw new IllegalArgumentException(
                "Input file is null when creating KeyStore");
        }

        stream = new FileInputStream(file);
        store = KeyStore.getInstance(keyStoreType);
        store.load(stream, jksPass.toCharArray());
        stream.close();

        return store;
    }

    private void checkPKIXCertPathValidatorResult(
        CertPathValidatorResult result, X509Certificate expectedAnchor,
        PublicKey expectedPublicKey) {

        PKIXCertPathValidatorResult pResult = null;
        TrustAnchor anchor = null;
        PublicKey pubKey = null;

        /* Check not null and of type PKIXCertPathValidatorResult */
        assertNotNull(result);
        assertTrue(result instanceof PKIXCertPathValidatorResult);
        pResult = (PKIXCertPathValidatorResult)result;

        /* Check TrustAnchor matches expected */
        anchor = pResult.getTrustAnchor();
        assertNotNull(anchor);
        assertNotNull(anchor.getTrustedCert());
        assertEquals(anchor.getTrustedCert(), expectedAnchor);

        /* Check PolicyTree matches expected - TODO */
        /* PolicyNode policyTree = null;
         * policyTree = pResult.getPolicyTree();
         * assertNotNull(policyTree); */

        /* Check PublicKey returned matches expected leaf cert */
        pubKey = pResult.getPublicKey();
        assertNotNull(pubKey);
        assertEquals(pubKey, expectedPublicKey);
    }

    @Test
    public void testSingleCertValidateRSA()
        throws FileNotFoundException, KeyStoreException, IOException,
               NoSuchAlgorithmException, CertificateException,
               InvalidAlgorithmParameterException, CertPathValidatorException,
               NoSuchProviderException, Exception {

        KeyStore store = null;
        CertificateFactory certFactory = null;
        InputStream fis = null;
        Certificate serverCert = null;
        List<Certificate> certList = new ArrayList<>();
        X509Certificate caCert = null;
        PublicKey certPubKey = null;

        /* Use example KeyStore that verifies server-cert.der */
        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        certFactory = CertificateFactory.getInstance("X.509");

        /* Create X509Certificate from CA cert for TrustAnchor result compare */
        fis = new FileInputStream(caCertDer);
        caCert = (X509Certificate)certFactory.generateCertificate(fis);
        fis.close();

        /* Import server-cert.der into Certificate object */
        fis = new FileInputStream(serverCertDer);
        serverCert = certFactory.generateCertificate(fis);
        certPubKey = serverCert.getPublicKey(); /* for comparison later */
        certList.add(serverCert);
        fis.close();

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);

        /* Disable revocation, fails with SUN. Missing CRL in cert? */
        params.setRevocationEnabled(false);

        /* Validate cert chain, throws CertPathValidatorException on error */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);
        CertPathValidatorResult result = cpv.validate(path, params);

        checkPKIXCertPathValidatorResult(result, caCert, certPubKey);
    }

    /* Build a single server-cert path validated against the RSA CA anchor. */
    private CertPath singleServerCertPath(CertificateFactory certFactory)
        throws Exception {

        List<Certificate> certList = new ArrayList<>();
        InputStream fis = new FileInputStream(serverCertDer);
        certList.add(certFactory.generateCertificate(fis));
        fis.close();
        return certFactory.generateCertPath(certList);
    }

    /**
     * PREFER_CRLS with NO_FALLBACK and no CRL source must fail closed with
     * UNDETERMINED_REVOCATION_STATUS.
     */
    @Test
    public void testPreferCrlsNoFallbackWithoutCrlFailsClosed()
        throws Exception {

        KeyStore store = createKeyStoreFromFile(jksCaServerRSA2048,
            keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        CertificateFactory certFactory =
            CertificateFactory.getInstance("X.509");
        CertPath path = singleServerCertPath(certFactory);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);

        PKIXRevocationChecker rc =
            (PKIXRevocationChecker) cpv.getRevocationChecker();
        rc.setOptions(EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS,
            PKIXRevocationChecker.Option.NO_FALLBACK));

        PKIXParameters params = new PKIXParameters(store);
        params.setRevocationEnabled(false);
        params.addCertPathChecker(rc);

        try {
            cpv.validate(path, params);
            fail("Validation should fail closed with no CRL source");
        } catch (CertPathValidatorException e) {
            assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
                e.getReason());
        }
    }

    /**
     * With SOFT_FAIL, the missing-CRL determination is soft, so validation
     * completes instead of failing closed. The soft-fail exception is not
     * asserted here because addCertPathChecker() clones rc, so it lands on
     * the clone rather than rc.
     */
    @Test
    public void testPreferCrlsNoFallbackWithoutCrlSoftFailPasses()
        throws Exception {

        KeyStore store = createKeyStoreFromFile(jksCaServerRSA2048,
            keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        CertificateFactory certFactory =
            CertificateFactory.getInstance("X.509");
        CertPath path = singleServerCertPath(certFactory);
        CertPathValidator cpv =
            CertPathValidator.getInstance("PKIX", provider);

        PKIXRevocationChecker rc =
            (PKIXRevocationChecker) cpv.getRevocationChecker();
        rc.setOptions(EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS,
            PKIXRevocationChecker.Option.NO_FALLBACK,
            PKIXRevocationChecker.Option.SOFT_FAIL));

        PKIXParameters params = new PKIXParameters(store);
        params.setRevocationEnabled(false);
        params.addCertPathChecker(rc);

        cpv.validate(path, params);
    }

    /**
     * SOFT_FAIL with revocation enabled but no CRL source must also complete.
     * Revocation turns on the native CRL check, so the missing-CRL path must
     * disable it under SOFT_FAIL to avoid a hard CRL_MISSING failure.
     */
    @Test
    public void testPreferCrlsNoFallbackRevocationEnabledSoftFailPasses()
        throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println("CertPathValidator revocation status test " +
                "skipped, CRL not compiled in");
            return;
        }

        KeyStore store = createKeyStoreFromFile(jksCaServerRSA2048,
            keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        CertificateFactory certFactory =
            CertificateFactory.getInstance("X.509");
        CertPath path = singleServerCertPath(certFactory);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);

        PKIXRevocationChecker rc =
            (PKIXRevocationChecker) cpv.getRevocationChecker();
        rc.setOptions(EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS,
            PKIXRevocationChecker.Option.NO_FALLBACK,
            PKIXRevocationChecker.Option.SOFT_FAIL));

        PKIXParameters params = new PKIXParameters(store);
        params.setRevocationEnabled(true);
        params.addCertPathChecker(rc);

        cpv.validate(path, params);
    }

    /**
     * Read a file, starting at the given PEM header when one is present.
     * Some PEM files carry a text dump ahead of the PEM block, which not
     * every CertificateFactory skips. DER files have no header and are
     * read whole.
     */
    private InputStream fileFromPemHeader(String path, String header)
        throws Exception {

        byte[] data = Files.readAllBytes(Paths.get(path));
        int begin = new String(data, StandardCharsets.US_ASCII)
            .indexOf(header);

        if (begin > 0) {
            data = Arrays.copyOfRange(data, begin, data.length);
        }
        return new ByteArrayInputStream(data);
    }

    private CRL crlFromFile(CertificateFactory certFactory, String path)
        throws Exception {

        return certFactory.generateCRL(
            fileFromPemHeader(path, "-----BEGIN X509 CRL-----"));
    }

    /**
     * Validate the single server cert with a PREFER_CRLS/NO_FALLBACK checker
     * and the given CRL supplied through a CertStore.
     */
    private void validatePreferCrlsNoFallbackWithCrl(String crlPath,
        boolean revocationEnabled) throws Exception {

        KeyStore store = createKeyStoreFromFile(jksCaServerRSA2048,
            keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        CertificateFactory certFactory =
            CertificateFactory.getInstance("X.509");
        CertPath path = singleServerCertPath(certFactory);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);

        PKIXRevocationChecker rc =
            (PKIXRevocationChecker) cpv.getRevocationChecker();
        rc.setOptions(EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS,
            PKIXRevocationChecker.Option.NO_FALLBACK));

        /* CRL files are issued by ca-cert.der, the root for server-cert */
        Collection<CRL> crls = new HashSet<>();
        crls.add(crlFromFile(certFactory, crlPath));
        List<CertStore> certStores = new ArrayList<>();
        certStores.add(CertStore.getInstance("Collection",
            new CollectionCertStoreParameters(crls)));

        PKIXParameters params = new PKIXParameters(store);
        params.setCertStores(certStores);
        params.setRevocationEnabled(revocationEnabled);
        params.addCertPathChecker(rc);

        cpv.validate(path, params);
    }

    /**
     * Validate a server cert with no CRL source and a PREFER_CRLS checker
     * that sets SOFT_FAIL but not NO_FALLBACK.
     */
    private void validatePreferCrlsFallbackSoftFailWithoutCrl(
        boolean revocationEnabled) throws Exception {

        KeyStore store = createKeyStoreFromFile(jksCaServerRSA2048,
            keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        CertificateFactory certFactory =
            CertificateFactory.getInstance("X.509");
        CertPath path = singleServerCertPath(certFactory);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);

        PKIXRevocationChecker rc =
            (PKIXRevocationChecker) cpv.getRevocationChecker();
        rc.setOptions(EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS,
            PKIXRevocationChecker.Option.SOFT_FAIL));

        PKIXParameters params = new PKIXParameters(store);
        params.setRevocationEnabled(revocationEnabled);
        params.addCertPathChecker(rc);

        cpv.validate(path, params);
    }

    /**
     * PREFER_CRLS with fallback allowed, SOFT_FAIL, and no CRL source must
     * not fail on the missing CRL. Validation then skips the revocation check.
     */
    @Test
    public void testPreferCrlsFallbackWithoutCrlSoftFailPasses()
        throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "PREFER_CRLS fallback test skipped, CRL not compiled in");
            return;
        }

        validatePreferCrlsFallbackSoftFailWithoutCrl(false);
    }

    /**
     * PREFER_CRLS with fallback allowed, SOFT_FAIL, no CRL source, and
     * revocation enabled must not fail on the missing CRL. Validation then
     * skips the revocation check.
     */
    @Test
    public void testPreferCrlsFallbackEnabledWithoutCrlSoftFailPasses()
        throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "PREFER_CRLS fallback test skipped, CRL not compiled in");
            return;
        }

        validatePreferCrlsFallbackSoftFailWithoutCrl(true);
    }

    private X509Certificate certFromFile(CertificateFactory certFactory,
        String path) throws Exception {

        return (X509Certificate)certFactory.generateCertificate(
            fileFromPemHeader(path, "-----BEGIN CERTIFICATE-----"));
    }

    /**
     * Validate a path against the given trust anchors, with an optional
     * Collection CertStore and an optional wolfJCE revocation checker.
     *
     * @param storeContents certs and CRLs for a Collection CertStore, or
     *        null for no CertStore. A CertStore in the list is added after
     *        that store, in list order.
     * @param options revocation checker options, or null for no checker
     */
    private void validatePath(List<X509Certificate> certs,
        List<?> storeContents, boolean revocationEnabled,
        Set<PKIXRevocationChecker.Option> options,
        X509Certificate... anchorCerts) throws Exception {

        validatePath((Date)null, certs, storeContents, revocationEnabled,
            options, anchorCerts);
    }

    /**
     * Validate a path with validatePath() at the given date.
     *
     * @param date validation date, or null for the current time
     */
    private void validatePath(Date date, List<X509Certificate> certs,
        List<?> storeContents, boolean revocationEnabled,
        Set<PKIXRevocationChecker.Option> options,
        X509Certificate... anchorCerts) throws Exception {

        List<Object> contents = new ArrayList<Object>();
        List<CertStore> stores = new ArrayList<CertStore>();
        Set<TrustAnchor> anchors = new HashSet<TrustAnchor>();
        for (X509Certificate anchorCert : anchorCerts) {
            anchors.add(new TrustAnchor(anchorCert, null));
        }

        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);
        PKIXParameters params = new PKIXParameters(anchors);
        params.setRevocationEnabled(revocationEnabled);
        params.setDate(date);

        if (storeContents != null) {
            for (Object item : storeContents) {
                if (item instanceof CertStore) {
                    stores.add((CertStore)item);
                }
                else {
                    contents.add(item);
                }
            }
            params.addCertStore(collectionStore(contents.toArray()));
            for (CertStore store : stores) {
                params.addCertStore(store);
            }
        }

        if (options != null) {
            PKIXRevocationChecker rc =
                (PKIXRevocationChecker) cpv.getRevocationChecker();
            rc.setOptions(options);
            params.addCertPathChecker(rc);
        }

        cpv.validate(CertificateFactory.getInstance("X.509")
            .generateCertPath(certs), params);
    }

    /**
     * Create a Collection CertStore. It returns CRLs in hash order, so only
     * separate stores fix the CRL load order.
     */
    private static CertStore collectionStore(Object... contents)
        throws Exception {

        return CertStore.getInstance("Collection",
            new CollectionCertStoreParameters(Arrays.asList(contents)));
    }

    /**
     * Validate with validatePath(), expecting failure at the given index.
     *
     * @return the exception thrown
     */
    private CertPathValidatorException assertFailsAt(int index,
        List<X509Certificate> certs, List<?> storeContents,
        boolean revocationEnabled, Set<PKIXRevocationChecker.Option> options,
        X509Certificate... anchorCerts) throws Exception {

        return assertFailsAt(index, (Date)null, certs, storeContents,
            revocationEnabled, options, anchorCerts);
    }

    /**
     * Validate at the given date, expecting failure at the given index.
     *
     * @param date validation date, or null for the current time
     *
     * @return the exception thrown
     */
    private CertPathValidatorException assertFailsAt(int index, Date date,
        List<X509Certificate> certs, List<?> storeContents,
        boolean revocationEnabled, Set<PKIXRevocationChecker.Option> options,
        X509Certificate... anchorCerts) throws Exception {

        try {
            validatePath(date, certs, storeContents, revocationEnabled,
                options, anchorCerts);
        } catch (CertPathValidatorException e) {
            assertEquals("Unexpected failing cert index, options: " + options,
                index, e.getIndex());
            return e;
        }

        throw new AssertionError("Path validated, options: " + options);
    }

    private void assertCause(CertPathValidatorException e,
        WolfCryptError error, BasicReason reason) {

        assertTrue("Unexpected failure cause: " + e.getCause(),
            e.getCause() instanceof WolfCryptException &&
            ((WolfCryptException)e.getCause()).getError() == error);
        assertEquals("Unexpected failure reason", reason, e.getReason());
    }

    /**
     * Builds EC and RSA certificates, CRLs and OCSP responses at runtime
     * with a minimal DER encoder. wolfJCE has no API to generate them, and
     * no wolfSSL test certificate has a same-name CA two levels below a
     * trust anchor.
     */
    private static class TestPki {

        private static final byte[] ECDSA_SHA256 = {
            0x30, 0x0A, 0x06, 0x08, 0x2A, (byte)0x86, 0x48, (byte)0xCE,
            0x3D, 0x04, 0x03, 0x02 };
        private static final byte[] RSA_SHA256 = {
            0x30, 0x0D, 0x06, 0x09, 0x2A, (byte)0x86, 0x48, (byte)0x86,
            (byte)0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00 };
        private static final byte[] BASIC_CONSTRAINTS =
            { 0x06, 0x03, 0x55, 0x1D, 0x13 };
        private static final byte[] KEY_USAGE =
            { 0x06, 0x03, 0x55, 0x1D, 0x0F };
        private static final byte[] SUBJECT_KEY_ID =
            { 0x06, 0x03, 0x55, 0x1D, 0x0E };
        private static final byte[] AUTHORITY_KEY_ID =
            { 0x06, 0x03, 0x55, 0x1D, 0x23 };
        private static final byte[] CRL_NUMBER =
            { 0x06, 0x03, 0x55, 0x1D, 0x14 };
        private static final byte[] ISSUING_DIST_POINT =
            { 0x06, 0x03, 0x55, 0x1D, 0x1C };
        private static final byte[] CRL_DIST_POINTS =
            { 0x06, 0x03, 0x55, 0x1D, 0x1F };
        private static final byte[] AUTHORITY_INFO_ACCESS =
            { 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01 };
        private static final byte[] ID_AD_OCSP =
            { 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01 };
        private static final byte[] ID_PKIX_OCSP_BASIC = { 0x06, 0x09, 0x2B,
            0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 };
        private static final byte[] SHA1 = { 0x30, 0x09, 0x06, 0x05, 0x2B,
            0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00 };
        private static final byte[] SHA256 = { 0x30, 0x0D, 0x06, 0x09, 0x60,
            (byte)0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00 };
        private static final byte[] TRUE = { 0x01, 0x01, (byte)0xFF };
        private static final byte[] NONE = new byte[0];

        /* KeyUsage BIT STRINGs */
        private static final byte[] CERT_AND_CRL_SIGN =
            { 0x03, 0x02, 0x01, 0x06 };
        private static final byte[] DIGITAL_SIGNATURE =
            { 0x03, 0x02, 0x07, (byte)0x80 };
        static final byte[] CRL_SIGN_ONLY = { 0x03, 0x02, 0x01, 0x02 };

        private final CertificateFactory certFactory;
        private final long now = System.currentTimeMillis();
        private final byte[] notBefore = utcTime(new Date(now - 259200000L));
        private final byte[] notAfter = utcTime(new Date(now + 86400000L));
        private long nextSerial = 1;

        TestPki() throws Exception {
            certFactory = CertificateFactory.getInstance("X.509");
        }

        static KeyPair newKeys() throws Exception {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            return kpg.generateKeyPair();
        }

        static KeyPair newRsaKeys() throws Exception {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            return kpg.generateKeyPair();
        }

        /**
         * Issue a certificate, self-signed when issuer is null.
         */
        X509Certificate issue(String subject, KeyPair keys,
            X509Certificate issuer, KeyPair issuerKeys, boolean ca)
            throws Exception {

            return issue(subject, keys, issuer, issuerKeys, ca,
                ca ? CERT_AND_CRL_SIGN : DIGITAL_SIGNATURE);
        }

        /**
         * Issue a certificate with the given KeyUsage BIT STRING, or with no
         * KeyUsage extension when keyUsage is null.
         */
        X509Certificate issue(String subject, KeyPair keys,
            X509Certificate issuer, KeyPair issuerKeys, boolean ca,
            byte[] keyUsage) throws Exception {

            return issue(subject, keys, issuer, issuerKeys, ca, keyUsage,
                notBefore, notAfter, NONE);
        }

        /**
         * Issue an end-entity certificate with a CRL distribution point.
         */
        X509Certificate issueWithCrlUrl(String subject, KeyPair keys,
            X509Certificate issuer, KeyPair issuerKeys, String url)
            throws Exception {

            byte[] uri = url.getBytes(StandardCharsets.US_ASCII);

            /* DistributionPoint, distributionPoint [0], fullName [0],
             * URI [6] */
            return issue(subject, keys, issuer, issuerKeys, false,
                DIGITAL_SIGNATURE, notBefore, notAfter,
                extension(CRL_DIST_POINTS, false, der(0x30,
                    der(0x30, der(0xA0, der(0xA0, der(0x86, uri)))))));
        }

        /**
         * Issue a certificate with an OCSP responder URL.
         */
        X509Certificate issueWithOcspUrl(String subject, KeyPair keys,
            X509Certificate issuer, KeyPair issuerKeys, boolean ca,
            String url) throws Exception {

            byte[] uri = url.getBytes(StandardCharsets.US_ASCII);

            return issue(subject, keys, issuer, issuerKeys, ca,
                ca ? CERT_AND_CRL_SIGN : DIGITAL_SIGNATURE, notBefore,
                notAfter, extension(AUTHORITY_INFO_ACCESS, false, der(0x30,
                    der(0x30, ID_AD_OCSP, der(0x86, uri)))));
        }

        /**
         * Issue an OCSP response for a certificate under the name of its
         * issuer, signed with the given keys, with a CertID that uses the
         * given hash.
         */
        byte[] ocspResponse(X509Certificate cert, X509Certificate issuer,
            KeyPair signerKeys, boolean revoked, String hash)
            throws Exception {

            byte[] issuerName = issuer.getSubjectX500Principal().getEncoded();
            byte[] hourAgo = generalizedTime(new Date(now - 3600000L));

            /* good [0], or revoked [1] with the revocation time */
            byte[] single = der(0x30,
                der(0x30, hash.equals("SHA-1") ? SHA1 : SHA256,
                    der(0x04, MessageDigest.getInstance(hash)
                        .digest(issuerName)),
                    der(0x04, keyHash(issuer, hash)),
                    der(0x02, cert.getSerialNumber().toByteArray())),
                revoked ? der(0xA1, hourAgo) : der(0x80),
                hourAgo,
                der(0xA0, generalizedTime(new Date(now + 86400000L))));

            /* ResponseData with responderID byName [1] */
            byte[] responseData = der(0x30, der(0xA1, issuerName),
                generalizedTime(new Date(now)), der(0x30, single));

            return der(0x30, der(0x0A, new byte[] { 0 }),
                der(0xA0, der(0x30, ID_PKIX_OCSP_BASIC,
                    der(0x04, sign(responseData, signerKeys)))));
        }

        /* Hash of an EC P-256 public key, the last 65 bytes of its
         * SubjectPublicKeyInfo, as an OCSP CertID holds it */
        static byte[] keyHash(X509Certificate cert, String hash)
            throws Exception {

            byte[] spki = cert.getPublicKey().getEncoded();

            return MessageDigest.getInstance(hash).digest(
                Arrays.copyOfRange(spki, spki.length - 65, spki.length));
        }

        /**
         * Issue a certificate that expired 12 hours ago.
         */
        X509Certificate expiredCert(String subject, KeyPair keys,
            X509Certificate issuer, KeyPair issuerKeys, boolean ca)
            throws Exception {

            return issue(subject, keys, issuer, issuerKeys, ca,
                ca ? CERT_AND_CRL_SIGN : DIGITAL_SIGNATURE, notBefore,
                utcTime(new Date(now - 43200000L)), NONE);
        }

        private X509Certificate issue(String subject, KeyPair keys,
            X509Certificate issuer, KeyPair issuerKeys, boolean ca,
            byte[] keyUsage, byte[] validFrom, byte[] validTo,
            byte[] extraExt) throws Exception {

            X500Principal subjectName = new X500Principal(subject);
            X500Principal issuerName = (issuer == null) ? subjectName :
                issuer.getSubjectX500Principal();
            KeyPair signer = (issuer == null) ? keys : issuerKeys;

            byte[] tbs = der(0x30,
                der(0xA0, der(0x02, new byte[] { 2 })),
                der(0x02, BigInteger.valueOf(nextSerial++).toByteArray()),
                sigAlg(signer),
                issuerName.getEncoded(),
                der(0x30, validFrom, validTo),
                subjectName.getEncoded(),
                keys.getPublic().getEncoded(),
                der(0xA3, der(0x30,
                    extension(BASIC_CONSTRAINTS, true,
                        der(0x30, ca ? TRUE : NONE)),
                    (keyUsage == null) ? NONE :
                        extension(KEY_USAGE, true, keyUsage),
                    extension(SUBJECT_KEY_ID, false, der(0x04, keyId(keys))),
                    extension(AUTHORITY_KEY_ID, false,
                        der(0x30, der(0x80, keyId(signer)))),
                    extraExt)));

            return (X509Certificate)certFactory.generateCertificate(
                new ByteArrayInputStream(sign(tbs, signer)));
        }

        /**
         * Issue a CRL that revokes the given certificates.
         */
        X509CRL crl(X509Certificate issuer, KeyPair issuerKeys,
            X509Certificate... revoked) throws Exception {

            return crl(issuer, issuerKeys, 1, revoked);
        }

        /**
         * Issue a numbered CRL that revokes the given certificates.
         */
        X509CRL crl(X509Certificate issuer, KeyPair issuerKeys, int number,
            X509Certificate... revoked) throws Exception {

            return buildCrl(issuer, issuerKeys, number, notBefore, notAfter,
                NONE, revoked);
        }

        /**
         * Issue a numbered CRL for one partition, with the critical
         * issuingDistributionPoint extension that RFC 5280 requires.
         */
        X509CRL partitionedCrl(X509Certificate issuer, KeyPair issuerKeys,
            int number) throws Exception {

            byte[] uri = "http://crl.example.com/1.crl".getBytes(
                StandardCharsets.US_ASCII);

            /* distributionPoint [0], fullName [0], URI [6] */
            return buildCrl(issuer, issuerKeys, number, notBefore, notAfter,
                extension(ISSUING_DIST_POINT, true,
                    der(0x30, der(0xA0, der(0xA0, der(0x86, uri))))));
        }

        /**
         * Issue a CRL that revokes the given certificates and was current
         * from two days ago until one day ago.
         */
        X509CRL expiredCrl(X509Certificate issuer, KeyPair issuerKeys,
            X509Certificate... revoked) throws Exception {

            return buildCrl(issuer, issuerKeys, 1,
                utcTime(new Date(now - 172800000L)),
                utcTime(new Date(now - 86400000L)), NONE, revoked);
        }

        private X509CRL buildCrl(X509Certificate issuer, KeyPair issuerKeys,
            int number, byte[] thisUpdate, byte[] nextUpdate, byte[] extraExt,
            X509Certificate... revoked) throws Exception {

            List<byte[]> entries = new ArrayList<byte[]>();

            for (X509Certificate cert : revoked) {
                entries.add(der(0x30,
                    der(0x02, cert.getSerialNumber().toByteArray()),
                    thisUpdate));
            }

            byte[] tbs = der(0x30,
                der(0x02, new byte[] { 1 }),
                sigAlg(issuerKeys),
                issuer.getSubjectX500Principal().getEncoded(),
                thisUpdate,
                nextUpdate,
                entries.isEmpty() ? NONE :
                    der(0x30, entries.toArray(new byte[0][])),
                der(0xA0, der(0x30,
                    extension(AUTHORITY_KEY_ID, false,
                        der(0x30, der(0x80, keyId(issuerKeys)))),
                    extension(CRL_NUMBER, false,
                        der(0x02, BigInteger.valueOf(number).toByteArray())),
                    extraExt)));

            return (X509CRL)certFactory.generateCRL(
                new ByteArrayInputStream(sign(tbs, issuerKeys)));
        }

        private static boolean isRsa(KeyPair keys) {
            return "RSA".equals(keys.getPublic().getAlgorithm());
        }

        private static byte[] sigAlg(KeyPair signer) {
            return isRsa(signer) ? RSA_SHA256 : ECDSA_SHA256;
        }

        private static byte[] sign(byte[] tbs, KeyPair signer)
            throws Exception {

            Signature sig = Signature.getInstance(isRsa(signer) ?
                "SHA256withRSA" : "SHA256withECDSA");
            sig.initSign(signer.getPrivate());
            sig.update(tbs);

            /* BIT STRING with no unused bits */
            return der(0x30, tbs, sigAlg(signer),
                der(0x03, new byte[] { 0 }, sig.sign()));
        }

        private static byte[] extension(byte[] oid, boolean critical,
            byte[] value) {

            return der(0x30, oid, critical ? TRUE : NONE, der(0x04, value));
        }

        /* First 20 bytes of the SHA-256 of the public key */
        private static byte[] keyId(KeyPair keys) throws Exception {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(
                keys.getPublic().getEncoded());
            return Arrays.copyOf(hash, 20);
        }

        private static byte[] utcTime(Date date) {
            return time(0x17, "yyMMddHHmmss'Z'", date);
        }

        private static byte[] generalizedTime(Date date) {
            return time(0x18, "yyyyMMddHHmmss'Z'", date);
        }

        private static byte[] time(int tag, String pattern, Date date) {
            SimpleDateFormat fmt = new SimpleDateFormat(pattern, Locale.ROOT);
            fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
            return der(tag,
                fmt.format(date).getBytes(StandardCharsets.US_ASCII));
        }

        /* Encode one DER element with lengths up to 0xFFFF */
        private static byte[] der(int tag, byte[]... parts) {
            ByteArrayOutputStream content = new ByteArrayOutputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] body = null;

            for (byte[] part : parts) {
                content.write(part, 0, part.length);
            }
            body = content.toByteArray();

            out.write(tag);
            if (body.length > 0xFF) {
                out.write(0x82);
                out.write(body.length >> 8);
            }
            else if (body.length > 0x7F) {
                out.write(0x81);
            }
            out.write(body.length & 0xFF);
            out.write(body, 0, body.length);

            return out.toByteArray();
        }
    }

    /**
     * The revocation checker must leave a self-signed CA that is not a trust
     * anchor untrusted when the CA sits between a leaf it issued and a cert
     * the anchor issued.
     */
    @Test
    public void testRevocationCheckerRejectsUntrustedCaInPath()
        throws Exception {

        CertificateFactory certFactory =
            CertificateFactory.getInstance("X.509");
        X509Certificate anchorCert = certFromFile(certFactory, caCertDer);
        X509Certificate leaf = certFromFile(certFactory, serverEccDer);
        X509Certificate untrustedCa = certFromFile(certFactory, caEccCertDer);
        X509Certificate anchored = certFromFile(certFactory, serverCertDer);
        Set<PKIXRevocationChecker.Option> softFail =
            EnumSet.of(PKIXRevocationChecker.Option.SOFT_FAIL);
        Set<PKIXRevocationChecker.Option> noOptions =
            EnumSet.noneOf(PKIXRevocationChecker.Option.class);

        /* Same options accept each cert by itself under its own CA */
        validatePath(Arrays.asList(anchored), null, false, softFail,
            anchorCert);
        validatePath(Arrays.asList(leaf), null, false, softFail, untrustedCa);

        assertFailsAt(1, Arrays.asList(leaf, untrustedCa, anchored), null,
            false, softFail, anchorCert);

        /* Without SOFT_FAIL, a repeated untrusted CA must fail too. These
         * certs have no OCSP URL, and native wolfSSL 5.9.2 rejects such
         * certs, so this check runs only where the anchored cert passes */
        if (WolfCrypt.OcspEnabled() &&
            validateWithOcsp(Arrays.asList(anchored), anchorCert) == null) {
            assertFailsAt(2,
                Arrays.asList(leaf, untrustedCa, untrustedCa, anchored), null,
                false, noOptions, anchorCert);

            /* Likewise with the anchored cert repeated ahead of the CA */
            assertFailsAt(2,
                Arrays.asList(leaf, anchored, untrustedCa, anchored), null,
                false, noOptions, anchorCert);
        }
    }

    /**
     * Validate a path with an OCSP-primary checker and default options.
     *
     * @return the exception thrown, or null if the path validated
     */
    private CertPathValidatorException validateWithOcsp(
        List<X509Certificate> certs, X509Certificate anchorCert)
        throws Exception {

        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);
        PKIXParameters params = new PKIXParameters(
            Collections.singleton(new TrustAnchor(anchorCert, null)));

        params.setRevocationEnabled(false);
        params.addCertPathChecker(
            (PKIXRevocationChecker)cpv.getRevocationChecker());
        try {
            cpv.validate(CertificateFactory.getInstance("X.509")
                .generateCertPath(certs), params);
        } catch (CertPathValidatorException e) {
            return e;
        }
        return null;
    }

    /**
     * Route OCSP requests for a cert to a response. A CertID holds the key
     * hash of the cert's issuer, which picks the route. Native wolfSSL makes
     * CertIDs with SHA-1, or with SHA-256 when built without SHA-1 or with
     * WC_ASN_HASH_SHA256, so add a route for each.
     */
    private static void routeOcsp(LoopbackServer server, TestPki pki,
        X509Certificate cert, X509Certificate issuer, KeyPair signerKeys,
        boolean revoked) throws Exception {

        for (String hash : Arrays.asList("SHA-1", "SHA-256")) {
            server.route(TestPki.keyHash(issuer, hash),
                pki.ocspResponse(cert, issuer, signerKeys, revoked, hash));
        }
    }

    /**
     * An OCSP-primary checker verifies the response for a cert issued by a
     * path intermediate, which native wolfSSL finds in the CertManager that
     * the validator shares with the checker.
     */
    @Test(timeout = 60000)
    public void testOcspResponseFromPathIntermediate() throws Exception {

        if (!WolfCrypt.OcspEnabled()) {
            System.out.println(
                "OCSP response test skipped, OCSP not compiled in");
            return;
        }

        TestPki pki = new TestPki();
        KeyPair rootKeys = TestPki.newKeys();
        KeyPair issuingKeys = TestPki.newKeys();
        KeyPair leafKeys = TestPki.newKeys();
        KeyPair otherKeys = TestPki.newKeys();
        LoopbackServer server =
            new LoopbackServer("application/ocsp-response");
        CertPathValidatorException e = null;

        X509Certificate root = pki.issue("CN=Test Root", rootKeys, null, null,
            true);
        X509Certificate issuing = pki.issueWithOcspUrl("CN=Test Issuing CA",
            issuingKeys, root, rootKeys, true, server.url());
        X509Certificate leaf = pki.issueWithOcspUrl("CN=Test Leaf", leafKeys,
            issuing, issuingKeys, false, server.url());
        List<X509Certificate> path = Arrays.asList(leaf, issuing);

        routeOcsp(server, pki, issuing, root, rootKeys, false);
        routeOcsp(server, pki, leaf, issuing, issuingKeys, false);
        server.start();

        try {
            e = validateWithOcsp(path, root);
            assertNull("Path failed: " + e, e);
            assertEquals(2, server.requests());

            routeOcsp(server, pki, leaf, issuing, issuingKeys, true);
            e = validateWithOcsp(path, root);
            assertNotNull("Revoked leaf validated", e);
            assertEquals(BasicReason.REVOKED, e.getReason());

            /* A response under the issuing CA's name, signed by another
             * key */
            routeOcsp(server, pki, leaf, issuing, otherKeys, false);
            e = validateWithOcsp(path, root);
            assertNotNull("Forged response accepted", e);
            assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
                e.getReason());
        } finally {
            server.close();
        }
    }

    /**
     * CRLs from intermediates that only the path holds must load and let
     * the chain validate, and a root CRL that revokes intermediate CA 1 must
     * fail the chain at that CA. Covers default revocation and PREFER_CRLS
     * checkers with NO_FALLBACK, with SOFT_FAIL, and with neither.
     */
    @Test
    public void testIntermediateIssuedCrls() throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "Intermediate CRL test skipped, CRL not compiled in");
            return;
        }

        CertificateFactory certFactory =
            CertificateFactory.getInstance("X.509");
        X509Certificate anchorCert = certFromFile(certFactory, caCertDer);
        List<X509Certificate> chain = Arrays.asList(
            certFromFile(certFactory, intRsaServerCertDer),
            certFromFile(certFactory, intRsaInt2CertDer),
            certFromFile(certFactory, intRsaInt1CertDer));
        List<CRL> crls = Arrays.asList(crlFromFile(certFactory, crlDer),
            crlFromFile(certFactory, intRsaInt1Crl),
            crlFromFile(certFactory, intRsaInt2Crl));
        List<CRL> revokedInt1Crls = Arrays.asList(
            crlFromFile(certFactory, intRsaInt1RevokedCrl),
            crlFromFile(certFactory, intRsaInt1Crl),
            crlFromFile(certFactory, intRsaInt2Crl));

        List<Set<PKIXRevocationChecker.Option>> optionSets =
            new ArrayList<Set<PKIXRevocationChecker.Option>>(
                Arrays.<Set<PKIXRevocationChecker.Option>>asList(null,
                    EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS,
                        PKIXRevocationChecker.Option.NO_FALLBACK),
                    EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS,
                        PKIXRevocationChecker.Option.SOFT_FAIL)));

        /* Without NO_FALLBACK or SOFT_FAIL, check() needs native OCSP */
        if (WolfCrypt.OcspEnabled()) {
            optionSets.add(
                EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS));
        }

        for (Set<PKIXRevocationChecker.Option> options : optionSets) {
            validatePath(chain, crls, true, options, anchorCert);
            assertCause(assertFailsAt(2, chain, revokedInt1Crls, true,
                options, anchorCert), WolfCryptError.CRL_CERT_REVOKED,
                BasicReason.REVOKED);
        }
    }

    /**
     * A CertStore CA verifies only CRL signatures, never a cert in the path,
     * even when the CA itself verifies from a trust anchor.
     */
    @Test
    public void testCertStoreCaNotUsedForPath() throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "CertStore CA test skipped, CRL not compiled in");
            return;
        }

        CertificateFactory certFactory =
            CertificateFactory.getInstance("X.509");
        X509Certificate anchorCert = certFromFile(certFactory, caCertDer);
        X509Certificate anchored = certFromFile(certFactory, serverCertDer);
        X509Certificate eccCa = certFromFile(certFactory, caEccCertDer);
        X509Certificate eccLeaf = certFromFile(certFactory, serverEccDer);
        X509Certificate int1 = certFromFile(certFactory, intRsaInt1CertDer);
        X509Certificate int2 = certFromFile(certFactory, intRsaInt2CertDer);
        List<Object> eccStore = Arrays.<Object>asList(eccCa,
            crlFromFile(certFactory, crlDer),
            crlFromFile(certFactory, caEccCrl));
        List<Object> int1Store = Arrays.<Object>asList(int1,
            crlFromFile(certFactory, crlDer),
            crlFromFile(certFactory, intRsaInt1Crl));

        /* ca-ecc-cert is self-signed, outside the trust anchors */
        validatePath(Arrays.asList(eccLeaf), eccStore, true, null, anchorCert,
            eccCa);
        assertCause(assertFailsAt(0, Arrays.asList(eccLeaf, anchored),
            eccStore, true, null, anchorCert), WolfCryptError.ASN_NO_SIGNER_E,
                BasicReason.UNSPECIFIED);

        /* ca-int-cert chains to ca-cert */
        validatePath(Arrays.asList(int2, int1), int1Store, true, null,
            anchorCert);
        assertCause(assertFailsAt(0, Arrays.asList(int2, anchored), int1Store,
            true, null, anchorCert), WolfCryptError.ASN_NO_SIGNER_E,
                BasicReason.UNSPECIFIED);
    }

    /**
     * wolfJCE uses a CRL only after its signer verifies from a trust anchor,
     * and ignores an unverified CRL from an issuer outside the path. An
     * unverified CRL from an issuer in the path may revoke a cert that the
     * verified CRLs leave valid, so revocation status is undetermined.
     */
    @Test
    public void testCrlWithUnverifiedSigner() throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "CRL signer test skipped, CRL not compiled in");
            return;
        }

        CertificateFactory certFactory =
            CertificateFactory.getInstance("X.509");
        X509Certificate anchorCert = certFromFile(certFactory, caCertDer);
        X509Certificate anchored = certFromFile(certFactory, serverCertDer);
        X509Certificate eccCa = certFromFile(certFactory, caEccCertDer);
        X509Certificate eccLeaf = certFromFile(certFactory, serverEccDer);
        X509Certificate sameNameCa = certFromFile(certFactory, caEcc384Cert);
        CRL eccCrl = crlFromFile(certFactory, caEccCrl);
        CRL sameNameCrl = crlFromFile(certFactory, caEcc384Crl);

        validatePath(Arrays.asList(anchored),
            Arrays.asList(crlFromFile(certFactory, crlDer), eccCrl), true,
            null, anchorCert);

        validatePath(Arrays.asList(eccLeaf), Arrays.asList(eccCrl), true,
            null, eccCa);
        assertCause(assertFailsAt(0, Arrays.asList(eccLeaf),
            Arrays.<Object>asList(sameNameCa, sameNameCrl), true, null, eccCa),
            WolfCryptError.CRL_MISSING,
                BasicReason.UNDETERMINED_REVOCATION_STATUS);

        /* SOFT_FAIL leaves the undetermined status in place */
        List<Set<PKIXRevocationChecker.Option>> optionSets =
            Arrays.<Set<PKIXRevocationChecker.Option>>asList(null,
                EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS,
                    PKIXRevocationChecker.Option.SOFT_FAIL),
                EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS,
                    PKIXRevocationChecker.Option.NO_FALLBACK,
                    PKIXRevocationChecker.Option.SOFT_FAIL));

        for (Set<PKIXRevocationChecker.Option> options : optionSets) {
            assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
                assertFailsAt(0, Arrays.asList(eccLeaf),
                    Arrays.<Object>asList(eccCrl, sameNameCa, sameNameCrl),
                    true, options, eccCa).getReason());
        }
    }

    /**
     * A CRL signed by a CertStore CA two levels below the trust anchor, with
     * the same name as an intermediate in the path, loads only after the
     * CertStore CA between them loads, and never when the root revokes that
     * CA or a CRL from that CA never loads.
     */
    @Test
    public void testCrlSignerTwoLevelsBelowAnchor() throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "Two-level CRL signer test skipped, CRL not compiled in");
            return;
        }

        TestPki pki = new TestPki();
        KeyPair rootKeys = TestPki.newKeys();
        KeyPair issuingKeys = TestPki.newKeys();
        KeyPair leafKeys = TestPki.newKeys();
        KeyPair storeCaKeys = TestPki.newKeys();
        KeyPair signerKeys = TestPki.newKeys();
        KeyPair otherKeys = TestPki.newKeys();
        KeyPair rolloverKeys = TestPki.newKeys();

        X509Certificate root = pki.issue("CN=Test Root", rootKeys, null, null,
            true);
        X509Certificate issuing = pki.issue("CN=Test Issuing CA", issuingKeys,
            root, rootKeys, true);
        X509Certificate leaf = pki.issue("CN=Test Leaf", leafKeys, issuing,
            issuingKeys, false);

        /* CertStore only: a CA under the root, and under it a CRL signer
         * with the name of the issuing CA */
        X509Certificate storeCa = pki.issue("CN=Test Store CA", storeCaKeys,
            root, rootKeys, true);
        X509Certificate signer = pki.issue("CN=Test Issuing CA", signerKeys,
            storeCa, storeCaKeys, true);

        List<X509Certificate> path = Arrays.asList(leaf, issuing);
        X509CRL rootCrl = pki.crl(root, rootKeys);
        X509CRL storeCaCrl = pki.crl(storeCa, storeCaKeys);

        /* The signer loads in the second pass, and its CRL clears the leaf */
        validatePath(path, Arrays.<Object>asList(storeCa, signer, rootCrl,
            storeCaCrl, pki.crl(signer, signerKeys)), true, null, root);

        /* A signer CRL that revokes the leaf fails it */
        assertCause(assertFailsAt(0, path, Arrays.<Object>asList(storeCa,
            signer, rootCrl, storeCaCrl, pki.crl(signer, signerKeys, leaf)),
            true, null, root), WolfCryptError.CRL_CERT_REVOKED,
                BasicReason.REVOKED);

        /* A revoked CertStore CA blocks the CRL signer below it */
        assertCause(assertFailsAt(0, path, Arrays.<Object>asList(storeCa,
            signer, pki.crl(root, rootKeys, storeCa), storeCaCrl,
            pki.crl(signer, signerKeys)), true, null, root),
            WolfCryptError.CRL_MISSING,
                BasicReason.UNDETERMINED_REVOCATION_STATUS);

        /* A CertStore CA CRL from an unknown key leaves the signer's
         * revocation status undetermined */
        assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
            assertFailsAt(0, path, Arrays.<Object>asList(storeCa, signer,
                rootCrl, storeCaCrl, pki.crl(storeCa, otherKeys),
                pki.crl(signer, signerKeys)), true, null, root).getReason());

        /* A rollover CA with the root's name and no CRL of its own still
         * lets the signer below it load */
        X509Certificate rollover = pki.issue("CN=Test Root", rolloverKeys,
            root, rootKeys, true);
        X509Certificate rolledSigner = pki.issue("CN=Test Issuing CA",
            signerKeys, rollover, rolloverKeys, true);
        validatePath(path, Arrays.<Object>asList(rollover, rolledSigner,
            rootCrl, pki.crl(rolledSigner, signerKeys)), true, null, root);
    }

    /* Serves HTTP on a loopback port until closed. A request gets the body
     * of the newest route whose key occurs in the request body. */
    private static final class LoopbackServer implements Runnable {

        private final ServerSocket socket;
        private final String contentType;
        private final List<byte[][]> routes = new ArrayList<byte[][]>();
        private final AtomicInteger requests = new AtomicInteger();

        LoopbackServer(String contentType) throws IOException {
            this.contentType = contentType;
            this.socket = new ServerSocket(0, 1,
                InetAddress.getByName("127.0.0.1"));
        }

        void start() {
            Thread thread = new Thread(this);
            thread.setDaemon(true);
            thread.start();
        }

        String url() {
            return "http://127.0.0.1:" + socket.getLocalPort() + "/";
        }

        int requests() {
            return requests.get();
        }

        void close() throws IOException {
            socket.close();
        }

        synchronized void route(byte[] key, byte[] body) {
            routes.add(0, new byte[][] { key, body });
        }

        private synchronized byte[] body(byte[] request) {
            for (byte[][] route : routes) {
                if (contains(request, route[0])) {
                    return route[1];
                }
            }
            return new byte[0];
        }

        private static boolean contains(byte[] data, byte[] part) {
            for (int i = 0; i + part.length <= data.length; i++) {
                if (Arrays.equals(part,
                    Arrays.copyOfRange(data, i, i + part.length))) {
                    return true;
                }
            }
            return false;
        }

        /* Read an HTTP request and return its body */
        private static byte[] readBody(InputStream in) throws IOException {
            StringBuilder head = new StringBuilder();
            byte[] body = null;
            int at = 0;
            int b = 0;

            while (head.indexOf("\r\n\r\n") < 0 && (b = in.read()) != -1) {
                head.append((char)b);
            }
            at = head.toString().toLowerCase(Locale.ROOT)
                .indexOf("content-length:");
            body = new byte[(at < 0) ? 0 : Integer.parseInt(
                head.substring(at + 15, head.indexOf("\r\n", at)).trim())];
            new DataInputStream(in).readFully(body);
            return body;
        }

        @Override
        public void run() {
            while (!socket.isClosed()) {
                try (Socket conn = socket.accept()) {
                    conn.setSoTimeout(10000);
                    byte[] body = body(readBody(conn.getInputStream()));
                    OutputStream out = conn.getOutputStream();

                    requests.incrementAndGet();
                    out.write(("HTTP/1.0 200 OK\r\nContent-Type: " +
                        contentType + "\r\nContent-Length: " + body.length +
                        "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    out.write(body);
                    out.flush();
                } catch (IOException e) {
                    /* Serve the next request, or stop once closed */
                    continue;
                }
            }
        }
    }

    /**
     * A CRL that native wolfSSL fetches from the distribution point of a
     * cert covers that cert when the CertStore list holds no CRL from its
     * issuer.
     */
    @Test(timeout = 60000)
    public void testCrlFromDistributionPoint() throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "CRL distribution point test skipped, CRL not compiled in");
            return;
        }

        TestPki pki = new TestPki();
        KeyPair rootKeys = TestPki.newKeys();
        KeyPair issuingKeys = TestPki.newKeys();
        KeyPair leafKeys = TestPki.newKeys();

        X509Certificate root = pki.issue("CN=Test Root", rootKeys, null, null,
            true);
        X509Certificate issuing = pki.issue("CN=Test Issuing CA", issuingKeys,
            root, rootKeys, true);
        LoopbackServer server = new LoopbackServer("application/pkix-crl");
        server.route(new byte[0], pki.crl(issuing, issuingKeys).getEncoded());
        server.start();

        try {
            X509Certificate leaf = pki.issueWithCrlUrl("CN=Test Leaf",
                leafKeys, issuing, issuingKeys, server.url() + "ca.crl");

            /* Native wolfSSL fetches CRLs only when built with HAVE_CRL_IO */
            WolfSSLCertManager cm = new WolfSSLCertManager();
            try {
                cm.CertManagerLoadCA(root);
                cm.CertManagerLoadCA(issuing);
                cm.CertManagerEnableCRL(WolfCrypt.WOLFSSL_CRL_CHECK);
                cm.CertManagerVerify(leaf);
            } catch (WolfCryptException e) {
                /* The request count shows whether native fetched a CRL */
            } finally {
                cm.free();
            }
            if (server.requests() == 0) {
                System.out.println("CRL distribution point test skipped, " +
                    "native wolfSSL does not fetch CRLs");
                return;
            }

            validatePath(Arrays.asList(leaf, issuing),
                Arrays.<Object>asList(pki.crl(root, rootKeys)), true, null,
                root);
        } finally {
            server.close();
        }
    }

    /**
     * With a date override, a path cert or CertStore CRL signer that has
     * since expired still needs a current CRL from its issuer. Native wolfSSL
     * before 5.9.6 skips the CRL check for a cert outside its validity
     * period.
     */
    @Test
    public void testCrlCheckWithDateOverride() throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "Date override CRL test skipped, CRL not compiled in");
            return;
        }

        TestPki pki = new TestPki();
        KeyPair rootKeys = TestPki.newKeys();
        KeyPair issuingKeys = TestPki.newKeys();
        KeyPair leafKeys = TestPki.newKeys();
        KeyPair root2Keys = TestPki.newKeys();
        KeyPair signerKeys = TestPki.newKeys();

        X509Certificate root = pki.issue("CN=Test Root", rootKeys, null, null,
            true);
        X509Certificate issuing = pki.issue("CN=Test Issuing CA", issuingKeys,
            root, rootKeys, true);
        X509Certificate leaf = pki.expiredCert("CN=Test Leaf", leafKeys,
            issuing, issuingKeys, false);

        List<X509Certificate> path = Arrays.asList(leaf, issuing);
        X509CRL rootCrl = pki.crl(root, rootKeys);

        /* 36 hours ago, while the leaf and the expired CRL were valid */
        Date date = new Date(System.currentTimeMillis() - 129600000L);

        validatePath(date, path, Arrays.<Object>asList(rootCrl,
            pki.crl(issuing, issuingKeys)), true, null, root);
        assertEquals(BasicReason.REVOKED, assertFailsAt(0, date, path,
            Arrays.<Object>asList(rootCrl, pki.crl(issuing, issuingKeys, leaf)),
            true, null, root).getReason());

        /* wolfJCE skips the expired CRL, so no CRL from the issuer loads */
        assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
            assertFailsAt(0, date, path, Arrays.<Object>asList(rootCrl,
                pki.expiredCrl(issuing, issuingKeys, leaf)), true, null,
                root).getReason());

        /* An expired CRL signer with the issuing CA's name, under a second
         * trust anchor */
        X509Certificate root2 = pki.issue("CN=Test Root 2", root2Keys, null,
            null, true);
        X509Certificate signer = pki.expiredCert("CN=Test Issuing CA",
            signerKeys, root2, root2Keys, true);
        X509CRL signerCrl = pki.crl(signer, signerKeys);

        validatePath(date, path, Arrays.<Object>asList(signer, rootCrl,
            pki.crl(root2, root2Keys), signerCrl), true, null, root, root2);
        assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
            assertFailsAt(0, date, path, Arrays.<Object>asList(signer,
                rootCrl, signerCrl), true, null, root, root2).getReason());
    }

    /**
     * A CertStore cert signs no usable CRL unless it is a CA whose key usage
     * allows keyCertSign, although native wolfSSL would accept its CRL.
     */
    @Test
    public void testDelegatedCrlSignerUnusable() throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "Delegated CRL signer test skipped, CRL not compiled in");
            return;
        }

        TestPki pki = new TestPki();
        KeyPair rootKeys = TestPki.newKeys();
        KeyPair issuingKeys = TestPki.newKeys();
        KeyPair leafKeys = TestPki.newKeys();
        KeyPair signerKeys = TestPki.newKeys();

        X509Certificate root = pki.issue("CN=Test Root", rootKeys, null, null,
            true);
        X509Certificate issuing = pki.issue("CN=Test Issuing CA", issuingKeys,
            root, rootKeys, true);
        X509Certificate leaf = pki.issue("CN=Test Leaf", leafKeys, issuing,
            issuingKeys, false);

        List<X509Certificate> path = Arrays.asList(leaf, issuing);
        X509CRL rootCrl = pki.crl(root, rootKeys);
        X509CRL issuingCrl = pki.crl(issuing, issuingKeys);

        validatePath(path, Arrays.<Object>asList(rootCrl, issuingCrl), true,
            null, root);

        /* Signers with the issuing CA's name and a newer CRL: a non-CA with
         * no KeyUsage, and a CA with only cRLSign */
        List<X509Certificate> signers = Arrays.asList(
            pki.issue("CN=Test Issuing CA", signerKeys, root, rootKeys, false,
                null),
            pki.issue("CN=Test Issuing CA", signerKeys, root, rootKeys, true,
                TestPki.CRL_SIGN_ONLY));

        for (X509Certificate signer : signers) {
            assertEquals("Signer basicConstraints: " +
                signer.getBasicConstraints(),
                BasicReason.UNDETERMINED_REVOCATION_STATUS,
                assertFailsAt(0, path, Arrays.<Object>asList(signer, rootCrl,
                    issuingCrl, pki.crl(signer, signerKeys, 2)), true, null,
                    root).getReason());
        }
    }

    /**
     * jdk.certpath.disabledAlgorithms applies to CertStore CRL signers and
     * to CRLs. A CRL from a disabled signer leaves the revocation status of
     * certs from its issuer undetermined. wolfJCE skips a CRL with a
     * disabled signature algorithm, current or expired.
     */
    @Test
    public void testCrlSignerAlgorithmConstraints() throws Exception {

        String property = "jdk.certpath.disabledAlgorithms";
        String origProperty = Security.getProperty(property);

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "CRL signer constraints test skipped, CRL not compiled in");
            return;
        }

        TestPki pki = new TestPki();
        KeyPair rootKeys = TestPki.newKeys();
        KeyPair issuingKeys = TestPki.newKeys();
        KeyPair leafKeys = TestPki.newKeys();
        KeyPair signerKeys = TestPki.newRsaKeys();

        X509Certificate root = pki.issue("CN=Test Root", rootKeys, null, null,
            true);
        X509Certificate issuing = pki.issue("CN=Test Issuing CA", issuingKeys,
            root, rootKeys, true);
        X509Certificate leaf = pki.issue("CN=Test Leaf", leafKeys, issuing,
            issuingKeys, false);

        /* CertStore only: an RSA CRL signer with the issuing CA's name */
        X509Certificate signer = pki.issue("CN=Test Issuing CA", signerKeys,
            root, rootKeys, true);
        List<X509Certificate> path = Arrays.asList(leaf, issuing);
        List<Object> store = Arrays.<Object>asList(signer,
            pki.crl(root, rootKeys), pki.crl(signer, signerKeys));

        try {
            Security.setProperty(property, "");
            validatePath(path, store, true, null, root);

            /* The key size disables the signer, SHA256withRSA its CRL */
            for (String disabled :
                Arrays.asList("RSA keySize < 3072", "SHA256withRSA")) {
                Security.setProperty(property, disabled);
                assertEquals("Disabled: " + disabled,
                    BasicReason.UNDETERMINED_REVOCATION_STATUS,
                    assertFailsAt(0, path, store, true, null, root)
                        .getReason());
            }

            /* A usable CRL from the issuing CA covers the leaf */
            for (X509CRL rsaCrl : Arrays.asList(pki.crl(signer, signerKeys),
                pki.expiredCrl(signer, signerKeys))) {
                validatePath(path, Arrays.<Object>asList(signer,
                    pki.crl(root, rootKeys), pki.crl(issuing, issuingKeys),
                    rsaCrl), true, null, root);
            }
        } finally {
            Security.setProperty(property,
                (origProperty == null) ? "" : origProperty);
        }
    }

    /**
     * A trust anchor whose key jdk.certpath.disabledAlgorithms disables
     * vouches for no CertStore CRL signer and signs no usable CRL. A path
     * that ends at it fails with ALGORITHM_CONSTRAINED.
     */
    @Test
    public void testCrlFromDisabledTrustAnchor() throws Exception {

        String property = "jdk.certpath.disabledAlgorithms";
        String origProperty = Security.getProperty(property);

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "Disabled anchor CRL test skipped, CRL not compiled in");
            return;
        }

        TestPki pki = new TestPki();
        KeyPair rootKeys = TestPki.newKeys();
        KeyPair rsaKeys = TestPki.newRsaKeys();
        KeyPair issuingKeys = TestPki.newKeys();
        KeyPair leafKeys = TestPki.newKeys();
        KeyPair signerKeys = TestPki.newKeys();

        X509Certificate root = pki.issue("CN=Test Root", rootKeys, null, null,
            true);
        X509Certificate issuing = pki.issue("CN=Test Issuing CA", issuingKeys,
            root, rootKeys, true);
        X509Certificate leaf = pki.issue("CN=Test Leaf", leafKeys, issuing,
            issuingKeys, false);
        List<X509Certificate> path = Arrays.asList(leaf, issuing);

        /* RSA trust anchors: one issues a CRL signer with the issuing CA's
         * name, and the other has the root's name */
        X509Certificate rsaRoot = pki.issue("CN=Test RSA Root", rsaKeys, null,
            null, true);
        X509Certificate signer = pki.issue("CN=Test Issuing CA", signerKeys,
            rsaRoot, rsaKeys, true);
        X509Certificate sameName = pki.issue("CN=Test Root", rsaKeys, null,
            null, true);
        List<Object> signerStore = Arrays.<Object>asList(signer,
            pki.crl(root, rootKeys), pki.crl(rsaRoot, rsaKeys),
            pki.crl(signer, signerKeys));
        List<Object> sameNameStore = Arrays.<Object>asList(
            pki.crl(sameName, rsaKeys), pki.crl(issuing, issuingKeys));

        try {
            Security.setProperty(property, "");
            validatePath(path, signerStore, true, null, root, rsaRoot);
            validatePath(path, sameNameStore, true, null, root, sameName);

            Security.setProperty(property, "RSA keySize < 3072");
            assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
                assertFailsAt(0, path, signerStore, true, null, root,
                    rsaRoot).getReason());
            assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
                assertFailsAt(1, path, sameNameStore, true, null, root,
                    sameName).getReason());
            assertEquals(BasicReason.ALGORITHM_CONSTRAINED,
                assertFailsAt(-1, Arrays.asList(signer), null, false, null,
                    rsaRoot).getReason());
        } finally {
            Security.setProperty(property,
                (origProperty == null) ? "" : origProperty);
        }
    }

    /**
     * A CRL that native wolfSSL rejects, here a partitioned CRL, leaves the
     * revocation status of certs from its issuer undetermined, even with a
     * good CRL from that issuer loaded. wolfJCE ignores such a CRL from an
     * issuer outside the path.
     */
    @Test
    public void testCrlWithUnsupportedCriticalExtension() throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "Critical CRL extension test skipped, CRL not compiled in");
            return;
        }

        TestPki pki = new TestPki();
        KeyPair rootKeys = TestPki.newKeys();
        KeyPair issuingKeys = TestPki.newKeys();
        KeyPair leafKeys = TestPki.newKeys();
        KeyPair storeCaKeys = TestPki.newKeys();

        X509Certificate root = pki.issue("CN=Test Root", rootKeys, null, null,
            true);
        X509Certificate issuing = pki.issue("CN=Test Issuing CA", issuingKeys,
            root, rootKeys, true);
        X509Certificate leaf = pki.issue("CN=Test Leaf", leafKeys, issuing,
            issuingKeys, false);
        X509Certificate storeCa = pki.issue("CN=Test Store CA", storeCaKeys,
            root, rootKeys, true);

        /* Native wolfSSL before 5.9.2 ignores unknown critical extensions */
        WolfSSLCertManager cm = new WolfSSLCertManager();
        try {
            cm.CertManagerLoadCA(root);
            cm.CertManagerLoadCRL(pki.partitionedCrl(root, rootKeys, 1));
            System.out.println("Critical CRL extension test skipped, " +
                "native wolfSSL accepts unknown critical CRL extensions");
            return;
        } catch (WolfCryptException e) {
            assertEquals(WolfCryptError.ASN_CRIT_EXT_E, e.getError());
        } finally {
            cm.free();
        }

        List<X509Certificate> path = Arrays.asList(leaf, issuing);
        X509CRL rootCrl = pki.crl(root, rootKeys);
        X509CRL issuingCrl = pki.crl(issuing, issuingKeys);

        assertCause(assertFailsAt(0, path, Arrays.<Object>asList(rootCrl,
            issuingCrl, pki.partitionedCrl(issuing, issuingKeys, 2)), true,
            null, root), WolfCryptError.ASN_CRIT_EXT_E,
                BasicReason.UNDETERMINED_REVOCATION_STATUS);

        /* The CertStore CA verifies, but its CRL still never loads */
        validatePath(path, Arrays.<Object>asList(storeCa, rootCrl, issuingCrl,
            pki.partitionedCrl(storeCa, storeCaKeys, 1)), true, null, root);
    }

    /**
     * A CRL signer is unusable when a revoked CA with its issuer's name
     * loads in the same pass, in either CertStore order.
     */
    @Test
    public void testCrlSignerBelowRevokedSameNameCa() throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "Same-name CA CRL signer test skipped, CRL not compiled in");
            return;
        }

        TestPki pki = new TestPki();
        KeyPair rootAKeys = TestPki.newKeys();
        KeyPair rootBKeys = TestPki.newKeys();
        KeyPair issuingKeys = TestPki.newKeys();
        KeyPair leafKeys = TestPki.newKeys();
        KeyPair rolloverKeys = TestPki.newKeys();
        KeyPair signerKeys = TestPki.newKeys();

        X509Certificate rootA = pki.issue("CN=Test Root A", rootAKeys, null,
            null, true);
        X509Certificate rootB = pki.issue("CN=Test Root B", rootBKeys, null,
            null, true);
        X509Certificate issuing = pki.issue("CN=Test Issuing CA", issuingKeys,
            rootA, rootAKeys, true);
        X509Certificate leaf = pki.issue("CN=Test Leaf", leafKeys, issuing,
            issuingKeys, false);

        /* CertStore only: a rollover CA with the name of root B, and a CRL
         * signer with the issuing CA's name, both issued by root B */
        X509Certificate rollover = pki.issue("CN=Test Root B", rolloverKeys,
            rootB, rootBKeys, true);
        X509Certificate signer = pki.issue("CN=Test Issuing CA", signerKeys,
            rootB, rootBKeys, true);

        /* Native holds the newer root B CRL, so both CAs verify */
        List<Object> crls = Arrays.<Object>asList(pki.crl(rootA, rootAKeys),
            pki.crl(rootB, rootBKeys, 1, rollover),
            pki.crl(rootB, rootBKeys, 2), pki.crl(rollover, rolloverKeys),
            pki.crl(signer, signerKeys));
        List<X509Certificate> path = Arrays.asList(leaf, issuing);

        for (List<X509Certificate> order : Arrays.asList(
            Arrays.asList(rollover, signer), Arrays.asList(signer, rollover))) {
            List<Object> store = new ArrayList<Object>(crls);
            store.add(collectionStore(order.get(0)));
            store.add(collectionStore(order.get(1)));
            assertEquals("First CertStore CA: " +
                order.get(0).getSubjectX500Principal(),
                BasicReason.UNDETERMINED_REVOCATION_STATUS,
                assertFailsAt(0, path, store, true, null, rootA, rootB)
                    .getReason());
        }
    }

    /**
     * A CertStore CA signs no usable CRL when any verified CRL revokes it or
     * a CA above it, whichever CRL native wolfSSL holds and whenever the
     * revoking CRL loads.
     */
    @Test
    public void testCrlSignerRevokedByCrlNotInEffect() throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "Revoked CRL signer test skipped, CRL not compiled in");
            return;
        }

        TestPki pki = new TestPki();
        KeyPair rootKeys = TestPki.newKeys();
        KeyPair issuingKeys = TestPki.newKeys();
        KeyPair leafKeys = TestPki.newKeys();
        KeyPair signerKeys = TestPki.newKeys();
        KeyPair rolloverKeys = TestPki.newKeys();
        KeyPair storeCaKeys = TestPki.newKeys();

        X509Certificate root = pki.issue("CN=Test Root", rootKeys, null, null,
            true);
        X509Certificate issuing = pki.issue("CN=Test Issuing CA", issuingKeys,
            root, rootKeys, true);
        X509Certificate leaf = pki.issue("CN=Test Leaf", leafKeys, issuing,
            issuingKeys, false);

        /* CertStore only: a CRL signer with the issuing CA's name, and a
         * rollover CA with the root's name */
        X509Certificate signer = pki.issue("CN=Test Issuing CA", signerKeys,
            root, rootKeys, true);
        X509Certificate rollover = pki.issue("CN=Test Root", rolloverKeys,
            root, rootKeys, true);

        List<X509Certificate> path = Arrays.asList(leaf, issuing);
        X509CRL revokingCrl = pki.crl(root, rootKeys, 1, signer);
        X509CRL newerCrl = pki.crl(root, rootKeys, 2);
        X509CRL signerCrl = pki.crl(signer, signerKeys);

        /* The newer root CRL replaces the revoking CRL */
        assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
            assertFailsAt(0, path, Arrays.<Object>asList(signer, signerCrl,
                collectionStore(revokingCrl), collectionStore(newerCrl)),
                true, null, root).getReason());

        /* Native rejects the older revoking CRL as a duplicate */
        assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
            assertFailsAt(0, path, Arrays.<Object>asList(signer, signerCrl,
                collectionStore(newerCrl), collectionStore(revokingCrl)),
                true, null, root).getReason());

        /* The rollover CA and its CRL load after the signer verifies */
        assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
            assertFailsAt(0, path, Arrays.<Object>asList(rollover, signer,
                pki.crl(root, rootKeys, 1),
                pki.crl(rollover, rolloverKeys, 2, signer), signerCrl),
                true, null, root).getReason());
        validatePath(path, Arrays.<Object>asList(rollover, signer,
            pki.crl(root, rootKeys, 1), pki.crl(rollover, rolloverKeys, 2),
            signerCrl), true, null, root);

        /* The revoking CRL loads when a rollover CA in the path verifies */
        X509Certificate pathRollover = pki.issue("CN=Test Root",
            rolloverKeys, root, rootKeys, true);
        X509Certificate rolledIssuing = pki.issue("CN=Test Issuing CA",
            issuingKeys, pathRollover, rolloverKeys, true);
        X509Certificate rolledLeaf = pki.issue("CN=Test Leaf", leafKeys,
            rolledIssuing, issuingKeys, false);
        assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
            assertFailsAt(0, Arrays.asList(rolledLeaf, rolledIssuing,
                pathRollover), Arrays.<Object>asList(signer,
                pki.crl(root, rootKeys, 1),
                pki.crl(pathRollover, rolloverKeys, 2, signer), signerCrl),
                true, null, root).getReason());

        /* A CRL that native does not hold revokes the CA above the signer */
        X509Certificate storeCa = pki.issue("CN=Test Store CA", storeCaKeys,
            root, rootKeys, true);
        X509Certificate lowerSigner = pki.issue("CN=Test Issuing CA",
            signerKeys, storeCa, storeCaKeys, true);
        assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
            assertFailsAt(0, path, Arrays.<Object>asList(storeCa,
                lowerSigner, pki.crl(root, rootKeys, 1, storeCa), newerCrl,
                pki.crl(storeCa, storeCaKeys),
                pki.crl(lowerSigner, signerKeys)), true, null, root)
                .getReason());
    }

    /**
     * wolfJCE skips an expired CRL and accepts a duplicate of a loaded CRL.
     * Certificates from an issuer left with only an expired CRL still fail
     * validation, even under a PREFER_CRLS checker with SOFT_FAIL.
     */
    @Test
    public void testExpiredAndDuplicateCrls() throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "Expired and duplicate CRL test skipped, CRL not compiled in");
            return;
        }

        TestPki pki = new TestPki();
        KeyPair rootKeys = TestPki.newKeys();
        KeyPair issuingKeys = TestPki.newKeys();
        KeyPair leafKeys = TestPki.newKeys();
        KeyPair otherKeys = TestPki.newKeys();

        X509Certificate root = pki.issue("CN=Test Root", rootKeys, null, null,
            true);
        X509Certificate issuing = pki.issue("CN=Test Issuing CA", issuingKeys,
            root, rootKeys, true);
        X509Certificate leaf = pki.issue("CN=Test Leaf", leafKeys, issuing,
            issuingKeys, false);
        X509Certificate other = pki.issue("CN=Test Other Root", otherKeys,
            null, null, true);

        List<X509Certificate> path = Arrays.asList(leaf, issuing);
        X509CRL rootCrl = pki.crl(root, rootKeys);
        X509CRL issuingCrl = pki.crl(issuing, issuingKeys);

        validatePath(path, Arrays.asList(rootCrl, issuingCrl,
            pki.expiredCrl(root, rootKeys), pki.expiredCrl(other, otherKeys),
            pki.crl(root, rootKeys)), true, null, root);

        assertCause(assertFailsAt(1, path, Arrays.asList(
            pki.expiredCrl(root, rootKeys), issuingCrl), true, null, root),
            WolfCryptError.CRL_MISSING,
                BasicReason.UNDETERMINED_REVOCATION_STATUS);
        assertCause(assertFailsAt(1, path, Arrays.asList(
            pki.expiredCrl(root, rootKeys)), true,
            EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS,
                PKIXRevocationChecker.Option.SOFT_FAIL), root),
            WolfCryptError.CRL_MISSING,
                BasicReason.UNDETERMINED_REVOCATION_STATUS);
    }

    /**
     * Native wolfSSL holds one CRL per issuer name. A revocation in either of
     * two CRLs that carry the issuer's name must count, whichever one native
     * holds, and a path that no CRL revokes must still validate when a
     * rollover CA's newer CRL replaces the issuer's.
     */
    @Test
    public void testSameNameCrlsFromTwoKeys() throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "Same-name CRL test skipped, CRL not compiled in");
            return;
        }

        TestPki pki = new TestPki();
        KeyPair rootKeys = TestPki.newKeys();
        KeyPair issuingKeys = TestPki.newKeys();
        KeyPair leafKeys = TestPki.newKeys();
        KeyPair secondKeys = TestPki.newKeys();

        X509Certificate root = pki.issue("CN=Test Root", rootKeys, null, null,
            true);
        X509Certificate issuing = pki.issue("CN=Test Issuing CA", issuingKeys,
            root, rootKeys, true);
        X509Certificate leaf = pki.issue("CN=Test Leaf", leafKeys, issuing,
            issuingKeys, false);
        X509CRL rootCrl = pki.crl(root, rootKeys);

        /* A second CA with the issuing CA's name, certified by the root */
        X509Certificate sameName = pki.issue("CN=Test Issuing CA",
            secondKeys, root, rootKeys, true);

        /* The revoking CRL is older, so native rejects it as a duplicate */
        assertEquals(BasicReason.REVOKED, assertFailsAt(0,
            Arrays.asList(leaf, issuing), Arrays.<Object>asList(sameName,
                rootCrl, pki.crl(sameName, secondKeys, 2),
                pki.crl(issuing, issuingKeys, 1, leaf)),
            true, null, root).getReason());

        /* The revoking CRL loads first, and a newer CRL replaces it */
        assertEquals(BasicReason.REVOKED, assertFailsAt(0,
            Arrays.asList(leaf, issuing), Arrays.<Object>asList(sameName,
                rootCrl, pki.crl(sameName, secondKeys, 1, leaf),
                pki.crl(issuing, issuingKeys, 2)),
            true, null, root).getReason());

        /* A rollover CA with the issuing CA's name, issued by that CA */
        X509Certificate rollover = pki.issue("CN=Test Issuing CA",
            secondKeys, issuing, issuingKeys, true);
        X509Certificate rolloverLeaf = pki.issue("CN=Test Rollover Leaf",
            leafKeys, rollover, secondKeys, false);
        validatePath(Arrays.asList(rolloverLeaf, rollover, issuing),
            Arrays.asList(rootCrl, pki.crl(issuing, issuingKeys, 1),
                pki.crl(rollover, secondKeys, 2)), true, null, root);
    }

    /**
     * A CertStore CRL signer that chains only through an intermediate in the
     * path never loads. Its CRL stays unverified, so revocation status is
     * undetermined.
     */
    @Test
    public void testCrlSignerIssuedByPathIntermediate() throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "CRL signer under intermediate test skipped, CRL not " +
                "compiled in");
            return;
        }

        TestPki pki = new TestPki();
        KeyPair rootKeys = TestPki.newKeys();
        KeyPair issuingKeys = TestPki.newKeys();
        KeyPair leafKeys = TestPki.newKeys();
        KeyPair signerKeys = TestPki.newKeys();

        X509Certificate root = pki.issue("CN=Test Root", rootKeys, null, null,
            true);
        X509Certificate issuing = pki.issue("CN=Test Issuing CA", issuingKeys,
            root, rootKeys, true);
        X509Certificate leaf = pki.issue("CN=Test Leaf", leafKeys, issuing,
            issuingKeys, false);
        X509Certificate signer = pki.issue("CN=Test Issuing CA", signerKeys,
            issuing, issuingKeys, true);

        assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
            assertFailsAt(0, Arrays.asList(leaf, issuing),
                Arrays.<Object>asList(signer, pki.crl(root, rootKeys),
                    pki.crl(issuing, issuingKeys),
                    pki.crl(signer, signerKeys)),
                true, null, root).getReason());
    }

    /**
     * A PREFER_CRLS/NO_FALLBACK checker with CRLs actually loaded must still
     * validate a non-revoked cert. The missing-CRL fail-closed path must not
     * fire when a CRL source is present.
     */
    @Test
    public void testPreferCrlsNoFallbackWithCrlValidates()
        throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "PREFER_CRLS with CRL test skipped, CRL not compiled in");
            return;
        }

        validatePreferCrlsNoFallbackWithCrl(crlDer, true);
    }

    /**
     * A checker added with addCertPathChecker() applies irrespective of
     * setRevocationEnabled(), so PREFER_CRLS with a CRL in the CertStores is
     * a supported CRL-only setup even with revocation disabled.
     */
    @Test
    public void testPreferCrlsNoFallbackRevocationDisabledWithCrlValidates()
        throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "PREFER_CRLS with CRL test skipped, CRL not compiled in");
            return;
        }

        validatePreferCrlsNoFallbackWithCrl(crlDer, false);
    }

    /**
     * PREFER_CRLS with NO_FALLBACK, revocation disabled, and a CRL in the
     * CertStores that revokes the server cert must fail validation, proving
     * the supplied CRL is checked and not just ignored.
     */
    @Test
    public void testPreferCrlsNoFallbackRevocationDisabledRevokedFails()
        throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println(
                "PREFER_CRLS with CRL test skipped, CRL not compiled in");
            return;
        }

        try {
            validatePreferCrlsNoFallbackWithCrl(crlRevoked, false);
            fail("Revoked cert should fail with revocation disabled and " +
                "PREFER_CRLS");

        } catch (CertPathValidatorException e) {
            /* expected */
        }
    }

    /**
     * Test that setting the target cert constraints with
     * PKIXParameters.setTargetCertConstraints() passes with correct cert
     * and fails with wrong cert.
     */
    @Test
    public void testSingleCertValidateRSAWithCertConstraints()
        throws FileNotFoundException, KeyStoreException, IOException,
               NoSuchAlgorithmException, CertificateException,
               InvalidAlgorithmParameterException, CertPathValidatorException,
               NoSuchProviderException, Exception {

        KeyStore store = null;
        CertificateFactory certFactory = null;
        InputStream fis = null;
        Certificate serverCert = null;
        List<Certificate> certList = new ArrayList<>();
        X509Certificate caCert = null;
        PublicKey certPubKey = null;

        /* Use example KeyStore that verifies server-cert.der */
        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        certFactory = CertificateFactory.getInstance("X.509");

        /* Create X509Certificate from CA cert for TrustAnchor result compare */
        fis = new FileInputStream(caCertDer);
        caCert = (X509Certificate)certFactory.generateCertificate(fis);
        fis.close();

        /* Import server-cert.der into Certificate object */
        fis = new FileInputStream(serverCertDer);
        serverCert = certFactory.generateCertificate(fis);
        certPubKey = serverCert.getPublicKey(); /* for comparison later */
        certList.add(serverCert);
        fis.close();

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);

        /* Disable revocation, fails with SUN. Missing CRL in cert? */
        params.setRevocationEnabled(false);

        /* Add some cert constraints, should pass */
        X509CertSelector selector = new X509CertSelector();
        selector.setCertificate((X509Certificate)serverCert);
        params.setTargetCertConstraints(selector);

        /* Validate cert chain, throws CertPathValidatorException on error */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);
        CertPathValidatorResult result = cpv.validate(path, params);

        checkPKIXCertPathValidatorResult(result, caCert, certPubKey);

        /* Invalid cert constraints should cause failure */
        fis = new FileInputStream(clientCertDer); /* wrong cert */
        serverCert = certFactory.generateCertificate(fis);
        fis.close();
        selector.setCertificate((X509Certificate)serverCert);
        params.setTargetCertConstraints(selector);

        try {
            result = cpv.validate(path, params);
        } catch (CertPathValidatorException e) {
            /* expected */
        }
    }

    /**
     * Test that enabling revocation checking support works when CRL is loaded
     * and fails when CRL is not.
     */
    @Test
    public void testSingleCertValidateRSAWithCRL()
        throws FileNotFoundException, KeyStoreException, IOException,
               NoSuchAlgorithmException, CertificateException,
               InvalidAlgorithmParameterException, CertPathValidatorException,
               NoSuchProviderException, Exception {

        KeyStore store = null;
        CertificateFactory certFactory = null;
        InputStream fis = null;
        Certificate serverCert = null;
        List<Certificate> certList = new ArrayList<>();
        X509Certificate caCert = null;
        PublicKey certPubKey = null;

        /* For CRL use */
        CRL crl = null;
        CertStore crlStore = null;
        Collection<CRL> crls = null;
        List<CertStore> certStores = null;

        if (!WolfCrypt.CrlEnabled()) {
            /* Native CRL not enabled, skip CRL test */
            System.out.println("CertPathValidator CRL test skipped, " +
                "CRL not compiled in");
            return;
        }

        /* Use example KeyStore that verifies server-cert.der */
        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        certFactory = CertificateFactory.getInstance("X.509");

        /* Create X509Certificate from CA cert for TrustAnchor result compare */
        fis = new FileInputStream(caCertDer);
        caCert = (X509Certificate)certFactory.generateCertificate(fis);
        fis.close();

        /* Import server-cert.der into Certificate object */
        fis = new FileInputStream(serverCertDer);
        serverCert = certFactory.generateCertificate(fis);
        certPubKey = serverCert.getPublicKey(); /* for comparison later */
        certList.add(serverCert);
        fis.close();

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);

        /* Load CRL into PKIXParameters for use in verification
         * crl.der matches ca-cert.der, which is the root for server-cert.der */
        certStores = new ArrayList<>();
        crls = new HashSet<>();
        fis = new FileInputStream(crlDer);
        crl = certFactory.generateCRL(fis);
        fis.close();
        crls.add(crl);
        crlStore = CertStore.getInstance("Collection",
            new CollectionCertStoreParameters(crls));
        certStores.add(crlStore);
        params.setCertStores(certStores);
        params.setRevocationEnabled(true);

        /* Add some cert constraints, should pass */
        X509CertSelector selector = new X509CertSelector();
        selector.setCertificate((X509Certificate)serverCert);
        params.setTargetCertConstraints(selector);

        /* Validate cert chain, throws CertPathValidatorException on error */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);
        CertPathValidatorResult result = cpv.validate(path, params);

        checkPKIXCertPathValidatorResult(result, caCert, certPubKey);

        /* Verification with revocation enabled, but no CRL loaded
         * should fail */

        params.setCertStores(null);
        params.setRevocationEnabled(true);
        try {
            result = cpv.validate(path, params);
        } catch (CertPathValidatorException e) {
            /* expected */
        }
    }

    @Test
    public void testSingleCertValidateRSAFailure()
        throws FileNotFoundException, KeyStoreException, IOException,
               NoSuchAlgorithmException, CertificateException,
               InvalidAlgorithmParameterException, CertPathValidatorException,
               NoSuchProviderException, Exception {

        KeyStore store = null;
        CertificateFactory certFactory = null;
        InputStream fis = null;
        Certificate clientCert = null;
        List<Certificate> certList = new ArrayList<>();

        /* Use example KeyStore that verifies server-cert.der */
        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        /* Import client-cert.der into Certificate object */
        certFactory = CertificateFactory.getInstance("X.509");
        fis = new FileInputStream(clientCertDer);
        clientCert = certFactory.generateCertificate(fis);
        certList.add(clientCert);
        fis.close();

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);

        /* Disable revocation, fails with SUN. Missing CRL in cert? */
        params.setRevocationEnabled(false);

        /* Validate cert chain, throws CertPathValidatorException on error */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);
        try {
            cpv.validate(path, params);

            fail("CertPathValidator.validate() should fail when mismatched " +
                 "cert and TrustAnchors");
        } catch (CertPathValidatorException e) {
            /* expected */
        }
    }

    /**
     * Test validate succeeds on a certificate chain with two intermediate
     * CAs in between peer and root.
     *
     * Chain (RSA-based):
     *     Root CA (ca-cert.der)
     *         Intermediate CA 1 (ca-int-cert.der)
     *             Intermediate CA 1 (ca-int2-cert.der)
     *                 Peer (server-cert.der)
     */
    @Test
    public void testCertChainValidateRSA()
        throws FileNotFoundException, KeyStoreException, IOException,
               NoSuchAlgorithmException, CertificateException,
               InvalidAlgorithmParameterException, CertPathValidatorException,
               NoSuchProviderException, Exception {

        KeyStore store = null;
        CertificateFactory certFactory = null;
        InputStream fis = null;
        Certificate cert = null;
        List<Certificate> certList = new ArrayList<>();
        X509Certificate caCert = null;
        PublicKey certPubKey = null;

        /* Use example KeyStore that verifies server-cert.der */
        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        /* Build cert chain, going from peer to last intermediate */
        certFactory = CertificateFactory.getInstance("X.509");

        /* Create X509Certificate from CA cert for TrustAnchor result compare */
        fis = new FileInputStream(caCertDer);
        caCert = (X509Certificate)certFactory.generateCertificate(fis);
        fis.close();

        /* Server/peer cert */
        fis = new FileInputStream(intRsaServerCertDer);
        cert = certFactory.generateCertificate(fis);
        certPubKey = cert.getPublicKey(); /* for expected comparison later */
        certList.add(cert);
        fis.close();

        /* Intermediate CA 2 */
        fis = new FileInputStream(intRsaInt2CertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        /* Intermediate CA 1 */
        fis = new FileInputStream(intRsaInt1CertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);

        /* Disable revocation, fails with SUN. Missing CRL in cert? */
        params.setRevocationEnabled(false);

        /* Validate cert chain, throws CertPathValidatorException on error */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);
        CertPathValidatorResult result = cpv.validate(path, params);

        checkPKIXCertPathValidatorResult(result, caCert, certPubKey);
    }

    /* Records init() direction and the order certs reach check().
     * PKIXParameters clones registered checkers, clone() explicitly
     * shares these references so results stay visible on the original. */
    private static class RecordingCertPathChecker extends PKIXCertPathChecker {
        List<X509Certificate> seen = new ArrayList<>();
        boolean[] initForward = new boolean[] { true };

        @Override
        public Object clone() {
            RecordingCertPathChecker copy = new RecordingCertPathChecker();
            copy.seen = this.seen;
            copy.initForward = this.initForward;
            return copy;
        }

        @Override
        public void init(boolean forward) {
            this.initForward[0] = forward;
            this.seen.clear();
        }

        @Override
        public boolean isForwardCheckingSupported() {
            return false;
        }

        @Override
        public Set<String> getSupportedExtensions() {
            return null;
        }

        @Override
        public void check(Certificate cert, Collection<String> unresolved) {
            seen.add((X509Certificate)cert);
        }
    }

    /**
     * A CertPathChecker sees a certificate only after the certificate
     * verifies, so the checker never sees an untrusted CA or the
     * certificates below it.
     */
    @Test
    public void testCertPathCheckerSeesOnlyVerifiedCerts() throws Exception {

        CertificateFactory certFactory =
            CertificateFactory.getInstance("X.509");
        X509Certificate anchored = certFromFile(certFactory, serverCertDer);
        List<X509Certificate> certs = Arrays.asList(
            certFromFile(certFactory, serverEccDer),
            certFromFile(certFactory, caEccCertDer), anchored);

        PKIXParameters params = new PKIXParameters(Collections.singleton(
            new TrustAnchor(certFromFile(certFactory, caCertDer), null)));
        params.setRevocationEnabled(false);

        RecordingCertPathChecker recorder = new RecordingCertPathChecker();
        params.addCertPathChecker(recorder);

        try {
            CertPathValidator.getInstance("PKIX", provider).validate(
                certFactory.generateCertPath(certs), params);
            fail("Path with untrusted CA validated");
        } catch (CertPathValidatorException e) {
            assertEquals("Unexpected failing cert index", 1, e.getIndex());
        }

        assertEquals(Arrays.asList(anchored), recorder.seen);
    }

    /**
     * Registered CertPathCheckers are initialized with init(false), so
     * certs must be presented in reverse order, trust anchor side first.
     */
    @Test
    public void testCertPathCheckerReverseOrder() throws Exception {

        KeyStore store = null;
        CertificateFactory certFactory = null;
        InputStream fis = null;
        Certificate cert = null;
        List<Certificate> certList = new ArrayList<>();

        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        /* Build cert chain, going from peer to last intermediate */
        certFactory = CertificateFactory.getInstance("X.509");

        fis = new FileInputStream(intRsaServerCertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        fis = new FileInputStream(intRsaInt2CertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        fis = new FileInputStream(intRsaInt1CertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        PKIXParameters params = new PKIXParameters(store);
        params.setRevocationEnabled(false);

        RecordingCertPathChecker recorder = new RecordingCertPathChecker();
        params.addCertPathChecker(recorder);

        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv =
            CertPathValidator.getInstance("PKIX", provider);
        cpv.validate(path, params);

        assertFalse("checker must be initialized with forward false",
            recorder.initForward[0]);
        assertEquals("checker must see every cert in the path",
            certList.size(), recorder.seen.size());
        for (int j = 0; j < certList.size(); j++) {
            assertEquals("checker cert order must be reverse of CertPath",
                certList.get(certList.size() - 1 - j), recorder.seen.get(j));
        }
    }

    /**
     * Test validate fails on an out-of-order certificate chain with two
     * intermediate CAs in between peer and root.
     *
     * Correct Chain (RSA-based):
     *     Root CA (ca-cert.der)
     *         Intermediate CA 1 (ca-int-cert.der)
     *             Intermediate CA 2 (ca-int2-cert.der)
     *                 Peer (server-cert.der)
     *
     * Out of Order Chain (RSA-based) - incorrect:
     *     Root CA (ca-cert.der)
     *         Intermediate CA 2 (ca-int2-cert.der)
     *             Intermediate CA 1 (ca-int-cert.der)
     *                 Peer (server-cert.der)
     */
    @Test
    public void testCertChainValidateRSAFailureOutOfOrder()
        throws FileNotFoundException, KeyStoreException, IOException,
               NoSuchAlgorithmException, CertificateException,
               InvalidAlgorithmParameterException, CertPathValidatorException,
               NoSuchProviderException, Exception {

        KeyStore store = null;
        CertificateFactory certFactory = null;
        InputStream fis = null;
        Certificate cert = null;
        List<Certificate> certList = new ArrayList<>();

        /* Use example KeyStore that verifies server-cert.der */
        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        /* Build cert chain, going from peer to last intermediate */
        certFactory = CertificateFactory.getInstance("X.509");

        /* Server/peer cert */
        fis = new FileInputStream(intRsaServerCertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        /* Intermediate CA 1 (out of order, should be last) */
        fis = new FileInputStream(intRsaInt1CertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        /* Intermediate CA 2 (out of order, should be middle) */
        fis = new FileInputStream(intRsaInt2CertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);

        /* Disable revocation, fails with SUN. Missing CRL in cert? */
        params.setRevocationEnabled(false);

        /* Validate cert chain, throws CertPathValidatorException on error */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);

        try {
            cpv.validate(path, params);
            fail("Expected out of order cert chain to fail");

        } catch (CertPathValidatorException e) {
            /* expected */
        }
    }

    @Test
    public void testSingleCertValidateECC()
        throws FileNotFoundException, KeyStoreException, IOException,
               NoSuchAlgorithmException, CertificateException,
               InvalidAlgorithmParameterException, CertPathValidatorException,
               NoSuchProviderException, Exception {

        KeyStore store = null;
        CertificateFactory certFactory = null;
        InputStream fis = null;
        Certificate serverCert = null;
        List<Certificate> certList = new ArrayList<>();
        X509Certificate caCert = null;
        PublicKey certPubKey = null;

        /* Use example KeyStore that verifies server-ecc.der */
        store = createKeyStoreFromFile(jksCaServerECC256, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        certFactory = CertificateFactory.getInstance("X.509");

        /* Create X509Certificate from CA cert for TrustAnchor result compare */
        fis = new FileInputStream(caEccCertDer);
        caCert = (X509Certificate)certFactory.generateCertificate(fis);
        fis.close();

        /* Import server-ecc.der into Certificate object */
        fis = new FileInputStream(serverEccDer);
        serverCert = certFactory.generateCertificate(fis);
        certPubKey = serverCert.getPublicKey(); /* for comparison later */
        certList.add(serverCert);
        fis.close();

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);

        /* Disable revocation, fails with SUN. Missing CRL in cert? */
        params.setRevocationEnabled(false);

        /* Validate cert chain, throws CertPathValidatorException on error */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);
        CertPathValidatorResult result = cpv.validate(path, params);

        checkPKIXCertPathValidatorResult(result, caCert, certPubKey);
    }

    @Test
    public void testSingleCertValidateECCFailure()
        throws FileNotFoundException, KeyStoreException, IOException,
               NoSuchAlgorithmException, CertificateException,
               InvalidAlgorithmParameterException, CertPathValidatorException,
               NoSuchProviderException, Exception {

        KeyStore store = null;
        CertificateFactory certFactory = null;
        InputStream fis = null;
        Certificate clientCert = null;
        List<Certificate> certList = new ArrayList<>();

        /* Use example KeyStore that verifies server-ecc.der */
        store = createKeyStoreFromFile(jksCaServerECC256, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        /* Import client-ecc-cert.der into Certificate object */
        certFactory = CertificateFactory.getInstance("X.509");
        fis = new FileInputStream(clientEccCertDer);
        clientCert = certFactory.generateCertificate(fis);
        certList.add(clientCert);
        fis.close();

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);

        /* Disable revocation, fails with SUN. Missing CRL in cert? */
        params.setRevocationEnabled(false);

        /* Validate cert chain, throws CertPathValidatorException on error */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);

        try {
            cpv.validate(path, params);
            fail("CertPathValidator.validate() should fail when mismatched " +
                 "cert and TrustAnchors");
        } catch (CertPathValidatorException e) {
            /* expected */
        }
    }

    /**
     * Test validate succeeds on a certificate chain with two intermediate
     * CAs in between peer and root.
     *
     * Chain (ECC-based):
     *     Root CA (ca-ecc-cert.der)
     *         Intermediate CA 1 (ca-int-ecc-cert.der)
     *             Intermediate CA 1 (ca-int2-ecc-cert.der)
     *                 Peer (server-ecc.der)
     */
    @Test
    public void testCertChainValidateECC()
        throws FileNotFoundException, KeyStoreException, IOException,
               NoSuchAlgorithmException, CertificateException,
               InvalidAlgorithmParameterException, CertPathValidatorException,
               NoSuchProviderException, Exception {

        KeyStore store = null;
        CertificateFactory certFactory = null;
        InputStream fis = null;
        Certificate cert = null;
        List<Certificate> certList = new ArrayList<>();
        X509Certificate caCert = null;
        PublicKey certPubKey = null;

        /* Use example KeyStore that verifies server-ecc.der */
        store = createKeyStoreFromFile(jksCaServerECC256, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        /* Build cert chain, going from peer to last intermediate */
        certFactory = CertificateFactory.getInstance("X.509");

        /* Create X509Certificate from CA cert for TrustAnchor result compare */
        fis = new FileInputStream(caEccCertDer);
        caCert = (X509Certificate)certFactory.generateCertificate(fis);
        fis.close();

        /* Server/peer cert */
        fis = new FileInputStream(intEccServerCertDer);
        cert = certFactory.generateCertificate(fis);
        certPubKey = cert.getPublicKey(); /* for comparison later */
        certList.add(cert);
        fis.close();

        /* Intermediate CA 2 */
        fis = new FileInputStream(intEccInt2CertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        /* Intermediate CA 1 */
        fis = new FileInputStream(intEccInt1CertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);

        /* Disable revocation, fails with SUN. Missing CRL in cert? */
        params.setRevocationEnabled(false);

        /* Validate cert chain, throws CertPathValidatorException on error */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);
        CertPathValidatorResult result = cpv.validate(path, params);

        checkPKIXCertPathValidatorResult(result, caCert, certPubKey);
    }

    /**
     * Test validate succeeds on a certificate chain with two intermediate
     * CAs in between peer and root.
     *
     * Correct Chain (ECC-based):
     *     Root CA (ca-ecc-cert.der)
     *         Intermediate CA 1 (ca-int-ecc-cert.der)
     *             Intermediate CA 2 (ca-int2-ecc-cert.der)
     *                 Peer (server-ecc.der)
     * Out of Order Chain (ECC-based) - invalid:
     *     Root CA (ca-ecc-cert.der)
     *         Intermediate CA 2 (ca-int2-ecc-cert.der)
     *             Intermediate CA 1 (ca-int-ecc-cert.der)
     *                 Peer (server-ecc.der)
     */
    @Test
    public void testCertChainValidateECCFailureOutOfOrder()
        throws FileNotFoundException, KeyStoreException, IOException,
               NoSuchAlgorithmException, CertificateException,
               InvalidAlgorithmParameterException, CertPathValidatorException,
               NoSuchProviderException, Exception {

        KeyStore store = null;
        CertificateFactory certFactory = null;
        InputStream fis = null;
        Certificate cert = null;
        List<Certificate> certList = new ArrayList<>();


        /* Use example KeyStore that verifies server-ecc.der */
        store = createKeyStoreFromFile(jksCaServerECC256, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        /* Build cert chain, going from peer to last intermediate */
        certFactory = CertificateFactory.getInstance("X.509");

        /* Server/peer cert */
        fis = new FileInputStream(intEccServerCertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        /* Intermediate CA 1 (out of order, should be last) */
        fis = new FileInputStream(intEccInt1CertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        /* Intermediate CA 2 (out of order, should be middle) */
        fis = new FileInputStream(intEccInt2CertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);

        /* Disable revocation, fails with SUN. Missing CRL in cert? */
        params.setRevocationEnabled(false);

        /* Validate cert chain, throws CertPathValidatorException on error */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);

        try {
            cpv.validate(path, params);
            fail("Expected out of order cert chain to fail");

        } catch (CertPathValidatorException e) {
            /* expected */
        }
    }

    /**
     * Test that date override works with valid historical date.
     * Uses RSA cert chain and sets validation date to a time when the
     * certificates were valid.
     */
    @Test
    public void testDateOverrideWithValidHistoricalDate() throws Exception {

        CertificateFactory certFactory = null;
        FileInputStream fis = null;
        Certificate cert = null;
        List<Certificate> certList = null;
        KeyStore store = null;

        /* Use example KeyStore that verifies server-cert.der */
        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        /* Build cert chain */
        certFactory = CertificateFactory.getInstance("X.509");
        certList = new ArrayList<Certificate>();

        /* Server/peer cert */
        fis = new FileInputStream(serverCertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        X509Certificate x509Cert = (X509Certificate)cert;
        Date notBefore = x509Cert.getNotBefore();
        Date notAfter = x509Cert.getNotAfter();

        /* Create date that is within cert validity period */
        Calendar cal = Calendar.getInstance();
        cal.setTime(notBefore);
        cal.add(Calendar.DAY_OF_MONTH, 30);
        Date validDate = cal.getTime();

        /* Ensure our test date is within validity */
        if (validDate.before(notBefore) || validDate.after(notAfter)) {
            throw new Exception(
                "Test setup error: validDate not within cert validity");
        }

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);
        params.setRevocationEnabled(false);

        /* Set override date to valid historical date */
        params.setDate(validDate);

        /* Validate cert chain, should succeed with date override */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv =
            CertPathValidator.getInstance("PKIX", provider);

        CertPathValidatorResult result = cpv.validate(path, params);
        assertNotNull("CertPathValidatorResult should not be null", result);
    }

    /**
     * Test that date override rejects cert when date is before notBefore.
     */
    @Test
    public void testDateOverrideRejectsDateBeforeNotBefore()
        throws Exception {

        CertificateFactory certFactory = null;
        FileInputStream fis = null;
        Certificate cert = null;
        List<Certificate> certList = null;
        KeyStore store = null;

        /* Use example KeyStore that verifies server-cert.der */
        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        /* Build cert chain */
        certFactory = CertificateFactory.getInstance("X.509");
        certList = new ArrayList<Certificate>();

        /* Server/peer cert */
        fis = new FileInputStream(serverCertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        X509Certificate x509Cert = (X509Certificate)cert;
        Date notBefore = x509Cert.getNotBefore();

        /* Create date that is before cert notBefore */
        Calendar cal = Calendar.getInstance();
        cal.setTime(notBefore);
        cal.add(Calendar.DAY_OF_MONTH, -30);
        Date tooEarlyDate = cal.getTime();

        /* Ensure our test date is before notBefore */
        if (!tooEarlyDate.before(notBefore)) {
            throw new Exception(
                "Test setup error: tooEarlyDate not before notBefore");
        }

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);
        params.setRevocationEnabled(false);

        /* Set override date to date before cert is valid */
        params.setDate(tooEarlyDate);

        /* Validate cert chain, should fail */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv =
            CertPathValidator.getInstance("PKIX", provider);

        try {
            cpv.validate(path, params);
            fail("Expected validation to fail with date before notBefore");
        } catch (CertPathValidatorException e) {
            /* Expected - date is before certificate validity */
        }
    }

    /**
     * Test that date override rejects cert when date is after notAfter.
     */
    @Test
    public void testDateOverrideRejectsDateAfterNotAfter()
        throws Exception {

        CertificateFactory certFactory = null;
        FileInputStream fis = null;
        Certificate cert = null;
        List<Certificate> certList = null;
        KeyStore store = null;

        /* Use example KeyStore that verifies server-cert.der */
        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        /* Build cert chain */
        certFactory = CertificateFactory.getInstance("X.509");
        certList = new ArrayList<Certificate>();

        /* Server/peer cert */
        fis = new FileInputStream(serverCertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        X509Certificate x509Cert = (X509Certificate)cert;
        Date notAfter = x509Cert.getNotAfter();

        /* Create date that is after cert notAfter */
        Calendar cal = Calendar.getInstance();
        cal.setTime(notAfter);
        cal.add(Calendar.DAY_OF_MONTH, 30);
        Date tooLateDate = cal.getTime();

        /* Ensure our test date is after notAfter */
        if (!tooLateDate.after(notAfter)) {
            throw new Exception(
                "Test setup error: tooLateDate not after notAfter");
        }

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);
        params.setRevocationEnabled(false);

        /* Set override date to date after cert expired */
        params.setDate(tooLateDate);

        /* Validate cert chain, should fail */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv =
            CertPathValidator.getInstance("PKIX", provider);

        try {
            cpv.validate(path, params);
            fail("Expected validation to fail with date after notAfter");
        } catch (CertPathValidatorException e) {
            /* Expected - date is after certificate expiration */
        }
    }

    /**
     * Test date override with ECC certificate chain.
     */
    @Test
    public void testDateOverrideWithECCCerts()
        throws Exception {

        CertificateFactory certFactory = null;
        FileInputStream fis = null;
        Certificate cert = null;
        List<Certificate> certList = null;
        KeyStore store = null;

        /* Use example KeyStore that verifies server-ecc.der */
        store = createKeyStoreFromFile(jksCaServerECC256, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        /* Build cert chain */
        certFactory = CertificateFactory.getInstance("X.509");
        certList = new ArrayList<Certificate>();

        /* Server/peer cert */
        fis = new FileInputStream(serverEccDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        X509Certificate x509Cert = (X509Certificate)cert;
        Date notBefore = x509Cert.getNotBefore();
        Date notAfter = x509Cert.getNotAfter();

        /* Create date that is within cert validity period */
        Calendar cal = Calendar.getInstance();
        cal.setTime(notBefore);
        cal.add(Calendar.DAY_OF_MONTH, 30);
        Date validDate = cal.getTime();

        /* Ensure our test date is within validity */
        if (validDate.before(notBefore) || validDate.after(notAfter)) {
            throw new Exception(
                "Test setup error: validDate not within cert validity");
        }

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);
        params.setRevocationEnabled(false);

        /* Set override date to valid historical date */
        params.setDate(validDate);

        /* Validate cert chain, should succeed with date override */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv =
            CertPathValidator.getInstance("PKIX", provider);

        CertPathValidatorResult result = cpv.validate(path, params);
        assertNotNull(
            "CertPathValidatorResult should not be null with ECC certs",
            result);
    }

    /**
     * Test date override with intermediate certificate chain.
     * Ensures date override applies to all certs in chain.
     */
    @Test
    public void testDateOverrideWithIntermediateCerts()
        throws Exception {

        CertificateFactory certFactory = null;
        FileInputStream fis = null;
        Certificate cert = null;
        List<Certificate> certList = null;
        KeyStore store = null;

        /* Use example KeyStore that verifies intermediate chain */
        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        /* Build cert chain with intermediates */
        certFactory = CertificateFactory.getInstance("X.509");
        certList = new ArrayList<Certificate>();

        /* Server/peer cert */
        fis = new FileInputStream(intRsaServerCertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        /* Get validity dates from server cert */
        X509Certificate x509Cert = (X509Certificate)cert;
        Date notBefore = x509Cert.getNotBefore();
        Date notAfter = x509Cert.getNotAfter();

        /* Intermediate CA 2 */
        fis = new FileInputStream(intRsaInt2CertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        /* Intermediate CA 1 */
        fis = new FileInputStream(intRsaInt1CertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        /* Create date that is within cert validity period */
        Calendar cal = Calendar.getInstance();
        cal.setTime(notBefore);
        cal.add(Calendar.DAY_OF_MONTH, 30);
        Date validDate = cal.getTime();

        /* Ensure our test date is within validity */
        if (validDate.before(notBefore) || validDate.after(notAfter)) {
            throw new Exception(
                "Test setup error: validDate not within cert validity");
        }

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);
        params.setRevocationEnabled(false);

        /* Set override date */
        params.setDate(validDate);

        /* Validate cert chain with intermediates */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv =
            CertPathValidator.getInstance("PKIX", provider);

        CertPathValidatorResult result = cpv.validate(path, params);
        assertNotNull(
            "CertPathValidatorResult should not be null with " +
            "intermediate certs", result);
    }

    /**
     * Test that validation without date override still works normally.
     * This ensures our implementation doesn't break existing behavior.
     */
    @Test
    public void testValidationWithoutDateOverride()
        throws Exception {

        CertificateFactory certFactory = null;
        FileInputStream fis = null;
        Certificate cert = null;
        List<Certificate> certList = null;
        KeyStore store = null;

        /* Use example KeyStore that verifies server-cert.der */
        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        /* Build cert chain */
        certFactory = CertificateFactory.getInstance("X.509");
        certList = new ArrayList<Certificate>();

        /* Server/peer cert */
        fis = new FileInputStream(serverCertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);
        params.setRevocationEnabled(false);

        /* Do not set override date - should use current system time */

        /* Validate cert chain */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv =
            CertPathValidator.getInstance("PKIX", provider);

        CertPathValidatorResult result = cpv.validate(path, params);
        /* If certs are currently valid, this succeeds */
        assertNotNull(
            "CertPathValidatorResult should not be null", result);
    }

    /**
     * Test that findTrustAnchor() uses date override when searching for
     * matching trust anchor.
     */
    @Test
    public void testFindTrustAnchorWithDateOverride() throws Exception {

        CertificateFactory certFactory = null;
        FileInputStream fis = null;
        Certificate cert = null;
        List<Certificate> certList = null;
        KeyStore store = null;

        /* Use example KeyStore that verifies server-cert.der */
        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        /* Build cert chain */
        certFactory = CertificateFactory.getInstance("X.509");
        certList = new ArrayList<Certificate>();

        /* Server/peer cert */
        fis = new FileInputStream(serverCertDer);
        cert = certFactory.generateCertificate(fis);
        certList.add(cert);
        fis.close();

        X509Certificate x509Cert = (X509Certificate)cert;
        Date notBefore = x509Cert.getNotBefore();
        Date notAfter = x509Cert.getNotAfter();

        /* Create date that is within cert validity period */
        Calendar cal = Calendar.getInstance();
        cal.setTime(notBefore);
        cal.add(Calendar.DAY_OF_MONTH, 30);
        Date validDate = cal.getTime();

        /* Ensure our test date is within validity */
        if (validDate.before(notBefore) || validDate.after(notAfter)) {
            throw new Exception(
                "Test setup error: validDate not within cert validity");
        }

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);
        params.setRevocationEnabled(false);

        /* Set override date - this tests that findTrustAnchor() respects it */
        params.setDate(validDate);

        /* Validate cert chain */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv =
            CertPathValidator.getInstance("PKIX", provider);

        CertPathValidatorResult result = cpv.validate(path, params);
        assertNotNull("CertPathValidatorResult should not be null", result);

        /* Verify we got a non-null trust anchor (regression test) */
        assertTrue("Result should be PKIXCertPathValidatorResult",
            result instanceof PKIXCertPathValidatorResult);
        PKIXCertPathValidatorResult pkixResult =
            (PKIXCertPathValidatorResult)result;
        assertNotNull("TrustAnchor must not be null (findTrustAnchor " +
            "must use date override)", pkixResult.getTrustAnchor());
    }

    @Test
    public void testAlgorithmConstraintsRejectsSHA256() throws Exception {

        String origProperty = null;
        CertificateFactory cf = null;
        X509Certificate caCert = null;
        X509Certificate clientCert = null;
        TrustAnchor anchor = null;
        Set<TrustAnchor> anchors = null;
        PKIXParameters params = null;
        CertPath path = null;
        CertPathValidator validator = null;
        FileInputStream fis = null;

        /* Save original security property value */
        origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Load wolfSSL CA certificate (uses SHA256withRSA) */
            cf = CertificateFactory.getInstance("X.509");
            fis = new FileInputStream(caCertDer);
            caCert = (X509Certificate)cf.generateCertificate(fis);
            fis.close();

            /* Load wolfSSL client certificate (uses SHA256withRSA) */
            fis = new FileInputStream(clientCertDer);
            clientCert = (X509Certificate)cf.generateCertificate(fis);
            fis.close();

            /* Set SHA256 as disabled algorithm to test constraint checking */
            Security.setProperty("jdk.certpath.disabledAlgorithms", "SHA256");

            /* Setup trust anchor with CA cert */
            anchor = new TrustAnchor(caCert, null);
            anchors = new HashSet<TrustAnchor>();
            anchors.add(anchor);

            params = new PKIXParameters(anchors);
            params.setRevocationEnabled(false);

            /* Create CertPath with client cert */
            List<Certificate> certList = new ArrayList<Certificate>();
            certList.add(clientCert);
            path = cf.generateCertPath(certList);

            /* Validate - should fail with ALGORITHM_CONSTRAINED since
             * SHA256 is disabled */
            validator = CertPathValidator.getInstance("PKIX", "wolfJCE");

            try {
                validator.validate(path, params);
                fail("Expected CertPathValidatorException for SHA256 " +
                     "disabled algorithm");
            } catch (CertPathValidatorException cpve) {
                /* Expected exception, verify reason is ALGORITHM_CONSTRAINED */
                assertEquals("Expected BasicReason.ALGORITHM_CONSTRAINED",
                    BasicReason.ALGORITHM_CONSTRAINED, cpve.getReason());
            }

        } finally {
            /* Close any open file streams */
            if (fis != null) {
                try {
                    fis.close();
                } catch (IOException e) {
                    /* Ignore close errors */
                }
            }

            /* Restore original security property */
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            }
            else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    /* SHA1withRSA test chain (RSA 2048) for usage-qualifier constraint
     * testing. CA is self-signed, EE is signed by the CA, both with
     * SHA1withRSA. Valid 2026-07-15 through 2036-07-12. */
    private static final String sha1TestCaPem =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIDTTCCAjWgAwIBAgIUZNwK3fw2T2OWCzdXOvIWGg1JhKUwDQYJKoZIhvcNAQEF\n" +
        "BQAwNjEVMBMGA1UECgwMd29sZlNTTCBUZXN0MR0wGwYDVQQDDBR3b2xmSkNFIFNI\n" +
        "QTEgVGVzdCBDQTAeFw0yNjA3MTUxOTQ1NDhaFw0zNjA3MTIxOTQ1NDhaMDYxFTAT\n" +
        "BgNVBAoMDHdvbGZTU0wgVGVzdDEdMBsGA1UEAwwUd29sZkpDRSBTSEExIFRlc3Qg\n" +
        "Q0EwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCbJGY3iHyVrp/qRzGa\n" +
        "Vaaw/zJOXccpcRipgarox6Y8n/c/3JXQxRf/CbJF9aRNdeZXCdFEx+rjk42ANkgt\n" +
        "gYW92QxYox3/kwKK9p8z0Sx+NQ6frV2CQrRcCnqrf9q2AR7lmMmIY0KbzHw/ONQ9\n" +
        "GmsQwurafvqVKJawcm+aMoR81wTk2pOqosZizyGWfasMWh3IMj2i2/9QwskA3VV9\n" +
        "x+6nTx2ro9/pb8qO7QF8bw4IaYdqGPv1QuaHAyjhIgkZnBqb57nLi/TxN7R5tHhm\n" +
        "rN8iPSfRUlHvcpjEuPXSmOPVtlPWj0BTPzPHAHGjyq3w0sLjb32Tfq0jHa2AxI2e\n" +
        "LQe9AgMBAAGjUzBRMB0GA1UdDgQWBBQo/AVZlIKOq/krmTg2gTNd7797ezAfBgNV\n" +
        "HSMEGDAWgBQo/AVZlIKOq/krmTg2gTNd7797ezAPBgNVHRMBAf8EBTADAQH/MA0G\n" +
        "CSqGSIb3DQEBBQUAA4IBAQAbH5ciuh+DKqFk8p6QkJDLnnNKJbiU2UKAaZA4TwLQ\n" +
        "uLdHtjKK2VBK9LFVnJ+bULKEc2ceGATssQ/N6QjpOIQEMdAqGvzRhLZv6kAqqe8M\n" +
        "2i1IFwYZX7Y3Ol1gn7vhzuS76AuHc4W/vrrmQQApGB6SioLP8f0HRD0erGmpVzvu\n" +
        "dS1P3so8BLUGcZtCJIJBk/jin1c7POlsvUwn1wrGC1gXutqvKlKYaC+siJcozJlk\n" +
        "4tFUUwgopN7CPlQYM6RHY+DWriW6rmEQp+ABUAbw6kLDtBs4h1CWBjeJklYEObH7\n" +
        "nH5HCzZCPTjKQ8qvQNiW4xl4ZxfjItY0Ij3AvIZIZ1ug\n" +
        "-----END CERTIFICATE-----\n";

    private static final String sha1TestEePem =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIDPDCCAiSgAwIBAgIUGqf56ThWW7atVoAWjObdEdvf0pYwDQYJKoZIhvcNAQEF\n" +
        "BQAwNjEVMBMGA1UECgwMd29sZlNTTCBUZXN0MR0wGwYDVQQDDBR3b2xmSkNFIFNI\n" +
        "QTEgVGVzdCBDQTAeFw0yNjA3MTUxOTQ1NDhaFw0zNjA3MTIxOTQ1NDhaMDYxFTAT\n" +
        "BgNVBAoMDHdvbGZTU0wgVGVzdDEdMBsGA1UEAwwUd29sZkpDRSBTSEExIFRlc3Qg\n" +
        "RUUwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCHSuxiOy8OE0UaTEHL\n" +
        "EmpiXS2qGsGFhNhzfz9CgnmTs8rWWM4zexxoOjtM2n7+Y8oLnqIPNeMtqNaG4fm+\n" +
        "bzggPkUsTL3OFETCyZyEat1t5YGJ/zufBVeF4I9xUDiqXLHK/g43uf4l2Jy4hulf\n" +
        "gQImauE7a3hdNRKLFtcIgRX17nQrVsUrZ9yPalwaBtXq8HLApph+KNjqWf2k/k35\n" +
        "IGg+zfIqogvy73492/btevCXeeW0a/lt0DJJ+9aOw8RWri0y14A+B+eA467JWWHo\n" +
        "zwFjux5xPuxHnnPxf9/3QCmdel3O7aqcWywM7gAIDqv0uQ1gaBZkSZDMsv8VRq+W\n" +
        "/fPbAgMBAAGjQjBAMB0GA1UdDgQWBBTZhVCfOJkNWRyZ8dnXV7Q4GnKUmDAfBgNV\n" +
        "HSMEGDAWgBQo/AVZlIKOq/krmTg2gTNd7797ezANBgkqhkiG9w0BAQUFAAOCAQEA\n" +
        "iDgnhsDpvkMeAMjreTq8Cnm9PMBfULAlxoOgzcSrecgi6ZLsROGiK97hX34mUaX3\n" +
        "jatTDOpSRpPHeWxGOgKytXhmsHxkXeaZbn2AG3aWsWEZ9MjGVtmo2v8gL/64O3Tq\n" +
        "sDZgZlENw0X05iGhOebSZwWHAXblieTqI30w69nJcChTit8F6nyvbatiykPknnGW\n" +
        "/EVlicBy0C2rGyGB0lt4KCcTKdmvRe0FjhqTCHeZ5aR+Glt6bMJVH2qXWL37AZ7B\n" +
        "wV3u7i1H44KXIxliMXOWEgV+fUmBjLAB+1rgLF19wmlPhMujwCgE/tLJMGM+gHO/\n" +
        "MRwbWhzWQ3ULF/oy96RYpA==\n" +
        "-----END CERTIFICATE-----\n";

    /**
     * Usage-qualified SHA1 entries in jdk.certpath.disabledAlgorithms
     * (JDK factory default form) must not reject a SHA1-signed chain during
     * CertPath validation. A bare SHA1 entry must still reject it.
     */
    @Test
    public void testUsageQualifiedSHA1AllowedForCertPath() throws Exception {

        String origProperty = null;
        CertificateFactory cf = null;
        X509Certificate caCert = null;
        X509Certificate eeCert = null;
        Set<TrustAnchor> anchors = null;
        PKIXParameters params = null;
        CertPath path = null;
        CertPathValidator validator = null;

        /* Save original security property value */
        origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            cf = CertificateFactory.getInstance("X.509");
            caCert = (X509Certificate)cf.generateCertificate(
                new ByteArrayInputStream(sha1TestCaPem.getBytes()));
            eeCert = (X509Certificate)cf.generateCertificate(
                new ByteArrayInputStream(sha1TestEePem.getBytes()));

            anchors = new HashSet<TrustAnchor>();
            anchors.add(new TrustAnchor(caCert, null));

            params = new PKIXParameters(anchors);
            params.setRevocationEnabled(false);

            /* Fixed date inside the chain validity window (2027-01-01
             * UTC), keeps the test independent of wall clock and timezone */
            params.setDate(new Date(1798761600000L));

            List<Certificate> certList = new ArrayList<Certificate>();
            certList.add(eeCert);
            path = cf.generateCertPath(certList);

            validator = CertPathValidator.getInstance("PKIX", "wolfJCE");

            /* JDK factory default form: SHA1 disabled only for TLS server
             * chains anchored to a JDK-shipped CA and for signed JARs,
             * neither of which applies here. Validation must succeed. */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "MD2, MD5, SHA1 jdkCA & usage TLSServer, " +
                "RSA keySize < 1024, DSA keySize < 1024, " +
                "EC keySize < 224, include jdk.disabled.namedCurves, " +
                "SHA1 usage SignedJAR & denyAfter 2019-01-01");

            assertNotNull("SHA1 chain should validate under usage-" +
                "qualified disabled entries",
                validator.validate(path, params));

            /* A bare SHA1 entry must still reject the chain */
            Security.setProperty("jdk.certpath.disabledAlgorithms", "SHA1");

            try {
                validator.validate(path, params);
                fail("Expected CertPathValidatorException for bare " +
                     "SHA1 disabled algorithm");
            } catch (CertPathValidatorException cpve) {
                assertEquals("Expected BasicReason.ALGORITHM_CONSTRAINED",
                    BasicReason.ALGORITHM_CONSTRAINED, cpve.getReason());
            }

        } finally {
            /* Restore original security property */
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            }
            else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testAlgorithmConstraintsRejectsRSA() throws Exception {

        String origProperty = null;
        CertificateFactory cf = null;
        X509Certificate caCert = null;
        X509Certificate clientCert = null;
        TrustAnchor anchor = null;
        Set<TrustAnchor> anchors = null;
        PKIXParameters params = null;
        CertPath path = null;
        CertPathValidator validator = null;
        FileInputStream fis = null;

        /* Save original security property value */
        origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Load wolfSSL CA certificate (uses RSA public key) */
            cf = CertificateFactory.getInstance("X.509");
            fis = new FileInputStream(caCertDer);
            caCert = (X509Certificate)cf.generateCertificate(fis);
            fis.close();

            /* Load wolfSSL client certificate (uses RSA public key) */
            fis = new FileInputStream(clientCertDer);
            clientCert = (X509Certificate)cf.generateCertificate(fis);
            fis.close();

            /* Set RSA as disabled algorithm to test public key constraint */
            Security.setProperty("jdk.certpath.disabledAlgorithms", "RSA");

            /* Setup trust anchor with CA cert */
            anchor = new TrustAnchor(caCert, null);
            anchors = new HashSet<TrustAnchor>();
            anchors.add(anchor);

            params = new PKIXParameters(anchors);
            params.setRevocationEnabled(false);

            /* Create CertPath with client cert */
            List<Certificate> certList = new ArrayList<Certificate>();
            certList.add(clientCert);
            path = cf.generateCertPath(certList);

            /* Validate - should fail with ALGORITHM_CONSTRAINED since
             * RSA is disabled */
            validator = CertPathValidator.getInstance("PKIX", "wolfJCE");

            try {
                validator.validate(path, params);
                fail("Expected CertPathValidatorException for RSA " +
                     "disabled algorithm");
            } catch (CertPathValidatorException cpve) {
                /* Expected exception, verify reason is ALGORITHM_CONSTRAINED */
                assertEquals("Expected BasicReason.ALGORITHM_CONSTRAINED",
                    BasicReason.ALGORITHM_CONSTRAINED, cpve.getReason());
            }

        } finally {
            /* Close any open file streams */
            if (fis != null) {
                try {
                    fis.close();
                } catch (IOException e) {
                    /* Ignore close errors */
                }
            }

            /* Restore original security property */
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            }
            else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testAlgorithmConstraintsRejectsSmallKeySize()
        throws Exception {

        String origProperty = null;
        CertificateFactory cf = null;
        X509Certificate caCert = null;
        X509Certificate clientCert = null;
        TrustAnchor anchor = null;
        Set<TrustAnchor> anchors = null;
        PKIXParameters params = null;
        CertPath path = null;
        CertPathValidator validator = null;
        FileInputStream fis = null;

        /* Save original security property value */
        origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Load wolfSSL CA certificate (uses 2048-bit RSA key) */
            cf = CertificateFactory.getInstance("X.509");
            fis = new FileInputStream(caCertDer);
            caCert = (X509Certificate)cf.generateCertificate(fis);
            fis.close();

            /* Load wolfSSL client certificate (uses 2048-bit RSA key) */
            fis = new FileInputStream(clientCertDer);
            clientCert = (X509Certificate)cf.generateCertificate(fis);
            fis.close();

            /* Set minimum RSA key size to 4096 bits, which will reject
             * our 2048-bit certificate */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize < 4096");

            /* Setup trust anchor with CA cert */
            anchor = new TrustAnchor(caCert, null);
            anchors = new HashSet<TrustAnchor>();
            anchors.add(anchor);

            params = new PKIXParameters(anchors);
            params.setRevocationEnabled(false);

            /* Create CertPath with client cert */
            List<Certificate> certList = new ArrayList<Certificate>();
            certList.add(clientCert);
            path = cf.generateCertPath(certList);

            /* Validate - should fail with ALGORITHM_CONSTRAINED since
             * key size is too small */
            validator = CertPathValidator.getInstance("PKIX", "wolfJCE");

            try {
                validator.validate(path, params);
                fail("Expected CertPathValidatorException for RSA key " +
                     "size constraint");
            } catch (CertPathValidatorException cpve) {
                /* Expected exception, verify reason is ALGORITHM_CONSTRAINED */
                assertEquals("Expected BasicReason.ALGORITHM_CONSTRAINED",
                    BasicReason.ALGORITHM_CONSTRAINED, cpve.getReason());
            }

        } finally {
            /* Close any open file streams */
            if (fis != null) {
                try {
                    fis.close();
                } catch (IOException e) {
                    /* Ignore close errors */
                }
            }

            /* Restore original security property */
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            }
            else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testAlgorithmConstraintsWithSHAVariant() throws Exception {

        String origProperty = null;
        CertificateFactory cf = null;
        X509Certificate caCert = null;
        X509Certificate clientCert = null;
        TrustAnchor anchor = null;
        Set<TrustAnchor> anchors = null;
        PKIXParameters params = null;
        CertPath path = null;
        CertPathValidator validator = null;
        FileInputStream fis = null;

        /* Save original security property value */
        origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Load wolfSSL CA certificate (uses SHA256withRSA) */
            cf = CertificateFactory.getInstance("X.509");
            fis = new FileInputStream(caCertDer);
            caCert = (X509Certificate)cf.generateCertificate(fis);
            fis.close();

            /* Load wolfSSL client certificate (uses SHA256withRSA) */
            fis = new FileInputStream(clientCertDer);
            clientCert = (X509Certificate)cf.generateCertificate(fis);
            fis.close();

            /* Set SHA-256 (hyphenated variant) as disabled algorithm.
             * Should still match SHA256withRSA signature algorithm due to
             * variant handling */
            Security.setProperty("jdk.certpath.disabledAlgorithms", "SHA-256");

            /* Setup trust anchor with CA cert */
            anchor = new TrustAnchor(caCert, null);
            anchors = new HashSet<TrustAnchor>();
            anchors.add(anchor);

            params = new PKIXParameters(anchors);
            params.setRevocationEnabled(false);

            /* Create CertPath with client cert */
            List<Certificate> certList = new ArrayList<Certificate>();
            certList.add(clientCert);
            path = cf.generateCertPath(certList);

            /* Validate - should fail with ALGORITHM_CONSTRAINED since
             * SHA-256 variant should match SHA256 in certificate */
            validator = CertPathValidator.getInstance("PKIX", "wolfJCE");

            try {
                validator.validate(path, params);
                fail("Expected CertPathValidatorException for SHA-256 " +
                     "disabled algorithm variant");
            } catch (CertPathValidatorException cpve) {
                /* Expected exception, verify reason is ALGORITHM_CONSTRAINED */
                assertEquals("Expected BasicReason.ALGORITHM_CONSTRAINED",
                    BasicReason.ALGORITHM_CONSTRAINED, cpve.getReason());
            }

        } finally {
            /* Close any open file streams */
            if (fis != null) {
                try {
                    fis.close();
                } catch (IOException e) {
                    /* Ignore close errors */
                }
            }

            /* Restore original security property */
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            }
            else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    /**
     * Test that revocation checking fails with UNDETERMINED_REVOCATION_STATUS
     * when revocation is enabled but no CRLs are available and no
     * PKIXRevocationChecker is registered for OCSP.
     */
    @Test
    public void testRevocationEnabledNoCRLsFailsWithUndeterminedStatus()
        throws FileNotFoundException, KeyStoreException, IOException,
               NoSuchAlgorithmException, CertificateException,
               InvalidAlgorithmParameterException, NoSuchProviderException,
               Exception {

        KeyStore store = null;
        CertificateFactory certFactory = null;
        InputStream fis = null;
        Certificate serverCert = null;
        List<Certificate> certList = new ArrayList<>();

        if (!WolfCrypt.CrlEnabled()) {
            /* Native CRL not enabled, skip test */
            System.out.println("CertPathValidator revocation status test " +
                "skipped, CRL not compiled in");
            return;
        }

        /* Use example KeyStore that verifies server-cert.der */
        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        certFactory = CertificateFactory.getInstance("X.509");

        /* Import server-cert.der into Certificate object */
        fis = new FileInputStream(serverCertDer);
        serverCert = certFactory.generateCertificate(fis);
        certList.add(serverCert);
        fis.close();

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);

        /* Enable revocation checking but DO NOT add any CRLs or
         * PKIXRevocationChecker. This should cause validation to fail
         * with UNDETERMINED_REVOCATION_STATUS. */
        params.setRevocationEnabled(true);
        params.setCertStores(null);

        /* Validate cert chain, should fail */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv =
            CertPathValidator.getInstance("PKIX", provider);

        try {
            cpv.validate(path, params);
            fail("Expected CertPathValidatorException with " +
                 "UNDETERMINED_REVOCATION_STATUS when revocation is enabled " +
                 "but no CRLs or OCSP checker is available");

        } catch (CertPathValidatorException e) {
            /* Expected - verify reason is UNDETERMINED_REVOCATION_STATUS */
            assertEquals("Expected BasicReason.UNDETERMINED_REVOCATION_STATUS",
                BasicReason.UNDETERMINED_REVOCATION_STATUS, e.getReason());
        }
    }

    /**
     * Test that revocation checking fails with UNDETERMINED_REVOCATION_STATUS
     * when revocation is enabled and CertStores exist but contain no CRLs.
     */
    @Test
    public void testRevocationEnabledEmptyCertStoreFailsWithUndeterminedStatus()
        throws FileNotFoundException, KeyStoreException, IOException,
               NoSuchAlgorithmException, CertificateException,
               InvalidAlgorithmParameterException, NoSuchProviderException,
               Exception {

        KeyStore store = null;
        CertificateFactory certFactory = null;
        InputStream fis = null;
        Certificate serverCert = null;
        List<Certificate> certList = new ArrayList<>();
        CertStore emptyCertStore = null;
        List<CertStore> certStores = null;

        if (!WolfCrypt.CrlEnabled()) {
            /* Native CRL not enabled, skip test */
            System.out.println("CertPathValidator revocation status test " +
                "skipped, CRL not compiled in");
            return;
        }

        /* Use example KeyStore that verifies server-cert.der */
        store = createKeyStoreFromFile(jksCaServerRSA2048, keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        certFactory = CertificateFactory.getInstance("X.509");

        /* Import server-cert.der into Certificate object */
        fis = new FileInputStream(serverCertDer);
        serverCert = certFactory.generateCertificate(fis);
        certList.add(serverCert);
        fis.close();

        /* Create PKIXParameters with trusted KeyStore */
        PKIXParameters params = new PKIXParameters(store);

        /* Enable revocation checking with empty CertStore (no CRLs).
         * This should cause validation to fail with
         * UNDETERMINED_REVOCATION_STATUS. */
        params.setRevocationEnabled(true);

        /* Create empty CertStore */
        Collection<CRL> emptyCrls = new HashSet<>();
        emptyCertStore = CertStore.getInstance("Collection",
            new CollectionCertStoreParameters(emptyCrls));
        certStores = new ArrayList<>();
        certStores.add(emptyCertStore);
        params.setCertStores(certStores);

        /* Validate cert chain, should fail */
        CertPath path = certFactory.generateCertPath(certList);
        CertPathValidator cpv =
            CertPathValidator.getInstance("PKIX", provider);

        try {
            cpv.validate(path, params);
            fail("Expected CertPathValidatorException with " +
                 "UNDETERMINED_REVOCATION_STATUS when revocation is enabled " +
                 "but CertStore contains no CRLs");

        } catch (CertPathValidatorException e) {
            /* Expected - verify reason is UNDETERMINED_REVOCATION_STATUS */
            assertEquals("Expected BasicReason.UNDETERMINED_REVOCATION_STATUS",
                BasicReason.UNDETERMINED_REVOCATION_STATUS, e.getReason());
        }
    }

    /**
     * PREFER_CRLS/NO_FALLBACK with revocation enabled and a CertStore that
     * holds no matching CRL must fail closed.
     */
    @Test
    public void testPreferCrlsNoFallbackEmptyCertStoreFailsClosed()
        throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println("CertPathValidator revocation status test " +
                "skipped, CRL not compiled in");
            return;
        }

        KeyStore store = createKeyStoreFromFile(jksCaServerRSA2048,
            keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        CertificateFactory certFactory =
            CertificateFactory.getInstance("X.509");
        CertPath path = singleServerCertPath(certFactory);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);

        PKIXRevocationChecker rc =
            (PKIXRevocationChecker) cpv.getRevocationChecker();
        rc.setOptions(EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS,
            PKIXRevocationChecker.Option.NO_FALLBACK));

        PKIXParameters params = new PKIXParameters(store);
        params.setRevocationEnabled(true);
        params.addCertPathChecker(rc);
        /* Non-empty store list holding no matching CRL */
        List<CertStore> certStores = new ArrayList<>();
        certStores.add(CertStore.getInstance("Collection",
            new CollectionCertStoreParameters(new HashSet<CRL>())));
        params.setCertStores(certStores);

        try {
            cpv.validate(path, params);
            fail("Expected UNDETERMINED_REVOCATION_STATUS");
        } catch (CertPathValidatorException e) {
            assertEquals(BasicReason.UNDETERMINED_REVOCATION_STATUS,
                e.getReason());
        }
    }

    /**
     * Same as above with SOFT_FAIL, validation must complete because the
     * missing-CRL path disables the native CRL check.
     */
    @Test
    public void testPreferCrlsNoFallbackEmptyCertStoreSoftFailPasses()
        throws Exception {

        if (!WolfCrypt.CrlEnabled()) {
            System.out.println("CertPathValidator revocation status test " +
                "skipped, CRL not compiled in");
            return;
        }

        KeyStore store = createKeyStoreFromFile(jksCaServerRSA2048,
            keyStorePass);
        if (store == null || store.size() != 1) {
            throw new Exception("Error creating KeyStore");
        }

        CertificateFactory certFactory =
            CertificateFactory.getInstance("X.509");
        CertPath path = singleServerCertPath(certFactory);
        CertPathValidator cpv = CertPathValidator.getInstance("PKIX", provider);

        PKIXRevocationChecker rc =
            (PKIXRevocationChecker) cpv.getRevocationChecker();
        rc.setOptions(EnumSet.of(PKIXRevocationChecker.Option.PREFER_CRLS,
            PKIXRevocationChecker.Option.NO_FALLBACK,
            PKIXRevocationChecker.Option.SOFT_FAIL));

        PKIXParameters params = new PKIXParameters(store);
        params.setRevocationEnabled(true);
        params.addCertPathChecker(rc);
        List<CertStore> certStores = new ArrayList<>();
        certStores.add(CertStore.getInstance("Collection",
            new CollectionCertStoreParameters(new HashSet<CRL>())));
        params.setCertStores(certStores);

        cpv.validate(path, params);
    }

    /**
     * Test that zero-length cert paths are valid per RFC 5280. This occurs
     * when CertPathBuilder determines the trust anchor itself is the target.
     */
    @Test
    public void testZeroLengthCertPath()
        throws CertificateException, NoSuchAlgorithmException,
               InvalidAlgorithmParameterException, CertPathValidatorException,
               NoSuchProviderException {

        FileInputStream fis = null;
        X509Certificate caCert = null;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        /* Use CA cert from examples as trust anchor */
        try {
            fis = new FileInputStream(caCertDer);
            caCert = (X509Certificate)cf.generateCertificate(fis);
            fis.close();
        } catch (Exception e) {
            fail("Failed to load CA cert: " + e.getMessage());
        }

        /* Create trust anchor from CA cert */
        TrustAnchor anchor = new TrustAnchor(caCert, null);
        Set<TrustAnchor> anchors = new HashSet<>();
        anchors.add(anchor);

        /* Create empty cert path (zero-length) */
        List<Certificate> emptyCertList = new ArrayList<>();
        CertPath emptyPath = cf.generateCertPath(emptyCertList);
        assertEquals(0, emptyPath.getCertificates().size());

        /* Create PKIXParameters with the trust anchor */
        PKIXParameters params = new PKIXParameters(anchors);
        params.setRevocationEnabled(false);

        /* Validate zero-length path - should succeed */
        CertPathValidator cpv =
            CertPathValidator.getInstance("PKIX", provider);
        PKIXCertPathValidatorResult result =
            (PKIXCertPathValidatorResult)cpv.validate(emptyPath, params);

        /* Verify result contains trust anchor and its public key */
        assertNotNull(result);
        assertNotNull(result.getTrustAnchor());
        assertEquals(anchor.getTrustedCert(),
            result.getTrustAnchor().getTrustedCert());
        assertNotNull(result.getPublicKey());
        assertEquals(caCert.getPublicKey(), result.getPublicKey());
    }

    /**
     * Test that zero-length cert path with TrustAnchor that has no
     * certificate throws CertPathValidatorException.
     */
    @Test
    public void testZeroLengthCertPathAnchorNoCertificate()
        throws CertificateException, NoSuchAlgorithmException,
               InvalidAlgorithmParameterException, NoSuchProviderException {

        CertificateFactory cf = CertificateFactory.getInstance("X.509");

        /* Create empty cert path (zero-length) */
        List<Certificate> emptyCertList = new ArrayList<>();
        CertPath emptyPath = cf.generateCertPath(emptyCertList);

        /* Load CA cert to get its name and public key */
        FileInputStream fis = null;
        X509Certificate caCert = null;
        try {
            fis = new FileInputStream(caCertDer);
            caCert = (X509Certificate)cf.generateCertificate(fis);
            fis.close();
        } catch (Exception e) {
            fail("Failed to load CA cert: " + e.getMessage());
        }

        /* Create TrustAnchor without certificate (using CA name and key).
         * This is valid for normal cert paths but not for zero-length
         * paths where we need to return the anchor's certificate. */
        TrustAnchor anchorWithoutCert = new TrustAnchor(
            caCert.getSubjectX500Principal(), caCert.getPublicKey(), null);
        Set<TrustAnchor> anchors = new HashSet<>();
        anchors.add(anchorWithoutCert);

        PKIXParameters params = new PKIXParameters(anchors);
        params.setRevocationEnabled(false);

        /* Validate zero-length path with anchor that has no cert */
        CertPathValidator cpv =
            CertPathValidator.getInstance("PKIX", provider);

        try {
            cpv.validate(emptyPath, params);
            fail("Expected CertPathValidatorException for zero-length " +
                 "path with TrustAnchor that has no certificate");
        } catch (CertPathValidatorException e) {
            assertTrue("Exception message should mention no certificate",
                e.getMessage().contains("no certificate"));
        }
    }

    /**
     * Test that trust anchor public key constraints are enforced when
     * validating a normal (non-empty) cert path.
     */
    @Test
    public void testTrustAnchorKeyConstraintsOnNormalPath()
        throws Exception {

        String origProperty = null;
        CertificateFactory cf = null;
        X509Certificate caCert = null;
        X509Certificate clientCert = null;
        TrustAnchor anchor = null;
        Set<TrustAnchor> anchors = null;
        PKIXParameters params = null;
        CertPath path = null;
        CertPathValidator validator = null;
        FileInputStream fis = null;

        /* Save original security property value */
        origProperty = Security.getProperty("jdk.certpath.disabledAlgorithms");

        try {
            /* Load wolfSSL CA cert (2048-bit RSA key) */
            cf = CertificateFactory.getInstance("X.509");
            fis = new FileInputStream(caCertDer);
            try {
                caCert = (X509Certificate)cf.generateCertificate(fis);
            } finally {
                fis.close();
            }

            /* Load wolfSSL client cert (2048-bit RSA key) */
            fis = new FileInputStream(clientCertDer);
            try {
                clientCert = (X509Certificate)cf.generateCertificate(fis);
            } finally {
                fis.close();
            }

            /* Set minimum RSA key size to 4096 bits. The client
             * cert (in the path) will fail first since it is
             * checked before the trust anchor. Use a constraint
             * that only affects key size to verify trust anchor
             * checking also works in normal path flow. */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize < 4096");

            /* Setup trust anchor with CA cert */
            anchor = new TrustAnchor(caCert, null);
            anchors = new HashSet<TrustAnchor>();
            anchors.add(anchor);

            params = new PKIXParameters(anchors);
            params.setRevocationEnabled(false);

            /* Create CertPath with client cert */
            List<Certificate> certList = new ArrayList<Certificate>();
            certList.add(clientCert);
            path = cf.generateCertPath(certList);

            /* Validate - should fail because key size is too
             * small (either path cert or trust anchor) */
            validator = CertPathValidator.getInstance("PKIX", "wolfJCE");

            try {
                validator.validate(path, params);
                fail("Expected CertPathValidatorException " +
                     "for RSA key size constraint");
            } catch (CertPathValidatorException cpve) {
                assertEquals(
                    "Expected ALGORITHM_CONSTRAINED",
                    BasicReason.ALGORITHM_CONSTRAINED, cpve.getReason());
            }

        } finally {
            /* Close any open file streams */
            if (fis != null) {
                try {
                    fis.close();
                } catch (IOException e) {
                    /* Ignore close errors */
                }
            }

            /* Restore original security property */
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            }
            else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    /**
     * Test that trust anchor public key constraints are enforced when
     * validating a zero-length cert path (trust anchor is the target
     * certificate).
     */
    @Test
    public void testTrustAnchorKeyConstraintsOnZeroLengthPath()
        throws Exception {

        String origProperty = null;
        CertificateFactory cf = null;
        X509Certificate caCert = null;
        TrustAnchor anchor = null;
        Set<TrustAnchor> anchors = null;
        PKIXParameters params = null;
        CertPath emptyPath = null;
        CertPathValidator validator = null;
        FileInputStream fis = null;

        /* Save original security property value */
        origProperty = Security.getProperty("jdk.certpath.disabledAlgorithms");

        try {
            /* Load CA cert (2048-bit RSA key) */
            cf = CertificateFactory.getInstance("X.509");
            fis = new FileInputStream(caCertDer);
            caCert = (X509Certificate)cf.generateCertificate(fis);
            fis.close();

            /* Set minimum RSA key size to 4096 bits */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize < 4096");

            /* Setup trust anchor with CA cert */
            anchor = new TrustAnchor(caCert, null);
            anchors = new HashSet<TrustAnchor>();
            anchors.add(anchor);

            params = new PKIXParameters(anchors);
            params.setRevocationEnabled(false);

            /* Create zero-length (empty) CertPath */
            emptyPath = cf.generateCertPath(new ArrayList<Certificate>());

            /* Validate - should fail because trust anchor
             * key size is too small */
            validator = CertPathValidator.getInstance("PKIX", "wolfJCE");

            try {
                validator.validate(emptyPath, params);
                fail("Expected CertPathValidatorException for trust anchor " +
                     "RSA key size constraint on zero-length path");
            } catch (CertPathValidatorException cpve) {
                assertEquals("Expected ALGORITHM_CONSTRAINED",
                    BasicReason.ALGORITHM_CONSTRAINED, cpve.getReason());
            }

        } finally {
            /* Close any open file streams */
            if (fis != null) {
                try {
                    fis.close();
                } catch (IOException e) {
                    /* Ignore close errors */
                }
            }

            /* Restore original security property */
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            }
            else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }
}


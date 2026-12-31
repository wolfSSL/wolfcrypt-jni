/* WolfCryptUtilsTest.java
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
import org.junit.Test;
import org.junit.rules.TestRule;
import org.junit.rules.TestWatcher;
import org.junit.runner.Description;
import org.junit.BeforeClass;
import org.junit.AfterClass;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.File;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.security.Security;
import java.util.Arrays;
import java.util.Locale;
import java.security.Key;
import java.security.Provider;
import java.security.KeyStore;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.spec.DHParameterSpec;
import com.wolfssl.provider.jce.WolfCryptProvider;
import com.wolfssl.provider.jce.WolfCryptUtil;
import com.wolfssl.provider.jce.WolfCryptECParameterSpec;
import com.wolfssl.wolfcrypt.Fips;
import com.wolfssl.wolfcrypt.FeatureDetect;
import com.wolfssl.wolfcrypt.test.TimedTestWatcher;
import com.wolfssl.wolfcrypt.test.Util;

/**
 * Test suite for WolfCryptUtils.convertKeyStoreToWKS method.
 *
 * Tests converting JKS KeyStore to WKS format and error handling.
 */
public class WolfCryptUtilTest {

    /* Common test password for test KeyStores */
    private static final char[] PASSWORD = "wolfsslpassword".toCharArray();
    private static final String WKS_PROVIDER = "wolfJCE";
    private static final String TEST_ALIAS = "server";
    private static final String TEST_JKS_PATH = "examples/certs/server.jks";
    private static final String TEST_P12_PATH = "examples/certs/client.p12";
    private static final String TEST_WKS_PATH = "examples/certs/server.wks";
    private static final char[] CACERTS_PASSWORD = "changeit".toCharArray();

    /* Original security property values */
    private static String origMapJksToWks = null;
    private static String origMapPkcs12ToWks = null;
    private static String origIterationCount = null;

    /* Minimum size for the large KeyStore fixtures, asserted so these
     * tests keep covering conversion of multi hundred kB KeyStores */
    private static final int LARGE_KEYSTORE_MIN_SIZE = 512 * 1024;

    /* Chain length and entry count for buildLargeKeyStore(). Chain stays
     * well under the WKS default max of 100 so a lower
     * wolfjce.wks.maxCertChainLength does not fail these tests early. */
    private static final int TEST_CHAIN_LENGTH = 50;
    private static final int TEST_ENTRY_COUNT = 10;

    @Rule(order = Integer.MIN_VALUE)
    public TestRule testWatcher = TimedTestWatcher.create();

    @BeforeClass
    public static void setUpClass() {

        System.out.println("JCE WolfCryptUtils Class");

        /* Register wolfJCE provider if not already done */
        Provider wolfJCE = Security.getProvider(WKS_PROVIDER);
        if (wolfJCE == null) {
            Security.insertProviderAt(new WolfCryptProvider(), 1);
        }

        /* Store original security property values */
        origMapJksToWks = Security.getProperty("wolfjce.mapJKStoWKS");
        origMapPkcs12ToWks = Security.getProperty("wolfjce.mapPKCS12toWKS");
        origIterationCount = Security.getProperty("wolfjce.wks.iterationCount");

        /* Make sure we set them to known values at the start */
        Security.setProperty("wolfjce.mapJKStoWKS", "false");
        Security.setProperty("wolfjce.mapPKCS12toWKS", "false");

        /* Set lower PBKDF2 iteration count for faster test execution.
         * Default 210,000 iterations makes conversion tests very slow. */
        Security.setProperty("wolfjce.wks.iterationCount", "10000");
    }

    @AfterClass
    public static void tearDownClass() {
        /* Restore original security property values */
        if (origMapJksToWks != null) {
            Security.setProperty("wolfjce.mapJKStoWKS", origMapJksToWks);
        } else {
            Security.setProperty("wolfjce.mapJKStoWKS", "false");
        }

        if (origMapPkcs12ToWks != null) {
            Security.setProperty("wolfjce.mapPKCS12toWKS", origMapPkcs12ToWks);
        } else {
            Security.setProperty("wolfjce.mapPKCS12toWKS", "false");
        }

        if (origIterationCount != null) {
            Security.setProperty("wolfjce.wks.iterationCount",
                origIterationCount);
        } else {
            Security.setProperty("wolfjce.wks.iterationCount", "");
        }
    }

    /**
     * Helper method to skip test if required test file doesn't exist.
     * Test certificate files are not available on Android.
     * @param path Path to test file
     */
    private void assumeTestFileExists(String path) {
        File file = new File(path);
        Assume.assumeTrue("Test file not available: " + path, file.exists());
    }

    /**
     * Helper method to load a KeyStore file into a byte array
     * @param path Path to the KeyStore file
     * @return byte array containing the KeyStore data
     * @throws Exception if file cannot be read
     */
    private static synchronized byte[] loadKeyStoreBytes(String path)
        throws Exception {

        int bytesRead;
        byte[] buffer = new byte[1024];
        FileInputStream fis = new FileInputStream(path);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();

        try {
            while ((bytesRead = fis.read(buffer)) != -1) {
                baos.write(buffer, 0, bytesRead);
            }
        } finally {
            fis.close();
        }

        return baos.toByteArray();
    }

    /**
     * Helper method to load a KeyStore file into a ByteArrayInputStream
     * @param path Path to the KeyStore file
     * @return ByteArrayInputStream containing the KeyStore data
     * @throws Exception if file cannot be read
     */
    private static synchronized ByteArrayInputStream loadKeyStoreFile(
        String path) throws Exception {

        return new ByteArrayInputStream(loadKeyStoreBytes(path));
    }

    /**
     * Helper method to build a large KeyStore from repeated server.jks
     * entries, at least LARGE_KEYSTORE_MIN_SIZE bytes when stored.
     *
     * @param type KeyStore type to create ("JKS" or "WKS")
     * @return byte array holding the stored KeyStore
     * @throws Exception on error building KeyStore
     */
    private static byte[] buildLargeKeyStore(String type) throws Exception {

        KeyStore src = KeyStore.getInstance("JKS");
        FileInputStream fis = new FileInputStream(TEST_JKS_PATH);
        try {
            src.load(fis, PASSWORD);
        } finally {
            fis.close();
        }

        Key key = src.getKey(TEST_ALIAS, PASSWORD);
        Certificate[] chain = src.getCertificateChain(TEST_ALIAS);

        Certificate[] bigChain = new Certificate[TEST_CHAIN_LENGTH];
        for (int i = 0; i < bigChain.length; i++) {
            bigChain[i] = chain[i % chain.length];
        }

        KeyStore big;
        if (type.equals("WKS")) {
            big = KeyStore.getInstance("WKS", WKS_PROVIDER);
        } else {
            big = KeyStore.getInstance(type);
        }
        big.load(null, PASSWORD);
        for (int i = 0; i < TEST_ENTRY_COUNT; i++) {
            big.setKeyEntry(TEST_ALIAS + i, key, PASSWORD, bigChain);
        }

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        big.store(baos, PASSWORD);
        return baos.toByteArray();
    }

    /**
     * Helper method to find the Java cacerts file
     * @return Path to cacerts file if found, null otherwise
     */
    private static String findCacertsFile() {
        String javaHome = System.getProperty("java.home");
        if (javaHome == null) {
            return null;
        }

        /* Common locations for cacerts file */
        String[] possiblePaths = {
            /* Standard locations */
            javaHome + "/lib/security/cacerts",
            javaHome + "/jre/lib/security/cacerts",
            /* Android locations */
            javaHome + "/etc/security/cacerts",
            /* Windows specific */
            javaHome + "\\lib\\security\\cacerts",
            javaHome + "\\jre\\lib\\security\\cacerts"
        };

        for (String path : possiblePaths) {
            File file = new File(path);
            if (file.exists() && file.isFile()) {
                return path;
            }
        }

        return null;
    }

    /**
     * Test with null input stream (should throw an exception)
     */
    @Test
    public void testNullInputStream() {
        try {
            WolfCryptUtil.convertKeyStoreToWKS(null, PASSWORD, PASSWORD, true);
            fail("Should have thrown an exception for null input stream");
        } catch (IllegalArgumentException e) {
            /* Expected exception */
            assertTrue("Exception message should indicate null input stream",
                e.getMessage().contains("null"));
        } catch (Exception e) {
            fail("Unexpected exception type: " + e.getClass().getName());
        }
    }

    /**
     * Test with null password (should throw an exception)
     */
    @Test
    public void testNullPassword() {
        /* Create a dummy keystore for testing */
        try {
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, PASSWORD);
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            ks.store(baos, PASSWORD);
            ByteArrayInputStream bais =
                new ByteArrayInputStream(baos.toByteArray());

            WolfCryptUtil.convertKeyStoreToWKS(bais, PASSWORD, null, true);
            fail("Should have thrown an exception for null password");
        } catch (IllegalArgumentException e) {
            /* Expected exception */
            assertTrue("Exception message should indicate null password",
                e.getMessage().contains("null"));
        } catch (Exception e) {
            fail("Unexpected exception type: " + e.getClass().getName());
        }
    }

    /**
     * Test converting JKS to WKS with mapJKStoWKS=false
     */
    @Test
    public void testConvertJksToWksWithoutMapping() throws Exception {
        assumeTestFileExists(TEST_JKS_PATH);

        /* Store original property value */
        String origValue = Security.getProperty("wolfjce.mapJKStoWKS");

        try {
            Security.setProperty("wolfjce.mapJKStoWKS", "false");

            /* Load test JKS KeyStore */
            ByteArrayInputStream jksStream = loadKeyStoreFile(TEST_JKS_PATH);

            /* Convert to WKS */
            ByteArrayInputStream wksStream = 
                (ByteArrayInputStream)WolfCryptUtil.convertKeyStoreToWKS(
                    jksStream, PASSWORD, PASSWORD, true);

            /* Load the converted WKS KeyStore */
            KeyStore wksStore = KeyStore.getInstance("WKS", "wolfJCE");
            wksStore.load(wksStream, PASSWORD);

            /* Verify the key and certificate were properly converted */
            assertTrue("Key entry should exist",
                wksStore.isKeyEntry(TEST_ALIAS));
            assertNotNull("Private key should exist", 
                wksStore.getKey(TEST_ALIAS, PASSWORD));
            assertNotNull("Certificate chain should exist", 
                wksStore.getCertificateChain(TEST_ALIAS));
            assertEquals("Certificate chain should have length 2",
                2, wksStore.getCertificateChain(TEST_ALIAS).length);
        } finally {
            /* Restore original property value */
            if (origValue != null) {
                Security.setProperty("wolfjce.mapJKStoWKS", origValue);
            } else {
                Security.setProperty("wolfjce.mapJKStoWKS", "false");
            }
        }
    }

    /**
     * Test converting JKS to WKS with mapJKStoWKS=true
     */
    @Test
    public void testConvertJksToWksWithMapping() throws Exception {
        assumeTestFileExists(TEST_JKS_PATH);

        /* Store original property value */
        String origValue = Security.getProperty("wolfjce.mapJKStoWKS");

        try {
            Security.setProperty("wolfjce.mapJKStoWKS", "true");

            /* Load test JKS KeyStore */
            ByteArrayInputStream jksStream = loadKeyStoreFile(TEST_JKS_PATH);

            /* Convert to WKS */
            ByteArrayInputStream wksStream = 
                (ByteArrayInputStream)WolfCryptUtil.convertKeyStoreToWKS(
                    jksStream, PASSWORD, PASSWORD, true);

            /* Load the converted WKS KeyStore */
            KeyStore wksStore = KeyStore.getInstance("WKS", "wolfJCE");
            wksStore.load(wksStream, PASSWORD);
 
            /* Verify the key and certificate were properly converted */
            assertTrue("Key entry should exist",
                wksStore.isKeyEntry(TEST_ALIAS));
            assertNotNull("Private key should exist", 
                wksStore.getKey(TEST_ALIAS, PASSWORD));
            assertNotNull("Certificate chain should exist", 
                wksStore.getCertificateChain(TEST_ALIAS));
            assertEquals("Certificate chain should have length 2",
                2, wksStore.getCertificateChain(TEST_ALIAS).length);

        } finally {
            /* Restore original property value */
            if (origValue != null) {
                Security.setProperty("wolfjce.mapJKStoWKS", origValue);
            } else {
                Security.setProperty("wolfjce.mapJKStoWKS", "false");
            }
        }
    }

    /**
     * Test converting PKCS12 to WKS with mapPKCS12toWKS=false
     */
    @Test
    public void testConvertP12ToWksWithoutMapping() throws Exception {
        assumeTestFileExists(TEST_P12_PATH);

        /* Store original property value */
        String origValue = Security.getProperty("wolfjce.mapPKCS12toWKS");

        try {
            Security.setProperty("wolfjce.mapPKCS12toWKS", "false");

            /* Load test PKCS12 KeyStore */
            ByteArrayInputStream p12Stream = loadKeyStoreFile(TEST_P12_PATH);

            /* Convert to WKS */
            ByteArrayInputStream wksStream = 
                (ByteArrayInputStream)WolfCryptUtil.convertKeyStoreToWKS(
                    p12Stream, PASSWORD, PASSWORD, true);

            /* Load the converted WKS KeyStore */
            KeyStore wksStore = KeyStore.getInstance("WKS", "wolfJCE");
            wksStore.load(wksStream, PASSWORD);

            /* Verify both entries were properly converted */
            assertTrue("RSA key entry should exist",
                wksStore.isKeyEntry("client"));
            assertTrue("ECC key entry should exist",
                wksStore.isKeyEntry("client-ecc"));

            /* Verify RSA key and certificate */
            assertNotNull("RSA private key should exist", 
                wksStore.getKey("client", PASSWORD));
            assertNotNull("RSA certificate chain should exist", 
                wksStore.getCertificateChain("client"));
            assertEquals("RSA certificate chain should have length 1",
                1, wksStore.getCertificateChain("client").length);

            /* Verify ECC key and certificate */
            assertNotNull("ECC private key should exist", 
                wksStore.getKey("client-ecc", PASSWORD));
            assertNotNull("ECC certificate chain should exist", 
                wksStore.getCertificateChain("client-ecc"));
            assertEquals("ECC certificate chain should have length 1",
                1, wksStore.getCertificateChain("client-ecc").length);

        } finally {
            /* Restore original property value */
            if (origValue != null) {
                Security.setProperty("wolfjce.mapPKCS12toWKS", origValue);
            } else {
                Security.setProperty("wolfjce.mapPKCS12toWKS", "false");
            }
        }
    }

    /**
     * Test converting PKCS12 to WKS with mapPKCS12toWKS=true
     */
    @Test
    public void testConvertP12ToWksWithMapping() throws Exception {
        assumeTestFileExists(TEST_P12_PATH);

        /* Store original property value */
        String origValue = Security.getProperty("wolfjce.mapPKCS12toWKS");

        try {
            Security.setProperty("wolfjce.mapPKCS12toWKS", "true");

            /* Load test PKCS12 KeyStore */
            ByteArrayInputStream p12Stream = loadKeyStoreFile(TEST_P12_PATH);
 
            /* Convert to WKS */
            ByteArrayInputStream wksStream = 
                (ByteArrayInputStream)WolfCryptUtil.convertKeyStoreToWKS(
                    p12Stream, PASSWORD, PASSWORD, true);

            /* Load the converted WKS KeyStore */
            KeyStore wksStore = KeyStore.getInstance("WKS", "wolfJCE");
            wksStore.load(wksStream, PASSWORD);

            /* Verify both entries were properly converted */
            assertTrue("RSA key entry should exist",
                wksStore.isKeyEntry("client"));
            assertTrue("ECC key entry should exist",
                wksStore.isKeyEntry("client-ecc"));

            /* Verify RSA key and certificate */
            assertNotNull("RSA private key should exist", 
                wksStore.getKey("client", PASSWORD));
            assertNotNull("RSA certificate chain should exist", 
                wksStore.getCertificateChain("client"));
            assertEquals("RSA certificate chain should have length 1",
                1, wksStore.getCertificateChain("client").length);

            /* Verify ECC key and certificate */
            assertNotNull("ECC private key should exist", 
                wksStore.getKey("client-ecc", PASSWORD));
            assertNotNull("ECC certificate chain should exist", 
                wksStore.getCertificateChain("client-ecc"));
            assertEquals("ECC certificate chain should have length 1",
                1, wksStore.getCertificateChain("client-ecc").length);

        } finally {
            /* Restore original property value */
            if (origValue != null) {
                Security.setProperty("wolfjce.mapPKCS12toWKS", origValue);
            } else {
                Security.setProperty("wolfjce.mapPKCS12toWKS", "false");
            }
        }
    }

    /**
     * Test converting WKS to a newly serialized WKS InputStream while
     * preserving all entries
     */
    @Test
    public void testConvertWksToWks() throws Exception {
        assumeTestFileExists(TEST_WKS_PATH);

        /* Load test WKS KeyStore */
        ByteArrayInputStream wksStream = loadKeyStoreFile(TEST_WKS_PATH);

        /* Convert WKS to WKS */
        ByteArrayInputStream wksStreamB =
            (ByteArrayInputStream)WolfCryptUtil.convertKeyStoreToWKS(
                wksStream, PASSWORD, PASSWORD, true);

        /* Verify the KeyStore can still be loaded */
        KeyStore wksStore = KeyStore.getInstance("WKS", "wolfJCE");
        wksStore.load(wksStreamB, PASSWORD);

        /* Verify the key and certificate were preserved */
        assertTrue("Key entry should exist", wksStore.isKeyEntry(TEST_ALIAS));
        assertNotNull("Private key should exist",
            wksStore.getKey(TEST_ALIAS, PASSWORD));
        assertNotNull("Certificate chain should exist",
            wksStore.getCertificateChain(TEST_ALIAS));
        assertEquals("Certificate chain should have length 2",
            2, wksStore.getCertificateChain(TEST_ALIAS).length);
    }

    /**
     * Test converting Java cacerts to WKS format
     */
    @Test
    public void testConvertCacertsToWks() throws Exception {

        boolean failOnInsertErrors = true;
        char[] password = CACERTS_PASSWORD;

        /* Find cacerts file */
        String cacertsPath = findCacertsFile();
        if (cacertsPath == null) {
            System.out.println(
                "Skipping testConvertCacertsToWks: cacerts file not found");
            return;
        }

        /* If using FIPS mode, set failOnInsertErrors to false */
        if (Fips.enabled) {
            failOnInsertErrors = false;
            password = (new String(CACERTS_PASSWORD) +
                new String(CACERTS_PASSWORD)).toCharArray();
        }

        /* Load cacerts KeyStore */
        ByteArrayInputStream cacertsStream = loadKeyStoreFile(cacertsPath);

        /* Convert to WKS */
        ByteArrayInputStream wksStream =
            (ByteArrayInputStream)WolfCryptUtil.convertKeyStoreToWKS(
                cacertsStream, CACERTS_PASSWORD, password, failOnInsertErrors);

        /* Load the converted WKS KeyStore */
        KeyStore wksStore = KeyStore.getInstance("WKS", "wolfJCE");
        wksStore.load(wksStream, password);

        /* Verify the KeyStore was converted and contains entries */
        assertTrue("WKS KeyStore should contain entries",
                  wksStore.size() > 0);
    }

    /**
     * Test converting a JKS KeyStore larger than 512kB supplied through
     * a mark-limited BufferedInputStream.
     */
    @Test
    public void testConvertLargeJksToWksFromBufferedStream()
        throws Exception {
        assumeTestFileExists(TEST_JKS_PATH);

        byte[] jksBytes = buildLargeKeyStore("JKS");
        assertTrue("Test KeyStore should be large",
            jksBytes.length > LARGE_KEYSTORE_MIN_SIZE);

        InputStream wksStream = WolfCryptUtil.convertKeyStoreToWKS(
            new BufferedInputStream(new ByteArrayInputStream(jksBytes)),
            PASSWORD, PASSWORD, true);

        KeyStore wksStore = KeyStore.getInstance("WKS", WKS_PROVIDER);
        wksStore.load(wksStream, PASSWORD);

        assertEquals("All entries should be converted",
            TEST_ENTRY_COUNT, wksStore.size());
        assertNotNull("Private key should exist",
            wksStore.getKey(TEST_ALIAS + "0", PASSWORD));
        assertEquals("Certificate chain length should be preserved",
            TEST_CHAIN_LENGTH,
            wksStore.getCertificateChain(TEST_ALIAS + "0").length);
    }

    /**
     * Test converting a WKS KeyStore larger than 512kB supplied through
     * a mark-limited BufferedInputStream.
     */
    @Test
    public void testConvertLargeWksToWksFromBufferedStream()
        throws Exception {
        assumeTestFileExists(TEST_JKS_PATH);

        byte[] wksBytes = buildLargeKeyStore("WKS");
        assertTrue("Test KeyStore should be large",
            wksBytes.length > LARGE_KEYSTORE_MIN_SIZE);

        InputStream wksStream = WolfCryptUtil.convertKeyStoreToWKS(
            new BufferedInputStream(new ByteArrayInputStream(wksBytes)),
            PASSWORD, PASSWORD, true);

        KeyStore wksStore = KeyStore.getInstance("WKS", WKS_PROVIDER);
        wksStore.load(wksStream, PASSWORD);

        assertEquals("All entries should be converted",
            TEST_ENTRY_COUNT, wksStore.size());
    }

    /**
     * Test that a valid KeyStore opened with the wrong password reports
     * the password problem rather than a format detection failure.
     */
    @Test
    public void testConvertWrongPasswordReportsPasswordError()
        throws Exception {

        char[] wrongPassword = "wrongPasswordNotTheRealOne".toCharArray();

        String[] paths = { TEST_P12_PATH, TEST_JKS_PATH };

        for (String path : paths) {
            /* Skip just this path, not the whole method */
            if (!new File(path).exists()) {
                continue;
            }

            try {
                WolfCryptUtil.convertKeyStoreToWKS(loadKeyStoreFile(path),
                    wrongPassword, PASSWORD, true);
                fail("Conversion should fail with wrong password: " + path);

            } catch (IOException e) {
                assertFalse("Wrong password for " + path + " should not be " +
                    "reported as a format error: " + e.getMessage(),
                    e.getMessage().contains("neither WKS, JKS nor PKCS12"));

                assertTrue("Expected UnrecoverableKeyException cause for " +
                    path + ", got: " + e.getCause(),
                    e.getCause() instanceof UnrecoverableKeyException);
            }
        }
    }

    /**
     * Test converting a PKCS12 KeyStore supplied through a mark-limited
     * BufferedInputStream, covering the third detection branch.
     */
    @Test
    public void testConvertP12FromBufferedStream() throws Exception {
        assumeTestFileExists(TEST_P12_PATH);

        byte[] p12Bytes = loadKeyStoreBytes(TEST_P12_PATH);

        InputStream wksStream = WolfCryptUtil.convertKeyStoreToWKS(
            new BufferedInputStream(new ByteArrayInputStream(p12Bytes)),
            PASSWORD, PASSWORD, true);

        KeyStore wksStore = KeyStore.getInstance("WKS", WKS_PROVIDER);
        wksStore.load(wksStream, PASSWORD);

        assertTrue("RSA key entry should exist",
            wksStore.isKeyEntry("client"));
        assertNotNull("RSA private key should exist",
            wksStore.getKey("client", PASSWORD));
    }

    /**
     * Return the offset after the DER header at the given offset.
     *
     * @param der DER encoding
     * @param off offset of a tag with a definite length
     * @return offset of the first content octet
     */
    private static int derContentOffset(byte[] der, int off) {

        int len = der[off + 1] & 0xFF;

        return off + 2 + ((len > 0x80) ? (len - 0x80) : 0);
    }

    /**
     * Return the content length from the DER header at the given offset.
     *
     * @param der DER encoding
     * @param off offset of a tag with a definite length
     * @return content length
     */
    private static int derContentLength(byte[] der, int off) {

        int len = der[off + 1] & 0xFF;
        int end = derContentOffset(der, off);

        if (len > 0x80) {
            len = 0;
            for (int i = off + 2; i < end; i++) {
                len = (len << 8) | (der[i] & 0xFF);
            }
        }

        return len;
    }

    /**
     * Return the offset of a field in the outer SEQUENCE, in the order
     * version, authSafe, MacData.
     *
     * @param p12 DER encoded PKCS12 KeyStore
     * @param index zero based index of the field
     * @return offset of the field tag
     */
    private static int pfxFieldOffset(byte[] p12, int index) {

        int off = derContentOffset(p12, 0);

        for (int i = 0; i < index; i++) {
            off = derContentOffset(p12, off) + derContentLength(p12, off);
        }

        return off;
    }

    /**
     * Re-encode the outer elements of a PKCS12 KeyStore. The octets covered by
     * the MAC are not changed.
     *
     * @param p12 DER encoded PKCS12 KeyStore
     * @param keepMac true to keep MacData, false to leave it out
     * @param extra encoding to add as the last field, or null
     * @param outer true to use a BER indefinite length for the outer SEQUENCE
     * @param nested true to use BER indefinite lengths for authSafe and the
     *        authSafe content
     * @return re-encoded PKCS12 KeyStore
     * @throws Exception on error writing the encoding
     */
    private static byte[] reencodeP12(byte[] p12, boolean keepMac,
        byte[] extra, boolean outer, boolean nested) throws Exception {

        int start = derContentOffset(p12, 0);
        int end = start + derContentLength(p12, 0);
        int safe = pfxFieldOffset(p12, 1);
        int mac = pfxFieldOffset(p12, 2);
        int oid = derContentOffset(p12, safe);
        int content = derContentOffset(p12, oid) + derContentLength(p12, oid);
        int octets = derContentOffset(p12, content);
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        assertTrue("PKCS12 fixture should have MacData", mac < end);

        body.write(p12, start, safe - start);
        if (nested) {
            body.write(new byte[] { 0x30, (byte)0x80 });
            body.write(p12, oid, content - oid);
            body.write(new byte[] { (byte)0xA0, (byte)0x80 });
            body.write(p12, octets, mac - octets);
            body.write(new byte[4]);
        } else {
            body.write(p12, safe, mac - safe);
        }
        if (keepMac) {
            body.write(p12, mac, end - mac);
        }
        if (extra != null) {
            body.write(extra);
        }

        if (outer) {
            out.write(new byte[] { 0x30, (byte)0x80 });
            body.write(new byte[2]);
        } else {
            assertTrue("PKCS12 fixture should need a two octet length",
                body.size() > 0xFF && body.size() <= 0xFFFF);
            out.write(new byte[] { 0x30, (byte)0x82,
                (byte)(body.size() >> 8), (byte)body.size() });
        }
        body.writeTo(out);

        return out.toByteArray();
    }

    /**
     * Insert octets into an encoding.
     *
     * @param in encoding to copy
     * @param off offset to insert at
     * @param hex octets to insert, as a hex string
     * @return copy of the encoding with the octets inserted
     */
    private static byte[] insertOctets(byte[] in, int off, String hex) {

        byte[] add = Util.h2b(hex);
        byte[] out = Arrays.copyOf(in, in.length + add.length);

        System.arraycopy(add, 0, out, off, add.length);
        System.arraycopy(in, off, out, off + add.length, in.length - off);

        return out;
    }

    /** Test key "client" written by keytool with 3DES and a SHA-1 MAC,
     * Android 11 can not read the PBES2 examples/certs/client.p12 */
    private static final String P12_KEY_ENTRY =
        "30820313020103308202cd06092a864886f70d010701a08202be048202ba" +
        "308202b63081de06092a864886f70d010701a081d00481cd3081ca3081c7" +
        "060b2a864886f70d010c0a0102a07630743028060a2a864886f70d010c01" +
        "03301a0414ec15f86d015c619f82779a447ad4038bbd715d450202080004" +
        "4896cec140f9203dabc10f7f92240616c917dfe5a951903cc4eedfb30ee6" +
        "52c152199c3a774a3f1ad23760aa42ca32dc51ece8a6647c77523fa088c8" +
        "4424f6d1b71a9f4abbdd3a2a803140301b06092a864886f70d010914310e" +
        "1e0c0063006c00690065006e0074302106092a864886f70d010915311404" +
        "1254696d652031373938343834373634313937308201d106092a864886f7" +
        "0d010701a08201c2048201be308201ba308201b6060b2a864886f70d010c" +
        "0a0103a08201633082015f060a2a864886f70d01091601a082014f048201" +
        "4b308201473081eea003020102020900b3c23888c3574d58300a06082a86" +
        "48ce3d0403023017311530130603550403130c776f6c664a434520546573" +
        "743020170d3236313232383139303630345a180f32313236313230343139" +
        "303630345a3017311530130603550403130c776f6c664a43452054657374" +
        "3059301306072a8648ce3d020106082a8648ce3d03010703420004115a1e" +
        "e04a7fb04c9e24db02f013bfdcb2fa46d3c0b31591ad928fdb80a6157cee" +
        "06f68a17ee17fca453cde546e050788bd7b0a9fc9c5426110db97952c85f" +
        "2da321301f301d0603551d0e04160414930cd024c979d193e9b9ee0df628" +
        "3ffdf6976979300a06082a8648ce3d040302034800304502202ea3ea2b9e" +
        "cd4d17cc1cabfff106b9842beb87b37da26867397edeb615439452022100" +
        "989c039956872823c42f4417334ac80abf79f7a4a9f075cfaceb0738fd8d" +
        "5d4d3140301b06092a864886f70d010914310e1e0c0063006c0069006500" +
        "6e0074302106092a864886f70d0109153114041254696d65203137393834" +
        "3834373634313937303d3021300906052b0e03021a050004142a5e738afe" +
        "6a545b2306885faacd9c2650229c3b0414469e6c14bd2971a24471233641" +
        "27fb8e57b6d38302020800";

    /**
     * Check if a provider loads the "client" key entry from a KeyStore, trying
     * the KeyStore types in the same order as the conversion.
     *
     * @param p12 encoded KeyStore
     * @return true if the KeyStore loads and has the key entry
     */
    private static boolean loadsKeyEntry(byte[] p12) {

        for (String type : new String[] { "JKS", "PKCS12" }) {
            try {
                KeyStore store = KeyStore.getInstance(type);
                store.load(new ByteArrayInputStream(p12), PASSWORD);
                return store.isKeyEntry("client");
            } catch (Exception e) {
                /* Not supported by this type, try the next one */
            }
        }

        return false;
    }

    /**
     * Convert a PKCS12 KeyStore that must be refused, with and without
     * failOnInsertErrors. The conversion has to report the missing MAC, unless
     * the provider already refused to load the KeyStore.
     *
     * @param name description of the KeyStore
     * @param p12 encoded KeyStore
     * @throws Exception on unexpected error
     */
    private static void assertNotConverted(String name, byte[] p12)
        throws Exception {

        for (boolean failOnErrors : new boolean[] { true, false }) {
            try {
                WolfCryptUtil.convertKeyStoreToWKS(
                    new ByteArrayInputStream(p12), PASSWORD, PASSWORD,
                    failOnErrors);
                fail("Should not convert KeyStore: " + name +
                    ", failOnInsertErrors: " + failOnErrors);
            } catch (IOException e) {
                assertTrue(name + ": " + e.getMessage(),
                    e.getMessage().contains("no MAC") || !loadsKeyEntry(p12));
            }
        }
    }

    /**
     * Call the private integrity data check of the conversion. A provider may
     * refuse to load a malformed KeyStore, which hides the result.
     *
     * @param p12 encoded KeyStore
     * @return true if the KeyStore has integrity data
     * @throws Exception if the method can not be called
     */
    private static boolean hasIntegrityCheck(byte[] p12) throws Exception {

        Method method = WolfCryptUtil.class.getDeclaredMethod(
            "hasIntegrityCheck", InputStream.class);
        method.setAccessible(true);

        return (Boolean)method.invoke(null, new ByteArrayInputStream(p12));
    }

    /**
     * Test that a key entry is converted from a PKCS12 KeyStore that has a
     * MAC, for definite and indefinite length encodings.
     */
    @Test
    public void testConvertP12KeyEntryWithMac() throws Exception {
        Assume.assumeTrue("ECC not compiled in", FeatureDetect.EccEnabled());

        byte[] p12Bytes = Util.h2b(P12_KEY_ENTRY);
        byte[][] stores = {
            p12Bytes,
            reencodeP12(p12Bytes, true, null, false, true),
            reencodeP12(p12Bytes, true, null, true, true),
            /* Octets after the PFX are ignored */
            Arrays.copyOf(p12Bytes, p12Bytes.length + 2)
        };

        for (byte[] p12 : stores) {
            InputStream wksStream = WolfCryptUtil.convertKeyStoreToWKS(
                new ByteArrayInputStream(p12), PASSWORD, PASSWORD, true);
            KeyStore wksStore = KeyStore.getInstance("WKS", WKS_PROVIDER);
            wksStore.load(wksStream, PASSWORD);
            assertNotNull("Private key should exist",
                wksStore.getKey("client", PASSWORD));
        }
    }

    /**
     * Test that a key entry is not converted from a PKCS12 KeyStore without a
     * MAC, for definite and indefinite length encodings.
     */
    @Test
    public void testConvertP12KeyEntryRequiresMac() throws Exception {

        byte[] bad;
        byte[] p12Bytes = Util.h2b(P12_KEY_ENTRY);
        byte[] nullElement = new byte[] { 0x05, 0x00 };

        for (boolean indefinite : new boolean[] { false, true }) {
            assertNotConverted("no MacData, indefinite: " + indefinite,
                reencodeP12(p12Bytes, false, null, indefinite, indefinite));

            /* MacData has to be the last field */
            assertNotConverted("extra field, indefinite: " + indefinite,
                reencodeP12(p12Bytes, true, nullElement, indefinite,
                    indefinite));
        }

        /* A SEQUENCE after the PFX is not MacData */
        bad = reencodeP12(p12Bytes, false, null, false, false);
        bad = Arrays.copyOf(bad, bad.length + 2);
        bad[bad.length - 2] = 0x30;
        assertNotConverted("trailing SEQUENCE", bad);

        /* Only two zero octets end an indefinite length. The KeyStore ends
         * with those of the authSafe content, authSafe and the PFX. */
        assertTrue("KeyStore has a MAC", hasIntegrityCheck(p12Bytes));
        bad = reencodeP12(p12Bytes, false, null, true, true);
        for (String zero : new String[] { "008100", "00820000" }) {
            byte[][] stores = {
                insertOctets(bad, bad.length - 4, zero + "3000"),
                insertOctets(bad, bad.length - 6, zero + zero + "3000")
            };
            for (byte[] p12 : stores) {
                assertFalse("long form zero length: " + zero,
                    hasIntegrityCheck(p12));
                assertNotConverted("long form zero length: " + zero, p12);
            }
        }

        /* MacData with a changed digest, last octet of DigestInfo */
        bad = p12Bytes.clone();
        int mac = derContentOffset(bad, pfxFieldOffset(bad, 2));
        bad[derContentOffset(bad, mac) + derContentLength(bad, mac) - 1] ^= 1;
        assertNotConverted("wrong MAC", bad);
    }

    /**
     * Test that a PKCS12 KeyStore holding only certificates converts without
     * a MAC, as the JDK writes cacerts.
     */
    @Test
    public void testConvertP12CertificatesWithoutMac() throws Exception {

        /* Some providers refuse a password for a KeyStore with no MAC */
        char[] noPassword = new char[0];

        String cert =
            "308201483081eea003020102020900a2af743776645895300a06082a8648" +
            "ce3d0403033017311530130603550403130c776f6c664a43452054657374" +
            "3020170d3236313232383138313635375a180f3231323631323034313831" +
            "3635375a3017311530130603550403130c776f6c664a4345205465737430" +
            "59301306072a8648ce3d020106082a8648ce3d0301070342000493332300" +
            "56df0f13165cc25c0af5170a933142e65a5fe2c5d4d078f14105b37fc994" +
            "fdb64496fd8b6d60a16218e11257b152cb0a4d538bf287c0923d9c5f8c6b" +
            "a321301f301d0603551d0e041604144b51f7e0dd9cbcd40abedfc2542b64" +
            "7118ac5c0b300a06082a8648ce3d0403030349003046022100e1a7a461bc" +
            "3366f3080509c1ac515cac9e25542be5a4dbd36a1b75b03a5a06cd022100" +
            "cd58e91508546d829ed66bff62704a9198ef65b2946735954211aaa0ab4a" +
            "dfa1";

        /* Holds cert as a trusted entry, written by keytool without a MAC */
        byte[] p12Bytes = Util.h2b(
            "308201e5020103308201de06092a864886f70d010701a08201cf048201cb" +
            "308201c7308201c306092a864886f70d010701a08201b4048201b0308201" +
            "ac308201a8060b2a864886f70d010c0a0103a082016430820160060a2a86" +
            "4886f70d01091601a08201500482014c" +
            cert +
            "3131301706092a864886f70d010914310a1e080063006500720074301606" +
            "0c6086480186f966adca7b010131060604551d2500");

        InputStream wksStream = WolfCryptUtil.convertKeyStoreToWKS(
            new ByteArrayInputStream(p12Bytes), noPassword, PASSWORD, true);

        KeyStore wksStore = KeyStore.getInstance("WKS", WKS_PROVIDER);
        wksStore.load(wksStream, PASSWORD);
        assertArrayEquals("Certificate should be preserved",
            Util.h2b(cert), wksStore.getCertificate("cert").getEncoded());
    }

    /**
     * Test that input in no supported KeyStore format fails with a
     * descriptive exception.
     */
    @Test
    public void testConvertInvalidKeyStoreFormat() throws Exception {

        byte[] garbage = new byte[1024];
        Arrays.fill(garbage, (byte)0xAB);

        try {
            WolfCryptUtil.convertKeyStoreToWKS(
                new ByteArrayInputStream(garbage), PASSWORD, PASSWORD, true);
            fail("Conversion should fail for invalid KeyStore data");
        } catch (IOException e) {
            assertTrue("Exception should indicate unsupported format: " +
                e.getMessage(),
                e.getMessage().contains("neither WKS, JKS nor PKCS12"));
        }
    }

    @Test
    public void testIsAlgorithmDisabledSimple() {
        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Test simple algorithm name matching */
            Security.setProperty("jdk.certpath.disabledAlgorithms", "MD2");
            assertTrue("MD2 should be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "MD2", "jdk.certpath.disabledAlgorithms"));
            assertFalse("MD5 should not be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "MD5", "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsAlgorithmDisabledCaseInsensitive() {
        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Test case-insensitive matching (matches SunJCE behavior) */
            Security.setProperty("jdk.certpath.disabledAlgorithms", "md2");
            assertTrue("MD2 (uppercase) should match md2 (lowercase)",
                WolfCryptUtil.isAlgorithmDisabled(
                    "MD2", "jdk.certpath.disabledAlgorithms"));
            assertTrue("md2 (lowercase) should be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "md2", "jdk.certpath.disabledAlgorithms"));
            assertTrue("Md2 (mixed case) should be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "Md2", "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsAlgorithmDisabledComposite() {
        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Test decomposition of composite names like "MD2withRSA" */
            Security.setProperty("jdk.certpath.disabledAlgorithms", "MD2");
            assertTrue("MD2withRSA should be disabled (MD2 part)",
                WolfCryptUtil.isAlgorithmDisabled(
                    "MD2withRSA", "jdk.certpath.disabledAlgorithms"));
            assertTrue("md2WithRsa should be disabled (case-insensitive)",
                WolfCryptUtil.isAlgorithmDisabled(
                    "md2WithRsa", "jdk.certpath.disabledAlgorithms"));
            assertFalse("SHA1withRSA should not be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "SHA1withRSA", "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsAlgorithmDisabledQualifiedEntries() {

        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* JDK 11+ factory default ships SHA1 only in qualified form and
             * key algorithms only as keySize constraints. */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "MD2, MD5, SHA1 jdkCA & denyAfter 2019-01-01, " +
                "RSA keySize < 1024, DSA keySize < 1024, EC keySize < 224");

            /* Qualified SHA1 entry must still disable SHA1 signatures */
            assertTrue("SHA1withRSA should be disabled (qualified SHA1)",
                WolfCryptUtil.isAlgorithmDisabled(
                    "SHA1withRSA", "jdk.certpath.disabledAlgorithms"));
            assertTrue("SHA1withECDSA should be disabled (qualified SHA1)",
                WolfCryptUtil.isAlgorithmDisabled(
                    "SHA1withECDSA", "jdk.certpath.disabledAlgorithms"));

            /* Bare entries must still work */
            assertTrue("MD5withRSA should be disabled (bare MD5)",
                WolfCryptUtil.isAlgorithmDisabled(
                    "MD5withRSA", "jdk.certpath.disabledAlgorithms"));

            /* keySize constraints must not disable the signature algorithm.
             * "RSA keySize < 1024" must not reject a SHA256withRSA
             * signature. */
            assertFalse("SHA256withRSA must not be disabled by keySize entry",
                WolfCryptUtil.isAlgorithmDisabled(
                    "SHA256withRSA", "jdk.certpath.disabledAlgorithms"));
            assertFalse("SHA384withECDSA must not be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "SHA384withECDSA", "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsAlgorithmDisabledUsageQualifiers() {

        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* JDK factory default: SHA1 disabled only for TLS server chains
             * anchored to a JDK-shipped CA and for signed JARs, neither of
             * which applies to CertPath validation */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "MD2, MD5, SHA1 jdkCA & usage TLSServer, " +
                "RSA keySize < 1024, DSA keySize < 1024, EC keySize < 224, " +
                "include jdk.disabled.namedCurves, " +
                "SHA1 usage SignedJAR & denyAfter 2019-01-01");

            assertFalse("SHA1withRSA must not be disabled by usage entries",
                WolfCryptUtil.isAlgorithmDisabledForCertPath(
                    "SHA1withRSA", "jdk.certpath.disabledAlgorithms"));
            assertFalse("SHA1withECDSA must not be disabled by usage entries",
                WolfCryptUtil.isAlgorithmDisabledForCertPath(
                    "SHA1withECDSA", "jdk.certpath.disabledAlgorithms"));

            /* The generic variant has no CertPath context and must treat
             * usage-scoped entries as active (fail closed) */
            assertTrue("SHA1withRSA should be disabled outside CertPath",
                WolfCryptUtil.isAlgorithmDisabled(
                    "SHA1withRSA", "jdk.certpath.disabledAlgorithms"));

            /* Bare entries in the same property still apply */
            assertTrue("MD5withRSA should be disabled (bare MD5)",
                WolfCryptUtil.isAlgorithmDisabledForCertPath(
                    "MD5withRSA", "jdk.certpath.disabledAlgorithms"));

            /* TLSClient usage can never apply to CertPath validation */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "SHA1 usage TLSServer TLSClient");
            assertFalse("TLSServer/TLSClient usage entry must not apply",
                WolfCryptUtil.isAlgorithmDisabledForCertPath(
                    "SHA1withRSA", "jdk.certpath.disabledAlgorithms"));

            /* Unrecognized usage context must fail closed */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "SHA1 usage FutureContext");
            assertTrue("Unrecognized usage context should fail closed",
                WolfCryptUtil.isAlgorithmDisabledForCertPath(
                    "SHA1withRSA", "jdk.certpath.disabledAlgorithms"));

            /* Mixed recognized/unrecognized usage contexts fail closed */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "SHA1 usage TLSServer FutureContext");
            assertTrue("Partially recognized usage should fail closed",
                WolfCryptUtil.isAlgorithmDisabledForCertPath(
                    "SHA1withRSA", "jdk.certpath.disabledAlgorithms"));

            /* Unrecognized non-usage qualifier must fail closed */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "SHA1 someNewQualifier 42");
            assertTrue("Unrecognized qualifier should fail closed",
                WolfCryptUtil.isAlgorithmDisabledForCertPath(
                    "SHA1withRSA", "jdk.certpath.disabledAlgorithms"));

            /* jdkCA alone cannot be evaluated here, fail closed */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "SHA1 jdkCA");
            assertTrue("jdkCA-only qualifier should fail closed",
                WolfCryptUtil.isAlgorithmDisabledForCertPath(
                    "SHA1withRSA", "jdk.certpath.disabledAlgorithms"));

            /* denyAfter alone cannot be evaluated here, fail closed */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "SHA1 denyAfter 2019-01-01");
            assertTrue("denyAfter-only qualifier should fail closed",
                WolfCryptUtil.isAlgorithmDisabledForCertPath(
                    "SHA1withRSA", "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsAlgorithmDisabledPQFamilyNames() {

        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Family entry disables all of its parameter sets */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "ML-DSA");
            assertTrue("ML-DSA should be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "ML-DSA", "jdk.certpath.disabledAlgorithms"));
            assertTrue("ML-DSA-65 should be disabled by family entry",
                WolfCryptUtil.isAlgorithmDisabled(
                    "ML-DSA-65", "jdk.certpath.disabledAlgorithms"));
            assertTrue("ML-DSA-87 should be disabled for CertPath too",
                WolfCryptUtil.isAlgorithmDisabledForCertPath(
                    "ML-DSA-87", "jdk.certpath.disabledAlgorithms"));

            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "SLH-DSA");
            assertTrue("SLH-DSA-SHA2-128s should be disabled by family",
                WolfCryptUtil.isAlgorithmDisabled(
                    "SLH-DSA-SHA2-128s", "jdk.certpath.disabledAlgorithms"));

            /* Parameter set entry disables only that set, not the family
             * or other sets */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "ML-DSA-44");
            assertTrue("ML-DSA-44 should be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "ML-DSA-44", "jdk.certpath.disabledAlgorithms"));
            assertFalse("ML-DSA-65 should not be disabled by ML-DSA-44",
                WolfCryptUtil.isAlgorithmDisabled(
                    "ML-DSA-65", "jdk.certpath.disabledAlgorithms"));
            assertFalse("ML-DSA family should not be disabled by ML-DSA-44",
                WolfCryptUtil.isAlgorithmDisabled(
                    "ML-DSA", "jdk.certpath.disabledAlgorithms"));

            /* Prefix matching is scoped to PQ families only */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "SHA3");
            assertFalse("SHA3 entry should not disable SHA3-256",
                WolfCryptUtil.isAlgorithmDisabled(
                    "SHA3-256", "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsKeyAllowedPQKeys() throws Exception {

        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");
        PublicKey mlDsaPub = null;
        PublicKey slhDsaPub = null;

        try {
            mlDsaPub = KeyPairGenerator.getInstance("ML-DSA-65", "wolfJCE")
                .generateKeyPair().getPublic();
        } catch (NoSuchAlgorithmException e) {
            /* ML-DSA-65 not compiled into native wolfSSL */
        }

        try {
            slhDsaPub = KeyPairGenerator.getInstance(
                "SLH-DSA-SHA2-128s", "wolfJCE")
                .generateKeyPair().getPublic();
        } catch (NoSuchAlgorithmException e) {
            /* SLH-DSA-SHA2-128s not compiled into native wolfSSL */
        }

        if (mlDsaPub == null && slhDsaPub == null) {
            /* skip, no PQ support in native library */
            return;
        }

        try {
            if (mlDsaPub != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "MD2");
                assertTrue("ML-DSA-65 key should be allowed",
                    WolfCryptUtil.isKeyAllowed(mlDsaPub,
                        "jdk.certpath.disabledAlgorithms"));

                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    "ML-DSA");
                assertFalse("family entry should block ML-DSA key",
                    WolfCryptUtil.isKeyAllowed(mlDsaPub,
                        "jdk.certpath.disabledAlgorithms"));
                assertFalse("family entry should block for CertPath too",
                    WolfCryptUtil.isKeyAllowedForCertPath(mlDsaPub,
                        "jdk.certpath.disabledAlgorithms"));

                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    "ML-DSA-65");
                assertFalse("matching parameter set entry should block key",
                    WolfCryptUtil.isKeyAllowed(mlDsaPub,
                        "jdk.certpath.disabledAlgorithms"));

                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    "ML-DSA-44");
                assertTrue("different parameter set should not block key",
                    WolfCryptUtil.isKeyAllowed(mlDsaPub,
                        "jdk.certpath.disabledAlgorithms"));
            }

            if (slhDsaPub != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    "SLH-DSA");
                assertFalse("family entry should block SLH-DSA key",
                    WolfCryptUtil.isKeyAllowed(slhDsaPub,
                        "jdk.certpath.disabledAlgorithms"));

                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    "SLH-DSA-SHA2-128s");
                assertFalse("matching parameter set entry should block key",
                    WolfCryptUtil.isKeyAllowed(slhDsaPub,
                        "jdk.certpath.disabledAlgorithms"));

                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    "SLH-DSA-SHAKE-128s");
                assertTrue("different parameter set should not block key",
                    WolfCryptUtil.isKeyAllowed(slhDsaPub,
                        "jdk.certpath.disabledAlgorithms"));
            }
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    /* Wrap an X.509 encoding in a non-wolfJCE PublicKey reporting alg */
    private static PublicKey foreignPublicKey(final String alg,
        final byte[] enc) {

        return new PublicKey() {
            public String getAlgorithm() { return alg; }
            public String getFormat() { return "X.509"; }
            public byte[] getEncoded() { return enc.clone(); }
        };
    }

    private static byte[] wolfPublicKeyEncoding(String alg) throws Exception {

        return KeyPairGenerator.getInstance(alg, "wolfJCE")
            .generateKeyPair().getPublic().getEncoded();
    }

    @Test
    public void testIsKeyAllowedForeignPQKeys() throws Exception {

        String prop = "jdk.certpath.disabledAlgorithms";
        String origProperty = Security.getProperty(prop);
        byte[] mlDsa44 = null;
        byte[] mlDsa65 = null;
        byte[] slhDsa = null;

        try {
            mlDsa44 = wolfPublicKeyEncoding("ML-DSA-44");
            mlDsa65 = wolfPublicKeyEncoding("ML-DSA-65");
        } catch (NoSuchAlgorithmException e) {
            /* ML-DSA not compiled into native wolfSSL */
            mlDsa44 = null;
        }

        try {
            slhDsa = wolfPublicKeyEncoding("SLH-DSA-SHA2-128s");
        } catch (NoSuchAlgorithmException e) {
            /* SLH-DSA-SHA2-128s not compiled into native wolfSSL */
        }

        if (mlDsa44 == null && slhDsa == null) {
            /* skip, no PQ support in native library */
            return;
        }

        try {
            if (mlDsa44 != null) {
                Security.setProperty(prop, "ML-DSA-44");
                assertFalse("parameter set entry should block foreign key",
                    WolfCryptUtil.isKeyAllowed(
                        foreignPublicKey("ML-DSA", mlDsa44), prop));
                assertFalse("parameter set entry should block for CertPath",
                    WolfCryptUtil.isKeyAllowedForCertPath(
                        foreignPublicKey("ML-DSA", mlDsa44), prop));
                assertFalse("parameter set entry should block named key",
                    WolfCryptUtil.isKeyAllowed(
                        foreignPublicKey("ML-DSA-44", mlDsa44), prop));
                assertFalse("parameter set entry should block mislabeled key",
                    WolfCryptUtil.isKeyAllowed(
                        foreignPublicKey("ML-DSA-65", mlDsa44), prop));
                assertTrue("different parameter set should not block key",
                    WolfCryptUtil.isKeyAllowed(
                        foreignPublicKey("ML-DSA", mlDsa65), prop));

                Security.setProperty(prop, "ML-DSA-65");
                assertTrue("different parameter set should not block key",
                    WolfCryptUtil.isKeyAllowed(
                        foreignPublicKey("ML-DSA-44", mlDsa44), prop));

                Security.setProperty(prop, "ML-DSA-44 usage TLSServer");
                assertTrue("usage scoped entry should not block for CertPath",
                    WolfCryptUtil.isKeyAllowedForCertPath(
                        foreignPublicKey("ML-DSA", mlDsa44), prop));
                assertFalse("usage scoped entry should block outside CertPath",
                    WolfCryptUtil.isKeyAllowed(
                        foreignPublicKey("ML-DSA", mlDsa44), prop));

                Security.setProperty(prop, "ML-DSA");
                assertFalse("family entry should block foreign key",
                    WolfCryptUtil.isKeyAllowed(
                        foreignPublicKey("ML-DSA", mlDsa44), prop));
            }

            if (slhDsa != null) {
                Security.setProperty(prop, "SLH-DSA-SHA2-128s");
                assertFalse("parameter set entry should block foreign key",
                    WolfCryptUtil.isKeyAllowed(
                        foreignPublicKey("SLH-DSA", slhDsa), prop));
                assertFalse("parameter set entry should block named key",
                    WolfCryptUtil.isKeyAllowed(
                        foreignPublicKey("SLH-DSA-SHA2-128s", slhDsa), prop));

                Security.setProperty(prop, "SLH-DSA-SHAKE-128s");
                assertTrue("different parameter set should not block key",
                    WolfCryptUtil.isKeyAllowed(
                        foreignPublicKey("SLH-DSA", slhDsa), prop));
                assertTrue("different parameter set should not block key",
                    WolfCryptUtil.isKeyAllowed(
                        foreignPublicKey("SLH-DSA-SHA2-128s", slhDsa), prop));

                Security.setProperty(prop, "SLH-DSA");
                assertFalse("family entry should block foreign key",
                    WolfCryptUtil.isKeyAllowed(
                        foreignPublicKey("SLH-DSA", slhDsa), prop));
            }

            PublicKey unparsable =
                foreignPublicKey("ML-DSA", new byte[] { 0x30, 0x00 });
            Security.setProperty(prop, "MD2");
            assertTrue("untranslatable key should pass with no PQ entries",
                WolfCryptUtil.isKeyAllowed(unparsable, prop));
            Security.setProperty(prop, "ML-DSA-44");
            assertFalse("untranslatable key should fail with a PQ entry",
                WolfCryptUtil.isKeyAllowed(unparsable, prop));
            Security.setProperty(prop, "ML-DSA-44 usage TLSServer");
            assertTrue("usage scoped entry should not apply to CertPath",
                WolfCryptUtil.isKeyAllowedForCertPath(unparsable, prop));
            Security.setProperty(prop, "ML-DSA");
            assertFalse("family entry should block untranslatable key",
                WolfCryptUtil.isKeyAllowed(unparsable, prop));
            Security.setProperty(prop, "ML-DSA-44 keySize < 1");
            assertTrue("keySize entry should not trigger translation",
                WolfCryptUtil.isKeyAllowed(unparsable, prop));
            Security.setProperty(prop, "SLH-DSA-SHA2-128s");
            assertTrue("other family entry should not trigger translation",
                WolfCryptUtil.isKeyAllowed(unparsable, prop));

        } finally {
            if (origProperty != null) {
                Security.setProperty(prop, origProperty);
            } else {
                Security.setProperty(prop, "");
            }
        }
    }

    @Test
    public void testIsKeyAllowedDHKeySize() throws Exception {

        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");
        PublicKey dhPub = null;

        /* RFC 3526 group 14, 2048-bit MODP prime, generator 2 */
        final BigInteger p = new BigInteger(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
            "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
            "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
            "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16);
        final BigInteger g = BigInteger.valueOf(2);

        try {
            KeyPairGenerator kpg =
                KeyPairGenerator.getInstance("DH", "wolfJCE");
            kpg.initialize(new DHParameterSpec(p, g));
            dhPub = kpg.generateKeyPair().getPublic();
        } catch (Exception e) {
            /* skip, DH not available in native library */
            return;
        }

        try {
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "DH keySize < 2048");
            assertTrue("2048-bit DH key should be allowed",
                WolfCryptUtil.isKeyAllowed(dhPub,
                    "jdk.certpath.disabledAlgorithms"));

            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "DH keySize < 3072");
            assertFalse("2048-bit DH key should be rejected",
                WolfCryptUtil.isKeyAllowed(dhPub,
                    "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsAlgorithmDisabledIncludeExpansion() {

        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");
        String origCurves = Security.getProperty(
            "jdk.disabled.namedCurves");

        try {
            Security.setProperty("jdk.disabled.namedCurves",
                "secp112r1, sect113r1");
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "MD2, include jdk.disabled.namedCurves");

            assertTrue("Included curve entry should be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "secp112r1", "jdk.certpath.disabledAlgorithms"));
            assertTrue("Included entries apply for CertPath too",
                WolfCryptUtil.isAlgorithmDisabledForCertPath(
                    "sect113r1", "jdk.certpath.disabledAlgorithms"));
            assertFalse("Curve not in included list should be allowed",
                WolfCryptUtil.isAlgorithmDisabled(
                    "secp256r1", "jdk.certpath.disabledAlgorithms"));
            assertTrue("Entries next to the include still apply",
                WolfCryptUtil.isAlgorithmDisabled(
                    "MD2", "jdk.certpath.disabledAlgorithms"));

            /* Include cycles terminate, entries still found */
            Security.setProperty("jdk.disabled.namedCurves",
                "sect113r1, include jdk.certpath.disabledAlgorithms");
            assertTrue("Entries still found with include cycle",
                WolfCryptUtil.isAlgorithmDisabled(
                    "sect113r1", "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
            if (origCurves != null) {
                Security.setProperty("jdk.disabled.namedCurves",
                    origCurves);
            } else {
                Security.setProperty("jdk.disabled.namedCurves", "");
            }
        }
    }

    @Test
    public void testGetDisabledAlgorithmsKeySizeLimitNameMatch() {

        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Entries match on leading algorithm name, "ECDH keySize"
             * must not set the "DH" limit */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "ECDH keySize < 4096");
            assertEquals("ECDH entry must not set DH key size limit", 0,
                WolfCryptUtil.getDisabledAlgorithmsKeySizeLimit(
                    "DH", "jdk.certpath.disabledAlgorithms"));
            assertEquals("ECDH entry should set ECDH key size limit", 4096,
                WolfCryptUtil.getDisabledAlgorithmsKeySizeLimit(
                    "ECDH", "jdk.certpath.disabledAlgorithms"));

            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize < 1024, EC keySize < 224");
            assertEquals(1024,
                WolfCryptUtil.getDisabledAlgorithmsKeySizeLimit(
                    "RSA", "jdk.certpath.disabledAlgorithms"));
            assertEquals(224,
                WolfCryptUtil.getDisabledAlgorithmsKeySizeLimit(
                    "EC", "jdk.certpath.disabledAlgorithms"));

            /* "<=" operator disables through N, minimum allowed N + 1 */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize <= 1023");
            assertEquals("keySize <= N should yield minimum of N + 1", 1024,
                WolfCryptUtil.getDisabledAlgorithmsKeySizeLimit(
                    "RSA", "jdk.certpath.disabledAlgorithms"));

            /* The floor overload returns 0 for non-floor operators */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize >= 8192");
            assertEquals("keySize >= sets no minimum-size floor", 0,
                WolfCryptUtil.getDisabledAlgorithmsKeySizeLimit(
                    "RSA", "jdk.certpath.disabledAlgorithms"));

            /* An & chain still yields the floor from its < constraint */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize >= 1024 & keySize < 2048");
            assertEquals("floor comes from the < half of an & chain", 2048,
                WolfCryptUtil.getDisabledAlgorithmsKeySizeLimit(
                    "RSA", "jdk.certpath.disabledAlgorithms"));

            /* Strictest of multiple matching entries wins */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize < 2048, RSA keySize < 1024");
            assertEquals("Strictest of multiple entries should win", 2048,
                WolfCryptUtil.getDisabledAlgorithmsKeySizeLimit(
                    "RSA", "jdk.certpath.disabledAlgorithms"));

            /* keySize matching is case-insensitive, consistent with the
             * keySize entry skip in the name check */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA KEYSIZE < 1024");
            assertEquals("Uppercase KEYSIZE entry should set limit", 1024,
                WolfCryptUtil.getDisabledAlgorithmsKeySizeLimit(
                    "RSA", "jdk.certpath.disabledAlgorithms"));

            /* keySize entry skip in the name check must not depend on the
             * default locale. Turkish lowercases 'I' to dotless 'ı', which
             * broke locale-sensitive toLowerCase() matching and caused
             * "RSA KEYSIZE < 1024" to blanket-disable RSA. */
            Locale origLocale = Locale.getDefault();
            try {
                Locale.setDefault(Locale.forLanguageTag("tr-TR"));
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    "RSA KEYSIZE < 1024");
                assertFalse("keySize entry must be skipped in any locale",
                    WolfCryptUtil.isAlgorithmDisabled(
                        "SHA256withRSA", "jdk.certpath.disabledAlgorithms"));
            } finally {
                Locale.setDefault(origLocale);
            }
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsKeyAllowedKeySizeUsageQualifiers() throws Exception {

        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");
        PublicKey rsaPub = null;

        try {
            KeyPairGenerator kpg =
                KeyPairGenerator.getInstance("RSA", "wolfJCE");
            kpg.initialize(2048);
            rsaPub = kpg.generateKeyPair().getPublic();
        } catch (Exception e) {
            /* skip, RSA key generation not available */
            return;
        }

        try {
            /* Usage-scoped keySize entry never applies to CertPath
             * validation, but stays active (fail closed) for the
             * generic check */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize < 3072 & usage TLSServer");
            assertTrue("Usage-scoped keySize entry must not apply " +
                "to CertPath",
                WolfCryptUtil.isKeyAllowedForCertPath(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));
            assertFalse("Generic check treats usage keySize as active",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));

            /* Unqualified keySize entry applies to both */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize < 3072");
            assertFalse("Unqualified keySize entry applies to CertPath",
                WolfCryptUtil.isKeyAllowedForCertPath(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsKeyAllowedKeySizeOperators() throws Exception {

        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");
        PublicKey rsaPub = null;

        try {
            KeyPairGenerator kpg =
                KeyPairGenerator.getInstance("RSA", "wolfJCE");
            kpg.initialize(2048);
            rsaPub = kpg.generateKeyPair().getPublic();
        } catch (Exception e) {
            /* skip, RSA key generation not available */
            return;
        }

        try {
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize == 2048");
            assertFalse("keySize == N must reject a key of size N",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize == 4096");
            assertTrue("keySize == N must allow a key of a different size",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));

            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize >= 2048");
            assertFalse("keySize >= N must reject a key of size N",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize >= 4096");
            assertTrue("keySize >= N must allow a key below N",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));

            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize > 1024");
            assertFalse("keySize > N must reject a key above N",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize > 2048");
            assertTrue("keySize > N must allow a key of size N",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));

            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize != 4096");
            assertFalse("keySize != N must reject a key of a different size",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize != 2048");
            assertTrue("keySize != N must allow a key of size N",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));

            /* < and <= remain handled by the minimum-size floor */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize < 4096");
            assertFalse("keySize < N must reject a key below N",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize < 2048");
            assertTrue("keySize < N must allow a key of size N",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));

            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize < 1024, RSA keySize > 4096");
            assertTrue("floor plus a non-matching range must allow the key",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize < 1024, RSA keySize >= 2048");
            assertFalse("floor plus a matching range must reject the key",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));

            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize >= 2048");
            assertFalse("keySize >= N rejects via CertPath overload",
                WolfCryptUtil.isKeyAllowedForCertPath(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));

            /* & chains AND their keySize constraints, an entry disables the
             * key only when every constraint holds */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize >= 1024 & keySize < 2048");
            assertTrue("key outside an AND range must be allowed",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize >= 1024 & keySize <= 2048");
            assertFalse("key inside an AND range must be rejected",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));

            /* denyAfter is not evaluated, the entry fails closed on keySize */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize == 2048 & denyAfter 2999-01-01");
            assertFalse("denyAfter entry applies unconditionally on keySize",
                WolfCryptUtil.isKeyAllowed(rsaPub,
                    "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsKeyAllowedECNamedCurve() throws Exception {

        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");
        PublicKey ecPub = null;

        try {
            KeyPairGenerator kpg =
                KeyPairGenerator.getInstance("EC", "wolfJCE");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            ecPub = kpg.generateKeyPair().getPublic();
        } catch (Exception e) {
            /* skip, EC key generation not available */
            return;
        }

        /* Curve name check only applies when params carry a name */
        if (!(((ECPublicKey)ecPub).getParams()
                instanceof WolfCryptECParameterSpec)) {
            return;
        }

        try {
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "secp256r1");
            assertFalse("Key on disabled named curve should be rejected",
                WolfCryptUtil.isKeyAllowed(ecPub,
                    "jdk.certpath.disabledAlgorithms"));

            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "secp112r1, sect113r1");
            assertTrue("Key on non-disabled curve should be allowed",
                WolfCryptUtil.isKeyAllowed(ecPub,
                    "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsAlgorithmDisabledPBE() {
        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Test PBE algorithms with "and" delimiter */
            Security.setProperty("jdk.certpath.disabledAlgorithms", "DES");
            assertTrue("PBEWithMD5AndDES should be disabled (DES part)",
                WolfCryptUtil.isAlgorithmDisabled(
                    "PBEWithMD5AndDES", "jdk.certpath.disabledAlgorithms"));

            Security.setProperty("jdk.certpath.disabledAlgorithms", "MD5");
            assertTrue("PBEWithMD5AndDES should be disabled (MD5 part)",
                WolfCryptUtil.isAlgorithmDisabled(
                    "PBEWithMD5AndDES", "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsAlgorithmDisabledWithSlash() {
        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Test algorithms with "/" delimiter (AES/CBC/PKCS5Padding) */
            Security.setProperty("jdk.certpath.disabledAlgorithms", "CBC");
            assertTrue("AES/CBC/PKCS5Padding should be disabled (CBC part)",
                WolfCryptUtil.isAlgorithmDisabled(
                    "AES/CBC/PKCS5Padding",
                    "jdk.certpath.disabledAlgorithms"));

            Security.setProperty("jdk.certpath.disabledAlgorithms", "AES");
            assertTrue("AES/CBC/PKCS5Padding should be disabled (AES part)",
                WolfCryptUtil.isAlgorithmDisabled(
                    "AES/CBC/PKCS5Padding",
                    "jdk.certpath.disabledAlgorithms"));

            /* "Padding" should not split on "in" */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "PKCS5Padd");
            assertFalse("PKCS5Padding should not be split on 'in'",
                WolfCryptUtil.isAlgorithmDisabled(
                    "AES/CBC/PKCS5Padding",
                    "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsAlgorithmDisabledSHAVariants() {
        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Test SHA name variants (SHA1 vs SHA-1, etc.) */
            Security.setProperty("jdk.certpath.disabledAlgorithms", "SHA1");
            assertTrue("SHA1withRSA should be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "SHA1withRSA", "jdk.certpath.disabledAlgorithms"));
            assertTrue("SHA-1withRSA should also be disabled (variant)",
                WolfCryptUtil.isAlgorithmDisabled(
                    "SHA-1withRSA", "jdk.certpath.disabledAlgorithms"));

            Security.setProperty("jdk.certpath.disabledAlgorithms", "SHA-256");
            assertTrue("SHA256withRSA should be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "SHA256withRSA", "jdk.certpath.disabledAlgorithms"));
            assertTrue("SHA-256withRSA should also be disabled (variant)",
                WolfCryptUtil.isAlgorithmDisabled(
                    "SHA-256withRSA", "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsAlgorithmDisabledMultiple() {
        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Test multiple disabled algorithms */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "MD2, MD5, SHA1");
            assertTrue("MD2 should be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "MD2", "jdk.certpath.disabledAlgorithms"));
            assertTrue("MD5withRSA should be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "MD5withRSA", "jdk.certpath.disabledAlgorithms"));
            assertTrue("SHA1withECDSA should be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "SHA1withECDSA", "jdk.certpath.disabledAlgorithms"));
            assertFalse("SHA256withRSA should not be disabled",
                WolfCryptUtil.isAlgorithmDisabled(
                    "SHA256withRSA", "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testIsAlgorithmDisabledEmpty() {
        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Test empty property */
            Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            assertFalse("MD2 should not be disabled (empty property)",
                WolfCryptUtil.isAlgorithmDisabled(
                    "MD2", "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testGetDisabledAlgorithmsKeySizeLimit() {
        String origProperty = Security.getProperty(
            "jdk.certpath.disabledAlgorithms");

        try {
            /* Test parsing keySize constraints */
            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "RSA keySize < 2048");
            assertEquals("RSA keySize limit should be 2048", 2048,
                WolfCryptUtil.getDisabledAlgorithmsKeySizeLimit(
                    "RSA", "jdk.certpath.disabledAlgorithms"));

            Security.setProperty("jdk.certpath.disabledAlgorithms",
                "EC keySize < 256, RSA keySize < 1024");
            assertEquals("EC keySize limit should be 256", 256,
                WolfCryptUtil.getDisabledAlgorithmsKeySizeLimit(
                    "EC", "jdk.certpath.disabledAlgorithms"));
            assertEquals("RSA keySize limit should be 1024", 1024,
                WolfCryptUtil.getDisabledAlgorithmsKeySizeLimit(
                    "RSA", "jdk.certpath.disabledAlgorithms"));
        } finally {
            if (origProperty != null) {
                Security.setProperty("jdk.certpath.disabledAlgorithms",
                    origProperty);
            } else {
                Security.setProperty("jdk.certpath.disabledAlgorithms", "");
            }
        }
    }

    @Test
    public void testConstantTimeEquals() {
        char[] a = "passwordpassword".toCharArray();

        assertTrue(WolfCryptUtil.constantTimeEquals(a, a.clone()));
        assertTrue(WolfCryptUtil.constantTimeEquals(new char[0],
            new char[0]));
        assertTrue(WolfCryptUtil.constantTimeEquals(null, null));

        assertFalse(WolfCryptUtil.constantTimeEquals(a, null));
        assertFalse(WolfCryptUtil.constantTimeEquals(null, a));
        assertFalse(WolfCryptUtil.constantTimeEquals(a,
            "passwordpassworX".toCharArray()));
        assertFalse(WolfCryptUtil.constantTimeEquals(a,
            "Xasswordpassword".toCharArray()));
        assertFalse(WolfCryptUtil.constantTimeEquals(a,
            "passwordpasswor".toCharArray()));
        assertFalse(WolfCryptUtil.constantTimeEquals(a,
            "passwordpasswordX".toCharArray()));
    }

    @Test
    public void testGetJavaVersion() {
        final String prop = "java.specification.version";
        String[] specs = { "1.8", "11", "17", "0.9", "", "abc", "." };
        int[] expected = { 8, 11, 17, 0, 0, 0, 0 };

        int ver = WolfCryptUtil.getJavaVersion();

        /* 0 on Android, otherwise Java 8+ */
        assertTrue("unexpected Java version " + ver, ver == 0 || ver >= 8);

        /* Mutates a global System property, restored in finally */
        String orig = System.getProperty(prop);
        try {
            for (int i = 0; i < specs.length; i++) {
                System.setProperty(prop, specs[i]);
                /* Android ignores changes to this property */
                Assume.assumeTrue(prop + " is read-only",
                    specs[i].equals(System.getProperty(prop)));
                assertEquals("\"" + specs[i] + "\"", expected[i],
                    WolfCryptUtil.getJavaVersion());
            }

            System.clearProperty(prop);
            assertEquals(0, WolfCryptUtil.getJavaVersion());

        } finally {
            if (orig != null) {
                System.setProperty(prop, orig);
            }
        }
    }
}

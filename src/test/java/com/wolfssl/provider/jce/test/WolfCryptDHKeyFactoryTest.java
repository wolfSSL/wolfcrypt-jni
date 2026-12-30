/* WolfCryptDHKeyFactoryTest.java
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
import org.junit.Rule;
import org.junit.rules.TestRule;
import org.junit.rules.TestWatcher;
import org.junit.runner.Description;

import java.util.Arrays;
import java.util.ArrayList;
import java.io.ByteArrayOutputStream;
import java.util.Objects;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.interfaces.DHPrivateKey;
import javax.crypto.interfaces.DHPublicKey;
import javax.crypto.spec.DHParameterSpec;
import javax.crypto.spec.DHPrivateKeySpec;
import javax.crypto.spec.DHPublicKeySpec;
import javax.security.auth.Destroyable;

import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;

import com.wolfssl.provider.jce.WolfCryptProvider;
import java.lang.reflect.Field;
import com.wolfssl.provider.jce.WolfCryptDHPublicKey;
import com.wolfssl.provider.jce.WolfCryptDHPrivateKey;
import com.wolfssl.wolfcrypt.Dh;
import com.wolfssl.wolfcrypt.FeatureDetect;
import com.wolfssl.wolfcrypt.test.TimedTestWatcher;

/**
 * JUnit4 test cases for WolfCryptDHKeyFactory
 */
public class WolfCryptDHKeyFactoryTest {

    /* Standard DH key sizes to test */
    private static int[] keySizes = {512, 1024, 2048};

    private static ArrayList<Integer> enabledKeySizes =
        new ArrayList<Integer>();

    @Rule(order = Integer.MIN_VALUE)
    public TestRule testWatcher = TimedTestWatcher.create();

    @BeforeClass
    public static void testProviderInstallation() {

        /* Install wolfJCE provider for testing */
        Security.insertProviderAt(new WolfCryptProvider(), 1);

        System.out.println("JCE WolfCryptDHKeyFactory Class");

        if (!FeatureDetect.DhEnabled()) {
            System.out.println("DH support not compiled in, skipping tests");
            return;
        }

        /* Build list of enabled key sizes */
        for (int i = 0; i < keySizes.length; i++) {
            try {
                /* Test if this key size works */
                KeyPairGenerator kpg =
                    KeyPairGenerator.getInstance("DH", "wolfJCE");
                kpg.initialize(keySizes[i]);
                KeyPair kp = kpg.generateKeyPair();

                if (kp != null) {
                    enabledKeySizes.add(keySizes[i]);
                }

            } catch (InvalidParameterException e) {
                /* Key size not supported by wolfJCE, leave it out */
            } catch (Exception e) {
                System.out.println("Skipping DH key size: " + keySizes[i] +
                    " bits - " + e.getMessage());
            }
        }
    }

    @Test
    public void testDHKeyFactoryInstantiation() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());

        /* Test that we can get a DH KeyFactory instance */
        KeyFactory kf = KeyFactory.getInstance("DH", "wolfJCE");
        assertNotNull("KeyFactory should not be null", kf);
        assertEquals("Provider should be wolfJCE", "wolfJCE",
            kf.getProvider().getName());

        /* Test DiffieHellman alias */
        KeyFactory kf2 = KeyFactory.getInstance("DiffieHellman", "wolfJCE");
        assertNotNull("KeyFactory should not be null", kf2);
        assertEquals("Provider should be wolfJCE", "wolfJCE",
            kf2.getProvider().getName());
    }

    @Test
    public void testPKCS8PrivateKeyConversion() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        /* Generate a test key pair using wolfJCE */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        DHPrivateKey privKey = (DHPrivateKey) kp.getPrivate();

        /* Get the encoded form */
        byte[] encoded = privKey.getEncoded();
        assertNotNull("Encoded key should not be null", encoded);

        /* Convert back using our KeyFactory */
        KeyFactory kf = KeyFactory.getInstance("DH", "wolfJCE");
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(encoded);
        PrivateKey convertedKey = kf.generatePrivate(keySpec);

        assertNotNull("Converted key should not be null", convertedKey);
        assertTrue("Should be DHPrivateKey",
            convertedKey instanceof DHPrivateKey);

        /* Compare the encoded forms */
        byte[] convertedEncoded = convertedKey.getEncoded();
        assertNotNull("Converted encoded key should not be null",
            convertedEncoded);
        assertArrayEquals("Encoded forms should match", encoded,
            convertedEncoded);
    }

    @Test
    public void testX509PublicKeyConversion() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        /* Generate a test key pair using wolfJCE */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        DHPublicKey pubKey = (DHPublicKey) kp.getPublic();

        /* Get the encoded form */
        byte[] encoded = pubKey.getEncoded();
        assertNotNull("Encoded key should not be null", encoded);

        /* Convert back using our KeyFactory */
        KeyFactory kf = KeyFactory.getInstance("DH", "wolfJCE");
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(encoded);
        PublicKey convertedKey = kf.generatePublic(keySpec);

        assertNotNull("Converted key should not be null", convertedKey);
        assertTrue("Should be DHPublicKey",
            convertedKey instanceof DHPublicKey);

        /* Compare the encoded forms */
        byte[] convertedEncoded = convertedKey.getEncoded();
        assertNotNull("Converted encoded key should not be null",
            convertedEncoded);
        assertArrayEquals("Encoded forms should match", encoded,
            convertedEncoded);
    }

    @Test
    public void testX509PublicKeyRangeValidation() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        /* Generate reference key pair to obtain valid DH parameters (P, G)
         * and a valid encoded public key */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        DHPublicKey refPub = (DHPublicKey) kp.getPublic();
        DHParameterSpec params = refPub.getParams();
        BigInteger p = params.getP();

        KeyFactory kf = KeyFactory.getInstance("DH", "wolfJCE");

        /* Build X.509 encodings carrying degenerate Y values (0, 1, p-1)
         * using the raw public key constructor, which does not validate,
         * then confirm the X.509 import path rejects each one */
        BigInteger[] badY = new BigInteger[] {
            BigInteger.ZERO, BigInteger.ONE, p.subtract(BigInteger.ONE) };

        for (BigInteger y : badY) {
            byte[] der = new WolfCryptDHPublicKey(y, params).getEncoded();
            try {
                kf.generatePublic(new X509EncodedKeySpec(der));
                fail("Should reject X.509 DH public key Y = " + y);

            } catch (InvalidKeySpecException e) {
                /* Expected */
            }
        }

        /* Valid Y round-trips through X.509 import */
        PublicKey validKey =
            kf.generatePublic(new X509EncodedKeySpec(refPub.getEncoded()));
        assertNotNull("Valid DH public key should be created", validKey);
        assertTrue("Should be DHPublicKey", validKey instanceof DHPublicKey);
    }

    @Test
    public void testDHPrivateKeySpecConversion() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());

        /* Generate a test key pair using system provider for reference */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        DHPrivateKey privKey = (DHPrivateKey) kp.getPrivate();

        /* Extract DHPrivateKeySpec using system KeyFactory */
        KeyFactory sysKF = KeyFactory.getInstance("DH");
        DHPrivateKeySpec keySpec = sysKF.getKeySpec(privKey,
            DHPrivateKeySpec.class);

        /* Convert using our KeyFactory */
        KeyFactory wolfKF = KeyFactory.getInstance("DH", "wolfJCE");
        PrivateKey convertedKey = wolfKF.generatePrivate(keySpec);

        assertNotNull("Converted key should not be null", convertedKey);
        assertTrue("Should be DHPrivateKey",
            convertedKey instanceof DHPrivateKey);

        /* Verify key parameters match */
        DHPrivateKey convertedDHKey = (DHPrivateKey) convertedKey;
        assertEquals("Private key values should match",
             privKey.getX(), convertedDHKey.getX());
        assertEquals("DH parameter p should match",
             privKey.getParams().getP(), convertedDHKey.getParams().getP());
        assertEquals("DH parameter g should match",
             privKey.getParams().getG(), convertedDHKey.getParams().getG());
    }

    @Test
    public void testDHPublicKeySpecConversion() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());

        /* Generate a test key pair using system provider for reference */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        DHPublicKey pubKey = (DHPublicKey) kp.getPublic();

        /* Extract DHPublicKeySpec using system KeyFactory */
        KeyFactory sysKF = KeyFactory.getInstance("DH");
        DHPublicKeySpec keySpec = sysKF.getKeySpec(pubKey,
            DHPublicKeySpec.class);

        /* Convert using our KeyFactory */
        KeyFactory wolfKF = KeyFactory.getInstance("DH", "wolfJCE");
        PublicKey convertedKey = wolfKF.generatePublic(keySpec);

        assertNotNull("Converted key should not be null", convertedKey);
        assertTrue("Should be DHPublicKey",
            convertedKey instanceof DHPublicKey);

        /* Verify key parameters match */
        DHPublicKey convertedDHKey = (DHPublicKey) convertedKey;
        assertEquals("Public key values should match",
             pubKey.getY(), convertedDHKey.getY());
        assertEquals("DH parameter p should match",
             pubKey.getParams().getP(), convertedDHKey.getParams().getP());
        assertEquals("DH parameter g should match",
             pubKey.getParams().getG(), convertedDHKey.getParams().getG());
    }

    @Test
    public void testKeySpecExtraction() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        /* Generate a test key pair using wolfJCE */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        KeyFactory kf = KeyFactory.getInstance("DH", "wolfJCE");

        /* Test PKCS8EncodedKeySpec extraction */
        PKCS8EncodedKeySpec privSpec = kf.getKeySpec(kp.getPrivate(),
            PKCS8EncodedKeySpec.class);
        assertNotNull("PKCS8EncodedKeySpec should not be null", privSpec);
        assertNotNull("Encoded bytes should not be null",
            privSpec.getEncoded());

        /* Test X509EncodedKeySpec extraction */
        X509EncodedKeySpec pubSpec = kf.getKeySpec(kp.getPublic(),
            X509EncodedKeySpec.class);
        assertNotNull("X509EncodedKeySpec should not be null", pubSpec);
        assertNotNull("Encoded bytes should not be null",
            pubSpec.getEncoded());

        /* Test DHPrivateKeySpec extraction */
        DHPrivateKeySpec dhPrivSpec = kf.getKeySpec(kp.getPrivate(),
            DHPrivateKeySpec.class);
        assertNotNull("DHPrivateKeySpec should not be null", dhPrivSpec);

        /* Test DHPublicKeySpec extraction */
        DHPublicKeySpec dhPubSpec = kf.getKeySpec(kp.getPublic(),
            DHPublicKeySpec.class);
        assertNotNull("DHPublicKeySpec should not be null", dhPubSpec);
    }

    @Test
    public void testKeyTranslation() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());

        /* Generate a test key pair using system provider */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH");
        kpg.initialize(2048);
        KeyPair systemKP = kpg.generateKeyPair();

        /* Translate keys using wolfJCE KeyFactory */
        KeyFactory wolfKF = KeyFactory.getInstance("DH", "wolfJCE");

        PrivateKey translatedPriv =
            (PrivateKey)wolfKF.translateKey(systemKP.getPrivate());
        assertNotNull("Translated private key should not be null",
            translatedPriv);
        assertTrue("Should be DHPrivateKey",
            translatedPriv instanceof DHPrivateKey);

        PublicKey translatedPub =
            (PublicKey)wolfKF.translateKey(systemKP.getPublic());
        assertNotNull("Translated public key should not be null",
            translatedPub);
        assertTrue("Should be DHPublicKey",
            translatedPub instanceof DHPublicKey);

        /* Verify translated keys work by comparing encoded forms */
        assertArrayEquals("Private key encoded forms should match",
            systemKP.getPrivate().getEncoded(), translatedPriv.getEncoded());
        assertArrayEquals("Public key encoded forms should match",
            systemKP.getPublic().getEncoded(), translatedPub.getEncoded());
    }

    @Test
    public void testRoundTripConversion() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        /* Generate a test key pair using wolfJCE */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        KeyPair originalKP = kpg.generateKeyPair();

        KeyFactory kf = KeyFactory.getInstance("DH", "wolfJCE");

        /* Round trip: Key -> KeySpec -> Key */
        PKCS8EncodedKeySpec privSpec = kf.getKeySpec(originalKP.getPrivate(),
            PKCS8EncodedKeySpec.class);
        PrivateKey roundTripPriv = kf.generatePrivate(privSpec);

        X509EncodedKeySpec pubSpec = kf.getKeySpec(originalKP.getPublic(),
            X509EncodedKeySpec.class);
        PublicKey roundTripPub = kf.generatePublic(pubSpec);

        /* Verify the round trip worked */
        assertArrayEquals("Private key round trip failed",
            originalKP.getPrivate().getEncoded(),
            roundTripPriv.getEncoded());
        assertArrayEquals("Public key round trip failed",
            originalKP.getPublic().getEncoded(),
            roundTripPub.getEncoded());
    }

    @Test
    public void testMultipleKeySizes() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());

        KeyFactory kf = KeyFactory.getInstance("DH", "wolfJCE");

        for (Integer keySize : enabledKeySizes) {
            try {
                /* Generate key pair for this key size */
                KeyPairGenerator kpg =
                    KeyPairGenerator.getInstance("DH", "wolfJCE");
                kpg.initialize(keySize);
                KeyPair kp = kpg.generateKeyPair();

                /* Test conversion works for this key size */
                byte[] privEncoded = kp.getPrivate().getEncoded();
                byte[] pubEncoded = kp.getPublic().getEncoded();

                PKCS8EncodedKeySpec privSpec =
                    new PKCS8EncodedKeySpec(privEncoded);
                PrivateKey convertedPriv = kf.generatePrivate(privSpec);

                X509EncodedKeySpec pubSpec =
                    new X509EncodedKeySpec(pubEncoded);
                PublicKey convertedPub = kf.generatePublic(pubSpec);

                assertNotNull("Converted private key should not be null for "
                    + keySize + " bits", convertedPriv);
                assertNotNull("Converted public key should not be null for "
                    + keySize + " bits", convertedPub);

            } catch (Exception e) {
                e.printStackTrace();
                fail("Failed to test key size " + keySize + ": " +
                    e.getMessage());
            }
        }
    }

    /**
     * A prime below Dh.DH_MIN_SIZE, the floor wolfCrypt uses when generating
     * DH keys, must be rejected on import so the KeyFactory doesn't accept a
     * group weaker than one wolfJCE produces.
     */
    @Test
    public void testWeakPrimeRejected() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());

        KeyFactory kf = KeyFactory.getInstance("DH", "wolfJCE");

        /* Prime one bit below the enforced minimum, this is not a real
         * DH prime but only the bit length is checked at intake */
        BigInteger weakP = BigInteger.ONE.shiftLeft(Dh.DH_MIN_SIZE - 2);
        BigInteger g = BigInteger.valueOf(2);
        BigInteger y = BigInteger.valueOf(3);
        BigInteger x = BigInteger.valueOf(3);

        try {
            kf.generatePublic(new DHPublicKeySpec(y, weakP, g));
            fail("weak DH prime should be rejected on public key import");
        } catch (InvalidKeySpecException e) {
            /* expected */
        }

        try {
            kf.generatePrivate(new DHPrivateKeySpec(x, weakP, g));
            fail("weak DH prime should be rejected on private key import");
        } catch (InvalidKeySpecException e) {
            /* expected */
        }

        /* Build weak-prime DER via the raw key constructors (which do not
         * validate) and confirm the X.509 and PKCS#8 DER import paths and
         * translateKey all reject it */
        DHParameterSpec weakParams = new DHParameterSpec(weakP, g);
        byte[] pubDer = new WolfCryptDHPublicKey(y, weakParams).getEncoded();
        byte[] privDer = new WolfCryptDHPrivateKey(x, weakParams).getEncoded();

        try {
            kf.generatePublic(new X509EncodedKeySpec(pubDer));
            fail("weak DH prime should be rejected on X.509 import");
        } catch (InvalidKeySpecException e) {
            /* expected */
        }

        try {
            kf.generatePrivate(new PKCS8EncodedKeySpec(privDer));
            fail("weak DH prime should be rejected on PKCS#8 import");
        } catch (InvalidKeySpecException e) {
            /* expected */
        }

        try {
            kf.translateKey(new WolfCryptDHPublicKey(y, weakParams));
            fail("weak DH prime should be rejected on translateKey");
        } catch (InvalidKeyException e) {
            /* expected */
        }
    }

    @Test
    public void testInvalidKeySpecs() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());

        KeyFactory kf = KeyFactory.getInstance("DH", "wolfJCE");

        /* Test null KeySpecs */
        try {
            kf.generatePrivate(null);
            fail("Should throw InvalidKeySpecException for null KeySpec");

        } catch (InvalidKeySpecException e) {
            /* Expected */
        }

        try {
            kf.generatePublic(null);
            fail("Should throw InvalidKeySpecException for null KeySpec");

        } catch (InvalidKeySpecException e) {
            /* Expected */
        }

        /* Test invalid encoded data */
        try {
            PKCS8EncodedKeySpec invalidSpec =
                new PKCS8EncodedKeySpec(new byte[]{1, 2, 3});
            kf.generatePrivate(invalidSpec);
            fail("Should throw InvalidKeySpecException for invalid " +
                "PKCS8 data");

        } catch (InvalidKeySpecException e) {
            /* Expected */
        }

        try {
            X509EncodedKeySpec invalidSpec =
                new X509EncodedKeySpec(new byte[]{1, 2, 3});
            kf.generatePublic(invalidSpec);
            fail("Should throw InvalidKeySpecException for invalid " +
                "X509 data");

        } catch (InvalidKeySpecException e) {
            /* Expected */
        }
    }

    @Test
    public void testPKCS8RejectsOversizedDERFieldLength() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());

        KeyFactory kf = KeyFactory.getInstance("DH", "wolfJCE");

        /* PKCS#8 that parses up to the p INTEGER, whose length is a 4-byte
         * long-form 0x7FFFFFFF. Guard must reject it as a clean
         * InvalidKeySpecException instead. */
        byte[] malicious = new byte[] {
            (byte)0x30, (byte)0x30,
            (byte)0x02, (byte)0x01, (byte)0x00,
            (byte)0x30, (byte)0x03,
            (byte)0x06, (byte)0x01, (byte)0x2A,
            (byte)0x30, (byte)0x09,
            (byte)0x02,
            (byte)0x84, (byte)0x7F, (byte)0xFF, (byte)0xFF, (byte)0xFF
        };

        try {
            kf.generatePrivate(new PKCS8EncodedKeySpec(malicious));
            fail("Should reject PKCS#8 with oversized DER field length");

        } catch (InvalidKeySpecException e) {
            /* Expected */
        }

        /* Positive test: a well-formed key still parses */
        if (enabledKeySizes.contains(2048)) {
            KeyPairGenerator kpg =
                KeyPairGenerator.getInstance("DH", "wolfJCE");
            kpg.initialize(2048);
            byte[] valid = kpg.generateKeyPair().getPrivate().getEncoded();
            assertNotNull(kf.generatePrivate(new PKCS8EncodedKeySpec(valid)));
        }
    }

    @Test
    public void testX509RejectsOversizedDERFieldLength() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());

        KeyFactory kf = KeyFactory.getInstance("DH", "wolfJCE");

        /* X.509 SPKI that parses up to the p INTEGER, whose length is a
         * 4-byte long-form 0x7FFFFFFF. Guard must reject it as a clean
         * InvalidKeySpecException instead. */
        byte[] malicious = new byte[] {
            (byte)0x30, (byte)0x30,
            (byte)0x30, (byte)0x03,
            (byte)0x06, (byte)0x01, (byte)0x2A,
            (byte)0x30, (byte)0x09,
            (byte)0x02,
            (byte)0x84, (byte)0x7F, (byte)0xFF, (byte)0xFF, (byte)0xFF
        };

        try {
            kf.generatePublic(new X509EncodedKeySpec(malicious));
            fail("Should reject X.509 with oversized DER field length");

        } catch (InvalidKeySpecException e) {
            /* Expected */
        }

        /* Positive test: a well-formed key still parses */
        if (enabledKeySizes.contains(2048)) {
            KeyPairGenerator kpg =
                KeyPairGenerator.getInstance("DH", "wolfJCE");
            kpg.initialize(2048);
            byte[] valid = kpg.generateKeyPair().getPublic().getEncoded();
            assertNotNull(kf.generatePublic(new X509EncodedKeySpec(valid)));
        }
    }

    @Test
    public void testDHPublicKeySpecRangeValidation() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        /* Generate reference key pair to obtain valid DH parameters (P, G)
         * and a valid public value Y */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        DHPublicKey pubKey = (DHPublicKey) kp.getPublic();
        DHParameterSpec params = pubKey.getParams();
        BigInteger p = params.getP();
        BigInteger g = params.getG();

        KeyFactory kf = KeyFactory.getInstance("DH", "wolfJCE");

        /* Y = 1 is degenerate and must be rejected */
        try {
            kf.generatePublic(new DHPublicKeySpec(BigInteger.ONE, p, g));
            fail("Should reject DH public key Y = 1");

        } catch (InvalidKeySpecException e) {
            /* Expected */
        }

        /* Y = p-1 is degenerate and must be rejected */
        try {
            kf.generatePublic(
                new DHPublicKeySpec(p.subtract(BigInteger.ONE), p, g));
            fail("Should reject DH public key Y = p-1");

        } catch (InvalidKeySpecException e) {
            /* Expected */
        }

        /* Valid Y in range 1 < Y < p-1 is accepted */
        PublicKey validKey = kf.generatePublic(
            new DHPublicKeySpec(pubKey.getY(), p, g));
        assertNotNull("Valid DH public key should be created", validKey);
        assertTrue("Should be DHPublicKey", validKey instanceof DHPublicKey);
    }

    @Test
    public void testDHPrivateKeySpecConversionWithoutSunJCE()
        throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        /* Remove SunJCE provider temporarily if present */
        Provider sunJCE = Security.getProvider("SunJCE");
        if (sunJCE != null) {
            Security.removeProvider("SunJCE");
        }

        try {
            /* Generate key using wolfJCE only */
            KeyPairGenerator kpg =
                KeyPairGenerator.getInstance("DH", "wolfJCE");
            kpg.initialize(2048);
            KeyPair kp = kpg.generateKeyPair();

            DHPrivateKey privKey = (DHPrivateKey) kp.getPrivate();

            /* Extract DHPrivateKeySpec and convert back */
            KeyFactory wolfKF = KeyFactory.getInstance("DH", "wolfJCE");
            DHPrivateKeySpec keySpec =
                wolfKF.getKeySpec(privKey, DHPrivateKeySpec.class);
            PrivateKey convertedKey = wolfKF.generatePrivate(keySpec);

            /* Verify conversion worked */
            assertNotNull("Converted key should not be null", convertedKey);
            assertTrue("Should be DHPrivateKey",
                convertedKey instanceof DHPrivateKey);

            DHPrivateKey convertedDHKey = (DHPrivateKey) convertedKey;
            assertEquals("Private key values should match",
                 privKey.getX(), convertedDHKey.getX());

        } finally {
            /* Restore SunJCE provider if it was present */
            if (sunJCE != null) {
                Security.addProvider(sunJCE);
            }
        }
    }

    @Test
    public void testBigIntegerEdgeCases() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        /* Generate a reference key to get the DHParameterSpec */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        KeyPair refKP = kpg.generateKeyPair();
        DHPrivateKey refPrivKey = (DHPrivateKey) refKP.getPrivate();
        DHParameterSpec params = refPrivKey.getParams();

        KeyFactory wolfKF = KeyFactory.getInstance("DH", "wolfJCE");

        /* Test case 1: Private key with leading zeros (small value) */
        BigInteger smallPrivateValue = BigInteger.valueOf(1);
        DHPrivateKeySpec smallKeySpec =
            new DHPrivateKeySpec(smallPrivateValue, params.getP(),
                params.getG());
        PrivateKey smallKey = wolfKF.generatePrivate(smallKeySpec);
        assertNotNull("Small private key should be created", smallKey);
        assertTrue("Should be DHPrivateKey", smallKey instanceof DHPrivateKey);

        /* Test case 2: Private key with MSB set
         * (requires sign bit handling) */
        BigInteger largeMSBValue =
            new BigInteger("FF00000000000000000000000000000000000000" +
                           "00000000000000000000000000000001", 16);
        DHPrivateKeySpec largeMSBKeySpec =
            new DHPrivateKeySpec(largeMSBValue, params.getP(), params.getG());

        try {
            PrivateKey largeMSBKey = wolfKF.generatePrivate(largeMSBKeySpec);
            assertNotNull("Large MSB private key should be created",
                largeMSBKey);
            assertTrue("Should be DHPrivateKey",
                largeMSBKey instanceof DHPrivateKey);

        } catch (InvalidKeySpecException e) {
            /* This might fail if the value is invalid for DH,
             * which is expected */
            assertTrue("Error should be crypto-related",
                e.getMessage().contains("too large") ||
                e.getMessage().contains("positive") ||
                e.getMessage().contains("Invalid"));
        }

        /* Test case 3: Zero private key (should fail) */
        BigInteger zeroPrivateValue = BigInteger.ZERO;
        DHPrivateKeySpec zeroKeySpec =
            new DHPrivateKeySpec(zeroPrivateValue, params.getP(),
                params.getG());

        try {
            wolfKF.generatePrivate(zeroKeySpec);
            fail("Should throw InvalidKeySpecException for zero " +
                "private key");

        } catch (InvalidKeySpecException e) {
            assertTrue("Error should mention positive value",
                e.getMessage().contains("positive"));
        }

        /* Test case 4: Negative private key (should fail) */
        BigInteger negativePrivateValue = BigInteger.valueOf(-1);
        DHPrivateKeySpec negativeKeySpec =
            new DHPrivateKeySpec(negativePrivateValue, params.getP(),
                params.getG());

        try {
            wolfKF.generatePrivate(negativeKeySpec);
            fail("Should throw InvalidKeySpecException for negative " +
                 "private key");

        } catch (InvalidKeySpecException e) {
            assertTrue("Error should mention positive value",
                e.getMessage().contains("positive"));
        }
    }

    @Test
    public void testParameterValidation() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        KeyFactory wolfKF = KeyFactory.getInstance("DH", "wolfJCE");

        /* Generate a reference key to get valid DH parameters */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        DHPrivateKey privKey = (DHPrivateKey) kp.getPrivate();
        DHParameterSpec params = privKey.getParams();

        /* Test null private value */
        try {
            DHPrivateKeySpec nullPrivateSpec =
                new DHPrivateKeySpec(null, params.getP(), params.getG());
            wolfKF.generatePrivate(nullPrivateSpec);
            fail("Should throw exception for null private value");

        } catch (Exception e) {
            /* Expected - either NPE or InvalidKeySpecException */
            assertTrue("Should be NPE or InvalidKeySpecException",
                e instanceof NullPointerException ||
                e instanceof InvalidKeySpecException);
        }

        /* Test null p parameter */
        try {
            DHPrivateKeySpec nullPSpec =
                new DHPrivateKeySpec(BigInteger.valueOf(100), null,
                    params.getG());
            wolfKF.generatePrivate(nullPSpec);
            fail("Should throw exception for null p parameter");

        } catch (Exception e) {
            /* Expected - either NPE or InvalidKeySpecException */
            assertTrue("Should be NPE or InvalidKeySpecException",
                e instanceof NullPointerException ||
                e instanceof InvalidKeySpecException);
        }

        /* Test null g parameter */
        try {
            DHPrivateKeySpec nullGSpec =
                new DHPrivateKeySpec(BigInteger.valueOf(100), params.getP(),
                    null);
            wolfKF.generatePrivate(nullGSpec);
            fail("Should throw exception for null g parameter");

        } catch (Exception e) {
            /* Expected - either NPE or InvalidKeySpecException */
            assertTrue("Should be NPE or InvalidKeySpecException",
                e instanceof NullPointerException ||
                e instanceof InvalidKeySpecException);
        }
    }

    @Test
    public void testPrivateKeyBoundaryValues() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        /* Generate a reference key to get the DHParameterSpec */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        KeyPair refKP = kpg.generateKeyPair();
        DHPrivateKey refPrivKey = (DHPrivateKey) refKP.getPrivate();
        DHParameterSpec params = refPrivKey.getParams();

        KeyFactory wolfKF = KeyFactory.getInstance("DH", "wolfJCE");

        /* Test minimum valid private key (1) */
        BigInteger minValue = BigInteger.ONE;
        DHPrivateKeySpec minKeySpec = new DHPrivateKeySpec(minValue,
            params.getP(), params.getG());
        PrivateKey minKey = wolfKF.generatePrivate(minKeySpec);
        assertNotNull("Minimum private key should be created", minKey);

        DHPrivateKey minDHKey = (DHPrivateKey) minKey;
        assertEquals("Private key value should match", minValue,
            minDHKey.getX());

        /* Test very large value that should be invalid */
        BigInteger veryLargeValue =
            new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" +
                           "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16);
        DHPrivateKeySpec largeKeySpec =
            new DHPrivateKeySpec(veryLargeValue, params.getP(),
                params.getG());
        try {
            wolfKF.generatePrivate(largeKeySpec);
            /* If this succeeds, the value might be valid for this key size */

        } catch (InvalidKeySpecException e) {
            /* Check for valid error messages */
            assertTrue("Error should be crypto-related: " + e.getMessage(),
                 e.getMessage().contains("too large") ||
                 e.getMessage().contains("large") ||
                 e.getMessage().contains("size") ||
                 e.getMessage().contains("Invalid") ||
                 e.getMessage().contains("key value") ||
                 e.getMessage().contains("not valid") ||
                 e.getMessage().contains("error"));
        }
    }

    @Test
    public void testMemoryCleanup() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        KeyFactory wolfKF = KeyFactory.getInstance("DH", "wolfJCE");

        /* Generate many keys to test for memory leaks */
        for (int i = 0; i < 50; i++) {
            KeyPairGenerator kpg =
                KeyPairGenerator.getInstance("DH", "wolfJCE");
            kpg.initialize(2048);
            KeyPair kp = kpg.generateKeyPair();

            DHPrivateKey privKey = (DHPrivateKey) kp.getPrivate();
            DHPrivateKeySpec keySpec =
                new DHPrivateKeySpec(privKey.getX(), privKey.getParams().getP(),
                    privKey.getParams().getG());

            PrivateKey convertedKey = wolfKF.generatePrivate(keySpec);
            assertNotNull("Key " + i + " should be created", convertedKey);
        }

        /* Force garbage collection to help detect leaks */
        System.gc();
        Thread.sleep(100);  /* Allow GC to run */

        /* If we get here without running out of memory or native handles,
         * the test passes */
        assertTrue("Memory cleanup test completed successfully", true);
    }

    @Test
    public void testBackwardCompatibility() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        /* Generate key using standard approach */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        KeyPair originalKP = kpg.generateKeyPair();
        DHPrivateKey originalPrivKey = (DHPrivateKey) originalKP.getPrivate();

        KeyFactory wolfKF = KeyFactory.getInstance("DH", "wolfJCE");

        /* Test that DHPrivateKeySpec conversion produces consistent
         * results */
        DHPrivateKeySpec keySpec = new DHPrivateKeySpec(originalPrivKey.getX(),
            originalPrivKey.getParams().getP(),
            originalPrivKey.getParams().getG());
        PrivateKey convertedKey1 = wolfKF.generatePrivate(keySpec);
        PrivateKey convertedKey2 = wolfKF.generatePrivate(keySpec);

        /* Both conversions should produce identical encoded results */
        assertArrayEquals("Multiple conversions should produce " +
            "identical results", convertedKey1.getEncoded(),
            convertedKey2.getEncoded());

        /* The converted key should have the same private value */
        DHPrivateKey convertedDHKey = (DHPrivateKey) convertedKey1;
        assertEquals("Private values should match",
            originalPrivKey.getX(), convertedDHKey.getX());
    }

    @Test
    public void testErrorHandling() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        KeyFactory wolfKF = KeyFactory.getInstance("DH", "wolfJCE");

        /* Test null KeySpec */
        try {
            wolfKF.generatePrivate(null);
            fail("Should throw InvalidKeySpecException for null KeySpec");

        } catch (InvalidKeySpecException e) {
            assertTrue("Error should mention KeySpec",
                e.getMessage().contains("KeySpec"));
        }

        /* Generate reference key for valid parameters */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        DHPrivateKey privKey = (DHPrivateKey) kp.getPrivate();
        DHParameterSpec params = privKey.getParams();

        /* Test zero private value (should be rejected) */
        try {
            DHPrivateKeySpec zeroSpec = new DHPrivateKeySpec(BigInteger.ZERO,
                params.getP(), params.getG());
            wolfKF.generatePrivate(zeroSpec);
            fail("Should throw InvalidKeySpecException for zero " +
                "private value");

        } catch (InvalidKeySpecException e) {
            assertTrue("Error should mention private key value",
                e.getMessage().contains("Private") ||
                e.getMessage().contains("positive"));
        }

        /* Test negative private value (should be rejected) */
        try {
            DHPrivateKeySpec negativeSpec =
                new DHPrivateKeySpec(BigInteger.valueOf(-1),
                    params.getP(), params.getG());
            wolfKF.generatePrivate(negativeSpec);
            fail("Should throw InvalidKeySpecException for negative " +
                 "private value");

        } catch (InvalidKeySpecException e) {
            assertTrue("Error should mention private key value",
                e.getMessage().contains("Private") ||
                e.getMessage().contains("positive"));
        }
    }

    @Test
    public void testInteroperabilityWithSunJCE() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        /* Generate key pair using SunJCE */
        KeyPairGenerator sunKpg = KeyPairGenerator.getInstance("DH");
        sunKpg.initialize(2048);
        KeyPair sunKP = sunKpg.generateKeyPair();

        /* Convert to wolfJCE using KeyFactory.translateKey() */
        KeyFactory wolfKF = KeyFactory.getInstance("DH", "wolfJCE");
        PrivateKey wolfPriv = (PrivateKey)wolfKF.translateKey(
            sunKP.getPrivate());
        PublicKey wolfPub = (PublicKey)wolfKF.translateKey(
            sunKP.getPublic());

        assertNotNull("Translated private key should not be null", wolfPriv);
        assertNotNull("Translated public key should not be null", wolfPub);
        assertTrue("Should be DHPrivateKey",
            wolfPriv instanceof DHPrivateKey);
        assertTrue("Should be DHPublicKey", wolfPub instanceof DHPublicKey);

        /* Verify parameters match */
        DHPrivateKey sunPrivKey = (DHPrivateKey)sunKP.getPrivate();
        DHPrivateKey wolfPrivKey = (DHPrivateKey)wolfPriv;
        assertEquals("Private values should match",
            sunPrivKey.getX(), wolfPrivKey.getX());

        /* Generate key pair using wolfJCE and convert to SunJCE specs */
        KeyPairGenerator wolfKpg =
            KeyPairGenerator.getInstance("DH", "wolfJCE");
        wolfKpg.initialize(2048);
        KeyPair wolfKP = wolfKpg.generateKeyPair();

        /* Extract KeySpecs that SunJCE can use */
        DHPrivateKeySpec wolfPrivSpec =
            wolfKF.getKeySpec(wolfKP.getPrivate(), DHPrivateKeySpec.class);
        DHPublicKeySpec wolfPubSpec =
            wolfKF.getKeySpec(wolfKP.getPublic(), DHPublicKeySpec.class);

        /* Create SunJCE keys from wolfJCE KeySpecs */
        KeyFactory sunKF = KeyFactory.getInstance("DH");
        PrivateKey sunPrivFromWolf = sunKF.generatePrivate(wolfPrivSpec);
        PublicKey sunPubFromWolf = sunKF.generatePublic(wolfPubSpec);

        assertNotNull("SunJCE private key from wolfJCE spec should not " +
            "be null", sunPrivFromWolf);
        assertNotNull("SunJCE public key from wolfJCE spec should not " +
            "be null", sunPubFromWolf);

        /* Verify round-trip conversion */
        DHPrivateKey originalWolfPriv = (DHPrivateKey)wolfKP.getPrivate();
        DHPrivateKey sunPrivConverted = (DHPrivateKey)sunPrivFromWolf;
        assertEquals("Private values should match after round-trip",
            originalWolfPriv.getX(), sunPrivConverted.getX());
    }

    @Test
    public void testRoundTripWithDHKeySpec() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        /* Generate a test key pair using wolfJCE */
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        KeyPair originalKP = kpg.generateKeyPair();

        DHPrivateKey originalPriv = (DHPrivateKey)originalKP.getPrivate();
        DHPublicKey originalPub = (DHPublicKey)originalKP.getPublic();

        KeyFactory kf = KeyFactory.getInstance("DH", "wolfJCE");

        /* Round trip private key: Key -> DHPrivateKeySpec -> Key */
        DHPrivateKeySpec privSpec = new DHPrivateKeySpec(
            originalPriv.getX(),
            originalPriv.getParams().getP(),
            originalPriv.getParams().getG());
        PrivateKey roundTripPriv = kf.generatePrivate(privSpec);

        /* Round trip public key: Key -> DHPublicKeySpec -> Key */
        DHPublicKeySpec pubSpec = new DHPublicKeySpec(
            originalPub.getY(),
            originalPub.getParams().getP(),
            originalPub.getParams().getG());
        PublicKey roundTripPub = kf.generatePublic(pubSpec);

        /* Verify the round trip worked */
        DHPrivateKey roundTripPrivDH = (DHPrivateKey)roundTripPriv;
        DHPublicKey roundTripPubDH = (DHPublicKey)roundTripPub;

        assertEquals("Private key values should match after round trip",
            originalPriv.getX(), roundTripPrivDH.getX());
        assertEquals("Public key values should match after round trip",
            originalPub.getY(), roundTripPubDH.getY());
        assertEquals("Private key p should match",
            originalPriv.getParams().getP(),
            roundTripPrivDH.getParams().getP());
        assertEquals("Public key p should match",
            originalPub.getParams().getP(), roundTripPubDH.getParams().getP());
    }

    /**
     * Replace the cached DER of a key and clear its lazily-extracted fields,
     * so the next getter re-parses the supplied bytes. Mirrors the state a
     * key is left in after deserialization, where transient caches are null
     * but the encoded form is populated.
     */
    private static void resetEncoded(Object key, byte[] der,
        String... cacheFields) throws Exception {

        Field enc = key.getClass().getDeclaredField("encoded");
        enc.setAccessible(true);
        enc.set(key, der);

        for (String name : cacheFields) {
            Field f = key.getClass().getDeclaredField(name);
            f.setAccessible(true);
            f.set(key, null);
        }
    }

    /* X.509 SPKI whose p INTEGER carries a 4-byte long-form 0x7FFFFFFF
     * length, used to drive the lazy extraction guards */
    private static final byte[] oversizedSpki = new byte[] {
        (byte)0x30, (byte)0x30,
        (byte)0x30, (byte)0x03,
        (byte)0x06, (byte)0x01, (byte)0x2A,
        (byte)0x30, (byte)0x09,
        (byte)0x02,
        (byte)0x84, (byte)0x7F, (byte)0xFF, (byte)0xFF, (byte)0xFF
    };

    @Test
    public void testPublicKeyLazyExtractRejectsOversizedLength()
        throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        DHPublicKey pub = (DHPublicKey)kpg.generateKeyPair().getPublic();

        resetEncoded(pub, oversizedSpki, "paramSpec", "publicValue");

        try {
            pub.getParams();
            fail("getParams() should reject an oversized DER length");
        } catch (IllegalStateException e) {
            /* expected */
        }

        try {
            pub.getY();
            fail("getY() should reject an oversized DER length");
        } catch (IllegalStateException e) {
            /* expected */
        }
    }

    @Test
    public void testPrivateKeyLazyExtractRejectsOversizedLength()
        throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        DHPrivateKey priv = (DHPrivateKey)kpg.generateKeyPair().getPrivate();

        /* PKCS#8 variant, adds the version INTEGER ahead of the params */
        byte[] oversizedPkcs8 = new byte[] {
            (byte)0x30, (byte)0x30,
            (byte)0x02, (byte)0x01, (byte)0x00,
            (byte)0x30, (byte)0x03,
            (byte)0x06, (byte)0x01, (byte)0x2A,
            (byte)0x30, (byte)0x09,
            (byte)0x02,
            (byte)0x84, (byte)0x7F, (byte)0xFF, (byte)0xFF, (byte)0xFF
        };

        resetEncoded(priv, oversizedPkcs8, "paramSpec", "privateValue");

        try {
            priv.getParams();
            fail("getParams() should reject an oversized DER length");
        } catch (IllegalStateException e) {
            /* expected */
        }
    }

    /* DH public key from another implementation, with its own params */
    private static final class ForeignDHPublicKey implements DHPublicKey {

        private static final long serialVersionUID = 1L;
        private final BigInteger y;
        private final transient DHParameterSpec params;

        ForeignDHPublicKey(BigInteger y, BigInteger p, BigInteger g) {
            this.y = y;
            this.params = new DHParameterSpec(p, g);
        }

        public BigInteger getY() {
            return y;
        }

        public DHParameterSpec getParams() {
            return params;
        }

        public String getAlgorithm() {
            return "DH";
        }

        public String getFormat() {
            return null;
        }

        public byte[] getEncoded() {
            return null;
        }
    }

    /* DH private key from another implementation, with its own params */
    private static final class ForeignDHPrivateKey implements DHPrivateKey {

        private static final long serialVersionUID = 1L;
        private final BigInteger x;
        private final transient DHParameterSpec params;

        ForeignDHPrivateKey(BigInteger x, BigInteger p, BigInteger g) {
            this.x = x;
            this.params = new DHParameterSpec(p, g);
        }

        public BigInteger getX() {
            return x;
        }

        public DHParameterSpec getParams() {
            return params;
        }

        public String getAlgorithm() {
            return "DH";
        }

        public String getFormat() {
            return null;
        }

        public byte[] getEncoded() {
            return null;
        }
    }

    /**
     * A wolfJCE DH key equals a DH key from another implementation with the
     * same value, prime and generator, and no key that differs in any of
     * them. Its hash covers the same values.
     */
    @Test
    public void testDHKeyEqualsForeignKey() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        DHPublicKey pub = (DHPublicKey)kp.getPublic();
        DHPrivateKey priv = (DHPrivateKey)kp.getPrivate();
        BigInteger y = pub.getY();
        BigInteger x = priv.getX();
        BigInteger p = pub.getParams().getP();
        BigInteger g = pub.getParams().getG();
        BigInteger two = BigInteger.valueOf(2);

        assertTrue(pub.equals(new ForeignDHPublicKey(y, p, g)));
        assertFalse(pub.equals(new ForeignDHPublicKey(y.add(two), p, g)));
        assertFalse(pub.equals(new ForeignDHPublicKey(y, p.add(two), g)));
        assertFalse(pub.equals(new ForeignDHPublicKey(y, p, g.add(two))));

        assertTrue(priv.equals(new ForeignDHPrivateKey(x, p, g)));
        assertFalse(priv.equals(new ForeignDHPrivateKey(x.add(two), p, g)));
        assertFalse(priv.equals(new ForeignDHPrivateKey(x, p.add(two), g)));
        assertFalse(priv.equals(new ForeignDHPrivateKey(x, p, g.add(two))));

        assertEquals(Objects.hash(y, p, g), pub.hashCode());
        assertEquals(Objects.hash(x, p, g), priv.hashCode());

        /* SunJCE keys with the same values compare equal both ways */
        if (Security.getProvider("SunJCE") != null) {
            KeyFactory sunKf = KeyFactory.getInstance("DH", "SunJCE");
            PublicKey sunPub =
                sunKf.generatePublic(new DHPublicKeySpec(y, p, g));
            PrivateKey sunPriv =
                sunKf.generatePrivate(new DHPrivateKeySpec(x, p, g));

            assertTrue(pub.equals(sunPub));
            assertTrue(sunPub.equals(pub));
            assertEquals(sunPub.hashCode(), pub.hashCode());
            assertTrue(priv.equals(sunPriv));
            assertTrue(sunPriv.equals(priv));
            assertEquals(sunPriv.hashCode(), priv.hashCode());
        }
    }

    /* Append bytes inside the outer SEQUENCE of a DER encoding */
    private static byte[] appendToSequence(byte[] der, byte[] extra) {

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int header = ((der[1] & 0x80) == 0) ? 2 : 2 + (der[1] & 0x7F);
        int len = der.length - header + extra.length;

        out.write(0x30);
        if (len > 0xFF) {
            out.write(0x82);
            out.write(len >> 8);
        }
        else if (len > 0x7F) {
            out.write(0x81);
        }
        out.write(len & 0xFF);
        out.write(der, header, der.length - header);
        out.write(extra, 0, extra.length);

        return out.toByteArray();
    }

    /**
     * Two wolfJCE DH keys with the same values in different encodings are
     * equal and hash alike, and a destroyed key equals no key.
     */
    @Test
    public void testDHKeyEqualsAcrossEncodings() throws Exception {

        Assume.assumeTrue(FeatureDetect.DhEnabled());
        Assume.assumeTrue(enabledKeySizes.contains(2048));

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DH", "wolfJCE");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        PrivateKey priv = kp.getPrivate();
        PublicKey pub = kp.getPublic();
        PublicKey trailing = null;
        KeyFactory kf = KeyFactory.getInstance("DH", "wolfJCE");

        /* PKCS#8 with an empty attributes set */
        PrivateKey withAttrs = kf.generatePrivate(new PKCS8EncodedKeySpec(
            appendToSequence(priv.getEncoded(),
                new byte[] { (byte)0xA0, 0x00 })));

        assertFalse(Arrays.equals(priv.getEncoded(), withAttrs.getEncoded()));
        assertTrue(priv.equals(withAttrs));
        assertTrue(withAttrs.equals(priv));
        assertEquals(priv.hashCode(), withAttrs.hashCode());

        withAttrs.destroy();
        assertFalse(priv.equals(withAttrs));
        assertFalse(withAttrs.equals(priv));

        /* X.509 with a trailing element, which the parser ignores today. A
         * stricter parser leaves no second encoding to compare. */
        try {
            trailing = kf.generatePublic(new X509EncodedKeySpec(
                appendToSequence(pub.getEncoded(),
                    new byte[] { 0x05, 0x00 })));
        } catch (InvalidKeySpecException e) {
            return;
        }

        assertFalse(Arrays.equals(pub.getEncoded(), trailing.getEncoded()));
        assertTrue(pub.equals(trailing));
        assertTrue(trailing.equals(pub));
        assertEquals(pub.hashCode(), trailing.hashCode());

        ((Destroyable)trailing).destroy();
        assertFalse(pub.equals(trailing));
        assertFalse(trailing.equals(pub));
    }
}

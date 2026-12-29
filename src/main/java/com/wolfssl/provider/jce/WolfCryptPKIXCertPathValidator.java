/* WolfCryptPKIXCertPathValidator.java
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

package com.wolfssl.provider.jce;

import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.List;
import java.util.Set;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Date;
import java.security.InvalidAlgorithmParameterException;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.cert.TrustAnchor;
import java.security.cert.CertPathValidatorSpi;
import java.security.cert.CertPathValidatorResult;
import java.security.cert.CertPath;
import java.security.cert.CertPathChecker;
import java.security.cert.CertPathParameters;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertPathValidatorException.BasicReason;
import java.security.cert.CertSelector;
import java.security.cert.CertStore;
import java.security.cert.CertStoreException;
import java.security.cert.X509CertSelector;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXCertPathChecker;
import java.security.cert.PKIXCertPathValidatorResult;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.CRL;
import java.security.cert.X509CRL;
import java.security.cert.X509CRLSelector;
import javax.security.auth.x500.X500Principal;

import com.wolfssl.wolfcrypt.Fips;
import com.wolfssl.wolfcrypt.WolfCrypt;
import com.wolfssl.wolfcrypt.WolfCryptError;
import com.wolfssl.wolfcrypt.WolfSSLCertManager;
import com.wolfssl.wolfcrypt.WolfSSLCertManagerVerifyCallback;
import com.wolfssl.wolfcrypt.WolfCryptException;
import java.io.ByteArrayInputStream;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;

/**
 * wolfJCE implementation of CertPathValidator for PKIX (X.509)
 *
 * This implementation supports most of CertPathValidator, but not the
 * following items. If needed, please contact support@wolfssl.com
 * with details of required support.
 *
 *     A. Certificate policies, and the related setters/getters. As such,
 *        validation will not return PolicyNode in CertPathValidatorResult
 *
 * Revocation checking is supported via:
 *     - CRL: If PKIXParameters.isRevocationEnabled() is true, or a
 *       PKIXRevocationChecker with PREFER_CRLS is registered, and appropriate
 *       CRLs have been loaded into CertStore Set
 *     - OCSP: via getRevocationChecker() which returns a
 *       WolfCryptPKIXRevocationChecker supporting OCSP and options
 */
public class WolfCryptPKIXCertPathValidator extends CertPathValidatorSpi {

    /**
     * Inner class implementing verification callback for date override.
     *
     * This callback is registered with WolfSSLCertManager when
     * PKIXParameters.getDate() returns a non-null override date. It intercepts
     * certificate date validation errors and re-validates the certificate dates
     * against the override date instead of the current system time.
     *
     * For thread safety, each CertPathValidator creates its own callback
     * instance with its own override date.
     */
    private static class DateOverrideVerifyCallback
        implements WolfSSLCertManagerVerifyCallback {

        private final Date overrideDate;
        private final CertificateFactory certFactory;

        /* X509 error codes wolfSSL maps date errors to when
         * OPENSSL_COMPATIBLE_DEFAULTS is defined. Values from wolfssl/ssl.h,
         * WOLFSSL_X509_V_ERR enum. */
        private static final int X509_V_ERR_CERT_NOT_YET_VALID = 9;
        private static final int X509_V_ERR_CERT_HAS_EXPIRED = 10;

        /**
         * Create new DateOverrideVerifyCallback.
         *
         * @param date Override date to use for validation
         *
         * @throws CertificateException if X.509 CertificateFactory
         *         is not available
         */
        public DateOverrideVerifyCallback(Date date)
            throws CertificateException {

            this.overrideDate = date;
            this.certFactory = CertificateFactory.getInstance("X.509");
        }

        /**
         * Delegates to 4-arg verify with null certDer.
         *
         * @param preverify  1 if pre-verification passed, 0 if failed
         * @param error      Error code from verification (0 = no error)
         * @param errorDepth Certificate depth in chain (0 = end entity)
         *
         * @return 1 to accept certificate, 0 to reject
         */
        @Override
        public int verify(int preverify, int error, int errorDepth) {
            return verify(preverify, error, errorDepth, null);
        }

        /**
         * Verify callback that enforces override date validation.
         *
         * This callback is called from native JNI with the DER-encoded
         * certificate bytes from the WOLFSSL_X509_STORE_CTX.
         *
         * Validates the certificate against the override date. For date errors
         * where the override date is valid, the error is overridden. Non date
         * errors defer to preverify.
         *
         * Parses the DER-encoded certificate bytes provided by the native
         * callback to obtain the certificate validity dates.
         *
         * Date errors are checked as both raw ASN error codes
         * (ASN_BEFORE_DATE_E, ASN_AFTER_DATE_E) and X509 codes
         * (X509_V_ERR_CERT_NOT_YET_VALID, X509_V_ERR_CERT_HAS_EXPIRED)
         * since wolfSSL maps ASN codes to X509 codes when
         * OPENSSL_COMPATIBLE_DEFAULTS is defined.
         *
         * @param preverify  1 if pre-verification passed, 0 if failed
         * @param error      Error code from verification (0 = no error)
         * @param errorDepth Certificate depth in chain (0 = end entity)
         * @param certDer    DER-encoded certificate at errorDepth, or
         *                   null if not available
         *
         * @return 1 to accept certificate, 0 to reject
         */
        @Override
        public int verify(int preverify, int error, int errorDepth,
            byte[] certDer) {

            Date notBefore;
            Date notAfter;
            X509Certificate cert = null;

            /* Parse cert from DER bytes provided by native callback */
            if (certDer != null) {
                try {
                    cert = (X509Certificate)certFactory.generateCertificate(
                        new ByteArrayInputStream(certDer));
                } catch (CertificateException e) {
                    log("Date override: failed to parse cert DER at depth " +
                        errorDepth + ": " + e.getMessage());
                }
            }

            /* If no cert available, defer to native result */
            if (cert == null) {
                log("Date override: no cert available at depth " + errorDepth +
                    ", returning preverify: " + preverify);
                return preverify;
            }

            /* Get cert validity dates */
            notBefore = cert.getNotBefore();
            notAfter = cert.getNotAfter();

            /* Always check override date against cert validity. Override date
             * may be outside cert validity window. */
            if (overrideDate.before(notBefore) ||
                overrideDate.after(notAfter)) {
                log("Date override: override date " + overrideDate +
                    " outside validity window (notBefore: " + notBefore +
                    ", notAfter: " + notAfter + "), rejecting");
                return 0;
            }

            /* Override date is within cert validity window. Override native
             * date error if present. For non-date errors, defer to preverify.
             *
             * Check both raw ASN codes and X509 mapped codes since wolfSSL
             * maps ASN to X509 error codes with OPENSSL_COMPATIBLE_DEFAULTS. */
            if (error == 0 || preverify == 1) {
                return preverify;
            }

            if (error == WolfCryptError.ASN_BEFORE_DATE_E.getCode() ||
                error == WolfCryptError.ASN_AFTER_DATE_E.getCode() ||
                error == X509_V_ERR_CERT_NOT_YET_VALID ||
                error == X509_V_ERR_CERT_HAS_EXPIRED) {
                log("Date override: override date " + overrideDate +
                    " within validity, accepting despite date error " + error);
                return 1;
            }

            /* Non-date error, defer to preverify */
            log("Date override: non-date error " + error + " at depth " +
                errorDepth + ", returning preverify: " + preverify);

            return preverify;
        }
    }

    /**
     * Create new WolfCryptPKIXCertPathValidator object.
     */
    public WolfCryptPKIXCertPathValidator() {
        log("created new WolfCryptPKIXCertPathValidator");
    }

    /**
     * Check CertPathParameters matches our requirements.
     *    1. Not null
     *    2. Instance of PKIXParameters
     *
     * @throws InvalidAlgorithmParameterException if null or not an instance
     *         of PKIXParameters
     */
    private void sanitizeCertPathParameters(CertPathParameters params)
        throws InvalidAlgorithmParameterException {

        log("sanitizing CertPathParameters");

        if (params == null) {
            throw new InvalidAlgorithmParameterException(
                "CertPathParameters is null");
        }

        /* Check params is of type PKIXParameters */
        if (!(params instanceof PKIXParameters)) {
            throw new InvalidAlgorithmParameterException(
                "params not of type PKIXParameters");
        }
    }

    /**
     * Check CertPath matches our requirements.
     *   1. CertPath.getType() is "X.509"
     *   2. CertPath.getEncoding() contains "PkiPath"
     *
     * @throws InvalidAlgorithmParametersException if type is not X.509
     * @throws CertPathValidatorException if PkiPath encoding is not supported
     */
    private void sanitizeCertPath(CertPath path)
        throws InvalidAlgorithmParameterException, CertPathValidatorException {

        boolean pkiPathEncodingSupported = false;
        Iterator<String> supportedCertEncodings = null;

        log("sanitizing CertPath");

        /* Verify CertPath type is X.509 */
        if (!path.getType().equals("X.509")) {
            throw new InvalidAlgorithmParameterException(
                "PKIX CertPathValidator only supports X.509");
        }

        /* Check that PkiPath encoding is supported, which is an
         * ASN.1 DER encoded sequence of the cert */
        supportedCertEncodings = path.getEncodings();
        while (supportedCertEncodings.hasNext()) {
            if (supportedCertEncodings.next().equals("PkiPath")) {
                pkiPathEncodingSupported = true;
            }
        }
        if (!pkiPathEncodingSupported) {
            throw new CertPathValidatorException(
                "PkiPath CertPath encoding not supported but required");
        }
    }

    private void checkTargetCertConstraints(X509Certificate cert,
        int certIdx, CertPath path, PKIXParameters params)
        throws CertPathValidatorException {

        CertSelector selector = null;
        X509CertSelector x509Selector = null;

        if (cert == null || params == null) {
            throw new CertPathValidatorException(
                "X509Certificate in chain or PKIXParameters is null");
        }

        /* Only check leaf/peer certificate against constraints */
        if (certIdx != 0) {
            return;
        }

        /* Use CertSelector to check target cert */
        selector = params.getTargetCertConstraints();
        if (selector != null) {
            log("checking target cert constraints against CertSelector");

            if (!(selector instanceof X509CertSelector)) {
                throw new CertPathValidatorException(
                    "CertSelector not of type X509CertSelector");
            }
            x509Selector = (X509CertSelector)selector;

            if (!x509Selector.match(cert)) {
                throw new CertPathValidatorException(
                    "Target certificate did not pass CertConstraints check");
            }
        }
        else {
            log("no cert constraints in params, not checking CertSelector");
        }
    }

    private void disallowCertPolicyUse(PKIXParameters params)
        throws CertPathValidatorException {

        if (params == null) {
            throw new CertPathValidatorException(
                "PKIXParameters is null when checking for cert policies");
        }

        if (!params.getInitialPolicies().isEmpty()) {
            throw new CertPathValidatorException(
                "Certificate policies not supported by wolfJCE " +
                "CertPathValidator, PKIXParameters.getInitialPolicies() is " +
                "not empty");
        }

        /* Ignored, but log for debugging */
        log("PKIXParameters.getPolicyQualifiersRejected(): " +
            params.getPolicyQualifiersRejected());
        log("PKIXParameters.isPolicyMappingInhibited(): " +
            params.isPolicyMappingInhibited());

        /* Should the any policy OID be processed if it is included in
         * a certificate? Default is false, don't allow enablement since
         * not supported here yet */
        if (params.isAnyPolicyInhibited()) {
            throw new CertPathValidatorException(
                "Certificate policies not supported by wolfJCE " +
                "CertPathValidator. PKIXParameters.setAnyPolicyInhibited() " +
                "must be set to false (default)");
        }

        /* If true an acceptable policy needs to be explicitly identified in
         * every certificate. Default is false, don't allow enablement since
         * not supported here yet */
        if (params.isExplicitPolicyRequired()) {
            throw new CertPathValidatorException(
                "Certificate policies not supported by wolfJCE " +
                "CertPathValidator. PKIXParameters.setExplicitPolicy" +
                "Required() must be set to false (default)");
        }
    }

    /**
     * Check certificate against disabled algorithms constraints from security
     * property jdk.certpath.disabledAlgorithms.
     *
     * Validates both the signature algorithm and public key algorithm/size
     * against the disabled algorithms list.
     *
     * @param cert certificate to check
     * @param certIdx index of certificate, used when throwing exception
     * @param path CertPath used when throwing exception
     *
     * @throws CertPathValidatorException if algorithm is disabled or key
     *         size is too small, with BasicReason.ALGORITHM_CONSTRAINED
     */
    private void checkAlgorithmConstraints(X509Certificate cert,
        int certIdx, CertPath path) throws CertPathValidatorException {

        String sigAlg = null;
        PublicKey pubKey = null;
        String propertyName = "jdk.certpath.disabledAlgorithms";

        if (cert == null) {
            throw new CertPathValidatorException(
                "X509Certificate is null when checking algorithm constraints");
        }

        /* Check signature algorithm against disabled list */
        sigAlg = cert.getSigAlgName();
        if (WolfCryptUtil.isAlgorithmDisabledForCertPath(sigAlg,
            propertyName)) {
            log("Algorithm constraints check failed on signature " +
                "algorithm: " + sigAlg);
            throw new CertPathValidatorException(
                "Algorithm constraints check failed on signature " +
                "algorithm: " + sigAlg,
                null, path, certIdx, BasicReason.ALGORITHM_CONSTRAINED);
        }

        /* Check public key algorithm and size against constraints */
        pubKey = cert.getPublicKey();
        if (!WolfCryptUtil.isKeyAllowedForCertPath(pubKey, propertyName)) {
            log("Algorithm constraints check failed on public key: " +
                pubKey.getAlgorithm());
            throw new CertPathValidatorException(
                "Algorithm constraints check failed on public key",
                null, path, certIdx, BasicReason.ALGORITHM_CONSTRAINED);
        }
    }

    /**
     * Check trust anchor against disabled algorithms constraints from
     * security property jdk.certpath.disabledAlgorithms.
     *
     * Handle both trust anchors with certificates and those with only a
     * public key (no cert).
     *
     * @param anchor trust anchor to check
     *
     * @throws CertPathValidatorException if key algorithm is disabled or key
     *         size is too small
     */
    private void checkTrustAnchorConstraints(TrustAnchor anchor)
        throws CertPathValidatorException {

        PublicKey pubKey = null;
        String propertyName = "jdk.certpath.disabledAlgorithms";

        if (anchor == null) {
            throw new CertPathValidatorException(
                "TrustAnchor is null when checking trust anchor constraints");
        }

        X509Certificate cert = anchor.getTrustedCert();
        if (cert != null) {
            pubKey = cert.getPublicKey();
        }
        else {
            pubKey = anchor.getCAPublicKey();
        }

        if (pubKey == null) {
            throw new CertPathValidatorException(
                "Trust anchor has no public key to check against " +
                "algo constraints");
        }

        if (!WolfCryptUtil.isKeyAllowedForCertPath(pubKey, propertyName)) {
            log("Algorithm constraints check failed on trust anchor " +
                "public key: " + pubKey.getAlgorithm());
            throw new CertPathValidatorException(
                "Algorithm constraints check failed on trust anchor " +
                "public key: " + pubKey.getAlgorithm(), null, null, -1,
                BasicReason.ALGORITHM_CONSTRAINED);
        }
    }

    /**
     * Check X509Certificate against constraints or settings inside
     * PKIXParameters.
     *
     * @param cert certificate to check
     * @param certIdx index of certificate, used when throwing exception
     * @param path CertPath used when throwing exception
     * @param params parameters used to get constraints from
     *
     * @throws CertPathValidatorException if checks on certificate fail
     */
    private void sanitizeX509Certificate(X509Certificate cert,
        int certIdx, CertPath path, PKIXParameters params)
        throws CertPathValidatorException {

        if (cert == null || params == null) {
            throw new CertPathValidatorException(
                "X509Certificate in chain or PKIXParameters is null");
        }

        /* Check algorithm constraints from jdk.certpath.disabledAlgorithms */
        checkAlgorithmConstraints(cert, certIdx, path);

        /* Check target cert constraints, if set in parameters */
        checkTargetCertConstraints(cert, certIdx, path, params);

        /* Certificate policies are not currently supported by this validator,
         * throw exceptions when user tries to use them. */
        disallowCertPolicyUse(params);
    }

    /**
     * Initialize and return all PKIXCertPathCheckers that have been registered
     * into PKIXParameters. This gets the list once and returns it so the same
     * instances can be used for check() calls.
     *
     * @param params parameters from which to get PKIXCertPathChecker list
     * @param cm WolfSSLCertManager for use by WolfCryptPKIXRevocationChecker
     *
     * @return List of initialized PKIXCertPathChecker instances
     *
     * @throws CertPathValidatorException if a checker fails initialization
     */
    private List<PKIXCertPathChecker> initCertPathCheckers(
        PKIXParameters params, WolfSSLCertManager cm)
        throws CertPathValidatorException {

        int i = 0;
        List<PKIXCertPathChecker> pathCheckers = null;

        if (params == null) {
            throw new CertPathValidatorException(
                "PKIXParameters is null when initializing checkers");
        }

        pathCheckers = params.getCertPathCheckers();
        if (pathCheckers == null) {
            throw new CertPathValidatorException(
                "PKIXParameters.getCertPathCheckers() should not return null");
        }
        if (pathCheckers.isEmpty()) {
            return pathCheckers;
        }

        for (i = 0; i < pathCheckers.size(); i++) {
            PKIXCertPathChecker checker = pathCheckers.get(i);
            log("initializing CertPathChecker: " + checker);

            /* If this is our WolfCryptPKIXRevocationChecker, set CertManager */
            if (checker instanceof WolfCryptPKIXRevocationChecker) {
                ((WolfCryptPKIXRevocationChecker)checker).setCertManager(cm);
            }

            /* Initialize the checker for reverse order cert presentation,
             * so forward is false */
            checker.init(false);
        }

        return pathCheckers;
    }

    /**
     * Call all PKIXCertPathCheckers on the given certificate.
     *
     * @param cert certificate to be checked
     * @param pathCheckers list of initialized checkers to call
     *
     * @throws CertPathValidatorException if a checker fails validation on
     *         the given Certificate
     */
    private void callCertPathCheckers(X509Certificate cert,
        List<PKIXCertPathChecker> pathCheckers)
        throws CertPathValidatorException {

        int i = 0;

        if (cert == null) {
            throw new CertPathValidatorException(
                "X509Certificate in chain is null");
        }

        if (pathCheckers == null || pathCheckers.isEmpty()) {
            return;
        }

        for (i = 0; i < pathCheckers.size(); i++) {
            log("calling CertPathChecker: " + pathCheckers.get(i));

            /* Throws CertPathValidatorException on error */
            pathCheckers.get(i).check((Certificate)cert);
        }
    }

    /**
     * Load TrustAnchors from PKIXParameters into WolfSSLCertManager as
     * trusted CA certificates.
     *
     * Trust anchors are always loaded with WOLFSSL_LOAD_FLAG_DATE_ERR_OKAY
     * since per RFC 5280 trust anchors should not be date-validated. Skips
     * an anchor whose key jdk.certpath.disabledAlgorithms disables, so that
     * anchor vouches for no cert, CRL or OCSP response.
     *
     * @param params PKIXParameters from which to get TrustAnchor Set
     * @param cm WolfSSLCertManager to load TrustAnchors into as trusted roots
     *
     * @throws CertPathValidatorException on failure to load trust anchors
     */
    private void loadTrustAnchorsIntoCertManager(PKIXParameters params,
        WolfSSLCertManager cm)
        throws CertPathValidatorException {

        Set<TrustAnchor> trustAnchors = null;
        Iterator<TrustAnchor> trustIterator = null;

        log("loading TrustAnchors into native WolfSSLCertManager");

        if (params == null || cm == null) {
            throw new CertPathValidatorException(
                "PKIXParameters or WolfSSLCertManager are null when loading " +
                "TrustAnchors");
        }

        /* Load trust anchors into CertManager from PKIXParameters */
        trustAnchors = params.getTrustAnchors();
        if (trustAnchors == null || trustAnchors.isEmpty()) {
            throw new CertPathValidatorException(
                "No TrustAnchors in PKIXParameters");
        }

        /* Iterate through TrustAnchors, load as CAs into CertManager */
        trustIterator = trustAnchors.iterator();
        while (trustIterator.hasNext()) {
            TrustAnchor anchor = trustIterator.next();
            X509Certificate anchorCert = anchor.getTrustedCert();
            if (anchorCert != null) {
                try {
                    checkTrustAnchorConstraints(anchor);
                } catch (CertPathValidatorException e) {
                    log("skipping TrustAnchor " +
                        anchorCert.getSubjectX500Principal().getName() +
                        ": " + e.getMessage());
                    continue;
                }
                try {
                    cm.CertManagerLoadCA(anchorCert,
                        WolfSSLCertManager.WOLFSSL_LOAD_FLAG_DATE_ERR_OKAY);

                    log("loaded TrustAnchor: " +
                        anchorCert.getSubjectX500Principal().getName());

                } catch (WolfCryptException e) {
                    /* In wolfSSL <= 5.8.4 with WOLFSSL_TRUST_PEER_CERT and
                     * OPENSSL_COMPATIBLE_DEFAULTS, a date error from trusted
                     * peer loading may overwrite the successful CA load return
                     * code. The CA is still loaded into the CertManager despite
                     * the error return, so we just log and continue here. */
                    log("TrustAnchor load returned error for " +
                        anchorCert.getSubjectX500Principal().getName() +
                        ", CA may still be loaded: " + e.getMessage());
                }
            }
        }
    }

    /**
     * Verify X509Certificate chain from top down, ending with peer/leaf
     * cert last.
     *
     * Calls the registered CertPathCheckers on each certificate after it
     * verifies and before loading it as an issuer. After loading a verified
     * intermediate, loads the pending CRLs it signs, so they apply to the
     * next certificate.
     *
     * @param path the CertPath being validated (for exception reporting)
     * @param params PKIXParameters used for validation
     * @param certs list of certificates from path
     * @param cm WolfSSLCertManager holding the trust anchors
     * @param pathCheckers initialized CertPathCheckers to call
     * @param storeCrls CertStore CRLs and the CAs loaded to verify them,
     *        updated in place
     *
     * @throws CertPathValidatorException if a certificate fails verification
     *         or a checker
     */
    private void verifyCertChain(CertPath path, PKIXParameters params,
        List<X509Certificate> certs, WolfSSLCertManager cm,
        List<PKIXCertPathChecker> pathCheckers, CertStoreCrls storeCrls)
        throws CertPathValidatorException {

        int i = 0;
        X509Certificate cert = null;

        if (path == null || params == null || certs == null || cm == null) {
            throw new CertPathValidatorException(
                "Input args to verifyCertChain are null");
        }

        log("verifying certificate chain (chain size: " + certs.size() + ")");

        /* Process certs from List in reverse order (top to peer) */
        for (i = certs.size()-1; i >= 0; i--) {
            cert = certs.get(i);

            try {
                /* Try to verify cert */
                cm.CertManagerVerify(cert);

                log("verified chain [" + i + "]: " +
                    cert.getSubjectX500Principal().getName());

            } catch (WolfCryptException e) {
                log("failed verification chain [" + i + "]: " +
                    cert.getSubjectX500Principal().getName());

                throw new CertPathValidatorException(
                    "Failed verification on certificate", e, path, i,
                    crlReason(e.getError()));
            }

            callCertPathCheckers(cert, pathCheckers);

            /* If this cert is a CA and more certs follow, load it as a
             * trusted intermediate */
            if (i > 0 && cert.getBasicConstraints() >= 0) {
                log("chain [" + i + "] is intermediate, loading as root");
                loadVerifiedCa(cm, cert, storeCrls);
            }
        }
    }

    /**
     * Check the path against the CertStore CRLs.
     *
     * Native wolfSSL holds one CRL per issuer name, so a path cert fails if
     * any verified CRL from its issuer revokes it. It also fails if an
     * unusable CRL carries its issuer name, since that CRL may list it. That
     * failure stands even with SOFT_FAIL set. See unusableIssuers().
     *
     * With CRL checking enabled, a cert outside its validity period also
     * fails when no CRL from its issuer loaded. See missingCrl().
     *
     * @param path the CertPath being validated (for exception reporting)
     * @param certs list of certificates from path
     * @param storeCrls CertStore CRLs and the CAs loaded to verify them
     * @param crlChecking true if native CRL checking is enabled
     *
     * @throws CertPathValidatorException with REVOKED if a verified CRL
     *         revokes a path cert, or UNDETERMINED_REVOCATION_STATUS if an
     *         unusable CRL carries its issuer name or a needed CRL is missing
     */
    private void checkCertStoreCrls(CertPath path,
        List<X509Certificate> certs, CertStoreCrls storeCrls,
        boolean crlChecking) throws CertPathValidatorException {

        int i = 0;
        X500Principal issuer = null;
        Set<X500Principal> unusable = storeCrls.unusableIssuers();

        for (i = certs.size() - 1; i >= 0; i--) {
            if (storeCrls.revokes(certs.get(i))) {
                throw new CertPathValidatorException(
                    "Certificate revoked by a CRL from its issuer", null,
                    path, i, BasicReason.REVOKED);
            }
        }

        for (i = certs.size() - 1; i >= 0; i--) {
            issuer = certs.get(i).getIssuerX500Principal();
            if (unusable.contains(issuer)) {
                throw new CertPathValidatorException(
                    "Unable to use CRL from " + issuer.getName(),
                    storeCrls.loadError(issuer), path, i,
                    BasicReason.UNDETERMINED_REVOCATION_STATUS);
            }
        }

        if (!crlChecking) {
            return;
        }

        for (i = certs.size() - 1; i >= 0; i--) {
            if (storeCrls.missingCrl(certs.get(i))) {
                throw new CertPathValidatorException(
                    "No CRL loaded from the certificate issuer", null,
                    path, i, BasicReason.UNDETERMINED_REVOCATION_STATUS);
            }
        }
    }

    /**
     * Get the CertPathValidatorException reason for a native CRL error.
     *
     * @param err native error from CertManagerVerify()
     *
     * @return REVOKED for a revoked certificate, UNDETERMINED_REVOCATION_STATUS
     *         for a missing or expired CRL, and UNSPECIFIED otherwise
     */
    private static BasicReason crlReason(WolfCryptError err) {

        if (err == WolfCryptError.CRL_CERT_REVOKED) {
            return BasicReason.REVOKED;
        }
        if (err == WolfCryptError.CRL_MISSING ||
            err == WolfCryptError.CRL_CERT_DATE_ERR) {
            return BasicReason.UNDETERMINED_REVOCATION_STATUS;
        }
        return BasicReason.UNSPECIFIED;
    }

    /**
     * Load a verified certificate into the CertManager as a CA, then load
     * the pending CRLs it signs.
     *
     * Uses DATE_ERR_OKAY, since verification already checked the
     * certificate dates.
     *
     * @param cm WolfSSLCertManager to load into
     * @param cert verified CA certificate
     * @param storeCrls CertStore CRLs and the CAs loaded to verify them,
     *        updated in place
     */
    private void loadVerifiedCa(WolfSSLCertManager cm, X509Certificate cert,
        CertStoreCrls storeCrls) {

        try {
            cm.CertManagerLoadCA(cert,
                WolfSSLCertManager.WOLFSSL_LOAD_FLAG_DATE_ERR_OKAY);
        } catch (WolfCryptException e) {
            /* wolfSSL 5.8.4 and older, built with WOLFSSL_TRUST_PEER_CERT
             * and OPENSSL_COMPATIBLE_DEFAULTS, also load the CA as a trusted
             * peer and can return a date error from that step after the CA
             * loads. Log it and continue. */
            log("CA load returned error, CA may still be loaded: " +
                e.getMessage());
        }

        storeCrls.load(cm, cert.getSubjectX500Principal());
    }

    /**
     * CertStore CRLs and the CertStore CAs loaded to verify them.
     *
     * Native wolfSSL verifies a CRL signature at load time, finds the signer
     * by the CRL issuer name, and holds one CRL per issuer name. A CRL that
     * fails to load stays pending, so a later load() can retry it once a CA
     * of that name loads. load() drops an expired CRL, and a CRL whose
     * signature algorithm jdk.certpath.disabledAlgorithms disables. A
     * verified CRL that native rejects as a duplicate, or that a newer CRL
     * replaces, moves to the verified list, so revokes() can still check it.
     */
    private static final class CertStoreCrls {

        private final List<X509CRL> pending = new ArrayList<X509CRL>();
        private final List<X509CRL> verified = new ArrayList<X509CRL>();
        private final Map<X500Principal, X509CRL> inEffect =
            new HashMap<X500Principal, X509CRL>();
        private final List<X509Certificate> signers =
            new ArrayList<X509Certificate>();
        private final Map<X509CRL, WolfCryptException> loadErrors =
            new HashMap<X509CRL, WolfCryptException>();

        void add(X509CRL crl) {
            pending.add(crl);
        }

        boolean hasPending() {
            return !pending.isEmpty();
        }

        int pendingCount() {
            return pending.size();
        }

        /* Get the last load error of a pending CRL from the issuer, or
         * null */
        WolfCryptException loadError(X500Principal issuer) {

            for (X509CRL crl : pending) {
                if (issuer.equals(crl.getIssuerX500Principal())) {
                    return loadErrors.get(crl);
                }
            }
            return null;
        }

        /* Get the issuer names of the CRLs not loaded yet */
        Set<X500Principal> pendingIssuers() {

            Set<X500Principal> names = new HashSet<X500Principal>();

            for (X509CRL crl : pending) {
                names.add(crl.getIssuerX500Principal());
            }
            return names;
        }

        void addSigner(X509Certificate cert) {
            signers.add(cert);
        }

        /* Check whether a verified CRL from the cert's issuer revokes it */
        boolean revokes(X509Certificate cert) {

            X500Principal issuer = cert.getIssuerX500Principal();
            X509CRL held = inEffect.get(issuer);

            if (held != null && held.isRevoked(cert)) {
                return true;
            }
            for (X509CRL crl : verified) {
                if (issuer.equals(crl.getIssuerX500Principal()) &&
                    crl.isRevoked(cert)) {
                    return true;
                }
            }
            return false;
        }

        /**
         * Check whether a cert has no CRL from its issuer loaded and lies
         * outside its validity period. Native wolfSSL before 5.9.6 skips
         * the CRL check for such a cert, but checks a current cert itself,
         * possibly against a CRL that it fetched.
         */
        boolean missingCrl(X509Certificate cert) {

            if (inEffect.containsKey(cert.getIssuerX500Principal())) {
                return false;
            }
            try {
                cert.checkValidity();
                return false;
            } catch (CertificateExpiredException |
                CertificateNotYetValidException e) {
                return true;
            }
        }

        /**
         * Get the issuer names of unusable CRLs: pending CRLs, and CRLs that
         * a signer may have signed when a verified CRL revokes it, when its
         * issuer has an unusable CRL, or when missingCrl() is true for it.
         * Issuers match by name, so a signer can depend on a CA of the same
         * name that loaded after it. The passes repeat until none adds a
         * name.
         */
        Set<X500Principal> unusableIssuers() {

            Set<X500Principal> names = pendingIssuers();
            boolean changed = true;

            while (changed) {
                changed = false;
                for (X509Certificate cert : signers) {
                    if (names.contains(cert.getIssuerX500Principal()) ||
                        missingCrl(cert) || revokes(cert)) {
                        changed |= names.add(cert.getSubjectX500Principal());
                    }
                }
            }

            return names;
        }

        /**
         * Load pending CRLs into the CertManager.
         *
         * @param cm WolfSSLCertManager to load CRLs into
         * @param issuer only try CRLs from this issuer, or null to try all
         */
        void load(WolfSSLCertManager cm, X500Principal issuer) {

            X509CRL crl = null;
            X509CRL replaced = null;
            X500Principal name = null;
            WolfCryptError err = null;
            Iterator<X509CRL> crlIterator = pending.iterator();

            while (crlIterator.hasNext()) {
                crl = crlIterator.next();
                name = crl.getIssuerX500Principal();
                if (issuer != null && !issuer.equals(name)) {
                    continue;
                }
                if (WolfCryptUtil.isAlgorithmDisabledForCertPath(
                    crl.getSigAlgName(), "jdk.certpath.disabledAlgorithms")) {
                    log("dropping CRL from " + name.getName() +
                        " with disabled algorithm " + crl.getSigAlgName());
                    crlIterator.remove();
                    continue;
                }

                try {
                    cm.CertManagerLoadCRL(crl);
                    crlIterator.remove();
                    replaced = inEffect.put(name, crl);
                    if (replaced != null) {
                        verified.add(replaced);
                    }
                } catch (WolfCryptException e) {
                    err = e.getError();
                    if (err == WolfCryptError.CRL_CERT_DATE_ERR) {
                        log("dropping expired CRL from " + name.getName());
                        crlIterator.remove();
                    }
                    else if (err == WolfCryptError.DUPE_ENTRY_E) {
                        crlIterator.remove();
                        verified.add(crl);
                    }
                    else {
                        log("CRL did not load, keeping it pending: " +
                            e.getMessage());
                        loadErrors.put(crl, e);
                    }
                }
            }
        }
    }

    /**
     * Search TrustAnchors in PKIXParameters for one that verifies the provided
     * X509Certificate.
     *
     * @param params PKIXParameters to get TrustAnchors from
     * @param cert X509Certificate for which to find signer cert
     *
     * @return TrustAnchor that signs provided cert
     *
     * @throws CertPathValidatorException if the search for TrustAnchor fails
     */
    public TrustAnchor findTrustAnchor(PKIXParameters params,
        X509Certificate cert) throws CertPathValidatorException {

        Set<TrustAnchor> trustAnchors = null;
        Iterator<TrustAnchor> trustIterator = null;
        TrustAnchor anchorFound = null;
        X500Principal issuer = null;
        WolfSSLCertManager cm = null;
        Date overrideDate = null;

        if (params == null || cert == null) {
            throw new CertPathValidatorException(
                "Input parameters are null to findTrustAnchor");
        }

        /* Issuer name we need to match */
        issuer = cert.getIssuerX500Principal();
        if (issuer == null) {
            throw new CertPathValidatorException(
                "Unable to get expected issuer name");
        }

        /* Get all TrustAnchors in PKIXParameters */
        trustAnchors = params.getTrustAnchors();
        if (trustAnchors == null || trustAnchors.isEmpty()) {
            throw new CertPathValidatorException(
                "No TrustAnchors in PKIXParameters");
        }

        try {
            cm = new WolfSSLCertManager();
        } catch (WolfCryptException e) {
            throw new CertPathValidatorException(
                "Failed to create native WolfSSLCertManager");
        }

        /* If date override is set, register callback on this CertManager */
        overrideDate = params.getDate();
        if (overrideDate != null) {
            try {
                DateOverrideVerifyCallback callback =
                    new DateOverrideVerifyCallback(overrideDate);
                cm.setVerifyCallback(callback);
            } catch (WolfCryptException | CertificateException e) {
                cm.free();
                throw new CertPathValidatorException(
                    "Failed to set date override callback in findTrustAnchor");
            }
        }

        /* Iterate through TrustAnchors and check for match */
        trustIterator = trustAnchors.iterator();
        while (trustIterator.hasNext()) {
            TrustAnchor anchor = trustIterator.next();
            X509Certificate anchorCert = anchor.getTrustedCert();
            if (anchorCert == null) {
                /* Skip to next */
                continue;
            }

            if (!anchorCert.getSubjectX500Principal().equals(issuer)) {
                /* Isser name doesn't match, skip to next */
                continue;
            }

            try {
                /* Unload any CAs in CertManager */
                cm.CertManagerUnloadCAs();
            } catch (WolfCryptException e) {
                cm.free();
                throw new CertPathValidatorException(
                    "Unable to unload CAs from native WolfSSLCertManager");
            }

            try {
                /* Load anchor as CA, skip date validation per RFC 5280 (trust
                 * anchors not date-validated) */
                cm.CertManagerLoadCA(anchorCert,
                    WolfSSLCertManager.WOLFSSL_LOAD_FLAG_DATE_ERR_OKAY);
            } catch (WolfCryptException e) {
                /* In wolfSSL <= 5.8.4 with WOLFSSL_TRUST_PEER_CERT and
                 * OPENSSL_COMPATIBLE_DEFAULTS, a date error from trusted
                 * peer loading may overwrite the successful CA load return
                 * code. The CA is still loaded into the CertManager despite
                 * the error return, so we just log and continue here. */
                log("findTrustAnchor load error, CA may still be loaded: " +
                    e.getMessage());
            }

            try {
                /* Try to verify cert, mark found if successful */
                cm.CertManagerVerify(cert);
                anchorFound = anchor;
            } catch (WolfCryptException e) {
                /* Does not verify, skip to next */
                continue;
            }
        }

        /* Free native WolfSSLCertManager resources */
        cm.free();

        return anchorFound;
    }

    /**
     * Throw CertPathValidatorException for undetermined revocation status.
     *
     * Used when revocation checking is enabled but no CRLs are available
     * and no PKIXRevocationChecker is configured to handle OCSP.
     *
     * @param message error message describing the revocation failure
     * @param certPath the CertPath being validated (for exception reporting)
     * @param certs list of certificates from certPath
     *
     * @throws CertPathValidatorException always thrown with
     *         UNDETERMINED_REVOCATION_STATUS reason
     */
    private void throwUndeterminedRevocationStatus(String message,
        CertPath certPath, List<X509Certificate> certs)
        throws CertPathValidatorException {

        throw new CertPathValidatorException(message, null, certPath,
            lastCertIndex(certs), BasicReason.UNDETERMINED_REVOCATION_STATUS);
    }

    /**
     * Index of cert closest to the trust anchor.
     *
     * @param certs certificate list from the CertPath
     *
     * @return index of the last cert, or 0 for a single-cert path
     */
    private static int lastCertIndex(List<X509Certificate> certs) {

        if (certs != null && certs.size() > 1) {
            return certs.size() - 1;
        }

        return 0;
    }

    /**
     * Disable native CRL checking after a PREFER_CRLS checker found no CRL
     * to load, so wolfSSL doesn't fail chain validation on a missing CRL. With
     * NO_FALLBACK set, revocation is undetermined, which fails validation
     * unless SOFT_FAIL is set. Without NO_FALLBACK, validation proceeds with
     * no CRL check.
     *
     * @param revChecker the registered PREFER_CRLS checker
     * @param noFallback true if the checker has NO_FALLBACK set
     * @param cm WolfSSLCertManager with CRL checking enabled
     * @param certPath the CertPath being validated, for exception reporting
     * @param failIndex index of the cert to report
     *
     * @throws CertPathValidatorException if revocation is undetermined and
     *         SOFT_FAIL is not set, or native CRL checking cannot be disabled
     */
    private void handleMissingCrl(WolfCryptPKIXRevocationChecker revChecker,
        boolean noFallback, WolfSSLCertManager cm, CertPath certPath,
        int failIndex) throws CertPathValidatorException {

        if (noFallback) {
            revChecker.handleMissingCrlRevocation(certPath, failIndex);
        }
        else {
            log("no CRL found, PREFER_CRLS checker continues without CRL");
        }

        try {
            cm.CertManagerDisableCRL();
        }
        catch (WolfCryptException e) {
            throw new CertPathValidatorException("Failed to disable CRL " +
                "checking in native WolfSSLCertManager", e);
        }
    }

    /**
     * Check if CRL checking is wanted and, if so, find and load any CRLs in
     * params.getCertStores().
     *
     * CRL checking in the native CertManager is enabled when
     * PKIXParameters.isRevocationEnabled() is true, or when a
     * PKIXRevocationChecker with PREFER_CRLS is registered, which applies
     * irregardless of the revocation flag. A registered checker without
     * PREFER_CRLS handles revocation itself via OCSP.
     *
     * Leaves each CRL it cannot load yet in storeCrls for verifyCertChain(),
     * for example one signed by an intermediate in the path.
     *
     * @param params parameters used to check if revocation is enabled and,
     *        if so load any CRLs available
     * @param cm WolfSSLCertManager to load CRLs into
     * @param certPath the CertPath being validated (for exception reporting)
     * @param certs list of certificates from certPath
     * @param pathCheckers list of registered CertPathCheckers
     * @param storeCrls receives the CertStore CRLs
     *
     * @return true if native CRL checking stays enabled for the path
     *
     * @throws CertPathValidatorException if error is encountered during
     *        revocation checking or CRL loading
     */
    private boolean checkRevocationEnabledAndLoadCRLs(PKIXParameters params,
        WolfSSLCertManager cm, CertPath certPath, List<X509Certificate> certs,
        List<PKIXCertPathChecker> pathCheckers, CertStoreCrls storeCrls)
        throws CertPathValidatorException {

        int failIndex = lastCertIndex(certs);
        List<CertStore> stores = null;
        boolean hasRevocationChecker = false;
        boolean preferCrls = false;
        boolean noFallback = false;
        WolfCryptPKIXRevocationChecker revChecker = null;

        if (params == null || cm == null) {
            throw new CertPathValidatorException(
                "PKIXParameters or WolfSSLCertManager is null");
        }

        /* Check if a PKIXRevocationChecker has been registered. If so, it
         * handles revocation checking and we only enable CRL in native
         * CertManager if PREFER_CRLS option is set. */
        if (pathCheckers != null) {
            for (PKIXCertPathChecker checker : pathCheckers) {
                if (checker instanceof WolfCryptPKIXRevocationChecker) {
                    hasRevocationChecker = true;
                    revChecker = (WolfCryptPKIXRevocationChecker)checker;
                    Set<PKIXRevocationChecker.Option> options =
                        revChecker.getOptions();
                    if (options != null) {
                        preferCrls = options.contains(
                            PKIXRevocationChecker.Option.PREFER_CRLS);
                        noFallback = options.contains(
                            PKIXRevocationChecker.Option.NO_FALLBACK);
                    }
                    break;
                }
            }
        }

        if (hasRevocationChecker && !preferCrls) {
            log("PKIXRevocationChecker registered, skipping CRL setup " +
                "(OCSP handles revocation)");
            return false;
        }

        if (params.isRevocationEnabled() || preferCrls) {
            log("revocation enabled or PREFER_CRLS checker registered, " +
                "checking for CRLs to load");

            if (!WolfCrypt.CrlEnabled()) {
                throw new CertPathValidatorException(
                    "CRL checking requested but native wolfCrypt CRL not " +
                    "compiled in");
            }

            /* Enable CRL in native WolfSSLCertManager */
            try {
                cm.CertManagerEnableCRL(WolfCrypt.WOLFSSL_CRL_CHECK);
            }
            catch (WolfCryptException e) {
                throw new CertPathValidatorException("Failed to enable CRL " +
                    "checking in native WolfSSLCertManager", e);
            }
            log("CRL support enabled in native WolfSSLCertManager");

            /* Create CRL selector to help match target X509Certificate */
            X509CRLSelector selector = new X509CRLSelector();
            selector.setCertificateChecking(certs.get(0));

            stores = params.getCertStores();
            try {
                for (CertStore store : stores) {
                    for (CRL crl : store.getCRLs(selector)) {
                        if (crl instanceof X509CRL) {
                            storeCrls.add((X509CRL)crl);
                        }
                    }
                }
            } catch (CertStoreException e) {
                throw new CertPathValidatorException(e);
            }

            /* No CRL and no PKIXRevocationChecker for OCSP leave revocation
             * status undetermined, so validation fails, per RFC 5280 */
            if (!storeCrls.hasPending()) {
                if (!hasRevocationChecker) {
                    throwUndeterminedRevocationStatus(
                        "Revocation checking enabled but no CRLs found in " +
                        "CertStores and no PKIXRevocationChecker configured " +
                        "for OCSP",
                        certPath, certs);
                }
                else {
                    handleMissingCrl(revChecker, noFallback, cm, certPath,
                        failIndex);
                }
                return false;
            }

            storeCrls.load(cm, null);
            if (storeCrls.hasPending()) {
                loadCrlSigners(params, cm, stores, storeCrls);
            }

            log(storeCrls.pendingCount() + " CertStore CRLs have not " +
                "loaded yet");
            return true;
        }

        log("revocation not enabled in PKIXParameters and no " +
            "PREFER_CRLS checker registered");
        return false;
    }

    /**
     * Load pending CRLs signed by CertStore CA certificates that verify from
     * the trust anchors.
     *
     * Verifies only CAs that may sign certificates and whose name matches the
     * issuer of a pending CRL or the issuer of such a CA. Works down from the
     * trust anchors one level per pass. Each pass verifies every candidate
     * against what earlier passes loaded, and only then loads the CAs that
     * verified, with the CRLs they sign. A CA thus never verifies against a
     * CA from its own pass, so each level's CRLs are in place before the next
     * pass checks the level below. A CRL that loads later can still revoke a
     * loaded CA, so checkCertStoreCrls() checks the loaded CAs again at the
     * end.
     *
     * Unloads the CAs afterwards, since CertStore certificates only verify
     * CRL signatures and the path must verify from the trust anchors alone.
     *
     * @param params PKIXParameters holding the trust anchors
     * @param cm WolfSSLCertManager holding the trust anchors
     * @param stores CertStores to search for CA certificates
     * @param storeCrls CertStore CRLs and the CAs loaded to verify them,
     *        updated in place
     *
     * @throws CertPathValidatorException if reading a CertStore fails or
     *         reloading the trust anchors fails
     */
    private void loadCrlSigners(PKIXParameters params, WolfSSLCertManager cm,
        List<CertStore> stores, CertStoreCrls storeCrls)
        throws CertPathValidatorException {

        boolean loaded = false;
        boolean added = false;
        X509CertSelector caSelector = new X509CertSelector();
        Set<X509Certificate> signers = new LinkedHashSet<X509Certificate>();
        Set<X500Principal> crlIssuers = null;
        List<X509Certificate> verified = new ArrayList<X509Certificate>();

        /* Match CAs with keyCertSign or with no KeyUsage */
        caSelector.setBasicConstraints(0);
        caSelector.setKeyUsage(
            new boolean[] { false, false, false, false, false, true });

        /* Collect candidate CAs from every CertStore */
        try {
            for (CertStore store : stores) {
                for (Certificate cert : store.getCertificates(caSelector)) {
                    if (cert instanceof X509Certificate) {
                        signers.add((X509Certificate)cert);
                    }
                }
            }
        } catch (CertStoreException e) {
            throw new CertPathValidatorException(
                "Failed to load certificates from CertStore", e);
        }

        while (storeCrls.hasPending()) {
            /* Find the issuers of the CRLs still pending, and the issuers
             * above them, since a CA verifies only once its issuer loads */
            crlIssuers = storeCrls.pendingIssuers();
            do {
                added = false;
                for (X509Certificate cert : signers) {
                    if (crlIssuers.contains(cert.getSubjectX500Principal())) {
                        added |= crlIssuers.add(cert.getIssuerX500Principal());
                    }
                }
            } while (added);

            /* Verify those candidates before loading any of them */
            verified.clear();
            for (X509Certificate cert : signers) {
                if (!crlIssuers.contains(cert.getSubjectX500Principal())) {
                    continue;
                }
                try {
                    checkAlgorithmConstraints(cert, -1, null);
                    cm.CertManagerVerify(cert);
                    verified.add(cert);
                } catch (CertPathValidatorException | WolfCryptException e) {
                    log("CertStore CA does not verify yet: " +
                        cert.getSubjectX500Principal().getName());
                }
            }

            /* Stop once no candidate verifies */
            if (verified.isEmpty()) {
                break;
            }

            /* Load the CAs that verified, with the CRLs they sign */
            signers.removeAll(verified);
            for (X509Certificate cert : verified) {
                storeCrls.addSigner(cert);
                loadVerifiedCa(cm, cert, storeCrls);
            }
            loaded = true;
        }

        /* Leave only the trust anchors and the loaded CRLs */
        if (loaded) {
            try {
                cm.CertManagerUnloadCAs();
            } catch (WolfCryptException e) {
                throw new CertPathValidatorException(
                    "Unable to unload CAs from native WolfSSLCertManager", e);
            }
            loadTrustAnchorsIntoCertManager(params, cm);
        }
    }

    /**
     * Validates the specified certification path using the provided
     * algorithm parameter set.
     *
     * General validation process follows:
     *   1. Sanitize CertPathParameters
     *       a. Verify not null and instanceof PKIXParameters
     *   2. Sanitize CertPath
     *       a. CertPath.getType() is "X.509"
     *       b. CertPath.getEncoding() contains "PkiPath"
     *   3. If wolfCrypt FIPS, verify params.getSigProvider() is wolfJCE
     *   4. Load TrustAnchors into WolfSSLCertManager, done before checker
     *      initialization since OCSP needs anchors to verify responses
     *   5. Initialize any registered CertPathCheckers
     *   6. Sanitize Certificate objects in CertPath chain
     *       a. Check target certificate constraints meet target cert
     *       b. Check cert policies are not used (not supported)
     *   7. Find the TrustAnchor of the path and check its key constraints
     *   8. Enable CRL if requested, load CRLs from getCertStores()
     *   9. Verify X.509 certificate chain from the trust anchor down,
     *      calling registered CertPathCheckers on each certificate
     *  10. Check the path against the CertStore CRLs
     *
     * @param certPath the CertPath to be validated. CertPath entries are
     *                 ordered from leaf/peer up the chain to CA/root last.
     *                 The certificate representing the last/final TrustAnchor
     *                 should not be part of the CertPath.
     * @param params the algorithm parameters to be used for validation
     *
     * @return the result of the validation
     *
     * @throws CertPathValidatorException if the CertPath does not validate
     * @throws InvalidAlgorithmParameterException if the parameters or type
     *         specified are unsupported or inappropriate for this
     *         CertPathValidator implementation.
     */
    @Override
    public CertPathValidatorResult engineValidate(
        CertPath certPath, CertPathParameters params)
        throws CertPathValidatorException, InvalidAlgorithmParameterException {

        int i = 0;
        PKIXParameters pkixParams = null;
        List<X509Certificate> certs = null;
        List<PKIXCertPathChecker> pathCheckers = null;
        CertStoreCrls storeCrls = new CertStoreCrls();
        boolean crlChecking = false;
        WolfSSLCertManager cm = null;
        TrustAnchor trustAnchor = null;

        log("entered engineValidate(), FIPS enabled: " + Fips.enabled);

        sanitizeCertPathParameters(params);
        sanitizeCertPath(certPath);

        pkixParams = (PKIXParameters)params;

        /* Check if any TrustAnchors have name constraints. Native wolfSSL
         * does not apply TrustAnchor name constraints during chain
         * verification, only name constraints from certificates in the
         * chain. To match SunJCE behavior, throw InvalidAlgorithmParameter
         * Exception if TrustAnchors have name constraints. */
        for (TrustAnchor anchor : pkixParams.getTrustAnchors()) {
            if (anchor.getNameConstraints() != null) {
                throw new InvalidAlgorithmParameterException(
                    "TrustAnchors with name constraints are not supported");
            }
        }

        /* If we are in FIPS mode, verify wolfJCE is the Signature provider
         * to help maintain FIPS compliance */
        if (Fips.enabled && !"wolfJCE".equals(pkixParams.getSigProvider())) {
            if (pkixParams.getSigProvider() == null) {
                /* Preferred Signature provider not set, set to wolfJCE */
                pkixParams.setSigProvider("wolfJCE");
            }
            else {
                throw new CertPathValidatorException(
                    "CertPathParameters Signature Provider must be wolfJCE " +
                    "when using wolfCrypt FIPS: " +
                    pkixParams.getSigProvider());
            }
        }

        /* Zero-length cert paths are valid per RFC 5280. This occurs when
         * CertPathBuilder determines the trust anchor itself is the target
         * (no intermediate certificates needed). Return success with the
         * trust anchor's public key. No need to create CertManager. */
        if (certPath.getCertificates().isEmpty()) {
            Set<TrustAnchor> anchors = pkixParams.getTrustAnchors();
            if (anchors == null || anchors.isEmpty()) {
                throw new CertPathValidatorException(
                    "No TrustAnchors in PKIXParameters");
            }

            /* Return first trust anchor for zero-length path */
            TrustAnchor anchor = anchors.iterator().next();
            X509Certificate anchorCert = anchor.getTrustedCert();
            if (anchorCert == null) {
                throw new CertPathValidatorException(
                    "TrustAnchor has no certificate for zero-length path");
            }
            log("Zero-length cert path, returning trust anchor: " +
                anchorCert.getSubjectX500Principal().getName());

            /* Check trust anchor public key constraints */
            checkTrustAnchorConstraints(anchor);

            return new PKIXCertPathValidatorResult(anchor, null,
                anchorCert.getPublicKey());
        }

        /* Use wolfSSL CertManager to do chain verification */
        try {
            cm = new WolfSSLCertManager();
        } catch (WolfCryptException e) {
            throw new CertPathValidatorException(
                "Failed to create native WolfSSLCertManager");
        }

        try {
            /* Get List of Certificate objects in CertPath, sanity check that
             * they are X509Certificate instances. Done before date override
             * callback registration since callback needs access to cert list */
            certs = new ArrayList<>();
            for (Certificate cert : certPath.getCertificates()) {
                if (cert instanceof X509Certificate) {
                    certs.add((X509Certificate) cert);
                }
            }

            /* Register verify callback to override date validation if
             * PKIXParameters specifies an override date. Callback checks certs
             * against the override date. */
            if (pkixParams.getDate() != null) {
                try {
                    cm.setVerifyCallback(new DateOverrideVerifyCallback(
                        pkixParams.getDate()));

                    log("Registered date override callback for validation " +
                        "date: " + pkixParams.getDate());

                } catch (WolfCryptException | CertificateException e) {
                    throw new CertPathValidatorException(
                        "Failed to register date override callback: " +
                        e.getMessage());
                }
            }

            /* Load trust anchors into CertManager from PKIXParameters. Done
             * before initializing cert path checkers since OCSP validation
             * requires trust anchors to verify responses. */
            loadTrustAnchorsIntoCertManager(pkixParams, cm);

            /* Initialize all PKIXCertPathCheckers before calling check().
             * Store returned list to use same checker instances for init() and
             * check(). */
            pathCheckers = initCertPathCheckers(pkixParams, cm);

            /* Sanity checks on certs from PKIXParameters constraints */
            for (i = 0; i < certs.size(); i++) {
                sanitizeX509Certificate(certs.get(i), i, certPath, pkixParams);
            }

            /* The CertManager lacks a disabled anchor, so check the anchor
             * of the path before the walk reports a missing signer */
            trustAnchor = findTrustAnchor(pkixParams,
                certs.get(certs.size() - 1));
            if (trustAnchor != null) {
                checkTrustAnchorConstraints(trustAnchor);
            }

            /* Enable CRL if PKIXParameters.isRevocationEnabled(), load any
             * CRLs found in PKIXParameters.getCertStores(). Done after trust
             * anchors loaded, since native wolfSSL will try to find/verify CRL
             * against trusted roots on load. Pass pathCheckers so we can skip
             * CRL setup when a PKIXRevocationChecker is handling revocation
             * via OCSP. */
            crlChecking = checkRevocationEnabledAndLoadCRLs(pkixParams, cm,
                certPath, certs, pathCheckers, storeCrls);

            /* Verify cert chain, calling CertPathCheckers on each cert */
            verifyCertChain(certPath, pkixParams, certs, cm, pathCheckers,
                storeCrls);
            checkCertStoreCrls(certPath, certs, storeCrls, crlChecking);

            if (trustAnchor == null) {
                throw new CertPathValidatorException(
                    "Unable to find matching trust anchor");
            }

        } finally {
            /* Free native WolfSSLCertManager resources */
            cm.free();
        }

        /* PolicyNode not returned, since certificate policies not supported */
        return new PKIXCertPathValidatorResult(trustAnchor, null,
            certs.get(0).getPublicKey());
    }

    /**
     * Returns a CertPathChecker that this implementation uses to check the
     * revocation status of certificates.
     *
     * This implementation returns a WolfCryptPKIXRevocationChecker that
     * supports both OCSP and CRL checking. The returned checker can be
     * customized with OCSP responder URLs, pre-loaded OCSP responses, and
     * various checking options before being passed to the validate() method
     * via PKIXParameters.addCertPathChecker().
     *
     * Note: The CertManager will be provided to the checker during certificate
     * path validation when the checker's init() method is called with the
     * appropriate parameters.
     *
     * @return a CertPathChecker object that this implementation uses to
     *         check the revocation status of certificates.
     */
    @Override
    public CertPathChecker engineGetRevocationChecker() {

        WolfCryptPKIXRevocationChecker checker =
            new WolfCryptPKIXRevocationChecker();

        return checker;
    }

    /**
     * Internal log function, called when debug is enabled.
     *
     * @param msg Log message to be printed
     */
    private static void log(String msg) {
        WolfCryptDebug.log(WolfCryptPKIXCertPathValidator.class,
            WolfCryptDebug.INFO, () -> msg);
    }
}


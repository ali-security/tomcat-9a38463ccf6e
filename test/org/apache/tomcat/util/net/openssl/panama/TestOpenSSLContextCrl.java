/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net.openssl.panama;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.LifecycleException;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.TesterSupport;

/*
 * With the FFM based OpenSSL implementation, a certificate revocation list (CRL) that cannot be loaded must be reported
 * so that the connector does not start. If the failure is only logged, the connector starts with CRL checking requested
 * but no CRL loaded and every revoked client certificate is accepted.
 *
 * The FFM classes are only compiled (and can only be used) on Java 22 and later so they are only referenced by name.
 * The tests are skipped if the FFM based OpenSSL implementation is not available.
 */
public class TestOpenSSLContextCrl extends TomcatBaseTest {

    private static final String FFM_IMPLEMENTATION_NAME =
            "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation";

    /*
     * A well formed PEM block that does not contain a valid CRL.
     */
    private static final String INVALID_CRL =
            "-----BEGIN X509 CRL-----\n" + "bm90LWEtdmFsaWQtQ1JM\n" + "-----END X509 CRL-----\n";


    /*
     * Control. A CRL that can be loaded must be accepted.
     */
    @Test
    public void testValidCrlFile() throws Exception {
        SSLHostConfig sslHostConfig = configureFfmClientCertContext();
        sslHostConfig.setCertificateRevocationListFile(new File(TesterSupport.EMPTY_CRL).getAbsolutePath());

        Tomcat tomcat = getTomcatInstance();
        tomcat.start();

        Assert.assertEquals(LifecycleState.STARTED, tomcat.getConnector().getState());
    }


    /*
     * The CRL file exists but does not contain a CRL that can be loaded.
     */
    @Test
    public void testInvalidCrlFile() throws Exception {
        SSLHostConfig sslHostConfig = configureFfmClientCertContext();
        File invalidCrl = File.createTempFile("invalid-crl-", ".pem", getTemporaryDirectory());
        addDeleteOnTearDown(invalidCrl);
        Files.write(invalidCrl.toPath(), INVALID_CRL.getBytes(StandardCharsets.US_ASCII));
        sslHostConfig.setCertificateRevocationListFile(invalidCrl.getAbsolutePath());

        doTestStartFails(invalidCrl.getAbsolutePath());
    }


    /*
     * The CRL directory can not be used by OpenSSL. (An empty directory name is passed to OpenSSL as is and OpenSSL
     * rejects it.)
     */
    @Test
    public void testInvalidCrlPath() throws Exception {
        SSLHostConfig sslHostConfig = configureFfmClientCertContext();
        sslHostConfig.setCertificateRevocationListPath("");

        doTestStartFails(null);
    }


    private SSLHostConfig configureFfmClientCertContext() {
        Tomcat tomcat = getTomcatInstance();
        // Skips the test if the FFM based OpenSSL implementation is not available
        TesterSupport.configureSSLImplementation(tomcat, FFM_IMPLEMENTATION_NAME, true);
        // Use OpenSSL (rather than JSSE) trust so that only OpenSSL processes the CRL configuration
        TesterSupport.configureClientCertContext(tomcat, true, TesterSupport.CA_CRL_CERT_PEM,
                TesterSupport.CLIENT_CRL_CERT_PEM, TesterSupport.CLIENT_CRL_REVOKED_CERT_PEM);
        return tomcat.getConnector().findSslHostConfigs()[0];
    }


    private void doTestStartFails(String crl) {
        Tomcat tomcat = getTomcatInstance();
        try {
            tomcat.start();
        } catch (LifecycleException e) {
            // Expected. The CRL could not be loaded and the failure was reported.
            Throwable rootCause = e;
            while (rootCause.getCause() != null) {
                rootCause = rootCause.getCause();
            }
            Assert.assertTrue(String.valueOf(rootCause), rootCause instanceof IllegalArgumentException);
            if (crl != null) {
                Assert.assertTrue(rootCause.getMessage(), rootCause.getMessage().contains(crl));
            }
            return;
        }
        Assert.fail("The connector started with a certificate revocation list that could not be loaded");
    }
}

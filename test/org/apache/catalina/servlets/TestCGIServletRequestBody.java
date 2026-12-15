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
package org.apache.catalina.servlets;

import java.io.File;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.SimpleHttpClient;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.compat.JrePlatform;

/*
 * Tests the passing of the request body to the CGI script via stdin. The CGI
 * script used for these tests echoes stdin until it reaches the end of the
 * input. If stdin is not closed by the CGI Servlet, the script (and the
 * request) never completes.
 */
public class TestCGIServletRequestBody extends TomcatBaseTest {

    private static final String SHELL = "/bin/sh";

    private static final String BODY = "Hello CGI request body";

    private static final String SCRIPT =
            "echo \"Content-Type: text/plain\"\n" +
            "echo \"\"\n" +
            "cat\n";


    @Test
    public void testPostWithContentLength() throws Exception {
        String request =
                "POST /cgi-bin/echo.sh HTTP/1.1" + SimpleHttpClient.CRLF +
                "Host: localhost" + SimpleHttpClient.CRLF +
                "Connection: close" + SimpleHttpClient.CRLF +
                "Content-Type: text/plain" + SimpleHttpClient.CRLF +
                "Content-Length: " + BODY.length() + SimpleHttpClient.CRLF +
                SimpleHttpClient.CRLF +
                BODY;
        doTest(request, BODY);
    }


    /*
     * CVE-2026-118436. A chunked request body means there is no content
     * length. The request body must still be passed to the CGI script and
     * stdin closed.
     */
    @Test
    public void testPostChunked() throws Exception {
        String request =
                "POST /cgi-bin/echo.sh HTTP/1.1" + SimpleHttpClient.CRLF +
                "Host: localhost" + SimpleHttpClient.CRLF +
                "Connection: close" + SimpleHttpClient.CRLF +
                "Content-Type: text/plain" + SimpleHttpClient.CRLF +
                "Transfer-Encoding: chunked" + SimpleHttpClient.CRLF +
                SimpleHttpClient.CRLF +
                Integer.toHexString(BODY.length()) + SimpleHttpClient.CRLF +
                BODY + SimpleHttpClient.CRLF +
                "0" + SimpleHttpClient.CRLF +
                SimpleHttpClient.CRLF;
        doTest(request, BODY);
    }


    /*
     * CVE-2026-118436. A request without a body must not leave the stdin of
     * the CGI script open.
     */
    @Test
    public void testGetNoBody() throws Exception {
        String request =
                "GET /cgi-bin/echo.sh HTTP/1.1" + SimpleHttpClient.CRLF +
                "Host: localhost" + SimpleHttpClient.CRLF +
                "Connection: close" + SimpleHttpClient.CRLF +
                SimpleHttpClient.CRLF;
        doTest(request, null);
    }


    private void doTest(String request, String expectedBody) throws Exception {
        Assume.assumeFalse("This test requires a POSIX shell", JrePlatform.IS_WINDOWS);
        Assume.assumeTrue("This test requires " + SHELL, new File(SHELL).canExecute());

        File appDir = new File(getTemporaryDirectory(), "cgi");
        addDeleteOnTearDown(appDir);
        File cgiDir = new File(appDir, "WEB-INF/cgi");
        Assert.assertTrue(cgiDir.mkdirs() || cgiDir.isDirectory());
        Files.write(new File(cgiDir, "echo.sh").toPath(), SCRIPT.getBytes(StandardCharsets.US_ASCII));

        Tomcat tomcat = getTomcatInstance();
        Context ctx = tomcat.addContext("", appDir.getAbsolutePath());

        Wrapper wrapper = Tomcat.addServlet(ctx, "cgi", new CGIServlet());
        wrapper.addInitParameter("executable", SHELL);
        wrapper.addInitParameter("cgiPathPrefix", "WEB-INF/cgi");
        wrapper.addInitParameter("passShellEnvironment", "true");
        ctx.addServletMappingDecoded("/cgi-bin/*", "cgi");

        tomcat.start();

        CGIClient client = new CGIClient();
        client.setPort(getPort());
        client.setRequest(new String[] { request });
        // Bounded so that a CGI script that never sees the end of stdin results in a test failure rather than a hang
        client.connect(10000, 10000);
        try {
            client.processRequest();
        } catch (SocketTimeoutException ste) {
            Assert.fail("The CGI script did not complete");
        } finally {
            client.disconnect();
        }

        Assert.assertTrue(client.getResponseLine(), client.isResponse200());
        if (expectedBody != null) {
            String responseBody = client.getResponseBody();
            Assert.assertTrue(responseBody, responseBody.contains(expectedBody));
        }
    }


    private static final class CGIClient extends SimpleHttpClient {

        @Override
        public boolean isResponseBodyOK() {
            return true;
        }
    }
}

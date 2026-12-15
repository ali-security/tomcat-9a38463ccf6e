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
package org.apache.catalina.connector;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.servlet.MultipartConfigElement;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/*
 * When multi-part processing fails after the parts have been written to the upload location (e.g. because the form
 * fields exceed maxPostSize) the temporary files must be cleaned up straight away rather than being left in the upload
 * location until GC runs.
 */
public class TestRequestPartCleanup extends TomcatBaseTest {

    private static final int MAX_POST_SIZE = 100;
    private static final String BOUNDARY = "----TestRequestPartCleanupBoundary";


    @Test
    public void testTempFilesRemovedAfterFailedUpload() throws Exception {
        // Form field larger than maxPostSize triggers a failure after the file part has been written to disk
        String result = doUpload(MAX_POST_SIZE * 2);
        Assert.assertEquals("FAILED-0", result);
    }


    @Test
    public void testTempFilesRetainedAfterSuccessfulUpload() throws Exception {
        // Control - confirms that the uploaded parts are written to the upload location
        String result = doUpload(1);
        Assert.assertTrue(result, result.startsWith("OK-"));
        Assert.assertNotEquals("OK-0", result);
    }


    private String doUpload(int fieldSize) throws Exception {
        Tomcat tomcat = getTomcatInstance();
        tomcat.getConnector().setMaxPostSize(MAX_POST_SIZE);

        File location = new File(getTemporaryDirectory(), "part-cleanup-" + System.nanoTime());
        Assert.assertTrue(location.mkdirs());
        addDeleteOnTearDown(location);

        Context ctx = getProgrammaticRootContext();
        Wrapper w = Tomcat.addServlet(ctx, "upload", new PartCleanupServlet(location));
        // Threshold of zero means every non-empty part is written to the upload location
        w.setMultipartConfigElement(new MultipartConfigElement(location.getAbsolutePath(), -1, -1, 0));
        ctx.addServletMappingDecoded("/upload", "upload");

        tomcat.start();

        StringBuilder field = new StringBuilder();
        for (int i = 0; i < fieldSize; i++) {
            field.append('a');
        }

        StringBuilder body = new StringBuilder();
        body.append("--").append(BOUNDARY).append("\r\n");
        body.append("Content-Disposition: form-data; name=\"file\"; filename=\"test.txt\"\r\n");
        body.append("Content-Type: text/plain\r\n");
        body.append("\r\n");
        body.append("This is the content of the uploaded file").append("\r\n");
        body.append("--").append(BOUNDARY).append("\r\n");
        body.append("Content-Disposition: form-data; name=\"field\"\r\n");
        body.append("\r\n");
        body.append(field).append("\r\n");
        body.append("--").append(BOUNDARY).append("--").append("\r\n");

        Map<String,List<String>> reqHead = new HashMap<>();
        List<String> contentType = new ArrayList<>();
        contentType.add("multipart/form-data; boundary=" + BOUNDARY);
        reqHead.put("Content-Type", contentType);

        ByteChunk bc = new ByteChunk();
        int rc = postUrl(body.toString().getBytes(StandardCharsets.ISO_8859_1),
                "http://localhost:" + getPort() + "/upload", bc, reqHead, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        return bc.toString().trim();
    }


    private static class PartCleanupServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final File location;

        PartCleanupServlet(File location) {
            this.location = location;
        }

        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            String status;
            try {
                req.getParts();
                status = "OK";
            } catch (IllegalStateException e) {
                status = "FAILED";
            }

            // Count the temporary files left in the upload location while the request is still in progress
            int count = 0;
            File[] files = location.listFiles();
            if (files != null) {
                for (File file : files) {
                    if (file.getName().startsWith("upload_") && file.getName().endsWith(".tmp")) {
                        count++;
                    }
                }
            }

            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");
            resp.getWriter().print(status + "-" + count);
        }
    }
}

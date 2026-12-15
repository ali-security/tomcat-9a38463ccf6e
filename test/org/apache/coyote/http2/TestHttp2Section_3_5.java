/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.io.IOException;
import java.net.SocketTimeoutException;

import org.junit.Assert;
import org.junit.Test;

public class TestHttp2Section_3_5 extends Http2TestBase {

    @Test
    public void testNoConnectionPreface() throws Exception {
        enableHttp2();
        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();

        // Server settings
        parser.readFrame();
        Assert.assertEquals("0-Settings-[3]-[200]\n" + "0-Settings-End\n", output.getTrace());
        output.clearTrace();

        // Should send client preface here. This will trigger an error.
        // Send two pings (2*(9+8)=34 bytes) as server looks for entire preface
        // of 24 bytes.
        sendPing();
        // Depending on timing, this ping may fail after the header has been
        // sent but before the ping body since:
        // 9 (ping 1 header) + 8 (ping 1 body) + 9 (ping 2 header) = 26 which
        // which is enough data for the server to determine that the preface is
        // invalid and close the connection. A subsequent attempt to send ping 2
        // body will fail.
        try {
            sendPing();
        } catch (IOException ignore) {
            // Ignore
        }

        // If the client preface had been valid, this would be an
        // acknowledgement. Of the settings. As the preface was invalid, it
        // should be a GOAWAY frame.
        try {
            parser.readFrame();
            Assert.assertTrue(output.getTrace(), output.getTrace().startsWith("0-Goaway-[1]-[1]-["));
        } catch (IOException ioe) {
            // Ignore
            // This is expected on some platforms and depends on timing. Once
            // the server closes the connection the client may see an exception
            // when trying to read the GOAWAY frame.
        }
    }


    /*
     * CVE-2026-116830. The connection preface is followed by a frame that is both of an unexpected type (not
     * SETTINGS) and larger than the maximum frame size. The frame size error is a connection error and must take
     * priority. The connection must be closed immediately rather than the server waiting for (or trying to read) a
     * payload that is larger than the buffer provided to read it.
     */
    @Test
    public void testConnectionPrefaceOversizedNonSettingsFrameHeaderOnly() throws Exception {
        doTestConnectionPrefaceOversizedNonSettingsFrame(false);
    }


    /*
     * CVE-2026-116830. As above but the oversized payload is also sent. With async IO this previously triggered an
     * endless read loop.
     */
    @Test
    public void testConnectionPrefaceOversizedNonSettingsFrame() throws Exception {
        doTestConnectionPrefaceOversizedNonSettingsFrame(true);
    }


    private void doTestConnectionPrefaceOversizedNonSettingsFrame(boolean sendPayload) throws Exception {
        /*
         * Use a server read timeout that is longer than the client read timeout so a server that is still waiting for
         * the payload (or stuck in a read loop) is detected by the client timing out.
         */
        enableHttp2(200, false, 30000, 10000, 25000, 5000, 5000);
        configureAndStartWebApplication();
        openClientConnection();
        s.setSoTimeout(10000);
        doHttpUpgrade();

        // Server settings
        parser.readFrame();
        Assert.assertEquals("0-Settings-[3]-[200]\n" + "0-Settings-End\n", output.getTrace());
        output.clearTrace();

        // Valid preface followed by a PING frame that exceeds the maximum frame size
        int payloadSize = ConnectionSettingsBase.DEFAULT_MAX_FRAME_SIZE + 1;
        byte[] frameHeader = new byte[9];
        ByteUtil.setThreeBytes(frameHeader, 0, payloadSize);
        frameHeader[3] = FrameType.PING.getIdByte();
        // No flags
        // Stream 0

        try {
            os.write(Http2Parser.CLIENT_PREFACE_START);
            os.write(frameHeader);
            if (sendPayload) {
                os.write(new byte[payloadSize]);
            }
            os.flush();
        } catch (IOException ioe) {
            // The server may close the connection before the client has finished writing
        }

        try {
            parser.readFrame();
            Assert.assertTrue(output.getTrace(), output.getTrace().startsWith("0-Goaway-"));
        } catch (SocketTimeoutException ste) {
            Assert.fail("The server did not close the connection");
        } catch (IOException ioe) {
            // Expected on some platforms / connectors and depends on timing. Once the server closes the connection,
            // the client may see an exception (e.g. end of stream or connection reset) rather than the GOAWAY frame.
        }
    }
}

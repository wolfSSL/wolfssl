/* wolfSSL-Test.cs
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

/* Tests for the wolfSSL C# TLS wrapper */

using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using wolfSSL.CSharp;

public class wolfSSL_Test_CSharp
{
    private static string ResolveCert(string name)
    {
        string[] candidates = new string[] {
            wolfssl.setPath(name),
            Path.Combine("certs", name),
            Path.Combine(Path.Combine("..", ".."), Path.Combine("certs", name)),
            Path.Combine(Path.Combine("..", ".."),
                Path.Combine(Path.Combine("..", ".."), Path.Combine("certs", name)))
        };

        for (int i = 0; i < candidates.Length; i++)
        {
            if (!string.IsNullOrEmpty(candidates[i]) && File.Exists(candidates[i]))
                return candidates[i];
        }
        return "";
    }

    private static bool ReadExact(IntPtr ssl, byte[] dst, int count)
    {
        int offset = 0;
        byte[] chunk = new byte[count];
        while (offset < count)
        {
            int n = wolfssl.read(ssl, chunk, count - offset);
            if (n <= 0)
                return false;
            Array.Copy(chunk, 0, dst, offset, n);
            offset += n;
        }
        return true;
    }

    private static int CheckStringBuilderEcho(IntPtr ssl, string text, int sz,
        string name)
    {
        byte[] expected = Encoding.Default.GetBytes(text);
        int ret = wolfssl.write(ssl, new StringBuilder(text), sz);
        if (ret != sz)
        {
            Console.Error.WriteLine(name + ": write returned " + ret +
                ", expected " + sz);
            return 1;
        }
        if (sz == 0)
            return 0;

        byte[] echoed = new byte[sz];
        if (!ReadExact(ssl, echoed, sz))
        {
            Console.Error.WriteLine(name + ": failed to read " + sz +
                " echoed byte(s)");
            return 1;
        }
        for (int i = 0; i < sz; i++)
        {
            if (echoed[i] != expected[i])
            {
                Console.Error.WriteLine(name + ": byte[" + i + "] expected 0x" +
                    expected[i].ToString("X2") + ", got 0x" +
                    echoed[i].ToString("X2"));
                return 1;
            }
        }
        return 0;
    }

    private static int CheckByteEcho(IntPtr ssl, byte[] data, int sz,
        string name)
    {
        int ret = wolfssl.write(ssl, data, sz);
        if (ret != sz)
        {
            Console.Error.WriteLine(name + ": write returned " + ret +
                ", expected " + sz);
            return 1;
        }
        if (sz == 0)
            return 0;

        byte[] echoed = new byte[sz];
        if (!ReadExact(ssl, echoed, sz))
        {
            Console.Error.WriteLine(name + ": failed to read " + sz +
                " echoed byte(s)");
            return 1;
        }
        for (int i = 0; i < sz; i++)
        {
            if (echoed[i] != data[i])
            {
                Console.Error.WriteLine(name + ": byte[" + i + "] expected 0x" +
                    data[i].ToString("X2") + ", got 0x" +
                    echoed[i].ToString("X2"));
                return 1;
            }
        }
        return 0;
    }

    private static int CheckRejectedWrite(IntPtr ssl, StringBuilder buf, int sz,
        string name)
    {
        int ret = wolfssl.write(ssl, buf, sz);
        if (ret != wolfssl.FAILURE)
        {
            Console.Error.WriteLine(name + ": expected FAILURE, got " + ret);
            return 1;
        }
        return CheckByteEcho(ssl, new byte[] { 0x21 }, 1, name + " sync");
    }

    private static int CheckRejectedByteWrite(IntPtr ssl, byte[] buf, int sz,
        string name)
    {
        int ret = wolfssl.write(ssl, buf, sz);
        if (ret != wolfssl.FAILURE)
        {
            Console.Error.WriteLine(name + ": expected FAILURE, got " + ret);
            return 1;
        }
        return CheckByteEcho(ssl, new byte[] { 0x21 }, 1, name + " sync");
    }

    private static int RunLoopbackReadWriteTests(out bool serverStopped)
    {
        serverStopped = true;
        string serverCert = ResolveCert("server-cert.pem");
        string serverKey = ResolveCert("server-key.pem");
        string caCert = ResolveCert("ca-cert.pem");
        if (serverCert == "" || serverKey == "" || caCert == "")
        {
            Console.Error.WriteLine("Could not locate wolfSSL test certificates");
            return 1;
        }

        IntPtr serverCtx = wolfssl.CTX_new(wolfssl.usev23_server());
        IntPtr clientCtx = wolfssl.CTX_new(wolfssl.usev23_client());
        if (serverCtx == IntPtr.Zero || clientCtx == IntPtr.Zero)
        {
            Console.Error.WriteLine("Could not create wolfSSL contexts");
            if (serverCtx != IntPtr.Zero)
                wolfssl.CTX_free(serverCtx);
            if (clientCtx != IntPtr.Zero)
                wolfssl.CTX_free(clientCtx);
            return 1;
        }

        if (wolfssl.CTX_use_certificate_file(serverCtx, serverCert,
                wolfssl.SSL_FILETYPE_PEM) != wolfssl.SUCCESS ||
            wolfssl.CTX_use_PrivateKey_file(serverCtx, serverKey,
                wolfssl.SSL_FILETYPE_PEM) != wolfssl.SUCCESS ||
            wolfssl.CTX_load_verify_locations(clientCtx, caCert, null) !=
                wolfssl.SUCCESS)
        {
            Console.Error.WriteLine("Could not load certificates into contexts");
            wolfssl.CTX_free(serverCtx);
            wolfssl.CTX_free(clientCtx);
            return 1;
        }

        TcpListener listener = null;
        Thread serverThread = null;
        int serverErr = 0;
        int failures = 0;

        try
        {
            listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;

            serverThread = new Thread(delegate()
            {
                Socket srvSock = null;
                IntPtr srvSsl = IntPtr.Zero;
                try
                {
                    srvSock = listener.AcceptSocket();
                    srvSock.ReceiveTimeout = 5000;
                    srvSock.SendTimeout = 5000;
                    srvSsl = wolfssl.new_ssl(serverCtx);
                    if (srvSsl == IntPtr.Zero ||
                        wolfssl.set_fd(srvSsl, srvSock) != wolfssl.SUCCESS ||
                        wolfssl.accept(srvSsl) != wolfssl.SUCCESS)
                    {
                        serverErr = 1;
                        return;
                    }

                    byte[] buf = new byte[1024];
                    while (true)
                    {
                        int n = wolfssl.read(srvSsl, buf, buf.Length);
                        if (n <= 0)
                            break;
                        if (wolfssl.write(srvSsl, buf, n) != n)
                        {
                            serverErr = 1;
                            break;
                        }
                    }
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("Server error: " + ex.Message);
                    serverErr = 1;
                }
                finally
                {
                    if (srvSsl != IntPtr.Zero)
                        wolfssl.free(srvSsl);
                    if (srvSock != null)
                        srvSock.Close();
                }
            });
            serverThread.IsBackground = true;
            serverThread.Start();
            serverStopped = false;

            Socket cliSock = null;
            IntPtr cliSsl = IntPtr.Zero;
            try
            {
                cliSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream,
                    ProtocolType.Tcp);
                cliSock.ReceiveTimeout = 5000;
                cliSock.SendTimeout = 5000;
                cliSock.Connect(IPAddress.Loopback, port);

                cliSsl = wolfssl.new_ssl(clientCtx);
                if (cliSsl == IntPtr.Zero ||
                    wolfssl.set_fd(cliSsl, cliSock) != wolfssl.SUCCESS ||
                    wolfssl.connect(cliSsl) != wolfssl.SUCCESS)
                {
                    Console.Error.WriteLine("Client TLS handshake failed");
                    failures++;
                }
                else
                {
                    /* StringBuilder write tests */
                    failures += CheckStringBuilderEcho(cliSsl, "hello", 5,
                        "StringBuilder valid ASCII");
                    failures += CheckStringBuilderEcho(cliSsl, "abcdef", 3,
                        "StringBuilder size below text length");
                    failures += CheckStringBuilderEcho(cliSsl, "\u00e9", 1,
                        "StringBuilder non-ASCII character count");
                    failures += CheckStringBuilderEcho(cliSsl, "\u00e9",
                        Encoding.Default.GetByteCount("\u00e9"),
                        "StringBuilder non-ASCII encoded byte count");
                    failures += CheckStringBuilderEcho(cliSsl,
                        new string('\u00e9', 4096), 1,
                        "StringBuilder large non-ASCII with small sz");
                    failures += CheckStringBuilderEcho(cliSsl,
                        new string('A', 4096), 1,
                        "StringBuilder large ASCII with small sz");
                    failures += CheckStringBuilderEcho(cliSsl, "abc", 0,
                        "StringBuilder zero length non-empty");
                    failures += CheckStringBuilderEcho(cliSsl, "", 0,
                        "StringBuilder zero length empty");

                    failures += CheckRejectedWrite(cliSsl, new StringBuilder("a"),
                        3, "StringBuilder size above encoded text");
                    failures += CheckRejectedWrite(cliSsl, new StringBuilder("a"),
                        -1, "StringBuilder negative size");
                    failures += CheckRejectedWrite(cliSsl, null, 1,
                        "StringBuilder null buffer");

                    /* byte[] write tests */
                    failures += CheckByteEcho(cliSsl, new byte[] { 0xC3, 0xA9 }, 2,
                        "byte[] full write");
                    failures += CheckByteEcho(cliSsl,
                        new byte[] { 0x11, 0x22, 0x33 }, 2,
                        "byte[] partial write");
                    failures += CheckByteEcho(cliSsl, new byte[] { 0x11 }, 0,
                        "byte[] zero length write");

                    failures += CheckRejectedByteWrite(cliSsl, new byte[] { 0x11 },
                        3, "byte[] size above buffer length");
                    failures += CheckRejectedByteWrite(cliSsl, new byte[] { 0x11 },
                        -1, "byte[] negative size");
                    failures += CheckRejectedByteWrite(cliSsl, null, 1,
                        "byte[] null buffer");

                    /* StringBuilder read round-trip and read bounds checks */
                    if (wolfssl.write(cliSsl, new byte[] { 0xC3, 0xA9 }, 2) != 2)
                    {
                        Console.Error.WriteLine("StringBuilder read setup write failed");
                        failures++;
                    }
                    else
                    {
                        StringBuilder sb = new StringBuilder(4);
                        int n = wolfssl.read(cliSsl, sb, 2);
                        if (n != 2 || sb.Length != 2 ||
                            sb[0] != '\u00C3' || sb[1] != '\u00A9')
                        {
                            Console.Error.WriteLine("StringBuilder read mismatch: n=" + n);
                            failures++;
                        }
                    }

                    /* Queue 4 echoed bytes before rejected reads so that any
                     * missing guard would consume data or fail instead of
                     * returning 0 on timeout. */
                    byte[] queued = new byte[] { 0x5A, 0x5B, 0x5C, 0x5D };
                    if (wolfssl.write(cliSsl, queued, queued.Length) != queued.Length)
                    {
                        Console.Error.WriteLine("Rejected read setup write failed");
                        failures++;
                    }
                    else
                    {
                        if (wolfssl.read(cliSsl, (byte[])null, 1) != wolfssl.FAILURE)
                        {
                            Console.Error.WriteLine("byte[] read null buffer not rejected");
                            failures++;
                        }
                        if (wolfssl.read(cliSsl, new byte[2], -1) != wolfssl.FAILURE)
                        {
                            Console.Error.WriteLine("byte[] read negative size not rejected");
                            failures++;
                        }
                        if (wolfssl.read(cliSsl, new byte[2], 4) != wolfssl.FAILURE)
                        {
                            Console.Error.WriteLine("byte[] read size above buffer not rejected");
                            failures++;
                        }
                        if (wolfssl.read(cliSsl, (StringBuilder)null, 1) != wolfssl.FAILURE)
                        {
                            Console.Error.WriteLine("StringBuilder read null buffer not rejected");
                            failures++;
                        }
                        if (wolfssl.read(cliSsl, new StringBuilder(4), -1) != wolfssl.FAILURE)
                        {
                            Console.Error.WriteLine("StringBuilder read negative size not rejected");
                            failures++;
                        }

                        byte[] after = new byte[queued.Length];
                        if (!ReadExact(cliSsl, after, after.Length))
                        {
                            Console.Error.WriteLine("Queued bytes lost after rejected reads");
                            failures++;
                        }
                        else
                        {
                            for (int i = 0; i < queued.Length; i++)
                            {
                                if (after[i] != queued[i])
                                {
                                    Console.Error.WriteLine("Queued byte[" + i + "] expected 0x" +
                                        queued[i].ToString("X2") + ", got 0x" +
                                        after[i].ToString("X2"));
                                    failures++;
                                    break;
                                }
                            }
                        }
                    }

                    wolfssl.shutdown(cliSsl);
                }
            }
            finally
            {
                if (cliSsl != IntPtr.Zero)
                    wolfssl.free(cliSsl);
                if (cliSock != null)
                    cliSock.Close();
            }
        }
        finally
        {
            if (listener != null)
                listener.Stop();
            if (serverThread != null)
            {
                serverStopped = serverThread.Join(10000);
                if (!serverStopped)
                {
                    Console.Error.WriteLine("Server thread timed out");
                    failures++;
                }
            }
            if (serverStopped)
                wolfssl.CTX_free(serverCtx);
            wolfssl.CTX_free(clientCtx);
        }

        return failures + serverErr;
    }

#if !WindowsCE
    /* WindowsCE only provides the string overload of get_ciphers */
    private static int CheckGetCiphers(StringBuilder list, int sz,
        bool expectSuccess, string name)
    {
        int ret = wolfssl.get_ciphers(list, sz);
        if ((ret == wolfssl.SUCCESS) != expectSuccess ||
            (expectSuccess && list.Length == 0))
        {
            Console.Error.WriteLine(name + ": unexpected return " + ret);
            return 1;
        }
        return 0;
    }

    private static int RunGetCiphersTests()
    {
        int failures = 0;

        failures += CheckGetCiphers(new StringBuilder(4096), 4096, true,
            "get_ciphers valid");
        failures += CheckGetCiphers(new StringBuilder(1), 4096, false,
            "get_ciphers size above capacity");
        failures += CheckGetCiphers(new StringBuilder(16), 17, false,
            "get_ciphers size one above capacity");
        failures += CheckGetCiphers(new StringBuilder(16), 16, false,
            "get_ciphers list too small for ciphers");
        failures += CheckGetCiphers(new StringBuilder(1), -1, false,
            "get_ciphers negative size");
        failures += CheckGetCiphers(null, 1, false, "get_ciphers null list");

        return failures;
    }
#endif

    public static int Main(string[] args)
    {
        try
        {
            bool serverStopped;
            wolfssl.Init();
            int failures = RunLoopbackReadWriteTests(out serverStopped);
#if !WindowsCE
            failures += RunGetCiphersTests();
#endif
            if (serverStopped)
                wolfssl.Cleanup();

            if (failures != 0)
            {
                Console.Error.WriteLine("FAIL: " + failures + " wolfSSL C# test(s) failed");
                return 1;
            }
            Console.WriteLine("PASS: wolfSSL C# wrapper tests passed");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("An error occurred: " + ex.Message);
            return 1;
        }
    }
}

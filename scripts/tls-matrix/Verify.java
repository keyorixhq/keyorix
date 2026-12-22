// Verify.java -- the Java verifier of scripts/tls-matrix/run.sh (ADR-126 section 3).
// Usage: java Verify.java <trust.pem> <port> <hostname>
// Connects to 127.0.0.1:<port>, checks the chain against ONLY the certificates in
// trust.pem and the server name against <hostname> (HTTPS endpoint identification,
// DNS or IP). Prints "accept" (exit 0) or "reject: <exception>" (exit 1).
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

public class Verify {
    public static void main(String[] a) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        try (InputStream in = Files.newInputStream(Path.of(a[0]))) {
            int i = 0;
            for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                ks.setCertificateEntry("ca" + i++, c);
            }
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(null, tmf.getTrustManagers(), null);
        int port = Integer.parseInt(a[1]);
        String host = a[2];
        // The plain socket is only the TCP leg, layered with TLS at once below: it pins the
        // connection to 127.0.0.1 while keeping <hostname> for SNI and identity checks.
        // nosemgrep: java.lang.security.audit.crypto.unencrypted-socket.unencrypted-socket
        try (Socket plain = new Socket(InetAddress.getByAddress(new byte[] {127, 0, 0, 1}), port);
             SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(plain, host, port, true)) {
            SSLParameters p = s.getSSLParameters();
            p.setEndpointIdentificationAlgorithm("HTTPS");
            s.setSSLParameters(p);
            s.startHandshake();
            System.out.println("accept");
        } catch (Exception e) {
            System.out.println("reject: " + e);
            System.exit(1);
        }
    }
}

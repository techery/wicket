package wicket.proxy;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Authenticator;
import java.net.PasswordAuthentication;
import java.net.URI;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * Points a JVM at the proxy of a wicket run. A JVM reads no proxy variable
 * and has no setting for a proxy's password, so a tool written in Java would
 * connect directly, which the sandbox refuses, or reach the proxy without
 * the run's login. This agent is named in JAVA_TOOL_OPTIONS and runs before
 * the program: it takes the proxy's address and login from HTTPS_PROXY and
 * the certificates to trust from WICKET_CA_FILE, and sets what the JVM's own
 * HTTP client reads. A property given on the command line is left alone.
 *
 * It is written for Java 8 and later and uses nothing outside java.base.
 */
public final class ProxyAgent {
    private ProxyAgent() {}

    public static void premain(String arguments) {
        try {
            proxy();
        } catch (Throwable problem) {
            System.err.println("wicket: this JVM was not pointed at the run's proxy: " + problem);
        }
        try {
            trust();
        } catch (Throwable problem) {
            System.err.println("wicket: this JVM was not given the run's certificates: " + problem);
        }
    }

    private static String variable(String... names) {
        for (String name : names) {
            String value = System.getenv(name);
            if (value != null && !value.isEmpty()) {
                return value;
            }
        }
        return null;
    }

    private static void unlessSet(String property, String value) {
        if (System.getProperty(property) == null) {
            System.setProperty(property, value);
        }
    }

    private static void proxy() throws Exception {
        String address = variable("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy");
        if (address == null) {
            return;
        }
        URI uri = new URI(address);
        final String host = uri.getHost();
        final int port = uri.getPort();
        if (host == null || port <= 0) {
            return;
        }
        // Whoever names a proxy on the command line has chosen another one.
        boolean ours = System.getProperty("http.proxyHost") == null
                && System.getProperty("https.proxyHost") == null;
        if (!ours) {
            return;
        }
        for (String scheme : new String[] {"http", "https"}) {
            System.setProperty(scheme + ".proxyHost", host);
            System.setProperty(scheme + ".proxyPort", Integer.toString(port));
        }
        // The same hosts stay direct as for every other client of the run.
        StringBuilder direct = new StringBuilder();
        String listed = variable("NO_PROXY", "no_proxy");
        for (String name : (listed == null ? "localhost,127.0.0.1,::1" : listed).split(",")) {
            name = name.trim();
            if (name.isEmpty()) {
                continue;
            }
            if (direct.length() > 0) {
                direct.append('|');
            }
            direct.append(name.startsWith(".") ? "*" + name : name);
            if (name.indexOf(':') >= 0 && !name.startsWith("[")) {
                direct.append("|[").append(name).append(']');
            }
        }
        unlessSet("http.nonProxyHosts", direct.toString());
        String login = uri.getRawUserInfo();
        if (login == null || login.indexOf(':') < 0) {
            return;
        }
        final String user = login.substring(0, login.indexOf(':'));
        final String password = login.substring(login.indexOf(':') + 1);
        // A JVM does not send a password to a proxy for a tunnel unless
        // these lists of refused schemes are emptied.
        unlessSet("jdk.http.auth.tunneling.disabledSchemes", "");
        unlessSet("jdk.http.auth.proxying.disabledSchemes", "");
        // Some build tools read the login from properties of their own.
        for (String scheme : new String[] {"http", "https"}) {
            unlessSet(scheme + ".proxyUser", user);
            unlessSet(scheme + ".proxyPassword", password);
        }
        Authenticator.setDefault(new Authenticator() {
            @Override
            protected PasswordAuthentication getPasswordAuthentication() {
                // The login is for this proxy and for nothing else that asks.
                if (getRequestorType() != RequestorType.PROXY || getRequestingPort() != port) {
                    return null;
                }
                String asking = getRequestingHost();
                if (asking != null && !asking.equalsIgnoreCase(host)
                        && !(getRequestingSite() != null && getRequestingSite().isLoopbackAddress())) {
                    return null;
                }
                return new PasswordAuthentication(user, password.toCharArray());
            }
        });
    }

    private static void trust() throws Exception {
        String file = variable("WICKET_CA_FILE");
        if (file == null || System.getProperty("javax.net.ssl.trustStore") != null) {
            return;
        }
        // One store for each Java installation of the run, made by the first
        // JVM that needs it: the installation's own authorities and the run's.
        String home = System.getProperty("java.home", "");
        File store = new File(System.getProperty("java.io.tmpdir"),
                "wicket-trust-" + Integer.toHexString(home.hashCode()) + ".keystore");
        char[] password = "changeit".toCharArray();
        // The kind every release of Java reads and writes by default.
        String kind = KeyStore.getDefaultType();
        if (!store.isFile()) {
            KeyStore keys = KeyStore.getInstance(kind);
            keys.load(null, null);
            TrustManagerFactory factory =
                    TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            factory.init((KeyStore) null);
            int count = 0;
            for (TrustManager manager : factory.getTrustManagers()) {
                if (manager instanceof X509TrustManager) {
                    for (X509Certificate issuer : ((X509TrustManager) manager).getAcceptedIssuers()) {
                        keys.setCertificateEntry("installed-" + count++, issuer);
                    }
                }
            }
            InputStream input = new FileInputStream(file);
            try {
                for (Certificate added
                        : CertificateFactory.getInstance("X.509").generateCertificates(input)) {
                    keys.setCertificateEntry("wicket-" + count++, added);
                }
            } finally {
                input.close();
            }
            // Written beside its place and moved there, so another JVM of
            // the run never reads half a store.
            File partial = File.createTempFile("wicket-trust", ".part", store.getParentFile());
            OutputStream output = new FileOutputStream(partial);
            try {
                keys.store(output, password);
            } finally {
                output.close();
            }
            if (!partial.renameTo(store)) {
                partial.delete();
            }
        }
        if (store.isFile()) {
            System.setProperty("javax.net.ssl.trustStore", store.getPath());
            System.setProperty("javax.net.ssl.trustStorePassword", "changeit");
            System.setProperty("javax.net.ssl.trustStoreType", kind);
        }
    }
}

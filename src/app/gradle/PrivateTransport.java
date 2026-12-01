package wicket.gradle;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.*;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.*;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;

/** IP-shaped identifiers for Gradle's wire format. All I/O uses real JDK Unix-domain channels. */
public final class PrivateTransport {
    private static Path directory;
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();

    static void initialize(String path) {
        directory = Path.of(path);
    }

    private static Path endpoint(int id) {
        return directory.resolve(Integer.toString(id)).resolve("ipc");
    }

    public static ServerSocket socket(ServerSocketChannel channel) throws IOException {
        return new ServerSocket() {
            @Override
            public void bind(SocketAddress requested) throws IOException {
                if (!(requested instanceof InetSocketAddress inet) || inet.getPort() != 0
                    || inet.getAddress() == null || !inet.getAddress().isLoopbackAddress()) {
                    throw new BindException("Expected a Gradle loopback listener on port zero");
                }
                for (int attempt = 0; attempt < 64; attempt++) {
                    int id = ThreadLocalRandom.current().nextInt(1, 65536);
                    Path path = endpoint(id);
                    try {
                        Files.createDirectory(path.getParent());
                    } catch (FileAlreadyExistsException collision) {
                        continue;
                    }
                    channel.bind(UnixDomainSocketAddress.of(path));
                    return;
                }
                throw new BindException("Cannot allocate a private Gradle worker endpoint");
            }

            @Override
            public int getLocalPort() {
                try {
                    return address(channel.getLocalAddress()).getPort();
                } catch (IOException failure) {
                    throw new UncheckedIOException(failure);
                }
            }
        };
    }

    public static Socket socket(SocketChannel channel) {
        return new Socket() {
            @Override
            public void connect(SocketAddress requested, int timeout) throws IOException {
                if (!(requested instanceof InetSocketAddress inet) || inet.getAddress() == null
                    || !inet.getAddress().isLoopbackAddress() || inet.getPort() == 0) {
                    throw new ConnectException("Expected a private Gradle worker endpoint");
                }
                connectLocal(channel, UnixDomainSocketAddress.of(endpoint(inet.getPort())), timeout);
            }

            @Override
            public SocketAddress getRemoteSocketAddress() {
                try {
                    return address(channel.getRemoteAddress());
                } catch (IOException failure) {
                    throw new UncheckedIOException(failure);
                }
            }

            @Override
            public SocketAddress getLocalSocketAddress() {
                try {
                    return address(channel.getLocalAddress());
                } catch (IOException failure) {
                    throw new UncheckedIOException(failure);
                }
            }
        };
    }

    private static void connectLocal(SocketChannel channel, UnixDomainSocketAddress peer, int timeout)
            throws IOException {
        if (timeout == 0) {
            channel.connect(peer);
            return;
        }
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeout);
        channel.configureBlocking(false);
        try (Selector selector = Selector.open()) {
            if (channel.connect(peer)) return;
            channel.register(selector, SelectionKey.OP_CONNECT);
            while (!channel.finishConnect()) {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) throw new SocketTimeoutException("Gradle worker connect timed out");
                selector.select(Math.max(1, TimeUnit.NANOSECONDS.toMillis(remaining)));
                selector.selectedKeys().clear();
            }
        } finally {
            if (channel.isOpen()) channel.configureBlocking(true);
        }
    }

    private static InetSocketAddress address(SocketAddress address) throws IOException {
        if (!(address instanceof UnixDomainSocketAddress unix)) throw new IOException("Expected a Unix socket");
        Path path = unix.getPath();
        if (path.toString().isEmpty()) return new InetSocketAddress(LOOPBACK, 0);
        Path parent = path.getParent();
        if (parent == null || !directory.equals(parent.getParent()) || !path.getFileName().toString().equals("ipc")) {
            throw new IOException("Unexpected Gradle worker socket location");
        }
        return new InetSocketAddress(LOOPBACK, Integer.parseInt(parent.getFileName().toString()));
    }
}

package wicket.gradle;

import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassTransform;
import java.lang.classfile.CodeTransform;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;
import java.util.Set;

import static java.lang.classfile.Opcode.INVOKESTATIC;
import static java.lang.classfile.Opcode.INVOKEVIRTUAL;

/** Adapt only Gradle's worker transport. The JDK and project sockets keep their ordinary semantics. */
public final class WorkerAgent implements ClassFileTransformer {
    private static final String PACKAGE = "org/gradle/internal/remote/internal/inet/";
    private static final Set<String> TYPES = Set.of(
        "TcpIncomingConnector", "TcpIncomingConnector$Receiver", "TcpOutgoingConnector",
        "SocketConnection", "SocketConnectCompletion"
    );
    private static final ClassDesc SERVER = ClassDesc.of("java.nio.channels.ServerSocketChannel");
    private static final ClassDesc CLIENT = ClassDesc.of("java.nio.channels.SocketChannel");
    private static final ClassDesc TRANSPORT = ClassDesc.of("wicket.gradle.PrivateTransport");

    public static void premain(String options, Instrumentation instrumentation) {
        PrivateTransport.initialize(options);
        instrumentation.addTransformer(new WorkerAgent());
    }

    @Override
    public byte[] transform(ClassLoader loader, String name, Class<?> previous,
                            ProtectionDomain domain, byte[] bytes) {
        if (name == null) return null;
        // The worker bootstrap may relocate Gradle classes under "worker/".
        String original = name.startsWith("worker/") ? name.substring("worker/".length()) : name;
        if (!original.startsWith(PACKAGE) || !TYPES.contains(original.substring(PACKAGE.length()))) {
            return null;
        }
        var format = ClassFile.of();
        return format.transformClass(format.parse(bytes), ClassTransform.transformingMethodBodies(REWRITE));
    }

    private static final CodeTransform REWRITE = (code, instruction) -> {
        if (instruction instanceof InvokeInstruction call) {
            var owner = call.owner().asSymbol();
            var method = call.name().stringValue();
            var type = call.typeSymbol();
            if ((owner.equals(SERVER) || owner.equals(CLIENT)) && type.parameterCount() == 0) {
                if (call.opcode() == INVOKESTATIC && method.equals("open") && type.returnType().equals(owner)) {
                    code.getstatic(ClassDesc.of("java.net.StandardProtocolFamily"), "UNIX",
                                   ClassDesc.of("java.net.StandardProtocolFamily"));
                    code.invokestatic(owner, "open", MethodTypeDesc.of(owner, ClassDesc.of("java.net.ProtocolFamily")));
                    return;
                }
                if (call.opcode() == INVOKEVIRTUAL && method.equals("socket")) {
                    code.invokestatic(TRANSPORT, "socket", MethodTypeDesc.of(type.returnType(), owner));
                    return;
                }
            }
        }
        code.with(instruction);
    };
}

"""Run an unmodified Gradle wrapper, real forked JUnit tests, and live host listeners."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET


def run(account, project, options, *command, expected=0):
    args = ["wicket", "--policy", "gradle", "--toolchain", os.environ["WICKET_TEST_JDK"],
            *options, "--", *command]
    env = dict(os.environ, WICKET_FIXTURE_ACCOUNT=str(account), WICKET_FIXTURE_ARGS=json.dumps(args))
    result = subprocess.run([sys.argv[1], "--exact", "app::permissions_end_to_end", "--nocapture"],
                            cwd=project, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, timeout=180)
    if result.returncode != expected:
        failures = [e.get("message") for f in project.glob("build/test-results/test/TEST-*.xml")
                    for e in ET.parse(f).iter("failure")]
        raise AssertionError(f"{command}: expected {expected}, got {result.returncode}\n"
                             f"{result.stdout}\nJUnit failures: {failures}")


def junit_jars(project):
    cache = Path(os.environ["WICKET_TEST_JUNIT_CACHE"]) / "modules-2/files-2.1"
    libs = project / "libs"
    libs.mkdir()
    for group, version, modules in [
        ("org.junit.jupiter", "5.11.4", ["junit-jupiter-api", "junit-jupiter-engine"]),
        ("org.junit.platform", "1.11.4", ["junit-platform-commons", "junit-platform-engine",
                                          "junit-platform-launcher"]),
        ("org.opentest4j", "1.3.0", ["opentest4j"]),
        ("org.apiguardian", "1.1.2", ["apiguardian-api"]),
    ]:
        for module in modules:
            jars = list((cache / group / module / version).glob(f"*/{module}-{version}.jar"))
            assert len(jars) == 1, f"expected one cached {module}-{version}.jar in {cache}, found {len(jars)}"
            jar = jars[0]
            shutil.copyfile(jar, libs / jar.name)


def prepare_wrapper(root, account, project):
    distro = Path(os.environ["WICKET_TEST_GRADLE"]).resolve(strict=True)
    archive = Path(os.environ["WICKET_TEST_GRADLE_ZIP"]).resolve(strict=True)
    local_zip = root / (distro.name + "-bin.zip")
    shutil.copyfile(archive, local_zip)
    digest = hashlib.sha256()
    with local_zip.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    (project / "settings.gradle").write_text("rootProject.name = 'worker-test'")
    run(account, project, ["--toolchain", str(distro), "--read", str(local_zip)],
        "gradle", "wrapper", "--gradle-distribution-url", local_zip.as_uri(),
        "--gradle-distribution-sha256-sum", digest.hexdigest())
    assert (project / "gradle/wrapper/gradle-wrapper.jar").is_file()
    # Provision just the wrapper distribution in the generated, empty project.
    # This never runs project build scripts or uses a real user's Gradle home.
    props = project / "gradle/wrapper/gradle-wrapper.properties"
    props.write_text(props.read_text().replace("=GRADLE_USER_HOME", "=PROJECT")
                     .replace("=wrapper/dists", "=.gradle/wrapper/dists"))
    env = {"HOME": str(account), "JAVA_HOME": os.environ["WICKET_TEST_JDK"],
           "PATH": "/usr/bin:/bin", "GRADLE_USER_HOME": str(root / "bootstrap-home")}
    subprocess.run(["./gradlew", "--version"], env=env, cwd=project, check=True, timeout=90)
    local_zip.unlink()


def write_tests(project, port, unix_path):
    junit_jars(project)
    (project / "build.gradle").write_text("""
plugins { id 'java' }
dependencies { testImplementation fileTree(dir: 'libs', include: '*.jar') }
test {
    useJUnitPlatform()
    maxParallelForks = 2
    forkEvery = 1
    systemProperty 'wicket.fail', project.hasProperty('expectFailure')
}
""")
    source = project / "src/test/java"
    source.mkdir(parents=True)
    (source / "IsolationTest.java").write_text("""
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import java.io.IOException;
import java.net.*;
import java.nio.channels.SocketChannel;
import java.nio.file.*;
import org.junit.jupiter.api.function.Executable;

class IsolationTest {
    static void denied(Executable operation) {
        IOException e = assertThrows(IOException.class, operation);
        assertTrue(e.getMessage().contains("Operation not permitted")
            || e.getMessage().contains("Permission denied"), e.toString());
    }

    @Test void hostResourcesStayPrivate() throws Exception {
        assertNotNull(System.getProperty("org.gradle.test.worker"));
        denied(() -> { try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", PORT), 2000);
        } });
        denied(() -> { try (ServerSocket s = new ServerSocket()) {
            s.bind(new InetSocketAddress("127.0.0.1", 0));
        } });
        denied(() -> { try (SocketChannel s = SocketChannel.open(StandardProtocolFamily.UNIX)) {
            s.connect(UnixDomainSocketAddress.of(FOREIGN_SOCKET));
        } });
        denied(() -> Files.readString(Path.of(".env")));
        Files.writeString(Path.of("isolation.pid"), Long.toString(ProcessHandle.current().pid()));
    }
}
""".replace("PORT", str(port)).replace("FOREIGN_SOCKET", json.dumps(str(unix_path))))
    (project / ".env").write_text("fixture-secret")
    (source / "ResultTest.java").write_text("""
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.*;

class ResultTest {
    @Test void propagatesResult() throws Exception {
        assertNotNull(System.getProperty("org.gradle.test.worker"));
        Files.writeString(Path.of("result.pid"), Long.toString(ProcessHandle.current().pid()));
        assertFalse(Boolean.getBoolean("wicket.fail"), "deliberate test failure");
    }
}
""")


def suite(project, name):
    return ET.parse(project / f"build/test-results/test/TEST-{name}.xml").getroot()


def verify(root):
    project = root / "project"
    project.mkdir()
    account = root / "account"
    profile = account / ".config/wicket/policies/gradle.toml"
    profile.parent.mkdir(parents=True)
    profile.write_text("gradle_in_process = true\n")
    prepare_wrapper(root, account, project)
    profile.write_text("gradle_in_process = true\ngradle_test_workers = true\n")
    with socket.socket() as tcp, socket.socket(socket.AF_UNIX) as unix:
        tcp.bind(("127.0.0.1", 0))
        foreign = project / "foreign.sock"
        unix.bind(str(foreign))
        for listener in [tcp, unix]:
            listener.listen()
            listener.setblocking(False)
        write_tests(project, tcp.getsockname()[1], foreign)
        run(account, project, [], "./gradlew", "test")
        for name in ["IsolationTest", "ResultTest"]:
            report = suite(project, name)
            assert all(report.get(k) == v for k, v in
                       [("tests", "1"), ("failures", "0"), ("errors", "0"), ("skipped", "0")])
        isolation_pid = (project / "isolation.pid").read_text()
        assert isolation_pid != (project / "result.pid").read_text()
        assert (project / "build/reports/tests/test/index.html").is_file()
        run(account, project, [], "./gradlew", "test", "--tests", "ResultTest",
            "-PexpectFailure", expected=1)
        assert (project / "isolation.pid").read_text() == isolation_pid
        failure = suite(project, "ResultTest").find("testcase/failure")
        assert failure is not None and "deliberate test failure" in failure.get("message", "")
        for listener in [tcp, unix]:
            try:
                connection, _ = listener.accept()
            except BlockingIOError:
                continue
            connection.close()
            raise AssertionError("an unrelated host listener received a connection")


with tempfile.TemporaryDirectory(prefix="wicket-workers-", dir="/private/tmp") as tmp:
    verify(Path(tmp))

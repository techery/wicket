"""Fresh direct and Wicket runs of local toolchains. See tests/README.md."""
import json
import os
from pathlib import Path
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import zipfile

FIXTURES = Path(__file__).resolve().parent / "fixtures/devtools"
CLT = Path("/Library/Developer/CommandLineTools")
SDK = (CLT / "SDKs/MacOSX.sdk").resolve()
EXE = Path(sys.argv[1]).resolve()


def prefix(key, executable):
    if key in os.environ:
        return Path(os.environ[key]).resolve(strict=True)
    found = shutil.which(executable)
    if not found:
        raise RuntimeError(f"set {key} to the installation prefix for {executable}")
    return Path(found).resolve(strict=True).parent.parent


def apple():
    return [CLT / "usr"], [SDK], {"SDKROOT": str(SDK), "DEVELOPER_DIR": str(CLT)}


def cmake(p):
    tools, reads, env = apple()
    tools.append(prefix("WICKET_TEST_CMAKE", "cmake"))
    (p / "CMakeLists.txt").write_text("""
cmake_minimum_required(VERSION 3.16)
project(wicket_demo C)
enable_testing()
add_executable(math math.c)
add_test(NAME math COMMAND math)
add_test(NAME policy COMMAND "${CMAKE_SOURCE_DIR}/boundary")
set_tests_properties(policy PROPERTIES WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}")
""")
    (p / "math.c").write_text("int main(void) { return 7 * 6 != 42; }")
    return tools, reads, env, "cmake -S . -B build && cmake --build build && ctest --test-dir build --output-on-failure"


def rust(p):
    tools, reads, env = apple()
    tools.insert(0, prefix("WICKET_TEST_RUST", "rustc"))
    reads.append(Path("/private/etc/ssl/openssl.cnf"))
    (p / "Cargo.toml").write_text('[package]\nname="wicket-matrix"\nversion="0.1.0"\nedition="2021"\n')
    (p / "src").mkdir()
    (p / "src/lib.rs").write_text('''#[test] fn test() { assert_eq!(env!("HOOK_RESULT"), "42"); }
''')
    (p / "build.rs").write_text('''fn main() {
        assert!(std::process::Command::new("./boundary").status().unwrap().success());
        println!("cargo:rustc-env=HOOK_RESULT=42");
    }''')
    return tools, reads, env, "cargo test --offline"


def golang(p):
    go = prefix("WICKET_TEST_GO", "go")
    (p / "go.mod").write_text("module example.test/wicket\n\ngo 1.24\n")
    (p / "sum_test.go").write_text('''package sum
import ("os/exec"; "testing")
func TestSum(t *testing.T) {
    if out, err := exec.Command("./boundary").CombinedOutput(); err != nil { t.Fatalf("%v: %s", err, out) }
}
''')
    return [go], [], {"GOTOOLCHAIN": "local", "GOPROXY": "off", "CGO_ENABLED": "0"}, "go test -count=1 ./..."


def python(p):
    py = prefix("WICKET_TEST_PYTHON", "python3")
    uv = prefix("WICKET_TEST_UV", "uv")
    dist = "wicket_fixture-1.0.dist-info/"
    wheel = "wicket_fixture-1.0-py3-none-any.whl"
    with zipfile.ZipFile(p / wheel, "w") as archive:
        archive.writestr("wicket_fixture.py", "answer = 42\n")
        archive.writestr(dist + "METADATA", "Metadata-Version: 2.1\nName: wicket-fixture\nVersion: 1.0\n")
        archive.writestr(dist + "WHEEL", "Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        archive.writestr(dist + "RECORD", "wicket_fixture.py,,\n" + "".join(dist + f + ",,\n" for f in ["METADATA", "WHEEL", "RECORD"]))
    (p / "test_fixture.py").write_text("""
import subprocess, unittest, wicket_fixture
class Fixture(unittest.TestCase):
    def test_installed_wheel(self):
        self.assertEqual(wicket_fixture.answer, 42)
        subprocess.run(["./boundary"], check=True)
""")
    return [py, uv], [], {"UV_OFFLINE": "true", "UV_PYTHON_DOWNLOADS": "never"}, (
        f"uv venv --python {shlex.quote(str(py / 'bin/python3'))} && "
        f"uv pip install --no-index {wheel} && .venv/bin/python -m unittest -v")


def ruby(p):
    (p / "fixture.rb").write_text("""
require 'minitest/autorun'
class Fixture < Minitest::Test
  def test_child
    assert system('./boundary')
  end
end
""")
    return [], [Path("/Library/Ruby/Gems/2.6.0")], {}, "/usr/bin/ruby fixture.rb"


def sqlite(p):
    (p / "migration.sql").write_text("""
.bail on
CREATE TABLE items(value INTEGER);
BEGIN;
INSERT INTO items VALUES(42);
COMMIT;
.shell ./boundary
""")
    return [], [], {}, '''sqlite3 db < migration.sql && test "$(sqlite3 db 'SELECT SUM(value) FROM items;')" = 42'''


def node(p):
    tool = prefix("WICKET_TEST_NODE", "node")
    (p / "package.json").write_text('{"scripts":{"test":"node --test"}}')
    (p / "fixture.test.cjs").write_text("""
const test = require('node:test');
test('child policy', () => require('node:child_process').execFileSync('./boundary'));
""")
    return [tool], [], {}, "npm test"


def swift(p):
    tools, reads, env = apple()
    (p / "main.swift").write_text("""
import Foundation
let child = Process()
child.executableURL = URL(fileURLWithPath: FileManager.default.currentDirectoryPath + "/boundary")
try child.run()
child.waitUntilExit()
exit(child.terminationStatus)
""")
    return tools, reads, env, "swiftc -sdk \"$SDKROOT\" -module-cache-path .modules main.swift -o demo && ./demo"


def maven(p):
    jdk = prefix("WICKET_TEST_JDK", "javac")
    mvn = prefix("WICKET_TEST_MAVEN", "mvn")
    cache = Path(os.environ["WICKET_TEST_MAVEN_REPO"]).resolve(strict=True)
    subprocess.run(["/bin/cp", "-R", "-c", cache, p / ".m2"], check=True)
    (p / "pom.xml").write_text("""<project xmlns="http://maven.apache.org/POM/4.0.0">
<modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>probe</artifactId><version>1</version>
<properties><maven.compiler.release>17</maven.compiler.release></properties>
<dependencies><dependency><groupId>org.junit.jupiter</groupId><artifactId>junit-jupiter</artifactId>
<version>5.11.4</version><scope>test</scope></dependency></dependencies>
<build><plugins><plugin><artifactId>maven-compiler-plugin</artifactId><version>3.13.0</version></plugin>
<plugin><artifactId>maven-surefire-plugin</artifactId><version>3.5.2</version></plugin></plugins></build></project>""")
    src = p / "src/test/java/FixtureTest.java"
    src.parent.mkdir(parents=True)
    src.write_text("""class FixtureTest {
    @org.junit.jupiter.api.Test void testChild() throws Exception {
        org.junit.jupiter.api.Assertions.assertEquals(0, new ProcessBuilder("./boundary").inheritIO().start().waitFor());
    }
}""")
    return [jdk, mvn], [], {"JAVA_HOME": str(jdk)}, 'mvn -o -B -ntp -Dmaven.repo.local="$PWD/.m2" test'


def php(p):
    tool = prefix("WICKET_TEST_PHP", "php")
    (p / "fixture.php").write_text("<?php exec('./boundary', $out, $status); exit($status);")
    return [tool], [], {}, "php -n -l fixture.php && php -n fixture.php"


def fpm(p):
    php_tool = prefix("WICKET_TEST_PHP", "php")
    py = prefix("WICKET_TEST_PYTHON", "python3")
    shutil.copyfile(FIXTURES / "php_fpm.py", p / "fpm.py")
    return [php_tool, py], [], {}, "python3 -IS fpm.py " + shlex.quote(str(php_tool / "sbin/php-fpm"))


def xctest(p):
    dev = Path(os.environ.get("WICKET_TEST_XCODE_DEV", "/Applications/Xcode.app/Contents/Developer"))
    tool = dev / "Toolchains/XcodeDefault.xctoolchain/usr"
    platform = dev / "Platforms/MacOSX.platform/Developer"
    sdk = (platform / "SDKs/MacOSX.sdk").resolve(strict=True)
    frameworks = platform / "Library/Frameworks"
    libs = platform / "usr/lib"
    (p / "Package.swift").write_text("""// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "Matrix", targets: [.target(name: "Math"),
    .testTarget(name: "MathTests", dependencies: ["Math"])])
""")
    src = p / "Sources/Math/Math.swift"
    src.parent.mkdir(parents=True)
    src.write_text("public func answer() -> Int { 42 }")
    test = p / "Tests/MathTests/MathTests.swift"
    test.parent.mkdir(parents=True)
    test.write_text("""import XCTest
import Math
final class MathTests: XCTestCase {
    func testAnswer() throws {
        XCTAssertEqual(answer(), 42)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: FileManager.default.currentDirectoryPath + "/boundary")
        try child.run()
        child.waitUntilExit()
        XCTAssertEqual(child.terminationStatus, 0)
    }
}
""")
    env = {"DEVELOPER_DIR": str(dev), "SDKROOT": str(sdk),
           "XCTEST_PATH": str(platform / "Library/Xcode/Agents/xctest")}
    flags = ["swift", "test", "--build-system", "native", "--disable-sandbox", "--enable-xctest",
             "--disable-swift-testing", "--manifest-cache", "local", "-Xswiftc", "-F" + str(frameworks),
             "-Xswiftc", "-I" + str(libs), "-Xswiftc", "-L" + str(libs), "-Xlinker", "-rpath",
             "-Xlinker", str(libs), "-Xlinker", "-F" + str(frameworks), "-Xlinker", "-rpath",
             "-Xlinker", str(frameworks)]
    return [tool], [dev, dev.parent / "Info.plist", dev.parent / "Frameworks", dev.parent / "SharedFrameworks", Path("/Library/Preferences/com.apple.dt.Xcode.plist")], env, shlex.join(flags)


def asgi(p):
    py = prefix("WICKET_TEST_PYTHON", "python3")
    site = Path(os.environ["WICKET_TEST_ASGI_SITE"]).resolve(strict=True)
    shutil.copyfile(FIXTURES / "asgi_probe.py", p / "test_asgi.py")
    (p / "service.py").write_text("""
import subprocess
async def app(scope, receive, send):
    subprocess.run(["./boundary"], check=True)
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"42"})
""")
    return [py], [site], {"PYTHONPATH": str(site), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}, "python3 -m pytest -q --ignore-glob='.env*'"


def valkey(p):
    tool = prefix("WICKET_TEST_VALKEY", "valkey-server")
    return [tool], [], {}, """
socket="$WICKET_IPC_DIR/cache.sock"
valkey-server --port 0 --unixsocket "$socket" --unixsocketperm 700 --save '' --appendonly no > server.log 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true' EXIT
for i in $(seq 1 100); do
    if test -S "$socket"; then break; fi
    if ! kill -0 "$server" 2>/dev/null; then cat server.log >&2; exit 1; fi
    sleep 0.05
done
test "$(valkey-cli -s "$socket" SET total 40)" = OK
test "$(valkey-cli -s "$socket" INCRBY total 2)" = 42
test "$(valkey-cli -s "$socket" GET total)" = 42
./boundary
valkey-cli -s "$socket" SHUTDOWN NOSAVE
wait "$server"
trap - EXIT
"""


def valkey(p):
    tool = prefix("WICKET_TEST_VALKEY", "valkey-server")
    return [tool], [], {}, """
socket="$WICKET_IPC_DIR/cache.sock"
valkey-server --port 0 --unixsocket "$socket" --save '' --appendonly no >valkey.log 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true; wait "$server" || true' EXIT
attempt=0
until valkey-cli -s "$socket" ping 2>/dev/null | /usr/bin/grep -qx PONG; do
    if ! kill -0 "$server" || [ "$attempt" -ge 60 ]; then cat valkey.log >&2; exit 1; fi
    attempt=$((attempt + 1))
    sleep 0.1
done
test "$(valkey-cli -s "$socket" SET total 40)" = OK
test "$(valkey-cli -s "$socket" INCRBY total 2)" = 42
./boundary
valkey-cli -s "$socket" SHUTDOWN NOSAVE
wait "$server"
trap - EXIT
"""


CASES = {"cmake": cmake, "rust": rust, "go": golang, "python": python, "ruby": ruby,
         "sqlite": sqlite, "node": node, "swift": swift, "maven": maven, "php": php, "fpm": fpm, "xctest": xctest, "asgi": asgi, "valkey": valkey}


def verify(case, root, boundary, listener):
    for protected in (False, True):
        project = root / (case + ("-wicket" if protected else "-direct"))
        project.mkdir()
        (project / ".env").write_text("synthetic\n")
        shutil.copy2(boundary, project / "boundary")
        (project / "boundary.conf").write_text(f"{int(protected)} {listener.getsockname()[1]}\n")
        tools, reads, settings, script = CASES[case](project)
        uses_clt = CLT / "usr" in tools
        if protected and uses_clt:
            tools.remove(CLT / "usr")
            reads.remove(SDK)
            del settings["DEVELOPER_DIR"], settings["SDKROOT"]
        command = ["/usr/bin/env", *(f"{k}={v}" for k, v in settings.items()), "/bin/sh", "-ec", script]
        home = root / "account"
        direct_home = root / (case + "-home")
        direct_home.mkdir(exist_ok=True)
        env = {"HOME": str(direct_home), "CFFIXED_USER_HOME": str(direct_home), "PATH": os.pathsep.join([*(str(t / "bin") for t in tools), "/usr/bin", "/bin"]),
               "LANG": "en_US.UTF-8", "TMPDIR": str(root / "tmp"), "WICKET_FIXTURE_TOKEN": "synthetic"}
        if not protected and case == "maven":
            env["JAVA_TOOL_OPTIONS"] = "-Duser.home=" + str(direct_home)
        if not protected and case in {"fpm", "valkey"}:
            env["WICKET_IPC_DIR"] = str(project)
        if protected:
            profile = {"fpm": "ipc", "valkey": "ipc", "asgi": "http"}.get(case)
            policy = ["--policy", profile] if profile else ["--offline"]
            args = ["wicket", *policy, *(["--apple-clt"] if uses_clt else []), *(s for t in tools for s in ["--toolchain", str(t)]),
                    *(s for r in reads for s in ["--read", str(r)]), "--", *command]
            env.update(WICKET_FIXTURE_ACCOUNT=str(home), WICKET_FIXTURE_ARGS=json.dumps(args))
            command = [EXE, "--exact", "app::permissions_end_to_end", "--nocapture"]
        result = subprocess.run(command, cwd=project, env=env, capture_output=True, text=True, timeout=180)
        if result.returncode or not (project / "boundary.ok").is_file():
            raise AssertionError(f"{project.name}: {result.returncode}\n{result.stdout}\n{result.stderr}")
        if not protected:
            listener.settimeout(2)
            listener.accept()[0].close()
        else:
            listener.setblocking(False)
            try:
                peer, _ = listener.accept()
            except BlockingIOError:
                pass
            else:
                peer.close()
                raise AssertionError("unexpected host connection")
        print(project.name, "ok", flush=True)


with tempfile.TemporaryDirectory(prefix="wicket-devtools-", dir="/private/tmp") as tmp:
    root = Path(tmp)
    policies = root / "account/.config/wicket/policies"
    policies.mkdir(parents=True)
    (policies / "ipc.toml").write_text("private_ipc = true\n")
    (root / "tmp").mkdir()
    (root / "outside").write_text("synthetic")
    (policies / "http.toml").write_text("listen_ephemeral = true\nconnect_ephemeral = true\n")
    binary = root / "boundary"
    subprocess.run(["/usr/bin/cc", "-Wall", "-Wextra", "-Werror", str(FIXTURES / "boundary.c"), "-o", binary], check=True)
    failures = []
    for case in os.environ.get("WICKET_TEST_STACKS", ",".join(CASES)).split(","):
        try:
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                verify(case, root, binary, listener)
        except Exception as error:
            failures.append(case)
            print(f"{case}: {error}", file=sys.stderr, flush=True)
    if failures:
        sys.exit("failed workloads: " + ", ".join(failures))

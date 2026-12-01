"""Build fresh Java and optional Android projects with the real Gradle launcher."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import zipfile


def build(executable, account, project, options, *tasks, launcher="gradle"):
    args = ["wicket", "--policy", "gradle", "--toolchain", os.environ["WICKET_TEST_JDK"],
            "--toolchain", os.environ["WICKET_TEST_GRADLE"], *options, "--", launcher,
            "--console=plain", "--max-workers=2", *tasks]
    env = dict(os.environ, WICKET_FIXTURE_ACCOUNT=str(account), WICKET_FIXTURE_ARGS=json.dumps(args))
    subprocess.run([executable, "--exact", "app::permissions_end_to_end", "--nocapture"],
                   cwd=project, env=env, check=True, timeout=300)


def java(executable, account, root):
    project = root / "java"
    source = project / "src/main/java/example/Main.java"
    source.parent.mkdir(parents=True)
    source.write_text("""
package example;
import java.nio.file.*;
public class Main {
    public static void main(String[] args) throws Exception {
        Files.writeString(Path.of("receipt"), Integer.toString(6 * 7));
    }
}
""")
    (project / "settings.gradle").write_text("rootProject.name = 'example'")
    (project / "build.gradle").write_text("""
plugins { id 'java' }
tasks.register('verifyJar', JavaExec) {
    dependsOn jar
    classpath = files(jar.archiveFile)
    mainClass = 'example.Main'
}
""")
    build(executable, account, project, [], "build", "verifyJar")
    assert (project / "receipt").read_text() == "42"
    with zipfile.ZipFile(project / "build/libs/example.jar") as jar:
        assert jar.read("example/Main.class").startswith(bytes.fromhex("cafebabe"))


def android(executable, account, root):
    sdk = Path(os.environ["WICKET_TEST_ANDROID_SDK"]).resolve(strict=True)
    cache = Path(os.environ["WICKET_TEST_GRADLE_RO_DEP_CACHE"]).resolve(strict=True)
    project = root / "android"
    source = project / "src/main/java/example/Main.java"
    source.parent.mkdir(parents=True)
    source.write_text("package example; public class Main extends android.app.Activity {}")
    (project / "src/main/AndroidManifest.xml").write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        '<application><activity android:name="example.Main"/></application></manifest>')
    (project / "settings.gradle").write_text("""
pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement { repositories { google(); mavenCentral() } }
rootProject.name = 'example'
""")
    (project / "build.gradle").write_text("""
plugins { id 'com.android.application' version '9.5.3' }
android { namespace = 'example.app'; compileSdk = 37
    defaultConfig { applicationId = 'example.app'; minSdk = 24; targetSdk = 37 } }
""")
    # Offline Gradle reads dependency artifacts from this explicitly granted,
    # prepared modules-2 cache. Its writable user home remains per-run.
    platform = sdk / "platforms/android-37.0"
    tools = sdk / "build-tools/36.0.0"
    dep_cache = project / "dependencies"
    dep_cache.mkdir()
    modules = (cache / "modules-2").resolve(strict=True)
    (dep_cache / "modules-2").symlink_to(modules)
    launcher = project / "gradlew"
    (project / "local.properties").write_text("sdk.dir=" + str(sdk) + "\n")
    (project / "gradle.properties").write_text("android.builder.sdkDownload=false\n")
    # Invoke the distribution through a project wrapper to set the cache variable
    # after Wicket has cleared the host environment.
    launcher.write_text("#!/bin/sh\nexport GRADLE_RO_DEP_CACHE=" + shlex.quote(str(dep_cache))
                        + '\nexec gradle "$@"\n')
    launcher.chmod(0o755)
    grants = ["--android-sdk", str(sdk), "--read", str(platform),
              "--read", str(tools), "--read", str(modules)]
    build(executable, account, project, grants, "assembleDebug", launcher="./gradlew")
    apk_path, = project.glob("build/outputs/apk/debug/*.apk")
    with zipfile.ZipFile(apk_path) as apk:
        dex_files = [apk.read(name) for name in apk.namelist() if name.endswith(".dex")]
        assert all(dex.startswith(b"dex\n") for dex in dex_files)
        assert any(b"Lexample/Main;" in dex for dex in dex_files)
        assert apk.getinfo("AndroidManifest.xml").file_size > 0
    subprocess.run([tools / "apksigner", "verify", apk_path], check=True, timeout=30,
                   env=dict(os.environ, JAVA_HOME=os.environ["WICKET_TEST_JDK"]))


with tempfile.TemporaryDirectory(prefix="wicket-gradle-", dir="/private/tmp") as tmp:
    root = Path(tmp)
    account = root / "account"
    policies = account / ".config/wicket/policies"
    policies.mkdir(parents=True)
    (policies / "gradle.toml").write_text("gradle_in_process = true\n")
    java(sys.argv[1], account, root)
    if "WICKET_TEST_ANDROID_SDK" in os.environ:
        android(sys.argv[1], account, root)

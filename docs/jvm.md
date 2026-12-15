# JVM builds: Gradle, Maven and Android

Gradle and Maven run natively under Wicket, in one of two ways. A build whose dependencies are already on the machine runs offline under a dedicated `gradle` profile, which lets Gradle keep its build in one JVM and, for tests, talk to its forked test workers. A build that downloads dependencies reaches the repositories through the run's proxy instead. Each example names its file on its first line.

- [Gradle builds with dependencies on the machine](#gradle-builds-with-dependencies-on-the-machine)
- [Builds that fetch dependencies](#builds-that-fetch-dependencies)
- [Forked JUnit tests](#forked-junit-tests)
- [Android builds](#android-builds)

## Gradle builds with dependencies on the machine

Create a dedicated account profile:

```toml
# ~/.config/wicket/policies/gradle.toml
gradle_in_process = true
```

With an installed Gradle distribution and JDK:

```sh
wicket --policy gradle --toolchain "$JAVA_HOME" --toolchain "$GRADLE_HOME" -- gradle assemble
```

Wicket selects IPv4 loopback, runs the Gradle client and build in one JVM, and uses the project's selected `javac` as an external compiler. The profile permits reserving IPv4 UDP ports for Gradle's file locks, which can temporarily occupy an available port on the Mac. The kernel still denies sending and receiving UDP, listening on TCP, and connecting to local services or the internet. This grant is explicit and appears in policy previews and audit records. `gradle_in_process` needs a profile of its own: one that grants no network endpoints.

The default Gradle user home is private to the run. Prepare dependencies before the build, and use Gradle's `-g` with a dedicated project cache if it must survive successive runs. A project wrapper needs its distribution available offline. Avoid sharing a writable Gradle user home between concurrent runs under this profile, because the lock notification socket cannot receive packets.

## Builds that fetch dependencies

For a build that downloads its dependencies, list the repositories in a profile of their own:

```toml
# ~/.config/wicket/policies/central.toml
allow_domains = ["repo.maven.apache.org"]
```

```sh
wicket --policy central --toolchain "$JAVA_HOME" --toolchain "$MAVEN_HOME" --env JAVA_HOME -- mvn package
wicket --policy central --allow-local-binding --toolchain "$JAVA_HOME" --toolchain "$GRADLE_HOME" --env JAVA_HOME \
  -- gradle --no-daemon build
```

Neither tool needs a proxy setting. The [JVM agent](network.md#jvm-programs) and the [Maven settings file](network.md#maven) point them at the run's proxy, and a host the profile does not list is refused by name. Add the hosts of the other repositories your build names. Gradle talks to its build process over loopback ports, hence `--allow-local-binding`.

The run's home is private, so every run downloads again unless the cache is in the project: `-Dmaven.repo.local=.m2repo` for Maven, `-g .gradle-home` for Gradle. Once the cache is filled, the same build runs with `--offline` in place of the profile and the tool's own offline switch, `mvn -o` or `gradle --offline`. Both ways are tested with Maven 3.10.2, Gradle 9.9.3 and OpenJDK 27 against Maven Central.

## Forked JUnit tests

To run the project's standard `Test` task, add worker communication to the `gradle` profile from [the first section](#gradle-builds-with-dependencies-on-the-machine):

```toml
# ~/.config/wicket/policies/gradle.toml
gradle_in_process = true
gradle_test_workers = true
```

```sh
wicket --policy gradle --toolchain "$JAVA_HOME" -- ./gradlew test
```

Prepare the wrapper distribution and dependencies offline. Wicket gives Gradle a fresh user home, so to keep the command above unchanged, use a project-local wrapper cache. Set these entries in `gradle/wrapper/gradle-wrapper.properties` and provision the matching distribution in that cache from a trusted source:

```properties
distributionBase=PROJECT
distributionPath=.gradle/wrapper/dists
zipStoreBase=PROJECT
zipStorePath=.gradle/wrapper/dists
```

For example, from the project root, copy a previously verified wrapper cache for the exact version and distribution type pinned by the project:

```sh
mkdir -p .gradle/wrapper/dists
cp -R "$HOME/.gradle/wrapper/dists/gradle-9.9.3-bin" .gradle/wrapper/dists/
```

Keep the existing `distributionUrl` and checksum when copying an existing wrapper cache. With a cold cache on the tested Mac, Gradle 9.9.3's wrapper can fail during the external `chmod` step, even when the distribution ZIP is local, so the verified path starts with an unpacked, checksum-verified distribution.

Wicket runs Gradle and its forked test JVMs natively. They communicate through Unix sockets in a private directory created for the run. Ordinary test code still cannot open a TCP listener, connect to another port on the Mac, or connect to unrelated Unix sockets. Gradle retains test filtering, parallel forks, failure status, and XML and HTML reports.

Wicket compiles a small adapter for Gradle's internal transport at launch, using the class-file API of JDK 24 and later. Use a full JDK for the build and JDK 24 or later for its test workers. The verified pair is Gradle 9.9.3 with OpenJDK 27. The build JVM uses a 2 GiB maximum heap. Other Gradle versions, and plugins with worker protocols of their own, need separate compatibility testing. See the [integration tests](../tests/README.md).

## Android builds

Android builds use the same `gradle` profile. Keep the usual `sdk.dir` in `local.properties`, and pass `--android-sdk` to let the Android Gradle plugin list the SDK root and its two package directories. Grant the **contents** of the versions the project actually uses separately:

```sh
wicket --policy gradle --toolchain "$JAVA_HOME" --toolchain "$GRADLE_HOME" \
  --android-sdk "$ANDROID_HOME" --read "$ANDROID_HOME/platforms/android-37.0" \
  --read "$ANDROID_HOME/build-tools/36.0.0" \
  -- gradle -g "$PWD/.gradle-user-home" :app:assembleDebug
```

This example expects a prepared project-local Gradle cache with the plugin and its dependencies. SDK licenses, emulators, system images and signing keys get no read grant from `--android-sdk`. Gradle can log a denied incoming file-lock notification while completing a build that has exclusive use of its cache.

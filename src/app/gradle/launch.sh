# Runs inside the same Seatbelt policy as the build and its workers.
set -eu
agent_dir=$1
shift
mkdir "$agent_dir/classes"
javac --release 24 -proc:none -d "$agent_dir/classes" "$agent_dir/WorkerAgent.java" "$agent_dir/PrivateTransport.java" || {
    echo 'wicket: Gradle private worker transport requires a JDK 24+ toolchain' >&2
    exit 1
}
printf '%s\n' 'Premain-Class: wicket.gradle.WorkerAgent' 'Boot-Class-Path: worker.jar' > "$agent_dir/manifest"
jar --create --file "$agent_dir/worker.jar" --manifest "$agent_dir/manifest" -C "$agent_dir/classes" .
exec "$@"

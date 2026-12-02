#!/bin/sh
# Rebuild crates/wicket-egress/jvm/proxy-agent.jar from ProxyAgent.java.
#
# The jar is committed, so building wicket needs no JDK. Run this after
# changing the source, with a JDK on PATH or in JAVA_HOME. A test compares
# the digest of the source that the jar records with the source itself.
set -eu
cd "$(dirname "$0")/.."
bin=${JAVA_HOME:+$JAVA_HOME/bin/}
source=crates/wicket-egress/jvm/ProxyAgent.java
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
# Java 8 is the oldest release still in wide use for builds.
"${bin}javac" --release 8 -Xlint:-options -proc:none -d "$work/classes" "$source"
digest=$(shasum -a 256 < "$source" | cut -d' ' -f1)
printf 'Premain-Class: wicket.proxy.ProxyAgent\nSource-SHA256: %s\n' "$digest" > "$work/manifest"
"${bin}jar" --create --file crates/wicket-egress/jvm/proxy-agent.jar --manifest "$work/manifest" \
    --date=1980-01-01T00:00:02Z -C "$work/classes" .
echo "crates/wicket-egress/jvm/proxy-agent.jar: built from $source ($digest)"

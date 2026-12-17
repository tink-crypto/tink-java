# Tink Android 1.24.0 artifacts and dependencies

These checks apply to `com.google.crypto.tink:tink-android:1.24.0` on
[Maven Central](https://repo.maven.apache.org/maven2/com/google/crypto/tink/tink-android/1.24.0/).

## Check the downloads

Use an empty directory with curl, GNU coreutils, GnuPG and a JDK installed.

```sh
(
set -e
base=https://repo.maven.apache.org/maven2/com/google/crypto/tink/tink-android/1.24.0
for file in tink-android-1.24.0.jar tink-android-1.24.0.pom; do
  curl -fsSLO "$base/$file"
  curl -fsSLO "$base/$file.sha256"
  curl -fsSLO "$base/$file.asc"
  printf '%s  %s\n' "$(cat "$file.sha256")" "$file" | sha256sum -c -
done
)
```

The checksums detect download errors. If you already have a release key
whose full fingerprint you have independently confirmed with the publisher,
import it into GnuPG and verify both detached signatures. Check that the
signing fingerprint matches the one you confirmed. A key obtained solely
from a public keyserver cannot establish who authorized the release.

```sh
gpg --verify tink-android-1.24.0.jar.asc tink-android-1.24.0.jar
gpg --verify tink-android-1.24.0.pom.asc tink-android-1.24.0.pom
```

## Inventory dependencies

The Maven Central directory for this version lists no separate software bill
of materials (SBOM). The [POM](https://repo.maven.apache.org/maven2/com/google/crypto/tink/tink-android/1.24.0/tink-android-1.24.0.pom)
declares four direct dependencies.

Artifact | Version
-------- | -------
`androidx.annotation:annotation-jvm` | 1.8.2
`com.google.code.findbugs:jsr305` | 3.0.2
`com.google.code.gson:gson` | 2.13.2
`com.google.errorprone:error_prone_annotations` | 2.41.0

For an application SBOM, include the transitive dependencies your build
resolves and account for **Protobuf Java Lite 4.33.6**.
For example, the [Android keyset reader](https://github.com/tink-crypto/tink-java/blob/v1.24.0/src/main/java/com/google/crypto/tink/BUILD.bazel#L175-L184)
uses `com.google.protobuf:protobuf-javalite` from the
[`MODULE.bazel`](https://github.com/tink-crypto/tink-java/blob/v1.24.0/MODULE.bazel#L5-L25).
The [Android JAR build](https://github.com/tink-crypto/tink-java/blob/v1.24.0/BUILD.bazel#L673-L692)
uses a [shading rule](https://github.com/tink-crypto/tink-java/blob/v1.24.0/jar_jar_rules.txt)
to relocate its classes into the JAR, so a POM-only inventory misses them.
Adding or upgrading a separate Protobuf dependency does not replace these
classes.

Use the JDK's `javap` to read the embedded runtime version. The values of
`OSS_MAJOR`, `OSS_MINOR` and `OSS_PATCH` are 4, 33 and 6 respectively.

```sh
javap -constants -classpath tink-android-1.24.0.jar \
  com.google.crypto.tink.shaded.protobuf.RuntimeVersion
```

## Check security fixes

Check the [release notes](https://github.com/tink-crypto/tink-java/releases)
and [Tink Java advisories](https://github.com/tink-crypto/tink-java/security/advisories)
for affected and patched versions. See also [Security](SECURITY.md).

The Bazel module version is `33.6`. The build prefixes it with `4.` to select
the Java Lite artifact version `4.33.6`.
For a Protobuf fix, compare the affected and fixed versions in the
[Protobuf advisories](https://github.com/protocolbuffers/protobuf/security/advisories)
with the embedded Java Lite version. Check whether the advisory applies to
Java Lite before drawing conclusions from a version number.

## Streaming AEAD without Google Play services

Google Play services is not a declared dependency. For example,
[AES-GCM-HKDF streaming](https://github.com/tink-crypto/tink-java/blob/v1.24.0/src/main/java/com/google/crypto/tink/subtle/AesGcmHkdfStreaming.java)
requests its cipher and [HKDF](https://github.com/tink-crypto/tink-java/blob/v1.24.0/src/main/java/com/google/crypto/tink/subtle/Hkdf.java#L50)
MAC through Tink's provider selection code. It can select providers other
than Google Play services for both operations.
On Android outside FIPS-only mode,
[`EngineFactory`](https://github.com/tink-crypto/tink-java/blob/v1.24.0/src/main/java/com/google/crypto/tink/subtle/EngineFactory.java)
tries `AndroidOpenSSL` and then `GmsCore_OpenSSL`, skipping absent providers,
before falling back to the platform's default provider selection.

The [Android setup guide](https://developers.google.com/tink/setup/java#tink-android)
lists full support starting at API level 24. In particular,
[seekable decryption](https://github.com/tink-crypto/tink-java/blob/v1.24.0/src/main/java/com/google/crypto/tink/StreamingAead.java#L127-L130)
requires `SeekableByteChannel`, which is unavailable on API level 23 and below.
Test the stream operations your app uses on your target devices without Google
Play services.

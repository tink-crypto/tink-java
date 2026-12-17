To report a security issue, please use http://g.co/vulnz. We use
http://g.co/vulnz for our intake and coordination, and disclose vulnerabilities
using GitHub Security Advisory. The Google Security Team will
respond within 5 working days of your report on g.co/vulnz.

## Check a Tink Java release from Maven Central

A Maven release has two files worth checking. The JAR contains the code you run.
The POM tells Maven which dependencies to download. Each has its own detached
OpenPGP signature (the matching `.asc` file).

For `com.google.crypto.tink:tink`
[1.23.0](https://repo.maven.apache.org/maven2/com/google/crypto/tink/tink/1.23.0/)
and [1.24.0](https://repo.maven.apache.org/maven2/com/google/crypto/tink/tink/1.24.0/),
the signatures on the JAR and POM match the following primary key fingerprint.
This is an observation about those four files, not an official list of trusted
keys for other releases.

```text
7397 6C9C 39C1 479B 84E2  641A 5A68 A224 9128 E2C6
```

This identifies the key used for those files. Before trusting it, confirm the
full fingerprint with the project through a channel you already trust. A key
server can supply a public key, but anyone can put a project name on a key.

Import the confirmed public key into your GnuPG keyring. Set `TINK_SIGNER`
to the full fingerprint you confirmed, without spaces. Run the following
in an empty directory with curl and a version of GnuPG that supports
`--assert-signer`.

```sh
(
  set -e
  : "${TINK_SIGNER:?Set the verified primary key fingerprint first}"
  base=https://repo.maven.apache.org/maven2/com/google/crypto/tink/tink
  for version in 1.23.0 1.24.0; do
    for file in "tink-$version.jar" "tink-$version.pom"; do
      curl -fsSLO "$base/$version/$file"
      curl -fsSLO "$base/$version/$file.asc"
      gpg --assert-signer "$TINK_SIGNER" --verify "$file.asc" "$file"
    done
  done
)
```

The check fails if the signature is invalid or the signer does not match.
If a release uses a different key, check with the project
before adding it to your build's trusted keys.

## Check which version contains a fix

Start with the [security advisories](https://github.com/tink-crypto/tink-java/security/advisories)
and [release notes](https://github.com/tink-crypto/tink-java/releases).
Check the affected versions and the version that contains the fix. If you
use an older release, look for an explicit mention of a backport before
assuming that release includes the fix.

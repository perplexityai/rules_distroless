# invalid key test

The key in the manifest is not the one that signed the Debian repository. So
`bazel run @bullseye//:lock` must fail with `GPG verification failed`, and must not
write a lockfile. CI checks both.

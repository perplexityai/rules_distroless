# missing key test

The manifest has a repository without `gpg_keys`, and without `allow_unsigned: true`. So
`bazel run @bullseye//:lock` must fail with `signature verification is required by default`,
and must not write a lockfile. CI checks both.

# custom awk test

This e2e registers its own awk toolchain. Then nothing may fetch the default awk.
`downloader.cfg` makes such a download fail, and CI checks that the repositories do
not exist after the build.

The awk is a source file in the root package. Its path has no slash, which the scripts
of `rules_distroless` have to handle.

# custom toolchain test

This e2e registers its own `distroless_tool_toolchain`. Then nothing may fetch a prebuilt
tool. `downloader.cfg` makes such a download fail, and CI checks that the repositories do
not exist after the build.

The tool is a shell script in the root package, which only writes its arguments.

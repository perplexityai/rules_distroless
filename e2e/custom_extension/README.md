# custom extension test

This e2e defines an apt extension in the root module with `make_apt_extension`.

The root module gives `rules_distroless` and `platforms` other names. It does not
depend on the other modules that the generated repositories load from. Neither may
matter to the generated repositories.

`library` is a module that is not the root module. It has an extension of its own with an
`apt.package_override`, which the shared `apt` extension would not allow.

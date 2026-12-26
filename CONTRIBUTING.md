# Contributing

Small, focused pull requests with tests are welcome. For a larger change, please open an
[issue](https://github.com/perplexityai/rules_distroless/issues) first. Report security
problems as [SECURITY.md](SECURITY.md) describes, and not in an issue.

## Development

You need [Bazelisk](https://github.com/bazelbuild/bazelisk). Run these in the root:

```shell
bazel test //...
bazel run //:gazelle
bazel run //:buildifier.fix
```

Also run `bazel test //...` in `examples` and in the directories of `e2e`. The tool has its
own tests, see [tools/distroless](tools/distroless/README.md).

Optionally, [pre-commit](https://pre-commit.com) checks the format of files and commit
messages. `pre-commit install -t pre-commit -t commit-msg` adds its hooks.

## Pull requests

- Use a title like `fix: ...` or `feat: ...`, as in
  [Conventional Commits](https://www.conventionalcommits.org). It becomes the commit
  message, from which the changelog and the next version are made. Mark breaking changes
  with `!`, as in `feat!: ...`.
- Update the documentation and the examples with the code.
- The `ci` check must pass.

Contributions are under the [license](LICENSE) of the project.

## Releases

- For the Bazel module, merge the pull request that Release Please opens. This makes the tag
  `v1.2.3`, and the release workflow then submits the module to the Bazel Central Registry.
- For `distroless-tool`, push a tag like `tool-v1.2.3` of a commit on `main`. Then update
  `distroless/toolchain/private/versions.bzl`.

Both only publish commits for which CI on `main` passed.

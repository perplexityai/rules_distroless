"Credentials for repository downloads"

load("@bazel_tools//tools/build_defs/repo:utils.bzl", "read_netrc", "read_user_netrc", "use_netrc")

def get_auth(ctx, urls):
    """Looks up netrc credentials for the given URLs.

    Args:
        ctx: a module_ctx or repository_ctx.
        urls: list of URLs.

    Returns:
        A dict to pass as `auth` to the download functions of `ctx`.
    """
    if "NETRC" in ctx.os.environ:
        netrc = read_netrc(ctx, ctx.os.environ["NETRC"])
    else:
        netrc = read_user_netrc(ctx)
    return use_netrc(netrc, urls, {})

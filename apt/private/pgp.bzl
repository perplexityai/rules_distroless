"OpenPGP verification utilities for APT repositories"

load(":auth.bzl", "get_auth")
load(":util.bzl", "util")

def _find_pgp_verifier(mctx):
    """Detect available OpenPGP verifier, preferring sqv over gpgv."""
    if mctx.which("sqv"):
        return "sqv"
    if mctx.which("gpgv"):
        return "gpgv"
    return None

def _format_verifier_output(res, verifier):
    details = []
    if res.stderr:
        details.append("stderr:\n" + res.stderr)

    # gpgv prints the signed file here, which can be long.
    if res.stdout and verifier != "gpgv":
        details.append("stdout:\n" + res.stdout)
    out_str = "\n".join(details) if details else "no output"
    return "{} exit code: {}\n{}{}".format(verifier, res.return_code, out_str, _missing_keys_hint(res))

def _is_verification_success(res, verifier):
    """Returns True only if the verifier accepted every signature."""
    if res.return_code != 0:
        return False
    if verifier != "gpgv":
        return True

    # gpgv also exits with 0 when the signing key has been revoked.
    statuses = [
        line.split(" ")[1]
        for line in res.stderr.splitlines()
        if line.startswith("[GNUPG:] ")
    ]
    rejected = [status for status in statuses if status in ["BADSIG", "ERRSIG", "REVKEYSIG"]]
    return "VALIDSIG" in statuses and not rejected

def _missing_keys_hint(res):
    missing = [
        line.split(" ")[2]
        for line in res.stderr.splitlines()
        if line.startswith("[GNUPG:] NO_PUBKEY ")
    ]
    if not missing:
        return ""
    return "\n`gpgv` needs the key of every signer. Add these keys to `gpg_keys`, or install `sqv`, which needs only one: {}".format(", ".join(missing))

def _verifier_cmd(verifier, keyring_args, mode, sig_path, msg_path = None, out_path = None):
    """Builds execution command arguments for gpgv or sqv."""
    if verifier == "gpgv":
        # Status lines go to stderr, so signed text on stdout can't imitate them.
        cmd = ["gpgv", "--status-fd", "2"] + keyring_args
        if mode == "clearsigned":
            # gpgv 2.5.21 to 2.5.24 write "<file>.part" when given a file.
            return cmd + ["--output", "-", str(sig_path)]
        return cmd + [str(sig_path), str(msg_path)]
    elif verifier == "sqv":
        if mode == "clearsigned":
            return ["sqv"] + keyring_args + ["--cleartext", "--output", str(out_path), str(sig_path)]
        return ["sqv"] + keyring_args + ["--signature-file", str(sig_path), str(msg_path)]
    else:
        fail("No OpenPGP verifier found (gpgv or sqv).")

def _build_keyring_args(key_paths):
    """Build repeated --keyring arguments for a list of keyring paths."""
    args = []
    for k in key_paths:
        args.extend(["--keyring", str(k)])
    return args

def _is_ascii_armored(content):
    """Returns True if the content is an ASCII-armored OpenPGP block."""
    return "-----BEGIN PGP" in content

def _unused_path(mctx, path):
    """Returns `path`, with a numeric suffix if a file with that name exists."""
    candidate = path
    for i in range(1000):
        if not mctx.path(candidate).exists:
            return candidate
        candidate = "{}.{}".format(path, i + 1)
    fail("Could not find an unused name for {}".format(path))

def _verify_inrelease(mctx, verifier, keyring_args, in_release_path, output_verified_path):
    """Verifies InRelease using gpgv or sqv and returns (success, content_or_error)."""

    # sqv refuses to overwrite a file, and one may be left over from an earlier run.
    # module_ctx has no way to delete it.
    output_verified_path = _unused_path(mctx, output_verified_path)

    cmd = _verifier_cmd(
        verifier,
        keyring_args,
        "clearsigned",
        mctx.path(in_release_path),
        out_path = mctx.path(output_verified_path),
    )
    res = mctx.execute(cmd)
    if not _is_verification_success(res, verifier):
        return (False, _format_verifier_output(res, verifier))

    # InRelease can hold text that is not covered by the signature. The verifier
    # outputs only the signed text, so never read InRelease itself.
    if verifier == "gpgv":
        return (True, res.stdout)
    return (True, mctx.read(output_verified_path))

def _verify_detached_release(mctx, verifier, keyring_args, release_gpg_path, release_path):
    """Verifies detached Release.gpg signature against Release using gpgv or sqv."""
    cmd = _verifier_cmd(
        verifier,
        keyring_args,
        "detached",
        mctx.path(release_gpg_path),
        msg_path = mctx.path(release_path),
    )
    res = mctx.execute(cmd)
    if not _is_verification_success(res, verifier):
        return (False, _format_verifier_output(res, verifier))
    return (True, mctx.read(release_path))

def _prepare_keyring_paths(mctx, verifier, gpg_keys):
    """Prepares keyring file paths, automatically dearmoring ASCII keys if using gpgv."""
    paths = []
    for key_label in gpg_keys:
        key_path = mctx.path(key_label)
        if verifier == "gpgv":
            key_str = str(key_path)

            # Binary keyrings (.gpg, .kbx) require no dearmoring; avoid reading raw binary data
            if not key_str.endswith(".gpg") and not key_str.endswith(".kbx"):
                content = mctx.read(key_path)
                if _is_ascii_armored(content):
                    dearmored_rel_path = "dearmored_key_{}.gpg".format(util.sanitize(str(key_label)))
                    dearmored_path = mctx.path(dearmored_rel_path)

                    gpg_bin = mctx.which("gpg")
                    sq_bin = mctx.which("sq")
                    if gpg_bin:
                        res = mctx.execute([
                            "gpg",
                            "--dearmor",
                            "--batch",
                            "--yes",
                            "-o",
                            str(dearmored_path),
                            str(key_path),
                        ])
                        if res.return_code != 0:
                            fail("Failed to dearmor ASCII key '{}' with gpg:\n{}\nPlease ensure a modern version of `gpg` (GnuPG 2.x) is installed on PATH.".format(key_label, res.stderr))
                        paths.append(str(dearmored_path))
                        continue
                    elif sq_bin:
                        res = mctx.execute([
                            "sq",
                            "--overwrite",
                            "packet",
                            "dearmor",
                            "--output",
                            str(dearmored_path),
                            str(key_path),
                        ])
                        if res.return_code != 0:
                            fail("Failed to dearmor ASCII key '{}' with sq:\n{}\nPlease ensure a modern version of `sq` (Sequoia PGP >= 1.0 supporting `sq packet dearmor`) is installed on PATH.".format(key_label, res.stderr))
                        paths.append(str(dearmored_path))
                        continue
                    else:
                        fail("Key '{}' is ASCII-armored, but `gpgv` requires binary OpenPGP format. Please install a modern version of `gpg` (GnuPG 2.x) or `sq` (Sequoia PGP >= 1.0) on PATH to auto-dearmor, or provide binary .gpg keyrings.".format(key_label))
        paths.append(str(key_path))
    return paths

def _download_and_verify_release(mctx, urls, dist, gpg_keys):
    """Downloads InRelease (or Release + Release.gpg) and verifies with gpgv/sqv."""
    verifier = _find_pgp_verifier(mctx)
    if not verifier:
        fail("GPG verification requested for dist '{}', but neither `gpgv` nor `sqv` was found on PATH. Please install a modern version of `gpgv` (GnuPG 2.x) or `sqv` (Sequoia PGP >= 1.0).".format(dist))

    keyring_paths = _prepare_keyring_paths(mctx, verifier, gpg_keys)
    keyring_args = _build_keyring_args(keyring_paths)
    errors = []

    for (url_idx, url) in enumerate(urls):
        in_release_url = "{}/dists/{}/InRelease".format(url, dist)
        in_release_path = "inrelease/{}/{}/InRelease".format(dist, url_idx)
        verified_path = "inrelease/{}/{}/Release.verified".format(dist, url_idx)

        mctx.report_progress("Downloading InRelease from {}".format(in_release_url))
        download = mctx.download(
            url = in_release_url,
            output = in_release_path,
            allow_fail = True,
            auth = get_auth(mctx, [in_release_url]),
        )
        if download.success:
            mctx.report_progress("Verifying InRelease signature using {}".format(verifier))
            ok, res = _verify_inrelease(mctx, verifier, keyring_args, in_release_path, verified_path)
            if ok:
                return res
            fail("GPG verification failed for InRelease from {}:\n{}".format(in_release_url, res))
        else:
            errors.append("Failed to download InRelease from {}".format(in_release_url))

        # Fallback to Release + Release.gpg
        release_url = "{}/dists/{}/Release".format(url, dist)
        release_gpg_url = "{}/dists/{}/Release.gpg".format(url, dist)
        release_path = "inrelease/{}/{}/Release".format(dist, url_idx)
        release_gpg_path = "inrelease/{}/{}/Release.gpg".format(dist, url_idx)

        mctx.report_progress("Downloading Release from {}".format(release_url))
        dl_rel = mctx.download(url = release_url, output = release_path, allow_fail = True, auth = get_auth(mctx, [release_url]))
        if dl_rel.success:
            mctx.report_progress("Downloading Release.gpg from {}".format(release_gpg_url))
            dl_gpg = mctx.download(url = release_gpg_url, output = release_gpg_path, allow_fail = True, auth = get_auth(mctx, [release_gpg_url]))
            if dl_gpg.success:
                mctx.report_progress("Verifying Release signature using {}".format(verifier))
                ok, res = _verify_detached_release(mctx, verifier, keyring_args, release_gpg_path, release_path)
                if ok:
                    return res
                fail("GPG verification failed for Release from {}:\n{}".format(release_url, res))
            else:
                errors.append("Failed to download Release.gpg from {}".format(release_gpg_url))
        else:
            errors.append("Failed to download Release from {}".format(release_url))

    fail("Failed to fetch or verify repository Release/InRelease for dist '{}':\n{}".format(
        dist,
        "\n".join(errors),
    ))

pgp = struct(
    build_keyring_args = _build_keyring_args,
    download_and_verify_release = _download_and_verify_release,
    is_ascii_armored = _is_ascii_armored,
    is_verification_success = _is_verification_success,
    verifier_cmd = _verifier_cmd,
    verify_inrelease = _verify_inrelease,
)
